/*
 * DirectShow renderers (quartz.dll): the Video Renderer (CLSID_VideoRenderer), the Video Mixing Renderers
 * 7 and 9 (also CLSID_VideoRendererDefault, which RenderFile uses), a minimal EVR filter, the DirectSound
 * renderer (on Titania's dsound), the WaveOut renderer (winmm) and the Null Renderer.
 *
 * Video arrives as RGB32/ARGB32 (the splitter converts) and is kept as the last frame, top-down. Where it
 * goes depends on the mode:
 *  - windowed (Video Renderer, VMR-7/9 default): the renderer's own window ("ActiveMovie Window") on a
 *    thread of its own, painted with GDI; IVideoWindow makes it a child of the application's window
 *    (put_Owner), moves it, switches to full screen; IBasicVideo sets source/destination rectangles;
 *  - windowless (IVMRWindowlessControl(9), the EVR's IMFVideoDisplayControl): painted into the
 *    application's clipping window at the position it set;
 *  - renderless (VMR-9 with IVMRSurfaceAllocatorNotify9): the application's allocator-presenter
 *    allocates Direct3D 9 surfaces (or lets AllocateSurfaceHelper do it on its device), each frame is
 *    uploaded into the next surface (UpdateSurface from a system-memory surface, or LockRect) and handed
 *    to IVMRImagePresenter9::PresentImage at its time - games draw it as a texture.
 * Audio renderers write PCM ahead of its time (200 ms) into a streaming buffer that plays from Run.
 */
#include "dshow.h"
#include <optional>
#include "com.h"
#include "util/oleaut_decl.h"
#include "util/box_vec.h"
#include "util/call_refs.h"
#include "util/com_alloc.h"
#include "util/com_box.h"
#include "util/com_publish.h"
#include "util/com_slots.h"
#include "util/fiber_tls.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/poke_rollback.h"
#include "util/guest_raise.h"
#include "util/guest_scratch.h"
#include "util/guid.h"
#include "util/io_threads.h"
#include "util/vm_probe.h"
#include "util/locked_copy.h"
#include "util/nosuspend.h"
#include "util/try_alloc.h"
#include "util/plain_lock.h"
#include "util/unwind_lock.h"
#include "util/unwind_undo.h"
#include "util/retire_drain.h"
#include "util/retire_obj.h"
#include "util/sysv_lock.h"

extern bool tt_process_in_exit_process(void);
#include <atomic>
#include <deque>
#include <dlfcn.h>
#include <limits.h>
#include <math.h>
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif

/* Direct3D 9 slices the VMR calls (SDK vtable order up to the last method used) */
using tt::StackGuid;
struct D3DSURFACE_DESC_ { UINT Format, Type; DWORD Usage; UINT Pool, MultiSampleType; DWORD MultiSampleQuality; UINT Width, Height; };
struct D3DLOCKED_RECT_ { INT Pitch; void *pBits; };
struct IDirect3DSurface9_ : tt::IUnknown {
    virtual HRESULT WINAPI GetDevice(void **dev) = 0;
    virtual HRESULT WINAPI SetPrivateData(const GUID &g, const void *d, DWORD n, DWORD f) = 0;
    virtual HRESULT WINAPI GetPrivateData(const GUID &g, void *d, DWORD *n) = 0;
    virtual HRESULT WINAPI FreePrivateData(const GUID &g) = 0;
    virtual DWORD WINAPI SetPriority(DWORD p) = 0;
    virtual DWORD WINAPI GetPriority() = 0;
    virtual void WINAPI PreLoad() = 0;
    virtual UINT WINAPI GetType() = 0;
    virtual HRESULT WINAPI GetContainer(const GUID &iid, void **out) = 0;
    virtual HRESULT WINAPI GetDesc(D3DSURFACE_DESC_ *d) = 0;
    virtual HRESULT WINAPI LockRect(D3DLOCKED_RECT_ *r, const RECT *rc, DWORD flags) = 0;
    virtual HRESULT WINAPI UnlockRect() = 0;
};
struct IDirect3DTexture9_ : tt::IUnknown {
    virtual HRESULT WINAPI GetDevice(void **dev) = 0;
    virtual HRESULT WINAPI SetPrivateData(const GUID &g, const void *d, DWORD n, DWORD f) = 0;
    virtual HRESULT WINAPI GetPrivateData(const GUID &g, void *d, DWORD *n) = 0;
    virtual HRESULT WINAPI FreePrivateData(const GUID &g) = 0;
    virtual DWORD WINAPI SetPriority(DWORD p) = 0;
    virtual DWORD WINAPI GetPriority() = 0;
    virtual void WINAPI PreLoad() = 0;
    virtual UINT WINAPI GetType() = 0;
    virtual DWORD WINAPI SetLOD(DWORD l) = 0;
    virtual DWORD WINAPI GetLOD() = 0;
    virtual DWORD WINAPI GetLevelCount() = 0;
    virtual HRESULT WINAPI SetAutoGenFilterType(UINT t) = 0;
    virtual UINT WINAPI GetAutoGenFilterType() = 0;
    virtual void WINAPI GenerateMipSubLevels() = 0;
    virtual HRESULT WINAPI GetLevelDesc(UINT level, D3DSURFACE_DESC_ *d) = 0;
    virtual HRESULT WINAPI GetSurfaceLevel(UINT level, IDirect3DSurface9_ **s) = 0;
};
struct IDirect3DDevice9_ : tt::IUnknown {
    virtual HRESULT WINAPI TestCooperativeLevel() = 0;
    virtual UINT WINAPI GetAvailableTextureMem() = 0;
    virtual HRESULT WINAPI EvictManagedResources() = 0;
    virtual HRESULT WINAPI GetDirect3D(void **d) = 0;
    virtual HRESULT WINAPI GetDeviceCaps(void *c) = 0;
    virtual HRESULT WINAPI GetDisplayMode(UINT sc, void *m) = 0;
    virtual HRESULT WINAPI GetCreationParameters(void *p) = 0;
    virtual HRESULT WINAPI SetCursorProperties(UINT x, UINT y, void *s) = 0;
    virtual void WINAPI SetCursorPosition(int x, int y, DWORD f) = 0;
    virtual BOOL WINAPI ShowCursor(BOOL s) = 0;
    virtual HRESULT WINAPI CreateAdditionalSwapChain(void *pp, void **sc) = 0;
    virtual HRESULT WINAPI GetSwapChain(UINT i, void **sc) = 0;
    virtual UINT WINAPI GetNumberOfSwapChains() = 0;
    virtual HRESULT WINAPI Reset(void *pp) = 0;
    virtual HRESULT WINAPI Present(const RECT *s, const RECT *d, HWND w, const void *r) = 0;
    virtual HRESULT WINAPI GetBackBuffer(UINT sc, UINT i, UINT t, IDirect3DSurface9_ **b) = 0;
    virtual HRESULT WINAPI GetRasterStatus(UINT sc, void *s) = 0;
    virtual HRESULT WINAPI SetDialogBoxMode(BOOL e) = 0;
    virtual void WINAPI SetGammaRamp(UINT sc, DWORD f, const void *r) = 0;
    virtual void WINAPI GetGammaRamp(UINT sc, void *r) = 0;
    virtual HRESULT WINAPI CreateTexture(UINT w, UINT h, UINT levels, DWORD usage, UINT fmt, UINT pool, IDirect3DTexture9_ **t, HANDLE *sh) = 0;
    virtual HRESULT WINAPI CreateVolumeTexture(UINT w, UINT h, UINT d, UINT l, DWORD u, UINT f, UINT p, void **t, HANDLE *sh) = 0;
    virtual HRESULT WINAPI CreateCubeTexture(UINT e, UINT l, DWORD u, UINT f, UINT p, void **t, HANDLE *sh) = 0;
    virtual HRESULT WINAPI CreateVertexBuffer(UINT n, DWORD u, DWORD fvf, UINT p, void **b, HANDLE *sh) = 0;
    virtual HRESULT WINAPI CreateIndexBuffer(UINT n, DWORD u, UINT f, UINT p, void **b, HANDLE *sh) = 0;
    virtual HRESULT WINAPI CreateRenderTarget(UINT w, UINT h, UINT fmt, UINT ms, DWORD q, BOOL lockable, IDirect3DSurface9_ **s, HANDLE *sh) = 0;
    virtual HRESULT WINAPI CreateDepthStencilSurface(UINT w, UINT h, UINT fmt, UINT ms, DWORD q, BOOL discard, IDirect3DSurface9_ **s, HANDLE *sh) = 0;
    virtual HRESULT WINAPI UpdateSurface(IDirect3DSurface9_ *src, const RECT *sr, IDirect3DSurface9_ *dst, const POINT *dp) = 0;
    virtual HRESULT WINAPI UpdateTexture(void *src, void *dst) = 0;
    virtual HRESULT WINAPI GetRenderTargetData(IDirect3DSurface9_ *rt, IDirect3DSurface9_ *dst) = 0;
    virtual HRESULT WINAPI GetFrontBufferData(UINT sc, IDirect3DSurface9_ *dst) = 0;
    virtual HRESULT WINAPI StretchRect(IDirect3DSurface9_ *src, const RECT *sr, IDirect3DSurface9_ *dst, const RECT *dr, UINT filter) = 0;
    virtual HRESULT WINAPI ColorFill(IDirect3DSurface9_ *s, const RECT *r, DWORD c) = 0;
    virtual HRESULT WINAPI CreateOffscreenPlainSurface(UINT w, UINT h, UINT fmt, UINT pool, IDirect3DSurface9_ **s, HANDLE *sh) = 0;
};
enum : UINT {
    D3DFMT_UNKNOWN = 0,
    D3DFMT_R8G8B8 = 20, D3DFMT_A8R8G8B8 = 21, D3DFMT_X8R8G8B8 = 22,
    D3DFMT_R5G6B5 = 23, D3DFMT_X1R5G5B5 = 24, D3DFMT_A1R5G5B5 = 25, D3DFMT_A4R4G4B4 = 26,
    D3DFMT_UYVY = 0x59565955u, D3DFMT_YUY2 = 0x32595559u,
    D3DFMT_NV12 = 0x3231564Eu, D3DFMT_YV12 = 0x32315659u,
    D3DPOOL_DEFAULT = 0, D3DPOOL_MANAGED = 1, D3DPOOL_SYSTEMMEM = 2
};
TT_GUID(MEDIASUBTYPE_UYVY_r, 0x59565955, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71);
TT_GUID(MEDIASUBTYPE_ARGB1555_r, 0x297c55af, 0xe209, 0x4cb3, 0xb7, 0x57, 0xc7, 0x6d, 0x6b, 0x9c, 0x88, 0xa8);
TT_GUID(MEDIASUBTYPE_ARGB4444_r, 0x6e6415e6, 0x5c24, 0x425f, 0x93, 0xcd, 0x80, 0x10, 0x2b, 0x3d, 0x1c, 0xca);

/* VMR-9 (vmr9.h) */
struct VMR9AllocationInfo { DWORD dwFlags, dwWidth, dwHeight; UINT Format, Pool; DWORD MinBuffers; SIZE szAspectRatio, szNativeSize; };
struct VMR9PresentationInfo { DWORD dwFlags; IDirect3DSurface9_ *lpSurf; REFERENCE_TIME rtStart, rtEnd; SIZE szAspectRatio; RECT rcSrc, rcDst; DWORD dwReserved1, dwReserved2; };
enum : DWORD { VMR9AllocFlag_3DRenderTarget = 1, VMR9AllocFlag_DXVATarget = 2, VMR9AllocFlag_TextureSurface = 4, VMR9AllocFlag_OffscreenSurface = 8 };
enum : DWORD { VMRMode_Windowed = 1, VMRMode_Windowless = 2, VMRMode_Renderless = 4 };
struct IVMRSurfaceAllocatorNotify9_;
struct IVMRSurfaceAllocator9_ : tt::IUnknown {
    virtual HRESULT WINAPI InitializeDevice(DWORD_PTR id, VMR9AllocationInfo *info, DWORD *n) = 0;
    virtual HRESULT WINAPI TerminateDevice(DWORD_PTR id) = 0;
    virtual HRESULT WINAPI GetSurface(DWORD_PTR id, DWORD index, DWORD flags, IDirect3DSurface9_ **s) = 0;
    virtual HRESULT WINAPI AdviseNotify(IVMRSurfaceAllocatorNotify9_ *n) = 0;
};
struct IVMRImagePresenter9_ : tt::IUnknown {
    virtual HRESULT WINAPI StartPresenting(DWORD_PTR id) = 0;
    virtual HRESULT WINAPI StopPresenting(DWORD_PTR id) = 0;
    virtual HRESULT WINAPI PresentImage(DWORD_PTR id, VMR9PresentationInfo *info) = 0;
};
struct IVMRSurfaceAllocatorNotify9_ : tt::IUnknown {
    virtual HRESULT WINAPI AdviseSurfaceAllocator(DWORD_PTR id, IVMRSurfaceAllocator9_ *a) = 0;
    virtual HRESULT WINAPI SetD3DDevice(IDirect3DDevice9_ *d, HMONITOR m) = 0;
    virtual HRESULT WINAPI ChangeD3DDevice(IDirect3DDevice9_ *d, HMONITOR m) = 0;
    virtual HRESULT WINAPI AllocateSurfaceHelper(VMR9AllocationInfo *info, DWORD *n, IDirect3DSurface9_ **s) = 0;
    virtual HRESULT WINAPI NotifyEvent(LONG code, LONG_PTR p1, LONG_PTR p2) = 0;
};
/* VMR-7 (strmif.h / vmrender.idl) */
static const GUID IID_IVMRSurfaceAllocatorNotify_ = { 0xaada05a8, 0x5a4e, 0x4729, { 0xaf, 0x0b, 0xce, 0xa2, 0x7a, 0xed, 0x51, 0xe2 } };
static const GUID IID_IVMRImagePresenter7_ = { 0xce704fe7, 0xe71e, 0x41fb, { 0xba, 0xa2, 0xc4, 0x40, 0x3e, 0x11, 0x82, 0xf5 } };
struct VMRALLOCATIONINFO7_ {
    DWORD dwFlags;
    BITMAPINFOHEADER_ *lpHdr;
    void *lpPixFmt;
    SIZE szAspectRatio;
    DWORD dwMinBuffers;
    DWORD dwMaxBuffers;
    DWORD dwInterlaceFlags;
    SIZE szNativeSize;
};
struct VMRPRESENTATIONINFO7_ {
    DWORD dwFlags;
    void *lpSurf;
    REFERENCE_TIME rtStart, rtEnd;
    SIZE szAspectRatio;
    RECT rcSrc, rcDst;
    DWORD dwTypeSpecificFlags;
    DWORD dwInterlaceFlags;
};
struct DDSCAPS2_VMR7 { DWORD dwCaps, dwCaps2, dwCaps3, dwCaps4; };
struct DDPIXELFORMAT_r_ {
    DWORD dwSize, dwFlags, dwFourCC, dwRGBBitCount, dwRBitMask, dwGBitMask, dwBBitMask, dwRGBAlphaBitMask;
};
struct DDSURFACEDESC2_r_ {
    DWORD dwSize, dwFlags, dwHeight, dwWidth;
    LONG lPitch;
    DWORD dwBackBufferCount, dwMipMapCount, dwAlphaBitDepth, dwReserved;
    void *lpSurface;
    DWORD ddckCKDestOverlay[2], ddckCKDestBlt[2], ddckCKSrcOverlay[2], ddckCKSrcBlt[2];
    DDPIXELFORMAT_r_ ddpfPixelFormat;
    DDSCAPS2_VMR7 ddsCaps;
    DWORD dwTextureStage;
};
struct IDirectDrawSurface7_r_ : tt::IUnknown {
    virtual HRESULT WINAPI AddAttachedSurface(void *) = 0;
    virtual HRESULT WINAPI AddOverlayDirtyRect(RECT *) = 0;
    virtual HRESULT WINAPI Blt(RECT *, void *, RECT *, DWORD, void *) = 0;
    virtual HRESULT WINAPI BltBatch(void *, DWORD, DWORD) = 0;
    virtual HRESULT WINAPI BltFast(DWORD, DWORD, void *, RECT *, DWORD) = 0;
    virtual HRESULT WINAPI DeleteAttachedSurface(DWORD, void *) = 0;
    virtual HRESULT WINAPI EnumAttachedSurfaces(void *, void *) = 0;
    virtual HRESULT WINAPI EnumOverlayZOrders(DWORD, void *, void *) = 0;
    virtual HRESULT WINAPI Flip(void *, DWORD) = 0;
    virtual HRESULT WINAPI GetAttachedSurface(DDSCAPS2_VMR7 *caps, IDirectDrawSurface7_r_ **out) = 0;
    virtual HRESULT WINAPI GetBltStatus(DWORD) = 0;
    virtual HRESULT WINAPI GetCaps(DDSCAPS2_VMR7 *) = 0;
    virtual HRESULT WINAPI GetClipper(void **) = 0;
    virtual HRESULT WINAPI GetColorKey(DWORD, void *) = 0;
    virtual HRESULT WINAPI GetDC(HDC *) = 0;
    virtual HRESULT WINAPI GetFlipStatus(DWORD) = 0;
    virtual HRESULT WINAPI GetOverlayPosition(LONG *, LONG *) = 0;
    virtual HRESULT WINAPI GetPalette(void **) = 0;
    virtual HRESULT WINAPI GetPixelFormat(DDPIXELFORMAT_r_ *) = 0;
    virtual HRESULT WINAPI GetSurfaceDesc(DDSURFACEDESC2_r_ *) = 0;
    virtual HRESULT WINAPI Initialize(void *, DDSURFACEDESC2_r_ *) = 0;
    virtual HRESULT WINAPI IsLost() = 0;
    virtual HRESULT WINAPI Lock(RECT *, DDSURFACEDESC2_r_ *, DWORD, HANDLE) = 0;
    virtual HRESULT WINAPI ReleaseDC(HDC) = 0;
    virtual HRESULT WINAPI Restore() = 0;
    virtual HRESULT WINAPI SetClipper(void *) = 0;
    virtual HRESULT WINAPI SetColorKey(DWORD, void *) = 0;
    virtual HRESULT WINAPI SetOverlayPosition(LONG, LONG) = 0;
    virtual HRESULT WINAPI SetPalette(void *) = 0;
    virtual HRESULT WINAPI Unlock(RECT *) = 0;
};
struct IVMRImagePresenter7_ : tt::IUnknown {
    virtual HRESULT WINAPI StartPresenting(DWORD_PTR id) = 0;
    virtual HRESULT WINAPI StopPresenting(DWORD_PTR id) = 0;
    virtual HRESULT WINAPI PresentImage(DWORD_PTR id, VMRPRESENTATIONINFO7_ *info) = 0;
};
struct IVMRSurfaceAllocatorNotify7_;
struct IVMRSurfaceAllocator7_ : tt::IUnknown {
    virtual HRESULT WINAPI AllocateSurface(DWORD_PTR id, void *info, DWORD *n, void **s) = 0;
    virtual HRESULT WINAPI FreeSurface(DWORD_PTR id) = 0;
    virtual HRESULT WINAPI PrepareSurface(DWORD_PTR id, void *s, DWORD flags) = 0;
    virtual HRESULT WINAPI AdviseNotify(IVMRSurfaceAllocatorNotify7_ *n) = 0;
};
struct IVMRSurfaceAllocatorNotify7_ : tt::IUnknown {
    virtual HRESULT WINAPI AdviseSurfaceAllocator(DWORD_PTR id, IVMRSurfaceAllocator7_ *a) = 0;
    virtual HRESULT WINAPI SetDDrawDevice(tt::IUnknown *d, HMONITOR m) = 0;
    virtual HRESULT WINAPI ChangeDDrawDevice(tt::IUnknown *d, HMONITOR m) = 0;
    virtual HRESULT WINAPI RestoreDDrawSurfaces() = 0;
    virtual HRESULT WINAPI NotifyEvent(LONG code, LONG_PTR p1, LONG_PTR p2) = 0;
    virtual HRESULT WINAPI SetBorderColor(DWORD c) = 0;
};
struct IVMRFilterConfig9_ : tt::IUnknown {
    virtual HRESULT WINAPI SetImageCompositor(tt::IUnknown *c) = 0;
    virtual HRESULT WINAPI SetNumberOfStreams(DWORD n) = 0;
    virtual HRESULT WINAPI GetNumberOfStreams(DWORD *n) = 0;
    virtual HRESULT WINAPI SetRenderingPrefs(DWORD p) = 0;
    virtual HRESULT WINAPI GetRenderingPrefs(DWORD *p) = 0;
    virtual HRESULT WINAPI SetRenderingMode(DWORD m) = 0;
    virtual HRESULT WINAPI GetRenderingMode(DWORD *m) = 0;
};
/* IVMRWindowlessControl9, and IVMRWindowlessControl (VMR-7) which adds the colour key */
struct IVMRWindowlessControl_ : tt::IUnknown {
    virtual HRESULT WINAPI GetNativeVideoSize(LONG *w, LONG *h, LONG *arw, LONG *arh) = 0;
    virtual HRESULT WINAPI GetMinIdealVideoSize(LONG *w, LONG *h) = 0;
    virtual HRESULT WINAPI GetMaxIdealVideoSize(LONG *w, LONG *h) = 0;
    virtual HRESULT WINAPI SetVideoPosition(const RECT *src, const RECT *dst) = 0;
    virtual HRESULT WINAPI GetVideoPosition(RECT *src, RECT *dst) = 0;
    virtual HRESULT WINAPI GetAspectRatioMode(DWORD *m) = 0;
    virtual HRESULT WINAPI SetAspectRatioMode(DWORD m) = 0;
    virtual HRESULT WINAPI SetVideoClippingWindow(HWND hwnd) = 0;
    virtual HRESULT WINAPI RepaintVideo(HWND hwnd, HDC hdc) = 0;
    virtual HRESULT WINAPI DisplayModeChanged() = 0;
    virtual HRESULT WINAPI GetCurrentImage(BYTE **dib) = 0;
    virtual HRESULT WINAPI SetBorderColor(DWORD c) = 0;
    virtual HRESULT WINAPI GetBorderColor(DWORD *c) = 0;
    virtual HRESULT WINAPI SetColorKey(DWORD c) = 0;
    virtual HRESULT WINAPI GetColorKey(DWORD *c) = 0;
};
struct IEVRFilterConfig_ : tt::IUnknown {
    virtual HRESULT WINAPI SetNumberOfStreams(DWORD n) = 0;
    virtual HRESULT WINAPI GetNumberOfStreams(DWORD *n) = 0;
};
struct IMFVideoRenderer_ : tt::IUnknown {
    virtual HRESULT WINAPI InitializeRenderer(tt::IUnknown *mixer, tt::IUnknown *presenter) = 0;
};
struct IDirectSoundBuffer_;
struct DSBUFFERDESC_ { DWORD dwSize, dwFlags, dwBufferBytes, dwReserved; WAVEFORMATEX_DS *lpwfxFormat; GUID guid3DAlgorithm; };
struct IDirectSound_ : tt::IUnknown {
    virtual HRESULT WINAPI CreateSoundBuffer(const DSBUFFERDESC_ *d, IDirectSoundBuffer_ **b, tt::IUnknown *outer) = 0;
    virtual HRESULT WINAPI GetCaps(void *c) = 0;
    virtual HRESULT WINAPI DuplicateSoundBuffer(IDirectSoundBuffer_ *s, IDirectSoundBuffer_ **d) = 0;
    virtual HRESULT WINAPI SetCooperativeLevel(HWND hwnd, DWORD level) = 0;
};
struct IDirectSoundBuffer_ : tt::IUnknown {
    virtual HRESULT WINAPI GetCaps(void *c) = 0;
    virtual HRESULT WINAPI GetCurrentPosition(DWORD *play, DWORD *write) = 0;
    virtual HRESULT WINAPI GetFormat(void *f, DWORD n, DWORD *got) = 0;
    virtual HRESULT WINAPI GetVolume(LONG *v) = 0;
    virtual HRESULT WINAPI GetPan(LONG *p) = 0;
    virtual HRESULT WINAPI GetFrequency(DWORD *f) = 0;
    virtual HRESULT WINAPI GetStatus(DWORD *s) = 0;
    virtual HRESULT WINAPI Initialize(void *ds, const DSBUFFERDESC_ *d) = 0;
    virtual HRESULT WINAPI Lock(DWORD off, DWORD n, void **p1, DWORD *n1, void **p2, DWORD *n2, DWORD flags) = 0;
    virtual HRESULT WINAPI Play(DWORD r, DWORD prio, DWORD flags) = 0;
    virtual HRESULT WINAPI SetCurrentPosition(DWORD pos) = 0;
    virtual HRESULT WINAPI SetFormat(const WAVEFORMATEX_DS *f) = 0;
    virtual HRESULT WINAPI SetVolume(LONG v) = 0;
    virtual HRESULT WINAPI SetPan(LONG p) = 0;
    virtual HRESULT WINAPI SetFrequency(DWORD f) = 0;
    virtual HRESULT WINAPI Stop() = 0;
    virtual HRESULT WINAPI Unlock(void *p1, DWORD n1, void *p2, DWORD n2) = 0;
};

static const GUID IID_IOverlay_ = { 0x56a868a1, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID IID_IVMRMixerControl9_ = { 0x1a777eaa, 0x47c8, 0x4930, { 0xb2, 0xc9, 0x8f, 0xee, 0x1c, 0x1b, 0x0f, 0x3b } };
static const GUID IID_IVMRMixerControl_  = { 0x1c1a17b0, 0xbed0, 0x415d, { 0x97, 0x4b, 0xdc, 0x66, 0x96, 0x13, 0x15, 0x99 } };
static const GUID IID_IVMRAspectRatioControl9_ = { 0x00d96c29, 0xbbde, 0x4efc, { 0x99, 0x01, 0xbb, 0x50, 0x36, 0x39, 0x21, 0x46 } };
static const GUID IID_IVMRAspectRatioControl_  = { 0xede80b5c, 0xbad6, 0x4623, { 0xb5, 0x37, 0x65, 0x58, 0x6c, 0x9f, 0x8d, 0xfd } };
static const GUID IID_IDirectDrawVideo_        = { 0x36d39eb0, 0xdd75, 0x11ce, { 0xbf, 0x0e, 0x00, 0xaa, 0x00, 0x55, 0x59, 0x5a } };
static const GUID IID_IQualProp_               = { 0x1bd0ecb0, 0xf8e2, 0x11ce, { 0xaa, 0xc6, 0x00, 0x20, 0xaf, 0x0b, 0x99, 0xa3 } };
static const GUID IID_IKsPropertySet_R         = { 0x31efac30, 0x515c, 0x11d0, { 0xa9, 0xaa, 0x00, 0xaa, 0x00, 0x61, 0xbe, 0x93 } };
static const GUID IID_IPinConnection_          = { 0x4a9a62d3, 0x27d4, 0x403d, { 0x91, 0xe9, 0x89, 0xf5, 0x40, 0xe5, 0x55, 0x34 } };
static const GUID IID_IAMCertifiedOutputProtection_ = { 0x6feded3e, 0x0ff1, 0x4901, { 0xa2, 0xf1, 0x43, 0xf7, 0x01, 0x2c, 0x85, 0x15 } };
static const GUID IID_IVMRDeinterlaceControl_  = { 0xbb057577, 0x0db8, 0x4e6a, { 0x87, 0xa7, 0x1a, 0x8c, 0x9a, 0x50, 0x5a, 0x0f } };
static const GUID IID_IVMRDeinterlaceControl9_ = { 0xa215fb8d, 0x13c2, 0x4f7f, { 0x99, 0x3c, 0x00, 0x3d, 0x62, 0x71, 0xa4, 0x59 } };
static const GUID IID_IVMRMixerBitmap_         = { 0x1e673275, 0x0257, 0x40aa, { 0xaf, 0x20, 0x7c, 0x60, 0x8d, 0x4a, 0x04, 0x28 } };
static const GUID IID_IVMRMixerBitmap9_        = { 0xced175e5, 0x1935, 0x4820, { 0x81, 0xbd, 0xff, 0x6a, 0xd0, 0x0c, 0x91, 0x08 } };
static const GUID IID_IVMRMonitorConfig_       = { 0x9cf0b1b6, 0xfbaa, 0x4b7f, { 0x88, 0xcf, 0xcf, 0x1f, 0x13, 0x0a, 0x0d, 0xce } };
static const GUID IID_IVMRMonitorConfig9_      = { 0x46c2e457, 0x8ba0, 0x4eef, { 0xb8, 0x0b, 0x06, 0x80, 0xf0, 0x97, 0x87, 0x49 } };
static const GUID IID_IAMVideoAccelerator_     = { 0x256a6a22, 0xfbad, 0x11d1, { 0x82, 0xbf, 0x00, 0xa0, 0xc9, 0x69, 0x6c, 0x8f } };
static const GUID IID_IAMDirectSound_          = { 0x546f4260, 0xd53e, 0x11cf, { 0xb3, 0xf0, 0x00, 0xaa, 0x00, 0x37, 0x61, 0xc5 } };
static const GUID IID_IDirectSound3DBuffer_    = { 0x279afa86, 0x4981, 0x11ce, { 0xa5, 0x21, 0x00, 0x20, 0xaf, 0x0b, 0xe5, 0x60 } };
static const GUID IID_IPersistPropertyBag_R    = { 0x37d84f60, 0x42cb, 0x11ce, { 0x81, 0x35, 0x00, 0xaa, 0x00, 0x4b, 0xb8, 0x51 } };
/* Typed COM interfaces for renderer tear-offs (external linkage: prevents GCC IPA devirt; exact WINAPI stdcall signatures for i386). */
struct IDirectDrawVideo_r_ : tt::IUnknown {
    virtual HRESULT WINAPI GetSwitches(DWORD *) = 0;
    virtual HRESULT WINAPI SetSwitches(DWORD) = 0;
    virtual HRESULT WINAPI GetCaps(void *) = 0;
    virtual HRESULT WINAPI GetEmulatedCaps(void *) = 0;
    virtual HRESULT WINAPI GetSurfaceDesc(void *) = 0;
    virtual HRESULT WINAPI GetFourCCCodes(DWORD *, DWORD *) = 0;
    virtual HRESULT WINAPI SetDirectDraw(void *) = 0;
    virtual HRESULT WINAPI GetDirectDraw(void **) = 0;
    virtual HRESULT WINAPI GetSurfaceType(DWORD *) = 0;
    virtual HRESULT WINAPI SetDefault() = 0;
    virtual HRESULT WINAPI UseScanLine(LONG) = 0;
    virtual HRESULT WINAPI CanUseScanLine(LONG *) = 0;
    virtual HRESULT WINAPI UseOverlayStretch(LONG) = 0;
    virtual HRESULT WINAPI CanUseOverlayStretch(LONG *) = 0;
    virtual HRESULT WINAPI UseWhenFullScreen(LONG) = 0;
    virtual HRESULT WINAPI WillUseFullScreen(LONG *) = 0;
};
struct IQualProp_r_ : tt::IUnknown {
    virtual HRESULT WINAPI get_FramesDroppedInRenderer(int *) = 0;
    virtual HRESULT WINAPI get_FramesDrawn(int *) = 0;
    virtual HRESULT WINAPI get_AvgFrameRate(int *) = 0;
    virtual HRESULT WINAPI get_Jitter(int *) = 0;
    virtual HRESULT WINAPI get_AvgSyncOffset(int *) = 0;
    virtual HRESULT WINAPI get_DevSyncOffset(int *) = 0;
};
struct IKsPropertySet_r_ : tt::IUnknown {
    virtual HRESULT WINAPI Set(const GUID &, DWORD, void *, DWORD, void *, DWORD) = 0;
    virtual HRESULT WINAPI Get(const GUID &, DWORD, void *, DWORD, void *, DWORD, DWORD *) = 0;
    virtual HRESULT WINAPI QuerySupported(const GUID &, DWORD, DWORD *) = 0;
};
struct IPinConnection_r_ : tt::IUnknown {
    virtual HRESULT WINAPI DynamicQueryAccept(const AM_MEDIA_TYPE *) = 0;
    virtual HRESULT WINAPI NotifyEndOfStream(HANDLE) = 0;
    virtual HRESULT WINAPI IsEndPin() = 0;
    virtual HRESULT WINAPI DynamicDisconnect() = 0;
};
struct IAMCertifiedOutputProtection_r_ : tt::IUnknown {
    virtual HRESULT WINAPI KeyExchange(GUID *, BYTE **, DWORD *) = 0;
    virtual HRESULT WINAPI SessionSequenceStart(void *) = 0;
    virtual HRESULT WINAPI ProtectionCommand(const void *) = 0;
    virtual HRESULT WINAPI ProtectionStatus(const void *, void *) = 0;
};
struct IVMRDeinterlaceControl_r_ : tt::IUnknown {
    virtual HRESULT WINAPI GetNumberOfDeinterlaceModes(void *, DWORD *, GUID *) = 0;
    virtual HRESULT WINAPI GetDeinterlaceModeCaps(GUID *, void *, void *) = 0;
    virtual HRESULT WINAPI GetDeinterlaceMode(DWORD, GUID *) = 0;
    virtual HRESULT WINAPI SetDeinterlaceMode(DWORD, GUID *) = 0;
    virtual HRESULT WINAPI GetDeinterlacePrefs(DWORD *) = 0;
    virtual HRESULT WINAPI SetDeinterlacePrefs(DWORD) = 0;
    virtual HRESULT WINAPI GetActualDeinterlaceMode(DWORD, GUID *) = 0;
};
struct IVMRMixerBitmap_r_ : tt::IUnknown {
    virtual HRESULT WINAPI SetAlphaBitmap(const void *) = 0;
    virtual HRESULT WINAPI UpdateAlphaBitmapParameters(const void *) = 0;
    virtual HRESULT WINAPI GetAlphaBitmapParameters(void *) = 0;
};
struct IVMRMonitorConfig7_r_ : tt::IUnknown {
    virtual HRESULT WINAPI SetMonitor(const void *) = 0;
    virtual HRESULT WINAPI GetMonitor(void *) = 0;
    virtual HRESULT WINAPI SetDefaultMonitor(const void *) = 0;
    virtual HRESULT WINAPI GetDefaultMonitor(void *) = 0;
    virtual HRESULT WINAPI GetAvailableMonitors(void *, DWORD, DWORD *) = 0;
};
struct IVMRMonitorConfig9_r_ : tt::IUnknown {
    virtual HRESULT WINAPI SetMonitor(UINT) = 0;
    virtual HRESULT WINAPI GetMonitor(UINT *) = 0;
    virtual HRESULT WINAPI SetDefaultMonitor(UINT) = 0;
    virtual HRESULT WINAPI GetDefaultMonitor(UINT *) = 0;
    virtual HRESULT WINAPI GetAvailableMonitors(void *, DWORD, DWORD *) = 0;
};
struct IAMVideoAccelerator_r_ : tt::IUnknown {
    virtual HRESULT WINAPI GetVideoAcceleratorGUIDs(DWORD *, GUID *) = 0;
    virtual HRESULT WINAPI GetUncompFormatsSupported(const GUID *, DWORD *, void *) = 0;
    virtual HRESULT WINAPI GetInternalMemInfo(const GUID *, const void *, void *) = 0;
    virtual HRESULT WINAPI GetCompBufferInfo(const GUID *, const void *, DWORD *, void *) = 0;
    virtual HRESULT WINAPI GetInternalCompBufferInfo(DWORD *, void *) = 0;
    virtual HRESULT WINAPI BeginFrame(const void *) = 0;
    virtual HRESULT WINAPI EndFrame(const void *) = 0;
    virtual HRESULT WINAPI GetBuffer(DWORD, DWORD, BOOL, void **, LONG *) = 0;
    virtual HRESULT WINAPI ReleaseBuffer(DWORD, DWORD) = 0;
    virtual HRESULT WINAPI Execute(DWORD, void *, DWORD, void *, DWORD, DWORD, const void *) = 0;
    virtual HRESULT WINAPI QueryRenderStatus(DWORD, DWORD, DWORD) = 0;
    virtual HRESULT WINAPI DisplayFrame(DWORD, IMediaSample_ *) = 0;
};
struct IAMDirectSound_r_ : tt::IUnknown {
    virtual HRESULT WINAPI GetDirectSoundInterface(void **) = 0;
    virtual HRESULT WINAPI GetPrimaryBufferInterface(void **) = 0;
    virtual HRESULT WINAPI GetSecondaryBufferInterface(void **) = 0;
    virtual HRESULT WINAPI ReleaseDirectSoundInterface(void *) = 0;
    virtual HRESULT WINAPI ReleasePrimaryBufferInterface(void *) = 0;
    virtual HRESULT WINAPI ReleaseSecondaryBufferInterface(void *) = 0;
    virtual HRESULT WINAPI SetFocusWindow(HWND, BOOL) = 0;
    virtual HRESULT WINAPI GetFocusWindow(HWND *, BOOL *) = 0;
};
struct IDirectSound3DBuffer_r_ : tt::IUnknown {
    virtual HRESULT WINAPI GetAllParameters(void *) = 0;
    virtual HRESULT WINAPI GetConeAngles(DWORD *, DWORD *) = 0;
    virtual HRESULT WINAPI GetConeOrientation(void *) = 0;
    virtual HRESULT WINAPI GetConeOutsideVolume(LONG *) = 0;
    virtual HRESULT WINAPI GetMaxDistance(float *) = 0;
    virtual HRESULT WINAPI GetMinDistance(float *) = 0;
    virtual HRESULT WINAPI GetMode(DWORD *) = 0;
    virtual HRESULT WINAPI GetPosition(void *) = 0;
    virtual HRESULT WINAPI GetVelocity(void *) = 0;
    virtual HRESULT WINAPI SetAllParameters(const void *, DWORD) = 0;
    virtual HRESULT WINAPI SetConeAngles(DWORD, DWORD, DWORD) = 0;
    virtual HRESULT WINAPI SetConeOrientation(float, float, float, DWORD) = 0;
    virtual HRESULT WINAPI SetConeOutsideVolume(LONG, DWORD) = 0;
    virtual HRESULT WINAPI SetMaxDistance(float, DWORD) = 0;
    virtual HRESULT WINAPI SetMinDistance(float, DWORD) = 0;
    virtual HRESULT WINAPI SetMode(DWORD, DWORD) = 0;
    virtual HRESULT WINAPI SetPosition(float, float, float, DWORD) = 0;
    virtual HRESULT WINAPI SetVelocity(float, float, float, DWORD) = 0;
};
struct IVMRAspectRatioControl_ : tt::IUnknown {
    virtual HRESULT WINAPI GetAspectRatioMode(DWORD *m) = 0;
    virtual HRESULT WINAPI SetAspectRatioMode(DWORD m) = 0;
};
struct VMR9NormalizedRect_ { float left, top, right, bottom; };
struct IVMRMixerControl9_ : tt::IUnknown {
    virtual HRESULT WINAPI SetAlpha(DWORD id, float alpha) = 0;
    virtual HRESULT WINAPI GetAlpha(DWORD id, float *alpha) = 0;
    virtual HRESULT WINAPI SetZOrder(DWORD id, DWORD z) = 0;
    virtual HRESULT WINAPI GetZOrder(DWORD id, DWORD *z) = 0;
    virtual HRESULT WINAPI SetOutputRect(DWORD id, const VMR9NormalizedRect_ *rc) = 0;
    virtual HRESULT WINAPI GetOutputRect(DWORD id, VMR9NormalizedRect_ *rc) = 0;
    virtual HRESULT WINAPI SetBackgroundClr(DWORD clr) = 0;
    virtual HRESULT WINAPI GetBackgroundClr(DWORD *clr) = 0;
    virtual HRESULT WINAPI SetMixingPrefs(DWORD prefs) = 0;
    virtual HRESULT WINAPI GetMixingPrefs(DWORD *prefs) = 0;
    virtual HRESULT WINAPI SetProcAmpControl(DWORD id, void *ctrl) = 0;
    virtual HRESULT WINAPI GetProcAmpControl(DWORD id, void *ctrl) = 0;
    virtual HRESULT WINAPI GetProcAmpControlRange(DWORD id, void *range) = 0;
};
struct IOverlay_ : tt::IUnknown {
    virtual HRESULT WINAPI GetPalette(DWORD *pdwColors, void **ppPalette) = 0;
    virtual HRESULT WINAPI SetPalette(DWORD dwColors, void *pPalette) = 0;
    virtual HRESULT WINAPI GetDefaultColorKey(void *pColorKey) = 0;
    virtual HRESULT WINAPI GetColorKey(void *pColorKey) = 0;
    virtual HRESULT WINAPI SetColorKey(void *pColorKey) = 0;
    virtual HRESULT WINAPI GetWindowHandle(HWND *pHwnd) = 0;
    virtual HRESULT WINAPI GetClipList(RECT *pSourceRect, RECT *pDestinationRect, void **ppRgnData) = 0;
    virtual HRESULT WINAPI GetVideoPosition(RECT *pSourceRect, RECT *pDestinationRect) = 0;
    virtual HRESULT WINAPI Advise(tt::IUnknown *pOverlayNotify, DWORD dwInterests) = 0;
    virtual HRESULT WINAPI Unadvise() = 0;
};
struct IPropertyBag_r_ : tt::IUnknown {
    virtual HRESULT WINAPI Read(const WCHAR *name, VARIANT *var, void *log) = 0;
    virtual HRESULT WINAPI Write(const WCHAR *name, VARIANT *var) = 0;
};
struct IPersistPropertyBag_r_ : tt::IUnknown {
    virtual HRESULT WINAPI GetClassID(GUID *c) = 0;
    virtual HRESULT WINAPI InitNew() = 0;
    virtual HRESULT WINAPI Load(IPropertyBag_r_ *bag, void *log) = 0;
    virtual HRESULT WINAPI Save(IPropertyBag_r_ *bag, BOOL clear, BOOL all) = 0;
};

namespace ds {
HRESULT input_pin_dynamic_disconnect(InputPin *pin);
namespace {

static inline __attribute__((always_inline)) bool zero_out(auto **p) { return tt::com_clear(p); }
enum Kind { KIND_VR, KIND_VMR7, KIND_VMR9, KIND_EVR };
constexpr LONG WS_OVERLAPPEDWINDOW_ = 0x00CF0000, WS_CHILD_ = 0x40000000, WS_POPUP_ = (LONG)0x80000000, WS_VISIBLE_ = 0x10000000,
    WS_CLIPSIBLINGS_ = 0x04000000, WS_CLIPCHILDREN_ = 0x02000000, WS_DISABLED_ = 0x08000000, WS_HSCROLL_ = 0x00100000,
    WS_VSCROLL_ = 0x00200000, WS_MAXIMIZE_ = 0x01000000, WS_MINIMIZE_ = 0x20000000;
constexpr int GWL_STYLE_ = -16, GWL_EXSTYLE_ = -20, GWLP_USERDATA_ = -21;
constexpr UINT SWP_NOSIZE_ = 1, SWP_NOMOVE_ = 2, SWP_NOZORDER_ = 4, SWP_NOACTIVATE_ = 0x10, SWP_FRAMECHANGED_ = 0x20;
constexpr UINT WM_DSHOW_DESTROY_ = 0x8000 + 0x47; /* WM_APP + 0x47: cross-thread safe destroy */
constexpr UINT WM_DSHOW_CREATE_  = 0x8000 + 0x48; /* WM_APP + 0x48: create renderer window on quartz UI thread */

class VideoRenderer;
static tt::FiberVal<bool> tls_in_threaded_graph;
} // namespace
void dshow_set_threaded_graph(bool on) { tls_in_threaded_graph.set(on); }
bool dshow_in_threaded_graph() { return tls_in_threaded_graph.get(); }
namespace {

pthread_once_t class_once = PTHREAD_ONCE_INIT;
LRESULT WINAPI video_wndproc(HWND h, UINT m, WPARAM w, LPARAM l);
/* this helper window's procedure as a program reads it (GetWindowLongPtr): a thunk in the owning DLL's image */
TT_IMAGE_PROCS("quartz", wndproc_video, (void *)video_wndproc)
void register_class()
{
    WNDCLASSW_ wc = {};
    wc.style = 3 /* CS_HREDRAW | CS_VREDRAW */;
    wc.proc = video_wndproc;
    wc.name = DSW("VideoRenderer");
    w32.RegisterClassW(&wc);
}

static pthread_mutex_t g_ui_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_ui_cv = PTHREAD_COND_INITIALIZER;
static bool g_ui_starting = false;
static HWND g_quartz_ui_hwnd = nullptr;
static DWORD g_quartz_ui_tid = 0;
struct QuartzUiInit {
    HANDLE ready;
    tt_object *ready_obj = nullptr;
    HANDLE th = nullptr;
    tt_object *th_obj = nullptr;
    QuartzUiInit *next_retired = nullptr;
    std::atomic<int> refs{1};
};
static void dshow_render_drain_retired(void);
TT_RETIRE_DRAIN_HOOK(g_dshow_render_drain_hook, dshow_render_drain_retired)
static QuartzUiInit *g_retired_ui_inits = nullptr;
/* at_end=true & NoStop safe: lock-free atomic retire (no mutex/tt_handle_close/delete). */
static void quartz_ui_init_retire(void *p)
{
    auto *q = static_cast<QuartzUiInit *>(p);
    if (!q) return;
    if (q->refs.fetch_sub(1, std::memory_order_acq_rel) == 1) {
        QuartzUiInit *h = __atomic_load_n(&g_retired_ui_inits, __ATOMIC_RELAXED);
        do { q->next_retired = h; }
        while (!__atomic_compare_exchange_n(&g_retired_ui_inits, &h, q, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
        tt_retire_drain_mark(&g_dshow_render_drain_hook);
    }
}
static void quartz_ui_repush_list(void *p)
{
    auto *list = static_cast<QuartzUiInit *>(p);
    if (!list) return;
    QuartzUiInit *tail = list;
    while (tail->next_retired) tail = tail->next_retired;
    QuartzUiInit *h = __atomic_load_n(&g_retired_ui_inits, __ATOMIC_RELAXED);
    do { tail->next_retired = h; }
    while (!__atomic_compare_exchange_n(&g_retired_ui_inits, &h, list, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_dshow_render_drain_hook);
}
static void quartz_ui_drain_retired()
{
    if (__builtin_expect(!__atomic_load_n(&g_retired_ui_inits, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_dshow_render_drain_hook);
        return;
    }
    tt::UnwindUndo repush(nullptr, quartz_ui_repush_list, /*at_end=*/true);
    QuartzUiInit *list = nullptr;
    {
        tt::NoStop ns;
        list = __atomic_exchange_n(&g_retired_ui_inits, (QuartzUiInit *)nullptr, __ATOMIC_ACQ_REL);
        repush.held(list);
    }
    while (list) {
        QuartzUiInit *cur = list;
        if (HANDLE th = cur->th) {
            tt_object *th_obj = cur->th_obj;
            cur->th = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt_handle_close_if(th, th_obj);
        }
        if (tt_object *th_obj = cur->th_obj) {
            cur->th_obj = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt_object_release(th_obj);
        }
        if (HANDLE ready = cur->ready) {
            tt_object *ready_obj = cur->ready_obj;
            cur->ready = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt_handle_close_if(ready, ready_obj);
        }
        if (tt_object *ready_obj = cur->ready_obj) {
            cur->ready_obj = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt_object_release(ready_obj);
        }
        {
            tt::NoStop ns;
            list = cur->next_retired;
            cur->next_retired = nullptr;
            repush.held(list);
        }
        delete cur;
    }
    repush.end();
}
static void quartz_ui_drain_retired_undo(void *) { quartz_ui_drain_retired(); }
static void ui_starting_undo(void *p)
{
    if (!p) return;
    tt_mutex_lock_plain(&g_ui_lock);
    g_ui_starting = false;
    pthread_cond_broadcast(&g_ui_cv);
    tt_mutex_unlock_plain(&g_ui_lock);
}
static void quartz_ui_thread_proc(void *arg)
{
    auto *init = (QuartzUiInit *)arg;
    tt::UnwindUndo drain_undo(nullptr, quartz_ui_drain_retired_undo, /*at_end=*/false);
    tt::UnwindUndo init_undo(init, quartz_ui_init_retire, /*at_end=*/true);
    pthread_once(&class_once, register_class);
    HWND h = w32.CreateWindowExW(0, DSW("VideoRenderer"), DSW(""), 0, 0, 0, 0, 0, nullptr, nullptr, nullptr, nullptr);
    __atomic_store_n(&g_quartz_ui_tid, w32.GetCurrentThreadId(), __ATOMIC_RELEASE);
    __atomic_store_n(&g_quartz_ui_hwnd, h, __ATOMIC_RELEASE);
    if (init && init->ready) w32.SetEvent(init->ready);
    {
        tt::NoStop ns;
        init_undo.end();
        quartz_ui_init_retire(init);
    }
    drain_undo.end();
    quartz_ui_drain_retired();
    if (!h) return;
    tt::GuestScratch<MSG> msg;
    if (!msg) return;
    tt::UnwindUndo msg_undo(msg.heap ? (void *)msg.ptr : nullptr, [](void *p) { if (p) tt_heap_free(p); });
    while (w32.GetMessageW(msg.ptr, nullptr, 0, 0) > 0) {
        w32.TranslateMessage(msg.ptr);
        w32.DispatchMessageW(msg.ptr);
    }
    msg_undo.end();
}
static HWND ensure_quartz_ui_thread()
{
    quartz_ui_drain_retired();
    HWND h = __atomic_load_n(&g_quartz_ui_hwnd, __ATOMIC_ACQUIRE);
    if (h && w32.IsWindow(h)) return h;
    tt::UnwindUndo drain_undo(nullptr, quartz_ui_drain_retired_undo, /*at_end=*/false);
    tt::UnwindUndo start_undo(nullptr, ui_starting_undo, /*at_end=*/true);
    {
        tt::SysvScopedLock l(g_ui_lock);
        for (;;) {
            h = __atomic_load_n(&g_quartz_ui_hwnd, __ATOMIC_ACQUIRE);
            if (h && w32.IsWindow(h)) return h;
            if (tt_process_only_exiter()) return nullptr;
            if (!g_ui_starting) {
                g_ui_starting = true;
                start_undo.held((void *)1);
                break;
            }
            cond_wait_ms(&g_ui_cv, &g_ui_lock, 50);
        }
    }
#define DSHOW_CACHED_API(dll, name) \
    ({ static void *tt_cb_slot_ = nullptr; tt_cached_builtin(&tt_cb_slot_, "" dll, "" name); })
    typedef DWORD (WINAPI *wfmo_t)(DWORD, const HANDLE *, BOOL, DWORD);
    auto wfmo = (wfmo_t)DSHOW_CACHED_API("kernel32", "WaitForMultipleObjects");
    tt::UnwindUndo init_undo(nullptr, quartz_ui_init_retire, /*at_end=*/true);
    QuartzUiInit *init = new (std::nothrow) QuartzUiInit{ nullptr, nullptr };
    if (init) {
        {
            tt::NoStop ns;
            init_undo.held(init);
        }
        HANDLE ev = w32.CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (ev) {
            tt_object *ev_obj = tt_handle_get(ev, 0);
            {
                tt::NoStop ns;
                init->ready = ev;
                init->ready_obj = ev_obj;
                init->refs.fetch_add(1, std::memory_order_acq_rel);
            }
            HANDLE th = thread_start(quartz_ui_thread_proc, init);
            if (th) {
                tt_object *th_obj = tt_handle_get(th, 0);
                {
                    tt::NoStop ns;
                    init->th = th;
                    init->th_obj = th_obj;
                }
                if (wfmo) {
                    HANDLE hs[2] = { ev, th };
                    wfmo(2, hs, FALSE, 0xFFFFFFFFu /* INFINITE */);
                } else {
                    w32.WaitForSingleObject(ev, 0xFFFFFFFFu /* INFINITE */);
                }
                {
                    tt::NoStop ns;
                    init_undo.end();
                    quartz_ui_init_retire(init);
                }
            } else {
                tt::NoStop ns;
                init_undo.end();
                init->refs.fetch_sub(1, std::memory_order_acq_rel);
                quartz_ui_init_retire(init);
            }
        } else {
            tt::NoStop ns;
            init_undo.end();
            quartz_ui_init_retire(init);
        }
    }
    {
        tt::SysvScopedLock l(g_ui_lock);
        g_ui_starting = false;
        start_undo.end();
        pthread_cond_broadcast(&g_ui_cv);
    }
    drain_undo.end();
    quartz_ui_drain_retired();
    HWND out = __atomic_load_n(&g_quartz_ui_hwnd, __ATOMIC_ACQUIRE);
    return (out && w32.IsWindow(out)) ? out : nullptr;
}

class VideoWindowImpl final : public IVideoWindow_ {
public:
    VideoRenderer *r;
    explicit VideoWindowImpl(VideoRenderer *v) : r(v) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(n), 1u) ? S_OK : E_POINTER; }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ITypeInfo **ti) override { if (__builtin_expect(!ti, 0)) return E_POINTER; if (!tt::com_clear(ti)) return E_POINTER; if (i != 0) return (HRESULT)0x8002000Bu; return create_dispatch_typeinfo(IID_IVideoWindow, ti); }
    HRESULT WINAPI GetIDsOfNames(const GUID &iid, WCHAR **names, UINT n, LCID lcid, DISPID *ids) override;
    HRESULT WINAPI Invoke(DISPID id, const GUID &iid, LCID lcid, WORD flags, DISPPARAMS *p, VARIANT *res, EXCEPINFO *ei, UINT *argerr) override;
    HRESULT WINAPI put_Caption(BSTR v) override;
    HRESULT WINAPI get_Caption(BSTR *v) override;
    HRESULT WINAPI put_WindowStyle(LONG v) override;
    HRESULT WINAPI get_WindowStyle(LONG *v) override;
    HRESULT WINAPI put_WindowStyleEx(LONG v) override;
    HRESULT WINAPI get_WindowStyleEx(LONG *v) override;
    HRESULT WINAPI put_AutoShow(LONG v) override;
    HRESULT WINAPI get_AutoShow(LONG *v) override;
    HRESULT WINAPI put_WindowState(LONG v) override;
    HRESULT WINAPI get_WindowState(LONG *v) override;
    HRESULT WINAPI put_BackgroundPalette(LONG v) override;
    HRESULT WINAPI get_BackgroundPalette(LONG *v) override;
    HRESULT WINAPI put_Visible(LONG v) override;
    HRESULT WINAPI get_Visible(LONG *v) override;
    HRESULT WINAPI put_Left(LONG v) override;
    HRESULT WINAPI get_Left(LONG *v) override;
    HRESULT WINAPI put_Width(LONG v) override;
    HRESULT WINAPI get_Width(LONG *v) override;
    HRESULT WINAPI put_Top(LONG v) override;
    HRESULT WINAPI get_Top(LONG *v) override;
    HRESULT WINAPI put_Height(LONG v) override;
    HRESULT WINAPI get_Height(LONG *v) override;
    HRESULT WINAPI put_Owner(OAHWND v) override;
    HRESULT WINAPI get_Owner(OAHWND *v) override;
    HRESULT WINAPI put_MessageDrain(OAHWND v) override;
    HRESULT WINAPI get_MessageDrain(OAHWND *v) override;
    HRESULT WINAPI get_BorderColor(LONG *v) override;
    HRESULT WINAPI put_BorderColor(LONG v) override;
    HRESULT WINAPI get_FullScreenMode(LONG *v) override;
    HRESULT WINAPI put_FullScreenMode(LONG v) override;
    HRESULT WINAPI SetWindowForeground(LONG focus) override;
    HRESULT WINAPI NotifyOwnerMessage(OAHWND hwnd, LONG msg, LONG_PTR w, LONG_PTR l) override;
    HRESULT WINAPI SetWindowPosition(LONG l, LONG t, LONG w, LONG h) override;
    HRESULT WINAPI GetWindowPosition(LONG *l, LONG *t, LONG *w, LONG *h) override;
    HRESULT WINAPI GetMinIdealImageSize(LONG *w, LONG *h) override;
    HRESULT WINAPI GetMaxIdealImageSize(LONG *w, LONG *h) override;
    HRESULT WINAPI GetRestorePosition(LONG *l, LONG *t, LONG *w, LONG *h) override;
    HRESULT WINAPI HideCursor(LONG hide) override;
    HRESULT WINAPI IsCursorHidden(LONG *hidden) override;
};
class BasicVideoImpl final : public IBasicVideo_ {
public:
    VideoRenderer *r;
    explicit BasicVideoImpl(VideoRenderer *v) : r(v) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(n), 1u) ? S_OK : E_POINTER; }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ITypeInfo **ti) override { if (__builtin_expect(!ti, 0)) return E_POINTER; if (!tt::com_clear(ti)) return E_POINTER; if (i != 0) return (HRESULT)0x8002000Bu; return create_dispatch_typeinfo(IID_IBasicVideo, ti); }
    HRESULT WINAPI GetIDsOfNames(const GUID &iid, WCHAR **names, UINT n, LCID lcid, DISPID *ids) override;
    HRESULT WINAPI Invoke(DISPID id, const GUID &iid, LCID lcid, WORD flags, DISPPARAMS *p, VARIANT *res, EXCEPINFO *ei, UINT *argerr) override;
    HRESULT WINAPI get_AvgTimePerFrame(REFTIME *t) override;
    HRESULT WINAPI get_BitRate(LONG *v) override;
    HRESULT WINAPI get_BitErrorRate(LONG *v) override;
    HRESULT WINAPI get_VideoWidth(LONG *v) override;
    HRESULT WINAPI get_VideoHeight(LONG *v) override;
#define RECT_PROP(name) HRESULT WINAPI put_##name(LONG v) override; HRESULT WINAPI get_##name(LONG *v) override;
    RECT_PROP(SourceLeft) RECT_PROP(SourceWidth) RECT_PROP(SourceTop) RECT_PROP(SourceHeight)
    RECT_PROP(DestinationLeft) RECT_PROP(DestinationWidth) RECT_PROP(DestinationTop) RECT_PROP(DestinationHeight)
#undef RECT_PROP
    HRESULT WINAPI SetSourcePosition(LONG l, LONG t, LONG w, LONG h) override;
    HRESULT WINAPI GetSourcePosition(LONG *l, LONG *t, LONG *w, LONG *h) override;
    HRESULT WINAPI SetDefaultSourcePosition() override;
    HRESULT WINAPI SetDestinationPosition(LONG l, LONG t, LONG w, LONG h) override;
    HRESULT WINAPI GetDestinationPosition(LONG *l, LONG *t, LONG *w, LONG *h) override;
    HRESULT WINAPI SetDefaultDestinationPosition() override;
    HRESULT WINAPI GetVideoSize(LONG *w, LONG *h) override;
    HRESULT WINAPI GetVideoPaletteEntries(LONG, LONG, LONG *got, LONG *) override;
    HRESULT WINAPI GetCurrentImage(LONG *size, LONG *image) override;
    HRESULT WINAPI IsUsingDefaultSource() override;
    HRESULT WINAPI IsUsingDefaultDestination() override;
    HRESULT WINAPI GetPreferredAspectRatio(LONG *x, LONG *y) override;
};
class FilterConfig final : public IVMRFilterConfig9_ {
public:
    VideoRenderer *r;
    explicit FilterConfig(VideoRenderer *v) : r(v) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI SetImageCompositor(tt::IUnknown *c) override;
    HRESULT WINAPI SetNumberOfStreams(DWORD n) override;
    HRESULT WINAPI GetNumberOfStreams(DWORD *n) override;
    HRESULT WINAPI SetRenderingPrefs(DWORD p) override;
    HRESULT WINAPI GetRenderingPrefs(DWORD *p) override;
    HRESULT WINAPI SetRenderingMode(DWORD m) override;
    HRESULT WINAPI GetRenderingMode(DWORD *m) override;
};
class WindowlessControl final : public IVMRWindowlessControl_ {
public:
    VideoRenderer *r;
    explicit WindowlessControl(VideoRenderer *v) : r(v) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetNativeVideoSize(LONG *w, LONG *h, LONG *arw, LONG *arh) override;
    HRESULT WINAPI GetMinIdealVideoSize(LONG *w, LONG *h) override;
    HRESULT WINAPI GetMaxIdealVideoSize(LONG *w, LONG *h) override;
    HRESULT WINAPI SetVideoPosition(const RECT *src, const RECT *dst) override;
    HRESULT WINAPI GetVideoPosition(RECT *src, RECT *dst) override;
    HRESULT WINAPI GetAspectRatioMode(DWORD *m) override;
    HRESULT WINAPI SetAspectRatioMode(DWORD m) override;
    HRESULT WINAPI SetVideoClippingWindow(HWND hwnd) override;
    HRESULT WINAPI RepaintVideo(HWND hwnd, HDC hdc) override;
    HRESULT WINAPI DisplayModeChanged() override { return S_OK; }
    HRESULT WINAPI GetCurrentImage(BYTE **dib) override;
    HRESULT WINAPI SetBorderColor(DWORD c) override;
    HRESULT WINAPI GetBorderColor(DWORD *c) override;
    HRESULT WINAPI SetColorKey(DWORD c) override;
    HRESULT WINAPI GetColorKey(DWORD *c) override;
};
class AspectRatioControl final : public IVMRAspectRatioControl_ {
public:
    VideoRenderer *r;
    explicit AspectRatioControl(VideoRenderer *v) : r(v) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetAspectRatioMode(DWORD *m) override;
    HRESULT WINAPI SetAspectRatioMode(DWORD m) override;
};
struct VrwState {
    std::atomic<LONG> refs{ 1 };
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t cv = PTHREAD_COND_INITIALIZER;
    VideoRenderer *r = nullptr;
    uint32_t active = 0;
    VrwState *next_retired = nullptr;
    void addref() { refs.fetch_add(1, std::memory_order_acq_rel); }
    void destroy_self()
    {
        pthread_cond_destroy(&cv);
        pthread_mutex_destroy(&mu);
        delete this;
    }
    void release()
    {
        if (refs.fetch_sub(1, std::memory_order_acq_rel) == 1) destroy_self();
    }
    static inline VrwState *retired_head = nullptr;
    void release_deferred()
    {
        if (refs.fetch_sub(1, std::memory_order_acq_rel) == 1) {
            VrwState *h = __atomic_load_n(&retired_head, __ATOMIC_RELAXED);
            do { next_retired = h; }
            while (!__atomic_compare_exchange_n(&retired_head, &h, this, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
            tt_retire_drain_mark(&g_dshow_render_drain_hook);
        }
    }
    static void repush_retired(void *p)
    {
        auto *list = static_cast<VrwState *>(p);
        if (!list) return;
        VrwState *tail = list;
        while (tail->next_retired) tail = tail->next_retired;
        VrwState *h = __atomic_load_n(&retired_head, __ATOMIC_RELAXED);
        do { tail->next_retired = h; }
        while (!__atomic_compare_exchange_n(&retired_head, &h, list, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
        tt_retire_drain_mark(&g_dshow_render_drain_hook);
    }
    static void drain_retired()
    {
        if (__builtin_expect(!__atomic_load_n(&retired_head, __ATOMIC_ACQUIRE), 1)) return;
        if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
            tt_retire_drain_mark(&g_dshow_render_drain_hook);
            return;
        }
        tt::UnwindUndo repush(nullptr, repush_retired, /*at_end=*/true);
        VrwState *list = nullptr;
        {
            tt::NoStop ns;
            list = __atomic_exchange_n(&retired_head, (VrwState *)nullptr, __ATOMIC_ACQ_REL);
            repush.held(list);
        }
        while (list) {
            VrwState *cur = list;
            {
                tt::NoStop ns;
                list = cur->next_retired;
                cur->next_retired = nullptr;
                repush.held(list);
            }
            cur->destroy_self();
        }
        repush.end();
    }
};
struct VrwPin {
    VrwState *st = nullptr;
    VideoRenderer *r = nullptr;
    tt::UnwindUndo undo_;
    static void undo_fn(void *arg)
    {
        auto *s = static_cast<VrwState *>(arg);
        if (!s) return;
        {
            tt::PlainLock l(s->mu);
            tt_pin_drop(s);
            if (s->active) --s->active;
            pthread_cond_broadcast(&s->cv);
        }
        s->release_deferred();
    }
    __attribute__((always_inline)) explicit VrwPin(VrwState *s)
        : st(s), undo_(nullptr, undo_fn, true)
    {
        VrwState::drain_retired();
        if (!st) return;
        tt::SysvScopedLock l(st->mu);
        if (st->r && tt_pin_add(st)) {
            st->addref();
            r = st->r;
            st->active++;
            undo_.held(st);
        }
    }
    ~VrwPin()
    {
        if (!r || !st) return;
        {
            tt::NoStop ns;
            {
                tt::SysvScopedLock l(st->mu);
                tt_pin_drop(st);
                if (st->active) --st->active;
                pthread_cond_broadcast(&st->cv);
                undo_.end();
            }
            st->release_deferred();
        }
        VrwState::drain_retired();
    }
    VrwPin(const VrwPin &) = delete;
    VrwPin &operator=(const VrwPin &) = delete;
};

template <class T> struct DsrRefPtr {
    T *p = nullptr;
    DsrRefPtr() = default;
    explicit DsrRefPtr(T *raw) noexcept : p(raw) {}
    DsrRefPtr(const DsrRefPtr &o) noexcept : p(o.p) { if (p) p->refs.fetch_add(1, std::memory_order_relaxed); }
    DsrRefPtr(DsrRefPtr &&o) noexcept : p(o.p) { o.p = nullptr; }
    ~DsrRefPtr() { reset(); }
    DsrRefPtr &operator=(const DsrRefPtr &o) noexcept
    {
        if (p != o.p) { T *np = o.p; if (np) np->refs.fetch_add(1, std::memory_order_relaxed); reset(np); }
        return *this;
    }
    DsrRefPtr &operator=(DsrRefPtr &&o) noexcept
    {
        if (this != &o) { T *np = o.p; o.p = nullptr; reset(np); }
        return *this;
    }
    void reset(T *raw = nullptr) noexcept
    {
        T *old = p;
        p = raw;
        if (old && old->refs.fetch_sub(1, std::memory_order_acq_rel) == 1) T::destroy(old);
    }
    void swap(DsrRefPtr &o) noexcept { T *t = p; p = o.p; o.p = t; }
    T *operator->() const noexcept { return p; }
    explicit operator bool() const noexcept { return p != nullptr; }
};

struct Notify9State {
    std::atomic<LONG> refs{ 1 };
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t cv = PTHREAD_COND_INITIALIZER;
    VideoRenderer *r = nullptr;
    uint32_t active = 0;
    Notify9State *next_retired = nullptr;
    static void destroy(void *p) { if (p && !tt_unwind_ending) delete static_cast<Notify9State *>(p); }
    void addref() { refs.fetch_add(1, std::memory_order_relaxed); }
    void release()
    {
        if (refs.fetch_sub(1, std::memory_order_acq_rel) == 1) delete this;
    }
    static inline Notify9State *retired_head = nullptr;
    void release_deferred()
    {
        if (refs.fetch_sub(1, std::memory_order_acq_rel) == 1) {
            Notify9State *h = __atomic_load_n(&retired_head, __ATOMIC_RELAXED);
            do { next_retired = h; }
            while (!__atomic_compare_exchange_n(&retired_head, &h, this, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
            tt_retire_drain_mark(&g_dshow_render_drain_hook);
        }
    }
    static void repush_retired(void *p)
    {
        auto *list = static_cast<Notify9State *>(p);
        if (!list) return;
        Notify9State *tail = list;
        while (tail->next_retired) tail = tail->next_retired;
        Notify9State *h = __atomic_load_n(&retired_head, __ATOMIC_RELAXED);
        do { tail->next_retired = h; }
        while (!__atomic_compare_exchange_n(&retired_head, &h, list, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
        tt_retire_drain_mark(&g_dshow_render_drain_hook);
    }
    static void drain_retired()
    {
        if (__builtin_expect(!__atomic_load_n(&retired_head, __ATOMIC_ACQUIRE), 1)) return;
        if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
            tt_retire_drain_mark(&g_dshow_render_drain_hook);
            return;
        }
        tt::UnwindUndo repush(nullptr, repush_retired, /*at_end=*/true);
        Notify9State *list = nullptr;
        {
            tt::NoStop ns;
            list = __atomic_exchange_n(&retired_head, (Notify9State *)nullptr, __ATOMIC_ACQ_REL);
            repush.held(list);
        }
        while (list) {
            Notify9State *cur = list;
            {
                tt::NoStop ns;
                list = cur->next_retired;
                cur->next_retired = nullptr;
                repush.held(list);
            }
            delete cur;
        }
        repush.end();
    }
    ~Notify9State()
    {
        pthread_cond_destroy(&cv);
        pthread_mutex_destroy(&mu);
    }
};
struct Notify9Pin {
    Notify9State *st = nullptr;
    VideoRenderer *r = nullptr;
    tt::UnwindUndo undo_;
    static void undo_fn(void *arg)
    {
        auto *s = static_cast<Notify9State *>(arg);
        if (!s) return;
        {
            tt::PlainLock l(s->mu);
            tt_pin_drop(s);
            if (s->active) --s->active;
            pthread_cond_broadcast(&s->cv);
        }
        s->release_deferred();
    }
    __attribute__((always_inline)) explicit Notify9Pin(const DsrRefPtr<Notify9State> &s)
        : st(s.p), undo_(nullptr, undo_fn, true)
    {
        Notify9State::drain_retired();
        if (!st) return;
        tt::SysvScopedLock l(st->mu);
        if (st->r && tt_pin_add(st)) {
            st->addref();
            r = st->r;
            st->active++;
            undo_.held(st);
        }
    }
    ~Notify9Pin()
    {
        if (!r || !st) return;
        {
            tt::NoStop ns;
            {
                tt::SysvScopedLock l(st->mu);
                tt_pin_drop(st);
                if (st->active) --st->active;
                pthread_cond_broadcast(&st->cv);
                undo_.end();
            }
            st->release_deferred();
        }
        Notify9State::drain_retired();
    }
    Notify9Pin(const Notify9Pin &) = delete;
    Notify9Pin &operator=(const Notify9Pin &) = delete;
};
class AllocNotify final : public IVMRSurfaceAllocatorNotify9_ {
public:
    std::atomic<LONG> refs_{ 1 };
    DsrRefPtr<Notify9State> state_;
    explicit AllocNotify(DsrRefPtr<Notify9State> st) : state_(std::move(st)) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override { return (ULONG)refs_.fetch_add(1, std::memory_order_acq_rel) + 1; }
    ULONG WINAPI Release() override
    {
        LONG c = refs_.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (c == 0) delete this;
        return (ULONG)c;
    }
    HRESULT WINAPI AdviseSurfaceAllocator(DWORD_PTR id, IVMRSurfaceAllocator9_ *a) override;
    HRESULT WINAPI SetD3DDevice(IDirect3DDevice9_ *d, HMONITOR m) override;
    HRESULT WINAPI ChangeD3DDevice(IDirect3DDevice9_ *d, HMONITOR m) override;
    HRESULT WINAPI AllocateSurfaceHelper(VMR9AllocationInfo *info, DWORD *n, IDirect3DSurface9_ **s) override;
    HRESULT WINAPI NotifyEvent(LONG code, LONG_PTR p1, LONG_PTR p2) override;
};
class VmrAllocator final : public IMemAllocator_ {
public:
    std::atomic<LONG> refs_{ 1 };
    DsrRefPtr<Notify9State> state_;
    IMemAllocator_ *inner_ = nullptr;
    VmrAllocator(DsrRefPtr<Notify9State> st, IMemAllocator_ *inner) : state_(std::move(st)), inner_(inner) {}
    ~VmrAllocator() { if (inner_) inner_->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
        if (*piid == IID_IUnknown || *piid == IID_IMemAllocator)
            return tt::com_publish(out, static_cast<IMemAllocator_ *>(this), this);
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)refs_.fetch_add(1, std::memory_order_acq_rel) + 1; }
    [[gnu::noinline]] ULONG WINAPI Release() override
    {
        LONG c = refs_.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (c == 0) delete this;
        return (ULONG)c;
    }
    HRESULT WINAPI SetProperties(ALLOCATOR_PROPERTIES *req, ALLOCATOR_PROPERTIES *actual) override;
    HRESULT WINAPI GetProperties(ALLOCATOR_PROPERTIES *props) override { return inner_->GetProperties(props); }
    HRESULT WINAPI Commit() override { return inner_->Commit(); }
    HRESULT WINAPI Decommit() override { return inner_->Decommit(); }
    HRESULT WINAPI GetBuffer(IMediaSample_ **s, REFERENCE_TIME *st, REFERENCE_TIME *en, DWORD fl) override { return inner_->GetBuffer(s, st, en, fl); }
    HRESULT WINAPI ReleaseBuffer(IMediaSample_ *s) override { return inner_->ReleaseBuffer(s); }
};
class AllocNotify7 final : public IVMRSurfaceAllocatorNotify7_ {
public:
    VideoRenderer *r;
    explicit AllocNotify7(VideoRenderer *v) : r(v) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI AdviseSurfaceAllocator(DWORD_PTR id, IVMRSurfaceAllocator7_ *a) override;
    HRESULT WINAPI SetDDrawDevice(tt::IUnknown *d, HMONITOR m) override;
    HRESULT WINAPI ChangeDDrawDevice(tt::IUnknown *d, HMONITOR m) override;
    HRESULT WINAPI RestoreDDrawSurfaces() override;
    HRESULT WINAPI NotifyEvent(LONG code, LONG_PTR p1, LONG_PTR p2) override;
    HRESULT WINAPI SetBorderColor(DWORD c) override;
};
class EvrService final : public IMFGetService_ {
public:
    VideoRenderer *r;
    explicit EvrService(VideoRenderer *v) : r(v) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetService(const GUID &service, const GUID &iid, void **out) override;
};
class EvrDisplay final : public IMFVideoDisplayControl_ {
public:
    VideoRenderer *r;
    explicit EvrDisplay(VideoRenderer *v) : r(v) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetNativeVideoSize(SIZE *video, SIZE *ar) override;
    HRESULT WINAPI GetIdealVideoSize(SIZE *mn, SIZE *mx) override;
    HRESULT WINAPI SetVideoPosition(const MFVideoNormalizedRect_ *src, const RECT *dst) override;
    HRESULT WINAPI GetVideoPosition(MFVideoNormalizedRect_ *src, RECT *dst) override;
    HRESULT WINAPI SetAspectRatioMode(DWORD m) override;
    HRESULT WINAPI GetAspectRatioMode(DWORD *m) override;
    HRESULT WINAPI SetVideoWindow(HWND hwnd) override;
    HRESULT WINAPI GetVideoWindow(HWND *hwnd) override;
    HRESULT WINAPI RepaintVideo() override;
    HRESULT WINAPI GetCurrentImage(BITMAPINFOHEADER_ *bih, BYTE **dib, DWORD *size, LONGLONG *time) override;
    HRESULT WINAPI SetBorderColor(DWORD c) override;
    HRESULT WINAPI GetBorderColor(DWORD *c) override;
    HRESULT WINAPI SetRenderingPrefs(DWORD f) override;
    HRESULT WINAPI GetRenderingPrefs(DWORD *f) override;
    HRESULT WINAPI SetFullscreen(BOOL f) override;
    HRESULT WINAPI GetFullscreen(BOOL *f) override;
};
class EvrConfig final : public IEVRFilterConfig_ {
public:
    VideoRenderer *r;
    explicit EvrConfig(VideoRenderer *v) : r(v) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI SetNumberOfStreams(DWORD n) override;
    HRESULT WINAPI GetNumberOfStreams(DWORD *n) override;
};
class EvrVideoRenderer final : public IMFVideoRenderer_ {
public:
    VideoRenderer *r;
    explicit EvrVideoRenderer(VideoRenderer *v) : r(v) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI InitializeRenderer(tt::IUnknown *mixer, tt::IUnknown *presenter) override;
};
class EvrEventSink final : public IMediaEventSink_ {
public:
    VideoRenderer *r;
    explicit EvrEventSink(VideoRenderer *v) : r(v) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI Notify(LONG code, LONG_PTR p1, LONG_PTR p2) override;
};
class OverlayImpl final : public IOverlay_ {
public:
    VideoRenderer *r;
    explicit OverlayImpl(VideoRenderer *v) : r(v) {}
    bool window_only() const;   /* a VMR-7 answers only GetWindowHandle (Windows 11 26100, sweep265) */
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetPalette(DWORD *n, void **pal) override;
    HRESULT WINAPI SetPalette(DWORD n, void *pal) override;
    HRESULT WINAPI GetDefaultColorKey(void *ck) override;
    HRESULT WINAPI TT_NOSP GetColorKey(void *ck) override;
    HRESULT WINAPI TT_NOSP SetColorKey(void *ck) override;
    HRESULT WINAPI GetWindowHandle(HWND *pHwnd) override;
    HRESULT WINAPI GetClipList(RECT *src, RECT *dst, void **rgn) override;
    HRESULT WINAPI GetVideoPosition(RECT *src, RECT *dst) override;
    HRESULT WINAPI Advise(tt::IUnknown *notify, DWORD interests) override;
    HRESULT WINAPI Unadvise() override;
};

struct COLORKEY_r_ { DWORD KeyType, PaletteIndex, LowColorValue, HighColorValue; };
static_assert(sizeof(COLORKEY_r_) == 16);
struct RGNDATA_1RECT_r_ { DWORD dwSize, iType, nCount, nRgnSize; RECT rcBound, rc; };
static_assert(sizeof(RGNDATA_1RECT_r_) == 48);
struct VMR9ProcAmpControl_r_ { DWORD dwSize, dwFlags; float Brightness, Contrast, Hue, Saturation; };
struct VMR9ProcAmpControlRange_r_ { DWORD dwSize, dwProperty; float MinValue, MaxValue, DefaultValue, StepSize; };
static_assert(sizeof(VMR9ProcAmpControl_r_) == 24 && sizeof(VMR9ProcAmpControlRange_r_) == 24);
struct VMRDeinterlaceCaps_r_ { DWORD dwSize, dwNumPreviousOutputFrames, dwNumForwardRefSamples, dwNumBackwardRefSamples, DeinterlaceTechnology; };
static_assert(sizeof(VMRDeinterlaceCaps_r_) == 20);
struct VMRAlphaBitmap_r_ { DWORD dwFlags; HDC hdc; void *pDDS; RECT rSrc; VMR9NormalizedRect_ rDest; float fAlpha; COLORREF_ clrSrcKey; };
struct VMR9AlphaBitmap_r_ : VMRAlphaBitmap_r_ { DWORD dwFilterMode; };
struct VMRGUID_r_ { GUID *pGUID; GUID GUID_; };
struct VMRMONITORINFO_r_ {
    VMRGUID_r_ guid;
    RECT rcMonitor;
    HMONITOR hMon;
    DWORD dwFlags;
    WCHAR szDevice[32];
    WCHAR szDescription[256];
    alignas(8) int64_t liDriverVersion;
    DWORD dwVendorId, dwDeviceId, dwSubSysId, dwRevision;
};
struct VMR9MonitorInfo_r_ {
    UINT uDevID;
    RECT rcMonitor;
    HMONITOR hMon;
    DWORD dwFlags;
    WCHAR szDevice[32];
    WCHAR szDescription[512];
    alignas(8) int64_t liDriverVersion;
    DWORD dwVendorId, dwDeviceId, dwSubSysId, dwRevision;
};
static_assert(sizeof(VMRAlphaBitmap_r_) == (sizeof(void *) == 8 ? 64 : 52));
static_assert(sizeof(VMR9AlphaBitmap_r_) == (sizeof(void *) == 8 ? 72 : 56));
static_assert(sizeof(VMRGUID_r_) == (sizeof(void *) == 8 ? 24 : 20));
static_assert(sizeof(VMRMONITORINFO_r_) == (sizeof(void *) == 8 ? 656 : 648));
static_assert(sizeof(VMR9MonitorInfo_r_) == (sizeof(void *) == 8 ? 1152 : 1144));

class MixerControl9 final : public IVMRMixerControl9_ {
public:
    VideoRenderer *r;
    explicit MixerControl9(VideoRenderer *v) : r(v) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI SetAlpha(DWORD id, float alpha) override;
    HRESULT WINAPI GetAlpha(DWORD id, float *alpha) override;
    HRESULT WINAPI SetZOrder(DWORD id, DWORD z) override;
    HRESULT WINAPI GetZOrder(DWORD id, DWORD *z) override;
    HRESULT WINAPI SetOutputRect(DWORD id, const VMR9NormalizedRect_ *rc) override;
    HRESULT WINAPI GetOutputRect(DWORD id, VMR9NormalizedRect_ *rc) override;
    HRESULT WINAPI SetBackgroundClr(DWORD clr) override;
    HRESULT WINAPI GetBackgroundClr(DWORD *clr) override;
    HRESULT WINAPI SetMixingPrefs(DWORD prefs) override;
    HRESULT WINAPI GetMixingPrefs(DWORD *prefs) override;
    HRESULT WINAPI SetProcAmpControl(DWORD id, void *ctrl) override;
    HRESULT WINAPI GetProcAmpControl(DWORD id, void *ctrl) override;
    HRESULT WINAPI GetProcAmpControlRange(DWORD id, void *rng) override;
};

class VideoRenderer final : public Renderer {
public:
    Kind kind_;
    DWORD mode_;                  /* VMRMode_*; the Video Renderer is always windowed */
    bool mode_set_ = false;
    DWORD streams_ = 0, prefs_ = 0;
    DWORD mix_prefs_ = 0x1 | 0x4 | 0x10 | 0x1000; /* NoDecimation | ARAdjustXorY | BiLinearFiltering | RenderTargetRGB */
    DWORD mix_bg_ = 0;
    float mix_alpha_[16] = { 1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1 };
    DWORD mix_z_[16] = { 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15 };
    VMR9NormalizedRect_ mix_rc_[16] = {
        {0,0,1,1},{0,0,1,1},{0,0,1,1},{0,0,1,1},{0,0,1,1},{0,0,1,1},{0,0,1,1},{0,0,1,1},
        {0,0,1,1},{0,0,1,1},{0,0,1,1},{0,0,1,1},{0,0,1,1},{0,0,1,1},{0,0,1,1},{0,0,1,1}
    };
    MixerControl9 mix_{ this };
    VideoWindowImpl vw_{ this };
    BasicVideoImpl bv_{ this };
    FilterConfig cfg_{ this };
    WindowlessControl wl_{ this };
    AspectRatioControl ar_{ this };
    DsrRefPtr<Notify9State> notify9_state_;
    AllocNotify7 an7_{ this };
    DWORD req_buffers_ = 1;
    EvrService evs_{ this };
    EvrDisplay evd_{ this };
    EvrConfig evc_{ this };
    EvrVideoRenderer evr_{ this };
    EvrEventSink eve_{ this };
    OverlayImpl ov_{ this };
    struct FrameBuf {
        LONG refs = 1;
        size_t n = 0;
        size_t cap = 0;
        uint8_t *p = nullptr;
        FrameBuf *next_retired = nullptr;
        static inline FrameBuf *retired_head = nullptr;
        static void repush_retired(void *p)
        {
            auto *list = static_cast<FrameBuf *>(p);
            if (!list) return;
            FrameBuf *tail = list;
            while (tail->next_retired) tail = tail->next_retired;
            FrameBuf *h = __atomic_load_n(&retired_head, __ATOMIC_RELAXED);
            do { tail->next_retired = h; }
            while (!__atomic_compare_exchange_n(&retired_head, &h, list, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
            tt_retire_drain_mark(&g_dshow_render_drain_hook);
        }
        static void drain_retired()
        {
            if (__builtin_expect(!__atomic_load_n(&retired_head, __ATOMIC_ACQUIRE), 1)) return;
            if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
                tt_retire_drain_mark(&g_dshow_render_drain_hook);
                return;
            }
            tt::UnwindUndo repush(nullptr, repush_retired, /*at_end=*/true);
            FrameBuf *list = nullptr;
            {
                tt::NoStop ns;
                list = __atomic_exchange_n(&retired_head, (FrameBuf *)nullptr, __ATOMIC_ACQ_REL);
                repush.held(list);
            }
            while (list) {
                FrameBuf *cur = list;
                {
                    tt::NoStop ns;
                    list = cur->next_retired;
                    cur->next_retired = nullptr;
                    repush.held(list);
                }
                free(cur->p);
                delete cur;
            }
            repush.end();
        }
        static FrameBuf *alloc(size_t sz)
        {
            drain_retired();
            if (!sz) return nullptr;
            uint8_t *mem = (uint8_t *)malloc(sz);
            if (!mem) return nullptr;
            auto *b = new (std::nothrow) FrameBuf();
            if (!b) { free(mem); return nullptr; }
            b->p = mem;
            b->n = sz;
            b->cap = sz;
            return b;
        }
        void pin() { __atomic_add_fetch(&refs, 1, __ATOMIC_RELAXED); }
        void unpin() { if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL) == 0) { free(p); delete this; } }
        void unpin_deferred()
        {
            if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL) == 0) {
                FrameBuf *h = __atomic_load_n(&retired_head, __ATOMIC_RELAXED);
                do { next_retired = h; }
                while (!__atomic_compare_exchange_n(&retired_head, &h, this, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
                tt_retire_drain_mark(&g_dshow_render_drain_hook);
            }
        }
    };
    struct FrameRef {
        FrameBuf *b = nullptr;
        FrameRef() = default;
        explicit FrameRef(FrameBuf *x) : b(x) {}
        FrameRef(const FrameRef &o) : b(o.b) { if (b) b->pin(); }
        FrameRef(FrameRef &&o) noexcept : b(o.b) { o.b = nullptr; }
        FrameRef &operator=(const FrameRef &o) { if (this != &o) { if (o.b) o.b->pin(); reset(); b = o.b; } return *this; }
        FrameRef &operator=(FrameRef &&o) noexcept { if (this != &o) { reset(); b = o.b; o.b = nullptr; } return *this; }
        ~FrameRef() { reset(); }
        void reset(FrameBuf *x = nullptr) { if (b) b->unpin(); b = x; }
        void clear() { reset(); }
        void swap(FrameRef &o) noexcept { std::swap(b, o.b); }
        bool empty() const { return !b || !b->n; }
        size_t size() const { return b ? b->n : 0; }
        const uint8_t *data() const { return b ? b->p : nullptr; }
        uint8_t *wdata() const { return b ? b->p : nullptr; }
    };
    struct UnwindFrameRef {
        FrameRef r;
        tt::UnwindUndo u;
        static void drop_fn(void *p)
        {
            if (!p) return;
            static_cast<FrameBuf *>(p)->unpin_deferred();
        }
        __attribute__((always_inline)) UnwindFrameRef() : u(nullptr, drop_fn, true) {}
        __attribute__((always_inline)) void set(FrameBuf *b)
        {
            FrameBuf *old = nullptr;
            {
                tt::NoStop ns;
                old = r.b;
                r.b = b;
                u.held(b);
                if (old) old->unpin_deferred();
            }
            if (old) FrameBuf::drain_retired();
        }
        __attribute__((always_inline)) ~UnwindFrameRef()
        {
            FrameBuf *old = nullptr;
            u.back();
            {
                tt::NoStop ns;
                u.end();
                old = r.b;
                r.b = nullptr;
                if (old) old->unpin_deferred();
            }
            if (old) FrameBuf::drain_retired();
        }
        UnwindFrameRef(const UnwindFrameRef &) = delete;
        UnwindFrameRef &operator=(const UnwindFrameRef &) = delete;
    };
    pthread_mutex_t frame_lock_ = PTHREAD_MUTEX_INITIALIZER;   /* frame and geometry (not the filter lock: painting) */
    FrameRef frame_;  /* the frame shown, top-down 32 bpp */
    BITMAPINFOHEADER_ raw_bih_ = {};
    GUID conn_sub_ = {};   /* connected input subtype, updated under frame_lock_ (lock order: present_lock_ -> frame_lock_) */
    FrameRef raw_frame_;
    GUID raw_sub_ = {};
    size_t raw_stride_ = 0;
    LONG raw_src_h_ = 0;
    bool raw_bottom_up_ = false;
    REFERENCE_TIME frame_start_ = 0, frame_end_ = 0;
    /* the next one, copied before its time and shown at it (bug: copied straight into frame_, so a repaint
     * or GetCurrentImage showed a frame not yet due) */
    FrameRef next_;
    FrameRef next_raw_;
    GUID next_raw_sub_ = {};
    size_t next_raw_stride_ = 0;
    LONG next_raw_src_h_ = 0;
    bool next_raw_bottom_up_ = false;
    REFERENCE_TIME next_start_ = 0, next_end_ = 0;
    bool have_next_ = false;
    FrameRef fill_, fill_raw_;   /* next_ and next_raw_ while prepare() fills them, outside frame_lock_ */
    FrameRef buf_pool_[4];       /* recycled FrameBuf slots touched only on prepare() thread and destructor */
    FrameBuf *acquire_frame_buf(size_t sz)
    {
        if (!sz) return nullptr;
        FrameBuf::drain_retired();
        const size_t max_cap = sz <= (SIZE_MAX - (1u << 20)) / 2u ? sz * 2u + (1u << 20) : SIZE_MAX;
        for (FrameRef &slot : buf_pool_) {
            FrameBuf *b = slot.b;
            if (b && __atomic_load_n(&b->refs, __ATOMIC_ACQUIRE) == 1 && b->cap >= sz && b->cap <= max_cap) {
                b->n = sz;
                b->pin();
                return b;
            }
        }
        FrameBuf *nb = FrameBuf::alloc(sz);
        if (!nb) return nullptr;
        for (FrameRef &slot : buf_pool_) {
            if (!slot.b || __atomic_load_n(&slot.b->refs, __ATOMIC_ACQUIRE) == 1) {
                nb->pin();
                slot.reset(nb);
                break;
            }
        }
        return nb;
    }
    bool acquire_fill_buf(size_t sz)
    {
        if (!sz) { fill_.clear(); return true; }
        const size_t max_cap = sz <= (SIZE_MAX - (1u << 20)) / 2u ? sz * 2u + (1u << 20) : SIZE_MAX;
        if (fill_.b && __atomic_load_n(&fill_.b->refs, __ATOMIC_ACQUIRE) == 1 &&
            fill_.b->cap >= sz && fill_.b->cap <= max_cap) {
            fill_.b->n = sz;
            return true;
        }
        FrameBuf *nb = acquire_frame_buf(sz);
        if (!nb) { fill_.clear(); return false; }
        fill_.reset(nb);
        return true;
    }
    LONG w_ = 0, h_ = 0, arx_ = 0, ary_ = 0;
    RECT src_ = {}, dst_ = {};
    MFVideoNormalizedRect_ norm_src_ = { 0.0f, 0.0f, 1.0f, 1.0f };
    bool norm_src_set_ = false;
    bool src_default_ = true, dst_default_ = true;
    void apply_norm_src_locked()
    {
        if (!norm_src_set_ || w_ <= 0 || h_ <= 0) return;
        LONG l = (LONG)(norm_src_.left * (float)w_);
        LONG t = (LONG)(norm_src_.top * (float)h_);
        LONG ri = (LONG)(norm_src_.right * (float)w_);
        LONG bo = (LONG)(norm_src_.bottom * (float)h_);
        if (ri <= l && l < w_) ri = l + 1;
        if (bo <= t && t < h_) bo = t + 1;
        src_ = { l, t, ri, bo };
        src_default_ = false;
    }
    DWORD ar_mode_ = 0, border_ = 0, color_key_ = 0;
    /* windowed */
    HWND hwnd_ = nullptr, drain_ = nullptr, owner_ = nullptr;
    DWORD wtid_ = 0;
    VrwState *wstate_ = nullptr;
    pthread_mutex_t wlock_ = PTHREAD_MUTEX_INITIALIZER;   /* window lifecycle */
    LONG autoshow_ = -1, palette_ = 0, cursor_hidden_ = 0;
    /* windowless */
    HWND clip_ = nullptr;
    /* renderless */
    struct ApBox {
        LONG refs = 1;
        tt::IUnknown *p;
        explicit ApBox(tt::IUnknown *u) : p(u) {}
        void pin() { __atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
        void unpin() { if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL) == 0) { tt::IUnknown *u = p; delete this; tt::com_release_safe(u); } }
        static ApBox *adopt(tt::IUnknown *owned) { auto *b = owned ? new (std::nothrow) ApBox(owned) : nullptr; if (!b && owned) tt::com_release_safe(owned); return b; }
    };
    struct Surfaces9Box {
        std::atomic<LONG> refs{ 1 };
        std::vector<IDirect3DSurface9_ *> v;
        static void destroy(void *p)
        {
            auto *self = static_cast<Surfaces9Box *>(p);
            if (!self || tt_unwind_ending) return;
            if (!self->v.empty()) {
                tt::UnwindUndo rearm(self, destroy);
                while (!self->v.empty()) {
                    auto *s = self->v.back();
                    self->v.pop_back();
                    tt::com_release_safe(s);
                }
                rearm.end();
            }
            delete self;
        }
    };
    struct Surfaces7Box {
        std::atomic<LONG> refs{ 1 };
        std::vector<IDirectDrawSurface7_r_ *> v; /* [0] unowned (AllocateSurface does not AddRef), [1..] AddRef'd via GetAttachedSurface */
        static void destroy(void *p)
        {
            auto *self = static_cast<Surfaces7Box *>(p);
            if (!self || tt_unwind_ending) return;
            if (self->v.size() > 1) {
                tt::UnwindUndo rearm(self, destroy);
                while (self->v.size() > 1) {
                    auto *s = self->v.back();
                    self->v.pop_back();
                    tt::com_release_safe(s);
                }
                rearm.end();
            }
            delete self;
        }
    };
    ApBox *alloc9_box_ = nullptr;
    ApBox *presenter_box_ = nullptr;
    DWORD_PTR alloc_id_ = 0;
    ApBox *dev_box_ = nullptr;
    ApBox *alloc7_box_ = nullptr;
    ApBox *pres7_box_ = nullptr;
    tt::IUnknown *ddraw7_ = nullptr;
    DWORD_PTR alloc7_id_ = 0;
    DsrRefPtr<Surfaces7Box> surfaces7_;
    DWORD present7_idx_ = 0;
    bool presenting7_ = false;
    bool ap7_allocated_ = false;
    DsrRefPtr<Surfaces9Box> surfaces9_; /* acquired via GetSurface during init_device, released before TerminateDevice */
    DWORD surfaces_ = 0, next_surface_ = 0;
    IDirect3DSurface9_ *staging_ = nullptr;
    bool presenting_ = false;
    bool ap_connected_ = false;   /* the allocator-presenter's device is set up for the connection */
    bool alloc9_terminated_ = false;
    /* renderless: the allocator-presenter, device and surfaces against the game's thread changing them
     * (bug: ChangeD3DDevice after a device reset freed the staging surface under the streaming thread).
     * Non-recursive (never held across allocator/presenter callbacks); taken after lock_,
     * before frame_lock_, never lock_ inside it: SetD3DDevice and ChangeD3DDevice take only this lock
     * (bug: they took lock_ inside it when the SDK allocator calls ChangeD3DDevice from PresentImage on
     * a lost device, and deadlocked against Run: lock_ -> started()). All the renderless state is
     * under it alone */
    pthread_mutex_t present_lock_;
    struct PersistStreamTearOff final : IPersistStream_ {
        VideoRenderer *owner_;
        explicit PersistStreamTearOff(VideoRenderer *o) : owner_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return owner_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return owner_->AddRef(); }
        ULONG WINAPI Release() override { return owner_->Release(); }
        HRESULT WINAPI GetClassID(GUID *clsid) override
        {
            return (clsid && tt_mem_writable(clsid, sizeof(GUID)) && tt_probe_poke_copy(clsid, &owner_->clsid_, sizeof(GUID))) ? S_OK : E_POINTER;
        }
        HRESULT WINAPI IsDirty() override { return S_FALSE; }
        HRESULT WINAPI Load(void *pStm) override { return pStm ? S_OK : E_INVALIDARG; }
        HRESULT WINAPI Save(void *pStm, BOOL) override { return pStm ? S_OK : E_INVALIDARG; }
        HRESULT WINAPI TT_NOSP GetSizeMax(ULONGLONG *pcbSize) override
        {
            ULONGLONG zero = 0;
            return (pcbSize && tt_mem_writable(pcbSize, sizeof(ULONGLONG)) && tt_probe_poke_copy(pcbSize, &zero, sizeof(zero))) ? S_OK : E_POINTER;
        }
    };
    PersistStreamTearOff ps_{ this };
    struct DDrawVideoStub final : IDirectDrawVideo_r_ {
        VideoRenderer *r_; explicit DDrawVideoStub(VideoRenderer *r) : r_(r) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return r_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return r_->AddRef(); }
        ULONG WINAPI Release() override { return r_->Release(); }
        HRESULT WINAPI GetSwitches(DWORD *sw) override;
        HRESULT WINAPI SetSwitches(DWORD sw) override;
        HRESULT WINAPI GetCaps(void *caps) override;
        HRESULT WINAPI GetEmulatedCaps(void *caps) override;
        HRESULT WINAPI GetSurfaceDesc(void *sd) override;
        HRESULT WINAPI GetFourCCCodes(DWORD *cnt, DWORD *codes) override;
        HRESULT WINAPI SetDirectDraw(void *dd) override;
        HRESULT WINAPI GetDirectDraw(void **dd) override;
        HRESULT WINAPI GetSurfaceType(DWORD *st) override;
        HRESULT WINAPI SetDefault() override;
        HRESULT WINAPI UseScanLine(LONG v) override;
        HRESULT WINAPI CanUseScanLine(LONG *v) override;
        HRESULT WINAPI UseOverlayStretch(LONG v) override;
        HRESULT WINAPI CanUseOverlayStretch(LONG *v) override;
        HRESULT WINAPI UseWhenFullScreen(LONG v) override;
        HRESULT WINAPI WillUseFullScreen(LONG *v) override;
    } ddv_{ this };
    struct QualPropStub final : IQualProp_r_ {
        VideoRenderer *r_; explicit QualPropStub(VideoRenderer *r) : r_(r) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return r_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return r_->AddRef(); }
        ULONG WINAPI Release() override { return r_->Release(); }
        HRESULT WINAPI get_FramesDroppedInRenderer(int *v) override;
        HRESULT WINAPI get_FramesDrawn(int *v) override;
        HRESULT WINAPI get_AvgFrameRate(int *v) override;
        HRESULT WINAPI get_Jitter(int *v) override;
        HRESULT WINAPI get_AvgSyncOffset(int *v) override;
        HRESULT WINAPI get_DevSyncOffset(int *v) override;
    } qp_{ this };
    struct KsPropStub final : IKsPropertySet_r_ {
        tt::IUnknown *o_; explicit KsPropStub(tt::IUnknown *o) : o_(o) {}
        DS_DELEGATE_UNKNOWN(o_)
        HRESULT WINAPI Set(const GUID &set, DWORD, void *, DWORD, void *, DWORD) override
        {
            if (!tt_mem_readable(&set, sizeof(GUID))) return E_POINTER;
            return (HRESULT)0x80070492u /* E_PROP_SET_UNSUPPORTED */;
        }
        HRESULT WINAPI Get(const GUID &set, DWORD, void *, DWORD, void *, DWORD, DWORD *ret) override
        {
            if (!tt_mem_readable(&set, sizeof(GUID))) return E_POINTER;
            if (ret && !tt::com_poke_u32_ms((uint32_t *)ret, 0u)) return E_POINTER;
            return (HRESULT)0x80070492u;
        }
        HRESULT WINAPI QuerySupported(const GUID &set, DWORD, DWORD *sup) override
        {
            if (!tt_mem_readable(&set, sizeof(GUID))) return E_POINTER;
            if (!tt::com_poke_u32_ms((uint32_t *)sup, 0u)) return E_POINTER;
            return (HRESULT)0x80070492u;
        }
    } ks_{ static_cast<IBaseFilter_ *>(this) };
    struct PinConnStub final : IPinConnection_r_ {
        VideoRenderer *r_; explicit PinConnStub(VideoRenderer *r) : r_(r) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return r_->in_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return r_->AddRef(); }
        ULONG WINAPI Release() override { return r_->Release(); }
        HRESULT WINAPI DynamicQueryAccept(const AM_MEDIA_TYPE *mt) override;
        HRESULT WINAPI NotifyEndOfStream(HANDLE ev) override;
        HRESULT WINAPI IsEndPin() override { return S_OK; }
        HRESULT WINAPI DynamicDisconnect() override;
    } pin_conn_{ this };
    struct CoppStub final : IAMCertifiedOutputProtection_r_ {
        tt::IUnknown *o_; explicit CoppStub(tt::IUnknown *o) : o_(o) {}
        DS_DELEGATE_UNKNOWN(o_)
        HRESULT WINAPI KeyExchange(GUID *rnd, BYTE **cert, DWORD *len) override
        {
            if (!rnd || !cert || !len || !tt_mem_writable(rnd, sizeof(*rnd)) ||
                !tt_mem_writable(cert, sizeof(*cert)) || !tt_mem_writable(len, sizeof(*len)))
                return E_POINTER;
            if (!tt::com_clear(cert) || !tt::com_poke_u32_ms((uint32_t *)len, 0u)) return E_POINTER;
            return (HRESULT)0x80040273u; /* VFW_E_DDRAW_CAPS_NOT_SUITABLE: no COPP hardware session */
        }
        HRESULT WINAPI SessionSequenceStart(void *sig) override
        {
            if (!sig || !tt_mem_readable(sig, sizeof(DWORD))) return E_POINTER;
            return (HRESULT)0x8000FFFFu; /* E_UNEXPECTED: KeyExchange not established */
        }
        HRESULT WINAPI ProtectionCommand(const void *cmd) override
        {
            if (!cmd || !tt_mem_readable(cmd, sizeof(DWORD))) return E_POINTER;
            return (HRESULT)0x8000FFFFu;
        }
        HRESULT WINAPI ProtectionStatus(const void *in, void *out) override
        {
            if (!in || !out || !tt_mem_readable(in, sizeof(DWORD)) || !tt_mem_writable(out, sizeof(DWORD))) return E_POINTER;
            return (HRESULT)0x8000FFFFu;
        }
    } copp_{ static_cast<IBaseFilter_ *>(this) };
    struct VmrDeintStub final : IVMRDeinterlaceControl_r_ {
        VideoRenderer *r_; explicit VmrDeintStub(VideoRenderer *r) : r_(r) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return r_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return r_->AddRef(); }
        ULONG WINAPI Release() override { return r_->Release(); }
        HRESULT WINAPI GetNumberOfDeinterlaceModes(void *desc, DWORD *num, GUID *modes) override;
        HRESULT WINAPI GetDeinterlaceModeCaps(GUID *mode, void *desc, void *caps) override;
        HRESULT WINAPI GetDeinterlaceMode(DWORD stream, GUID *mode) override;
        HRESULT WINAPI SetDeinterlaceMode(DWORD stream, GUID *mode) override;
        HRESULT WINAPI GetDeinterlacePrefs(DWORD *prefs) override;
        HRESULT WINAPI SetDeinterlacePrefs(DWORD prefs) override;
        HRESULT WINAPI GetActualDeinterlaceMode(DWORD stream, GUID *mode) override;
    } deint_{ this };
    struct VmrBmpStub final : IVMRMixerBitmap_r_ {
        VideoRenderer *r_; explicit VmrBmpStub(VideoRenderer *r) : r_(r) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return r_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return r_->AddRef(); }
        ULONG WINAPI Release() override { return r_->Release(); }
        HRESULT WINAPI SetAlphaBitmap(const void *bmp) override;
        HRESULT WINAPI UpdateAlphaBitmapParameters(const void *bmp) override;
        HRESULT WINAPI GetAlphaBitmapParameters(void *bmp) override;
    } bmp_{ this };
    struct VmrMon7Stub final : IVMRMonitorConfig7_r_ {
        VideoRenderer *r_; explicit VmrMon7Stub(VideoRenderer *r) : r_(r) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return r_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return r_->AddRef(); }
        ULONG WINAPI Release() override { return r_->Release(); }
        HRESULT WINAPI SetMonitor(const void *g) override;
        HRESULT WINAPI GetMonitor(void *g) override;
        HRESULT WINAPI SetDefaultMonitor(const void *g) override;
        HRESULT WINAPI GetDefaultMonitor(void *g) override;
        HRESULT WINAPI GetAvailableMonitors(void *info, DWORD max_n, DWORD *out_n) override;
    } mon7_{ this };
    struct VmrMon9Stub final : IVMRMonitorConfig9_r_ {
        VideoRenderer *r_; explicit VmrMon9Stub(VideoRenderer *r) : r_(r) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return r_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return r_->AddRef(); }
        ULONG WINAPI Release() override { return r_->Release(); }
        HRESULT WINAPI SetMonitor(UINT dev) override;
        HRESULT WINAPI GetMonitor(UINT *dev) override;
        HRESULT WINAPI SetDefaultMonitor(UINT dev) override;
        HRESULT WINAPI GetDefaultMonitor(UINT *dev) override;
        HRESULT WINAPI GetAvailableMonitors(void *info, DWORD max_n, DWORD *out_n) override;
    } mon9_{ this };
    struct VidAccelStub final : IAMVideoAccelerator_r_ {
        VideoRenderer *r_; explicit VidAccelStub(VideoRenderer *r) : r_(r) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return r_->in_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return r_->AddRef(); }
        ULONG WINAPI Release() override { return r_->Release(); }
        HRESULT WINAPI GetVideoAcceleratorGUIDs(DWORD *cnt, GUID *) override
        {
            if (!tt::com_poke_u32_ms((uint32_t *)cnt, 0u)) return E_POINTER;
            return r_->connected_() ? S_OK : VFW_E_NOT_CONNECTED;
        }
        HRESULT WINAPI GetUncompFormatsSupported(const GUID *g, DWORD *cnt, void *) override
        {
            if (!g || !cnt || !tt_mem_readable(g, sizeof(GUID)) || !tt::com_poke_u32_ms((uint32_t *)cnt, 0u)) return E_POINTER;
            return r_->connected_() ? E_INVALIDARG : VFW_E_NOT_CONNECTED;
        }
        HRESULT WINAPI GetInternalMemInfo(const GUID *g, const void *fmt, void *info) override
        {
            if (!g || !fmt || !info || !tt_mem_readable(g, sizeof(GUID)) ||
                !tt_mem_readable(fmt, sizeof(DWORD)) || !tt_mem_writable(info, sizeof(DWORD)))
                return E_POINTER;
            return r_->connected_() ? E_INVALIDARG : VFW_E_NOT_CONNECTED;
        }
        HRESULT WINAPI GetCompBufferInfo(const GUID *g, const void *fmt, DWORD *cnt, void *) override
        {
            if (!g || !fmt || !cnt || !tt_mem_readable(g, sizeof(GUID)) ||
                !tt_mem_readable(fmt, sizeof(DWORD)) || !tt::com_poke_u32_ms((uint32_t *)cnt, 0u))
                return E_POINTER;
            return r_->connected_() ? E_INVALIDARG : VFW_E_NOT_CONNECTED;
        }
        HRESULT WINAPI GetInternalCompBufferInfo(DWORD *cnt, void *) override
        {
            if (!tt::com_poke_u32_ms((uint32_t *)cnt, 0u)) return E_POINTER;
            return r_->connected_() ? S_OK : VFW_E_NOT_CONNECTED;
        }
        HRESULT WINAPI BeginFrame(const void *info) override
        {
            if (!info || !tt_mem_readable(info, sizeof(DWORD))) return E_POINTER;
            return r_->connected_() ? VFW_E_WRONG_STATE : VFW_E_NOT_CONNECTED;
        }
        HRESULT WINAPI EndFrame(const void *info) override
        {
            if (!info || !tt_mem_readable(info, sizeof(DWORD))) return E_POINTER;
            return r_->connected_() ? VFW_E_WRONG_STATE : VFW_E_NOT_CONNECTED;
        }
        HRESULT WINAPI GetBuffer(DWORD, DWORD, BOOL, void **buf, LONG *stride) override
        {
            if (!buf || !stride || !tt_mem_writable(buf, sizeof(*buf)) || !tt_mem_writable(stride, sizeof(*stride))) return E_POINTER;
            if (!tt::com_clear(buf) || !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(stride), 0u)) return E_POINTER;
            return r_->connected_() ? VFW_E_WRONG_STATE : VFW_E_NOT_CONNECTED;
        }
        HRESULT WINAPI ReleaseBuffer(DWORD, DWORD) override { return r_->connected_() ? VFW_E_WRONG_STATE : VFW_E_NOT_CONNECTED; }
        HRESULT WINAPI Execute(DWORD, void *, DWORD, void *, DWORD, DWORD, const void *) override { return r_->connected_() ? VFW_E_WRONG_STATE : VFW_E_NOT_CONNECTED; }
        HRESULT WINAPI QueryRenderStatus(DWORD, DWORD, DWORD) override { return r_->connected_() ? VFW_E_WRONG_STATE : VFW_E_NOT_CONNECTED; }
        HRESULT WINAPI DisplayFrame(DWORD, IMediaSample_ *s) override
        {
            if (!s || !tt_probe_com_iface(s)) return E_POINTER;
            return r_->connected_() ? VFW_E_WRONG_STATE : VFW_E_NOT_CONNECTED;
        }
    } va_{ this };
    DWORD evr_prefs_ = 0;
    BOOL evr_fullscreen_ = FALSE;
    /* COM state for VMR/Overlay/DDrawVideo/QualProp/PinConnection */
    ApBox *img_compositor_ = nullptr;
    ApBox *overlay_notify_ = nullptr;
    DWORD overlay_interests_ = 0;
    COLORKEY_r_ overlay_ck_{ 2 /* CK_RGB */, 0, 0x00FF00FFu, 0x00FF00FFu };
    bool overlay_ck_set_ = false;
    std::vector<DWORD> overlay_pal_;
    VMR9ProcAmpControl_r_ procamp_[16]{};
    DWORD ddv_switches_ = 0xFFu;
    LONG ddv_scanline_ = -1, ddv_stretch_ = -1, ddv_fs_ = 0;
    ApBox *ddv_ddraw_ = nullptr;
    HANDLE eos_notify_event_ = nullptr;
    int frames_drawn_ = 0, frames_dropped_ = 0;
    REFERENCE_TIME first_frame_ts_ = 0, last_frame_ts_ = 0;
    DWORD deint_prefs_ = 1u /* DeinterlacePref_NextBest */;
    GUID deint_mode_[16]{};
    VMR9AlphaBitmap_r_ alpha_bmp_{};
    bool alpha_bmp_set_ = false;
    UINT mon9_dev_ = 0, mon9_def_ = 0;
    GUID mon7_guid_ = GUID_NULL_, mon7_def_guid_ = GUID_NULL_;
    bool mon7_has_guid_ = false, mon7_has_def_ = false;
    bool warned_mt_ = false;
    /* the user closed the window (WM_CLOSE, EC_USERABORT): Receive fails with E_UNEXPECTED until the next start
     * (Win11). Atomic: set on the window's thread, which must not wait for lock_ (a Pause holding it shows the window) */
    std::atomic<bool> aborted_{ false };

    VideoRenderer(const GUID &clsid, Kind k)
        : Renderer(clsid, k == KIND_VR ? DSW("Input") : k == KIND_EVR ? DSW("EVR Input0") : DSW("VMR Input0"),
                   k == KIND_VR ? DSW("In") : nullptr),
          kind_(k), mode_(VMRMode_Windowed)
    {
        pthread_mutex_init(&present_lock_, nullptr);
        for (int i = 0; i < 16; ++i) {
            procamp_[i] = { sizeof(VMR9ProcAmpControl_r_), 0xFu, 0.0f, 1.0f, 0.0f, 1.0f };
        }
        notify9_state_.reset(new (std::nothrow) Notify9State());
        if (notify9_state_) notify9_state_->r = this;
        if (kind_ == KIND_VR || kind_ == KIND_VMR7 || kind_ == KIND_VMR9) create_window();
    }
    static void destroy_unwind(void *p)
    {
        auto *self = static_cast<VideoRenderer *>(p);
        if (!self || tt_unwind_ending) return;
        self->drain_com_refs(true);
        delete self;
    }
    void drain_com_refs(bool from_unwind)
    {
        if (tt_unwind_ending) return;
        if (!from_unwind) {
            {
                tt::UnwindUndo rearm(this, destroy_unwind, false, true);
                free_surfaces7();
                rearm.end();
            }
            ApBox *term_alloc = nullptr;
            DWORD_PTR term_id = 0;
            {
                tt::SysvScopedLock p(present_lock_);
                if (alloc9_box_ && !alloc9_terminated_) {
                    term_alloc = alloc9_box_; term_alloc->pin(); term_id = alloc_id_;
                    alloc9_terminated_ = true;
                }
                surfaces_ = 0;
                ap_connected_ = false;
            }
            if (term_alloc) {
                tt::UnwindUndo rearm(this, destroy_unwind, false, true);
                tt::UnwindUndo term_u(term_alloc, [](void *x) {
                    if (!tt_unwind_ending) static_cast<ApBox *>(x)->unpin();
                });
                auto *a9 = static_cast<IVMRSurfaceAllocator9_ *>(term_alloc->p);
                if (tt_probe_com_slots(a9, { 4 })) { tt::AppCall app; a9->TerminateDevice(term_id); }
                term_u.end();
                term_alloc->unpin();
                rearm.end();
            }
        }
        tt::UnwindUndo rearm(this, destroy_unwind, false, true);
        if (surfaces9_.p) {
            DsrRefPtr<Surfaces9Box> s9;
            s9.swap(surfaces9_);
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            s9.reset();
        }
        if (surfaces7_.p) {
            DsrRefPtr<Surfaces7Box> s7;
            s7.swap(surfaces7_);
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            s7.reset();
        }
        auto drop_com = [](auto *&ptr) {
            if (auto *q = ptr) {
                ptr = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt::com_release_safe(q);
            }
        };
        auto drop_box = [](ApBox *&ptr) {
            if (ApBox *q = ptr) {
                ptr = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                q->unpin();
            }
        };
        drop_com(staging_);
        drop_box(presenter_box_);
        drop_box(alloc9_box_);
        drop_box(dev_box_);
        drop_box(pres7_box_);
        drop_box(alloc7_box_);
        drop_com(ddraw7_);
        drop_box(img_compositor_);
        drop_box(overlay_notify_);
        drop_box(ddv_ddraw_);
        rearm.end();
    }
    [[gnu::noinline]] void destroy() override
    {
        if (notify9_state_) {
            tt_undo_left();
            tt::SysvScopedLock l(notify9_state_->mu);
            notify9_state_->r = nullptr;
            uint32_t own = tt_pin_count(notify9_state_.p);
            while (notify9_state_->active > own && !tt_process_only_exiter())
                tt::cond_wait_answering(&notify9_state_->cv, &notify9_state_->mu);   /* NotifyEvent calls the graph's sink */
        }
        destroy_window();
        Renderer::destroy();
        drain_com_refs(false);
    }
    ~VideoRenderer()
    {
        destroy_window();
        pthread_mutex_destroy(&present_lock_);
        pthread_mutex_destroy(&frame_lock_);
        pthread_mutex_destroy(&wlock_);
    }
    bool windowed() const { return kind_ != KIND_EVR && mode_ == VMRMode_Windowed; }
    bool track_current_position() const override { return kind_ == KIND_VR; }
    HRESULT eos_receive_hr() const override { return E_UNEXPECTED; }
    /* Win11: the Video Renderer fails a stopped or flushing Receive with E_FAIL, the VMRs a stopped one with
     * VFW_E_WRONG_STATE and a flushing one with S_FALSE */
    HRESULT stopped_receive_hr() const override { return kind_ == KIND_VMR7 || kind_ == KIND_VMR9 ? VFW_E_WRONG_STATE : E_FAIL; }
    HRESULT flushing_receive_hr() const override { return kind_ == KIND_VR ? E_FAIL : S_FALSE; }
    HRESULT query_extra(const GUID &iid, void **out) override
    {
        void *p = nullptr;
        if (iid == IID_IAMFilterMiscFlags && kind_ == KIND_VR) { (void)tt::com_clear(out); return E_NOINTERFACE; }
        if (iid == IID_IVideoWindow && windowed()) p = static_cast<IVideoWindow_ *>(&vw_);
        else if ((iid == IID_IBasicVideo || iid == IID_IBasicVideo2) &&
                 (kind_ == KIND_VR || ((kind_ == KIND_VMR7 || kind_ == KIND_VMR9) && mode_ == VMRMode_Windowed)))
            p = static_cast<IBasicVideo_ *>(&bv_);
        else if ((iid == IID_IVMRFilterConfig9 && kind_ == KIND_VMR9) || (iid == IID_IVMRFilterConfig && kind_ == KIND_VMR7)) p = static_cast<IVMRFilterConfig9_ *>(&cfg_);
        else if (((iid == IID_IVMRWindowlessControl9 && kind_ == KIND_VMR9) || (iid == IID_IVMRWindowlessControl && kind_ == KIND_VMR7)) && mode_ == VMRMode_Windowless)
            p = static_cast<IVMRWindowlessControl_ *>(&wl_);
        else if ((iid == IID_IVMRAspectRatioControl9_ && kind_ == KIND_VMR9) || (iid == IID_IVMRAspectRatioControl_ && kind_ == KIND_VMR7))
            p = static_cast<IVMRAspectRatioControl_ *>(&ar_);
        else if (iid == IID_IVMRSurfaceAllocatorNotify9 && kind_ == KIND_VMR9 && mode_ == VMRMode_Renderless) {
            if (outer() && !tt::com_outer_slot_ok(outer(), 1)) { (void)tt::com_clear(out); return E_FAIL; }
            auto *n = new (std::nothrow) AllocNotify(notify9_state_);
            if (!n) { (void)tt::com_clear(out); return E_OUTOFMEMORY; }
            return tt::com_publish_owned(out, static_cast<IVMRSurfaceAllocatorNotify9_ *>(n), n);
        }
        else if (iid == IID_IVMRSurfaceAllocatorNotify_ && kind_ == KIND_VMR7 && mode_ == VMRMode_Renderless) p = static_cast<IVMRSurfaceAllocatorNotify7_ *>(&an7_);
        else if (((iid == IID_IVMRMixerControl9_ && kind_ == KIND_VMR9) || (iid == IID_IVMRMixerControl_ && kind_ == KIND_VMR7)) && streams_ > 0) p = static_cast<IVMRMixerControl9_ *>(&mix_);
        else if (iid == IID_IDirectDrawVideo_ && kind_ == KIND_VR) p = static_cast<IDirectDrawVideo_r_ *>(&ddv_);
        else if (iid == IID_IKsPropertySet_R && (kind_ == KIND_VR || kind_ == KIND_VMR7 || kind_ == KIND_VMR9)) p = static_cast<IKsPropertySet_r_ *>(&ks_);
        else if (iid == IID_IQualProp_ && (kind_ == KIND_VR || kind_ == KIND_VMR7 || kind_ == KIND_VMR9)) p = static_cast<IQualProp_r_ *>(&qp_);
        else if (iid == IID_IAMCertifiedOutputProtection_ && (kind_ == KIND_VMR7 || kind_ == KIND_VMR9)) p = static_cast<IAMCertifiedOutputProtection_r_ *>(&copp_);
        else if ((iid == IID_IVMRDeinterlaceControl_ && kind_ == KIND_VMR7) || (iid == IID_IVMRDeinterlaceControl9_ && kind_ == KIND_VMR9)) p = static_cast<IVMRDeinterlaceControl_r_ *>(&deint_);
        else if ((iid == IID_IVMRMixerBitmap_ && kind_ == KIND_VMR7) || (iid == IID_IVMRMixerBitmap9_ && kind_ == KIND_VMR9)) p = static_cast<IVMRMixerBitmap_r_ *>(&bmp_);
        else if (iid == IID_IVMRMonitorConfig_ && kind_ == KIND_VMR7 && mode_ != VMRMode_Renderless) p = static_cast<IVMRMonitorConfig7_r_ *>(&mon7_);
        else if (iid == IID_IVMRMonitorConfig9_ && kind_ == KIND_VMR9 && mode_ != VMRMode_Renderless) p = static_cast<IVMRMonitorConfig9_r_ *>(&mon9_);
        else if (iid == IID_IMFGetService && kind_ == KIND_EVR) p = static_cast<IMFGetService_ *>(&evs_);
        else if (iid == IID_IEVRFilterConfig && kind_ == KIND_EVR) p = static_cast<IEVRFilterConfig_ *>(&evc_);
        else if (iid == IID_IMFVideoRenderer && kind_ == KIND_EVR) p = static_cast<IMFVideoRenderer_ *>(&evr_);
        else if (iid == IID_IMediaEventSink && kind_ == KIND_EVR) p = static_cast<IMediaEventSink_ *>(&eve_);
        else if (kind_ != KIND_VR) {
            static const GUID kIID_IPersistStream = { 0x00000109, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
            if (iid == kIID_IPersistStream) p = static_cast<PersistStreamTearOff *>(&ps_);
        }
        if (!p) return Renderer::query_extra(iid, out);
        return tt::com_publish(out, p, this);
    }
    HRESULT pin_query_extra(const GUID &iid, void **out) override
    {
        if (iid == IID_IOverlay_ && (kind_ == KIND_VR || kind_ == KIND_VMR7 || kind_ == KIND_VMR9))
            return tt::com_publish(out, static_cast<IOverlay_ *>(&ov_), this);
        if (iid == IID_IPinConnection_ && kind_ == KIND_VR)
            return tt::com_publish(out, static_cast<IPinConnection_r_ *>(&pin_conn_), this);
        if (iid == IID_IAMVideoAccelerator_ && (kind_ == KIND_VMR7 || kind_ == KIND_VMR9))
            return tt::com_publish(out, static_cast<IAMVideoAccelerator_r_ *>(&va_), this);
        if (!tt::com_clear(out)) return E_POINTER;
        return E_NOINTERFACE;
    }

    HRESULT create_allocator(IMemAllocator_ **out) override
    {
        if (kind_ != KIND_VMR7 && kind_ != KIND_VMR9) return Renderer::create_allocator(out);
        IMemAllocator_ *inner = nullptr;
        HRESULT hr = create_mem_allocator(&inner);
        if (hr < 0 || !inner) return hr < 0 ? hr : E_OUTOFMEMORY;
        auto *va = new (std::nothrow) VmrAllocator(notify9_state_, inner);
        if (!va) { inner->Release(); return E_OUTOFMEMORY; }
        *out = va;
        return S_OK;
    }
    HRESULT notify_allocator(IMemAllocator_ *alloc, BOOL readonly) override
    {
        if (kind_ != KIND_VMR7 && kind_ != KIND_VMR9) return Renderer::notify_allocator(alloc, readonly);
        if (!alloc) return E_FAIL;
        {
            tt::UnwindLock l(lock_);
            if (alloc != in_->alloc_) return E_FAIL;
        }
        return S_OK;
    }

    /* ---- types ---- */
    static bool dims_fit(LONG w, LONG h, size_t bpp)
    {
        if (w <= 0 || h <= 0) return false;
        size_t row = 0, total = 0;
        if (!tt::checked_mul((size_t)(uint32_t)w, bpp, &row) || !tt::checked_add(row, (size_t)3u, &row)) return false;
        row &= ~(size_t)3u;
        return tt::checked_mul(row, (size_t)(uint32_t)h, &total);
    }
    HRESULT accept(const AM_MEDIA_TYPE *mt) override
    {
        if (!(mt->majortype == MEDIATYPE_Video)) return S_FALSE;
        if (!(mt->formattype == FORMAT_VideoInfo) && !(kind_ != KIND_VR && mt->formattype == FORMAT_VideoInfo2)) return S_FALSE;
        const BITMAPINFOHEADER_ *b = mt_bih(mt);
        if (!b) return S_FALSE;
        if (kind_ == KIND_VMR7) {
            if (mt->subtype == MEDIASUBTYPE_RGB8) return S_FALSE;
            bool known_rgb = (mt->subtype == MEDIASUBTYPE_RGB32 || mt->subtype == MEDIASUBTYPE_ARGB32 ||
                              mt->subtype == MEDIASUBTYPE_RGB24 || mt->subtype == MEDIASUBTYPE_RGB565 ||
                              mt->subtype == MEDIASUBTYPE_RGB555);
            bool known_yuv = (mt->subtype == MEDIASUBTYPE_UYVY_r) ||
                             (mode_ == VMRMode_Renderless && mt->subtype == MEDIASUBTYPE_YUY2);
            if (b->biCompression == 0 /* BI_RGB */ || b->biCompression == 3 /* BI_BITFIELDS */) {
                if (b->biBitCount == 0 && b->biWidth >= 0 && b->biHeight != INT32_MIN) return S_OK;
                if (b->biWidth <= 0 || !b->biHeight || b->biHeight == INT32_MIN) return S_FALSE;
                LONG ah = b->biHeight < 0 ? -b->biHeight : b->biHeight;
                if (!dims_fit(b->biWidth, ah, 4)) return S_FALSE;
                if (b->biBitCount == 32 || b->biBitCount == 24) return S_OK;
                if (known_rgb && (b->biBitCount == 16 || b->biBitCount == 15)) return S_OK;
                return S_FALSE;
            }
            if (!known_yuv) return S_FALSE;
            if (b->biWidth <= 0 || !b->biHeight || b->biHeight == INT32_MIN) return S_FALSE;
            LONG ah = b->biHeight < 0 ? -b->biHeight : b->biHeight;
            if (!dims_fit(b->biWidth, ah, 2)) return S_FALSE;
            return b->biBitCount == 16 ? S_OK : S_FALSE;
        }
        if (kind_ == KIND_VMR9) {
            bool ok_sub = (mt->subtype == MEDIASUBTYPE_RGB32) || (mt->subtype == MEDIASUBTYPE_ARGB32) ||
                          (mt->subtype == MEDIASUBTYPE_RGB24) || (mt->subtype == MEDIASUBTYPE_RGB565) ||
                          (mt->subtype == MEDIASUBTYPE_RGB555);
            bool ok_rl = (mode_ == VMRMode_Renderless) && (
                          (mt->subtype == MEDIASUBTYPE_ARGB1555_r) || (mt->subtype == MEDIASUBTYPE_ARGB4444_r) ||
                          (mt->subtype == MEDIASUBTYPE_NV12) || (mt->subtype == MEDIASUBTYPE_UYVY_r) ||
                          (mt->subtype == MEDIASUBTYPE_YUY2) || (mt->subtype == MEDIASUBTYPE_YV12));
            if (!ok_sub && !ok_rl) return S_FALSE;
            if (b->biBitCount == 0 && b->biWidth >= 0 && b->biHeight != INT32_MIN) return S_OK;
            if (b->biWidth <= 0 || !b->biHeight || b->biHeight == INT32_MIN) return S_FALSE;
            LONG ah = b->biHeight < 0 ? -b->biHeight : b->biHeight;
            if (!dims_fit(b->biWidth, ah, (ok_rl && b->biBitCount == 12) ? 2 : 4)) return S_FALSE;
            if (b->biBitCount != 32 && b->biBitCount != 24 && b->biBitCount != 16 && b->biBitCount != 15 && !(ok_rl && b->biBitCount == 12)) return S_FALSE;
            return S_OK;
        }
        bool ok_sub = (mt->subtype == MEDIASUBTYPE_RGB32) || (mt->subtype == MEDIASUBTYPE_ARGB32) ||
                      (mt->subtype == MEDIASUBTYPE_RGB24) || (mt->subtype == MEDIASUBTYPE_RGB565) ||
                      (mt->subtype == MEDIASUBTYPE_RGB555) || (mt->subtype == MEDIASUBTYPE_RGB8) ||
                      (mt->subtype == MEDIASUBTYPE_UYVY_r);
        if (!ok_sub) return S_FALSE;
        if (b->biBitCount == 0 && b->biWidth >= 0 && b->biHeight != INT32_MIN) return S_OK;
        if (b->biWidth <= 0 || !b->biHeight || b->biHeight == INT32_MIN) return S_FALSE;
        LONG ah = b->biHeight < 0 ? -b->biHeight : b->biHeight;
        if (!dims_fit(b->biWidth, ah, 4)) return S_FALSE;
        if (b->biBitCount != 32 && b->biBitCount != 24 && b->biBitCount != 16 && b->biBitCount != 15 && b->biBitCount != 8) return S_FALSE;
        return S_OK;
    }
    HRESULT connected(const AM_MEDIA_TYPE *mt) override
    {
        const BITMAPINFOHEADER_ *b = mt_bih(mt);
        if (!b || b->biWidth <= 0 || !b->biHeight || b->biHeight == INT32_MIN) return VFW_E_TYPE_NOT_ACCEPTED;
        {
            tt::SysvScopedLock l(frame_lock_);
            w_ = b->biWidth; h_ = b->biHeight < 0 ? -b->biHeight : b->biHeight;
            arx_ = w_; ary_ = h_;
            if (mt->formattype == FORMAT_VideoInfo2) {
                const VIDEOINFOHEADER2_ *v2 = (const VIDEOINFOHEADER2_ *)mt->pbFormat;
                if (v2->dwPictAspectRatioX && v2->dwPictAspectRatioY) { arx_ = (LONG)v2->dwPictAspectRatioX; ary_ = (LONG)v2->dwPictAspectRatioY; }
            } else if (mt->formattype == FORMAT_VideoInfo && mt->cbFormat >= sizeof(VIDEOINFOHEADER_) && mt->pbFormat) {
                const VIDEOINFOHEADER_ *v1 = (const VIDEOINFOHEADER_ *)mt->pbFormat;
                LONG tw = v1->rcTarget.right - v1->rcTarget.left;
                LONG th = v1->rcTarget.bottom - v1->rcTarget.top;
                if (tw > 0 && th > 0) { arx_ = tw; ary_ = th; }
            }
            if (norm_src_set_) {
                apply_norm_src_locked();
            } else {
                src_ = { 0, 0, w_, h_ };
                src_default_ = true;
            }
            if (windowed()) dst_default_ = true;   /* Win11: a new connection fits the window's client area again */
            raw_bih_ = *b;
            raw_bih_.biSize = sizeof(BITMAPINFOHEADER_);
            conn_sub_ = mt->subtype;
            frame_.clear();
            raw_frame_.clear();
            next_raw_.clear();
            raw_sub_ = {}; next_raw_sub_ = {};
            raw_stride_ = 0; next_raw_stride_ = 0;
            raw_src_h_ = 0; next_raw_src_h_ = 0;
            raw_bottom_up_ = false; next_raw_bottom_up_ = false;
        }
        if (windowed()) {
            RecursiveUnwindUnlock unl;
            unl.unlock(&lock_);
            if (!hwnd_) create_window();
            bool have_hwnd = hwnd_ != nullptr;
            if (have_hwnd) size_window();
            unl.relock();
            if (!have_hwnd) return E_FAIL;
        }
        return S_OK;
    }
    void free_surfaces7()
    {
        tt::CallRefs refs;
        DsrRefPtr<Surfaces7Box> old_s7;
        ApBox *a7_box = nullptr;
        DWORD_PTR id7 = 0;
        {
            tt::SysvScopedLock p(present_lock_);
            old_s7.swap(surfaces7_);
            present7_idx_ = 0;
            if (ap7_allocated_ && alloc7_box_) {
                a7_box = alloc7_box_;
                a7_box->pin();
                id7 = alloc7_id_;
                ap7_allocated_ = false;
            }
        }
        if (a7_box) refs.hold(a7_box, [](void *x) { static_cast<ApBox *>(x)->unpin(); });
        old_s7.reset();
        if (a7_box) {
            auto *a7 = static_cast<IVMRSurfaceAllocator7_ *>(a7_box->p);
            if (tt_probe_com_slots(a7, { 4 })) { tt::AppCall app; a7->FreeSurface(id7); }
        }
    }
    void disconnected() override
    {
        {
            tt::SysvScopedLock l(frame_lock_);
            conn_sub_ = {};
            frame_.clear();
            raw_frame_.clear();
            next_raw_.clear();
            raw_sub_ = {}; next_raw_sub_ = {};
            raw_stride_ = 0; next_raw_stride_ = 0;
            raw_src_h_ = 0; next_raw_src_h_ = 0;
            raw_bottom_up_ = false; next_raw_bottom_up_ = false;
            have_next_ = false;
        }
        RecursiveUnwindUnlock unl;
        unl.unlock(&lock_);
        free_surfaces7();
        {
            tt::CallRefs refs;
            IDirect3DSurface9_ *old_staging = nullptr;
            ApBox *term_alloc = nullptr;
            DWORD_PTR term_id = 0;
            DsrRefPtr<Surfaces9Box> old_surfs9;
            {
                tt::SysvScopedLock p(present_lock_);
                ap_connected_ = false;
                old_surfs9.swap(surfaces9_);
                if (alloc9_box_ && surfaces_) { term_alloc = alloc9_box_; term_alloc->pin(); term_id = alloc_id_; surfaces_ = 0; alloc9_terminated_ = true; }
                old_staging = staging_; staging_ = nullptr;
            }
            if (old_staging) refs.hold(old_staging, [](void *x) { tt::com_release_safe(static_cast<IDirect3DSurface9_ *>(x)); });
            if (term_alloc) refs.hold(term_alloc, [](void *x) { static_cast<ApBox *>(x)->unpin(); });
            old_surfs9.reset();
            if (term_alloc) {
                auto *a9 = static_cast<IVMRSurfaceAllocator9_ *>(term_alloc->p);
                if (tt_probe_com_slots(a9, { 4 })) { tt::AppCall app; a9->TerminateDevice(term_id); }
            }
        }
        unl.relock();
    }

    /* ---- frames ---- */
    /* The program's sample is read and called with the next frame's buffers taken out, not under frame_lock_:
     * a bad sample then raises in the program (bug: it ended the process). */
    void take_next_locked() { fill_.swap(next_); fill_raw_.swap(next_raw_); have_next_ = false; }
    void give_next(const SampleSnap &snap, LONG w, LONG h)
    {
        tt::SysvScopedLock l(frame_lock_);
        if (w_ != w || h_ != h) return;   /* connected again meanwhile */
        fill_.swap(next_);
        fill_raw_.swap(next_raw_);
        next_start_ = snap.timed ? snap.st : 0;
        next_end_ = snap.timed ? snap.en : 0;
        next_time_valid_ = snap.timed;
        have_next_ = true;
    }
    void prepare(const SampleSnap &snap) override
    {
        if (!snap.have_ptr || !snap.ptr) return;
        BYTE *p = snap.ptr;
        const BITMAPINFOHEADER_ *b = mt_bih(&in_->mt_);
        if (!b || b->biWidth <= 0 || !b->biHeight || b->biHeight == INT32_MIN) return;
        LONG rows = b->biHeight < 0 ? -b->biHeight : b->biHeight;
        const GUID &sub = in_->mt_.subtype;
        bool is_nv12 = (sub == MEDIASUBTYPE_NV12);
        bool is_yv12 = (sub == MEDIASUBTYPE_YV12);
        bool is_yuy2 = (sub == MEDIASUBTYPE_YUY2);
        bool is_uyvy = (sub == MEDIASUBTYPE_UYVY_r);
        if (mode_ == VMRMode_Renderless && (kind_ == KIND_VMR7 || kind_ == KIND_VMR9) &&
            (b->biBitCount == 0 || b->biBitCount == 12 || is_uyvy || is_yuy2 || is_nv12 || is_yv12)) {
            size_t src_stride = 0, total = 0;
            bool size_ok = false;
            size_t bw = (size_t)(uint32_t)b->biWidth, rh = (size_t)(uint32_t)rows;
            if (is_nv12) {
                src_stride = bw;
                size_t uv_h = rh / 2u + (rh & 1u), tot_h = 0;
                size_ok = tt::checked_add(rh, uv_h, &tot_h) && tt::checked_mul(src_stride, tot_h, &total);
            } else if (is_yv12) {
                src_stride = bw;
                size_t uv_stride = bw / 2u + (bw & 1u), uv_h = rh / 2u + (rh & 1u);
                size_t y_bytes = 0, uv_bytes = 0, uv2 = 0;
                size_ok = tt::checked_mul(src_stride, rh, &y_bytes) &&
                          tt::checked_mul(uv_stride, uv_h, &uv_bytes) &&
                          tt::checked_mul(uv_bytes, (size_t)2u, &uv2) &&
                          tt::checked_add(y_bytes, uv2, &total);
            } else if (is_yuy2 || is_uyvy) {
                size_t row = 0;
                if (tt::checked_mul(bw, (size_t)2u, &row) && tt::checked_add(row, (size_t)3u, &row)) {
                    src_stride = row & ~(size_t)3u;
                    size_ok = tt::checked_mul(src_stride, rh, &total);
                }
            }
            LONG actual = snap.actual;
            LONG fw, fh;
            { tt::SysvScopedLock l(frame_lock_); fw = w_; fh = h_; take_next_locked(); }
            fill_.clear();
            if (size_ok && total > 0 && actual >= 0 && (size_t)(uint32_t)actual >= total) {
                FrameBuf *rb = acquire_frame_buf(total);
                if (rb) {
                    tt::UnwindUndo rb_undo(rb, [](void *x) { static_cast<FrameBuf *>(x)->unpin(); }, false);
                    tt_guest_read(rb->p, p, total);
                    rb_undo.end();
                    fill_raw_.reset(rb);
                    next_raw_sub_ = sub;
                    next_raw_stride_ = src_stride;
                    next_raw_src_h_ = rows;
                    next_raw_bottom_up_ = false;
                } else {
                    fill_raw_.clear();
                    next_raw_sub_ = {};
                    next_raw_stride_ = 0;
                    next_raw_src_h_ = 0;
                    next_raw_bottom_up_ = false;
                }
            } else {
                fill_raw_.clear();
                next_raw_sub_ = {};
                next_raw_stride_ = 0;
                next_raw_src_h_ = 0;
                next_raw_bottom_up_ = false;
            }
            give_next(snap, fw, fh);
            return;
        }
        DWORD bpp = b->biBitCount == 8 ? 1 : (b->biBitCount == 16 || b->biBitCount == 15) ? 2 : b->biBitCount == 24 ? 3 : b->biBitCount == 32 ? 4 : 0;
        if (!bpp) return;
        size_t stride = 0, total = 0;
        if (!tt::checked_mul((size_t)(uint32_t)b->biWidth, (size_t)bpp, &stride) ||
            !tt::checked_add(stride, (size_t)3u, &stride)) return;
        stride &= ~(size_t)3u;
        if (!tt::checked_mul(stride, (size_t)(uint32_t)rows, &total)) return;
        LONG actual = snap.actual;
        if (actual < 0 || (size_t)(uint32_t)actual < total) return;
        if (kind_ == KIND_VR && !tt_vm_buf_readable(p, total)) return;   /* Receive takes it, nothing is drawn (Win11 26100) */
        LONG fw, fh;
        size_t dst_bytes = 0;
        {
            tt::SysvScopedLock l(frame_lock_);
            fw = w_; fh = h_;
            if (rows < fh || fw <= 0 || fh <= 0 || fw > b->biWidth) return;
            size_t px = 0;
            if (!tt::checked_mul((size_t)(uint32_t)fw, (size_t)(uint32_t)fh, &px) ||
                !tt::checked_mul(px, (size_t)4u, &dst_bytes)) return;
            take_next_locked();
        }
        /* Fast path: top-down 32bpp on VideoRenderer needs no raw copy or flip — read directly into pooled fill_. */
        if (kind_ == KIND_VR && bpp == 4 && b->biHeight < 0 && fw == b->biWidth && fh == rows && stride == (size_t)(uint32_t)fw * 4u) {
            if (!acquire_fill_buf(dst_bytes)) return;
            tt_guest_read(fill_.wdata(), p, dst_bytes);
            fill_raw_.clear();
            give_next(snap, fw, fh);
            return;
        }
        FrameBuf *src_b = acquire_frame_buf(total);
        if (!src_b) return;
        {
            tt::UnwindUndo sb_undo(src_b, [](void *x) { static_cast<FrameBuf *>(x)->unpin(); }, false);
            tt_guest_read(src_b->p, p, total);
            sb_undo.end();
        }
        if (!acquire_fill_buf(dst_bytes)) { src_b->unpin(); return; }
        const BYTE *sp = src_b->p;
        size_t wu = (size_t)(uint32_t)fw;
        for (LONG y = 0; y < fh; y++) {
            const BYTE *row = (!is_uyvy && b->biHeight > 0) ? sp + stride * (size_t)(rows - 1 - y) : sp + stride * (size_t)y;
            BYTE *dst = fill_.wdata() + (size_t)y * wu * 4u;
            if (bpp == 4) {
                memcpy(dst, row, wu * 4u);
            } else if (bpp == 3) {
                for (size_t x = 0; x < wu; x++) {
                    dst[x * 4u + 0] = row[x * 3u + 0];
                    dst[x * 4u + 1] = row[x * 3u + 1];
                    dst[x * 4u + 2] = row[x * 3u + 2];
                    dst[x * 4u + 3] = 0xff;
                }
            } else if (bpp == 2 && is_uyvy) {
                auto clamp8 = [](int v) -> BYTE { return (BYTE)(v < 0 ? 0 : (v > 255 ? 255 : v)); };
                for (size_t x = 0; x + 1 < wu; x += 2) {
                    int u = (int)row[x * 2u + 0] - 128;
                    int y0 = (int)row[x * 2u + 1] - 16;
                    int v = (int)row[x * 2u + 2] - 128;
                    int y1 = (int)row[x * 2u + 3] - 16;
                    int c0 = 298 * y0, c1 = 298 * y1;
                    dst[x * 4u + 0] = clamp8((c0 + 516 * u + 128) >> 8);
                    dst[x * 4u + 1] = clamp8((c0 - 100 * u - 208 * v + 128) >> 8);
                    dst[x * 4u + 2] = clamp8((c0 + 409 * v + 128) >> 8);
                    dst[x * 4u + 3] = 0xff;
                    dst[(x + 1) * 4u + 0] = clamp8((c1 + 516 * u + 128) >> 8);
                    dst[(x + 1) * 4u + 1] = clamp8((c1 - 100 * u - 208 * v + 128) >> 8);
                    dst[(x + 1) * 4u + 2] = clamp8((c1 + 409 * v + 128) >> 8);
                    dst[(x + 1) * 4u + 3] = 0xff;
                }
            } else if (bpp == 2) {
                bool is565 = (sub == MEDIASUBTYPE_RGB565);
                bool is1555 = (sub == MEDIASUBTYPE_ARGB1555_r);
                bool is4444 = (sub == MEDIASUBTYPE_ARGB4444_r);
                for (size_t x = 0; x < wu; x++) {
                    uint16_t v = (uint16_t)(row[x * 2u] | (row[x * 2u + 1] << 8));
                    if (is565) {
                        dst[x * 4u + 0] = (BYTE)((v & 0x1f) << 3);
                        dst[x * 4u + 1] = (BYTE)(((v >> 5) & 0x3f) << 2);
                        dst[x * 4u + 2] = (BYTE)(((v >> 11) & 0x1f) << 3);
                        dst[x * 4u + 3] = 0xff;
                    } else if (is4444) {
                        dst[x * 4u + 0] = (BYTE)((v & 0x0f) * 17u);
                        dst[x * 4u + 1] = (BYTE)(((v >> 4) & 0x0f) * 17u);
                        dst[x * 4u + 2] = (BYTE)(((v >> 8) & 0x0f) * 17u);
                        dst[x * 4u + 3] = (BYTE)(((v >> 12) & 0x0f) * 17u);
                    } else {
                        dst[x * 4u + 0] = (BYTE)((v & 0x1f) << 3);
                        dst[x * 4u + 1] = (BYTE)(((v >> 5) & 0x1f) << 3);
                        dst[x * 4u + 2] = (BYTE)(((v >> 10) & 0x1f) << 3);
                        dst[x * 4u + 3] = is1555 ? ((v & 0x8000u) ? 0xff : 0x00) : 0xff;
                    }
                }
            } else {
                for (size_t x = 0; x < wu; x++) {
                    BYTE v = row[x];
                    dst[x * 4u + 0] = v; dst[x * 4u + 1] = v; dst[x * 4u + 2] = v; dst[x * 4u + 3] = 0xff;
                }
            }
        }
        if (kind_ == KIND_VR && bpp == 4 && fw == b->biWidth && fh == rows) {
            fill_raw_.clear();   /* GetCurrentImage takes frame_ */
            src_b->unpin();
        } else if (kind_ == KIND_VR || ((kind_ == KIND_VMR9 || kind_ == KIND_VMR7) && mode_ == VMRMode_Renderless)) {
            fill_raw_.reset(src_b);
            next_raw_sub_ = sub;
            next_raw_stride_ = stride;
            next_raw_src_h_ = rows;
            next_raw_bottom_up_ = (!is_uyvy && b->biHeight > 0);
        } else {
            src_b->unpin();
        }
        give_next(snap, fw, fh);
    }
    bool next_time_valid_ = false, frame_time_valid_ = false;
    void show_preroll(IMediaSample_ *) override { output(false); }
    void render(const SampleSnap &) override
    {
        {
            tt::SysvScopedLock l(frame_lock_);
            ++frames_drawn_;
            REFERENCE_TIME ts = now_100ns();
            if (!first_frame_ts_) first_frame_ts_ = ts;
            last_frame_ts_ = ts;
        }
        output(false);
    }
    HRESULT on_stop() override
    {
        {
            tt::SysvScopedLock l(frame_lock_);
            frames_drawn_ = 0;
            frames_dropped_ = 0;
            first_frame_ts_ = 0;
            last_frame_ts_ = 0;
        }
        return Renderer::on_stop();
    }
    HRESULT end_of_stream(InputPin *pin) override
    {
        HRESULT hr = Renderer::end_of_stream(pin);
        HANDLE ev = nullptr;
        {
            tt::UnwindLock l(lock_);
            ev = eos_notify_event_;
            eos_notify_event_ = nullptr;
        }
        if (ev && w32.SetEvent) w32.SetEvent(ev);
        return hr;
    }
    bool drop_late() override { return true; }
    void output(bool is_repaint = true)
    {
        bool had_new = false;
        {
            tt::SysvScopedLock l(frame_lock_);
            if (have_next_) {
                if (!next_.empty()) frame_.swap(next_);
                else if (!next_raw_.empty()) frame_.clear();
                raw_frame_.swap(next_raw_);
                raw_sub_ = next_raw_sub_;
                raw_stride_ = next_raw_stride_;
                raw_src_h_ = next_raw_src_h_;
                raw_bottom_up_ = next_raw_bottom_up_;
                frame_start_ = next_start_; frame_end_ = next_end_;
                frame_time_valid_ = next_time_valid_;
                have_next_ = false;
                had_new = true;
            }
        }
        if (kind_ == KIND_VMR9 && mode_ == VMRMode_Renderless) { if (had_new || is_repaint) present(); return; }
        if (kind_ == KIND_VMR7 && mode_ == VMRMode_Renderless) { if (had_new || is_repaint) present7(); return; }
        HWND h = windowed() ? hwnd_ : ds::locked_copy(lock_, clip_);
        if (!h) return;
        HDC dc = w32.GetDC(h);
        if (!dc) return;
        paint(h, dc);
        w32.ReleaseDC(h, dc);
    }
    /* the destination rectangle in the target window's client area */
    RECT dest(HWND h)
    {
        RECT rc = dst_;
        if (windowed() && dst_default_) w32.GetClientRect(h, &rc);
        return rc;
    }
    void paint(HWND h, HDC dc)
    {
        tt::SysvScopedLock l(frame_lock_);
        RECT rc = dest(h);
        int dw = rc.right - rc.left, dh = rc.bottom - rc.top;
        if (dw <= 0 || dh <= 0) return;
        if (frame_.empty()) { fill(dc, rc.left, rc.top, dw, dh); return; }
        int sx = src_.left, sy = src_.top, sw = src_.right - src_.left, sh = src_.bottom - src_.top;
        if (sw <= 0 || sh <= 0) return;
        int x = rc.left, y = rc.top, ww = dw, hh = dh;
        if (ar_mode_ == 1 /* letterbox */) {
            double pa = (double)arx_ / ary_ * ((double)sw / w_) / ((double)sh / h_), da = (double)dw / dh;
            if (pa > da) { hh = (int)(dw / pa + 0.5); y += (dh - hh) / 2; }
            else { ww = (int)(dh * pa + 0.5); x += (dw - ww) / 2; }
            fill(dc, rc.left, rc.top, dw, y - rc.top);
            fill(dc, rc.left, y + hh, dw, rc.bottom - y - hh);
            fill(dc, rc.left, y, x - rc.left, hh);
            fill(dc, x + ww, y, rc.right - x - ww, hh);
        }
        BITMAPINFO_ bi = {};
        bi.h.biSize = sizeof bi.h; bi.h.biWidth = w_; bi.h.biHeight = -h_; bi.h.biPlanes = 1; bi.h.biBitCount = 32;
        /* as Microsoft's base classes: the DC's own mode ANDs the lines it leaves out (a darker picture, 5 times the work) */
        int old_mode = w32.SetStretchBltMode(dc, 3 /* COLORONCOLOR */);
        w32.StretchDIBits(dc, x, y, ww, hh, sx, sy, sw, sh, frame_.data(), &bi, 0 /* DIB_RGB_COLORS */, 0x00CC0020 /* SRCCOPY */);
        w32.SetStretchBltMode(dc, old_mode);
    }
    void fill(HDC dc, int x, int y, int w, int h)
    {
        if (w <= 0 || h <= 0) return;
        void *br = w32.CreateSolidBrush(border_);
        void *old = w32.SelectObject(dc, br);
        w32.PatBlt(dc, x, y, w, h, 0x00F00021 /* PATCOPY */);
        w32.SelectObject(dc, old);
        w32.DeleteObject(br);
    }
    /* a packed DIB of the current frame (BITMAPINFOHEADER + bottom-up 32 bpp) */
    size_t dib_size() { return sizeof(BITMAPINFOHEADER_) + (size_t)w_ * h_ * 4; }
    bool make_dib(BYTE *out)
    {
        if (w_ <= 0 || h_ <= 0 || (uint64_t)w_ * (uint64_t)h_ > (SIZE_MAX - sizeof(BITMAPINFOHEADER_)) / 4ull) return false;
        size_t px = (size_t)w_ * (size_t)h_ * 4;
        if (frame_.size() < px) return false;
        BITMAPINFOHEADER_ bih = {};
        bih.biSize = sizeof bih; bih.biWidth = w_; bih.biHeight = h_; bih.biPlanes = 1; bih.biBitCount = 32;
        bih.biSizeImage = (DWORD)px;
        memcpy(out, &bih, sizeof bih);
        for (LONG y = 0; y < h_; y++) memcpy(out + sizeof bih + (size_t)y * w_ * 4, frame_.data() + (size_t)(h_ - 1 - y) * w_ * 4, (size_t)w_ * 4);
        return true;
    }

    /* ---- the renderer's window (on shared quartz UI thread for CLSID_FilterGraph, calling thread otherwise) ---- */
    void create_window()
    {
        static bool quartz_loaded;
        if (!__atomic_load_n(&quartz_loaded, __ATOMIC_ACQUIRE)) {
            if (tt_load_library("quartz.dll", nullptr))
                __atomic_store_n(&quartz_loaded, true, __ATOMIC_RELEASE);
        }
        {
            tt::SysvScopedLock l(wlock_);
            if (hwnd_) return;
        }
        VrwState *st = new (std::nothrow) VrwState();
        if (!st) return;
        st->r = this;
        if (dshow_in_threaded_graph()) {
            HWND ui = ensure_quartz_ui_thread();
            if (ui) {
                st->addref();   /* HWND reference, released on WM_NCDESTROY (or on failed create) */
                HWND created = (HWND)w32.SendMessageW(ui, WM_DSHOW_CREATE_, 0, (LPARAM)st);
                if (!created) {
                    st->release();
                } else {
                    bool adopted = false;
                    {
                        tt::SysvScopedLock l(wlock_);
                        if (!hwnd_) {
                            hwnd_ = created;
                            wtid_ = __atomic_load_n(&g_quartz_ui_tid, __ATOMIC_ACQUIRE);
                            wstate_ = st;
                            adopted = true;
                        }
                    }
                    if (adopted) return;
                    {
                        tt::SysvScopedLock l(st->mu);
                        st->r = nullptr;
                    }
                    w32.SendMessageW(created, WM_DSHOW_DESTROY_, 0, 0);
                    st->release();
                    return;
                }
            }
        }
        pthread_once(&class_once, register_class);
        st->addref();   /* HWND reference, released on WM_NCDESTROY (or on failed create) */
        HWND created = w32.CreateWindowExW(0, DSW("VideoRenderer"), DSW("ActiveMovie Window"),
                                           WS_OVERLAPPEDWINDOW_ | WS_CLIPCHILDREN_ | WS_CLIPSIBLINGS_,
                                           (int)0x80000000, (int)0x80000000, 320, 240, nullptr, nullptr, nullptr, st);
        if (!created) {
            st->release();   /* HWND ref */
            st->release();   /* owner ref */
            return;
        }
        bool adopted = false;
        {
            tt::SysvScopedLock l(wlock_);
            if (!hwnd_) {
                hwnd_ = created;
                wtid_ = w32.GetCurrentThreadId();
                wstate_ = st;
                adopted = true;
            }
        }
        if (!adopted) {
            {
                tt::SysvScopedLock l(st->mu);
                st->r = nullptr;
            }
            w32.DestroyWindow(created);
            st->release();
        }
    }
    [[gnu::noinline]] void destroy_window()
    {
        HWND h = nullptr;
        DWORD tid = 0;
        VrwState *st = nullptr;
        {
            tt::SysvScopedLock l(wlock_);
            h = hwnd_;
            tid = wtid_;
            st = wstate_;
            hwnd_ = nullptr;
            wtid_ = 0;
            wstate_ = nullptr;
        }
        DWORD self_tid = w32.GetCurrentThreadId();
        if (st) {
            tt_undo_left();
            tt::SysvScopedLock l(st->mu);
            st->r = nullptr;
            uint32_t own = tt_pin_count(st);
            while (st->active > own && !tt_process_only_exiter())
                tt::cond_wait_answering(&st->cv, &st->mu);
        }
        if (h) {
            if (tid && self_tid != tid) {
                DWORD ui_tid = __atomic_load_n(&g_quartz_ui_tid, __ATOMIC_ACQUIRE);
                if (ui_tid && tid == ui_tid)
                    w32.SendMessageW(h, WM_DSHOW_DESTROY_, 0, 0);
                else
                    w32.PostMessageW(h, WM_DSHOW_DESTROY_, 0, 0);
            } else {
                w32.ShowWindow(h, 0);
                LONG style = (LONG)w32.GetWindowLongPtrW(h, GWL_STYLE_);
                if (style & WS_CHILD_) w32.SetWindowLongPtrW(h, GWL_STYLE_, (LONG_PTR)(ULONG)(style & ~WS_CHILD_));
                if (w32.GetParent(h)) w32.SetParent(h, nullptr);
                w32.DestroyWindow(h);
            }
        }
        if (st) st->release();
    }
    void size_window()
    {
        /* the client area at the video size */
        RECT wr, cr;
        w32.GetWindowRect(hwnd_, &wr);
        w32.GetClientRect(hwnd_, &cr);
        int fw = (wr.right - wr.left) - (cr.right - cr.left), fh = (wr.bottom - wr.top) - (cr.bottom - cr.top);
        w32.SetWindowPos(hwnd_, nullptr, 0, 0, w_ + fw, h_ + fh, SWP_NOMOVE_ | SWP_NOZORDER_ | SWP_NOACTIVATE_);
    }
    HRESULT receive(InputPin *pin, IMediaSample_ *s) override
    {
        if (aborted_.load(std::memory_order_relaxed)) {
            tt::UnwindLock l(lock_);
            if (state_ != State_Stopped && !flushing_) {
                ready_ = true;
                cond_broadcast();
                return E_UNEXPECTED;
            }
        }
        return Renderer::receive(pin, s);
    }
    HRESULT on_pause() override
    {
        if (state_ == State_Stopped) aborted_.store(false, std::memory_order_relaxed);
        HWND show_h = (state_ == State_Stopped && windowed() && hwnd_ && autoshow_ && in_->connected()) ? hwnd_ : nullptr;
        if (show_h) {
            RecursiveUnwindUnlock unl;
            unl.unlock(&lock_);
            if (!w32.IsWindowVisible(show_h)) w32.ShowWindow(show_h, 1 /* SW_SHOWNORMAL */);
            unl.relock();
            if (state_ != State_Stopped) return S_OK;
        }
        return Renderer::on_pause();
    }
    void started() override
    {
        HWND show_h = (windowed() && hwnd_ && autoshow_ && in_->connected()) ? hwnd_ : nullptr;
        ApBox *pres = nullptr;
        DWORD_PTR id = 0;
        ApBox *p7 = nullptr;
        DWORD_PTR id7 = 0;
        {
            tt::SysvScopedLock p(present_lock_);
            if (presenter_box_ && !presenting_) { pres = presenter_box_; pres->pin(); id = alloc_id_; presenting_ = true; }
            if (pres7_box_ && !presenting7_) { p7 = pres7_box_; p7->pin(); id7 = alloc7_id_; presenting7_ = true; }
        }
        if (show_h || pres || p7) {
            RecursiveUnwindUnlock unl;
            unl.unlock(&lock_);
            {
                tt::CallRefs refs;
                if (pres) refs.hold(pres, [](void *x) { static_cast<ApBox *>(x)->unpin(); });
                if (p7) refs.hold(p7, [](void *x) { static_cast<ApBox *>(x)->unpin(); });
                if (show_h && !w32.IsWindowVisible(show_h)) w32.ShowWindow(show_h, 1 /* SW_SHOWNORMAL */);
                if (pres) {
                    auto *p9 = static_cast<IVMRImagePresenter9_ *>(pres->p);
                    if (tt_probe_com_slots(p9, { 3 })) { tt::AppCall app; p9->StartPresenting(id); }
                }
                if (p7) {
                    auto *pr7 = static_cast<IVMRImagePresenter7_ *>(p7->p);
                    if (tt_probe_com_slots(pr7, { 3 })) { tt::AppCall app; pr7->StartPresenting(id7); }
                }
            }
            unl.relock();
        }
    }
    void stopped() override
    {
        ApBox *pres = nullptr;
        DWORD_PTR id = 0;
        ApBox *p7 = nullptr;
        DWORD_PTR id7 = 0;
        {
            tt::SysvScopedLock p(present_lock_);
            if (presenter_box_ && presenting_) { pres = presenter_box_; pres->pin(); id = alloc_id_; presenting_ = false; }
            if (pres7_box_ && presenting7_) { p7 = pres7_box_; p7->pin(); id7 = alloc7_id_; presenting7_ = false; }
        }
        {
            tt::SysvScopedLock l(frame_lock_);
            /* Win11: the VMRs keep the last frame (GetCurrentImage, repaints) after a stop, the Video Renderer drops it */
            if (kind_ != KIND_VMR7 && kind_ != KIND_VMR9) {
                frame_.clear();
                raw_frame_.clear();
            }
            next_raw_.clear();
            have_next_ = false;
        }
        if (pres || p7) {
            RecursiveUnwindUnlock unl;
            unl.unlock(&lock_);
            {
                tt::CallRefs refs;
                if (pres) refs.hold(pres, [](void *x) { static_cast<ApBox *>(x)->unpin(); });
                if (p7) refs.hold(p7, [](void *x) { static_cast<ApBox *>(x)->unpin(); });
                if (pres) {
                    auto *p9 = static_cast<IVMRImagePresenter9_ *>(pres->p);
                    if (tt_probe_com_slots(p9, { 4 })) { tt::AppCall app; p9->StopPresenting(id); }
                }
                if (p7) {
                    auto *pr7 = static_cast<IVMRImagePresenter7_ *>(p7->p);
                    if (tt_probe_com_slots(pr7, { 4 })) { tt::AppCall app; pr7->StopPresenting(id7); }
                }
            }
            unl.relock();
        }
    }

    /* ---- renderless (VMR-9 and VMR-7 allocator-presenter) ---- */
    HRESULT init_surfaces7(DWORD req_bufs)
    {
        if (!req_bufs) req_bufs = 1;
        tt::CallRefs refs;
        ApBox *a7_box = nullptr;
        bool need_pres = false;
        DWORD_PTR id = 0;
        BITMAPINFOHEADER_ bih{};
        VMRALLOCATIONINFO7_ info{};
        {
            tt::SysvScopedLock p(present_lock_);
            if (!alloc7_box_) return VFW_E_VMR_NO_AP_SUPPLIED;
            a7_box = alloc7_box_;
            a7_box->pin();
            need_pres = (pres7_box_ == nullptr);
            id = alloc7_id_;
            tt::SysvScopedLock l(frame_lock_);
            bih = raw_bih_;
            info.dwFlags = 0x10u /* AMAP_DIRECTED_FLIP */ | 0x04u /* AMAP_ALLOW_SYSMEM */;
            info.lpHdr = &bih;
            info.lpPixFmt = nullptr;
            info.szAspectRatio = { arx_, ary_ };
            info.dwMinBuffers = req_bufs;
            info.dwMaxBuffers = req_bufs;
            info.dwInterlaceFlags = 0;
            info.szNativeSize = { w_, h_ };
        }
        refs.hold(a7_box, [](void *x) { static_cast<ApBox *>(x)->unpin(); });
        auto *a7 = static_cast<IVMRSurfaceAllocator7_ *>(a7_box->p);
        if (need_pres && tt_probe_com_slots(a7, {})) {
            IVMRImagePresenter7_ *pr = nullptr;
            HRESULT qhr = E_OUTOFMEMORY;
            if (StackGuid sg(IID_IVMRImagePresenter7_); sg) { tt::AppCall app; qhr = a7->QueryInterface(sg, (void **)&pr); }
            if (qhr >= 0 && pr) {
                if (!tt_probe_com_slots(pr, { 3, 4, 5 })) {
                    tt::com_release_safe(pr);
                } else {
                    ApBox *pb = ApBox::adopt(pr);
                    if (pb) {
                        ApBox *drop = nullptr;
                        {
                            tt::SysvScopedLock p(present_lock_);
                            if (alloc7_box_ == a7_box && !pres7_box_) pres7_box_ = pb;
                            else drop = pb;
                        }
                        if (drop) drop->unpin();
                    }
                }
            }
        }
        if (!tt_probe_com_slots(a7, { 3 })) return E_FAIL;
        DWORD n = req_bufs;
        void *front_raw = nullptr;
        HRESULT hr;
        { tt::AppCall app; hr = a7->AllocateSurface(id, &info, &n, &front_raw); }
        if (hr < 0 || !front_raw) return hr < 0 ? hr : E_FAIL;
        Surfaces7Box *box_raw = new (std::nothrow) Surfaces7Box();
        if (!box_raw) {
            if (tt_probe_com_slots(a7, { 4 })) { tt::AppCall app; a7->FreeSurface(id); }
            return E_OUTOFMEMORY;
        }
        auto drop_s7 = [](void *x) {
            auto *b = static_cast<Surfaces7Box *>(x);
            if (b->refs.fetch_sub(1, std::memory_order_acq_rel) == 1) Surfaces7Box::destroy(b);
        };
        refs.hold(box_raw, drop_s7);
        auto *front = static_cast<IDirectDrawSurface7_r_ *>(front_raw);
        DWORD limit = n;
        if (!tt::try_vec_grow(box_raw->v, limit ? limit : 1u)) {
            if (tt_probe_com_slots(a7, { 4 })) { tt::AppCall app; a7->FreeSurface(id); }
            return E_OUTOFMEMORY;
        }
        box_raw->v.push_back(front);
        IDirectDrawSurface7_r_ *cur = front;
        for (DWORD i = 1; i < limit; ++i) {
            if (!tt_probe_com_slots(cur, { 12 })) break;
            DDSCAPS2_VMR7 caps{};
            caps.dwCaps = 0x10u /* DDSCAPS_FLIP */;
            IDirectDrawSurface7_r_ *nxt = nullptr;
            HRESULT ghr;
            { tt::AppCall app; ghr = cur->GetAttachedSurface(&caps, &nxt); }
            if (ghr < 0 || !nxt || nxt == front) {
                if (ghr >= 0 && nxt) tt::com_release_safe(nxt);
                break;
            }
            box_raw->v.push_back(nxt);
            cur = nxt;
        }
        Surfaces7Box *old_raw = nullptr;
        bool committed = false;
        {
            tt::SysvScopedLock p(present_lock_);
            if (alloc7_box_ == a7_box) {
                old_raw = surfaces7_.p;
                surfaces7_.p = box_raw;
                refs.give(box_raw);
                present7_idx_ = 0;
                ap7_allocated_ = true;
                req_buffers_ = req_bufs;
                committed = true;
            }
        }
        if (old_raw) refs.hold(old_raw, drop_s7);
        if (!committed) {
            refs.undo(box_raw);
            if (tt_probe_com_slots(a7, { 4 })) { tt::AppCall app; a7->FreeSurface(id); }
        }
        return committed ? S_OK : VFW_E_WRONG_STATE;
    }
    void present7()
    {
        tt::CallRefs refs;
        ApBox *a7_box = nullptr;
        ApBox *p7_box = nullptr;
        DWORD_PTR id = 0;
        Surfaces7Box *s7_raw = nullptr;
        IDirectDrawSurface7_r_ *surf = nullptr;
        {
            tt::SysvScopedLock p(present_lock_);
            if (!alloc7_box_ || !surfaces7_ || surfaces7_->v.empty()) return;
            a7_box = alloc7_box_; a7_box->pin();
            p7_box = pres7_box_; if (p7_box) p7_box->pin();
            id = alloc7_id_;
            s7_raw = surfaces7_.p;
            s7_raw->refs.fetch_add(1, std::memory_order_relaxed);
            size_t cnt = s7_raw->v.size();
            if (cnt > 1) {
                size_t back_cnt = cnt - 1;
                size_t idx = cnt - 1 - (present7_idx_++ % back_cnt);
                surf = s7_raw->v[idx];
            } else {
                surf = s7_raw->v[0];
            }
        }
        refs.hold(a7_box, [](void *x) { static_cast<ApBox *>(x)->unpin(); });
        if (p7_box) refs.hold(p7_box, [](void *x) { static_cast<ApBox *>(x)->unpin(); });
        refs.hold(s7_raw, [](void *x) {
            auto *b = static_cast<Surfaces7Box *>(x);
            if (b->refs.fetch_sub(1, std::memory_order_acq_rel) == 1) Surfaces7Box::destroy(b);
        });
        if (surf) {
            { tt::AppCall app; static_cast<IVMRSurfaceAllocator7_ *>(a7_box->p)->PrepareSurface(id, surf, 0); }
            VMRPRESENTATIONINFO7_ pi{};
            UnwindFrameRef pixels, raw;
            GUID raw_sub = {};
            size_t raw_stride = 0;
            LONG fw = 0, fh = 0, raw_src_h = 0;
            bool raw_bottom_up = false;
            {
                tt::SysvScopedLock l(frame_lock_);
                pi.dwFlags = frame_time_valid_ ? 8u /* VMRSample_TimeValid */ : 0u;
                pi.lpSurf = surf;
                pi.rtStart = frame_start_;
                pi.rtEnd = frame_end_;
                pi.szAspectRatio = { arx_, ary_ };
                fw = w_; fh = h_;
                if (!frame_.empty()) { frame_.b->pin(); pixels.set(frame_.b); }
                if (!raw_frame_.empty()) {
                    raw_frame_.b->pin();
                    raw.set(raw_frame_.b);
                    raw_sub = raw_sub_;
                    raw_stride = raw_stride_;
                    raw_src_h = raw_src_h_;
                    raw_bottom_up = raw_bottom_up_;
                }
            }
            if (!pixels.r.empty() || !raw.r.empty()) {
                DDSURFACEDESC2_r_ ddsd{};
                ddsd.dwSize = sizeof(ddsd);
                HRESULT lhr;
                { tt::AppCall app; lhr = surf->Lock(nullptr, &ddsd, 0x00000001u /* DDLOCK_WAIT */ | 0x00000020u /* DDLOCK_WRITEONLY */, nullptr); }
                if (lhr >= 0) {
                    refs.hold(surf, [](void *x) { tt::AppCall app; static_cast<IDirectDrawSurface7_r_ *>(x)->Unlock(nullptr); });
                    if (ddsd.lpSurface && ddsd.lPitch > 0) {
                        UINT dfmt = D3DFMT_UNKNOWN;
                        const DDPIXELFORMAT_r_ &pf = ddsd.ddpfPixelFormat;
                        if (pf.dwFlags & 0x00000004u /* DDPF_FOURCC */) {
                            dfmt = pf.dwFourCC;
                        } else if (pf.dwFlags & 0x00000040u /* DDPF_RGB */) {
                            if (pf.dwRGBBitCount == 32) dfmt = (pf.dwFlags & 1u) ? D3DFMT_A8R8G8B8 : D3DFMT_X8R8G8B8;
                            else if (pf.dwRGBBitCount == 24) dfmt = D3DFMT_R8G8B8;
                            else if (pf.dwRGBBitCount == 16) dfmt = (pf.dwGBitMask == 0x07E0u) ? D3DFMT_R5G6B5 : D3DFMT_X1R5G5B5;
                        }
                        if (dfmt == D3DFMT_UNKNOWN) dfmt = subtype_to_d3dfmt(raw_sub);
                        LONG dw = (ddsd.dwWidth && (LONG)ddsd.dwWidth < fw) ? (LONG)ddsd.dwWidth : fw;
                        LONG dh = (ddsd.dwHeight && (LONG)ddsd.dwHeight < fh) ? (LONG)ddsd.dwHeight : fh;
                        UINT sh = ddsd.dwHeight ? ddsd.dwHeight : (UINT)dh;
                        if (can_upload_surface(dfmt, pixels.r, raw.r, raw_sub) && dw > 0 && dh > 0)
                            write_surface_bits((BYTE *)ddsd.lpSurface, (INT)ddsd.lPitch, dfmt, sh, fw, dw, dh, pixels.r, raw.r, raw_sub, raw_stride, raw_src_h, raw_bottom_up);
                    }
                    refs.undo(surf);
                }
            }
            if (p7_box) { tt::AppCall app; static_cast<IVMRImagePresenter7_ *>(p7_box->p)->PresentImage(id, &pi); }
        }
    }
    struct FilterPin {
        BaseFilter *f;
        tt::UnwindUndo undo;
        static void rel(void *p) { if (p && !tt_unwind_ending) static_cast<BaseFilter *>(p)->inner_release(); }
        __attribute__((always_inline)) explicit FilterPin(BaseFilter *x) : f(x), undo(nullptr, rel)
        {
            f->inner_addref();
            undo.held(f);
        }
        __attribute__((always_inline)) ~FilterPin()
        {
            undo.back();
            undo.end();
            f->inner_release();
        }
        FilterPin(const FilterPin &) = delete;
        FilterPin &operator=(const FilterPin &) = delete;
    };
    HRESULT init_device(DWORD req_bufs = 0)
    {
        FilterPin self_pin(this);
        tt::CallRefs refs;
        if (!req_bufs) req_bufs = req_buffers_ ? req_buffers_ : 1;
        ApBox *alloc_b = nullptr;
        bool need_pres = false;
        DWORD_PTR id = 0;
        VMR9AllocationInfo info = {};
        info.Pool = D3DPOOL_DEFAULT;
        info.MinBuffers = req_bufs;
        GUID sub{};
        {
            tt::SysvScopedLock p(present_lock_);
            if (!alloc9_box_) return VFW_E_VMR_NO_AP_SUPPLIED;
            alloc_b = alloc9_box_;
            alloc_b->pin();
            need_pres = (presenter_box_ == nullptr);
            id = alloc_id_;
            tt::SysvScopedLock l(frame_lock_);   /* the size & subtype, against a reconnect (ChangeD3DDevice comes from any thread) */
            sub = conn_sub_;
            info.dwWidth = (DWORD)w_; info.dwHeight = (DWORD)h_;
            info.szAspectRatio = { arx_, ary_ }; info.szNativeSize = { w_, h_ };
        }
        refs.hold(alloc_b, [](void *x) { static_cast<ApBox *>(x)->unpin(); });
        UINT fmt = D3DFMT_X8R8G8B8;
        DWORD try_flags[3] = {};
        int ntry = 0;
        if (sub == MEDIASUBTYPE_ARGB32) { fmt = D3DFMT_A8R8G8B8; try_flags[ntry++] = VMR9AllocFlag_TextureSurface; try_flags[ntry++] = VMR9AllocFlag_3DRenderTarget; }
        else if (sub == MEDIASUBTYPE_ARGB1555_r) { fmt = D3DFMT_A1R5G5B5; try_flags[ntry++] = VMR9AllocFlag_TextureSurface; }
        else if (sub == MEDIASUBTYPE_ARGB4444_r) { fmt = D3DFMT_A4R4G4B4; try_flags[ntry++] = VMR9AllocFlag_TextureSurface; }
        else if (sub == MEDIASUBTYPE_RGB24) { fmt = D3DFMT_R8G8B8; try_flags[ntry++] = VMR9AllocFlag_OffscreenSurface; try_flags[ntry++] = VMR9AllocFlag_TextureSurface; }
        else if (sub == MEDIASUBTYPE_RGB565) { fmt = D3DFMT_R5G6B5; try_flags[ntry++] = VMR9AllocFlag_OffscreenSurface; try_flags[ntry++] = VMR9AllocFlag_TextureSurface; }
        else if (sub == MEDIASUBTYPE_RGB555) { fmt = D3DFMT_X1R5G5B5; try_flags[ntry++] = VMR9AllocFlag_OffscreenSurface; try_flags[ntry++] = VMR9AllocFlag_TextureSurface; }
        else if (sub == MEDIASUBTYPE_NV12) { fmt = D3DFMT_NV12; try_flags[ntry++] = VMR9AllocFlag_OffscreenSurface; }
        else if (sub == MEDIASUBTYPE_UYVY_r) { fmt = D3DFMT_UYVY; try_flags[ntry++] = VMR9AllocFlag_OffscreenSurface; }
        else if (sub == MEDIASUBTYPE_YUY2) { fmt = D3DFMT_YUY2; try_flags[ntry++] = VMR9AllocFlag_OffscreenSurface; }
        else if (sub == MEDIASUBTYPE_YV12) { fmt = D3DFMT_YV12; try_flags[ntry++] = VMR9AllocFlag_OffscreenSurface; }
        else { fmt = D3DFMT_X8R8G8B8; try_flags[ntry++] = VMR9AllocFlag_3DRenderTarget; try_flags[ntry++] = VMR9AllocFlag_OffscreenSurface; try_flags[ntry++] = VMR9AllocFlag_TextureSurface; }
        info.Format = fmt;
        auto *a9 = static_cast<IVMRSurfaceAllocator9_ *>(alloc_b->p);
        if (need_pres) {
            IVMRImagePresenter9_ *pr = nullptr;
            HRESULT qhr;
            GUID iid_pres = IID_IVMRImagePresenter9_;
            asm volatile("" : "+m"(iid_pres));
            { tt::AppCall app; qhr = a9->QueryInterface(iid_pres, (void **)&pr); }
            if (qhr >= 0 && pr) {
                if (!tt_probe_com_iface(pr, 6, true)) {
                    tt::com_release_safe(pr);
                } else {
                    ApBox *pb = ApBox::adopt(pr);
                    if (pb) {
                        ApBox *drop = nullptr;
                        {
                            tt::SysvScopedLock p(present_lock_);
                            if (alloc9_box_ == alloc_b && !presenter_box_) presenter_box_ = pb;
                            else drop = pb;
                        }
                        if (drop) drop->unpin();
                    }
                }
            }
        }
        HRESULT hr = E_FAIL;
        DWORD n = req_bufs;
        for (int t = 0; t < ntry; ++t) {
            VMR9AllocationInfo attempt = info;
            attempt.dwFlags = try_flags[t];
            n = req_bufs;
            { tt::AppCall app; hr = a9->InitializeDevice(id, &attempt, &n); }
            if (hr >= 0) break;
        }
        if (hr >= 0) {
            DWORD cnt = n ? n : 1u;
            Surfaces9Box *acq_raw = new (std::nothrow) Surfaces9Box();
            if (!acq_raw) {
                { tt::AppCall app; a9->TerminateDevice(id); }
                return E_OUTOFMEMORY;
            }
            auto drop_s9 = [](void *x) {
                auto *b = static_cast<Surfaces9Box *>(x);
                if (b->refs.fetch_sub(1, std::memory_order_acq_rel) == 1) Surfaces9Box::destroy(b);
            };
            refs.hold(acq_raw, drop_s9);
            if (!tt::try_vec_grow(acq_raw->v, cnt)) {
                { tt::AppCall app; a9->TerminateDevice(id); }
                return E_OUTOFMEMORY;
            }
            for (DWORD i = 0; i < cnt; ++i) {
                IDirect3DSurface9_ *sf = nullptr;
                HRESULT ghr;
                { tt::AppCall app; ghr = a9->GetSurface(id, i, 0, &sf); }
                if (ghr >= 0 && sf) acq_raw->v.push_back(sf);
            }
            Surfaces9Box *old_raw = nullptr;
            {
                tt::SysvScopedLock p(present_lock_);
                if (alloc9_box_ == alloc_b) {
                    old_raw = surfaces9_.p;
                    surfaces9_.p = acq_raw;
                    refs.give(acq_raw);
                    surfaces_ = cnt;
                    next_surface_ = 0;
                    req_buffers_ = req_bufs;
                    ap_connected_ = true;
                    alloc9_terminated_ = false;
                }
            }
            if (old_raw) refs.hold(old_raw, drop_s9);
        }
        return hr;
    }
    void present()
    {
        tt::CallRefs refs;
        ApBox *alloc_b = nullptr;
        ApBox *pres_b = nullptr;
        DWORD_PTR id = 0;
        DWORD idx = 0;
        Surfaces9Box *s9_raw = nullptr;
        IDirect3DSurface9_ *surf = nullptr;
        {
            tt::SysvScopedLock p(present_lock_);
            DWORD n = surfaces_;
            if (!alloc9_box_ || !n || !dev_box_) return;   /* no device (between a reset and ChangeD3DDevice): the frame is skipped */
            idx = next_surface_++ % n;
            id = alloc_id_;
            alloc_b = alloc9_box_; alloc_b->pin();
            pres_b = presenter_box_; if (pres_b) pres_b->pin();
            if (surfaces9_ && idx < surfaces9_->v.size()) {
                s9_raw = surfaces9_.p;
                s9_raw->refs.fetch_add(1, std::memory_order_relaxed);
                surf = s9_raw->v[idx];
            }
        }
        refs.hold(alloc_b, [](void *x) { static_cast<ApBox *>(x)->unpin(); });
        if (pres_b) refs.hold(pres_b, [](void *x) { static_cast<ApBox *>(x)->unpin(); });
        if (s9_raw) {
            refs.hold(s9_raw, [](void *x) {
                auto *b = static_cast<Surfaces9Box *>(x);
                if (b->refs.fetch_sub(1, std::memory_order_acq_rel) == 1) Surfaces9Box::destroy(b);
            });
        }
        IDirect3DSurface9_ *old_staging = nullptr;
        if (!surf) {
            HRESULT ghr;
            { tt::AppCall app; ghr = static_cast<IVMRSurfaceAllocator9_ *>(alloc_b->p)->GetSurface(id, idx, 0, &surf); }
            if (ghr < 0 || !surf) return;
            refs.hold(surf, [](void *x) { tt::com_release_safe(static_cast<IDirect3DSurface9_ *>(x)); });
        }
        VMR9PresentationInfo pi = {};
        pi.lpSurf = surf;
        UnwindFrameRef pixels, raw;
        GUID raw_sub = {};
        size_t raw_stride = 0;
        LONG fw = 0, fh = 0, raw_src_h = 0;
        bool raw_bottom_up = false;
        {
            tt::SysvScopedLock l(frame_lock_);
            pi.dwFlags = frame_time_valid_ ? 8u /* VMR9Sample_TimeValid */ : 0u;
            pi.rtStart = frame_start_; pi.rtEnd = frame_end_;
            pi.szAspectRatio = { arx_, ary_ };
            fw = w_; fh = h_;
            if (!frame_.empty()) { frame_.b->pin(); pixels.set(frame_.b); }
            if (!raw_frame_.empty()) {
                raw_frame_.b->pin();
                raw.set(raw_frame_.b);
                raw_sub = raw_sub_;
                raw_stride = raw_stride_;
                raw_src_h = raw_src_h_;
                raw_bottom_up = raw_bottom_up_;
            }
        }
        if (!pixels.r.empty() || !raw.r.empty()) {
            old_staging = upload(surf, pixels.r, raw.r, raw_sub, raw_stride, raw_src_h, raw_bottom_up, fw, fh);
            if (old_staging) refs.hold(old_staging, [](void *x) { tt::com_release_safe(static_cast<IDirect3DSurface9_ *>(x)); });
        }
        if (pres_b) { tt::AppCall app; static_cast<IVMRImagePresenter9_ *>(pres_b->p)->PresentImage(id, &pi); }
    }
    static bool plane_writable(BYTE *base, size_t off_bytes, size_t pitch, size_t rows, size_t row_bytes)
    {
        if (!base || !rows || !row_bytes) return false;
        size_t span = 0, need = 0;
        if (!tt::checked_mul(rows - 1u, pitch, &span) || !tt::checked_add(span, row_bytes, &need)) return false;
        if ((uintptr_t)base > UINTPTR_MAX - off_bytes) return false;
        return tt_mem_writable(base + off_bytes, need);
    }
    static void copy_rows(BYTE *dst, INT pitch, const uint8_t *src, LONG src_w, LONG w, LONG h, bool opaque)
    {
        if (!dst || pitch <= 0 || src_w <= 0 || w <= 0 || h <= 0) return;
        LONG cw = std::min(w, std::min(src_w, (LONG)((size_t)pitch / 4u)));
        if (cw <= 0 || !plane_writable(dst, 0, (size_t)pitch, (size_t)h, (size_t)cw * 4u)) return;
        for (LONG y = 0; y < h; y++) {
            uint32_t *d = (uint32_t *)(dst + (size_t)pitch * (size_t)y);
            const uint32_t *s = (const uint32_t *)(src + (size_t)y * (size_t)src_w * 4u);
            if (opaque) for (LONG x = 0; x < cw; x++) d[x] = s[x] | 0xFF000000u;
            else memcpy(d, s, (size_t)cw * 4u);
        }
    }
    static UINT subtype_to_d3dfmt(const GUID &sub)
    {
        if (sub == MEDIASUBTYPE_RGB32) return D3DFMT_X8R8G8B8;
        if (sub == MEDIASUBTYPE_ARGB32) return D3DFMT_A8R8G8B8;
        if (sub == MEDIASUBTYPE_RGB24) return D3DFMT_R8G8B8;
        if (sub == MEDIASUBTYPE_RGB565) return D3DFMT_R5G6B5;
        if (sub == MEDIASUBTYPE_RGB555) return D3DFMT_X1R5G5B5;
        if (sub == MEDIASUBTYPE_ARGB1555_r) return D3DFMT_A1R5G5B5;
        if (sub == MEDIASUBTYPE_ARGB4444_r) return D3DFMT_A4R4G4B4;
        if (sub == MEDIASUBTYPE_NV12) return D3DFMT_NV12;
        if (sub == MEDIASUBTYPE_YV12) return D3DFMT_YV12;
        if (sub == MEDIASUBTYPE_YUY2) return D3DFMT_YUY2;
        if (sub == MEDIASUBTYPE_UYVY_r) return D3DFMT_UYVY;
        return D3DFMT_UNKNOWN;
    }
    static bool can_upload_surface(UINT dst_fmt, const FrameRef &pixels,
                                   const FrameRef &raw, const GUID &raw_sub)
    {
        if (!raw.empty() && subtype_to_d3dfmt(raw_sub) == dst_fmt && dst_fmt != D3DFMT_UNKNOWN) return true;
        if (dst_fmt == D3DFMT_X8R8G8B8 || dst_fmt == D3DFMT_A8R8G8B8) {
            if (!pixels.empty()) return true;
            UINT rf = subtype_to_d3dfmt(raw_sub);
            return !raw.empty() && (rf == D3DFMT_NV12 || rf == D3DFMT_YV12 || rf == D3DFMT_YUY2 || rf == D3DFMT_UYVY);
        }
        return false;
    }
    static void write_surface_bits(BYTE *dst, INT dst_pitch, UINT dst_fmt, UINT surf_h, LONG src_w, LONG w, LONG h,
                                   const FrameRef &pixels, const FrameRef &raw,
                                   const GUID &raw_sub, size_t raw_stride, LONG raw_src_h, bool raw_bottom_up)
    {
        if (!dst || dst_pitch <= 0 || w <= 0 || h <= 0) return;
        UINT rf = subtype_to_d3dfmt(raw_sub);
        if (!raw.empty() && rf == dst_fmt && raw_stride > 0 && raw_src_h >= h) {
            if (dst_fmt == D3DFMT_NV12) {
                size_t uv_src_h = ((size_t)raw_src_h + 1u) / 2u;
                size_t uv_h = ((size_t)h + 1u) / 2u;
                size_t uv_row = ((size_t)w + 1u) & ~1u;
                if (raw.size() >= raw_stride * ((size_t)raw_src_h + uv_src_h)) {
                    size_t y_copy = std::min((size_t)w, std::min(raw_stride, (size_t)dst_pitch));
                    size_t uv_copy = std::min(uv_row, std::min(raw_stride, (size_t)dst_pitch));
                    size_t uv_off = 0;
                    if (!tt::checked_mul((size_t)surf_h, (size_t)dst_pitch, &uv_off) ||
                        !plane_writable(dst, 0, (size_t)dst_pitch, (size_t)h, y_copy) ||
                        !plane_writable(dst, uv_off, (size_t)dst_pitch, uv_h, uv_copy))
                        return;
                    for (LONG y = 0; y < h; y++)
                        memcpy(dst + (size_t)y * (size_t)dst_pitch, raw.data() + (size_t)y * raw_stride, y_copy);
                    const BYTE *src_uv = raw.data() + (size_t)raw_src_h * raw_stride;
                    BYTE *dst_uv = dst + uv_off;
                    for (size_t y = 0; y < uv_h; y++)
                        memcpy(dst_uv + y * (size_t)dst_pitch, src_uv + y * raw_stride, uv_copy);
                }
                return;
            }
            if (dst_fmt == D3DFMT_YV12) {
                size_t uv_src_stride = (raw_stride + 1u) / 2u;
                size_t uv_src_h = ((size_t)raw_src_h + 1u) / 2u;
                size_t uv_dst_pitch = (size_t)dst_pitch / 2u;
                size_t uv_w = ((size_t)w + 1u) / 2u;
                size_t uv_h = ((size_t)h + 1u) / 2u;
                if (raw.size() >= raw_stride * (size_t)raw_src_h + 2u * uv_src_stride * uv_src_h) {
                    size_t y_copy = std::min((size_t)w, std::min(raw_stride, (size_t)dst_pitch));
                    size_t uv_copy = std::min(uv_w, std::min(uv_src_stride, uv_dst_pitch));
                    size_t v_off = 0, uv_plane_sz = 0, u_off = 0;
                    if (!tt::checked_mul((size_t)surf_h, (size_t)dst_pitch, &v_off) ||
                        !tt::checked_mul(((size_t)surf_h + 1u) / 2u, uv_dst_pitch, &uv_plane_sz) ||
                        !tt::checked_add(v_off, uv_plane_sz, &u_off) ||
                        !plane_writable(dst, 0, (size_t)dst_pitch, (size_t)h, y_copy) ||
                        !plane_writable(dst, v_off, uv_dst_pitch, uv_h, uv_copy) ||
                        !plane_writable(dst, u_off, uv_dst_pitch, uv_h, uv_copy))
                        return;
                    for (LONG y = 0; y < h; y++)
                        memcpy(dst + (size_t)y * (size_t)dst_pitch, raw.data() + (size_t)y * raw_stride, y_copy);
                    const BYTE *src_v = raw.data() + (size_t)raw_src_h * raw_stride;
                    const BYTE *src_u = src_v + uv_src_h * uv_src_stride;
                    BYTE *dst_v = dst + v_off;
                    BYTE *dst_u = dst + u_off;
                    for (size_t y = 0; y < uv_h; y++) {
                        memcpy(dst_v + y * uv_dst_pitch, src_v + y * uv_src_stride, uv_copy);
                        memcpy(dst_u + y * uv_dst_pitch, src_u + y * uv_src_stride, uv_copy);
                    }
                }
                return;
            }
            if (dst_fmt == D3DFMT_YUY2 || dst_fmt == D3DFMT_UYVY) {
                size_t row_bytes = std::min((((size_t)w + 1u) & ~1u) * 2u, std::min(raw_stride, (size_t)dst_pitch));
                if (raw.size() >= raw_stride * (size_t)raw_src_h &&
                    plane_writable(dst, 0, (size_t)dst_pitch, (size_t)h, row_bytes)) {
                    for (LONG y = 0; y < h; y++)
                        memcpy(dst + (size_t)y * (size_t)dst_pitch, raw.data() + (size_t)y * raw_stride, row_bytes);
                }
                return;
            }
            size_t bpp = (dst_fmt == D3DFMT_R8G8B8) ? 3u
                       : (dst_fmt == D3DFMT_X8R8G8B8 || dst_fmt == D3DFMT_A8R8G8B8) ? 4u : 2u;
            size_t row_bytes = std::min((size_t)w * bpp, std::min(raw_stride, (size_t)dst_pitch));
            if (raw.size() >= raw_stride * (size_t)raw_src_h &&
                plane_writable(dst, 0, (size_t)dst_pitch, (size_t)h, row_bytes)) {
                for (LONG y = 0; y < h; y++) {
                    size_t sy = raw_bottom_up ? (size_t)(raw_src_h - 1 - y) : (size_t)y;
                    BYTE *drow = dst + (size_t)y * (size_t)dst_pitch;
                    const BYTE *srow = raw.data() + sy * raw_stride;
                    if (dst_fmt == D3DFMT_X8R8G8B8) {
                        uint32_t *d32 = (uint32_t *)drow;
                        const uint32_t *s32 = (const uint32_t *)srow;
                        for (size_t x = 0; x < row_bytes / 4u; x++) d32[x] = s32[x] | 0xFF000000u;
                    } else {
                        memcpy(drow, srow, row_bytes);
                    }
                }
            }
            return;
        }
        if (dst_fmt != D3DFMT_X8R8G8B8 && dst_fmt != D3DFMT_A8R8G8B8) return;
        LONG cw = std::min<LONG>(w, (LONG)((size_t)dst_pitch / 4u));
        if (cw <= 0) return;
        if (!pixels.empty()) {
            if (src_w > 0 && pixels.size() >= (size_t)h * (size_t)src_w * 4u)
                copy_rows(dst, dst_pitch, pixels.data(), src_w, cw, h, dst_fmt == D3DFMT_X8R8G8B8);
            return;
        }
        if (raw.empty() || raw_stride == 0 || raw_src_h < h) return;
        if (!plane_writable(dst, 0, (size_t)dst_pitch, (size_t)h, (size_t)cw * 4u)) return;
        auto clamp8 = [](int v) -> BYTE { return (BYTE)(v < 0 ? 0 : (v > 255 ? 255 : v)); };
        auto yuv_to_bgra = [&](BYTE *px, int Y, int U, int V) {
            int c = 298 * (Y - 16), u = U - 128, v = V - 128;
            px[0] = clamp8((c + 516 * u + 128) >> 8);
            px[1] = clamp8((c - 100 * u - 208 * v + 128) >> 8);
            px[2] = clamp8((c + 409 * v + 128) >> 8);
            px[3] = 0xff;
        };
        if (rf == D3DFMT_NV12) {
            size_t uv_src_h = ((size_t)raw_src_h + 1u) / 2u;
            if (raw.size() < raw_stride * ((size_t)raw_src_h + uv_src_h)) return;
            const BYTE *src_uv = raw.data() + (size_t)raw_src_h * raw_stride;
            for (LONG y = 0; y < h; y++) {
                const BYTE *yrow = raw.data() + (size_t)y * raw_stride;
                const BYTE *uvrow = src_uv + (size_t)(y / 2) * raw_stride;
                BYTE *drow = dst + (size_t)y * (size_t)dst_pitch;
                for (LONG x = 0; x < cw && (size_t)x < raw_stride; x++) {
                    size_t uvo = (size_t)(x & ~1);
                    if (uvo + 1 >= raw_stride) break;
                    yuv_to_bgra(drow + (size_t)x * 4u, yrow[x], uvrow[uvo], uvrow[uvo + 1]);
                }
            }
        } else if (rf == D3DFMT_YV12) {
            size_t uv_src_stride = (raw_stride + 1u) / 2u;
            size_t uv_src_h = ((size_t)raw_src_h + 1u) / 2u;
            if (raw.size() < raw_stride * (size_t)raw_src_h + 2u * uv_src_stride * uv_src_h) return;
            const BYTE *src_v = raw.data() + (size_t)raw_src_h * raw_stride;
            const BYTE *src_u = src_v + uv_src_h * uv_src_stride;
            for (LONG y = 0; y < h; y++) {
                const BYTE *yrow = raw.data() + (size_t)y * raw_stride;
                const BYTE *vrow = src_v + (size_t)(y / 2) * uv_src_stride;
                const BYTE *urow = src_u + (size_t)(y / 2) * uv_src_stride;
                BYTE *drow = dst + (size_t)y * (size_t)dst_pitch;
                for (LONG x = 0; x < cw && (size_t)x < raw_stride; x++) {
                    size_t cx = (size_t)(x / 2);
                    if (cx >= uv_src_stride) break;
                    yuv_to_bgra(drow + (size_t)x * 4u, yrow[x], urow[cx], vrow[cx]);
                }
            }
        } else if (rf == D3DFMT_YUY2 || rf == D3DFMT_UYVY) {
            if (raw.size() < raw_stride * (size_t)raw_src_h) return;
            for (LONG y = 0; y < h; y++) {
                const BYTE *srow = raw.data() + (size_t)y * raw_stride;
                BYTE *drow = dst + (size_t)y * (size_t)dst_pitch;
                for (LONG x = 0; x + 1 < cw && (size_t)x * 2u + 3u < raw_stride; x += 2) {
                    int y0, u, y1, v;
                    if (rf == D3DFMT_YUY2) { y0 = srow[x * 2 + 0]; u = srow[x * 2 + 1]; y1 = srow[x * 2 + 2]; v = srow[x * 2 + 3]; }
                    else { u = srow[x * 2 + 0]; y0 = srow[x * 2 + 1]; v = srow[x * 2 + 2]; y1 = srow[x * 2 + 3]; }
                    yuv_to_bgra(drow + (size_t)x * 4u, y0, u, v);
                    yuv_to_bgra(drow + (size_t)(x + 1) * 4u, y1, u, v);
                }
            }
        }
    }
    static bool host_is_lavapipe()
    {
        static int cached = 0; /* 0 = unknown, 1 = lavapipe, -1 = non-lavapipe Vulkan */
        int c = __atomic_load_n(&cached, __ATOMIC_RELAXED);
        if (c != 0) return c > 0;
        void *h = dlopen("libvulkan_lvp.so", RTLD_NOLOAD | RTLD_LAZY);
        if (h) {
            dlclose(h);
            __atomic_store_n(&cached, 1, __ATOMIC_RELAXED);
            return true;
        }
        void *vk = dlopen("libvulkan.so.1", RTLD_NOLOAD | RTLD_LAZY);
        if (vk) {
            dlclose(vk);
            __atomic_store_n(&cached, -1, __ATOMIC_RELAXED);
        }
        return false;
    }
    IDirect3DSurface9_ *upload(IDirect3DSurface9_ *surf, const FrameRef &pixels,
                               const FrameRef &raw, const GUID &raw_sub,
                               size_t raw_stride, LONG raw_src_h, bool raw_bottom_up, LONG fw, LONG fh)
    {
        D3DSURFACE_DESC_ d = {};
        HRESULT dhr;
        { tt::AppCall app; dhr = surf->GetDesc(&d); }
        if (dhr < 0) return nullptr;
        if (!can_upload_surface(d.Format, pixels, raw, raw_sub)) return nullptr;
        /* Mesa 26.3 lavapipe SIGSEGVs in handle_compute_pipeline when DXVK runs YUV unpack compute shaders
         * on D3DPOOL_DEFAULT NV12/YV12/YUY2/UYVY surfaces; skip YUV GPU upload only on lavapipe. */
        if ((d.Format == D3DFMT_NV12 || d.Format == D3DFMT_YV12 || d.Format == D3DFMT_YUY2 || d.Format == D3DFMT_UYVY) &&
            host_is_lavapipe())
            return nullptr;
        LONG w = (LONG)d.Width < fw ? (LONG)d.Width : fw, h = (LONG)d.Height < fh ? (LONG)d.Height : fh;
        if (w <= 0 || h <= 0) return nullptr;
        tt::CallRefs refs;
        auto unlock_surf = [](void *x) { tt::AppCall app; static_cast<IDirect3DSurface9_ *>(x)->UnlockRect(); };
        auto rel_surf = [](void *x) { tt::com_release_safe(static_cast<IDirect3DSurface9_ *>(x)); };
        D3DLOCKED_RECT_ lr = {};
        /* Lock directly when supported (non-default pool, dynamic textures, and lockable default-pool offscreen surfaces);
         * fall back to a system-memory staging surface + UpdateSurface for non-lockable default-pool targets/textures. */
        if (d.Pool != D3DPOOL_DEFAULT || (d.Usage & 0x200 /* D3DUSAGE_DYNAMIC */) || !(d.Usage & 1 /* D3DUSAGE_RENDERTARGET */)) {
            HRESULT lhr;
            { tt::AppCall app; lhr = surf->LockRect(&lr, nullptr, 0); }
            if (lhr >= 0) {
                refs.hold(surf, unlock_surf);
                write_surface_bits((BYTE *)lr.pBits, lr.Pitch, d.Format, d.Height, fw, w, h, pixels, raw, raw_sub, raw_stride, raw_src_h, raw_bottom_up);
                refs.undo(surf);
                return nullptr;
            }
        }
        ApBox *dev_b = nullptr;
        IDirect3DSurface9_ *stg = nullptr;
        {
            tt::SysvScopedLock p(present_lock_);
            dev_b = dev_box_;
            if (!dev_b) return nullptr;
            dev_b->pin();
            stg = staging_;
            staging_ = nullptr;
        }
        refs.hold(dev_b, [](void *x) { static_cast<ApBox *>(x)->unpin(); });
        if (stg) refs.hold(stg, rel_surf);
        IDirect3DDevice9_ *dev = static_cast<IDirect3DDevice9_ *>(dev_b->p);
        IDirect3DSurface9_ *old_staging = nullptr;
        if (stg) {
            D3DSURFACE_DESC_ sd = {};
            { tt::AppCall app; stg->GetDesc(&sd); }
            if (sd.Width != d.Width || sd.Height != d.Height || sd.Format != d.Format) { old_staging = stg; stg = nullptr; }
        }
        if (!stg) {
            HRESULT chr;
            { tt::AppCall app; chr = dev->CreateOffscreenPlainSurface(d.Width, d.Height, d.Format, D3DPOOL_SYSTEMMEM, &stg, nullptr); }
            if (chr < 0) stg = nullptr;
            else if (stg) refs.hold(stg, rel_surf);
        }
        if (stg) {
            HRESULT lhr;
            { tt::AppCall app; lhr = stg->LockRect(&lr, nullptr, 0); }
            if (lhr >= 0) {
                refs.hold(stg, unlock_surf);
                write_surface_bits((BYTE *)lr.pBits, lr.Pitch, d.Format, d.Height, fw, w, h, pixels, raw, raw_sub, raw_stride, raw_src_h, raw_bottom_up);
                refs.undo(stg);
                HRESULT uhr;
                { tt::AppCall app; uhr = dev->UpdateSurface(stg, nullptr, surf, nullptr); }
                if (uhr < 0) {
                    HRESULT flhr;
                    { tt::AppCall app; flhr = surf->LockRect(&lr, nullptr, 0); }
                    if (flhr >= 0) {
                        /* a surface UpdateSurface cannot write (not in the default pool): lock it */
                        refs.hold(surf, unlock_surf);
                        write_surface_bits((BYTE *)lr.pBits, lr.Pitch, d.Format, d.Height, fw, w, h, pixels, raw, raw_sub, raw_stride, raw_src_h, raw_bottom_up);
                        refs.undo(surf);
                    }
                }
            }
        }
        if (stg) {
            tt::SysvScopedLock p(present_lock_);
            if (dev_box_ == dev_b && !staging_) { staging_ = stg; refs.give(stg); }
        }
        if (old_staging) refs.give(old_staging);
        return old_staging;
    }
    bool connected_() { return in_->connected(); }
    static constexpr GUID IID_IVMRImagePresenter9_ = { 0x69188c61, 0x12a3, 0x40f0, { 0x8f, 0xfc, 0x34, 0x2e, 0x7b, 0x43, 0x3f, 0xd7 } };
};

/* ---- tear-off IUnknown ---- */
#define DS_R_UNKNOWN(cls)                                                                              \
    HRESULT cls::QueryInterface(const GUID &iid, void **out) { return r->QueryInterface(iid, out); }   \
    ULONG cls::AddRef() { return r->AddRef(); }                                                        \
    ULONG cls::Release() { return r->Release(); }
DS_R_UNKNOWN(VideoWindowImpl)
DS_R_UNKNOWN(BasicVideoImpl)
DS_R_UNKNOWN(FilterConfig)
DS_R_UNKNOWN(WindowlessControl)
DS_R_UNKNOWN(AspectRatioControl)
DS_R_UNKNOWN(AllocNotify7)
DS_R_UNKNOWN(EvrService)
DS_R_UNKNOWN(EvrDisplay)
DS_R_UNKNOWN(EvrConfig)

HRESULT VmrAllocator::SetProperties(ALLOCATOR_PROPERTIES *req, ALLOCATOR_PROPERTIES *actual)
{
    HRESULT hr = inner_->SetProperties(req, actual);
    if (hr < 0) return hr;
    Notify9Pin pin(state_);
    if (pin.r && pin.r->mode_ == VMRMode_Renderless) {
        DWORD bufs = (req && req->cBuffers > 0) ? (DWORD)req->cBuffers : 1u;
        if (pin.r->kind_ == KIND_VMR9) hr = pin.r->init_device(bufs);
        else if (pin.r->kind_ == KIND_VMR7) hr = pin.r->init_surfaces7(bufs);
    }
    return hr;
}

LRESULT WINAPI video_wndproc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == 0x0001 /* WM_CREATE */) {
        w32.SetWindowLongPtrW(h, GWLP_USERDATA_, (LONG_PTR)*(void **)l);   /* CREATESTRUCT.lpCreateParams -> VrwState* */
        return 0;
    }
    if (m == 0x0082 /* WM_NCDESTROY */) {
        VrwState *st = (VrwState *)w32.GetWindowLongPtrW(h, GWLP_USERDATA_);
        w32.SetWindowLongPtrW(h, GWLP_USERDATA_, 0);
        if (st) st->release();
        return w32.DefWindowProcW(h, m, w, l);
    }
    VrwState *st = (VrwState *)w32.GetWindowLongPtrW(h, GWLP_USERDATA_);
    VrwPin pin(st);
    VideoRenderer *r = pin.r;
    switch (m) {
    case 0x000F: { /* WM_PAINT */
        PAINTSTRUCT_ ps;
        HDC dc = w32.BeginPaint(h, &ps);
        if (r && dc) r->paint(h, dc);
        w32.EndPaint(h, &ps);
        return 0;
    }
    case 0x0014: return 1;   /* WM_ERASEBKGND: painted with the frame */
    case 0x0005: w32.InvalidateRect(h, nullptr, FALSE); break;   /* WM_SIZE */
    case WM_DSHOW_CREATE_: {
        HWND nw = w32.CreateWindowExW(0, DSW("VideoRenderer"), DSW("ActiveMovie Window"),
                                      WS_OVERLAPPEDWINDOW_ | WS_CLIPCHILDREN_ | WS_CLIPSIBLINGS_,
                                      (int)0x80000000, (int)0x80000000, 320, 240, nullptr, nullptr, nullptr, (void *)l);
        return (LRESULT)nw;
    }
    case WM_DSHOW_DESTROY_: {
        w32.ShowWindow(h, 0);
        LONG style = (LONG)w32.GetWindowLongPtrW(h, GWL_STYLE_);
        if (style & WS_CHILD_) w32.SetWindowLongPtrW(h, GWL_STYLE_, (LONG_PTR)(ULONG)(style & ~WS_CHILD_));
        if (w32.GetParent(h)) w32.SetParent(h, nullptr);
        w32.DestroyWindow(h);
        return 0;
    }
    case 0x0010: /* WM_CLOSE: hidden, the application hears EC_USERABORT */
        w32.ShowWindow(h, 0);
        if (r) { r->aborted_.store(true, std::memory_order_relaxed); r->notify(EC_USERABORT, 0, 0); }
        return 0;
    default:
        if (r && r->drain_ && (m == 0x0021 || (m >= 0x00A1 && m <= 0x00A9) || (m >= 0x0100 && m <= 0x0109) || (m >= 0x0200 && m <= 0x020E))) {
            w32.PostMessageW(r->drain_, m, w, l);
            return 0;
        }
        break;
    }
    return w32.DefWindowProcW(h, m, w, l);
}

/* ---- IVideoWindow ---- */
#define VW_CHECK(p) if (!(p) || !tt_mem_writable((p), sizeof(*(p)))) return E_POINTER; if (!r->hwnd_ || !r->connected_()) return VFW_E_NOT_CONNECTED
static inline __attribute__((always_inline)) HRESULT dsr_poke_long(LONG *p, LONG v)
{
    return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(p), (uint32_t)v) ? S_OK : E_POINTER;
}
static inline __attribute__((always_inline)) HRESULT dsr_poke_dword(DWORD *p, DWORD v)
{
    return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(p), (uint32_t)v) ? S_OK : E_POINTER;
}
static inline __attribute__((always_inline)) HRESULT dsr_poke_oahwnd(OAHWND *p, OAHWND v)
{
    return tt::com_poke_ptr_ms(reinterpret_cast<void **>(p), reinterpret_cast<void *>(v)) ? S_OK : E_POINTER;
}
static WINAPI [[gnu::noinline, gnu::cold]] HRESULT put_caption_empty(HWND hwnd)
{
    tt::GuestScratch<WCHAR> empty;
    if (!empty) return E_OUTOFMEMORY;
    *empty.get() = 0;
    tt::UnwindUndo eu(empty.heap ? (void *)empty.get() : nullptr, [](void *p) { if (p && !tt_unwind_ending) tt_heap_free(p); });
    w32.SetWindowTextW(hwnd, empty.get());
    eu.end();
    return S_OK;
}
HRESULT VideoWindowImpl::put_Caption(BSTR v)
{
    if (!r->hwnd_ || !r->connected_()) return VFW_E_NOT_CONNECTED;
    if (!v) return put_caption_empty(r->hwnd_);
    w32.SetWindowTextW(r->hwnd_, v);
    return S_OK;
}
HRESULT VideoWindowImpl::get_Caption(BSTR *v)
{
    VW_CHECK(v);
    tt::GuestScratchBuf gbuf;
    size_t cap = 256;
    int n = 0;
    for (;;) {
        size_t bytes = 0;
        if (!tt::checked_mul(cap, sizeof(WCHAR), &bytes) || !gbuf.alloc(bytes)) return E_OUTOFMEMORY;
        auto *wbuf = reinterpret_cast<WCHAR *>(gbuf.get());
        wbuf[0] = 0;
        n = w32.GetWindowTextW(r->hwnd_, wbuf, (int)cap);
        if (n < (int)cap - 1 || cap >= (size_t)INT_MAX) break;
        cap = cap <= (size_t)INT_MAX / 2 ? cap * 2 : (size_t)INT_MAX;
    }
    size_t len = n > 0 ? ((size_t)n < cap - 1 ? (size_t)n : cap - 1) : 0;
    BSTR b = tt_alloc_bstr(reinterpret_cast<const WCHAR *>(gbuf.get()), len);
    if (!b) return E_OUTOFMEMORY;
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(v), b)) { tt_SysFreeString(b); return E_POINTER; }
    return S_OK;
}
HRESULT VideoWindowImpl::put_WindowStyle(LONG v)
{
    if (!r->hwnd_ || !r->connected_()) return VFW_E_NOT_CONNECTED;
    if (v & (WS_DISABLED_ | WS_HSCROLL_ | WS_VSCROLL_ | WS_MAXIMIZE_ | WS_MINIMIZE_)) return E_INVALIDARG;
    LONG cur = (LONG)w32.GetWindowLongPtrW(r->hwnd_, GWL_STYLE_);
    LONG keep_vis = w32.IsWindowVisible(r->hwnd_) ? WS_VISIBLE_ : 0;
    LONG next = (v & ~WS_VISIBLE_) | keep_vis | (cur & (WS_MINIMIZE_ | WS_MAXIMIZE_));
    if (!(v & WS_CHILD_)) next |= WS_CLIPSIBLINGS_;
    w32.SetWindowLongPtrW(r->hwnd_, GWL_STYLE_, (LONG_PTR)(ULONG)next);
    w32.SetWindowPos(r->hwnd_, nullptr, 0, 0, 0, 0, SWP_NOMOVE_ | SWP_NOSIZE_ | SWP_NOZORDER_ | SWP_NOACTIVATE_ | SWP_FRAMECHANGED_);
    return S_OK;
}
HRESULT VideoWindowImpl::get_WindowStyle(LONG *v) { VW_CHECK(v); return dsr_poke_long(v, (LONG)w32.GetWindowLongPtrW(r->hwnd_, GWL_STYLE_)); }
HRESULT VideoWindowImpl::put_WindowStyleEx(LONG v)
{
    if (!r->hwnd_ || !r->connected_()) return VFW_E_NOT_CONNECTED;
    LONG cur = (LONG)w32.GetWindowLongPtrW(r->hwnd_, GWL_EXSTYLE_);
    w32.SetWindowLongPtrW(r->hwnd_, GWL_EXSTYLE_, (LONG_PTR)(ULONG)v);
    /* SetWindowLong never changes WS_EX_TOPMOST; like the base classes' CBaseControlWindow, move it in z-order */
    UINT zf = SWP_NOZORDER_;
    HWND after = nullptr;
    if ((v ^ cur) & 0x8 /* WS_EX_TOPMOST */) { zf = 0; after = (HWND)(INT_PTR)((v & 0x8) ? -1 /* HWND_TOPMOST */ : -2 /* HWND_NOTOPMOST */); }
    w32.SetWindowPos(r->hwnd_, after, 0, 0, 0, 0, SWP_NOMOVE_ | SWP_NOSIZE_ | zf | SWP_NOACTIVATE_ | SWP_FRAMECHANGED_);
    return S_OK;
}
HRESULT VideoWindowImpl::get_WindowStyleEx(LONG *v) { VW_CHECK(v); return dsr_poke_long(v, (LONG)w32.GetWindowLongPtrW(r->hwnd_, GWL_EXSTYLE_)); }
HRESULT VideoWindowImpl::put_AutoShow(LONG v)
{
    if (!r->hwnd_ || !r->connected_()) return VFW_E_NOT_CONNECTED;
    if (v != 0 && v != -1) return E_INVALIDARG;
    r->autoshow_ = v;
    return S_OK;
}
TT_NOSP HRESULT VideoWindowImpl::get_AutoShow(LONG *v) { VW_CHECK(v); return dsr_poke_long(v, r->autoshow_); }
HRESULT VideoWindowImpl::put_WindowState(LONG v)
{
    if (!r->hwnd_ || !r->connected_()) return VFW_E_NOT_CONNECTED;
    w32.ShowWindow(r->hwnd_, v);
    return S_OK;
}
HRESULT VideoWindowImpl::get_WindowState(LONG *v)
{
    VW_CHECK(v);
    LONG st = (LONG)w32.GetWindowLongPtrW(r->hwnd_, GWL_STYLE_);
    LONG val = !(st & WS_VISIBLE_) ? 0 /* SW_HIDE */ : (st & WS_MINIMIZE_) ? 6 /* SW_MINIMIZE */ : (st & WS_MAXIMIZE_) ? 3 /* SW_MAXIMIZE */ : 5 /* SW_SHOW */;
    return dsr_poke_long(v, val);
}
HRESULT VideoWindowImpl::put_BackgroundPalette(LONG v)
{
    if (!r->hwnd_ || !r->connected_()) return VFW_E_NOT_CONNECTED;
    if (v != 0 && v != -1) return E_INVALIDARG;
    r->palette_ = v;
    return S_OK;
}
TT_NOSP HRESULT VideoWindowImpl::get_BackgroundPalette(LONG *v) { VW_CHECK(v); return dsr_poke_long(v, r->palette_); }
HRESULT VideoWindowImpl::put_Visible(LONG v)
{
    if (!r->hwnd_ || !r->connected_()) return VFW_E_NOT_CONNECTED;
    if (v != 0 && v != -1) return E_INVALIDARG;
    w32.ShowWindow(r->hwnd_, v ? 1 /* SW_SHOWNORMAL */ : 0 /* SW_HIDE */);
    return S_OK;
}
HRESULT VideoWindowImpl::get_Visible(LONG *v) { VW_CHECK(v); return dsr_poke_long(v, w32.IsWindowVisible(r->hwnd_) ? -1 : 0); }
/* the window's rectangle in its parent's client coordinates (the screen for a top-level window) */
static RECT window_rect(HWND h)
{
    RECT rc;
    w32.GetWindowRect(h, &rc);
    HWND parent = (w32.GetWindowLongPtrW(h, GWL_STYLE_) & WS_CHILD_) ? w32.GetParent(h) : nullptr;
    if (parent) w32.MapWindowPoints(nullptr, parent, (POINT *)&rc, 2);
    return rc;
}
static void move_window(HWND h, LONG l, LONG t, LONG w, LONG ht) { w32.SetWindowPos(h, nullptr, l, t, w, ht, SWP_NOZORDER_ | SWP_NOACTIVATE_); }
HRESULT VideoWindowImpl::put_Left(LONG v)
{
    if (!r->hwnd_ || !r->connected_()) return VFW_E_NOT_CONNECTED;
    RECT rc = window_rect(r->hwnd_);
    move_window(r->hwnd_, v, rc.top, rc.right - rc.left, rc.bottom - rc.top);
    return S_OK;
}
TT_NOSP HRESULT VideoWindowImpl::get_Left(LONG *v) { VW_CHECK(v); return dsr_poke_long(v, window_rect(r->hwnd_).left); }
HRESULT VideoWindowImpl::put_Width(LONG v)
{
    if (!r->hwnd_ || !r->connected_()) return VFW_E_NOT_CONNECTED;
    if (v < 0) return E_INVALIDARG;
    RECT rc = window_rect(r->hwnd_);
    move_window(r->hwnd_, rc.left, rc.top, v, rc.bottom - rc.top);
    return S_OK;
}
TT_NOSP HRESULT VideoWindowImpl::get_Width(LONG *v) { VW_CHECK(v); RECT rc = window_rect(r->hwnd_); return dsr_poke_long(v, rc.right - rc.left); }
HRESULT VideoWindowImpl::put_Top(LONG v)
{
    if (!r->hwnd_ || !r->connected_()) return VFW_E_NOT_CONNECTED;
    RECT rc = window_rect(r->hwnd_);
    move_window(r->hwnd_, rc.left, v, rc.right - rc.left, rc.bottom - rc.top);
    return S_OK;
}
TT_NOSP HRESULT VideoWindowImpl::get_Top(LONG *v) { VW_CHECK(v); return dsr_poke_long(v, window_rect(r->hwnd_).top); }
HRESULT VideoWindowImpl::put_Height(LONG v)
{
    if (!r->hwnd_ || !r->connected_()) return VFW_E_NOT_CONNECTED;
    if (v < 0) return E_INVALIDARG;
    RECT rc = window_rect(r->hwnd_);
    move_window(r->hwnd_, rc.left, rc.top, rc.right - rc.left, v);
    return S_OK;
}
TT_NOSP HRESULT VideoWindowImpl::get_Height(LONG *v) { VW_CHECK(v); RECT rc = window_rect(r->hwnd_); return dsr_poke_long(v, rc.bottom - rc.top); }
HRESULT VideoWindowImpl::put_Owner(OAHWND v)
{
    if (!r->hwnd_ || !r->connected_()) return VFW_E_NOT_CONNECTED;
    HWND owner = (HWND)v;
    if (owner && !w32.IsWindow(owner)) return E_INVALIDARG;
    LONG st = (LONG)w32.GetWindowLongPtrW(r->hwnd_, GWL_STYLE_);
    if (owner) {
        st = (st | WS_CHILD_ | WS_CLIPSIBLINGS_);
        w32.SetWindowLongPtrW(r->hwnd_, GWL_STYLE_, (LONG_PTR)(ULONG)st);
        w32.SetParent(r->hwnd_, owner);
    } else {
        w32.ShowWindow(r->hwnd_, 0 /* SW_HIDE */);
        st = (st & ~(WS_CHILD_ | WS_VISIBLE_)) | WS_CLIPSIBLINGS_;
        w32.SetWindowLongPtrW(r->hwnd_, GWL_STYLE_, (LONG_PTR)(ULONG)st);
        w32.SetParent(r->hwnd_, nullptr);
    }
    r->owner_ = owner;
    w32.SetWindowPos(r->hwnd_, nullptr, 0, 0, 0, 0, SWP_NOMOVE_ | SWP_NOSIZE_ | SWP_NOZORDER_ | SWP_NOACTIVATE_ | SWP_FRAMECHANGED_);
    return S_OK;
}
TT_NOSP HRESULT VideoWindowImpl::get_Owner(OAHWND *v)
{
    VW_CHECK(v);
    return dsr_poke_oahwnd(v, (OAHWND)r->owner_);
}
HRESULT VideoWindowImpl::put_MessageDrain(OAHWND v)
{
    if (!r->hwnd_ || !r->connected_()) return VFW_E_NOT_CONNECTED;
    r->drain_ = (HWND)v;
    return S_OK;
}
TT_NOSP HRESULT VideoWindowImpl::get_MessageDrain(OAHWND *v) { VW_CHECK(v); return dsr_poke_oahwnd(v, (OAHWND)r->drain_); }
TT_NOSP HRESULT VideoWindowImpl::get_BorderColor(LONG *v) { VW_CHECK(v); return dsr_poke_long(v, (LONG)r->border_); }
HRESULT VideoWindowImpl::put_BorderColor(LONG v)
{
    if (!r->hwnd_ || !r->connected_()) return VFW_E_NOT_CONNECTED;
    r->border_ = (DWORD)v;
    w32.InvalidateRect(r->hwnd_, nullptr, FALSE);
    return S_OK;
}
static bool ds_ascii_ieq(const WCHAR *w, const char *a)
{
    if (!w || !a) return false;
    for (size_t i = 0; i < 64; ++i) {
        if (!tt_mem_readable(w + i, sizeof(WCHAR))) return false;
        WCHAR c = w[i];
        unsigned char b = (unsigned char)a[i];
        if (!c && !b) return true;
        if (!c || !b) return false;
        if (c >= 'A' && c <= 'Z') c = (WCHAR)(c + 32);
        if (b >= 'A' && b <= 'Z') b = (unsigned char)(b + 32);
        if (c != b) return false;
    }
    return false;
}

struct DsDispEntry { const char *name; DISPID id; };

static HRESULT ds_disp_get_ids(const DsDispEntry *tbl, size_t ntbl, const GUID &iid, WCHAR **names, UINT n, DISPID *ids)
{
    const GUID *piid = tt_refiid_ptr(iid);
    if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
    if (!(*piid == GUID_NULL_)) return (HRESULT)0x80020001u /* DISP_E_UNKNOWNINTERFACE */;
    if (!names || !ids) return E_POINTER;
    if (n == 0) return E_INVALIDARG;
    size_t names_bytes = 0, ids_bytes = 0;
    if (!tt::checked_mul((size_t)n, sizeof(WCHAR *), &names_bytes) ||
        !tt::checked_mul((size_t)n, sizeof(DISPID), &ids_bytes) ||
        !tt_mem_readable(names, names_bytes) || !tt_mem_writable(ids, ids_bytes))
        return E_POINTER;
    HRESULT hr = S_OK;
    for (UINT i = 0; i < n; ++i) {
        DISPID id = -1 /* DISPID_UNKNOWN */;
        if (i == 0) {
            WCHAR *nm0 = nullptr;
            if (!tt_peek_ptr(names, (void **)&nm0)) return E_POINTER;
            if (nm0) {
                for (size_t k = 0; k < ntbl; ++k) {
                    if (ds_ascii_ieq(nm0, tbl[k].name)) { id = tbl[k].id; break; }
                }
            }
        }
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(ids + i), (uint32_t)id)) return E_POINTER;
        if (id == -1) hr = DISP_E_UNKNOWNNAME;
    }
    return hr;
}

static bool ds_disp_get_var_arg(DISPPARAMS *p, UINT idx, VARIANT *out)
{
    DISPPARAMS dp{};
    if (!p || !tt_peek_copy(&dp, p, sizeof(dp))) return false;
    if (idx >= dp.cArgs || !dp.rgvarg) return false;
    size_t total = 0;
    if (!tt::checked_mul((size_t)dp.cArgs, sizeof(VARIANT), &total)) return false;
    UINT slot = dp.cArgs - 1u - idx;
    return tt_peek_copy(out, dp.rgvarg + slot, sizeof(VARIANT));
}

static bool ds_disp_get_long_arg(DISPPARAMS *p, UINT idx, LONG *out)
{
    VARIANT src{};
    if (!ds_disp_get_var_arg(p, idx, &src)) return false;
    if (src.vt == VT_I4) { *out = src.lVal; return true; }
    if (src.vt == VT_I2) { *out = src.iVal; return true; }
    if (src.vt == VT_BOOL) { *out = src.boolVal ? -1 : 0; return true; }
    VARIANT dst{};
    tt_VariantInit(&dst);
    if (tt_VariantChangeType(&dst, &src, 0, VT_I4) < 0) return false;
    *out = dst.lVal;
    tt_VariantClear(&dst);
    return true;
}

static bool ds_disp_get_ptr_arg(DISPPARAMS *p, UINT idx, LONG_PTR *out)
{
    VARIANT src{};
    if (!ds_disp_get_var_arg(p, idx, &src)) return false;
    if (src.vt == VT_I8) { *out = (LONG_PTR)src.llVal; return true; }
    if (src.vt == VT_UI8) { *out = (LONG_PTR)src.ullVal; return true; }
    if (src.vt == VT_I4) { *out = (LONG_PTR)src.lVal; return true; }
    if (src.vt == VT_UI4) { *out = (LONG_PTR)src.ulVal; return true; }
    VARIANT dst{};
    tt_VariantInit(&dst);
    if (tt_VariantChangeType(&dst, &src, 0, TT_64 ? VT_I8 : VT_I4) < 0) return false;
    *out = TT_64 ? (LONG_PTR)dst.llVal : (LONG_PTR)dst.lVal;
    tt_VariantClear(&dst);
    return true;
}

static HRESULT ds_disp_ret_long(VARIANT *res, LONG v)
{
    if (res) {
        if (!tt_mem_writable(res, sizeof(*res))) return E_POINTER;
        VARIANT out{};
        tt_VariantInit(&out);
        out.vt = VT_I4;
        out.lVal = v;
        if (!tt_poke_copy(res, &out, sizeof(out))) return E_POINTER;
    }
    return S_OK;
}

static HRESULT ds_disp_ret_ptr(VARIANT *res, LONG_PTR v)
{
    if (res) {
        if (!tt_mem_writable(res, sizeof(*res))) return E_POINTER;
        VARIANT out{};
        tt_VariantInit(&out);
#if TT_64
        out.vt = VT_I8;
        out.llVal = (LONGLONG)v;
#else
        out.vt = VT_I4;
        out.lVal = (LONG)v;
#endif
        if (!tt_poke_copy(res, &out, sizeof(out))) return E_POINTER;
    }
    return S_OK;
}

static HRESULT ds_disp_ret_double(VARIANT *res, double v)
{
    if (res) {
        if (!tt_mem_writable(res, sizeof(*res))) return E_POINTER;
        VARIANT out{};
        tt_VariantInit(&out);
        out.vt = VT_R8;
        out.dblVal = v;
        if (!tt_poke_copy(res, &out, sizeof(out))) return E_POINTER;
    }
    return S_OK;
}

static HRESULT ds_disp_ret_bstr(VARIANT *res, BSTR v)
{
    if (res) {
        if (!tt_mem_writable(res, sizeof(*res))) { if (v) tt_SysFreeString(v); return E_POINTER; }
        VARIANT out{};
        tt_VariantInit(&out);
        out.vt = VT_BSTR;
        out.bstrVal = v;
        if (!tt_poke_copy(res, &out, sizeof(out))) { if (v) tt_SysFreeString(v); return E_POINTER; }
    } else if (v) {
        tt_SysFreeString(v);
    }
    return S_OK;
}

HRESULT VideoWindowImpl::GetIDsOfNames(const GUID &iid, WCHAR **names, UINT n, LCID, DISPID *ids)
{
    static const DsDispEntry k_vw[] = {
        { "Caption", 1 }, { "WindowStyle", 2 }, { "WindowStyleEx", 3 }, { "AutoShow", 4 },
        { "WindowState", 5 }, { "BackgroundPalette", 6 }, { "Visible", 7 }, { "Left", 8 },
        { "Width", 9 }, { "Top", 10 }, { "Height", 11 }, { "Owner", 12 }, { "MessageDrain", 13 },
        { "BorderColor", 14 }, { "FullScreenMode", 15 }, { "SetWindowForeground", 16 },
        { "NotifyOwnerMessage", 17 }, { "SetWindowPosition", 18 }, { "GetWindowPosition", 19 },
        { "GetMinIdealImageSize", 20 }, { "GetMaxIdealImageSize", 21 }, { "GetRestorePosition", 22 },
        { "HideCursor", 23 }, { "IsCursorHidden", 24 }
    };
    return ds_disp_get_ids(k_vw, sizeof(k_vw) / sizeof(k_vw[0]), iid, names, n, ids);
}

HRESULT VideoWindowImpl::Invoke(DISPID id, const GUID &iid, LCID, WORD flags, DISPPARAMS *p, VARIANT *res, EXCEPINFO *, UINT *)
{
    const GUID *piid = tt_refiid_ptr(iid);
    if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
    if (!(*piid == GUID_NULL_)) return (HRESULT)0x80020001u;
    bool is_put = (flags & (4 /* DISPATCH_PROPERTYPUT */ | 8 /* DISPATCH_PROPERTYPUTREF */)) != 0;
    bool is_get = (flags & 2 /* DISPATCH_PROPERTYGET */) != 0;
    bool is_call = (flags & 1 /* DISPATCH_METHOD */) != 0;
    LONG v = 0;
    LONG_PTR vp = 0;
    HRESULT hr = S_OK;
    switch (id) {
    case 1:
        if (is_put) {
            VARIANT src{};
            if (!ds_disp_get_var_arg(p, 0, &src))
                return (HRESULT)0x8002000Eu; /* DISP_E_BADPARAMCOUNT */
            VARIANT s{}; tt_VariantInit(&s);
            if (tt_VariantChangeType(&s, &src, 0, VT_BSTR) < 0) return DISP_E_TYPEMISMATCH;
            hr = put_Caption(s.bstrVal);
            tt_VariantClear(&s);
            return hr;
        }
        if (is_get || is_call) { BSTR b = nullptr; hr = get_Caption(&b); return hr < 0 ? hr : ds_disp_ret_bstr(res, b); }
        return DISP_E_MEMBERNOTFOUND;
#define VW_LONG_PROP(ID, NAME) \
    case ID: \
        if (is_put) { if (!ds_disp_get_long_arg(p, 0, &v)) return DISP_E_TYPEMISMATCH; return put_##NAME(v); } \
        if (is_get || is_call) { hr = get_##NAME(&v); return hr < 0 ? hr : ds_disp_ret_long(res, v); } \
        return DISP_E_MEMBERNOTFOUND;
    VW_LONG_PROP(2, WindowStyle)   VW_LONG_PROP(3, WindowStyleEx) VW_LONG_PROP(4, AutoShow)
    VW_LONG_PROP(5, WindowState)   VW_LONG_PROP(6, BackgroundPalette) VW_LONG_PROP(7, Visible)
    VW_LONG_PROP(8, Left)          VW_LONG_PROP(9, Width)         VW_LONG_PROP(10, Top)
    VW_LONG_PROP(11, Height)       VW_LONG_PROP(14, BorderColor)  VW_LONG_PROP(15, FullScreenMode)
#undef VW_LONG_PROP
    case 12:
        if (is_put) { if (!ds_disp_get_ptr_arg(p, 0, &vp)) return DISP_E_TYPEMISMATCH; return put_Owner((OAHWND)vp); }
        if (is_get || is_call) { OAHWND o = 0; hr = get_Owner(&o); return hr < 0 ? hr : ds_disp_ret_ptr(res, (LONG_PTR)o); }
        return DISP_E_MEMBERNOTFOUND;
    case 13:
        if (is_put) { if (!ds_disp_get_ptr_arg(p, 0, &vp)) return DISP_E_TYPEMISMATCH; return put_MessageDrain((OAHWND)vp); }
        if (is_get || is_call) { OAHWND o = 0; hr = get_MessageDrain(&o); return hr < 0 ? hr : ds_disp_ret_ptr(res, (LONG_PTR)o); }
        return DISP_E_MEMBERNOTFOUND;
    case 16:
        if (!ds_disp_get_long_arg(p, 0, &v)) return DISP_E_TYPEMISMATCH;
        return SetWindowForeground(v);
    case 17: {
        LONG_PTR h = 0, w = 0, l = 0; LONG m = 0;
        if (!ds_disp_get_ptr_arg(p, 0, &h) || !ds_disp_get_long_arg(p, 1, &m) ||
            !ds_disp_get_ptr_arg(p, 2, &w) || !ds_disp_get_ptr_arg(p, 3, &l)) return DISP_E_TYPEMISMATCH;
        return NotifyOwnerMessage((OAHWND)h, m, w, l);
    }
    case 18: {
        LONG l = 0, t = 0, w = 0, h = 0;
        if (!ds_disp_get_long_arg(p, 0, &l) || !ds_disp_get_long_arg(p, 1, &t) ||
            !ds_disp_get_long_arg(p, 2, &w) || !ds_disp_get_long_arg(p, 3, &h)) return DISP_E_TYPEMISMATCH;
        return SetWindowPosition(l, t, w, h);
    }
    case 23:
        if (!ds_disp_get_long_arg(p, 0, &v)) return DISP_E_TYPEMISMATCH;
        return HideCursor(v);
    case 24:
        hr = IsCursorHidden(&v);
        return hr < 0 ? hr : ds_disp_ret_long(res, v);
    default:
        return DISP_E_MEMBERNOTFOUND;
    }
}

HRESULT BasicVideoImpl::GetIDsOfNames(const GUID &iid, WCHAR **names, UINT n, LCID, DISPID *ids)
{
    static const DsDispEntry k_bv[] = {
        { "AvgTimePerFrame", 1 }, { "BitRate", 2 }, { "BitErrorRate", 3 }, { "VideoWidth", 4 },
        { "VideoHeight", 5 }, { "SourceLeft", 6 }, { "SourceWidth", 7 }, { "SourceTop", 8 },
        { "SourceHeight", 9 }, { "DestinationLeft", 10 }, { "DestinationWidth", 11 },
        { "DestinationTop", 12 }, { "DestinationHeight", 13 }, { "SetSourcePosition", 14 },
        { "SetDefaultSourcePosition", 15 }, { "SetDestinationPosition", 16 },
        { "SetDefaultDestinationPosition", 17 }, { "IsUsingDefaultSource", 18 },
        { "IsUsingDefaultDestination", 19 }
    };
    return ds_disp_get_ids(k_bv, sizeof(k_bv) / sizeof(k_bv[0]), iid, names, n, ids);
}

HRESULT BasicVideoImpl::Invoke(DISPID id, const GUID &iid, LCID, WORD flags, DISPPARAMS *p, VARIANT *res, EXCEPINFO *, UINT *)
{
    const GUID *piid = tt_refiid_ptr(iid);
    if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
    if (!(*piid == GUID_NULL_)) return (HRESULT)0x80020001u;
    bool is_put = (flags & (4 | 8)) != 0;
    bool is_get = (flags & 2) != 0;
    bool is_call = (flags & 1) != 0;
    LONG v = 0;
    HRESULT hr = S_OK;
    switch (id) {
    case 1: { REFTIME t = 0; hr = get_AvgTimePerFrame(&t); return hr < 0 ? hr : ds_disp_ret_double(res, t); }
    case 2: hr = get_BitRate(&v); return hr < 0 ? hr : ds_disp_ret_long(res, v);
    case 3: hr = get_BitErrorRate(&v); return hr < 0 ? hr : ds_disp_ret_long(res, v);
    case 4: hr = get_VideoWidth(&v); return hr < 0 ? hr : ds_disp_ret_long(res, v);
    case 5: hr = get_VideoHeight(&v); return hr < 0 ? hr : ds_disp_ret_long(res, v);
#define BV_LONG_PROP(ID, NAME) \
    case ID: \
        if (is_put) { if (!ds_disp_get_long_arg(p, 0, &v)) return DISP_E_TYPEMISMATCH; return put_##NAME(v); } \
        if (is_get || is_call) { hr = get_##NAME(&v); return hr < 0 ? hr : ds_disp_ret_long(res, v); } \
        return DISP_E_MEMBERNOTFOUND;
    BV_LONG_PROP(6, SourceLeft)      BV_LONG_PROP(7, SourceWidth)
    BV_LONG_PROP(8, SourceTop)       BV_LONG_PROP(9, SourceHeight)
    BV_LONG_PROP(10, DestinationLeft) BV_LONG_PROP(11, DestinationWidth)
    BV_LONG_PROP(12, DestinationTop)  BV_LONG_PROP(13, DestinationHeight)
#undef BV_LONG_PROP
    case 14: {
        LONG l = 0, t = 0, w = 0, h = 0;
        if (!ds_disp_get_long_arg(p, 0, &l) || !ds_disp_get_long_arg(p, 1, &t) ||
            !ds_disp_get_long_arg(p, 2, &w) || !ds_disp_get_long_arg(p, 3, &h)) return DISP_E_TYPEMISMATCH;
        return SetSourcePosition(l, t, w, h);
    }
    case 15: return SetDefaultSourcePosition();
    case 16: {
        LONG l = 0, t = 0, w = 0, h = 0;
        if (!ds_disp_get_long_arg(p, 0, &l) || !ds_disp_get_long_arg(p, 1, &t) ||
            !ds_disp_get_long_arg(p, 2, &w) || !ds_disp_get_long_arg(p, 3, &h)) return DISP_E_TYPEMISMATCH;
        return SetDestinationPosition(l, t, w, h);
    }
    case 17: return SetDefaultDestinationPosition();
    case 18: return IsUsingDefaultSource();
    case 19: return IsUsingDefaultDestination();
    default: return DISP_E_MEMBERNOTFOUND;
    }
}

TT_NOSP HRESULT VideoWindowImpl::get_FullScreenMode(LONG *v)
{
    if (!r->connected_()) return VFW_E_NOT_CONNECTED;
    if (!v || !tt_mem_writable(v, sizeof(*v))) return E_POINTER;
    return dsr_poke_long(v, 0);
}
HRESULT VideoWindowImpl::put_FullScreenMode(LONG)
{
    /* Win11 26100 (Wave F9 / #39b): renderer IVideoWindow::put_FullScreenMode returns E_NOTIMPL
     * (FilterGraph's IVideoWindow implements fullscreen switching). */
    return E_NOTIMPL;
}
HRESULT VideoWindowImpl::SetWindowForeground(LONG focus)
{
    if (!r->hwnd_ || !r->connected_()) return VFW_E_NOT_CONNECTED;
    if (focus != 0 && focus != -1) return E_INVALIDARG;
    if (focus) {
        w32.SetWindowPos(r->hwnd_, nullptr /* HWND_TOP */, 0, 0, 0, 0, SWP_NOMOVE_ | SWP_NOSIZE_);
        w32.SetForegroundWindow(r->hwnd_);
        w32.SetFocus(r->hwnd_);
    } else {
        w32.SetWindowPos(r->hwnd_, nullptr /* HWND_TOP */, 0, 0, 0, 0, SWP_NOMOVE_ | SWP_NOSIZE_ | SWP_NOACTIVATE_);
    }
    return S_OK;
}
HRESULT VideoWindowImpl::NotifyOwnerMessage(OAHWND, LONG msg, LONG_PTR w, LONG_PTR l)
{
    if (!r->hwnd_) return S_OK;
    if (msg == 0x0015 /* WM_SYSCOLORCHANGE */ || msg == 0x0311 /* WM_PALETTECHANGED */ ||
        msg == 0x0310 /* WM_PALETTEISCHANGING */ || msg == 0x007E /* WM_DISPLAYCHANGE */ ||
        msg == 0x001B /* WM_DEVMODECHANGE */ || msg == 0x030F /* WM_QUERYNEWPALETTE */) {
        w32.SendMessageW(r->hwnd_, (UINT)msg, (WPARAM)w, (LPARAM)l);
    }
    return S_OK;
}
HRESULT VideoWindowImpl::SetWindowPosition(LONG l, LONG t, LONG w, LONG h)
{
    if (!r->hwnd_ || !r->connected_()) return VFW_E_NOT_CONNECTED;
    if (w < 0 || h < 0) return E_INVALIDARG;
    move_window(r->hwnd_, l, t, w, h);
    return S_OK;
}
TT_NOSP HRESULT VideoWindowImpl::GetWindowPosition(LONG *l, LONG *t, LONG *w, LONG *h)
{
    if (!l || !t || !w || !h ||
        !tt_mem_writable(l, sizeof(*l)) || !tt_mem_writable(t, sizeof(*t)) ||
        !tt_mem_writable(w, sizeof(*w)) || !tt_mem_writable(h, sizeof(*h)))
        return E_POINTER;
    if (!r->hwnd_ || !r->connected_()) return VFW_E_NOT_CONNECTED;
    RECT rc = window_rect(r->hwnd_);
    if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(l), (uint32_t)rc.left) ||
        !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(t), (uint32_t)rc.top) ||
        !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(w), (uint32_t)(rc.right - rc.left)) ||
        !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(h), (uint32_t)(rc.bottom - rc.top)))
        return E_POINTER;
    return S_OK;
}
/* Win11: the VMRs have no ideal size while stopped */
static bool vmr_stopped(VideoRenderer *r)
{
    if (r->kind_ != KIND_VMR7 && r->kind_ != KIND_VMR9) return false;
    tt::UnwindLock l(r->lock_);
    return r->state_ == State_Stopped;
}
TT_NOSP HRESULT VideoWindowImpl::GetMinIdealImageSize(LONG *w, LONG *h)
{
    if (!w || !h || !tt_mem_writable(w, sizeof(*w)) || !tt_mem_writable(h, sizeof(*h))) return E_POINTER;
    if (!r->connected_()) return VFW_E_NOT_CONNECTED;
    if (vmr_stopped(r)) return VFW_E_WRONG_STATE;
    LONG vw = r->kind_ == KIND_VMR9 ? 1 : r->w_;
    LONG vh = r->kind_ == KIND_VMR9 ? 1 : r->h_;
    if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(w), (uint32_t)vw) ||
        !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(h), (uint32_t)vh))
        return E_POINTER;
    return S_OK;
}
HRESULT VideoWindowImpl::GetMaxIdealImageSize(LONG *w, LONG *h)
{
    if (!w || !h || !tt_mem_writable(w, sizeof(*w)) || !tt_mem_writable(h, sizeof(*h))) return E_POINTER;
    if (!r->connected_()) return VFW_E_NOT_CONNECTED;
    if (vmr_stopped(r)) return VFW_E_WRONG_STATE;
    LONG vw = r->kind_ == KIND_VMR9 ? w32.GetSystemMetrics(0) + 1 : r->w_;
    LONG vh = r->kind_ == KIND_VMR9 ? w32.GetSystemMetrics(1) + 1 : r->h_;
    if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(w), (uint32_t)vw) ||
        !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(h), (uint32_t)vh))
        return E_POINTER;
    return S_OK;
}
HRESULT VideoWindowImpl::GetRestorePosition(LONG *l, LONG *t, LONG *w, LONG *h) { return GetWindowPosition(l, t, w, h); }
HRESULT VideoWindowImpl::HideCursor(LONG hide)
{
    if (!r->hwnd_ || !r->connected_()) return VFW_E_NOT_CONNECTED;
    if (hide != 0 && hide != -1) return E_INVALIDARG;
    if ((hide != 0) != (r->cursor_hidden_ != 0)) w32.ShowCursor(hide ? FALSE : TRUE);
    r->cursor_hidden_ = hide;
    return S_OK;
}
TT_NOSP HRESULT VideoWindowImpl::IsCursorHidden(LONG *hidden) { VW_CHECK(hidden); return dsr_poke_long(hidden, r->cursor_hidden_); }

/* ---- IBasicVideo ---- */
#define BV_CHECK(p) if (!(p) || !tt_mem_writable((p), sizeof(*(p)))) return E_POINTER; if (!r->connected_()) return VFW_E_NOT_CONNECTED
HRESULT BasicVideoImpl::get_AvgTimePerFrame(REFTIME *t)
{
    if (!t || !tt_mem_writable(t, sizeof(*t))) return E_POINTER;
    REFTIME val = 0;
    {
        tt::UnwindLock l(r->lock_);
        if (!r->connected_()) return VFW_E_NOT_CONNECTED;
        val = mt_frame_time(&r->in_->mt_) / 1e7;
    }
    return tt_poke_copy(t, &val, sizeof val) ? S_OK : E_POINTER;
}
HRESULT BasicVideoImpl::get_BitRate(LONG *v)
{
    if (!v || !tt_mem_writable(v, sizeof(*v))) return E_POINTER;
    LONG val = 0;
    {
        tt::UnwindLock l(r->lock_);
        if (!r->connected_()) return VFW_E_NOT_CONNECTED;
        const AM_MEDIA_TYPE &mt = r->in_->mt_;
        if (mt.formattype == FORMAT_VideoInfo && mt.pbFormat && mt.cbFormat >= sizeof(VIDEOINFOHEADER_))
            val = (LONG)((VIDEOINFOHEADER_ *)mt.pbFormat)->dwBitRate;
        else if (mt.formattype == FORMAT_VideoInfo2 && mt.pbFormat && mt.cbFormat >= sizeof(VIDEOINFOHEADER2_))
            val = (LONG)((VIDEOINFOHEADER2_ *)mt.pbFormat)->dwBitRate;
    }
    return dsr_poke_long(v, val);
}
HRESULT BasicVideoImpl::get_BitErrorRate(LONG *v)
{
    if (!v || !tt_mem_writable(v, sizeof(*v))) return E_POINTER;
    LONG val = 0;
    {
        tt::UnwindLock l(r->lock_);
        if (!r->connected_()) return VFW_E_NOT_CONNECTED;
        const AM_MEDIA_TYPE &mt = r->in_->mt_;
        if (mt.formattype == FORMAT_VideoInfo && mt.pbFormat && mt.cbFormat >= sizeof(VIDEOINFOHEADER_))
            val = (LONG)((VIDEOINFOHEADER_ *)mt.pbFormat)->dwBitErrorRate;
        else if (mt.formattype == FORMAT_VideoInfo2 && mt.pbFormat && mt.cbFormat >= sizeof(VIDEOINFOHEADER2_))
            val = (LONG)((VIDEOINFOHEADER2_ *)mt.pbFormat)->dwBitErrorRate;
    }
    return dsr_poke_long(v, val);
}
TT_NOSP HRESULT BasicVideoImpl::get_VideoWidth(LONG *v) { BV_CHECK(v); return dsr_poke_long(v, r->w_); }
TT_NOSP HRESULT BasicVideoImpl::get_VideoHeight(LONG *v) { BV_CHECK(v); return dsr_poke_long(v, r->h_); }
HRESULT BasicVideoImpl::SetSourcePosition(LONG l, LONG t, LONG w, LONG h)
{
    if (!r->connected_()) return VFW_E_NOT_CONNECTED;
    if (l < 0 || t < 0 || w <= 0 || h <= 0) return E_INVALIDARG;
    tt::ScopedLock lk(r->frame_lock_);
    if ((int64_t)l + (int64_t)w > (int64_t)r->w_ || (int64_t)t + (int64_t)h > (int64_t)r->h_) return E_INVALIDARG;
    r->src_ = { l, t, l + w, t + h };
    r->norm_src_set_ = false;
    r->src_default_ = !l && !t && w == r->w_ && h == r->h_;   /* Win11: the whole frame is the default source */
    return S_OK;
}
TT_NOSP HRESULT BasicVideoImpl::GetSourcePosition(LONG *l, LONG *t, LONG *w, LONG *h)
{
    if (!l || !t || !w || !h) return E_POINTER;
    if (!r->connected_()) return VFW_E_NOT_CONNECTED;
    const RECT rc = tt::locked_copy(r->frame_lock_, r->src_);
    if (!tt_mem_writable(l, sizeof(*l))) { tt_raise_av(true, l); return E_POINTER; }
    if (!tt_mem_writable(t, sizeof(*t))) { tt_raise_av(true, t); return E_POINTER; }
    if (!tt_mem_writable(w, sizeof(*w))) { tt_raise_av(true, w); return E_POINTER; }
    if (!tt_mem_writable(h, sizeof(*h))) { tt_raise_av(true, h); return E_POINTER; }
    if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(l), (uint32_t)rc.left)) { tt_raise_av(true, l); return E_POINTER; }
    if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(t), (uint32_t)rc.top)) { tt_raise_av(true, t); return E_POINTER; }
    if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(w), (uint32_t)(rc.right - rc.left))) { tt_raise_av(true, w); return E_POINTER; }
    if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(h), (uint32_t)(rc.bottom - rc.top))) { tt_raise_av(true, h); return E_POINTER; }
    return S_OK;
}
HRESULT BasicVideoImpl::SetDefaultSourcePosition()
{
    if (!r->connected_()) return VFW_E_NOT_CONNECTED;
    tt::ScopedLock lk(r->frame_lock_);
    r->src_ = { 0, 0, r->w_, r->h_ };
    r->norm_src_set_ = false;
    r->src_default_ = true;
    return S_OK;
}
HRESULT BasicVideoImpl::SetDestinationPosition(LONG l, LONG t, LONG w, LONG h)
{
    if (!r->connected_()) return VFW_E_NOT_CONNECTED;
    if (w <= 0 || h <= 0) return E_INVALIDARG;
    tt::ScopedLock lk(r->frame_lock_);
    r->dst_ = { l, t, l + w, t + h };
    r->dst_default_ = false;
    return S_OK;
}
TT_NOSP HRESULT BasicVideoImpl::GetDestinationPosition(LONG *l, LONG *t, LONG *w, LONG *h)
{
    if (!l || !t || !w || !h) return E_POINTER;
    if (!r->connected_()) return VFW_E_NOT_CONNECTED;
    HWND hw = r->windowed() ? r->hwnd_ : r->clip_;
    RECT rc;
    { tt::ScopedLock lk(r->frame_lock_); rc = hw ? r->dest(hw) : r->dst_; }
    if (!tt_mem_writable(l, sizeof(*l))) { tt_raise_av(true, l); return E_POINTER; }
    if (!tt_mem_writable(t, sizeof(*t))) { tt_raise_av(true, t); return E_POINTER; }
    if (!tt_mem_writable(w, sizeof(*w))) { tt_raise_av(true, w); return E_POINTER; }
    if (!tt_mem_writable(h, sizeof(*h))) { tt_raise_av(true, h); return E_POINTER; }
    if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(l), (uint32_t)rc.left)) { tt_raise_av(true, l); return E_POINTER; }
    if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(t), (uint32_t)rc.top)) { tt_raise_av(true, t); return E_POINTER; }
    if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(w), (uint32_t)(rc.right - rc.left))) { tt_raise_av(true, w); return E_POINTER; }
    if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(h), (uint32_t)(rc.bottom - rc.top))) { tt_raise_av(true, h); return E_POINTER; }
    return S_OK;
}
HRESULT BasicVideoImpl::SetDefaultDestinationPosition()
{
    if (!r->connected_()) return VFW_E_NOT_CONNECTED;
    tt::ScopedLock lk(r->frame_lock_);
    r->dst_default_ = true;
    return S_OK;
}
#define BV_SRC(name, get, set) \
    TT_NOSP HRESULT BasicVideoImpl::get_##name(LONG *v) { LONG l, t, w, h; if (!v || !tt_mem_writable(v, sizeof(*v))) return E_POINTER; HRESULT hr = GetSourcePosition(&l, &t, &w, &h); return hr < 0 ? hr : dsr_poke_long(v, get); } \
    TT_NOSP HRESULT BasicVideoImpl::put_##name(LONG v) { LONG l, t, w, h; HRESULT hr = GetSourcePosition(&l, &t, &w, &h); if (hr < 0) return hr; set; return SetSourcePosition(l, t, w, h); }
BV_SRC(SourceLeft, l, l = v)
BV_SRC(SourceTop, t, t = v)
BV_SRC(SourceWidth, w, w = v)
BV_SRC(SourceHeight, h, h = v)
#define BV_DST(name, get, set) \
    TT_NOSP HRESULT BasicVideoImpl::get_##name(LONG *v) { LONG l, t, w, h; if (!v || !tt_mem_writable(v, sizeof(*v))) return E_POINTER; HRESULT hr = GetDestinationPosition(&l, &t, &w, &h); return hr < 0 ? hr : dsr_poke_long(v, get); } \
    TT_NOSP HRESULT BasicVideoImpl::put_##name(LONG v) { LONG l, t, w, h; HRESULT hr = GetDestinationPosition(&l, &t, &w, &h); if (hr < 0) return hr; set; return SetDestinationPosition(l, t, w, h); }
BV_DST(DestinationLeft, l, l = v)
BV_DST(DestinationTop, t, t = v)
BV_DST(DestinationWidth, w, w = v)
BV_DST(DestinationHeight, h, h = v)
TT_NOSP HRESULT BasicVideoImpl::GetVideoSize(LONG *w, LONG *h)
{
    if (!w || !h || !tt_mem_writable(w, sizeof(*w)) || !tt_mem_writable(h, sizeof(*h))) return E_POINTER;
    if (!r->connected_()) return VFW_E_NOT_CONNECTED;
    if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(w), (uint32_t)r->w_) ||
        !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(h), (uint32_t)r->h_))
        return E_POINTER;
    return S_OK;
}
HRESULT BasicVideoImpl::GetCurrentImage(LONG *size, LONG *image)
{
    if (!size || !tt_mem_writable(size, sizeof(LONG))) return E_POINTER;
    if (!r->connected_()) return VFW_E_NOT_CONNECTED;
    LONG caller_sz = 0;
    if (!tt_peek_copy(&caller_sz, size, sizeof caller_sz)) return E_POINTER;
    if (r->kind_ == KIND_VR) {
        FILTER_STATE st;
        { tt::UnwindLock sl(r->lock_); st = r->state_; }
        auto vr_need_locked = [&](size_t *raw_out, size_t *need_out, DWORD *bpp_out) -> HRESULT {
            DWORD bpp = r->raw_bih_.biBitCount == 8 ? 1 : (r->raw_bih_.biBitCount == 16 || r->raw_bih_.biBitCount == 15) ? 2 : r->raw_bih_.biBitCount == 24 ? 3 : 4;
            uint64_t stride64 = ((uint64_t)(uint32_t)r->raw_bih_.biWidth * bpp + 3u) & ~3ull;
            int64_t bh = r->raw_bih_.biHeight;
            uint64_t ah = (uint64_t)(bh < 0 ? -bh : bh);
            uint64_t raw_sz64 = r->raw_bih_.biSizeImage;
            if (!raw_sz64) {
                if (ah && stride64 > ((uint64_t)INT32_MAX - sizeof(BITMAPINFOHEADER_)) / ah) return E_OUTOFMEMORY;
                raw_sz64 = stride64 * ah;
            }
            if (raw_sz64 > (uint64_t)INT32_MAX - sizeof(BITMAPINFOHEADER_)) return E_OUTOFMEMORY;
            *raw_out = (size_t)raw_sz64;
            *need_out = sizeof(BITMAPINFOHEADER_) + (size_t)raw_sz64;
            *bpp_out = bpp;
            return S_OK;
        };
        size_t raw_sz = 0, need = 0;
        DWORD bpp = 0;
        {
            tt::SysvScopedLock lk(r->frame_lock_);
            HRESULT hr = vr_need_locked(&raw_sz, &need, &bpp);
            if (hr < 0) return hr;
            if (image) {
                if (st != State_Paused) return (HRESULT)0x80040225 /* VFW_E_NOT_PAUSED */;
                const bool whole = r->raw_frame_.empty() && bpp == 4;
                if (whole ? (r->frame_.empty() || r->w_ <= 0 || (uint64_t)r->w_ > SIZE_MAX / 4 || r->frame_.size() < (size_t)r->w_ * 4)
                          : r->raw_frame_.empty())
                    return E_UNEXPECTED;
                if (caller_sz < 0 || (size_t)caller_sz < need) return E_OUTOFMEMORY;
            }
        }
        if (!image) return dsr_poke_long(size, (LONG)need);
        if (!tt_mem_writable(image, need)) return E_POINTER;
        size_t cap = need;
        BYTE *tmp = (BYTE *)malloc(cap);
        if (!tmp) return E_OUTOFMEMORY;
        for (;;) {
            size_t cur_raw = 0, cur_need = 0;
            DWORD cur_bpp = 0;
            bool copied = false;
            {
                tt::SysvScopedLock lk(r->frame_lock_);
                HRESULT hr = vr_need_locked(&cur_raw, &cur_need, &cur_bpp);
                if (hr < 0) { free(tmp); return hr; }
                const bool whole = r->raw_frame_.empty() && cur_bpp == 4;   /* 32 bpp and not cropped: only frame_ is kept, top-down */
                if (whole ? (r->frame_.empty() || r->w_ <= 0 || (uint64_t)r->w_ > SIZE_MAX / 4 || r->frame_.size() < (size_t)r->w_ * 4)
                          : r->raw_frame_.empty()) {
                    free(tmp);
                    return E_UNEXPECTED;
                }
                if (caller_sz < 0 || (size_t)caller_sz < cur_need) { free(tmp); return E_OUTOFMEMORY; }
                if (cur_need <= cap) {
                    memcpy(tmp, &r->raw_bih_, sizeof(BITMAPINFOHEADER_));
                    size_t copy_sz = std::min(cur_raw, whole ? r->frame_.size() : r->raw_frame_.size());
                    if (whole) {
                        const size_t line = (size_t)r->w_ * 4;
                        const size_t rows_sz = (r->frame_.size() / line) * line;
                        copy_sz = std::min(copy_sz, rows_sz);
                        for (size_t at = 0; at < copy_sz; at += line) {
                            size_t chunk = std::min(line, copy_sz - at);
                            size_t src = r->raw_bih_.biHeight > 0 ? rows_sz - line - at : at;
                            memcpy(tmp + sizeof(BITMAPINFOHEADER_) + at, r->frame_.data() + src, chunk);
                        }
                    } else if (copy_sz) memcpy(tmp + sizeof(BITMAPINFOHEADER_), r->raw_frame_.data(), copy_sz);
                    if (copy_sz < cur_raw) memset(tmp + sizeof(BITMAPINFOHEADER_) + copy_sz, 0, cur_raw - copy_sz);
                    copied = true;
                }
            }
            if (copied) { need = cur_need; break; }
            BYTE *ntmp = (BYTE *)realloc(tmp, cur_need);
            if (!ntmp) { free(tmp); return E_OUTOFMEMORY; }
            tmp = ntmp;
            cap = cur_need;
        }
        bool poked = tt_mem_writable(image, need) && tt_probe_poke_copy(image, tmp, need);
        free(tmp);
        if (!poked) return E_POINTER;
        return dsr_poke_long(size, (LONG)need);
    }
    size_t need = 0;
    {
        tt::SysvScopedLock lk(r->frame_lock_);
        if (r->w_ <= 0 || r->h_ <= 0 ||
            (uint64_t)r->w_ * (uint64_t)r->h_ > ((uint64_t)INT32_MAX - sizeof(BITMAPINFOHEADER_)) / 4ull)
            return E_UNEXPECTED;
        need = r->dib_size();
        if (image && (r->frame_.empty() || r->frame_.size() < need - sizeof(BITMAPINFOHEADER_)))
            return E_UNEXPECTED;
    }
    if (!image) return dsr_poke_long(size, (LONG)need);
    if (caller_sz < 0) return E_OUTOFMEMORY;
    if ((size_t)caller_sz < need) {
        if (r->kind_ == KIND_VMR9 || r->kind_ == KIND_VMR7) {
            size_t copy_sz = (size_t)caller_sz;
            if (copy_sz > 0) {
                if (!tt_mem_writable(image, copy_sz)) return E_POINTER;
                BYTE *tmp = (BYTE *)malloc(copy_sz);
                if (!tmp) return E_OUTOFMEMORY;
                size_t got = 0;
                {
                    tt::SysvScopedLock lk(r->frame_lock_);
                    if (r->frame_.empty() || r->w_ <= 0 || r->h_ <= 0 ||
                        (uint64_t)r->w_ * (uint64_t)r->h_ > ((uint64_t)INT32_MAX - sizeof(BITMAPINFOHEADER_)) / 4ull ||
                        r->frame_.size() < (size_t)r->w_ * (size_t)r->h_ * 4) {
                        free(tmp);
                        return E_UNEXPECTED;
                    }
                    BITMAPINFOHEADER_ bih = {};
                    bih.biSize = sizeof bih; bih.biWidth = r->w_; bih.biHeight = r->h_;
                    bih.biPlanes = 1; bih.biBitCount = 32;
                    bih.biSizeImage = (DWORD)((size_t)r->w_ * (size_t)r->h_ * 4);
                    size_t put = std::min(copy_sz, sizeof bih);
                    memcpy(tmp, &bih, put);
                    got = put;
                    const size_t row = (size_t)r->w_ * 4;
                    for (LONG y = 0; y < r->h_ && got < copy_sz; y++) {
                        size_t n = std::min(row, copy_sz - got);
                        memcpy(tmp + got, r->frame_.data() + (size_t)(r->h_ - 1 - y) * row, n);
                        got += n;
                    }
                }
                bool poked = tt_probe_poke_copy(image, tmp, got);
                free(tmp);
                if (!poked) return E_POINTER;
            }
            return S_OK;
        }
        return E_OUTOFMEMORY;
    }
    if (!tt_mem_writable(image, need)) return E_POINTER;
    size_t cap = need;
    BYTE *tmp = (BYTE *)malloc(cap);
    if (!tmp) return E_OUTOFMEMORY;
    for (;;) {
        size_t cur_need = 0;
        bool copied = false;
        {
            tt::SysvScopedLock lk(r->frame_lock_);
            if (r->w_ <= 0 || r->h_ <= 0 ||
                (uint64_t)r->w_ * (uint64_t)r->h_ > ((uint64_t)INT32_MAX - sizeof(BITMAPINFOHEADER_)) / 4ull) {
                free(tmp);
                return E_UNEXPECTED;
            }
            cur_need = r->dib_size();
            if (r->frame_.empty() || r->frame_.size() < cur_need - sizeof(BITMAPINFOHEADER_)) {
                free(tmp);
                return E_UNEXPECTED;
            }
            if ((size_t)caller_sz < cur_need) { free(tmp); return E_OUTOFMEMORY; }
            if (cur_need <= cap) {
                if (!r->make_dib(tmp)) { free(tmp); return E_UNEXPECTED; }
                copied = true;
            }
        }
        if (copied) { need = cur_need; break; }
        BYTE *ntmp = (BYTE *)realloc(tmp, cur_need);
        if (!ntmp) { free(tmp); return E_OUTOFMEMORY; }
        tmp = ntmp;
        cap = cur_need;
    }
    bool poked = tt_mem_writable(image, need) && tt_probe_poke_copy(image, tmp, need);
    free(tmp);
    if (!poked) return E_POINTER;
    return dsr_poke_long(size, (LONG)need);
}
TT_NOSP HRESULT BasicVideoImpl::GetVideoPaletteEntries(LONG, LONG, LONG *got, LONG *)
{
    if (!got || !tt_mem_writable(got, sizeof(*got))) return E_POINTER;
    if (!r->connected_()) return VFW_E_NOT_CONNECTED;
    if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(got), 0u)) return E_POINTER;
    return (HRESULT)0x80040220; /* VFW_E_NO_PALETTE_AVAILABLE: frames are RGB */
}
HRESULT BasicVideoImpl::IsUsingDefaultSource() { if (!r->connected_()) return VFW_E_NOT_CONNECTED; return r->src_default_ ? S_OK : S_FALSE; }
HRESULT BasicVideoImpl::IsUsingDefaultDestination() { if (!r->connected_()) return VFW_E_NOT_CONNECTED; return r->dst_default_ ? S_OK : S_FALSE; }
TT_NOSP HRESULT BasicVideoImpl::GetPreferredAspectRatio(LONG *x, LONG *y)
{
    if (!x || !y || !tt_mem_writable(x, sizeof(*x)) || !tt_mem_writable(y, sizeof(*y))) return E_POINTER;
    if (!r->connected_()) return VFW_E_NOT_CONNECTED;
    if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(x), (uint32_t)r->arx_) ||
        !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(y), (uint32_t)r->ary_))
        return E_POINTER;
    return S_OK;
}

/* ---- IVMRFilterConfig(9) ---- */
HRESULT FilterConfig::SetImageCompositor(tt::IUnknown *c)
{
    if (!c || !tt_probe_com_iface(c)) return E_POINTER;
    tt::CallRefs self_pin;
    r->AddRef();
    self_pin.hold(r);
    if (!tt::com_addref_safe(c)) return E_POINTER;
    VideoRenderer::ApBox *nb = VideoRenderer::ApBox::adopt(c);
    if (!nb) return E_OUTOFMEMORY;
    VideoRenderer::ApBox *old = nullptr;
    {
        tt::UnwindLock l(r->lock_);
        if (r->connected_()) {
            old = nb;
            nb = nullptr;
        } else {
            old = r->img_compositor_;
            r->img_compositor_ = nb;
        }
    }
    if (old) old->unpin();
    return nb ? S_OK : VFW_E_WRONG_STATE;
}
HRESULT FilterConfig::SetNumberOfStreams(DWORD n)
{
    tt::UnwindLock l(r->lock_);
    if (n < 1 || n > 16) return E_INVALIDARG;
    if (r->streams_ || r->connected_()) return VFW_E_WRONG_STATE;
    if (!tt::try_vec_grow(r->pins_, n)) return E_OUTOFMEMORY;
    r->streams_ = n;   /* mixing mode: create VMR Input1..Input{n-1} */
    size_t orig_pins = r->pins_.size();
    for (DWORD i = (DWORD)orig_pins; i < n; ++i) {
        WCHAR nm[32];
        static const char prefix[] = "VMR Input";
        int j = 0;
        for (; prefix[j]; ++j) nm[j] = (WCHAR)prefix[j];
        if (i >= 10) nm[j++] = (WCHAR)('0' + (i / 10));
        nm[j++] = (WCHAR)('0' + (i % 10));
        nm[j] = 0;
        auto *np = new (std::nothrow) RendererPin(r, nm);
        if (!np) {
            while (r->pins_.size() > orig_pins) { delete r->pins_.back(); r->pins_.pop_back(); }
            r->streams_ = 0;
            return E_OUTOFMEMORY;
        }
        r->pins_.push_back(np);
    }
    return S_OK;
}
TT_NOSP HRESULT FilterConfig::GetNumberOfStreams(DWORD *n)
{
    if (!n) return E_POINTER;
    const DWORD c = ds::locked_copy(r->lock_, r->streams_);
    if (!c) return VFW_E_VMR_NOT_IN_MIXER_MODE;   /* without a write: a bad pointer does not raise (Win11 26100) */
    if (!tt_mem_writable(n, sizeof(*n))) return E_POINTER;
    return dsr_poke_dword(n, c);
}
HRESULT FilterConfig::SetRenderingPrefs(DWORD p) { tt::UnwindLock l(r->lock_); r->prefs_ = p; return S_OK; }
TT_NOSP HRESULT FilterConfig::GetRenderingPrefs(DWORD *p)
{
    if (!p) return E_POINTER;
    DWORD v = ds::locked_copy(r->lock_, r->prefs_);
    if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(p), v)) { tt_raise_av(true, p); return E_POINTER; }
    return S_OK;
}
HRESULT FilterConfig::SetRenderingMode(DWORD m)
{
    if (m != VMRMode_Windowed && m != VMRMode_Windowless && m != VMRMode_Renderless) return E_INVALIDARG;
    if (m == VMRMode_Renderless && r->kind_ != KIND_VMR9 && r->kind_ != KIND_VMR7) return E_NOTIMPL;
    {
        tt::UnwindLock l(r->lock_);
        if (r->mode_set_ || r->connected_()) return VFW_E_WRONG_STATE;
        r->mode_ = m;
        r->mode_set_ = true;
    }
    if (m != VMRMode_Windowed) r->destroy_window();
    return S_OK;
}
TT_NOSP HRESULT FilterConfig::GetRenderingMode(DWORD *m)
{
    if (!m) return E_POINTER;
    DWORD v = ds::locked_copy(r->lock_, r->mode_);
    if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(m), v)) { tt_raise_av(true, m); return E_POINTER; }
    return S_OK;
}

/* ---- IVMRWindowlessControl(9) ---- */
TT_NOSP HRESULT WindowlessControl::GetNativeVideoSize(LONG *w, LONG *h, LONG *arw, LONG *arh)
{
    if (!w || !h) return E_POINTER;
    LONG cw, ch, cx, cy;
    { tt::ScopedLock l(r->frame_lock_); cw = r->w_; ch = r->h_; cx = r->arx_; cy = r->ary_; }
    if (!tt_mem_writable(w, sizeof(*w))) { tt_raise_av(true, w); return E_POINTER; }
    if (!tt_mem_writable(h, sizeof(*h))) { tt_raise_av(true, h); return E_POINTER; }
    if (arw && !tt_mem_writable(arw, sizeof(*arw))) { tt_raise_av(true, arw); return E_POINTER; }
    if (arh && !tt_mem_writable(arh, sizeof(*arh))) { tt_raise_av(true, arh); return E_POINTER; }
    if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(w), (uint32_t)cw)) { tt_raise_av(true, w); return E_POINTER; }
    if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(h), (uint32_t)ch)) { tt_raise_av(true, h); return E_POINTER; }
    if (arw && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(arw), (uint32_t)cx)) { tt_raise_av(true, arw); return E_POINTER; }
    if (arh && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(arh), (uint32_t)cy)) { tt_raise_av(true, arh); return E_POINTER; }
    return S_OK;
}
TT_NOSP HRESULT WindowlessControl::GetMinIdealVideoSize(LONG *w, LONG *h)
{
    if (!w || !h) return E_POINTER;
    LONG cw, ch;
    { tt::ScopedLock l(r->frame_lock_); cw = r->w_; ch = r->h_; }
    if (!tt_mem_writable(w, sizeof(*w))) { tt_raise_av(true, w); return E_POINTER; }
    if (!tt_mem_writable(h, sizeof(*h))) { tt_raise_av(true, h); return E_POINTER; }
    if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(w), cw ? 1u : 0u)) { tt_raise_av(true, w); return E_POINTER; }
    if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(h), ch ? 1u : 0u)) { tt_raise_av(true, h); return E_POINTER; }
    return S_OK;
}
HRESULT WindowlessControl::GetMaxIdealVideoSize(LONG *w, LONG *h)
{
    if (!w || !h || !tt_mem_writable(w, sizeof(*w)) || !tt_mem_writable(h, sizeof(*h))) return E_POINTER;
    LONG vw = w32.GetSystemMetrics(0), vh = w32.GetSystemMetrics(1);
    if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(w), (uint32_t)vw) ||
        !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(h), (uint32_t)vh))
        return E_POINTER;
    return S_OK;
}
TT_NOSP HRESULT WindowlessControl::SetVideoPosition(const RECT *src, const RECT *dst)
{
    if (!src && !dst) return E_POINTER;
    RECT s, d;
    if (src) { s = *src; src = &s; }   /* read before the lock: a bad pointer raises in the caller */
    if (dst) { d = *dst; dst = &d; }
    tt::ScopedLock l(r->frame_lock_);
    if (src) {
        if (src->left < 0 || src->top < 0 || src->right <= src->left || src->bottom <= src->top || (r->w_ && (src->right > r->w_ || src->bottom > r->h_))) return E_INVALIDARG;
        r->src_ = *src;
        r->norm_src_set_ = false;
        r->src_default_ = false;
    }
    if (dst) {
        if (dst->right < dst->left || dst->bottom < dst->top) return E_INVALIDARG;
        r->dst_ = *dst;
        r->dst_default_ = false;
    }
    return S_OK;
}
TT_NOSP HRESULT WindowlessControl::GetVideoPosition(RECT *src, RECT *dst)
{
    if (!src && !dst) return E_POINTER;
    RECT s, d;
    { tt::ScopedLock l(r->frame_lock_); s = r->src_; d = r->dst_; }
    if (src && !tt_mem_writable(src, sizeof(*src))) { tt_raise_av(true, src); return E_POINTER; }
    if (dst && !tt_mem_writable(dst, sizeof(*dst))) { tt_raise_av(true, dst); return E_POINTER; }
    if (src && !tt_poke_copy(src, &s, sizeof s)) { tt_raise_av(true, src); return E_POINTER; }
    if (dst && !tt_poke_copy(dst, &d, sizeof d)) { tt_raise_av(true, dst); return E_POINTER; }
    return S_OK;
}
TT_NOSP HRESULT WindowlessControl::GetAspectRatioMode(DWORD *m)
{
    if (!m) return E_POINTER;
    DWORD v = tt::locked_copy(r->frame_lock_, r->ar_mode_);
    if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(m), v)) { tt_raise_av(true, m); return E_POINTER; }
    return S_OK;
}
HRESULT WindowlessControl::SetAspectRatioMode(DWORD m)
{
    if (m > 1) return E_INVALIDARG;
    tt::ScopedLock l(r->frame_lock_);
    r->ar_mode_ = m;
    return S_OK;
}
TT_NOSP HRESULT AspectRatioControl::GetAspectRatioMode(DWORD *m) { return r->wl_.GetAspectRatioMode(m); }
HRESULT AspectRatioControl::SetAspectRatioMode(DWORD m) { return r->wl_.SetAspectRatioMode(m); }
HRESULT WindowlessControl::SetVideoClippingWindow(HWND hwnd)
{
    if (!w32.IsWindow(hwnd)) return E_INVALIDARG;
    tt::UnwindLock l(r->lock_);
    if (r->kind_ == KIND_VMR9 && r->connected_()) return VFW_E_WRONG_STATE;   /* Win11: set before connecting */
    r->clip_ = hwnd;
    if (r->kind_ == KIND_VMR9 && r->mode_ == VMRMode_Windowless && !r->streams_) r->streams_ = 4;
    return S_OK;
}
HRESULT WindowlessControl::RepaintVideo(HWND hwnd, HDC hdc)
{
    if (!hwnd || !hdc) return E_INVALIDARG;
    r->paint(hwnd, hdc);
    return S_OK;
}
HRESULT WindowlessControl::GetCurrentImage(BYTE **dib)
{
    if (!tt::com_clear(dib)) return E_POINTER;
    BYTE *p = nullptr;
    bool ok = false;
    {
        tt::SysvScopedLock l(r->frame_lock_);
        if (r->frame_.empty()) return E_FAIL;
        p = (BYTE *)co_alloc(r->dib_size());
        if (!p) return E_OUTOFMEMORY;
        ok = r->make_dib(p);
    }
    if (!ok) { tt_CoTaskMemFree(p); return E_FAIL; }
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(dib), p)) { tt_CoTaskMemFree(p); return E_POINTER; }
    return S_OK;
}
HRESULT WindowlessControl::SetBorderColor(DWORD c) { tt::ScopedLock l(r->frame_lock_); r->border_ = c; return S_OK; }
TT_NOSP HRESULT WindowlessControl::GetBorderColor(DWORD *c) { if (!c || !tt_mem_writable(c, sizeof(*c))) return E_POINTER; return dsr_poke_dword(c, tt::locked_copy(r->frame_lock_, r->border_)); }
HRESULT WindowlessControl::SetColorKey(DWORD c) { r->color_key_ = c; return S_OK; }
TT_NOSP HRESULT WindowlessControl::GetColorKey(DWORD *c) { if (!c || !tt_mem_writable(c, sizeof(*c))) return E_POINTER; return dsr_poke_dword(c, r->color_key_); }

/* ---- IVMRSurfaceAllocatorNotify9 ---- */
HRESULT AllocNotify::QueryInterface(const GUID &iid, void **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    const GUID *piid = tt_refiid_ptr(iid);
    if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
    if (*piid == IID_IUnknown || *piid == IID_IVMRSurfaceAllocatorNotify9)
        return tt::com_publish(out, static_cast<IVMRSurfaceAllocatorNotify9_ *>(this), this);
    Notify9Pin pin(state_);
    return pin.r ? pin.r->QueryInterface(*piid, out) : E_NOINTERFACE;
}
HRESULT AllocNotify::AdviseSurfaceAllocator(DWORD_PTR id, IVMRSurfaceAllocator9_ *a)
{
    Notify9Pin pin(state_);
    VideoRenderer *r = pin.r;
    if (!r) return E_FAIL;
    VideoRenderer::ApBox *new_alloc = nullptr;
    if (a) {
        a->AddRef();
        new_alloc = VideoRenderer::ApBox::adopt(a);
        if (!new_alloc) return E_OUTOFMEMORY;
    }
    VideoRenderer::ApBox *old_pres = nullptr;
    VideoRenderer::ApBox *old_alloc = nullptr;
    bool wrong_state = false;
    {
        tt::UnwindLock l(r->lock_);
        tt::SysvScopedLock p(r->present_lock_);
        if (r->connected_()) {
            wrong_state = true;
            old_alloc = new_alloc;
        } else {
            old_pres = r->presenter_box_;
            r->presenter_box_ = nullptr;
            old_alloc = r->alloc9_box_;
            r->alloc9_box_ = new_alloc;
            r->alloc_id_ = id;
            r->alloc9_terminated_ = false;
        }
    }
    if (old_pres) old_pres->unpin();
    if (old_alloc) old_alloc->unpin();
    return wrong_state ? VFW_E_WRONG_STATE : S_OK;
}
HRESULT AllocNotify::SetD3DDevice(IDirect3DDevice9_ *d, HMONITOR)
{
    Notify9Pin pin(state_);
    VideoRenderer *r = pin.r;
    if (!r) return E_FAIL;
    if (!d) return E_POINTER;
    /* frames are uploaded from the streaming thread: Windows requires a D3DCREATE_MULTITHREADED device.
     * Without it DXVK does not lock the device, so the uploads race the game's own calls (our lock only
     * serialises the VMR's); see docs/IMPORT_GAPS.md */
    struct { UINT adapter, type; HWND focus; DWORD behavior; } cp = {};
    bool warn_mt = (d->GetCreationParameters(&cp) >= 0 && !(cp.behavior & 0x4 /* D3DCREATE_MULTITHREADED */));
    d->AddRef();
    VideoRenderer::ApBox *new_dev = VideoRenderer::ApBox::adopt(d);
    if (!new_dev) return E_OUTOFMEMORY;
    VideoRenderer::ApBox *old_dev = nullptr;
    IDirect3DSurface9_ *old_staging = nullptr;
    {
        tt::SysvScopedLock p(r->present_lock_);   /* not lock_: see present_lock_ */
        if (warn_mt && !r->warned_mt_) {
            r->warned_mt_ = true;
            tt_log("dshow: VMR-9 renderless with a Direct3D 9 device not created D3DCREATE_MULTITHREADED: frame uploads may race the game's rendering\n");
        }
        old_dev = r->dev_box_;
        r->dev_box_ = new_dev;
        old_staging = r->staging_;
        r->staging_ = nullptr;
    }
    if (old_staging) old_staging->Release();
    if (old_dev) old_dev->unpin();
    return S_OK;
}
HRESULT AllocNotify::ChangeD3DDevice(IDirect3DDevice9_ *d, HMONITOR m)
{
    Notify9Pin pin(state_);
    VideoRenderer *r = pin.r;
    if (!r) return E_FAIL;
    if (!d) return E_POINTER;
    (void)m;
    struct { UINT adapter, type; HWND focus; DWORD behavior; } cp = {};
    bool warn_mt = (d->GetCreationParameters(&cp) >= 0 && !(cp.behavior & 0x4 /* D3DCREATE_MULTITHREADED */));
    d->AddRef();
    VideoRenderer::ApBox *new_dev = VideoRenderer::ApBox::adopt(d);
    if (!new_dev) return E_OUTOFMEMORY;
    VideoRenderer::ApBox *old_dev = nullptr;
    IDirect3DSurface9_ *old_staging = nullptr;
    HRESULT hr = S_OK;
    VideoRenderer::ApBox *reinit_alloc = nullptr;
    DWORD_PTR reinit_id = 0;
    bool need_term = false;
    DsrRefPtr<VideoRenderer::Surfaces9Box> old_surfs9;
    {
        tt::SysvScopedLock p(r->present_lock_);   /* not lock_: called from PresentImage on the streaming thread */
        if (warn_mt && !r->warned_mt_) {
            r->warned_mt_ = true;
            tt_log("dshow: VMR-9 renderless with a Direct3D 9 device not created D3DCREATE_MULTITHREADED: frame uploads may race the game's rendering\n");
        }
        old_dev = r->dev_box_;
        r->dev_box_ = new_dev;
        old_staging = r->staging_;
        r->staging_ = nullptr;
        if (r->ap_connected_ && r->alloc9_box_) {
            old_surfs9.swap(r->surfaces9_);
            reinit_alloc = r->alloc9_box_;
            reinit_alloc->pin();
            reinit_id = r->alloc_id_;
            r->surfaces_ = 0;
            need_term = !r->alloc9_terminated_;
            r->alloc9_terminated_ = true;
        }
    }
    tt::CallRefs refs;
    if (old_dev) refs.hold(old_dev, [](void *x) { static_cast<VideoRenderer::ApBox *>(x)->unpin(); });
    if (old_staging) refs.hold(old_staging, [](void *x) { tt::com_release_safe(static_cast<IDirect3DSurface9_ *>(x)); });
    if (reinit_alloc) refs.hold(reinit_alloc, [](void *x) { static_cast<VideoRenderer::ApBox *>(x)->unpin(); });
    old_surfs9.reset();
    if (reinit_alloc) {
        if (need_term) { tt::AppCall app; static_cast<IVMRSurfaceAllocator9_ *>(reinit_alloc->p)->TerminateDevice(reinit_id); }
        refs.undo(reinit_alloc);
        hr = r->init_device();
    }
    return hr;
}
HRESULT AllocNotify::AllocateSurfaceHelper(VMR9AllocationInfo *info, DWORD *n, IDirect3DSurface9_ **s)
{
    {
        Notify9Pin pin(state_);
        if (!pin.r) return E_FAIL;
    }
    if (!info || !n || !s || !tt_mem_writable(info, sizeof(*info)) || !tt_mem_writable(n, sizeof(*n))) return E_POINTER;
    VMR9AllocationInfo loc{};
    DWORD req_n = 0;
    if (!tt_peek_copy(&loc, info, sizeof(loc)) || !tt_peek_copy(&req_n, n, sizeof(req_n))) return E_POINTER;
    if (!req_n || !loc.dwWidth || !loc.dwHeight) return E_INVALIDARG;
    constexpr DWORD offscreen_texture = VMR9AllocFlag_OffscreenSurface | VMR9AllocFlag_TextureSurface;
    if ((loc.dwFlags & offscreen_texture) == offscreen_texture) return E_INVALIDARG;   /* Win11: one kind of surface */
    tt::CallRefs refs;
    tt::BoxVec<IDirect3DSurface9_ *> staged_box;
    VideoRenderer::ApBox *dev_b = nullptr;
    {
        Notify9Pin pin(state_);
        VideoRenderer *r = pin.r;
        if (!r) return E_FAIL;
        tt::SysvScopedLock p(r->present_lock_);
        dev_b = r->dev_box_;
        if (dev_b) dev_b->pin();
    }
    if (!dev_b) return E_FAIL;
    refs.hold(dev_b, [](void *x) { static_cast<VideoRenderer::ApBox *>(x)->unpin(); });
    /* Win11: fewer buffers than MinBuffers allocates none and succeeds (checked after device presence) */
    if (req_n < loc.MinBuffers) { return tt::com_poke_u32_ms((uint32_t *)n, 0u) ? S_OK : E_POINTER; }
    size_t s_bytes = 0;
    if (!tt::checked_mul((size_t)req_n, sizeof(*s), &s_bytes) || !tt_mem_writable(s, s_bytes)) return E_POINTER;
    if (!staged_box.v || !tt::try_vec_grow(*staged_box.v, (size_t)req_n)) return E_OUTOFMEMORY;
    auto &staged = *staged_box.v;
    staged.resize((size_t)req_n, nullptr);
    IDirect3DDevice9_ *dev = static_cast<IDirect3DDevice9_ *>(dev_b->p);
    if (!loc.Format) {
        loc.Format = D3DFMT_X8R8G8B8;   /* Win11 reports the format it picked */
        (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(&info->Format), loc.Format);
    }
    UINT fmt = loc.Format;
    auto rel_com = [](void *x) { tt::com_release_safe(static_cast<tt::IUnknown *>(x)); };
    for (DWORD i = 0; i < req_n; i++) {
        HRESULT hr = E_FAIL;
        IDirect3DSurface9_ *sf = nullptr;
        if (loc.dwFlags & VMR9AllocFlag_TextureSurface) {
            IDirect3DTexture9_ *t = nullptr;
            /* Win11: a plain texture is D3DUSAGE_DYNAMIC (the VMR writes it from the CPU) */
            DWORD usage = (loc.dwFlags & VMR9AllocFlag_3DRenderTarget) ? 1 /* D3DUSAGE_RENDERTARGET */ : 0x200 /* D3DUSAGE_DYNAMIC */;
            if (tt_probe_com_slots(dev, { 23 })) {
                tt::AppCall app;
                hr = dev->CreateTexture(loc.dwWidth, loc.dwHeight, 1, usage, fmt, loc.Pool, &t, nullptr);
            }
            if (hr >= 0 && t) {
                refs.hold(t, rel_com);
                if (tt_probe_com_slots(t, { 18 })) {
                    tt::AppCall app;
                    hr = t->GetSurfaceLevel(0, &sf);
                } else hr = E_POINTER;
                if (hr >= 0 && sf) refs.hold(sf, rel_com);
                refs.undo(t);
            }
        } else if (loc.dwFlags & VMR9AllocFlag_3DRenderTarget) {
            if (tt_probe_com_slots(dev, { 28 })) {
                tt::AppCall app;
                hr = dev->CreateRenderTarget(loc.dwWidth, loc.dwHeight, fmt, 0, 0, TRUE, &sf, nullptr);
            }
            if (hr >= 0 && sf) refs.hold(sf, rel_com);
        } else {
            if (tt_probe_com_slots(dev, { 36 })) {
                tt::AppCall app;
                hr = dev->CreateOffscreenPlainSurface(loc.dwWidth, loc.dwHeight, fmt, loc.Pool, &sf, nullptr);
            }
            if (hr >= 0 && sf) refs.hold(sf, rel_com);
        }
        if (hr < 0 || !sf) {
            tt_poke_zero_rollback(s, s_bytes);
            (void)tt::com_poke_u32_ms((uint32_t *)n, 0u);   /* Win11: no surfaces on failure */
            return hr < 0 ? hr : E_FAIL;
        }
        staged[i] = sf;
    }
    if (!tt_poke_copy(s, staged.data(), s_bytes)) {
        (void)tt::com_poke_u32_ms((uint32_t *)n, 0u);
        tt_poke_zero_rollback(s, s_bytes);
        return E_POINTER;
    }
    for (DWORD i = 0; i < req_n; i++) refs.give(staged[i]);
    return S_OK;
}
HRESULT AllocNotify::NotifyEvent(LONG code, LONG_PTR p1, LONG_PTR p2)
{
    Notify9Pin pin(state_);
    if (!pin.r) return E_FAIL;
    pin.r->notify(code, p1, p2);
    return S_OK;
}

/* ---- IVMRSurfaceAllocatorNotify (VMR-7) ---- */
HRESULT AllocNotify7::AdviseSurfaceAllocator(DWORD_PTR id, IVMRSurfaceAllocator7_ *a)
{
    VideoRenderer::ApBox *new_alloc = nullptr;
    if (a) {
        a->AddRef();
        new_alloc = VideoRenderer::ApBox::adopt(a);
        if (!new_alloc) return E_OUTOFMEMORY;
    }
    VideoRenderer::ApBox *old_alloc = nullptr;
    VideoRenderer::ApBox *old_pres = nullptr;
    bool wrong_state = false;
    {
        tt::UnwindLock l(r->lock_);
        tt::SysvScopedLock p(r->present_lock_);
        if (r->connected_()) {
            wrong_state = true;
            old_alloc = new_alloc;
        } else {
            old_pres = r->pres7_box_;
            r->pres7_box_ = nullptr;
            old_alloc = r->alloc7_box_;
            r->alloc7_box_ = new_alloc;
            r->alloc7_id_ = id;
        }
    }
    if (old_pres) old_pres->unpin();
    if (old_alloc) old_alloc->unpin();
    if (wrong_state) return VFW_E_WRONG_STATE;
    return S_OK;
}
HRESULT AllocNotify7::SetDDrawDevice(tt::IUnknown *d, HMONITOR)
{
    if (!d) return E_POINTER;
    d->AddRef();
    tt::IUnknown *old_dd = nullptr;
    {
        tt::ScopedLock p(r->present_lock_);
        old_dd = r->ddraw7_;
        r->ddraw7_ = d;
    }
    if (old_dd) old_dd->Release();
    return S_OK;
}
HRESULT AllocNotify7::ChangeDDrawDevice(tt::IUnknown *d, HMONITOR m) { return SetDDrawDevice(d, m); }
HRESULT AllocNotify7::RestoreDDrawSurfaces() { return S_OK; }
HRESULT AllocNotify7::NotifyEvent(LONG code, LONG_PTR p1, LONG_PTR p2) { r->notify(code, p1, p2); return S_OK; }
HRESULT AllocNotify7::SetBorderColor(DWORD c) { tt::ScopedLock l(r->frame_lock_); r->border_ = c; return S_OK; }

/* ---- the EVR's display control ---- */
HRESULT EvrService::GetService(const GUID &service, const GUID &iid, void **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    GUID svc_g{}, iid_g{};
    if (!tt_probe_guid_ref(service, &svc_g) || !tt_probe_guid_ref(iid, &iid_g)) return E_INVALIDARG;
    if (!(svc_g == MR_VIDEO_RENDER_SERVICE)) return (HRESULT)0xC00D36BA;   /* MF_E_UNSUPPORTED_SERVICE */
    if (iid_g == IID_IMFVideoDisplayControl)
        return tt::com_publish(out, static_cast<IMFVideoDisplayControl_ *>(&r->evd_), r);
    return E_NOINTERFACE;
}
TT_NOSP HRESULT EvrDisplay::GetNativeVideoSize(SIZE *video, SIZE *ar)
{
    if (!video && !ar) return E_POINTER;
    SIZE v, a;
    { tt::ScopedLock l(r->frame_lock_); v = { r->w_, r->h_ }; a = { r->arx_, r->ary_ }; }
    if (video && !tt_mem_writable(video, sizeof(*video))) { tt_raise_av(true, video); return E_POINTER; }
    if (ar && !tt_mem_writable(ar, sizeof(*ar))) { tt_raise_av(true, ar); return E_POINTER; }
    if (video && !tt_poke_copy(video, &v, sizeof v)) { tt_raise_av(true, video); return E_POINTER; }
    if (ar && !tt_poke_copy(ar, &a, sizeof a)) { tt_raise_av(true, ar); return E_POINTER; }
    return S_OK;
}
HRESULT EvrDisplay::GetIdealVideoSize(SIZE *mn, SIZE *mx)
{
    if (!mn && !mx) return E_POINTER;
    if ((mn && !tt_mem_writable(mn, sizeof(*mn))) || (mx && !tt_mem_writable(mx, sizeof(*mx)))) return E_POINTER;
    SIZE vmn = { 1, 1 };
    SIZE vmx = { w32.GetSystemMetrics(0), w32.GetSystemMetrics(1) };
    if (mn && !tt_poke_copy(mn, &vmn, sizeof vmn)) return E_POINTER;
    if (mx && !tt_poke_copy(mx, &vmx, sizeof vmx)) return E_POINTER;
    return S_OK;
}
TT_NOSP HRESULT EvrDisplay::SetVideoPosition(const MFVideoNormalizedRect_ *src, const RECT *dst)
{
    if (!src && !dst) return E_POINTER;
    if (src && !tt_mem_readable(src, sizeof *src)) return E_POINTER;
    if (dst && !tt_mem_readable(dst, sizeof *dst)) return E_POINTER;   /* does not raise (Win11 26100) */
    MFVideoNormalizedRect_ s;
    RECT d;
    if (src) {
        if (!tt_peek_copy(&s, src, sizeof s)) return E_POINTER;
        src = &s;
    }
    if (dst) {
        if (!tt_peek_copy(&d, dst, sizeof d)) return E_POINTER;
        dst = &d;
    }
    tt::ScopedLock l(r->frame_lock_);
    if (src) {
        if (!(src->left >= 0.0f && src->top >= 0.0f && src->right <= 1.0f && src->bottom <= 1.0f &&
              src->left < src->right && src->top < src->bottom))
            return E_INVALIDARG;
        r->norm_src_ = *src;
        r->norm_src_set_ = true;
        if (r->w_ > 0 && r->h_ > 0) r->apply_norm_src_locked();
        else r->src_default_ = false;
    }
    if (dst) {
        if (dst->left > dst->right || dst->top > dst->bottom) return E_INVALIDARG;
        r->dst_ = *dst;
        r->dst_default_ = false;
    }
    return S_OK;
}
TT_NOSP HRESULT EvrDisplay::GetVideoPosition(MFVideoNormalizedRect_ *src, RECT *dst)
{
    if (!src || !dst) return E_POINTER;
    MFVideoNormalizedRect_ s = { 0, 0, 1, 1 };
    RECT d;
    {
        tt::ScopedLock l(r->frame_lock_);
        if (r->norm_src_set_)
            s = r->norm_src_;
        else if (r->w_ && r->h_ && !r->src_default_)
            s = { (float)r->src_.left / r->w_, (float)r->src_.top / r->h_, (float)r->src_.right / r->w_, (float)r->src_.bottom / r->h_ };
        d = r->dst_;
    }
    if (!tt_mem_writable(src, sizeof(*src))) { tt_raise_av(true, src); return E_POINTER; }
    if (!tt_mem_writable(dst, sizeof(*dst))) { tt_raise_av(true, dst); return E_POINTER; }
    if (!tt_poke_copy(src, &s, sizeof s)) { tt_raise_av(true, src); return E_POINTER; }
    if (!tt_poke_copy(dst, &d, sizeof d)) { tt_raise_av(true, dst); return E_POINTER; }
    return S_OK;
}
HRESULT EvrDisplay::SetAspectRatioMode(DWORD m)
{
    if (m & ~0xFu) return E_INVALIDARG;
    tt::ScopedLock l(r->frame_lock_);
    r->ar_mode_ = (m & 1) ? 1 : 0;   /* MFVideoARMode_PreservePicture: letterboxed */
    return S_OK;
}
TT_NOSP HRESULT EvrDisplay::GetAspectRatioMode(DWORD *m)
{
    if (!m || !tt_mem_writable(m, sizeof(*m))) return E_POINTER;
    return dsr_poke_dword(m, tt::locked_copy(r->frame_lock_, r->ar_mode_));
}
HRESULT EvrDisplay::SetVideoWindow(HWND hwnd)
{
    if (!w32.IsWindow(hwnd)) return E_INVALIDARG;
    tt::UnwindLock l(r->lock_);
    r->clip_ = hwnd;
    return S_OK;
}
TT_NOSP HRESULT EvrDisplay::GetVideoWindow(HWND *hwnd)
{
    if (!hwnd || !tt_mem_writable(hwnd, sizeof(*hwnd))) return E_POINTER;
    HWND h = ds::locked_copy(r->lock_, r->clip_);
    return tt::com_poke_ptr_ms(reinterpret_cast<void **>(hwnd), h) ? S_OK : E_POINTER;
}
HRESULT EvrDisplay::RepaintVideo()
{
    if (!ds::locked_copy(r->lock_, r->clip_)) return S_OK;
    r->output();
    return S_OK;
}
HRESULT EvrDisplay::GetCurrentImage(BITMAPINFOHEADER_ *bih, BYTE **dib, DWORD *size, LONGLONG *time)
{
    if (!bih || !dib || !size || !tt_mem_writable(bih, sizeof(*bih)) ||
        !tt_mem_writable(dib, sizeof(*dib)) || !tt_mem_writable(size, sizeof(*size)) ||
        (time && !tt_mem_writable(time, sizeof(*time))))
        return E_POINTER;
    if (!zero_out(dib) || !tt::com_poke_u32_ms((uint32_t *)size, 0u)) return E_POINTER;
    DWORD bi_size = 0;
    if (!tt_peek_copy(&bi_size, &bih->biSize, sizeof bi_size)) return E_POINTER;
    if (bi_size != sizeof *bih) return E_INVALIDARG;
    BYTE *p = nullptr;
    BITMAPINFOHEADER_ head;
    DWORD bytes = 0;
    LONGLONG start = 0;
    bool ok = false;
    {
        tt::SysvScopedLock l(r->frame_lock_);
        if (r->frame_.empty()) return E_FAIL;
        size_t dsz = r->dib_size();
        p = (BYTE *)co_alloc(dsz);
        if (!p) return E_OUTOFMEMORY;
        ok = r->make_dib(p);
        bytes = (DWORD)(dsz - sizeof head);
        start = r->frame_start_;
    }
    if (!ok) { tt_CoTaskMemFree(p); return E_FAIL; }
    memcpy(&head, p, sizeof head);
    memmove(p, p + sizeof head, bytes);
    if (!tt_poke_copy(bih, &head, sizeof head) || (time && !tt_poke_copy(time, &start, sizeof start)) ||
        !tt::com_poke_u32_ms((uint32_t *)size, bytes) || !tt::com_poke_ptr_ms(reinterpret_cast<void **>(dib), p)) {
        (void)tt::com_poke_u32_ms((uint32_t *)size, 0u);
        tt_CoTaskMemFree(p);
        return E_POINTER;
    }
    return S_OK;
}
HRESULT EvrDisplay::SetBorderColor(DWORD c) { tt::ScopedLock l(r->frame_lock_); r->border_ = c; return S_OK; }
TT_NOSP HRESULT EvrDisplay::GetBorderColor(DWORD *c)
{
    if (!c || !tt_mem_writable(c, sizeof(*c))) return E_POINTER;
    return dsr_poke_dword(c, tt::locked_copy(r->frame_lock_, r->border_));
}
HRESULT EvrConfig::SetNumberOfStreams(DWORD n)
{
    if (n < 1 || n > 16) return E_INVALIDARG;
    tt::UnwindLock l(r->lock_);
    if (r->connected_()) return VFW_E_WRONG_STATE;
    r->streams_ = n;
    return S_OK;
}
TT_NOSP HRESULT EvrConfig::GetNumberOfStreams(DWORD *n)
{
    if (!n || !tt_mem_writable(n, sizeof(*n))) return E_POINTER;
    const DWORD c = ds::locked_copy(r->lock_, r->streams_);
    return dsr_poke_dword(n, c ? c : 1u);
}

HRESULT EvrDisplay::SetRenderingPrefs(DWORD f)
{
    tt::ScopedLock l(r->frame_lock_);
    r->evr_prefs_ = f;
    return S_OK;
}
HRESULT EvrDisplay::GetRenderingPrefs(DWORD *f)
{
    if (!f || !tt_mem_writable(f, sizeof(*f))) return E_POINTER;
    return dsr_poke_dword(f, tt::locked_copy(r->frame_lock_, r->evr_prefs_));
}
HRESULT EvrDisplay::SetFullscreen(BOOL f)
{
    tt::ScopedLock l(r->frame_lock_);
    r->evr_fullscreen_ = f ? TRUE : FALSE;
    return S_OK;
}
HRESULT EvrDisplay::GetFullscreen(BOOL *f)
{
    if (!f || !tt_mem_writable(f, sizeof(*f))) return E_POINTER;
    return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(f), (uint32_t)tt::locked_copy(r->frame_lock_, r->evr_fullscreen_)) ? S_OK : E_POINTER;
}
HRESULT EvrVideoRenderer::QueryInterface(const GUID &iid, void **out) { return r->QueryInterface(iid, out); }
ULONG EvrVideoRenderer::AddRef() { return r->AddRef(); }
ULONG EvrVideoRenderer::Release() { return r->Release(); }
HRESULT EvrVideoRenderer::InitializeRenderer(tt::IUnknown *, tt::IUnknown *) { return S_OK; }

HRESULT EvrEventSink::QueryInterface(const GUID &iid, void **out) { return r->QueryInterface(iid, out); }
ULONG EvrEventSink::AddRef() { return r->AddRef(); }
ULONG EvrEventSink::Release() { return r->Release(); }
HRESULT EvrEventSink::Notify(LONG code, LONG_PTR p1, LONG_PTR p2) { r->notify(code, p1, p2); return S_OK; }
HRESULT OverlayImpl::QueryInterface(const GUID &iid, void **out) { return r->in_->QueryInterface(iid, out); }
ULONG OverlayImpl::AddRef() { return r->AddRef(); }
ULONG OverlayImpl::Release() { return r->Release(); }
HRESULT OverlayImpl::GetWindowHandle(HWND *pHwnd)
{
    if (!pHwnd || !tt_mem_writable(pHwnd, sizeof(*pHwnd))) return E_POINTER;
    if (!r->windowed()) return (HRESULT)0x80040227 /* VFW_E_WRONG_STATE */;
    if (!r->hwnd_) r->create_window();
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(pHwnd), r->hwnd_)) return E_POINTER;
    return r->hwnd_ ? S_OK : E_FAIL;
}
bool OverlayImpl::window_only() const { return r->kind_ == KIND_VMR7; }
HRESULT OverlayImpl::GetPalette(DWORD *n, void **pal)
{
    if (window_only()) return E_NOTIMPL;
    if (!n || !tt_mem_writable(n, sizeof(*n)) || !pal || !tt_mem_writable(pal, sizeof(*pal))) return E_POINTER;
    if (!tt::com_poke_u32_ms((uint32_t *)n, 0u) || !zero_out(pal)) return E_POINTER;
    std::vector<DWORD> copy;
    bool oom = false;
    {
        tt::SysvScopedLock l(r->frame_lock_);
        if (!r->overlay_pal_.empty()) {
            if (!tt::try_vec_grow(copy, r->overlay_pal_.size())) oom = true;
            else copy.assign(r->overlay_pal_.begin(), r->overlay_pal_.end());
        }
    }
    if (oom) return E_OUTOFMEMORY;
    if (copy.empty()) return (HRESULT)0x8004023Du /* VFW_E_NO_PALETTE_SET */;
    void *buf = co_alloc(copy.size() * sizeof(DWORD));
    if (!buf) return E_OUTOFMEMORY;
    memcpy(buf, copy.data(), copy.size() * sizeof(DWORD));
    DWORD cnt = (DWORD)copy.size();
    if (!tt::com_poke_u32_ms((uint32_t *)n, cnt) || !tt::com_poke_ptr_ms(pal, buf)) {
        (void)tt::com_poke_u32_ms((uint32_t *)n, 0u);
        tt_CoTaskMemFree(buf);
        return E_POINTER;
    }
    return S_OK;
}
HRESULT OverlayImpl::SetPalette(DWORD n, void *pal)
{
    if (window_only()) return E_NOTIMPL;
    if (n > 256) return E_INVALIDARG;
    if (n > 0 && (!pal || !tt_mem_readable(pal, (size_t)n * sizeof(DWORD)))) return E_POINTER;
    std::vector<DWORD> next;
    if (n > 0) {
        if (!tt::try_vec_grow(next, n)) return E_OUTOFMEMORY;
        next.resize(n);
        if (!tt_peek_copy(next.data(), pal, (size_t)n * sizeof(DWORD))) return E_POINTER;
    }
    tt::SysvScopedLock l(r->frame_lock_);
    r->overlay_pal_.swap(next);
    return S_OK;
}
static const COLORKEY_r_ default_colorkey{ 3u /* CK_INDEX | CK_RGB */, 0, 0x00100010u, 0x00100010u };   /* (26100, sweep265) */
HRESULT OverlayImpl::GetDefaultColorKey(void *ck)
{
    if (window_only()) return E_NOTIMPL;
    if (!ck || !tt_poke_copy(ck, &default_colorkey, sizeof default_colorkey)) return E_POINTER;
    return S_OK;
}
TT_NOSP HRESULT OverlayImpl::GetColorKey(void *ck)
{
    if (window_only()) return E_NOTIMPL;
    if (!ck || !tt_mem_writable(ck, sizeof(COLORKEY_r_))) return E_POINTER;
    COLORKEY_r_ cur = default_colorkey;
    cur.KeyType = 0 /* CK_NOCOLORKEY */;
    bool set;
    {
        tt::ScopedLock l(r->frame_lock_);
        set = r->overlay_ck_set_;
        if (set) cur = r->overlay_ck_;
    }
    if (!tt_poke_copy(ck, &cur, sizeof cur)) return E_POINTER;
    return set ? S_OK : (HRESULT)0x8004021Au /* VFW_E_NO_COLOR_KEY_SET */;
}
TT_NOSP HRESULT OverlayImpl::SetColorKey(void *ck)
{
    if (window_only()) return E_NOTIMPL;
    COLORKEY_r_ in{};
    if (!ck || !tt_peek_copy(&in, ck, sizeof(in))) return E_POINTER;
    if (!r->connected_()) return VFW_E_NOT_CONNECTED;
    if (in.KeyType & ~3u) return E_INVALIDARG;
    tt::ScopedLock l(r->frame_lock_);
    r->overlay_ck_ = in;
    r->overlay_ck_set_ = (in.KeyType != 0);
    return S_OK;
}
HRESULT OverlayImpl::GetClipList(RECT *src, RECT *dst, void **rgn)
{
    if (window_only()) return E_NOTIMPL;
    if (!src || !tt_mem_writable(src, sizeof(RECT)) ||
        !dst || !tt_mem_writable(dst, sizeof(RECT)) ||
        !rgn || !tt_mem_writable(rgn, sizeof(*rgn)))
        return E_POINTER;
    if (!tt::com_clear(rgn)) return E_POINTER;
    RECT s{}, d{};
    {
        tt::SysvScopedLock l(r->frame_lock_);
        s = r->src_;
        d = r->hwnd_ ? r->dest(r->hwnd_) : r->dst_;
    }
    auto *rd = (RGNDATA_1RECT_r_ *)co_alloc(sizeof(RGNDATA_1RECT_r_));
    if (!rd) return E_OUTOFMEMORY;
    rd->dwSize = 32;
    rd->iType = 1 /* RDH_RECTANGLES */;
    rd->nCount = 1;
    rd->nRgnSize = sizeof(RECT);
    rd->rcBound = d;
    rd->rc = d;
    if (!tt_poke_copy(src, &s, sizeof s) || !tt_poke_copy(dst, &d, sizeof d) || !tt::com_poke_ptr_ms(rgn, rd)) {
        tt_CoTaskMemFree(rd);
        return E_POINTER;
    }
    return S_OK;
}
HRESULT OverlayImpl::GetVideoPosition(RECT *src, RECT *dst)
{
    if (window_only()) return E_NOTIMPL;
    if (!src || !tt_mem_writable(src, sizeof(RECT)) || !dst || !tt_mem_writable(dst, sizeof(RECT))) return E_POINTER;
    RECT s, d;
    { tt::SysvScopedLock l(r->frame_lock_); s = r->src_; d = r->hwnd_ ? r->dest(r->hwnd_) : r->dst_; }
    if (!tt_poke_copy(src, &s, sizeof s) || !tt_poke_copy(dst, &d, sizeof d)) return E_POINTER;
    return S_OK;
}
HRESULT OverlayImpl::Advise(tt::IUnknown *notify, DWORD interests)
{
    if (window_only()) return E_NOTIMPL;
    if (!notify || !tt_probe_com_iface(notify)) return E_POINTER;
    if (!interests) return E_INVALIDARG;   /* (26100, sweep269) */
    tt::CallRefs self_pin;
    r->AddRef();
    self_pin.hold(r);
    if (!tt::com_addref_safe(notify)) return E_POINTER;
    VideoRenderer::ApBox *nb = VideoRenderer::ApBox::adopt(notify);
    if (!nb) return E_OUTOFMEMORY;
    bool already = false;
    {
        tt::UnwindLock l(r->lock_);
        if (r->overlay_notify_) already = true;
        else { r->overlay_notify_ = nb; r->overlay_interests_ = interests; }
    }
    if (already) { nb->unpin(); return (HRESULT)0x80040236u /* VFW_E_ADVISE_ALREADY_SET */; }
    return S_OK;
}
HRESULT OverlayImpl::Unadvise()
{
    if (window_only()) return E_NOTIMPL;
    VideoRenderer::ApBox *old = nullptr;
    {
        tt::UnwindLock l(r->lock_);
        old = r->overlay_notify_;
        r->overlay_notify_ = nullptr;
        r->overlay_interests_ = 0;
    }
    if (!old) return VFW_E_NO_ADVISE_SET;
    old->unpin();
    return S_OK;
}
HRESULT MixerControl9::QueryInterface(const GUID &iid, void **out) { return r->QueryInterface(iid, out); }
ULONG MixerControl9::AddRef() { return r->AddRef(); }
ULONG MixerControl9::Release() { return r->Release(); }
HRESULT MixerControl9::SetAlpha(DWORD id, float alpha)
{
    if (!(alpha >= 0.0f && alpha <= 1.0f)) return E_INVALIDARG;
    tt::UnwindLock l(r->lock_);
    if (id >= r->streams_) return E_INVALIDARG;
    r->mix_alpha_[id] = alpha;
    return S_OK;
}
HRESULT MixerControl9::GetAlpha(DWORD id, float *alpha)
{
    if (!alpha || !tt_mem_writable(alpha, sizeof(*alpha))) return E_POINTER;
    float v = 0.0f;
    {
        tt::UnwindLock l(r->lock_);
        if (id >= r->streams_) return E_INVALIDARG;
        v = r->mix_alpha_[id];
    }
    return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(alpha), __builtin_bit_cast(uint32_t, v)) ? S_OK : E_POINTER;
}
HRESULT MixerControl9::SetZOrder(DWORD id, DWORD z)
{
    tt::UnwindLock l(r->lock_);
    if (id >= r->streams_) return E_INVALIDARG;
    r->mix_z_[id] = z;
    return S_OK;
}
HRESULT MixerControl9::GetZOrder(DWORD id, DWORD *z)
{
    if (!z || !tt_mem_writable(z, sizeof(*z))) return E_POINTER;
    DWORD v = 0;
    {
        tt::UnwindLock l(r->lock_);
        if (id >= r->streams_) return E_INVALIDARG;
        v = r->mix_z_[id];
    }
    return dsr_poke_dword(z, v);
}
HRESULT MixerControl9::SetOutputRect(DWORD id, const VMR9NormalizedRect_ *rc)
{
    if (!rc || !tt_mem_readable(rc, sizeof(*rc))) return E_POINTER;
    VMR9NormalizedRect_ v{};
    if (!tt_peek_copy(&v, rc, sizeof(v))) return E_POINTER;
    tt::UnwindLock l(r->lock_);
    if (id >= r->streams_) return E_INVALIDARG;
    r->mix_rc_[id] = v;
    return S_OK;
}
HRESULT MixerControl9::GetOutputRect(DWORD id, VMR9NormalizedRect_ *rc)
{
    if (!rc || !tt_mem_writable(rc, sizeof(*rc))) return E_POINTER;
    VMR9NormalizedRect_ v{};
    {
        tt::UnwindLock l(r->lock_);
        if (id >= r->streams_) return E_INVALIDARG;
        v = r->mix_rc_[id];
    }
    return tt_poke_copy(rc, &v, sizeof(v)) ? S_OK : E_POINTER;
}
HRESULT MixerControl9::SetBackgroundClr(DWORD clr) { tt::UnwindLock l(r->lock_); r->mix_bg_ = clr; return S_OK; }
HRESULT MixerControl9::GetBackgroundClr(DWORD *clr)
{
    if (!clr || !tt_mem_writable(clr, sizeof(*clr))) return E_POINTER;
    return dsr_poke_dword(clr, ds::locked_copy(r->lock_, r->mix_bg_));
}
HRESULT MixerControl9::SetMixingPrefs(DWORD prefs) { tt::UnwindLock l(r->lock_); r->mix_prefs_ = prefs; return S_OK; }
HRESULT MixerControl9::GetMixingPrefs(DWORD *prefs)
{
    if (!prefs || !tt_mem_writable(prefs, sizeof(*prefs))) return E_POINTER;
    return dsr_poke_dword(prefs, ds::locked_copy(r->lock_, r->mix_prefs_));
}
HRESULT MixerControl9::SetProcAmpControl(DWORD id, void *ctrl)
{
    VMR9ProcAmpControl_r_ in{};
    if (!ctrl || !tt_peek_copy(&in, ctrl, sizeof(in))) return E_POINTER;
    if (in.dwSize != sizeof(in)) return E_INVALIDARG;
    tt::UnwindLock l(r->lock_);
    if (id >= r->streams_) return E_INVALIDARG;
    if (in.dwFlags & 1u) { if (!(in.Brightness >= -100.0f && in.Brightness <= 100.0f)) return E_INVALIDARG; r->procamp_[id].Brightness = in.Brightness; }
    if (in.dwFlags & 2u) { if (!(in.Contrast >= 0.0f && in.Contrast <= 2.0f)) return E_INVALIDARG; r->procamp_[id].Contrast = in.Contrast; }
    if (in.dwFlags & 4u) { if (!(in.Hue >= -180.0f && in.Hue <= 180.0f)) return E_INVALIDARG; r->procamp_[id].Hue = in.Hue; }
    if (in.dwFlags & 8u) { if (!(in.Saturation >= 0.0f && in.Saturation <= 2.0f)) return E_INVALIDARG; r->procamp_[id].Saturation = in.Saturation; }
    r->procamp_[id].dwFlags |= (in.dwFlags & 0xFu);
    return S_OK;
}
HRESULT MixerControl9::GetProcAmpControl(DWORD id, void *ctrl)
{
    if (!ctrl || !tt_mem_writable(ctrl, sizeof(VMR9ProcAmpControl_r_))) return E_POINTER;
    DWORD sz = 0;
    if (!tt_peek_copy(&sz, ctrl, sizeof(sz))) return E_POINTER;
    if (sz != sizeof(VMR9ProcAmpControl_r_)) return E_INVALIDARG;
    VMR9ProcAmpControl_r_ v{};
    {
        tt::UnwindLock l(r->lock_);
        if (id >= r->streams_) return E_INVALIDARG;
        v = r->procamp_[id];
    }
    return tt_poke_copy(ctrl, &v, sizeof(v)) ? S_OK : E_POINTER;
}
HRESULT MixerControl9::GetProcAmpControlRange(DWORD id, void *rng)
{
    VMR9ProcAmpControlRange_r_ in{};
    if (!rng || !tt_mem_writable(rng, sizeof(VMR9ProcAmpControlRange_r_)) || !tt_peek_copy(&in, rng, sizeof(in))) return E_POINTER;
    if (in.dwSize != sizeof(in)) return E_INVALIDARG;
    {
        tt::UnwindLock l(r->lock_);
        if (id >= r->streams_) return E_INVALIDARG;
    }
    switch (in.dwProperty) {
    case 1u: in.MinValue = -100.0f; in.MaxValue = 100.0f; in.DefaultValue = 0.0f; in.StepSize = 1.0f; break;
    case 2u: in.MinValue = 0.0f;    in.MaxValue = 2.0f;   in.DefaultValue = 1.0f; in.StepSize = 0.01f; break;
    case 4u: in.MinValue = -180.0f; in.MaxValue = 180.0f; in.DefaultValue = 0.0f; in.StepSize = 1.0f; break;
    case 8u: in.MinValue = 0.0f;    in.MaxValue = 2.0f;   in.DefaultValue = 1.0f; in.StepSize = 0.01f; break;
    default: return E_INVALIDARG;
    }
    return tt_poke_copy(rng, &in, sizeof(in)) ? S_OK : E_POINTER;
}

/* ---- IDirectDrawVideo / IQualProp / IPinConnection / VMR Deint, Bitmap, MonitorConfig ---- */
HRESULT VideoRenderer::DDrawVideoStub::GetSwitches(DWORD *sw)
{
    if (!sw || !tt_mem_writable(sw, sizeof(*sw))) return E_POINTER;
    DWORD v;
    { tt::UnwindLock l(r_->lock_); v = r_->ddv_switches_; }
    return dsr_poke_dword(sw, v);
}
HRESULT VideoRenderer::DDrawVideoStub::SetSwitches(DWORD sw)
{
    if (sw & ~0xFFu) return E_INVALIDARG;
    tt::UnwindLock l(r_->lock_);
    r_->ddv_switches_ = sw;
    return S_OK;
}
TT_NOSP HRESULT VideoRenderer::DDrawVideoStub::GetCaps(void *caps)
{
    DWORD sz = 0;
    if (!caps || !tt_peek_copy(&sz, caps, sizeof(sz))) return E_POINTER;
    if (sz < 16 || !tt_mem_writable(caps, sz)) return E_INVALIDARG;
    if (!tt_poke_zero(caps, sz) || !tt_poke_copy(caps, &sz, sizeof(sz))) return E_POINTER;
    return S_OK;
}
TT_NOSP HRESULT VideoRenderer::DDrawVideoStub::GetEmulatedCaps(void *caps) { return GetCaps(caps); }
HRESULT VideoRenderer::DDrawVideoStub::GetSurfaceDesc(void *sd)
{
    DWORD sz = 0;
    if (!sd || !tt_peek_copy(&sz, sd, sizeof(sz))) return E_POINTER;
    if (sz < 108 || !tt_mem_writable(sd, sz)) return E_INVALIDARG;
    LONG w = 0, h = 0;
    { tt::SysvScopedLock l(r_->frame_lock_); w = r_->w_; h = r_->h_; }
    if (!r_->connected_() || w <= 0 || h <= 0) return VFW_E_NOT_CONNECTED;
    DWORD hdr[4] = { sz, 0x6u /* DDSD_HEIGHT | DDSD_WIDTH */, (DWORD)h, (DWORD)w };
    if (!tt_poke_zero(sd, sz) || !tt_poke_copy(sd, hdr, sizeof(hdr))) return E_POINTER;
    return S_OK;
}
HRESULT VideoRenderer::DDrawVideoStub::GetFourCCCodes(DWORD *cnt, DWORD *codes)
{
    if (!cnt || !tt_mem_writable(cnt, sizeof(*cnt))) return E_POINTER;
    static const DWORD kFourCC[] = { 0x32595559u /* YUY2 */, 0x32315659u /* YV12 */ };
    if (!codes) return dsr_poke_dword(cnt, 2u);
    DWORD req = 0;
    if (!tt_peek_u32(cnt, &req)) return E_POINTER;
    DWORD n = req < 2u ? req : 2u;
    if (n > 0 && !tt_mem_writable(codes, (size_t)n * sizeof(DWORD))) return E_POINTER;
    if (n > 0 && !tt_poke_copy(codes, kFourCC, (size_t)n * sizeof(DWORD))) return E_POINTER;
    return dsr_poke_dword(cnt, n);
}
HRESULT VideoRenderer::DDrawVideoStub::SetDirectDraw(void *dd)
{
    auto *u = static_cast<tt::IUnknown *>(dd);
    if (u && !tt_probe_com_iface(u)) return E_POINTER;
    tt::CallRefs self_pin;
    r_->AddRef();
    self_pin.hold(r_);
    VideoRenderer::ApBox *nb = nullptr;
    if (u) {
        if (!tt::com_addref_safe(u)) return E_POINTER;
        nb = VideoRenderer::ApBox::adopt(u);
        if (!nb) return E_OUTOFMEMORY;
    }
    VideoRenderer::ApBox *old = nullptr;
    { tt::UnwindLock l(r_->lock_); old = r_->ddv_ddraw_; r_->ddv_ddraw_ = nb; }
    if (old) old->unpin();
    return S_OK;
}
HRESULT VideoRenderer::DDrawVideoStub::GetDirectDraw(void **dd)
{
    if (!tt::com_clear(dd)) return E_POINTER;
    VideoRenderer::ApBox *b = nullptr;
    { tt::UnwindLock l(r_->lock_); b = r_->ddv_ddraw_; if (b) b->pin(); }
    if (!b) return S_FALSE;
    tt::UnwindUndo b_undo(b, [](void *p) { if (p && !tt_unwind_ending) static_cast<VideoRenderer::ApBox *>(p)->unpin(); });
    tt::IUnknown *raw = b->p;
    bool ok = tt::com_addref_safe(raw);
    b_undo.back();
    b_undo.end();
    b->unpin();
    if (!ok) return E_FAIL;
    return tt::com_publish_guest_owned(dd, raw);
}
HRESULT VideoRenderer::DDrawVideoStub::GetSurfaceType(DWORD *st)
{
    if (!st || !tt_mem_writable(st, sizeof(*st))) return E_POINTER;
    return dsr_poke_dword(st, r_->connected_() ? 0x10u /* AMDDS_RGBOFF */ : 0u);
}
HRESULT VideoRenderer::DDrawVideoStub::SetDefault()
{
    tt::UnwindLock l(r_->lock_);
    r_->ddv_switches_ = 0xFFu;
    r_->ddv_scanline_ = -1;
    r_->ddv_stretch_ = -1;
    r_->ddv_fs_ = 0;
    return S_OK;
}
HRESULT VideoRenderer::DDrawVideoStub::UseScanLine(LONG v)
{
    if (v != 0 && v != -1) return E_INVALIDARG;
    tt::UnwindLock l(r_->lock_);
    r_->ddv_scanline_ = v;
    return S_OK;
}
HRESULT VideoRenderer::DDrawVideoStub::CanUseScanLine(LONG *v)
{
    if (!v || !tt_mem_writable(v, sizeof(*v))) return E_POINTER;
    return dsr_poke_long(v, ds::locked_copy(r_->lock_, r_->ddv_scanline_));
}
HRESULT VideoRenderer::DDrawVideoStub::UseOverlayStretch(LONG v)
{
    if (v != 0 && v != -1) return E_INVALIDARG;
    tt::UnwindLock l(r_->lock_);
    r_->ddv_stretch_ = v;
    return S_OK;
}
HRESULT VideoRenderer::DDrawVideoStub::CanUseOverlayStretch(LONG *v)
{
    if (!v || !tt_mem_writable(v, sizeof(*v))) return E_POINTER;
    return dsr_poke_long(v, ds::locked_copy(r_->lock_, r_->ddv_stretch_));
}
HRESULT VideoRenderer::DDrawVideoStub::UseWhenFullScreen(LONG v)
{
    if (v != 0 && v != -1) return E_INVALIDARG;
    tt::UnwindLock l(r_->lock_);
    r_->ddv_fs_ = v;
    return S_OK;
}
HRESULT VideoRenderer::DDrawVideoStub::WillUseFullScreen(LONG *v)
{
    if (!v || !tt_mem_writable(v, sizeof(*v))) return E_POINTER;
    return dsr_poke_long(v, ds::locked_copy(r_->lock_, r_->ddv_fs_));
}

HRESULT VideoRenderer::QualPropStub::get_FramesDroppedInRenderer(int *v)
{
    if (!v || !tt_mem_writable(v, sizeof(*v))) return E_POINTER;
    return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(v), (uint32_t)tt::locked_copy(r_->frame_lock_, r_->frames_dropped_)) ? S_OK : E_POINTER;
}
HRESULT VideoRenderer::QualPropStub::get_FramesDrawn(int *v)
{
    if (!v || !tt_mem_writable(v, sizeof(*v))) return E_POINTER;
    return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(v), (uint32_t)tt::locked_copy(r_->frame_lock_, r_->frames_drawn_)) ? S_OK : E_POINTER;
}
HRESULT VideoRenderer::QualPropStub::get_AvgFrameRate(int *v)
{
    if (!v || !tt_mem_writable(v, sizeof(*v))) return E_POINTER;
    REFERENCE_TIME dt;
    int drawn;
    { tt::ScopedLock l(r_->frame_lock_); dt = r_->last_frame_ts_ - r_->first_frame_ts_; drawn = r_->frames_drawn_; }
    int fps = drawn > 1 && dt > 0 ? (int)(((int64_t)(drawn - 1) * 1000000000LL) / dt) : 0;   /* 100x fps */
    return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(v), (uint32_t)fps) ? S_OK : E_POINTER;
}
HRESULT VideoRenderer::QualPropStub::get_Jitter(int *v) { return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(v), 0u) ? S_OK : E_POINTER; }
HRESULT VideoRenderer::QualPropStub::get_AvgSyncOffset(int *v) { return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(v), 0u) ? S_OK : E_POINTER; }
HRESULT VideoRenderer::QualPropStub::get_DevSyncOffset(int *v) { return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(v), 0u) ? S_OK : E_POINTER; }

HRESULT VideoRenderer::PinConnStub::DynamicQueryAccept(const AM_MEDIA_TYPE *mt)
{
    if (!mt || !tt_mem_readable(mt, sizeof(*mt))) return E_POINTER;
    return r_->accept(mt) == S_OK ? S_OK : VFW_E_TYPE_NOT_ACCEPTED;
}
HRESULT VideoRenderer::PinConnStub::NotifyEndOfStream(HANDLE ev)
{
    tt::UnwindLock l(r_->lock_);
    r_->eos_notify_event_ = ev;
    return S_OK;
}
HRESULT VideoRenderer::PinConnStub::DynamicDisconnect()
{
    return input_pin_dynamic_disconnect(r_->in_);
}

HRESULT VideoRenderer::VmrDeintStub::GetNumberOfDeinterlaceModes(void *desc, DWORD *num, GUID *modes)
{
    if (!desc || !tt_mem_readable(desc, sizeof(DWORD)) || !num || !tt_mem_writable(num, sizeof(*num))) return E_POINTER;
    (void)modes;
    return dsr_poke_dword(num, 0u);
}
TT_NOSP HRESULT VideoRenderer::VmrDeintStub::GetDeinterlaceModeCaps(GUID *mode, void *desc, void *caps)
{
    if (!mode || !tt_mem_readable(mode, sizeof(GUID)) || !desc || !tt_mem_readable(desc, sizeof(DWORD)) ||
        !caps || !tt_mem_writable(caps, sizeof(VMRDeinterlaceCaps_r_)))
        return E_POINTER;
    DWORD sz = 0;
    if (!tt_peek_copy(&sz, caps, sizeof(sz))) return E_POINTER;
    if (sz != sizeof(VMRDeinterlaceCaps_r_)) return E_INVALIDARG;
    VMRDeinterlaceCaps_r_ out{ sizeof(VMRDeinterlaceCaps_r_), 0, 0, 0, 1u /* BOBLineReplicate */ };
    return tt_poke_copy(caps, &out, sizeof(out)) ? S_OK : E_POINTER;
}
TT_NOSP HRESULT VideoRenderer::VmrDeintStub::GetDeinterlaceMode(DWORD stream, GUID *mode)
{
    if (!mode || !tt_mem_writable(mode, sizeof(GUID))) return E_POINTER;
    if (stream >= 16) return E_INVALIDARG;
    GUID g = ds::locked_copy(r_->lock_, r_->deint_mode_[stream]);
    return tt_poke_copy(mode, &g, sizeof(g)) ? S_OK : E_POINTER;
}
TT_NOSP HRESULT VideoRenderer::VmrDeintStub::SetDeinterlaceMode(DWORD stream, GUID *mode)
{
    GUID g = GUID_NULL_;
    if (mode && !tt_peek_copy(&g, mode, sizeof(g))) return E_POINTER;
    if (stream != 0xFFFFFFFFu && stream >= 16) return E_INVALIDARG;
    tt::UnwindLock l(r_->lock_);
    if (stream == 0xFFFFFFFFu) {
        for (int i = 0; i < 16; ++i) r_->deint_mode_[i] = g;
    } else {
        r_->deint_mode_[stream] = g;
    }
    return S_OK;
}
HRESULT VideoRenderer::VmrDeintStub::GetDeinterlacePrefs(DWORD *prefs)
{
    if (!prefs || !tt_mem_writable(prefs, sizeof(*prefs))) return E_POINTER;
    return dsr_poke_dword(prefs, ds::locked_copy(r_->lock_, r_->deint_prefs_));
}
HRESULT VideoRenderer::VmrDeintStub::SetDeinterlacePrefs(DWORD prefs)
{
    if (prefs == 0 || (prefs & ~0xFu)) return E_INVALIDARG;
    tt::UnwindLock l(r_->lock_);
    r_->deint_prefs_ = prefs;
    return S_OK;
}
HRESULT VideoRenderer::VmrDeintStub::GetActualDeinterlaceMode(DWORD stream, GUID *mode)
{
    return GetDeinterlaceMode(stream, mode);
}

TT_NOSP HRESULT VideoRenderer::VmrBmpStub::SetAlphaBitmap(const void *bmp)
{
    size_t sz = (r_->kind_ == KIND_VMR9) ? sizeof(VMR9AlphaBitmap_r_) : sizeof(VMRAlphaBitmap_r_);
    VMR9AlphaBitmap_r_ in{};
    if (!bmp || !tt_peek_copy(&in, bmp, sz)) return E_POINTER;
    if (!(in.fAlpha >= 0.0f && in.fAlpha <= 1.0f)) return E_INVALIDARG;
    tt::ScopedLock l(r_->frame_lock_);
    r_->alpha_bmp_ = in;
    r_->alpha_bmp_set_ = ((in.dwFlags & 1u /* VMRBitmap_Disable */) == 0);
    return S_OK;
}
TT_NOSP HRESULT VideoRenderer::VmrBmpStub::UpdateAlphaBitmapParameters(const void *bmp)
{
    return SetAlphaBitmap(bmp);
}
TT_NOSP HRESULT VideoRenderer::VmrBmpStub::GetAlphaBitmapParameters(void *bmp)
{
    size_t sz = (r_->kind_ == KIND_VMR9) ? sizeof(VMR9AlphaBitmap_r_) : sizeof(VMRAlphaBitmap_r_);
    if (!bmp || !tt_mem_writable(bmp, sz)) return E_POINTER;
    const auto cur = tt::locked_copy(r_->frame_lock_, r_->alpha_bmp_);
    return tt_poke_copy(bmp, &cur, sz) ? S_OK : E_POINTER;
}

HRESULT VideoRenderer::VmrMon7Stub::SetMonitor(const void *g)
{
    VMRGUID_r_ in{};
    if (!g || !tt_peek_copy(&in, g, sizeof(in))) return E_POINTER;
    GUID val = GUID_NULL_;
    bool has = false;
    if (in.pGUID) {
        if (!tt_peek_copy(&val, in.pGUID, sizeof(GUID))) return E_POINTER;
        has = true;
    }
    tt::UnwindLock l(r_->lock_);
    r_->mon7_guid_ = val;
    r_->mon7_has_guid_ = has;
    return S_OK;
}
HRESULT VideoRenderer::VmrMon7Stub::GetMonitor(void *g)
{
    if (!g || !tt_mem_writable(g, sizeof(VMRGUID_r_))) return E_POINTER;
    VMRGUID_r_ out{};
    {
        tt::UnwindLock l(r_->lock_);
        out.GUID_ = r_->mon7_guid_;
        out.pGUID = r_->mon7_has_guid_ ? &static_cast<VMRGUID_r_ *>(g)->GUID_ : nullptr;
    }
    return tt_poke_copy(g, &out, sizeof(out)) ? S_OK : E_POINTER;
}
HRESULT VideoRenderer::VmrMon7Stub::SetDefaultMonitor(const void *g)
{
    VMRGUID_r_ in{};
    if (!g || !tt_peek_copy(&in, g, sizeof(in))) return E_POINTER;
    GUID val = GUID_NULL_;
    bool has = false;
    if (in.pGUID) {
        if (!tt_peek_copy(&val, in.pGUID, sizeof(GUID))) return E_POINTER;
        has = true;
    }
    tt::UnwindLock l(r_->lock_);
    r_->mon7_def_guid_ = val;
    r_->mon7_has_def_ = has;
    return S_OK;
}
HRESULT VideoRenderer::VmrMon7Stub::GetDefaultMonitor(void *g)
{
    if (!g || !tt_mem_writable(g, sizeof(VMRGUID_r_))) return E_POINTER;
    VMRGUID_r_ out{};
    {
        tt::UnwindLock l(r_->lock_);
        out.GUID_ = r_->mon7_def_guid_;
        out.pGUID = r_->mon7_has_def_ ? &static_cast<VMRGUID_r_ *>(g)->GUID_ : nullptr;
    }
    return tt_poke_copy(g, &out, sizeof(out)) ? S_OK : E_POINTER;
}
HRESULT VideoRenderer::VmrMon7Stub::GetAvailableMonitors(void *info, DWORD max_n, DWORD *out_n)
{
    if (!out_n || !tt_mem_writable(out_n, sizeof(*out_n))) return E_POINTER;
    if (!info) return dsr_poke_dword(out_n, 1u);
    if (max_n == 0) { (void)tt::com_poke_u32_ms((uint32_t *)out_n, 0u); return E_INVALIDARG; }
    if (!tt_mem_writable(info, sizeof(VMRMONITORINFO_r_))) return E_POINTER;
    VMRMONITORINFO_r_ mi{};
    mi.rcMonitor = { 0, 0, 1920, 1080 };
    mi.dwFlags = 1 /* MONITORINFOF_PRIMARY */;
    wcopy(mi.szDevice, 32, DSW("\\\\.\\DISPLAY1"));
    wcopy(mi.szDescription, 256, DSW("Primary Display Driver"));
    if (!tt_poke_copy(info, &mi, sizeof(mi)) || !tt::com_poke_u32_ms((uint32_t *)out_n, 1u)) return E_POINTER;
    return S_OK;
}

HRESULT VideoRenderer::VmrMon9Stub::SetMonitor(UINT dev)
{
    if (dev != 0) return E_INVALIDARG;
    tt::UnwindLock l(r_->lock_);
    r_->mon9_dev_ = dev;
    return S_OK;
}
HRESULT VideoRenderer::VmrMon9Stub::GetMonitor(UINT *dev)
{
    if (!dev || !tt_mem_writable(dev, sizeof(*dev))) return E_POINTER;
    return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(dev), ds::locked_copy(r_->lock_, r_->mon9_dev_)) ? S_OK : E_POINTER;
}
HRESULT VideoRenderer::VmrMon9Stub::SetDefaultMonitor(UINT dev)
{
    if (dev != 0) return E_INVALIDARG;
    tt::UnwindLock l(r_->lock_);
    r_->mon9_def_ = dev;
    return S_OK;
}
HRESULT VideoRenderer::VmrMon9Stub::GetDefaultMonitor(UINT *dev)
{
    if (!dev || !tt_mem_writable(dev, sizeof(*dev))) return E_POINTER;
    return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(dev), ds::locked_copy(r_->lock_, r_->mon9_def_)) ? S_OK : E_POINTER;
}
HRESULT VideoRenderer::VmrMon9Stub::GetAvailableMonitors(void *info, DWORD max_n, DWORD *out_n)
{
    if (!out_n || !tt_mem_writable(out_n, sizeof(*out_n))) return E_POINTER;
    if (!info) return dsr_poke_dword(out_n, 1u);
    if (max_n == 0) { (void)tt::com_poke_u32_ms((uint32_t *)out_n, 0u); return E_INVALIDARG; }
    if (!tt_mem_writable(info, sizeof(VMR9MonitorInfo_r_))) return E_POINTER;
    VMR9MonitorInfo_r_ mi{};
    mi.uDevID = 0;
    mi.rcMonitor = { 0, 0, 1920, 1080 };
    mi.dwFlags = 1 /* MONITORINFOF_PRIMARY */;
    wcopy(mi.szDevice, 32, DSW("\\\\.\\DISPLAY1"));
    wcopy(mi.szDescription, 512, DSW("Primary Display Driver"));
    if (!tt_poke_copy(info, &mi, sizeof(mi)) || !tt::com_poke_u32_ms((uint32_t *)out_n, 1u)) return E_POINTER;
    return S_OK;
}

/* ================================================================== audio renderers */

class AudioRenderer;
class BasicAudioImpl final : public IBasicAudio_ {
public:
    AudioRenderer *r;
    explicit BasicAudioImpl(AudioRenderer *a) : r(a) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(n), 1u) ? S_OK : E_POINTER; }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ITypeInfo **ti) override { if (__builtin_expect(!ti, 0)) return E_POINTER; if (!tt::com_clear(ti)) return E_POINTER; if (i != 0) return (HRESULT)0x8002000Bu; return create_dispatch_typeinfo(IID_IBasicAudio, ti); }
    HRESULT WINAPI GetIDsOfNames(const GUID &iid, WCHAR **names, UINT n, LCID lcid, DISPID *ids) override;
    HRESULT WINAPI Invoke(DISPID id, const GUID &iid, LCID lcid, WORD flags, DISPPARAMS *p, VARIANT *res, EXCEPINFO *ei, UINT *argerr) override;
    HRESULT WINAPI put_Volume(LONG v) override;
    HRESULT WINAPI get_Volume(LONG *v) override;
    HRESULT WINAPI put_Balance(LONG v) override;
    HRESULT WINAPI get_Balance(LONG *v) override;
};
struct WAVEHDR_ { char *lpData; DWORD dwBufferLength, dwBytesRecorded; DWORD_PTR dwUser; DWORD dwFlags, dwLoops; WAVEHDR_ *lpNext; DWORD_PTR reserved; };
struct WinMM {
    UINT (WINAPI *waveOutOpen)(HANDLE *, UINT, const WAVEFORMATEX_DS *, DWORD_PTR, DWORD_PTR, DWORD);
    UINT (WINAPI *waveOutClose)(HANDLE);
    UINT (WINAPI *waveOutPrepareHeader)(HANDLE, WAVEHDR_ *, UINT);
    UINT (WINAPI *waveOutUnprepareHeader)(HANDLE, WAVEHDR_ *, UINT);
    UINT (WINAPI *waveOutWrite)(HANDLE, WAVEHDR_ *, UINT);
    UINT (WINAPI *waveOutPause)(HANDLE);
    UINT (WINAPI *waveOutRestart)(HANDLE);
    UINT (WINAPI *waveOutReset)(HANDLE);
    UINT (WINAPI *waveOutSetVolume)(HANDLE, DWORD);
};

class AudioRenderer final : public Renderer {
public:
    struct PersistPropBagTearOff final : IPersistPropertyBag_r_ {
        AudioRenderer *r_;
        explicit PersistPropBagTearOff(AudioRenderer *r) : r_(r) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return r_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return r_->AddRef(); }
        ULONG WINAPI Release() override { return r_->Release(); }
        HRESULT WINAPI GetClassID(GUID *c) override
        {
            return (c && tt_mem_writable(c, sizeof(GUID)) && tt_probe_poke_copy(c, &r_->clsid_, sizeof(GUID))) ? S_OK : E_POINTER;
        }
        HRESULT WINAPI InitNew() override { return S_OK; }
        /* the sound device, for the next connection: a device moniker's bag names it (bug: always the default one) */
        struct PropBagScratch { VARIANT v; WCHAR name[16]; };
        static PropBagScratch *alloc_prop_scratch(const WCHAR *prop)
        {
            auto *sc = static_cast<PropBagScratch *>(tt_heap_alloc(sizeof(PropBagScratch), true));
            if (!sc) return nullptr;
            tt_VariantInit(&sc->v);
            for (size_t i = 0; i < 15 && prop[i]; ++i) sc->name[i] = prop[i];
            return sc;
        }
        HRESULT WINAPI Load(IPropertyBag_r_ *bag, void *log) override
        {
            if (!bag) return S_OK;
            if (!tt_probe_com_slots(bag, { 3 })) return E_POINTER;
            tt::CallRefs self_pin;
            r_->AddRef();
            self_pin.hold(r_);
            PropBagScratch *sc = alloc_prop_scratch(r_->device_property());
            if (!sc) return E_OUTOFMEMORY;
            tt::UnwindUndo sc_undo(sc, tt_heap_free);
            GUID guid{};
            UINT id = WAVE_MAPPER_;
            sc->v.vt = r_->dsound_ ? VT_BSTR : VT_I4;
            HRESULT hr;
            { tt::AppCall app; hr = bag->Read(sc->name, &sc->v, log); }
            VARIANT v = sc->v;
            sc_undo.end();
            tt_heap_free(sc);
            bool bad = false;
            if (hr >= 0 && r_->dsound_) {
                std::u16string s;
                bad = v.vt != VT_BSTR || !tt_read_guest_wstr(v.bstrVal, s, 64) || !tt_guid_parse_w(s.c_str(), &guid, TT_GUID_BRACED_ONLY);
            } else if (hr >= 0) {
                bad = v.vt != VT_I4;
                if (!bad) id = (UINT)v.lVal;
            }
            tt_VariantClear(&v);
            if (bad) return S_OK;   /* the device stays */
            tt::SysvScopedLock l(r_->dev_lock_);
            r_->ds_guid_ = guid;
            r_->wave_id_ = id;
            return S_OK;
        }
        HRESULT WINAPI Save(IPropertyBag_r_ *bag, BOOL, BOOL) override
        {
            if (!bag) return S_OK;
            if (!tt_probe_com_slots(bag, { 4 })) return E_POINTER;
            tt::CallRefs self_pin;
            r_->AddRef();
            self_pin.hold(r_);
            PropBagScratch *sc = alloc_prop_scratch(r_->device_property());
            if (!sc) return E_OUTOFMEMORY;
            tt::UnwindUndo sc_undo(sc, tt_heap_free);
            if (r_->dsound_) {
                GUID g;
                { tt::SysvScopedLock l(r_->dev_lock_); g = r_->ds_guid_; }
                sc->v.vt = VT_BSTR;
                sc->v.bstrVal = tt_SysAllocString((const WCHAR *)tt_guid_format_w(g).c_str());
                if (!sc->v.bstrVal) { sc_undo.end(); tt_heap_free(sc); return E_OUTOFMEMORY; }
            } else {
                UINT wid;
                { tt::SysvScopedLock l(r_->dev_lock_); wid = r_->wave_id_; }
                sc->v.vt = VT_I4;
                sc->v.lVal = (LONG)wid;
            }
            tt::UnwindUndo bstr_undo(r_->dsound_ ? (void *)sc->v.bstrVal : nullptr, [](void *p) { tt_SysFreeString(static_cast<BSTR>(p)); }, false);
            HRESULT hr;
            { tt::AppCall app; hr = bag->Write(sc->name, &sc->v); }
            VARIANT v = sc->v;
            bstr_undo.end();
            sc_undo.end();
            tt_heap_free(sc);
            tt_VariantClear(&v);
            return hr;
        }
    };
    struct D3DVECTOR_r_ { float x, y, z; };
    struct DS3DBUFFER_r_ {
        DWORD dwSize;
        D3DVECTOR_r_ vPosition;
        D3DVECTOR_r_ vVelocity;
        DWORD dwInsideConeAngle;
        DWORD dwOutsideConeAngle;
        D3DVECTOR_r_ vConeOrientation;
        LONG lConeOutsideVolume;
        float flMinDistance;
        float flMaxDistance;
        DWORD dwMode;
    };
    static_assert(sizeof(DS3DBUFFER_r_) == 64);

    struct AudioRefClockTearOff final : IReferenceClock_ {
        AudioRenderer *r_;
        explicit AudioRefClockTearOff(AudioRenderer *r) : r_(r) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return r_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return r_->AddRef(); }
        ULONG WINAPI Release() override { return r_->Release(); }
        IReferenceClock_ *ensure_sys_clock()
        {
            IReferenceClock_ *sc = __atomic_load_n(&r_->sys_clk_, __ATOMIC_ACQUIRE);
            if (!sc) {
                IReferenceClock_ *created = nullptr;
                if (create_system_clock(IID_IReferenceClock, (void **)&created) < 0 || !created) return nullptr;
                IReferenceClock_ *exp = nullptr;
                if (!__atomic_compare_exchange_n(&r_->sys_clk_, &exp, created, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
                    created->Release();
                    sc = exp;
                } else {
                    sc = created;
                }
            }
            if (sc) sc->AddRef();
            return sc;
        }
        HRESULT WINAPI GetTime(REFERENCE_TIME *t) override
        {
            if (!t || !tt_mem_writable(t, sizeof(*t))) return E_POINTER;
            IReferenceClock_ *sc = ensure_sys_clock();
            if (!sc) { REFERENCE_TIME now = now_100ns(); return tt_poke_copy(t, &now, sizeof(now)) ? S_OK : E_POINTER; }
            HRESULT hr = sc->GetTime(t);
            sc->Release();
            return hr;
        }
        HRESULT WINAPI AdviseTime(REFERENCE_TIME base, REFERENCE_TIME off, HANDLE ev, DWORD_PTR *c) override
        {
            if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(c), nullptr)) return E_POINTER;
            IReferenceClock_ *sc = ensure_sys_clock();
            if (!sc) return E_OUTOFMEMORY;
            HRESULT hr = sc->AdviseTime(base, off, ev, c);
            sc->Release();
            return hr;
        }
        HRESULT WINAPI AdvisePeriodic(REFERENCE_TIME start, REFERENCE_TIME period, HANDLE sem, DWORD_PTR *c) override
        {
            if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(c), nullptr)) return E_POINTER;
            IReferenceClock_ *sc = ensure_sys_clock();
            if (!sc) return E_OUTOFMEMORY;
            HRESULT hr = sc->AdvisePeriodic(start, period, sem, c);
            sc->Release();
            return hr;
        }
        HRESULT WINAPI Unadvise(DWORD_PTR cookie) override
        {
            IReferenceClock_ *sc = __atomic_load_n(&r_->sys_clk_, __ATOMIC_ACQUIRE);
            if (!sc) return S_FALSE;
            sc->AddRef();
            HRESULT hr = sc->Unadvise(cookie);
            sc->Release();
            return hr;
        }
    };
    struct AmDSoundStub final : IAMDirectSound_r_ {
        AudioRenderer *r_; explicit AmDSoundStub(AudioRenderer *r) : r_(r) {}
        DS_DELEGATE_UNKNOWN(r_)
        HRESULT WINAPI GetDirectSoundInterface(void **pp) override
        {
            if (!tt::com_clear(pp)) return E_POINTER;
            tt::CallRefs self_pin;
            r_->AddRef();
            self_pin.hold(r_);
            IDirectSound_ *ds = nullptr;
            {
                /* ds_ is always Titania's builtin dsound object (atomic AddRef only); NoSuspend prevents
                 * SuspendThread/TerminateThread between ds_inflight_++ and -- from deadlocking close(). */
                tt::NoSuspend ns;
                {
                    tt::SysvScopedLock l(r_->dev_lock_);
                    ds = r_->ds_;
                    if (ds) r_->ds_inflight_++;
                }
                if (!ds) return VFW_E_NOT_CONNECTED;
                ds->AddRef();
                {
                    tt::SysvScopedLock l(r_->dev_lock_);
                    if (--r_->ds_inflight_ == 0) pthread_cond_broadcast(&r_->ds_inflight_cv_);
                }
            }
            return tt::com_publish_owned(pp, ds);
        }
        HRESULT WINAPI GetPrimaryBufferInterface(void **pp) override
        {
            if (!tt::com_clear(pp)) return E_POINTER;
            return E_NOTIMPL;
        }
        HRESULT WINAPI GetSecondaryBufferInterface(void **pp) override
        {
            if (!tt::com_clear(pp)) return E_POINTER;
            tt::CallRefs self_pin;
            r_->AddRef();
            self_pin.hold(r_);
            IDirectSoundBuffer_ *buf = nullptr;
            {
                /* buf_ is always Titania's builtin dsound buffer (atomic AddRef only); NoSuspend prevents
                 * SuspendThread/TerminateThread between ds_inflight_++ and -- from deadlocking close(). */
                tt::NoSuspend ns;
                {
                    tt::SysvScopedLock l(r_->dev_lock_);
                    buf = r_->buf_;
                    if (buf) r_->ds_inflight_++;
                }
                if (!buf) return VFW_E_NOT_CONNECTED;
                buf->AddRef();
                {
                    tt::SysvScopedLock l(r_->dev_lock_);
                    if (--r_->ds_inflight_ == 0) pthread_cond_broadcast(&r_->ds_inflight_cv_);
                }
            }
            return tt::com_publish_owned(pp, buf);
        }
        HRESULT WINAPI ReleaseDirectSoundInterface(void *p) override
        {
            if (!p || !tt_probe_com_iface(p)) return E_POINTER;
            tt::com_release_safe(static_cast<tt::IUnknown *>(p));
            return S_OK;
        }
        HRESULT WINAPI ReleasePrimaryBufferInterface(void *p) override
        {
            if (!p || !tt_probe_com_iface(p)) return E_POINTER;
            tt::com_release_safe(static_cast<tt::IUnknown *>(p));
            return S_OK;
        }
        HRESULT WINAPI ReleaseSecondaryBufferInterface(void *p) override
        {
            if (!p || !tt_probe_com_iface(p)) return E_POINTER;
            tt::com_release_safe(static_cast<tt::IUnknown *>(p));
            return S_OK;
        }
        HRESULT WINAPI SetFocusWindow(HWND hwnd, BOOL global) override
        {
            tt::ScopedLock l(r_->dev_lock_);
            r_->focus_hwnd_ = hwnd;
            r_->focus_global_ = global ? TRUE : FALSE;
            return S_OK;
        }
        HRESULT WINAPI GetFocusWindow(HWND *hwnd, BOOL *global) override
        {
            if (hwnd && !tt_mem_writable(hwnd, sizeof(*hwnd))) return E_POINTER;
            if (global && !tt_mem_writable(global, sizeof(*global))) return E_POINTER;
            HWND h;
            BOOL gl;
            { tt::ScopedLock l(r_->dev_lock_); h = r_->focus_hwnd_; gl = r_->focus_global_; }
            if (hwnd && !tt::com_poke_ptr_ms(reinterpret_cast<void **>(hwnd), h)) return E_POINTER;
            if (global && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(global), (uint32_t)gl)) return E_POINTER;
            return S_OK;
        }
    };
    struct DS3DBufStub final : IDirectSound3DBuffer_r_ {
        AudioRenderer *r_; explicit DS3DBufStub(AudioRenderer *r) : r_(r) {}
        DS_DELEGATE_UNKNOWN(r_)
        static bool valid_vec(float x, float y, float z) { return x == x && y == y && z == z; }
        HRESULT WINAPI TT_NOSP GetAllParameters(void *p) override
        {
            DWORD sz = 0;
            if (!p || !tt_mem_writable(p, sizeof(DS3DBUFFER_r_)) || !tt_peek_copy(&sz, p, sizeof(sz))) return E_POINTER;
            if (sz != sizeof(DS3DBUFFER_r_)) return E_INVALIDARG;
            const auto cur = tt::locked_copy(r_->dev_lock_, r_->ds3d_params_);
            return tt_poke_copy(p, &cur, sizeof(DS3DBUFFER_r_)) ? S_OK : E_POINTER;
        }
        HRESULT WINAPI GetConeAngles(DWORD *in_a, DWORD *out_a) override
        {
            if ((in_a && !tt_mem_writable(in_a, sizeof(*in_a))) || (out_a && !tt_mem_writable(out_a, sizeof(*out_a)))) return E_POINTER;
            if (!in_a && !out_a) return E_INVALIDARG;
            const auto cur = tt::locked_copy(r_->dev_lock_, r_->ds3d_params_);
            if (in_a && !tt::com_poke_u32_ms((uint32_t *)in_a, cur.dwInsideConeAngle)) return E_POINTER;
            if (out_a && !tt::com_poke_u32_ms((uint32_t *)out_a, cur.dwOutsideConeAngle)) return E_POINTER;
            return S_OK;
        }
        HRESULT WINAPI TT_NOSP GetConeOrientation(void *v) override
        {
            if (!v || !tt_mem_writable(v, sizeof(D3DVECTOR_r_))) return E_POINTER;
            const auto cur = tt::locked_copy(r_->dev_lock_, r_->ds3d_params_.vConeOrientation);
            return tt_poke_copy(v, &cur, sizeof(D3DVECTOR_r_)) ? S_OK : E_POINTER;
        }
        HRESULT WINAPI GetConeOutsideVolume(LONG *vol) override
        {
            if (!vol || !tt_mem_writable(vol, sizeof(*vol))) return E_POINTER;
            return dsr_poke_long(vol, tt::locked_copy(r_->dev_lock_, r_->ds3d_params_.lConeOutsideVolume));
        }
        HRESULT WINAPI TT_NOSP GetMaxDistance(float *d) override
        {
            if (!d || !tt_mem_writable(d, sizeof(*d))) return E_POINTER;
            float v = tt::locked_copy(r_->dev_lock_, r_->ds3d_params_.flMaxDistance);
            return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(d), __builtin_bit_cast(uint32_t, v)) ? S_OK : E_POINTER;
        }
        HRESULT WINAPI TT_NOSP GetMinDistance(float *d) override
        {
            if (!d || !tt_mem_writable(d, sizeof(*d))) return E_POINTER;
            float v = tt::locked_copy(r_->dev_lock_, r_->ds3d_params_.flMinDistance);
            return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(d), __builtin_bit_cast(uint32_t, v)) ? S_OK : E_POINTER;
        }
        HRESULT WINAPI GetMode(DWORD *m) override
        {
            if (!m || !tt_mem_writable(m, sizeof(*m))) return E_POINTER;
            return dsr_poke_dword(m, tt::locked_copy(r_->dev_lock_, r_->ds3d_params_.dwMode));
        }
        HRESULT WINAPI TT_NOSP GetPosition(void *v) override
        {
            if (!v || !tt_mem_writable(v, sizeof(D3DVECTOR_r_))) return E_POINTER;
            const auto cur = tt::locked_copy(r_->dev_lock_, r_->ds3d_params_.vPosition);
            return tt_poke_copy(v, &cur, sizeof(D3DVECTOR_r_)) ? S_OK : E_POINTER;
        }
        HRESULT WINAPI TT_NOSP GetVelocity(void *v) override
        {
            if (!v || !tt_mem_writable(v, sizeof(D3DVECTOR_r_))) return E_POINTER;
            const auto cur = tt::locked_copy(r_->dev_lock_, r_->ds3d_params_.vVelocity);
            return tt_poke_copy(v, &cur, sizeof(D3DVECTOR_r_)) ? S_OK : E_POINTER;
        }
        HRESULT WINAPI TT_NOSP SetAllParameters(const void *p, DWORD apply) override
        {
            DS3DBUFFER_r_ in{};
            if (!p || !tt_peek_copy(&in, p, sizeof(in))) return E_POINTER;
            if (apply > 1u) return E_INVALIDARG;
            if (in.dwSize != sizeof(in) || in.dwMode > 2u ||
                in.dwInsideConeAngle > 360u || in.dwOutsideConeAngle > 360u || in.dwInsideConeAngle > in.dwOutsideConeAngle ||
                in.lConeOutsideVolume < -10000 || in.lConeOutsideVolume > 0 ||
                !(in.flMinDistance > 0.0f) || !(in.flMaxDistance > 0.0f) || in.flMinDistance > in.flMaxDistance ||
                !valid_vec(in.vPosition.x, in.vPosition.y, in.vPosition.z) ||
                !valid_vec(in.vVelocity.x, in.vVelocity.y, in.vVelocity.z) ||
                !valid_vec(in.vConeOrientation.x, in.vConeOrientation.y, in.vConeOrientation.z) ||
                (in.vConeOrientation.x == 0.0f && in.vConeOrientation.y == 0.0f && in.vConeOrientation.z == 0.0f))
                return E_INVALIDARG;
            tt::ScopedLock l(r_->dev_lock_);
            r_->ds3d_params_ = in;
            return S_OK;
        }
        HRESULT WINAPI SetConeAngles(DWORD in_a, DWORD out_a, DWORD apply) override
        {
            if (apply > 1u || in_a > 360u || out_a > 360u || in_a > out_a) return E_INVALIDARG;
            tt::ScopedLock l(r_->dev_lock_);
            r_->ds3d_params_.dwInsideConeAngle = in_a;
            r_->ds3d_params_.dwOutsideConeAngle = out_a;
            return S_OK;
        }
        HRESULT WINAPI SetConeOrientation(float x, float y, float z, DWORD apply) override
        {
            if (apply > 1u || !valid_vec(x, y, z) || (x == 0.0f && y == 0.0f && z == 0.0f)) return E_INVALIDARG;
            tt::ScopedLock l(r_->dev_lock_);
            r_->ds3d_params_.vConeOrientation = { x, y, z };
            return S_OK;
        }
        HRESULT WINAPI SetConeOutsideVolume(LONG vol, DWORD apply) override
        {
            if (apply > 1u || vol < -10000 || vol > 0) return E_INVALIDARG;
            tt::ScopedLock l(r_->dev_lock_);
            r_->ds3d_params_.lConeOutsideVolume = vol;
            return S_OK;
        }
        HRESULT WINAPI SetMaxDistance(float d, DWORD apply) override
        {
            if (apply > 1u || !(d > 0.0f)) return E_INVALIDARG;
            tt::ScopedLock l(r_->dev_lock_);
            if (d < r_->ds3d_params_.flMinDistance) return E_INVALIDARG;
            r_->ds3d_params_.flMaxDistance = d;
            return S_OK;
        }
        HRESULT WINAPI SetMinDistance(float d, DWORD apply) override
        {
            if (apply > 1u || !(d > 0.0f)) return E_INVALIDARG;
            tt::ScopedLock l(r_->dev_lock_);
            if (d > r_->ds3d_params_.flMaxDistance) return E_INVALIDARG;
            r_->ds3d_params_.flMinDistance = d;
            return S_OK;
        }
        HRESULT WINAPI SetMode(DWORD m, DWORD apply) override
        {
            if (apply > 1u || m > 2u) return E_INVALIDARG;
            tt::ScopedLock l(r_->dev_lock_);
            r_->ds3d_params_.dwMode = m;
            return S_OK;
        }
        HRESULT WINAPI SetPosition(float x, float y, float z, DWORD apply) override
        {
            if (apply > 1u || !valid_vec(x, y, z)) return E_INVALIDARG;
            tt::ScopedLock l(r_->dev_lock_);
            r_->ds3d_params_.vPosition = { x, y, z };
            return S_OK;
        }
        HRESULT WINAPI SetVelocity(float x, float y, float z, DWORD apply) override
        {
            if (apply > 1u || !valid_vec(x, y, z)) return E_INVALIDARG;
            tt::ScopedLock l(r_->dev_lock_);
            r_->ds3d_params_.vVelocity = { x, y, z };
            return S_OK;
        }
    };
    IReferenceClock_ *sys_clk_ = nullptr;
    uint32_t ds_inflight_ = 0;
    HWND focus_hwnd_ = nullptr;
    BOOL focus_global_ = TRUE;
    DS3DBUFFER_r_ ds3d_params_{ sizeof(DS3DBUFFER_r_), {0,0,0}, {0,0,0}, 360, 360, {0,0,1.0f}, 0, 1.0f, 1e9f, 0 };
    bool dsound_;
    BasicAudioImpl ba_{ this };
    PersistPropBagTearOff ppb_{ this };
    AudioRefClockTearOff clk_{ this };
    AmDSoundStub am_ds_{ this };
    DS3DBufStub ds3d_{ this };
    WAVEFORMATEX_DS wf_ = {};
    LONG volume_ = 0, balance_ = 0;
    pthread_mutex_t dev_lock_ = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t ds_inflight_cv_ = PTHREAD_COND_INITIALIZER;
    bool playing_ = false;
    REFERENCE_TIME audio_queued_100ns_ = 0;
    REFERENCE_TIME audio_end_stream_ = 0;
    /* bumped (lock_ held) when a render in progress must stop writing: a flush or Stop (bug: a bool the
     * flush reset at once, so a writer waiting for room wrote the rest of a pre-seek sample) */
    unsigned gen_ = 0, sample_gen_ = 0;
    /* DirectSound */
    IDirectSound_ *ds_ = nullptr;
    IDirectSoundBuffer_ *buf_ = nullptr;
    DWORD size_ = 0, write_ = 0, last_play_ = 0;
    LONGLONG written_ = 0, played_ = 0;
    tt::TryBuf ds_stage_;
    /* WaveOut */
    WinMM mm_ = {};
    HANDLE wo_ = nullptr;
    std::optional<std::deque<WAVEHDR_ *>> hdrs_;
    std::vector<WAVEHDR_ *> hdr_pool_;   /* reused prepared WAVEHDR_ buffers (capacity in dwUser) */
    LONGLONG queued_ = 0;
    static constexpr UINT WAVE_MAPPER_ = 0xFFFFFFFF;
    GUID ds_guid_{};   /* the device (IPersistPropertyBag), under dev_lock_; GUID_NULL and WAVE_MAPPER_: the default one */
    UINT wave_id_ = WAVE_MAPPER_;
    const WCHAR *device_property() const { return dsound_ ? DSW("DSGuid") : DSW("WaveOutId"); }
    AudioRenderer(const GUID &clsid, bool ds) : Renderer(clsid, DSW("Audio Input pin (rendered)")), dsound_(ds) {}
    static void audio_destroy_cb(void *p)
    {
        auto *self = static_cast<AudioRenderer *>(p);
        if (!self || tt_unwind_ending) return;
        if (IReferenceClock_ *clk = self->sys_clk_) {
            self->sys_clk_ = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            clk->Release();
        }
    }
    [[gnu::noinline]] void destroy() override
    {
        Renderer::destroy();
        tt::UnwindUndo clk_u(this, audio_destroy_cb);
        close();
        clk_u.end();
        audio_destroy_cb(this);
    }
    ~AudioRenderer() { pthread_cond_destroy(&ds_inflight_cv_); pthread_mutex_destroy(&dev_lock_); }
    HRESULT query_extra(const GUID &iid, void **out) override
    {
        if (iid == IID_IBasicAudio) return tt::com_publish(out, static_cast<IBasicAudio_ *>(&ba_), this);
        if (iid == IID_IAMFilterMiscFlags) { (void)tt::com_clear(out); return E_NOINTERFACE; }
        if (iid == IID_IPersistPropertyBag_R) return tt::com_publish(out, &ppb_, this);
        if (dsound_) {
            if (iid == IID_IReferenceClock) return tt::com_publish(out, static_cast<IReferenceClock_ *>(&clk_), this);
            if (iid == IID_IAMDirectSound_) return tt::com_publish(out, static_cast<IAMDirectSound_r_ *>(&am_ds_), this);
            if (iid == IID_IDirectSound3DBuffer_) return tt::com_publish(out, static_cast<IDirectSound3DBuffer_r_ *>(&ds3d_), this);
        }
        return Renderer::query_extra(iid, out);
    }
    HRESULT type_at(int i, AM_MEDIA_TYPE *mt) override
    {
        if (!dsound_ || i != 0) return VFW_S_NO_MORE_ITEMS;
        memset(mt, 0, sizeof(*mt));
        mt->majortype = MEDIATYPE_Audio;
        mt->subtype = GUID_NULL_;
        mt->bFixedSizeSamples = TRUE;
        mt->bTemporalCompression = FALSE;
        mt->lSampleSize = 1;
        mt->formattype = GUID_NULL_;
        return S_OK;
    }
    bool block_in_pause() const override { return false; }
    bool decommit_on_stop() const override { return false; }
    HRESULT stopped_receive_hr() const override { return VFW_E_WRONG_STATE; }
    REFERENCE_TIME eos_due_time() override
    {
        return audio_end_stream_ > last_end_ ? audio_end_stream_ : last_end_;
    }
    struct __attribute__((packed)) WAVEFORMATEXTENSIBLE_DS {
        WAVEFORMATEX_DS Format;
        WORD wValidBitsPerSample;
        DWORD dwChannelMask;
        GUID SubFormat;
    };
    static_assert(sizeof(WAVEFORMATEXTENSIBLE_DS) == 40, "WAVEFORMATEXTENSIBLE layout");
    static DWORD default_channel_mask(WORD ch)
    {
        switch (ch) {
        case 1: return 0x0004u;
        case 2: return 0x0003u;
        case 3: return 0x0007u;
        case 4: return 0x0033u;
        case 5: return 0x0037u;
        case 6: return 0x003Fu;
        case 7: return 0x013Fu;
        case 8: return 0x063Fu;
        default: return 0;
        }
    }
    HRESULT accept(const AM_MEDIA_TYPE *mt) override
    {
        if (!(mt->majortype == MEDIATYPE_Audio) || !(mt->formattype == FORMAT_WaveFormatEx) || !mt->pbFormat || mt->cbFormat < 16) return S_FALSE;
        const WAVEFORMATEX_DS *wf = (const WAVEFORMATEX_DS *)mt->pbFormat;
        bool sub_ok = mt->subtype == MEDIASUBTYPE_PCM || mt->subtype == GUID_NULL_;
        bool pcm = sub_ok && wf->wFormatTag == 1 && (wf->wBitsPerSample == 8 || wf->wBitsPerSample == 16 || wf->wBitsPerSample == 24 || wf->wBitsPerSample == 32);
        bool fl = (mt->subtype == MEDIASUBTYPE_IEEE_FLOAT || sub_ok) && wf->wFormatTag == 3 && wf->wBitsPerSample == 32;
        bool ext = false;
        if (wf->wFormatTag == 0xFFFEu && mt->cbFormat >= sizeof(WAVEFORMATEXTENSIBLE_DS) && wf->cbSize >= 22) {
            WAVEFORMATEXTENSIBLE_DS wfe{};
            memcpy(&wfe, mt->pbFormat, sizeof(wfe));
            bool ext_pcm = (wfe.SubFormat == MEDIASUBTYPE_PCM) && (wf->wBitsPerSample == 8 || wf->wBitsPerSample == 16 || wf->wBitsPerSample == 24 || wf->wBitsPerSample == 32);
            bool ext_fl = (wfe.SubFormat == MEDIASUBTYPE_IEEE_FLOAT) && wf->wBitsPerSample == 32;
            bool sub_match = (mt->subtype == GUID_NULL_) || (ext_pcm && mt->subtype == MEDIASUBTYPE_PCM) || (ext_fl && mt->subtype == MEDIASUBTYPE_IEEE_FLOAT);
            ext = sub_match && (ext_pcm || ext_fl) && wfe.wValidBitsPerSample <= wf->wBitsPerSample;
        }
        if ((!pcm && !fl && !ext) || !wf->nChannels || wf->nChannels > 8 || !wf->nSamplesPerSec || !wf->nBlockAlign || wf->nBlockAlign != wf->nChannels * wf->wBitsPerSample / 8) return S_FALSE;
        if ((uint64_t)wf->nSamplesPerSec * wf->nBlockAlign > 0x0FFFFFFFull) return S_FALSE;
        return S_OK;
    }
    static void pool_return_hdr(const WinMM &mm, HANDLE wo, std::vector<WAVEHDR_ *> &pool, WAVEHDR_ *h)
    {
        if (pool.size() < 16 && tt::try_vec_grow(pool, pool.size() + 1u)) {
            pool.push_back(h);
            return;
        }
        if (!pool.empty()) {
            size_t min_i = 0;
            for (size_t i = 1; i < pool.size(); i++)
                if ((size_t)pool[i]->dwUser < (size_t)pool[min_i]->dwUser) min_i = i;
            if ((size_t)pool[min_i]->dwUser < (size_t)h->dwUser) {
                WAVEHDR_ *evict = pool[min_i];
                pool[min_i] = h;
                mm.waveOutUnprepareHeader(wo, evict, sizeof *evict);
                tt_heap_free(evict);
                return;
            }
        }
        mm.waveOutUnprepareHeader(wo, h, sizeof *h);
        tt_heap_free(h);
    }
    static void reclaim_list(const WinMM &mm, HANDLE wo, std::deque<WAVEHDR_ *> &hdrs, bool all, LONGLONG *queued = nullptr, std::vector<WAVEHDR_ *> *pool = nullptr)
    {
        while (!hdrs.empty() && (all || (hdrs.front()->dwFlags & 1 /* WHDR_DONE */))) {
            WAVEHDR_ *h = hdrs.front();
            hdrs.pop_front();
            if (queued) *queued -= h->dwBufferLength;
            if (pool) {
                pool_return_hdr(mm, wo, *pool, h);
            } else {
                mm.waveOutUnprepareHeader(wo, h, sizeof *h);
                tt_heap_free(h);
            }
        }
    }
    static void free_pool_list(const WinMM &mm, HANDLE wo, std::vector<WAVEHDR_ *> &pool)
    {
        for (WAVEHDR_ *h : pool) {
            mm.waveOutUnprepareHeader(wo, h, sizeof *h);
            tt_heap_free(h);
        }
        pool.clear();
    }
    void close()
    {
        IDirectSoundBuffer_ *old_buf = nullptr;
        IDirectSound_ *old_ds = nullptr;
        HANDLE old_wo = nullptr;
        WinMM old_mm = {};
        std::optional<std::deque<WAVEHDR_ *>> old_hdrs;
        std::vector<WAVEHDR_ *> old_pool;
        bool drained = true;
        {
            tt::SysvScopedLock l(dev_lock_);
            old_buf = buf_; buf_ = nullptr;
            old_ds = ds_; ds_ = nullptr;
            if (wo_) {
                old_wo = wo_; wo_ = nullptr;
                old_mm = mm_;
                old_hdrs.swap(hdrs_);
                old_pool.swap(hdr_pool_);
                queued_ = 0;
            }
            if (old_buf || old_ds) {
                while (ds_inflight_ > 0 && !tt_process_only_exiter())
                    tt_cond_wait_look(&ds_inflight_cv_, &dev_lock_);
                drained = (ds_inflight_ == 0);
            }
        }
        if (old_buf) old_buf->Stop();
        if (old_wo) {
            old_mm.waveOutReset(old_wo);
            if (old_hdrs) reclaim_list(old_mm, old_wo, *old_hdrs, true);
            free_pool_list(old_mm, old_wo, old_pool);
            old_mm.waveOutClose(old_wo);
        }
        if (drained) {
            if (old_buf) old_buf->Release();
            if (old_ds) old_ds->Release();
        }
    }
    HRESULT connected(const AM_MEDIA_TYPE *mt) override
    {
        WAVEFORMATEX_DS local_wf{};
        memcpy(&local_wf, mt->pbFormat, 16);
        local_wf.cbSize = 0;
        uint64_t bps = (uint64_t)local_wf.nSamplesPerSec * local_wf.nBlockAlign;
        if (!bps || bps > 0x0FFFFFFFull) return VFW_E_TYPE_NOT_ACCEPTED;
        /* normalize nAvgBytesPerSec from nSamplesPerSec * nBlockAlign so 0 or undersized values never cause SIGFPE */
        local_wf.nAvgBytesPerSec = (DWORD)bps;
        WAVEFORMATEXTENSIBLE_DS wfex{};
        bool use_ext = (local_wf.wFormatTag == 0xFFFEu || local_wf.nChannels > 2);
        if (use_ext) {
            if (local_wf.wFormatTag == 0xFFFEu && mt->cbFormat >= sizeof(WAVEFORMATEXTENSIBLE_DS)) {
                memcpy(&wfex, mt->pbFormat, sizeof(wfex));
                wfex.Format.cbSize = 22;
                wfex.Format.nAvgBytesPerSec = (DWORD)bps;
                if (!wfex.wValidBitsPerSample) wfex.wValidBitsPerSample = wfex.Format.wBitsPerSample;
            } else {
                wfex.Format = local_wf;
                wfex.Format.wFormatTag = 0xFFFEu;
                wfex.Format.cbSize = 22;
                wfex.wValidBitsPerSample = local_wf.wBitsPerSample;
                wfex.dwChannelMask = default_channel_mask(local_wf.nChannels);
                wfex.SubFormat = (local_wf.wFormatTag == 3) ? MEDIASUBTYPE_IEEE_FLOAT : MEDIASUBTYPE_PCM;
            }
        }
        WAVEFORMATEX_DS *open_wf = use_ext ? &wfex.Format : &local_wf;
        GUID ds_guid{};
        UINT wave_id = WAVE_MAPPER_;
        {
            tt::SysvScopedLock l(dev_lock_);
            ds_guid = ds_guid_;
            wave_id = wave_id_;
        }
        IDirectSound_ *new_ds = nullptr;
        IDirectSoundBuffer_ *new_buf = nullptr;
        DWORD new_size = 0;
        WinMM new_mm = {};
        HANDLE new_wo = nullptr;
        if (dsound_) {
            typedef HRESULT (WINAPI *create_t)(const GUID *, IDirectSound_ **, tt::IUnknown *);
            create_t create = (create_t)DSHOW_CACHED_API("dsound", "DirectSoundCreate");
            if (!create || create(&ds_guid, &new_ds, nullptr) < 0 || !new_ds) return VFW_E_NO_AUDIO_HARDWARE;
            typedef HWND (WINAPI *desk_t)(void);
            desk_t desk = (desk_t)DSHOW_CACHED_API("user32", "GetDesktopWindow");
            new_ds->SetCooperativeLevel(desk ? desk() : nullptr, 1 /* DSSCL_NORMAL */);
            uint64_t min_buf = (uint64_t)local_wf.nBlockAlign * 16;
            new_size = (DWORD)(bps < min_buf ? min_buf : bps);   /* >= 16 frames and exact multiple of nBlockAlign */
            DSBUFFERDESC_ d = {};
            d.dwSize = sizeof d;
            d.dwFlags = 0x10000 /* GETCURRENTPOSITION2 */ | 0x80 /* CTRLVOLUME */ | 0x40 /* CTRLPAN */ | 0x8000 /* GLOBALFOCUS */;
            d.dwBufferBytes = new_size;
            d.lpwfxFormat = open_wf;
            if (new_ds->CreateSoundBuffer(&d, &new_buf, nullptr) < 0 || !new_buf) {
                new_ds->Release();
                return VFW_E_NO_AUDIO_HARDWARE;
            }
            void *p1, *p2; DWORD n1, n2;
            if (new_buf->Lock(0, new_size, &p1, &n1, &p2, &n2, 0) >= 0) {
                memset(p1, local_wf.wBitsPerSample == 8 ? 0x80 : 0, n1);
                new_buf->Unlock(p1, n1, p2, n2);
            }
            new_buf->SetCurrentPosition(0);
        } else {
#define L(fn) new_mm.fn = (decltype(new_mm.fn))DSHOW_CACHED_API("winmm", #fn)
            L(waveOutOpen); L(waveOutClose); L(waveOutPrepareHeader); L(waveOutUnprepareHeader); L(waveOutWrite); L(waveOutPause);
            L(waveOutRestart); L(waveOutReset); L(waveOutSetVolume);
#undef L
            if (!new_mm.waveOutOpen || new_mm.waveOutOpen(&new_wo, wave_id, open_wf, 0, 0, 0 /* CALLBACK_NULL */) || !new_wo)
                return VFW_E_NO_AUDIO_HARDWARE;
            new_mm.waveOutPause(new_wo);
        }
        IDirectSoundBuffer_ *old_buf = nullptr;
        IDirectSound_ *old_ds = nullptr;
        HANDLE old_wo = nullptr;
        WinMM old_mm = {};
        std::optional<std::deque<WAVEHDR_ *>> old_hdrs;
        std::vector<WAVEHDR_ *> old_pool;
        bool drained = true;
        {
            tt::SysvScopedLock l(dev_lock_);
            wf_ = local_wf;
            old_buf = buf_;
            old_ds = ds_;
            if (wo_) {
                old_wo = wo_;
                old_mm = mm_;
                old_hdrs.swap(hdrs_);
                old_pool.swap(hdr_pool_);
                queued_ = 0;
            }
            ds_ = new_ds;
            buf_ = new_buf;
            size_ = new_size;
            write_ = 0; last_play_ = 0; written_ = played_ = 0;
            mm_ = new_mm;
            wo_ = new_wo;
            apply_volume();
            if (old_buf || old_ds) {
                while (ds_inflight_ > 0 && !tt_process_only_exiter())
                    tt_cond_wait_look(&ds_inflight_cv_, &dev_lock_);
                drained = (ds_inflight_ == 0);
            }
        }
        if (old_buf) old_buf->Stop();
        if (old_wo) {
            old_mm.waveOutReset(old_wo);
            if (old_hdrs) reclaim_list(old_mm, old_wo, *old_hdrs, true);
            free_pool_list(old_mm, old_wo, old_pool);
            old_mm.waveOutClose(old_wo);
        }
        if (drained) {
            if (old_buf) old_buf->Release();
            if (old_ds) old_ds->Release();
        }
        return S_OK;
    }
    void disconnected() override { close(); }
    void reset_buffer()
    {
        void *p1, *p2; DWORD n1, n2;
        if (buf_->Lock(0, size_, &p1, &n1, &p2, &n2, 0) >= 0) {
            memset(p1, wf_.wBitsPerSample == 8 ? 0x80 : 0, n1);
            buf_->Unlock(p1, n1, p2, n2);
        }
        buf_->SetCurrentPosition(0);
        write_ = 0; last_play_ = 0; written_ = played_ = 0;
    }
    void reclaim(bool all) { if (hdrs_) reclaim_list(mm_, wo_, *hdrs_, all, &queued_, &hdr_pool_); }
    REFERENCE_TIME lead() override { return 2000000; }   /* 200 ms */
    void write_ds(const BYTE *p, DWORD n, tt::UnwindLock<pthread_mutex_t> &dev_l)
    {
        if (!wf_.nBlockAlign || size_ < wf_.nBlockAlign) return;
        DWORD silence = wf_.nAvgBytesPerSec / 50;   /* ~20 ms trailing safety silence */
        silence -= silence % wf_.nBlockAlign;
        if (silence < wf_.nBlockAlign) silence = wf_.nBlockAlign;
        if (silence > size_ / 4) silence = size_ / 4;
        DWORD quarter = (size_ / 4) - (size_ / 4) % wf_.nBlockAlign;
        DWORD want_min = (DWORD)wf_.nBlockAlign * 16;
        if (want_min > quarter) want_min = quarter;
        if (want_min < wf_.nBlockAlign) want_min = wf_.nBlockAlign;
        while (n) {
            DWORD play = 0, wr = 0;
            buf_->GetCurrentPosition(&play, &wr);
            play %= size_;
            wr %= size_;
            DWORD wr_rem = wr % wf_.nBlockAlign;
            if (wr_rem) wr = (wr + (wf_.nBlockAlign - wr_rem)) % size_;
            played_ += (play + size_ - last_play_) % size_;
            last_play_ = play;
            DWORD safe = (wr + size_ - play) % size_;
            if (played_ > written_ || written_ - played_ < (LONGLONG)safe) {
                /* ran dry or fell into DirectSound's premixed window: resume at safe write cursor */
                written_ = played_ + (LONGLONG)safe;
                write_ = wr;
            }
            DWORD space = (DWORD)(size_ - (written_ - played_));
            space -= space % wf_.nBlockAlign;
            /* Never require more free space than size_ - safe can ever offer (small buffers livelock otherwise). */
            DWORD max_space = size_ > safe ? size_ - safe : 0;
            max_space -= max_space % wf_.nBlockAlign;
            DWORD min_space = max_space && want_min > max_space ? max_space : want_min;
            if (space < min_space) {
                DWORD deficit = min_space - space;
                DWORD wait_ms = wf_.nAvgBytesPerSec ? (DWORD)((uint64_t)deficit * 1000ull / wf_.nAvgBytesPerSec) : 5u;
                if (wait_ms < 1u) wait_ms = 1u;
                if (wait_ms > 10u) wait_ms = 10u;
                {
                    tt::NoStop ns;
                    dev_l.entry.held(nullptr);
                    pthread_mutex_unlock(&dev_lock_);
                }
                bool stop;
                {
                    tt::UnwindLock bl(lock_);
                    stop = gen_ != sample_gen_ || tt_process_only_exiter() || tt_process_is_terminating();
                    if (!stop && !ready_ && !flushing_ && state_ == State_Paused) { ready_ = true; cond_broadcast(); }
                    if (!stop) cond_wait_ms(wait_ms);
                    stop = gen_ != sample_gen_ || tt_process_only_exiter() || tt_process_is_terminating();
                }
                dev_l.entry.lock(&dev_lock_, &dev_lock_, false);
                if (stop || !buf_) return;
                continue;
            }
            DWORD k = n < space ? n : space;
            BYTE stack_tmp[2048];
            BYTE *src = nullptr;
            if (ds_stage_.resize(k)) {
                src = ds_stage_.bytes();
            } else {
                DWORD max_k = (DWORD)(sizeof(stack_tmp) - sizeof(stack_tmp) % wf_.nBlockAlign);
                if (!max_k) return;
                if (k > max_k) k = max_k;
                src = stack_tmp;
            }
            if (!tt_peek_copy(src, p, k)) {
                {
                    tt::NoStop ns;
                    dev_l.entry.held(nullptr);
                    pthread_mutex_unlock(&dev_lock_);
                }
                tt_raise_guest_fault(false);
                dev_l.entry.lock(&dev_lock_, &dev_lock_, false);
                if (__atomic_load_n(&gen_, __ATOMIC_RELAXED) != sample_gen_ || !buf_) return;
                continue;
            }
            void *p1, *p2; DWORD n1, n2;
            if (buf_->Lock(write_, k, &p1, &n1, &p2, &n2, 0) < 0) return;
            DWORD c1 = n1 < k ? n1 : k;
            memcpy(p1, src, c1);
            if (p2 && k > c1) memcpy(p2, src + c1, n2 < k - c1 ? n2 : k - c1);
            buf_->Unlock(p1, n1, p2, n2);
            write_ = (write_ + k) % size_; written_ += k; p += k; n -= k;
            /* silence after the data: a late sample or the end plays nothing old */
            if (!n || space - k < min_space) {
                DWORD free_after = (DWORD)(size_ - (written_ - played_));
                DWORD z = free_after < silence ? free_after : silence;
                if (z && buf_->Lock(write_, z, &p1, &n1, &p2, &n2, 0) >= 0) {
                    memset(p1, wf_.wBitsPerSample == 8 ? 0x80 : 0, n1);
                    if (p2) memset(p2, wf_.wBitsPerSample == 8 ? 0x80 : 0, n2);
                    buf_->Unlock(p1, n1, p2, n2);
                }
            }
        }
    }
    /* Returns true if reading the guest sample faulted (caller raises outside dev_lock_). */
    bool write_wo_pooled(const BYTE *src, DWORD n)
    {
        reclaim(false);
        if (!hdrs_) {
            if (!tt::try_alloc_probe(512u + 16u * sizeof(void *))) return false;
            hdrs_.emplace();
        }
        if (!tt::try_deque_push_ok(*hdrs_)) return false;
        WAVEHDR_ *h = nullptr;
        size_t best_i = (size_t)-1;
        size_t best_cap = SIZE_MAX;
        for (size_t i = 0; i < hdr_pool_.size(); i++) {
            size_t cap = (size_t)hdr_pool_[i]->dwUser;
            if (cap >= n && cap < best_cap) { best_cap = cap; best_i = i; }
        }
        bool was_prepared = false;
        if (best_i != (size_t)-1) {
            h = hdr_pool_[best_i];
            hdr_pool_[best_i] = hdr_pool_.back();
            hdr_pool_.pop_back();
            was_prepared = true;
        } else {
            size_t total = 0;
            if (!tt::checked_add(sizeof(WAVEHDR_), (size_t)n, &total)) return false;
            h = (WAVEHDR_ *)tt_heap_alloc(total, false);
            if (!h) return false;
            memset(h, 0, sizeof *h);
            h->lpData = (char *)(h + 1);
            h->dwUser = (DWORD_PTR)n;
        }
        if (!tt_peek_copy(h->lpData, src, n)) {
            uintptr_t faddr = tt_peek_fault_addr;
            int fvm = tt_peek_fault_vm;
            if (was_prepared) pool_return_hdr(mm_, wo_, hdr_pool_, h);
            else tt_heap_free(h);
            tt_peek_fault_addr = faddr;
            tt_peek_fault_vm = fvm;
            return true;
        }
        h->dwBufferLength = n;
        if (!was_prepared) {
            if (mm_.waveOutPrepareHeader(wo_, h, sizeof *h)) { tt_heap_free(h); return false; }
        } else {
            h->dwFlags &= ~1u /* WHDR_DONE */;
        }
        if (mm_.waveOutWrite(wo_, h, sizeof *h)) {
            pool_return_hdr(mm_, wo_, hdr_pool_, h);
            return false;
        }
        hdrs_->push_back(h);
        queued_ += n;
        return false;
    }
    void render(const SampleSnap &snap) override
    {
        if (!snap.have_ptr || !snap.ptr || snap.actual <= 0) return;
        DWORD n = (DWORD)snap.actual;
        if (!dsound_) {
            for (;;) {
                bool faulted = false;
                {
                    tt::SysvScopedLock l(dev_lock_);
                    if (wo_) faulted = write_wo_pooled(snap.ptr, n);
                }
                if (!faulted) return;
                tt_raise_guest_fault(false);
                if (__atomic_load_n(&gen_, __ATOMIC_RELAXED) != sample_gen_) return;
            }
        }
        tt::UnwindLock l(dev_lock_);
        if (buf_) write_ds(snap.ptr, n, l);
    }
    void prepare(const SampleSnap &snap) override
    {
        sample_gen_ = gen_;
        LONG n = snap.actual;
        if (n > 0 && wf_.nAvgBytesPerSec > 0) {
            REFERENCE_TIME dur = (REFERENCE_TIME)((uint64_t)n * 10000000ull / (uint64_t)wf_.nAvgBytesPerSec);
            if (state_ == State_Running) {
                REFERENCE_TIME now = stream_now();
                if (now < 0) now = 0;
                audio_end_stream_ = (audio_end_stream_ > now ? audio_end_stream_ : now) + dur;
            } else {
                audio_queued_100ns_ += dur;
            }
        }
    }   /* lock_ held */
    void abort_render() override { gen_++; }
    void started() override
    {
        if (audio_queued_100ns_ > 0) {
            REFERENCE_TIME now = stream_now();
            if (now < 0) now = 0;
            audio_end_stream_ = (audio_end_stream_ > now ? audio_end_stream_ : now) + audio_queued_100ns_;
            audio_queued_100ns_ = 0;
        }
        tt::SysvScopedLock l(dev_lock_);
        if (buf_) buf_->Play(0, 0, 1 /* DSBPLAY_LOOPING */);
        if (wo_) mm_.waveOutRestart(wo_);
        playing_ = true;
    }
    void paused() override
    {
        tt::SysvScopedLock l(dev_lock_);
        if (buf_) buf_->Stop();
        if (wo_) mm_.waveOutPause(wo_);
        playing_ = false;
    }
    void halt()
    {
        tt::SysvScopedLock l(dev_lock_);
        if (buf_) { buf_->Stop(); reset_buffer(); }
        if (wo_) { mm_.waveOutReset(wo_); reclaim(true); mm_.waveOutPause(wo_); }
        playing_ = false;
    }
    void stopped() override { audio_queued_100ns_ = 0; audio_end_stream_ = 0; halt(); }
    void flushed() override
    {
        audio_queued_100ns_ = 0;
        audio_end_stream_ = 0;
        bool was = playing_;
        halt();
        if (was) started();
    }
    void apply_volume()
    {
        if (buf_) { buf_->SetVolume(volume_); buf_->SetPan(balance_); }
        if (wo_ && mm_.waveOutSetVolume) {
            double g = pow(10.0, volume_ / 2000.0);
            double gl = g * (balance_ > 0 ? pow(10.0, -balance_ / 2000.0) : 1), gr = g * (balance_ < 0 ? pow(10.0, balance_ / 2000.0) : 1);
            mm_.waveOutSetVolume(wo_, (DWORD)(gl * 0xFFFF) | (DWORD)(gr * 0xFFFF) << 16);
        }
    }
};
HRESULT BasicAudioImpl::QueryInterface(const GUID &iid, void **out) { return r->QueryInterface(iid, out); }
ULONG BasicAudioImpl::AddRef() { return r->AddRef(); }
ULONG BasicAudioImpl::Release() { return r->Release(); }
HRESULT BasicAudioImpl::GetIDsOfNames(const GUID &iid, WCHAR **names, UINT n, LCID, DISPID *ids)
{
    static const DsDispEntry k_ba[] = { { "Volume", 1 }, { "Balance", 2 } };
    return ds_disp_get_ids(k_ba, sizeof(k_ba) / sizeof(k_ba[0]), iid, names, n, ids);
}
HRESULT BasicAudioImpl::Invoke(DISPID id, const GUID &iid, LCID, WORD flags, DISPPARAMS *p, VARIANT *res, EXCEPINFO *, UINT *)
{
    const GUID *piid = tt_refiid_ptr(iid);
    if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
    if (!(*piid == GUID_NULL_)) return (HRESULT)0x80020001u;
    bool is_put = (flags & (4 | 8)) != 0;
    bool is_get = (flags & 2) != 0;
    bool is_call = (flags & 1) != 0;
    LONG v = 0;
    HRESULT hr = S_OK;
    if (id == 1) {
        if (is_put) { if (!ds_disp_get_long_arg(p, 0, &v)) return DISP_E_TYPEMISMATCH; return put_Volume(v); }
        if (is_get || is_call) { hr = get_Volume(&v); return hr < 0 ? hr : ds_disp_ret_long(res, v); }
    } else if (id == 2) {
        if (is_put) { if (!ds_disp_get_long_arg(p, 0, &v)) return DISP_E_TYPEMISMATCH; return put_Balance(v); }
        if (is_get || is_call) { hr = get_Balance(&v); return hr < 0 ? hr : ds_disp_ret_long(res, v); }
    }
    return DISP_E_MEMBERNOTFOUND;
}
HRESULT BasicAudioImpl::put_Volume(LONG v)
{
    if (v > 0 || v < -10000) return E_INVALIDARG;
    tt::SysvScopedLock l(r->dev_lock_);
    r->volume_ = v;
    r->apply_volume();
    return S_OK;
}
TT_NOSP HRESULT BasicAudioImpl::get_Volume(LONG *v) { if (!v || !tt_mem_writable(v, sizeof(*v))) return E_POINTER; return dsr_poke_long(v, r->volume_); }
HRESULT BasicAudioImpl::put_Balance(LONG v)
{
    if (v > 10000 || v < -10000) return E_INVALIDARG;
    tt::SysvScopedLock l(r->dev_lock_);
    r->balance_ = v;
    r->apply_volume();
    return S_OK;
}
TT_NOSP HRESULT BasicAudioImpl::get_Balance(LONG *v) { if (!v || !tt_mem_writable(v, sizeof(*v))) return E_POINTER; return dsr_poke_long(v, r->balance_); }

/* ================================================================== the null renderer */

class NullRenderer final : public Renderer {
public:
    NullRenderer() : Renderer(CLSID_NullRenderer) {}
    HRESULT query_extra(const GUID &iid, void **out) override
    {
        if (iid == IID_IAMFilterMiscFlags || iid == IID_IQualityControl) { (void)tt::com_clear(out); return E_NOINTERFACE; }
        return Renderer::query_extra(iid, out);
    }
    HRESULT flushing_receive_hr() const override { return E_FAIL; }
    HRESULT accept(const AM_MEDIA_TYPE *) override { return S_OK; }
};

template <class F> HRESULT make_agg(F &&ctor, tt::IUnknown *outer, const GUID &iid, void **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    const GUID *piid = tt_refiid_ptr(iid);
    if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_POINTER;
    if (outer && !(*piid == IID_IUnknown)) return E_NOINTERFACE;
    return tt::finish_agg(ctor(), outer, *piid, out);
}

static void dshow_render_drain_retired(void)
{
    quartz_ui_drain_retired();
    VrwState::drain_retired();
    Notify9State::drain_retired();
    VideoRenderer::FrameBuf::drain_retired();
}

} // namespace

static HRESULT create_video_renderer_agg(tt::IUnknown *outer, const GUID &iid, void **out)
{
    return make_agg([] { return new (std::nothrow) VideoRenderer(CLSID_VideoRenderer, KIND_VR); }, outer, iid, out);
}
static HRESULT create_vmr7_agg(tt::IUnknown *outer, const GUID &iid, void **out)
{
    return make_agg([] { return new (std::nothrow) VideoRenderer(CLSID_VideoMixingRenderer, KIND_VMR7); }, outer, iid, out);
}
static HRESULT create_vmr9_agg(tt::IUnknown *outer, const GUID &iid, void **out)
{
    return make_agg([] { return new (std::nothrow) VideoRenderer(CLSID_VideoMixingRenderer9, KIND_VMR9); }, outer, iid, out);
}
static HRESULT create_evr_agg(tt::IUnknown *outer, const GUID &iid, void **out)
{
    return make_agg([] { return new (std::nothrow) VideoRenderer(CLSID_EnhancedVideoRenderer, KIND_EVR); }, outer, iid, out);
}
static HRESULT create_dsound_renderer_agg(tt::IUnknown *outer, const GUID &iid, void **out)
{
    return make_agg([] { return new (std::nothrow) AudioRenderer(CLSID_DSoundRender, true); }, outer, iid, out);
}
static HRESULT create_waveout_renderer_agg(tt::IUnknown *outer, const GUID &iid, void **out)
{
    return make_agg([] { return new (std::nothrow) AudioRenderer(CLSID_AudioRender, false); }, outer, iid, out);
}
static HRESULT create_null_renderer_agg(tt::IUnknown *outer, const GUID &iid, void **out)
{
    return make_agg([] { return new (std::nothrow) NullRenderer(); }, outer, iid, out);
}

HRESULT create_video_renderer(const GUID &iid, void **out) { return create_video_renderer_agg(nullptr, iid, out); }
HRESULT create_vmr7(const GUID &iid, void **out) { return create_vmr7_agg(nullptr, iid, out); }
HRESULT create_vmr9(const GUID &iid, void **out) { return create_vmr9_agg(nullptr, iid, out); }
HRESULT create_evr(const GUID &iid, void **out) { return create_evr_agg(nullptr, iid, out); }
HRESULT create_dsound_renderer(const GUID &iid, void **out) { return create_dsound_renderer_agg(nullptr, iid, out); }
HRESULT create_waveout_renderer(const GUID &iid, void **out) { return create_waveout_renderer_agg(nullptr, iid, out); }
HRESULT create_null_renderer(const GUID &iid, void **out) { return create_null_renderer_agg(nullptr, iid, out); }

} // namespace ds

TT_COM_CLASS_AGG(VideoRenderer, CLSID_VideoRenderer, ds::create_video_renderer_agg)
TT_COM_CLASS_AGG(VideoRendererDefault, CLSID_VideoRendererDefault, ds::create_vmr7_agg)
TT_COM_CLASS_AGG(VideoMixingRenderer, CLSID_VideoMixingRenderer, ds::create_vmr7_agg)
TT_COM_CLASS_AGG(VideoMixingRenderer9, CLSID_VideoMixingRenderer9, ds::create_vmr9_agg)
TT_COM_CLASS_AGG(EnhancedVideoRenderer, CLSID_EnhancedVideoRenderer, ds::create_evr_agg)
TT_COM_CLASS_AGG(DSoundRender, CLSID_DSoundRender, ds::create_dsound_renderer_agg)
TT_COM_CLASS_AGG(AudioRender, CLSID_AudioRender, ds::create_waveout_renderer_agg)
TT_COM_CLASS_AGG(NullRenderer, CLSID_NullRenderer, ds::create_null_renderer_agg)
