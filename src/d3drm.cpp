/*
 * d3drm.dll: Direct3D Retained Mode (DirectX 3-6) math helpers and COM scene graph
 * (IDirect3DRM/2/3, frames, meshes, mesh builders, faces, lights, materials, textures,
 * devices, viewports, wraps, animations, and typed object arrays).
 */
#include "titania.h"
#include "util/call_refs.h"
#include "util/code_ptr.h"
#include "util/com_box.h"
#include "util/com_slots.h"
#include "util/fd_io.h"
#include "util/file_save.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/poke_rollback.h"
#include "util/istream_read.h"
#include "util/guid.h"
#include "util/keep_errno.h"
#include "util/peek_len.h"
#include "util/stack_room.h"
#include "util/try_alloc.h"
#include "util/box_vec.h"
#include "util/unwind_undo.h"
#include "com.h"
#include "util/com_publish.h"
#include "util/com_cold.h"
#include "util/sysv_lock.h"
#include <math.h>
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <pthread.h>
#include <atomic>
#include <algorithm>
#include <new>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#ifndef SUCCEEDED
#define SUCCEEDED(hr) ((HRESULT)(hr) >= 0)
#define FAILED(hr) ((HRESULT)(hr) < 0)
#endif

#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif

namespace d3drm_impl {

template <class T> static bool d3drm_vec_ready(std::vector<T> &v, size_t add = 1);
template <typename T>
static inline __attribute__((always_inline)) bool d3drm_poke(T *dst, T v)
{
    if constexpr (std::is_pointer_v<T>) {
        return tt::com_poke_ptr_ms(reinterpret_cast<void **>(dst), const_cast<void *>(static_cast<const void *>(v)));
    } else if constexpr (sizeof(T) == 4) {
        uint32_t bits = 0;
        memcpy(&bits, &v, 4);
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(dst), bits);
    } else {
        return tt_probe_poke_copy(dst, &v, sizeof(v));
    }
}
[[gnu::noinline, gnu::noipa, gnu::used, gnu::section(".text")]]
static bool d3drm_peek_len(const char *s, size_t *len) { return tt_peek_len(s, len); }
/* Fault-safe guest C-string copy into TryBuf: 1=non-empty ok, 0=null/empty/fault, -1=OOM. */
static int d3drm_peek_cstr(const char *s, tt::TryBuf &out)
{
    size_t slen = 0, need = 0;
    if (!s || !d3drm_peek_len(s, &slen) || slen == 0) return 0;
    if (!tt::checked_add(slen, (size_t)1u, &need) || !out.resize(need)) return -1;
    if (!tt_peek_copy(out.data(), s, slen)) return 0;
    out.data()[slen] = '\0';
    return out.data()[0] ? 1 : 0;
}

template <typename T> using ComHolder = tt::ComBoxNode<T>;
template <typename T> using ComBox = tt::ComBox<T>;
template <typename T> using ComBoxPin = tt::ComBoxPin<T>;

template <typename T>
struct HeapVecPin {
    std::vector<T> *v_;
    tt::UnwindUndo undo_;
    __attribute__((always_inline)) explicit HeapVecPin(std::vector<T> *v = new (std::nothrow) std::vector<T>())
        : v_(v), undo_(v, tt::BoxVec<T>::drop) {}
    __attribute__((always_inline)) ~HeapVecPin()
    {
        if (v_) {
            while (!v_->empty()) {
                [[maybe_unused]] T tmp = std::move(v_->back());
                v_->pop_back();
            }
        }
        undo_.end();
        delete v_;
    }
    explicit operator bool() const { return v_ != nullptr; }
    std::vector<T> &vec() { return *v_; }
    const std::vector<T> &vec() const { return *v_; }
    HeapVecPin(const HeapVecPin &) = delete;
    HeapVecPin &operator=(const HeapVecPin &) = delete;
};

template <typename T> static ComBox<T> adopt_com(T *p) { return ComBox<T>::adopt(p); }
template <typename T> static ComBox<T> retain_com(T *p) { return ComBox<T>::retain(p); }
template <typename T>
static void drain_combox(ComBox<T> &b)
{
    if (auto *n = b.detach()) {
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        n->release();
    }
}
template <typename T>
static void drain_combox_vec(std::vector<ComBox<T>> &v)
{
    while (!v.empty()) {
        auto *n = v.back().detach();
        v.pop_back();
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        if (n) n->release();
    }
}

static HRESULT d3drm_qi_safe(tt::IUnknown *p, const GUID &iid, void **out)
{
    if (!p || !tt_probe_com_slots(p, { 0 })) return E_POINTER;
    GUID local_iid = iid;
    void *res = nullptr;
    HRESULT hr;
    { tt::AppCall app; hr = p->QueryInterface(local_iid, &res); }
    if (SUCCEEDED(hr) && res) {
        if (!d3drm_poke(out, res)) {
            tt::com_release_safe(static_cast<tt::IUnknown *>(res));
            return E_POINTER;
        }
    }
    return hr;
}

static void d3drm_rel_unk(void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); }

/* ------------------------------------------------------------------ types & constants */

using D3DVALUE = float;
using D3DCOLOR = DWORD;
using D3DRMGROUPINDEX = LONG;
using D3DRMRENDERQUALITY = DWORD;
using D3DRMMAPPING = DWORD;
using D3DRMANIMATIONOPTIONS = DWORD;
using D3DRMLOADOPTIONS = DWORD;
using D3DRMSAVEOPTIONS = DWORD;
using D3DCOLORMODEL = DWORD;

struct D3DVECTOR_ { D3DVALUE x, y, z; };
struct D3DRMVECTOR4D_ { D3DVALUE x, y, z, w; };
struct D3DRMQUATERNION_ { D3DVALUE s; D3DVECTOR_ v; };
using D3DRMMATRIX4D_ = D3DVALUE[4][4];
struct D3DRMRAY_ { D3DVECTOR_ dvDir, dvPos; };
struct D3DRMBOX_ { D3DVECTOR_ min, max; };
struct D3DRMVERTEX_ { D3DVECTOR_ position, normal; D3DVALUE tu, tv; D3DCOLOR color; };
struct D3DCOLORVALUE_ { D3DVALUE r, g, b, a; };

struct D3DRMPALETTEENTRY_ { BYTE red, green, blue, flags; };
struct D3DRMIMAGE_ {
    int width, height, aspectx, aspecty, depth, rgb, bytes_per_line;
    void *buffer1, *buffer2;
    ULONG red_mask, green_mask, blue_mask, alpha_mask;
    int palette_size;
    D3DRMPALETTEENTRY_ *palette;
};
struct D3DRMANIMATIONKEY_ {
    DWORD dwSize, dwKeyType;
    D3DVALUE dvTime;
    DWORD dwID;
    union { D3DRMQUATERNION_ dqRotateKey; D3DVECTOR_ dvScaleKey; D3DVECTOR_ dvPositionKey; };
};
struct D3DRMMATERIALOVERRIDE_ {
    DWORD dwSize, dwFlags;
    D3DCOLORVALUE_ dcDiffuse, dcAmbient, dcEmissive, dcSpecular;
    D3DVALUE dvPower;
    tt::IUnknown *lpD3DRMTex;
};

static_assert(sizeof(D3DVECTOR_) == 12, "D3DVECTOR ABI");
static_assert(sizeof(D3DRMVECTOR4D_) == 16, "D3DRMVECTOR4D ABI");
static_assert(sizeof(D3DRMQUATERNION_) == 16, "D3DRMQUATERNION ABI");
static_assert(sizeof(D3DRMMATRIX4D_) == 64, "D3DRMMATRIX4D ABI");
static_assert(sizeof(D3DRMBOX_) == 24, "D3DRMBOX ABI");
static_assert(sizeof(D3DRMRAY_) == 24, "D3DRMRAY ABI");
static_assert(sizeof(D3DRMVERTEX_) == 36, "D3DRMVERTEX ABI");
static_assert(sizeof(D3DRMANIMATIONKEY_) == 32, "D3DRMANIMATIONKEY ABI");

static constexpr HRESULT D3DRM_OK_                     = 0;
static constexpr HRESULT CLASS_E_CLASSNOTAVAILABLE_    = (HRESULT)0x80040111u;
static constexpr HRESULT D3DRMERR_BADOBJECT_           = (HRESULT)(0x88760000u | 781u);
static constexpr HRESULT D3DRMERR_BADTYPE_             = (HRESULT)(0x88760000u | 782u);
static constexpr HRESULT D3DRMERR_NOTFOUND_            = (HRESULT)(0x88760000u | 785u);
static constexpr HRESULT D3DRMERR_FILENOTFOUND_        = (HRESULT)(0x88760000u | 787u);
static constexpr HRESULT D3DRMERR_BADFILE_             = (HRESULT)(0x88760000u | 788u);
static constexpr HRESULT D3DRMERR_BADDEVICE_           = (HRESULT)(0x88760000u | 789u);
static constexpr HRESULT D3DRMERR_BADVALUE_            = (HRESULT)(0x88760000u | 790u);
static constexpr HRESULT DDERR_INVALIDCAPS_            = (HRESULT)(0x88760000u | 100u);
static constexpr HRESULT D3DRMERR_BOXNOTSET_           = (HRESULT)(0x88760000u | 804u);
static constexpr HRESULT D3DRMERR_CLIENTNOTREGISTERED_ = (HRESULT)(0x88760000u | 806u);
static constexpr HRESULT D3DRMERR_NOSUCHKEY_           = (HRESULT)(0x88760000u | 808u);

static constexpr DWORD D3DRMRENDER_GOURAUD_ = 1u + 8u + 128u;
static constexpr DWORD D3DRMLOAD_FROMFILE_ = 0x000u;
static constexpr DWORD D3DRMLOAD_FROMRESOURCE_ = 0x001u;
static constexpr DWORD D3DRMLOAD_FROMMEMORY_ = 0x002u;
static constexpr DWORD D3DRMLOAD_FROMSTREAM_ = 0x004u;
static constexpr DWORD D3DRMLOAD_SOURCE_MASK_ = 0x00fu;
static constexpr DWORD D3DRMLOAD_BYNAME_ = 0x010u;
static constexpr DWORD D3DRMLOAD_BYPOSITION_ = 0x020u;
struct D3DRMLOADMEMORY_ { void *lpMemory; DWORD dSize; };
struct D3DRMLOADRESOURCE_ { HANDLE hModule; const char *lpName; const char *lpType; };
using D3DRMLOADCALLBACK_ = void (CDECL *)(tt::IUnknown *obj, const GUID *guid, void *arg);
using D3DRMLOADTEXTURECALLBACK_ = HRESULT (CDECL *)(char *name, void *arg, tt::IUnknown **tex);
static constexpr DWORD D3DRMANIMATION_ROTATEKEY_ = 1u;
static constexpr DWORD D3DRMANIMATION_SCALEKEY_ = 2u;
static constexpr DWORD D3DRMANIMATION_POSITIONKEY_ = 3u;

using D3DRMOBJECTCALLBACK_ = void (CDECL *)(void *obj, void *arg);
using D3DRMFRAMEMOVECALLBACK_ = void (CDECL *)(void *frame, void *ctx, D3DVALUE delta);
using D3DRMUPDATECALLBACK_ = void (CDECL *)(void *device, void *ctx, int count, void *rects);
using D3DRMUSERVISUALCALLBACK_ = int (CDECL *)(void *visual, void *ctx, DWORD reason, void *dev, void *vp);

/* GUIDs */
static constexpr GUID CLSID_CDirect3DRM_             = { 0x4516ec41, 0x8f20, 0x11d0, { 0x9b, 0x6d, 0x00, 0x00, 0xc0, 0x78, 0x1b, 0xc3 } };
static constexpr GUID CLSID_CDirect3DRMDevice_       = { 0x4fa3568e, 0x623f, 0x11cf, { 0xac, 0x4a, 0x00, 0x00, 0xc0, 0x38, 0x25, 0xa1 } };
static constexpr GUID CLSID_CDirect3DRMViewport_     = { 0x4fa3568f, 0x623f, 0x11cf, { 0xac, 0x4a, 0x00, 0x00, 0xc0, 0x38, 0x25, 0xa1 } };
static constexpr GUID CLSID_CDirect3DRMFrame_        = { 0x4fa35690, 0x623f, 0x11cf, { 0xac, 0x4a, 0x00, 0x00, 0xc0, 0x38, 0x25, 0xa1 } };
static constexpr GUID CLSID_CDirect3DRMMesh_         = { 0x4fa35691, 0x623f, 0x11cf, { 0xac, 0x4a, 0x00, 0x00, 0xc0, 0x38, 0x25, 0xa1 } };
static constexpr GUID CLSID_CDirect3DRMMeshBuilder_  = { 0x4fa35692, 0x623f, 0x11cf, { 0xac, 0x4a, 0x00, 0x00, 0xc0, 0x38, 0x25, 0xa1 } };
static constexpr GUID CLSID_CDirect3DRMFace_         = { 0x4fa35693, 0x623f, 0x11cf, { 0xac, 0x4a, 0x00, 0x00, 0xc0, 0x38, 0x25, 0xa1 } };
static constexpr GUID CLSID_CDirect3DRMLight_        = { 0x4fa35694, 0x623f, 0x11cf, { 0xac, 0x4a, 0x00, 0x00, 0xc0, 0x38, 0x25, 0xa1 } };
static constexpr GUID CLSID_CDirect3DRMTexture_      = { 0x4fa35695, 0x623f, 0x11cf, { 0xac, 0x4a, 0x00, 0x00, 0xc0, 0x38, 0x25, 0xa1 } };
static constexpr GUID CLSID_CDirect3DRMWrap_         = { 0x4fa35696, 0x623f, 0x11cf, { 0xac, 0x4a, 0x00, 0x00, 0xc0, 0x38, 0x25, 0xa1 } };
static constexpr GUID CLSID_CDirect3DRMMaterial_     = { 0x4fa35697, 0x623f, 0x11cf, { 0xac, 0x4a, 0x00, 0x00, 0xc0, 0x38, 0x25, 0xa1 } };
static constexpr GUID CLSID_CDirect3DRMAnimation_    = { 0x4fa35698, 0x623f, 0x11cf, { 0xac, 0x4a, 0x00, 0x00, 0xc0, 0x38, 0x25, 0xa1 } };
static constexpr GUID CLSID_CDirect3DRMAnimationSet_ = { 0x4fa35699, 0x623f, 0x11cf, { 0xac, 0x4a, 0x00, 0x00, 0xc0, 0x38, 0x25, 0xa1 } };
static constexpr GUID CLSID_CDirect3DRMUserVisual_   = { 0x4fa3569a, 0x623f, 0x11cf, { 0xac, 0x4a, 0x00, 0x00, 0xc0, 0x38, 0x25, 0xa1 } };

static constexpr GUID IID_IUnknown_                  = { 0x00000000, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static constexpr GUID IID_IClassFactory_             = { 0x00000001, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static constexpr GUID IID_IDirect3DRM_               = { 0x2bc49361, 0x8327, 0x11cf, { 0xac, 0x4a, 0x00, 0x00, 0xc0, 0x38, 0x25, 0xa1 } };
static constexpr GUID IID_IDirect3DRM2_              = { 0x4516ecc8, 0x8f20, 0x11d0, { 0x9b, 0x6d, 0x00, 0x00, 0xc0, 0x78, 0x1b, 0xc3 } };
static constexpr GUID IID_IDirect3DRM3_              = { 0x4516ec83, 0x8f20, 0x11d0, { 0x9b, 0x6d, 0x00, 0x00, 0xc0, 0x78, 0x1b, 0xc3 } };
static constexpr GUID IID_IDirect3DRMObject_         = { 0xeb16cb00, 0xd271, 0x11ce, { 0xac, 0x48, 0x00, 0x00, 0xc0, 0x38, 0x25, 0xa1 } };
static constexpr GUID IID_IDirect3DRMVisual_         = { 0xeb16cb04, 0xd271, 0x11ce, { 0xac, 0x48, 0x00, 0x00, 0xc0, 0x38, 0x25, 0xa1 } };
static constexpr GUID IID_IDirect3DRMDevice_         = { 0xe9e19280, 0x6e05, 0x11cf, { 0xac, 0x4a, 0x00, 0x00, 0xc0, 0x38, 0x25, 0xa1 } };
static constexpr GUID IID_IDirect3DRMDevice2_        = { 0x4516ec78, 0x8f20, 0x11d0, { 0x9b, 0x6d, 0x00, 0x00, 0xc0, 0x78, 0x1b, 0xc3 } };
static constexpr GUID IID_IDirect3DRMDevice3_        = { 0x549f498b, 0xbfeb, 0x11d1, { 0x8e, 0xd8, 0x00, 0xa0, 0xc9, 0x67, 0xa4, 0x82 } };
static constexpr GUID IID_IDirect3DRMWinDevice_      = { 0xc5016cc0, 0xd273, 0x11ce, { 0xac, 0x48, 0x00, 0x00, 0xc0, 0x38, 0x25, 0xa1 } };
static constexpr GUID IID_IDirect3DRMViewport_       = { 0xeb16cb02, 0xd271, 0x11ce, { 0xac, 0x48, 0x00, 0x00, 0xc0, 0x38, 0x25, 0xa1 } };
static constexpr GUID IID_IDirect3DRMViewport2_      = { 0x4a1b1be6, 0xbfed, 0x11d1, { 0x8e, 0xd8, 0x00, 0xa0, 0xc9, 0x67, 0xa4, 0x82 } };
static constexpr GUID IID_IDirect3DRMFrame_          = { 0xeb16cb03, 0xd271, 0x11ce, { 0xac, 0x48, 0x00, 0x00, 0xc0, 0x38, 0x25, 0xa1 } };
static constexpr GUID IID_IDirect3DRMFrame2_         = { 0xc3dfbd60, 0x3988, 0x11d0, { 0x9e, 0xc2, 0x00, 0x00, 0xc0, 0x29, 0x1a, 0xc3 } };
static constexpr GUID IID_IDirect3DRMFrame3_         = { 0xff6b7f70, 0xa40e, 0x11d1, { 0x91, 0xf9, 0x00, 0x00, 0xf8, 0x75, 0x8e, 0x66 } };
static constexpr GUID IID_IDirect3DRMMesh_           = { 0xa3a80d01, 0x6e12, 0x11cf, { 0xac, 0x4a, 0x00, 0x00, 0xc0, 0x38, 0x25, 0xa1 } };
static constexpr GUID IID_IDirect3DRMMeshBuilder_    = { 0xa3a80d02, 0x6e12, 0x11cf, { 0xac, 0x4a, 0x00, 0x00, 0xc0, 0x38, 0x25, 0xa1 } };
static constexpr GUID IID_IDirect3DRMMeshBuilder2_   = { 0x4516ec77, 0x8f20, 0x11d0, { 0x9b, 0x6d, 0x00, 0x00, 0xc0, 0x78, 0x1b, 0xc3 } };
static constexpr GUID IID_IDirect3DRMMeshBuilder3_   = { 0x4516ec82, 0x8f20, 0x11d0, { 0x9b, 0x6d, 0x00, 0x00, 0xc0, 0x78, 0x1b, 0xc3 } };
static constexpr GUID IID_IDirect3DRMFace_           = { 0xeb16cb07, 0xd271, 0x11ce, { 0xac, 0x48, 0x00, 0x00, 0xc0, 0x38, 0x25, 0xa1 } };
static constexpr GUID IID_IDirect3DRMFace2_          = { 0x4516ec81, 0x8f20, 0x11d0, { 0x9b, 0x6d, 0x00, 0x00, 0xc0, 0x78, 0x1b, 0xc3 } };
static constexpr GUID IID_IDirect3DRMLight_          = { 0xeb16cb08, 0xd271, 0x11ce, { 0xac, 0x48, 0x00, 0x00, 0xc0, 0x38, 0x25, 0xa1 } };
static constexpr GUID IID_IDirect3DRMTexture_        = { 0xeb16cb09, 0xd271, 0x11ce, { 0xac, 0x48, 0x00, 0x00, 0xc0, 0x38, 0x25, 0xa1 } };
static constexpr GUID IID_IDirect3DRMTexture2_       = { 0x120f30c0, 0x1629, 0x11d0, { 0x94, 0x1c, 0x00, 0x80, 0xc8, 0x0c, 0xfa, 0x7b } };
static constexpr GUID IID_IDirect3DRMTexture3_       = { 0xff6b7f73, 0xa40e, 0x11d1, { 0x91, 0xf9, 0x00, 0x00, 0xf8, 0x75, 0x8e, 0x66 } };
static constexpr GUID IID_IDirect3DRMWrap_           = { 0xeb16cb0a, 0xd271, 0x11ce, { 0xac, 0x48, 0x00, 0x00, 0xc0, 0x38, 0x25, 0xa1 } };
static constexpr GUID IID_IDirect3DRMMaterial_       = { 0xeb16cb0b, 0xd271, 0x11ce, { 0xac, 0x48, 0x00, 0x00, 0xc0, 0x38, 0x25, 0xa1 } };
static constexpr GUID IID_IDirect3DRMMaterial2_      = { 0xff6b7f75, 0xa40e, 0x11d1, { 0x91, 0xf9, 0x00, 0x00, 0xf8, 0x75, 0x8e, 0x66 } };
static constexpr GUID IID_IDirect3DRMAnimation_      = { 0xeb16cb0d, 0xd271, 0x11ce, { 0xac, 0x48, 0x00, 0x00, 0xc0, 0x38, 0x25, 0xa1 } };
static constexpr GUID IID_IDirect3DRMAnimation2_     = { 0xff6b7f77, 0xa40e, 0x11d1, { 0x91, 0xf9, 0x00, 0x00, 0xf8, 0x75, 0x8e, 0x66 } };
static constexpr GUID IID_IDirect3DRMAnimationSet_   = { 0xeb16cb0e, 0xd271, 0x11ce, { 0xac, 0x48, 0x00, 0x00, 0xc0, 0x38, 0x25, 0xa1 } };
static constexpr GUID IID_IDirect3DRMAnimationSet2_  = { 0xff6b7f79, 0xa40e, 0x11d1, { 0x91, 0xf9, 0x00, 0x00, 0xf8, 0x75, 0x8e, 0x66 } };
static constexpr GUID IID_IDirect3DRMUserVisual_     = { 0x59163de0, 0x6d43, 0x11cf, { 0xac, 0x4a, 0x00, 0x00, 0xc0, 0x38, 0x25, 0xa1 } };
static constexpr GUID IID_IDirect3DRMDeviceArray_    = { 0xeb16cb10, 0xd271, 0x11ce, { 0xac, 0x48, 0x00, 0x00, 0xc0, 0x38, 0x25, 0xa1 } };
static constexpr GUID IID_IDirect3DRMViewportArray_  = { 0xeb16cb11, 0xd271, 0x11ce, { 0xac, 0x48, 0x00, 0x00, 0xc0, 0x38, 0x25, 0xa1 } };
static constexpr GUID IID_IDirect3DRMFrameArray_     = { 0xeb16cb12, 0xd271, 0x11ce, { 0xac, 0x48, 0x00, 0x00, 0xc0, 0x38, 0x25, 0xa1 } };
static constexpr GUID IID_IDirect3DRMVisualArray_    = { 0xeb16cb13, 0xd271, 0x11ce, { 0xac, 0x48, 0x00, 0x00, 0xc0, 0x38, 0x25, 0xa1 } };
static constexpr GUID IID_IDirect3DRMLightArray_     = { 0xeb16cb14, 0xd271, 0x11ce, { 0xac, 0x48, 0x00, 0x00, 0xc0, 0x38, 0x25, 0xa1 } };
static constexpr GUID IID_IDirect3DRMFaceArray_      = { 0xeb16cb17, 0xd271, 0x11ce, { 0xac, 0x48, 0x00, 0x00, 0xc0, 0x38, 0x25, 0xa1 } };
static constexpr GUID IID_IDirect3DRMAnimationArray_ = { 0xd5f1cae0, 0x4bd7, 0x11d1, { 0xb9, 0x74, 0x00, 0x60, 0x08, 0x3e, 0x45, 0xf3 } };
static constexpr GUID IID_IDirect3DRMPickedArray_    = { 0xeb16cb16, 0xd271, 0x11ce, { 0xac, 0x48, 0x00, 0x00, 0xc0, 0x38, 0x25, 0xa1 } };
static constexpr GUID IID_IDirect3DRMPicked2Array_   = { 0x4516ec7b, 0x8f20, 0x11d0, { 0x9b, 0x6d, 0x00, 0x00, 0xc0, 0x78, 0x1b, 0xc3 } };
static constexpr GUID IID_IDirect3DRMShadow_         = { 0xaf359780, 0xba3e, 0x11cf, { 0xac, 0x4a, 0x00, 0x00, 0xc0, 0x38, 0x25, 0xa1 } };
static constexpr GUID IID_IDirect3DRMShadow2_        = { 0x86b44e25, 0x9c82, 0x11d1, { 0xbb, 0x0b, 0x00, 0xa0, 0xc9, 0x81, 0xa0, 0xa6 } };
static constexpr GUID IID_IDirect3DRMProgressiveMesh_ = { 0x4516ec79, 0x8f20, 0x11d0, { 0x9b, 0x6d, 0x00, 0x00, 0xc0, 0x78, 0x1b, 0xc3 } };
static constexpr GUID IID_IDirect3DRMClippedVisual_  = { 0x5434e733, 0x6d66, 0x11d1, { 0xbb, 0x0b, 0x00, 0x00, 0xf8, 0x75, 0x86, 0x5a } };
static constexpr GUID IID_IDirect3D1_                = { 0x3bba0080, 0x2421, 0x11cf, { 0xa3, 0x1a, 0x00, 0xaa, 0x00, 0xb9, 0x33, 0x56 } };

static std::atomic<LONG> g_dll_objects{0};
static std::atomic<LONG> g_server_locks{0};
static pthread_mutex_t g_d3drm_lock = PTHREAD_MUTEX_INITIALIZER;

/* Guard against Linux vm.overcommit_memory=1 + zram swap inflating totalram+totalswap
 * above real commit capacity: enforce max(MemAvailable, CommitLimit - Committed_AS). */
static bool d3drm_can_commit(size_t bytes) noexcept
{
    if (!tt::can_alloc_hw(bytes)) return false;
    if (bytes < (16u << 20)) return true;
    tt::KeepErrno ke;
    int fd;
    do { fd = ::open("/proc/meminfo", O_RDONLY | O_CLOEXEC); } while (fd < 0 && errno == EINTR);
    if (fd < 0) return true;
    char buf[4096];
    size_t got = 0;
    bool ok = tt_read_all_fd(fd, buf, sizeof(buf) - 1, &got);
    ::close(fd);
    if (!ok) return true;
    buf[got] = '\0';
    uint64_t avail_kb = 0, lim_kb = 0, as_kb = 0;
    bool have_avail = false, have_lim = false;
    for (const char *p = buf; *p; ) {
        const char *eol = strchr(p, '\n');
        if (!eol) break;
        if (!strncmp(p, "MemAvailable:", 13)) { avail_kb = strtoull(p + 13, nullptr, 10); have_avail = true; }
        else if (!strncmp(p, "CommitLimit:", 12)) { lim_kb = strtoull(p + 12, nullptr, 10); have_lim = true; }
        else if (!strncmp(p, "Committed_AS:", 13)) { as_kb = strtoull(p + 13, nullptr, 10); }
        p = eol + 1;
    }
    if (have_avail || have_lim) {
        uint64_t rem_kb = (have_lim && lim_kb > as_kb) ? (lim_kb - as_kb) : 0;
        uint64_t cap_kb = (have_avail && avail_kb > rem_kb) ? avail_kb : rem_kb;
        uint64_t cap_bytes = 0;
        if (!__builtin_mul_overflow(cap_kb, (uint64_t)1024u, &cap_bytes) && (uint64_t)bytes > cap_bytes)
            return false;
    }
    return true;
}

/* Fallible realloc-backed array for trivially-copyable guest-sized geometry buffers (no SIGABRT under -fno-exceptions). */
struct UvPair { D3DVALUE first, second; };
template <typename T>
class TryVec {
    static_assert(std::is_trivially_copyable_v<T>);
    T *p_ = nullptr;
    size_t n_ = 0, cap_ = 0;
public:
    TryVec() = default;
    TryVec(const TryVec &) = delete;
    TryVec &operator=(const TryVec &) = delete;
    TryVec(TryVec &&o) noexcept : p_(o.p_), n_(o.n_), cap_(o.cap_) { o.p_ = nullptr; o.n_ = o.cap_ = 0; }
    TryVec &operator=(TryVec &&o) noexcept
    {
        if (this != &o) { free(p_); p_ = o.p_; n_ = o.n_; cap_ = o.cap_; o.p_ = nullptr; o.n_ = o.cap_ = 0; }
        return *this;
    }
    ~TryVec() { free(p_); }
    void swap(TryVec &o) noexcept { std::swap(p_, o.p_); std::swap(n_, o.n_); std::swap(cap_, o.cap_); }
    T *data() { return p_; }
    const T *data() const { return p_; }
    size_t size() const { return n_; }
    size_t capacity() const { return cap_; }
    bool empty() const { return n_ == 0; }
    T *begin() { return p_; }
    T *end() { return p_ + n_; }
    const T *begin() const { return p_; }
    const T *end() const { return p_ + n_; }
    T &operator[](size_t i) { return p_[i]; }
    const T &operator[](size_t i) const { return p_[i]; }
    T &back() { return p_[n_ - 1]; }
    const T &back() const { return p_[n_ - 1]; }
    void pop_back() { if (n_) n_--; }
    void clear() { n_ = 0; }
    void erase(T *first, T *last)
    {
        if (last <= first || first < p_ || last > p_ + n_) return;
        size_t tail = (size_t)((p_ + n_) - last);
        if (tail) memmove(first, last, tail * sizeof(T));
        n_ -= (size_t)(last - first);
    }
    bool try_reserve(size_t need)
    {
        if (need <= cap_) return true;
        size_t c = need;
        if (cap_ && need < cap_ + cap_ / 2) c = cap_ + cap_ / 2;
        size_t bytes = 0;
        if (!tt::checked_mul(c, sizeof(T), &bytes) || !d3drm_can_commit(bytes)) {
            c = need;
            if (!tt::checked_mul(c, sizeof(T), &bytes) || !d3drm_can_commit(bytes)) return false;
        }
        T *q = (T *)realloc(p_, bytes);
        if (!q && c > need) {
            if (!tt::checked_mul(need, sizeof(T), &bytes) || !d3drm_can_commit(bytes)) return false;
            c = need;
            q = (T *)realloc(p_, bytes);
        }
        if (!q) return false;
        p_ = q; cap_ = c;
        return true;
    }
    bool try_resize(size_t n, const T &fill = T{})
    {
        if (n > cap_ && !try_reserve(n)) return false;
        for (size_t i = n_; i < n; i++) p_[i] = fill;
        n_ = n;
        return true;
    }
    bool try_assign(const T *src, size_t n)
    {
        if (n > cap_ && !try_reserve(n)) return false;
        if (n) memcpy(p_, src, n * sizeof(T));
        n_ = n;
        return true;
    }
    bool try_append(const T *src, size_t n)
    {
        size_t need = 0;
        if (!n) return true;
        if (__builtin_add_overflow(n_, n, &need)) return false;
        if (need > cap_ && !try_reserve(need)) return false;
        memcpy(p_ + n_, src, n * sizeof(T));
        n_ = need;
        return true;
    }
    bool try_push_back(const T &v)
    {
        if (n_ == cap_ && !try_reserve(n_ + 1)) return false;
        p_[n_++] = v;
        return true;
    }
    bool try_copy_from(const TryVec &o) { return try_assign(o.p_, o.n_); }
};

static BYTE color_byte(D3DVALUE c)
{
    if (!(c > 0.0f)) return 0u;
    if (c >= 1.0f) return 0xffu;
    return (BYTE)floorf(c * 255.0f);
}

static D3DCOLOR make_rgba(D3DVALUE r, D3DVALUE g, D3DVALUE b, D3DVALUE a)
{
    return ((D3DCOLOR)color_byte(a) << 24) | ((D3DCOLOR)color_byte(r) << 16) |
           ((D3DCOLOR)color_byte(g) << 8) | (D3DCOLOR)color_byte(b);
}

static void mat_identity(D3DRMMATRIX4D_ m)
{
    memset(m, 0, sizeof(D3DRMMATRIX4D_));
    m[0][0] = m[1][1] = m[2][2] = m[3][3] = 1.0f;
}

static void mat_mul(D3DRMMATRIX4D_ out, const D3DRMMATRIX4D_ a, const D3DRMMATRIX4D_ b)
{
    D3DRMMATRIX4D_ t;
    for (int i = 0; i < 4; i++)
        for (int j = 0; j < 4; j++)
            t[i][j] = a[i][0] * b[0][j] + a[i][1] * b[1][j] + a[i][2] * b[2][j] + a[i][3] * b[3][j];
    memcpy(out, t, sizeof t);
}

static void mat_combine(D3DRMMATRIX4D_ cur, DWORD combine, const D3DRMMATRIX4D_ m)
{
    if (combine == 0 /* D3DRMCOMBINE_REPLACE */) memcpy(cur, m, sizeof(D3DRMMATRIX4D_));
    else if (combine == 1 /* D3DRMCOMBINE_BEFORE */) mat_mul(cur, m, cur);
    else mat_mul(cur, cur, m);
}

static bool mat_invert(D3DRMMATRIX4D_ inv, const D3DRMMATRIX4D_ m)
{
    double a[4][8];
    for (int i = 0; i < 4; i++) {
        for (int j = 0; j < 4; j++) {
            a[i][j] = m[i][j];
            a[i][j + 4] = (i == j) ? 1.0 : 0.0;
        }
    }
    for (int col = 0; col < 4; col++) {
        int piv = col;
        double best = fabs(a[col][col]);
        for (int r = col + 1; r < 4; r++) {
            double v = fabs(a[r][col]);
            if (v > best) { best = v; piv = r; }
        }
        if (best < 1e-12) return false;
        if (piv != col)
            for (int j = 0; j < 8; j++) std::swap(a[col][j], a[piv][j]);
        double d = a[col][col];
        for (int j = 0; j < 8; j++) a[col][j] /= d;
        for (int r = 0; r < 4; r++) {
            if (r == col) continue;
            double f = a[r][col];
            for (int j = 0; j < 8; j++) a[r][j] -= f * a[col][j];
        }
    }
    for (int i = 0; i < 4; i++)
        for (int j = 0; j < 4; j++)
            inv[i][j] = (float)a[i][j + 4];
    return true;
}

static D3DVECTOR_ vec_transform(const D3DRMMATRIX4D_ m, const D3DVECTOR_ &s)
{
    D3DVECTOR_ d;
    float w = s.x * m[0][3] + s.y * m[1][3] + s.z * m[2][3] + m[3][3];
    d.x = s.x * m[0][0] + s.y * m[1][0] + s.z * m[2][0] + m[3][0];
    d.y = s.x * m[0][1] + s.y * m[1][1] + s.z * m[2][1] + m[3][1];
    d.z = s.x * m[0][2] + s.y * m[1][2] + s.z * m[2][2] + m[3][2];
    if (w != 0.0f && w != 1.0f) { d.x /= w; d.y /= w; d.z /= w; }
    return d;
}

/* ------------------------------------------------------------------ shared object base */

struct DestroyCb { D3DRMOBJECTCALLBACK_ cb; void *ctx; };
class Direct3DRM;
static void d3drm_release_i1(Direct3DRM *r);

struct ObjState {
    std::atomic<LONG> ref{1};
    DWORD appdata = 0;
    const char *classname;
    std::string name;
    std::vector<DestroyCb> destroy_cbs;
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    Direct3DRM *d3drm_ref = nullptr;

    explicit ObjState(const char *cls) : classname(cls) { g_dll_objects.fetch_add(1, std::memory_order_relaxed); }
    ~ObjState() { pthread_mutex_destroy(&mu); if (d3drm_ref) d3drm_release_i1(d3drm_ref); g_dll_objects.fetch_sub(1, std::memory_order_relaxed); }

    bool try_addref()
    {
        LONG cur = ref.load(std::memory_order_acquire);
        while (cur > 0) {
            if (ref.compare_exchange_weak(cur, cur + 1, std::memory_order_acq_rel, std::memory_order_acquire))
                return true;
        }
        return false;
    }

    [[gnu::noinline]] HRESULT WINAPI add_destroy_cb(D3DRMOBJECTCALLBACK_ cb, void *ctx)
    {
        if (!cb) return D3DRMERR_BADVALUE_;
        tt::SysvScopedLock l(mu);
        if (!tt::try_vec_grow(destroy_cbs, destroy_cbs.size() + 1)) return E_OUTOFMEMORY;
        destroy_cbs.push_back({ cb, ctx });
        return D3DRM_OK_;
    }
    [[gnu::noinline]] HRESULT WINAPI del_destroy_cb(D3DRMOBJECTCALLBACK_ cb, void *ctx)
    {
        if (!cb) return D3DRMERR_BADVALUE_;
        tt::SysvScopedLock l(mu);
        for (size_t i = destroy_cbs.size(); i-- > 0;) {
            if (destroy_cbs[i].cb == cb && destroy_cbs[i].ctx == ctx) {
                destroy_cbs.erase(destroy_cbs.begin() + (ptrdiff_t)i);
                break;
            }
        }
        return D3DRM_OK_;
    }
    bool has_destroy_cbs() const noexcept { return !destroy_cbs.empty(); }
    void drain_destroy_cbs(void *iface)
    {
        for (;;) {
            DestroyCb c{};
            {
                tt::SysvScopedLock l(mu);
                if (destroy_cbs.empty()) break;
                c = destroy_cbs.back();
                destroy_cbs.pop_back();
            }
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (tt_code_callable((const void *)c.cb)) { tt::AppCall app; c.cb(iface, c.ctx); }
        }
    }
    [[gnu::noinline]] HRESULT WINAPI set_name(const char *s)
    {
        if (!s) { tt::SysvScopedLock l(mu); name.clear(); return D3DRM_OK_; }
        size_t n = 0;
        if (!d3drm_peek_len(s, &n)) return E_INVALIDARG;
        tt::TryBuf tb;
        if (n && !tb.append(s, n)) return E_OUTOFMEMORY;
        std::string tmp(tb.data() ? tb.data() : "", tb.size());
        tt::SysvScopedLock l(mu);
        name.swap(tmp);
        return D3DRM_OK_;
    }
    [[gnu::noinline]] HRESULT WINAPI get_name(DWORD *sz, char *out)
    {
        DWORD cap = 0;
        if (!sz || !tt_mem_writable(sz, sizeof(DWORD)) || !tt_peek_copy(&cap, sz, sizeof(cap))) return E_INVALIDARG;
        std::string snap;
        {
            tt::SysvScopedLock l(mu);
            if (!tt::try_str_reserve(snap, name.size())) return E_OUTOFMEMORY;
            snap.assign(name);
        }
        DWORD req = snap.empty() ? 0u : (DWORD)(snap.size() + 1);
        if (out) {
            if (cap < req) return E_INVALIDARG;
            if (req && !tt_poke_copy(out, snap.c_str(), req)) return E_INVALIDARG;
            else if (!req && cap) (void)tt_poke_zero(out, 1);
        }
        return tt_poke_copy(sz, &req, sizeof(req)) ? D3DRM_OK_ : E_INVALIDARG;
    }
    [[gnu::noinline]] HRESULT WINAPI get_class_name(DWORD *sz, char *out)
    {
        DWORD cap = 0;
        if (!sz || !tt_mem_writable(sz, sizeof(DWORD)) || !tt_peek_copy(&cap, sz, sizeof(cap))) return E_INVALIDARG;
        DWORD req = (DWORD)(strlen(classname) + 1);
        if (out) {
            if (cap < req || !tt_poke_copy(out, classname, req)) return E_INVALIDARG;
        }
        return tt_poke_copy(sz, &req, sizeof(req)) ? D3DRM_OK_ : E_INVALIDARG;
    }
};

/* ------------------------------------------------------------------ COM interfaces */

struct ID3DRMObject : tt::IUnknown {
    virtual HRESULT WINAPI Clone(tt::IUnknown *outer, const GUID &iid, void **out) = 0;
    virtual HRESULT WINAPI AddDestroyCallback(D3DRMOBJECTCALLBACK_ cb, void *ctx) = 0;
    virtual HRESULT WINAPI DeleteDestroyCallback(D3DRMOBJECTCALLBACK_ cb, void *ctx) = 0;
    virtual HRESULT WINAPI SetAppData(DWORD data) = 0;
    virtual DWORD WINAPI GetAppData() = 0;
    virtual HRESULT WINAPI SetName(const char *name) = 0;
    virtual HRESULT WINAPI GetName(DWORD *size, char *name) = 0;
    virtual HRESULT WINAPI GetClassName(DWORD *size, char *name) = 0;
};

struct ID3DRMArray : tt::IUnknown {
    virtual DWORD WINAPI GetSize() = 0;
    virtual HRESULT WINAPI GetElement(DWORD index, void **out) = 0;
};

class D3DRMArray final : public ID3DRMArray {
    std::atomic<LONG> ref_{1};
    GUID iid_;
    std::vector<tt::IUnknown *> items_;
public:
    D3DRMArray(const GUID &iid, std::vector<tt::IUnknown *> &&items) : iid_(iid), items_(std::move(items))
    {
        g_dll_objects.fetch_add(1, std::memory_order_relaxed);
    }
    const std::vector<tt::IUnknown *> &items() const { return items_; }
    [[gnu::noinline, gnu::cold]] static void destroy(void *q)
    {
        auto *self = static_cast<D3DRMArray *>(q);
        if (!self || tt_unwind_ending) return;
        if (!self->items_.empty()) {
            tt::UnwindUndo retry(self, destroy);
            while (!self->items_.empty()) {
                tt::IUnknown *p = self->items_.back();
                self->items_.pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (p) tt::com_release_safe(p);
            }
            retry.end();
        }
        delete self;
    }
    ~D3DRMArray()
    {
        g_dll_objects.fetch_sub(1, std::memory_order_relaxed);
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt_com_qi_publish(out, nullptr)) return E_POINTER;
        GUID g{};
        if (!tt_probe_read_guid(tt_refiid_ptr(iid), &g)) return E_INVALIDARG;
        if (tt_guid_eq(g, IID_IUnknown_) || tt_guid_eq(g, iid_)) { AddRef(); return tt_com_qi_publish_ref(out, this, this); }
        return CLASS_E_CLASSNOTAVAILABLE_;
    }
    ULONG WINAPI AddRef() override { return (ULONG)ref_.fetch_add(1, std::memory_order_relaxed) + 1; }
    ULONG WINAPI Release() override
    {
        LONG r = ref_.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (r == 0) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }
    DWORD WINAPI GetSize() override { return (DWORD)items_.size(); }
    HRESULT WINAPI GetElement(DWORD index, void **out) override
    {
        if (!tt_probe_out_ptr(out)) return E_INVALIDARG;
        if (index >= items_.size()) return D3DRMERR_BADVALUE_;
        tt::IUnknown *item = items_[index];
        if (item && !tt::com_addref_safe(item)) return E_POINTER;
        if (!d3drm_poke(out, (void *)item)) {
            if (item) tt::com_release_safe(item);
            return E_INVALIDARG;
        }
        return D3DRM_OK_;
    }
};

template <typename T>
static HRESULT d3drm_make_array(const GUID &iid, const std::vector<ComBox<T>> &snap, ID3DRMArray **out)
{
    tt::CallRefs refs;
    HeapVecPin<tt::IUnknown *> raw;
    if (!raw) return E_OUTOFMEMORY;
    if (!tt::try_vec_grow(raw.vec(), snap.size())) return E_OUTOFMEMORY;
    for (const auto &e : snap) {
        if (e && e.get() && tt::com_addref_safe(e.get())) {
            refs.hold(e.get(), d3drm_rel_unk);
            raw.vec().push_back(e.get());
        }
    }
    auto *a = new (std::nothrow) D3DRMArray(iid, std::move(raw.vec()));
    if (!a) return E_OUTOFMEMORY;
    for (auto *p : a->items()) refs.give(p);
    if (!d3drm_poke(out, static_cast<ID3DRMArray *>(a))) { a->Release(); return E_INVALIDARG; }
    return D3DRM_OK_;
}

struct D3DRMPICKDESC_ {
    ULONG ulFaceIdx;
    LONG lGroupIdx;
    D3DVECTOR_ vPosition;
};
struct D3DRMPICKDESC2_ {
    ULONG ulFaceIdx;
    LONG lGroupIdx;
    D3DVECTOR_ vPosition;
    D3DVALUE tu;
    D3DVALUE tv;
    D3DVECTOR_ dvNormal;
    D3DCOLOR dcColor;
};
static_assert(sizeof(D3DRMPICKDESC_) == 20, "D3DRMPICKDESC size");
static_assert(sizeof(D3DRMPICKDESC2_) == 44, "D3DRMPICKDESC2 size");

struct ID3DRMPickedArray : tt::IUnknown {
    virtual DWORD WINAPI GetSize() = 0;
    virtual HRESULT WINAPI GetPick(DWORD index, tt::IUnknown **visual, ID3DRMArray **frame_array, void *pick_desc) = 0;
};

struct D3DRMPickEntry {
    tt::IUnknown *visual = nullptr;
    tt::IUnknown *frame = nullptr;
    D3DRMPICKDESC2_ desc{};
};

class D3DRMPickedArray final : public ID3DRMPickedArray {
    std::atomic<LONG> ref_{1};
    GUID iid_;
    bool is_v2_;
    std::vector<D3DRMPickEntry> entries_;
public:
    D3DRMPickedArray(const GUID &iid, bool is_v2, std::vector<D3DRMPickEntry> &&entries)
        : iid_(iid), is_v2_(is_v2), entries_(std::move(entries))
    {
        g_dll_objects.fetch_add(1, std::memory_order_relaxed);
    }
    const std::vector<D3DRMPickEntry> &entries() const { return entries_; }
    [[gnu::noinline, gnu::cold]] static void destroy(void *q)
    {
        auto *self = static_cast<D3DRMPickedArray *>(q);
        if (!self || tt_unwind_ending) return;
        if (!self->entries_.empty()) {
            tt::UnwindUndo retry(self, destroy);
            while (!self->entries_.empty()) {
                auto &e = self->entries_.back();
                if (tt::IUnknown *v = e.visual) { e.visual = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); tt::com_release_safe(v); }
                if (tt::IUnknown *f = e.frame) { e.frame = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); tt::com_release_safe(f); }
                self->entries_.pop_back();
            }
            retry.end();
        }
        delete self;
    }
    ~D3DRMPickedArray()
    {
        g_dll_objects.fetch_sub(1, std::memory_order_relaxed);
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt_com_qi_publish(out, nullptr)) return E_POINTER;
        GUID g{};
        if (!tt_probe_read_guid(tt_refiid_ptr(iid), &g)) return E_INVALIDARG;
        if (tt_guid_eq(g, IID_IUnknown_) || tt_guid_eq(g, iid_)) {
            AddRef(); return tt_com_qi_publish_ref(out, static_cast<ID3DRMPickedArray *>(this), static_cast<ID3DRMPickedArray *>(this));
        }
        return CLASS_E_CLASSNOTAVAILABLE_;
    }
    ULONG WINAPI AddRef() override { return (ULONG)ref_.fetch_add(1, std::memory_order_relaxed) + 1; }
    ULONG WINAPI Release() override
    {
        LONG r = ref_.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (r == 0) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }
    DWORD WINAPI GetSize() override { return (DWORD)entries_.size(); }
    HRESULT WINAPI GetPick(DWORD index, tt::IUnknown **visual, ID3DRMArray **frame_array, void *pick_desc) override
    {
        size_t dsz = is_v2_ ? sizeof(D3DRMPICKDESC2_) : sizeof(D3DRMPICKDESC_);
        if ((visual && !tt_mem_writable(visual, sizeof(*visual))) ||
            (frame_array && !tt_mem_writable(frame_array, sizeof(*frame_array))) ||
            (pick_desc && !tt_mem_writable(pick_desc, dsz)))
            return E_INVALIDARG;
        bool ok = true;
        if (visual) ok &= tt_poke_zero(visual, sizeof(*visual));
        if (frame_array) ok &= tt_poke_zero(frame_array, sizeof(*frame_array));
        if (!ok) return E_INVALIDARG;
        if (index >= entries_.size()) return D3DRMERR_BADVALUE_;
        tt::SelfPin self_pin(this);
        const auto &e = entries_[index];
        tt::CallRefs refs;
        ID3DRMArray *farr = nullptr;
        if (frame_array) {
            std::vector<tt::IUnknown *> fitems;
            if (e.frame && tt::com_addref_safe(e.frame)) {
                refs.hold(e.frame, d3drm_rel_unk);
                if (!d3drm_vec_ready(fitems)) return E_OUTOFMEMORY;
                fitems.push_back(e.frame);
            }
            farr = new (std::nothrow) D3DRMArray(IID_IDirect3DRMFrameArray_, std::move(fitems));
            if (!farr) return E_OUTOFMEMORY;
            for (auto *p : static_cast<D3DRMArray *>(farr)->items()) refs.give(p);
            refs.hold(farr, d3drm_rel_unk);
        }
        tt::IUnknown *vis_out = nullptr;
        if (visual && e.visual && tt::com_addref_safe(e.visual)) {
            refs.hold(e.visual, d3drm_rel_unk);
            vis_out = e.visual;
        }
        if (pick_desc && !tt_probe_poke_copy(pick_desc, &e.desc, dsz)) return E_INVALIDARG;
        if (visual && vis_out && !d3drm_poke(visual, vis_out)) return E_INVALIDARG;
        if (frame_array && farr && !d3drm_poke(frame_array, farr)) {
            if (visual && vis_out) (void)d3drm_poke(visual, (tt::IUnknown *)nullptr);
            return E_INVALIDARG;
        }
        if (vis_out) refs.give(vis_out);
        if (farr) refs.give(farr);
        return D3DRM_OK_;
    }
};

/* Helper macro for ID3DRMObject methods forwarding to ObjState */
#define D3DRM_OBJ_METHODS(ST, OWNER_IFACE) \
    void attach_d3drm(Direct3DRM *r) { (ST).d3drm_ref = r; } \
    HRESULT WINAPI AddDestroyCallback(D3DRMOBJECTCALLBACK_ cb, void *ctx) override { return (ST).add_destroy_cb(cb, ctx); } \
    HRESULT WINAPI DeleteDestroyCallback(D3DRMOBJECTCALLBACK_ cb, void *ctx) override { return (ST).del_destroy_cb(cb, ctx); } \
    HRESULT WINAPI SetAppData(DWORD data) override { tt::ScopedLock l((ST).mu); (ST).appdata = data; return D3DRM_OK_; } \
    DWORD WINAPI GetAppData() override { tt::ScopedLock l((ST).mu); return (ST).appdata; } \
    HRESULT WINAPI SetName(const char *n) override { return (ST).set_name(n); } \
    HRESULT WINAPI GetName(DWORD *sz, char *n) override { return (ST).get_name(sz, n); } \
    HRESULT WINAPI GetClassName(DWORD *sz, char *n) override { return (ST).get_class_name(sz, n); }

/* ------------------------------------------------------------------ Material */

struct ID3DRMMaterial2 : ID3DRMObject {
    virtual HRESULT WINAPI SetPower(D3DVALUE power) = 0;
    virtual HRESULT WINAPI SetSpecular(D3DVALUE r, D3DVALUE g, D3DVALUE b) = 0;
    virtual HRESULT WINAPI SetEmissive(D3DVALUE r, D3DVALUE g, D3DVALUE b) = 0;
    virtual D3DVALUE WINAPI GetPower() = 0;
    virtual HRESULT WINAPI GetSpecular(D3DVALUE *r, D3DVALUE *g, D3DVALUE *b) = 0;
    virtual HRESULT WINAPI GetEmissive(D3DVALUE *r, D3DVALUE *g, D3DVALUE *b) = 0;
    virtual HRESULT WINAPI GetAmbient(D3DVALUE *r, D3DVALUE *g, D3DVALUE *b) = 0;
    virtual HRESULT WINAPI SetAmbient(D3DVALUE r, D3DVALUE g, D3DVALUE b) = 0;
};

class D3DRMMaterial final : public ID3DRMMaterial2 {
    ObjState st_{"Material"};
    D3DVALUE power_ = 0.0f;
    D3DVALUE sr_ = 1.0f, sg_ = 1.0f, sb_ = 1.0f;
    D3DVALUE er_ = 0.0f, eg_ = 0.0f, eb_ = 0.0f;
    D3DVALUE ar_ = 0.0f, ag_ = 0.0f, ab_ = 0.0f;
public:
    explicit D3DRMMaterial(D3DVALUE p = 0.0f) : power_(p) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt_com_qi_publish(out, nullptr)) return E_POINTER;
        GUID g{};
        if (!tt_probe_read_guid(tt_refiid_ptr(iid), &g)) return E_INVALIDARG;
        if (tt_guid_eq(g, IID_IUnknown_) || tt_guid_eq(g, IID_IDirect3DRMObject_) ||
            tt_guid_eq(g, IID_IDirect3DRMMaterial_) || tt_guid_eq(g, IID_IDirect3DRMMaterial2_)) {
            AddRef(); return tt_com_qi_publish_ref(out, this, this);
        }
        return CLASS_E_CLASSNOTAVAILABLE_;
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<D3DRMMaterial *>(p);
        if (!self || tt_unwind_ending) return;
        if (self->st_.has_destroy_cbs()) {
            tt::UnwindUndo retry(self, destroy);
            self->st_.drain_destroy_cbs(self);
            retry.end();
        }
        delete self;
    }
    ULONG WINAPI AddRef() override { return (ULONG)st_.ref.fetch_add(1, std::memory_order_relaxed) + 1; }
    void inc_ref() { st_.ref.fetch_add(1, std::memory_order_relaxed); }
    ULONG WINAPI Release() override
    {
        LONG r = st_.ref.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (r == 0) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }
    HRESULT WINAPI Clone(tt::IUnknown *outer, const GUID &iid, void **out) override
    {
        if (outer) return CLASS_E_NOAGGREGATION;
        if (!tt_probe_out_ptr(out)) return E_POINTER;
        auto *m = new (std::nothrow) D3DRMMaterial(0.0f);
        if (!m) return E_OUTOFMEMORY;
        { tt::SysvScopedLock l(st_.mu); m->power_ = power_; m->sr_ = sr_; m->sg_ = sg_; m->sb_ = sb_; m->er_ = er_; m->eg_ = eg_; m->eb_ = eb_; m->ar_ = ar_; m->ag_ = ag_; m->ab_ = ab_; }
        HRESULT hr = m->QueryInterface(iid, out);
        m->Release();
        return hr;
    }
    D3DRM_OBJ_METHODS(st_, this)
    HRESULT WINAPI SetPower(D3DVALUE p) override { tt::ScopedLock l(st_.mu); power_ = p; return D3DRM_OK_; }
    HRESULT WINAPI SetSpecular(D3DVALUE r, D3DVALUE g, D3DVALUE b) override { tt::ScopedLock l(st_.mu); sr_ = r; sg_ = g; sb_ = b; return D3DRM_OK_; }
    HRESULT WINAPI SetEmissive(D3DVALUE r, D3DVALUE g, D3DVALUE b) override { tt::ScopedLock l(st_.mu); er_ = r; eg_ = g; eb_ = b; return D3DRM_OK_; }
    D3DVALUE WINAPI GetPower() override { tt::ScopedLock l(st_.mu); return power_; }
    HRESULT WINAPI GetSpecular(D3DVALUE *r, D3DVALUE *g, D3DVALUE *b) override
    {
        if (!r || !g || !b || !tt_mem_writable(r, 4) || !tt_mem_writable(g, 4) || !tt_mem_writable(b, 4)) return E_INVALIDARG;
        D3DVALUE lr, lg, lb;
        { tt::ScopedLock l(st_.mu); lr = sr_; lg = sg_; lb = sb_; }
        if (!d3drm_poke(r, lr) || !d3drm_poke(g, lg) || !d3drm_poke(b, lb)) return E_INVALIDARG;
        return D3DRM_OK_;
    }
    HRESULT WINAPI GetEmissive(D3DVALUE *r, D3DVALUE *g, D3DVALUE *b) override
    {
        if (!r || !g || !b || !tt_mem_writable(r, 4) || !tt_mem_writable(g, 4) || !tt_mem_writable(b, 4)) return E_INVALIDARG;
        D3DVALUE lr, lg, lb;
        { tt::ScopedLock l(st_.mu); lr = er_; lg = eg_; lb = eb_; }
        if (!d3drm_poke(r, lr) || !d3drm_poke(g, lg) || !d3drm_poke(b, lb)) return E_INVALIDARG;
        return D3DRM_OK_;
    }
    HRESULT WINAPI GetAmbient(D3DVALUE *r, D3DVALUE *g, D3DVALUE *b) override
    {
        if (!r || !g || !b || !tt_mem_writable(r, 4) || !tt_mem_writable(g, 4) || !tt_mem_writable(b, 4)) return E_INVALIDARG;
        D3DVALUE lr, lg, lb;
        { tt::ScopedLock l(st_.mu); lr = ar_; lg = ag_; lb = ab_; }
        if (!d3drm_poke(r, lr) || !d3drm_poke(g, lg) || !d3drm_poke(b, lb)) return E_INVALIDARG;
        return D3DRM_OK_;
    }
    HRESULT WINAPI SetAmbient(D3DVALUE r, D3DVALUE g, D3DVALUE b) override { tt::ScopedLock l(st_.mu); ar_ = r; ag_ = g; ab_ = b; return D3DRM_OK_; }
};

/* ------------------------------------------------------------------ Light */

struct ID3DRMLight : ID3DRMObject {
    virtual HRESULT WINAPI SetType(DWORD type) = 0;
    virtual HRESULT WINAPI SetColor(D3DCOLOR color) = 0;
    virtual HRESULT WINAPI SetColorRGB(D3DVALUE r, D3DVALUE g, D3DVALUE b) = 0;
    virtual HRESULT WINAPI SetRange(D3DVALUE range) = 0;
    virtual HRESULT WINAPI SetUmbra(D3DVALUE umbra) = 0;
    virtual HRESULT WINAPI SetPenumbra(D3DVALUE penumbra) = 0;
    virtual HRESULT WINAPI SetConstantAttenuation(D3DVALUE v) = 0;
    virtual HRESULT WINAPI SetLinearAttenuation(D3DVALUE v) = 0;
    virtual HRESULT WINAPI SetQuadraticAttenuation(D3DVALUE v) = 0;
    virtual D3DVALUE WINAPI GetRange() = 0;
    virtual D3DVALUE WINAPI GetUmbra() = 0;
    virtual D3DVALUE WINAPI GetPenumbra() = 0;
    virtual D3DVALUE WINAPI GetConstantAttenuation() = 0;
    virtual D3DVALUE WINAPI GetLinearAttenuation() = 0;
    virtual D3DVALUE WINAPI GetQuadraticAttenuation() = 0;
    virtual D3DCOLOR WINAPI GetColor() = 0;
    virtual DWORD WINAPI GetType() = 0;
    virtual HRESULT WINAPI SetEnableFrame(tt::IUnknown *frame) = 0;
    virtual HRESULT WINAPI GetEnableFrame(tt::IUnknown **frame) = 0;
};

class D3DRMLight final : public ID3DRMLight {
    ObjState st_{"Light"};
    DWORD type_ = 0;
    D3DCOLOR color_ = 0xffffffffu;
    D3DVALUE range_ = 256.0f, umbra_ = 0.4f, penumbra_ = 0.5f;
    D3DVALUE catt_ = 1.0f, latt_ = 0.0f, qatt_ = 0.0f;
    ComBox<tt::IUnknown> enable_frame_;
public:
    D3DRMLight(DWORD t = 0, D3DCOLOR c = 0xffffffffu) : type_(t), color_(c) {}
    ~D3DRMLight() = default;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<D3DRMLight *>(p);
        if (!self || tt_unwind_ending) return;
        if (self->st_.has_destroy_cbs() || self->enable_frame_) {
            tt::UnwindUndo retry(self, destroy);
            self->st_.drain_destroy_cbs(self);
            drain_combox(self->enable_frame_);
            retry.end();
        }
        delete self;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt_com_qi_publish(out, nullptr)) return E_POINTER;
        GUID g{};
        if (!tt_probe_read_guid(tt_refiid_ptr(iid), &g)) return E_INVALIDARG;
        if (tt_guid_eq(g, IID_IUnknown_) || tt_guid_eq(g, IID_IDirect3DRMObject_) || tt_guid_eq(g, IID_IDirect3DRMLight_)) {
            AddRef(); return tt_com_qi_publish_ref(out, this, this);
        }
        return CLASS_E_CLASSNOTAVAILABLE_;
    }
    ULONG WINAPI AddRef() override { return (ULONG)st_.ref.fetch_add(1, std::memory_order_relaxed) + 1; }
    ULONG WINAPI Release() override
    {
        LONG r = st_.ref.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (r == 0) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }
    HRESULT WINAPI Clone(tt::IUnknown *outer, const GUID &iid, void **out) override
    {
        if (outer) return CLASS_E_NOAGGREGATION;
        if (!tt_probe_out_ptr(out)) return E_POINTER;
        auto *lt = new (std::nothrow) D3DRMLight(0, 0xffffffffu);
        if (!lt) return E_OUTOFMEMORY;
        { tt::SysvScopedLock l(st_.mu); lt->type_ = type_; lt->color_ = color_; lt->range_ = range_; lt->umbra_ = umbra_; lt->penumbra_ = penumbra_; lt->catt_ = catt_; lt->latt_ = latt_; lt->qatt_ = qatt_; }
        HRESULT hr = lt->QueryInterface(iid, out);
        lt->Release();
        return hr;
    }
    D3DRM_OBJ_METHODS(st_, this)
    HRESULT WINAPI SetType(DWORD t) override { if (t > 4) return D3DRMERR_BADVALUE_; tt::ScopedLock l(st_.mu); type_ = t; return D3DRM_OK_; }
    HRESULT WINAPI SetColor(D3DCOLOR c) override { tt::ScopedLock l(st_.mu); color_ = c; return D3DRM_OK_; }
    HRESULT WINAPI SetColorRGB(D3DVALUE r, D3DVALUE g, D3DVALUE b) override { tt::SysvScopedLock l(st_.mu); color_ = make_rgba(r, g, b, 1.0f); return D3DRM_OK_; }
    HRESULT WINAPI SetRange(D3DVALUE v) override { tt::ScopedLock l(st_.mu); range_ = v; return D3DRM_OK_; }
    HRESULT WINAPI SetUmbra(D3DVALUE v) override { tt::ScopedLock l(st_.mu); umbra_ = v; return D3DRM_OK_; }
    HRESULT WINAPI SetPenumbra(D3DVALUE v) override { tt::ScopedLock l(st_.mu); penumbra_ = v; return D3DRM_OK_; }
    HRESULT WINAPI SetConstantAttenuation(D3DVALUE v) override { tt::ScopedLock l(st_.mu); catt_ = v; return D3DRM_OK_; }
    HRESULT WINAPI SetLinearAttenuation(D3DVALUE v) override { tt::ScopedLock l(st_.mu); latt_ = v; return D3DRM_OK_; }
    HRESULT WINAPI SetQuadraticAttenuation(D3DVALUE v) override { tt::ScopedLock l(st_.mu); qatt_ = v; return D3DRM_OK_; }
    D3DVALUE WINAPI GetRange() override { tt::ScopedLock l(st_.mu); return range_; }
    D3DVALUE WINAPI GetUmbra() override { tt::ScopedLock l(st_.mu); return umbra_; }
    D3DVALUE WINAPI GetPenumbra() override { tt::ScopedLock l(st_.mu); return penumbra_; }
    D3DVALUE WINAPI GetConstantAttenuation() override { tt::ScopedLock l(st_.mu); return catt_; }
    D3DVALUE WINAPI GetLinearAttenuation() override { tt::ScopedLock l(st_.mu); return latt_; }
    D3DVALUE WINAPI GetQuadraticAttenuation() override { tt::ScopedLock l(st_.mu); return qatt_; }
    D3DCOLOR WINAPI GetColor() override { tt::ScopedLock l(st_.mu); return color_; }
    DWORD WINAPI GetType() override { tt::ScopedLock l(st_.mu); return type_; }
    HRESULT WINAPI SetEnableFrame(tt::IUnknown *f) override
    {
        tt::SelfPin self_pin(this);
        ComBox<tt::IUnknown> next = retain_com(f), old;
        if (f && !next) return E_OUTOFMEMORY;
        { tt::SysvScopedLock l(st_.mu); old = std::move(enable_frame_); enable_frame_ = std::move(next); }
        return D3DRM_OK_;
    }
    HRESULT WINAPI GetEnableFrame(tt::IUnknown **out) override
    {
        if (!tt_probe_out_ptr((void **)out)) return E_INVALIDARG;
        ComBoxPin<tt::IUnknown> cur;
        { tt::SysvScopedLock l(st_.mu); cur.set(ComBox<tt::IUnknown>(enable_frame_)); }
        if (cur && tt::com_addref_safe(cur.get())) {
            if (!d3drm_poke(out, cur.get())) { tt::com_release_safe(cur.get()); return E_INVALIDARG; }
        }
        return D3DRM_OK_;
    }
};

/* ------------------------------------------------------------------ Texture */

struct ID3DRMTexture2 : ID3DRMObject {
    virtual HRESULT WINAPI InitFromFile(const char *fn) = 0;
    virtual HRESULT WINAPI InitFromSurface(tt::IUnknown *surf) = 0;
    virtual HRESULT WINAPI InitFromResource(HANDLE res) = 0;
    virtual HRESULT WINAPI Changed(BOOL pixels, BOOL palette) = 0;
    virtual HRESULT WINAPI SetColors(DWORD c) = 0;
    virtual HRESULT WINAPI SetShades(DWORD s) = 0;
    virtual HRESULT WINAPI SetDecalSize(D3DVALUE w, D3DVALUE h) = 0;
    virtual HRESULT WINAPI SetDecalOrigin(LONG x, LONG y) = 0;
    virtual HRESULT WINAPI SetDecalScale(DWORD s) = 0;
    virtual HRESULT WINAPI SetDecalTransparency(BOOL t) = 0;
    virtual HRESULT WINAPI SetDecalTransparentColor(D3DCOLOR c) = 0;
    virtual HRESULT WINAPI GetDecalSize(D3DVALUE *w, D3DVALUE *h) = 0;
    virtual HRESULT WINAPI GetDecalOrigin(LONG *x, LONG *y) = 0;
    virtual D3DRMIMAGE_ *WINAPI GetImage() = 0;
    virtual DWORD WINAPI GetShades() = 0;
    virtual DWORD WINAPI GetColors() = 0;
    virtual DWORD WINAPI GetDecalScale() = 0;
    virtual BOOL WINAPI GetDecalTransparency() = 0;
    virtual D3DCOLOR WINAPI GetDecalTransparentColor() = 0;
    virtual HRESULT WINAPI InitFromImage(D3DRMIMAGE_ *img) = 0;
    virtual HRESULT WINAPI InitFromResource2(HANDLE mod, const char *name, const char *type) = 0;
    virtual HRESULT WINAPI GenerateMIPMap(DWORD flags) = 0;
};

struct ID3DRMTexture3 : ID3DRMObject {
    virtual HRESULT WINAPI InitFromFile(const char *fn) = 0;
    virtual HRESULT WINAPI InitFromSurface(tt::IUnknown *surf) = 0;
    virtual HRESULT WINAPI InitFromResource(HANDLE res) = 0;
    virtual HRESULT WINAPI Changed(DWORD flags, DWORD rect_count, void *rects) = 0;
    virtual HRESULT WINAPI SetColors(DWORD c) = 0;
    virtual HRESULT WINAPI SetShades(DWORD s) = 0;
    virtual HRESULT WINAPI SetDecalSize(D3DVALUE w, D3DVALUE h) = 0;
    virtual HRESULT WINAPI SetDecalOrigin(LONG x, LONG y) = 0;
    virtual HRESULT WINAPI SetDecalScale(DWORD s) = 0;
    virtual HRESULT WINAPI SetDecalTransparency(BOOL t) = 0;
    virtual HRESULT WINAPI SetDecalTransparentColor(D3DCOLOR c) = 0;
    virtual HRESULT WINAPI GetDecalSize(D3DVALUE *w, D3DVALUE *h) = 0;
    virtual HRESULT WINAPI GetDecalOrigin(LONG *x, LONG *y) = 0;
    virtual D3DRMIMAGE_ *WINAPI GetImage() = 0;
    virtual DWORD WINAPI GetShades() = 0;
    virtual DWORD WINAPI GetColors() = 0;
    virtual DWORD WINAPI GetDecalScale() = 0;
    virtual BOOL WINAPI GetDecalTransparency() = 0;
    virtual D3DCOLOR WINAPI GetDecalTransparentColor() = 0;
    virtual HRESULT WINAPI InitFromImage(D3DRMIMAGE_ *img) = 0;
    virtual HRESULT WINAPI InitFromResource2(HANDLE mod, const char *name, const char *type) = 0;
    virtual HRESULT WINAPI GenerateMIPMap(DWORD flags) = 0;
    virtual HRESULT WINAPI GetSurface(DWORD flags, tt::IUnknown **surf) = 0;
    virtual HRESULT WINAPI SetCacheOptions(LONG imp, DWORD flags) = 0;
    virtual HRESULT WINAPI GetCacheOptions(LONG *imp, DWORD *flags) = 0;
    virtual HRESULT WINAPI SetDownsampleCallback(void *cb, void *ctx) = 0;
    virtual HRESULT WINAPI SetValidationCallback(void *cb, void *ctx) = 0;
};

class Direct3DRM;
class D3DRMTexture final {
public:
    ObjState st_{"Texture"};
    D3DRMIMAGE_ *image_ = nullptr;
    ComBox<tt::IUnknown> surface_;
    Direct3DRM *creator_ = nullptr;    /* weak pointer guarded by g_d3drm_lock */
    tt::IUnknown *owner_ref_ = nullptr; /* strong ref on creator_->i1 acquired by InitFromImage/File */
    bool inited_ = false;
    bool flip_y_ = false;              /* v1 IDirect3DRMTexture loads BMP top-down; v2/v3 keep bottom-up */
    D3DRMIMAGE_ owned_img_{};
    TryVec<BYTE> owned_pixels_;
    TryVec<D3DRMPALETTEENTRY_> owned_pal_;
    DWORD colors_ = 8, shades_ = 16, decal_scale_ = 0;
    D3DVALUE decal_w_ = 1.0f, decal_h_ = 1.0f;
    LONG decal_x_ = 0, decal_y_ = 0;
    BOOL decal_trans_ = FALSE;
    D3DCOLOR decal_tcolor_ = 0;
    LONG cache_imp_ = 0;
    DWORD cache_flags_ = 0;

    void detach_creator_locked();
    template <bool Sysv = false> tt::IUnknown *grab_creator_i1();

    struct I2 final : ID3DRMTexture2 {
        D3DRMTexture *t;
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return t->qi(iid, out); }
        ULONG WINAPI AddRef() override { return t->addref(); }
        ULONG WINAPI Release() override { return t->release(); }
        HRESULT WINAPI Clone(tt::IUnknown *o, const GUID &iid, void **out) override { return t->clone(o, iid, out); }
        D3DRM_OBJ_METHODS(t->st_, this)
        HRESULT WINAPI InitFromFile(const char *fn) override { return t->init_file(fn, false); }
        HRESULT WINAPI InitFromSurface(tt::IUnknown *s) override { return t->init_surface(s); }
        HRESULT WINAPI InitFromResource(HANDLE r) override { return r ? D3DRM_OK_ : D3DRMERR_BADVALUE_; }
        HRESULT WINAPI Changed(BOOL, BOOL) override { return D3DRM_OK_; }
        HRESULT WINAPI SetColors(DWORD c) override { tt::ScopedLock l(t->st_.mu); t->colors_ = c; return D3DRM_OK_; }
        HRESULT WINAPI SetShades(DWORD s) override { tt::ScopedLock l(t->st_.mu); t->shades_ = s; return D3DRM_OK_; }
        HRESULT WINAPI SetDecalSize(D3DVALUE w, D3DVALUE h) override { tt::ScopedLock l(t->st_.mu); t->decal_w_ = w; t->decal_h_ = h; return D3DRM_OK_; }
        HRESULT WINAPI SetDecalOrigin(LONG x, LONG y) override { tt::ScopedLock l(t->st_.mu); t->decal_x_ = x; t->decal_y_ = y; return D3DRM_OK_; }
        HRESULT WINAPI SetDecalScale(DWORD s) override { tt::ScopedLock l(t->st_.mu); t->decal_scale_ = s; return D3DRM_OK_; }
        HRESULT WINAPI SetDecalTransparency(BOOL v) override { tt::ScopedLock l(t->st_.mu); t->decal_trans_ = v ? TRUE : FALSE; return D3DRM_OK_; }
        HRESULT WINAPI SetDecalTransparentColor(D3DCOLOR c) override { tt::ScopedLock l(t->st_.mu); t->decal_tcolor_ = c; return D3DRM_OK_; }
        HRESULT WINAPI GetDecalSize(D3DVALUE *w, D3DVALUE *h) override
        {
            if ((w && !tt_mem_writable(w, 4)) || (h && !tt_mem_writable(h, 4))) return E_INVALIDARG;
            D3DVALUE lw, lh;
            { tt::ScopedLock l(t->st_.mu); lw = t->decal_w_; lh = t->decal_h_; }
            if ((w && !d3drm_poke(w, lw)) || (h && !d3drm_poke(h, lh))) return E_INVALIDARG;
            return D3DRM_OK_;
        }
        HRESULT WINAPI GetDecalOrigin(LONG *x, LONG *y) override
        {
            if ((x && !tt_mem_writable(x, 4)) || (y && !tt_mem_writable(y, 4))) return E_INVALIDARG;
            LONG lx, ly;
            { tt::ScopedLock l(t->st_.mu); lx = t->decal_x_; ly = t->decal_y_; }
            if ((x && !d3drm_poke(x, lx)) || (y && !d3drm_poke(y, ly))) return E_INVALIDARG;
            return D3DRM_OK_;
        }
        D3DRMIMAGE_ *WINAPI GetImage() override { tt::ScopedLock l(t->st_.mu); return t->image_; }
        DWORD WINAPI GetShades() override { tt::ScopedLock l(t->st_.mu); return t->shades_; }
        DWORD WINAPI GetColors() override { tt::ScopedLock l(t->st_.mu); return t->colors_; }
        DWORD WINAPI GetDecalScale() override { tt::ScopedLock l(t->st_.mu); return t->decal_scale_; }
        BOOL WINAPI GetDecalTransparency() override { tt::ScopedLock l(t->st_.mu); return t->decal_trans_; }
        D3DCOLOR WINAPI GetDecalTransparentColor() override { tt::ScopedLock l(t->st_.mu); return t->decal_tcolor_; }
        HRESULT WINAPI TT_NOSP InitFromImage(D3DRMIMAGE_ *img) override { return t->init_image(img); }
        HRESULT WINAPI InitFromResource2(HANDLE m, const char *n, const char *ty) override { return t->init_from_resource2(m, n, ty); }
        HRESULT WINAPI GenerateMIPMap(DWORD) override { return D3DRM_OK_; }
    } i2;

    struct I3 final : ID3DRMTexture3 {
        D3DRMTexture *t;
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return t->qi(iid, out); }
        ULONG WINAPI AddRef() override { return t->addref(); }
        ULONG WINAPI Release() override { return t->release(); }
        HRESULT WINAPI Clone(tt::IUnknown *o, const GUID &iid, void **out) override { return t->clone(o, iid, out); }
        D3DRM_OBJ_METHODS(t->st_, this)
        HRESULT WINAPI InitFromFile(const char *fn) override { return t->i2.InitFromFile(fn); }
        HRESULT WINAPI InitFromSurface(tt::IUnknown *s) override { return t->init_surface(s); }
        HRESULT WINAPI InitFromResource(HANDLE r) override { return t->i2.InitFromResource(r); }
        HRESULT WINAPI Changed(DWORD, DWORD, void *) override { return D3DRM_OK_; }
        HRESULT WINAPI SetColors(DWORD c) override { return t->i2.SetColors(c); }
        HRESULT WINAPI SetShades(DWORD s) override { return t->i2.SetShades(s); }
        HRESULT WINAPI SetDecalSize(D3DVALUE w, D3DVALUE h) override { return t->i2.SetDecalSize(w, h); }
        HRESULT WINAPI SetDecalOrigin(LONG x, LONG y) override { return t->i2.SetDecalOrigin(x, y); }
        HRESULT WINAPI SetDecalScale(DWORD s) override { return t->i2.SetDecalScale(s); }
        HRESULT WINAPI SetDecalTransparency(BOOL v) override { return t->i2.SetDecalTransparency(v); }
        HRESULT WINAPI SetDecalTransparentColor(D3DCOLOR c) override { return t->i2.SetDecalTransparentColor(c); }
        HRESULT WINAPI GetDecalSize(D3DVALUE *w, D3DVALUE *h) override { return t->i2.GetDecalSize(w, h); }
        HRESULT WINAPI GetDecalOrigin(LONG *x, LONG *y) override { return t->i2.GetDecalOrigin(x, y); }
        D3DRMIMAGE_ *WINAPI GetImage() override { return t->i2.GetImage(); }
        DWORD WINAPI GetShades() override { return t->i2.GetShades(); }
        DWORD WINAPI GetColors() override { return t->i2.GetColors(); }
        DWORD WINAPI GetDecalScale() override { return t->i2.GetDecalScale(); }
        BOOL WINAPI GetDecalTransparency() override { return t->i2.GetDecalTransparency(); }
        D3DCOLOR WINAPI GetDecalTransparentColor() override { return t->i2.GetDecalTransparentColor(); }
        HRESULT WINAPI TT_NOSP InitFromImage(D3DRMIMAGE_ *img) override { return t->init_image(img); }
        HRESULT WINAPI InitFromResource2(HANDLE m, const char *n, const char *ty) override { return t->i2.InitFromResource2(m, n, ty); }
        HRESULT WINAPI GenerateMIPMap(DWORD f) override { return t->i2.GenerateMIPMap(f); }
        HRESULT WINAPI GetSurface(DWORD, tt::IUnknown **out) override
        {
            if (!tt_probe_out_ptr((void **)out)) return D3DRMERR_BADVALUE_;
            ComBoxPin<tt::IUnknown> cur;
            { tt::SysvScopedLock l(t->st_.mu); cur.set(ComBox<tt::IUnknown>(t->surface_)); }
            if (!cur) return D3DRMERR_NOTFOUND_;
            if (!tt::com_addref_safe(cur.get())) return E_POINTER;
            if (!d3drm_poke(out, cur.get())) { tt::com_release_safe(cur.get()); return D3DRMERR_BADVALUE_; }
            return D3DRM_OK_;
        }
        HRESULT WINAPI SetCacheOptions(LONG imp, DWORD fl) override { tt::ScopedLock l(t->st_.mu); t->cache_imp_ = imp; t->cache_flags_ = fl; return D3DRM_OK_; }
        HRESULT WINAPI GetCacheOptions(LONG *imp, DWORD *fl) override
        {
            if ((imp && !tt_mem_writable(imp, 4)) || (fl && !tt_mem_writable(fl, 4))) return E_INVALIDARG;
            LONG limp; DWORD lfl;
            { tt::ScopedLock l(t->st_.mu); limp = t->cache_imp_; lfl = t->cache_flags_; }
            if ((imp && !d3drm_poke(imp, limp)) || (fl && !d3drm_poke(fl, lfl))) return E_INVALIDARG;
            return D3DRM_OK_;
        }
        HRESULT WINAPI SetDownsampleCallback(void *, void *) override { return D3DRM_OK_; }
        HRESULT WINAPI SetValidationCallback(void *, void *) override { return D3DRM_OK_; }
    } i3;

    D3DRMTexture() { i2.t = this; i3.t = this; }
    ~D3DRMTexture() = default;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<D3DRMTexture *>(p);
        if (!self || tt_unwind_ending) return;
        {
            tt::SysvScopedLock l(g_d3drm_lock);
            self->detach_creator_locked();
        }
        if (self->st_.has_destroy_cbs() || self->surface_ || self->owner_ref_) {
            tt::UnwindUndo retry(self, destroy);
            self->st_.drain_destroy_cbs(&self->i2);
            drain_combox(self->surface_);
            if (tt::IUnknown *o = self->owner_ref_) {
                self->owner_ref_ = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt::com_release_safe(o);
            }
            retry.end();
        }
        delete self;
    }
    ULONG AddRef() { return addref(); }
    ULONG Release() { return release(); }
    ULONG addref() { return (ULONG)st_.ref.fetch_add(1, std::memory_order_relaxed) + 1; }
    ULONG release()
    {
        LONG r = st_.ref.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (r == 0) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }
    HRESULT qi(const GUID &iid, void **out)
    {
        if (!tt_com_qi_publish(out, nullptr)) return E_POINTER;
        GUID g{};
        if (!tt_probe_read_guid(tt_refiid_ptr(iid), &g)) return E_INVALIDARG;
        if (tt_guid_eq(g, IID_IUnknown_) || tt_guid_eq(g, IID_IDirect3DRMObject_) ||
            tt_guid_eq(g, IID_IDirect3DRMVisual_) || tt_guid_eq(g, IID_IDirect3DRMTexture_) ||
            tt_guid_eq(g, IID_IDirect3DRMTexture2_)) {
            addref(); return tt_com_qi_publish_ref(out, &i2, &i2);
        }
        if (tt_guid_eq(g, IID_IDirect3DRMTexture3_)) { addref(); return tt_com_qi_publish_ref(out, &i3, &i3); }
        return CLASS_E_CLASSNOTAVAILABLE_;
    }
    template <bool Sysv = false>
    HRESULT TT_NOSP init_image(D3DRMIMAGE_ *img)
    {
        D3DRMIMAGE_ in{};
        if (!img || !tt_peek_copy(&in, img, sizeof(in))) return D3DRMERR_BADOBJECT_;
        if (!in.buffer1) return D3DRMERR_BADOBJECT_;
        if (in.rgb) {
            if (!in.red_mask || !in.green_mask || !in.blue_mask) return D3DRMERR_BADOBJECT_;
        } else {
            if (!in.palette || !in.palette_size) return D3DRMERR_BADOBJECT_;
        }
        tt::IUnknown *rm_i1 = grab_creator_i1<Sysv>();
        std::conditional_t<Sysv, tt::SysvScopedLock, tt::ScopedLock> l(st_.mu);
        if (inited_) {
            /* Windows leaks the AddRef on IDirect3DRM when InitFromImage is called on an
             * already-initialized texture (tested by Wine d3drm.c:3097-3125). */
            return D3DRMERR_BADOBJECT_;
        }
        inited_ = true;
        image_ = img;
        owner_ref_ = rm_i1;
        return D3DRM_OK_;
    }
    HRESULT init_from_bmp_bytes(const BYTE *raw_p, size_t raw_sz, bool is_dib_only, tt::IUnknown *rm_i1)
    {
        auto rd32 = [&](size_t off) -> uint32_t { uint32_t v = 0; memcpy(&v, raw_p + off, 4); return v; };
        auto rd16 = [&](size_t off) -> uint16_t { uint16_t v = 0; memcpy(&v, raw_p + off, 2); return v; };
        size_t hdr_base = 0;
        uint32_t pix_off = 0, hdr_sz = 0;
        if (!is_dib_only && raw_sz >= 54 && raw_p[0] == 'B' && raw_p[1] == 'M') {
            hdr_base = 14u;
            pix_off = rd32(10);
            hdr_sz = rd32(14);
        } else if (is_dib_only && raw_sz >= 40) {
            hdr_base = 0u;
            hdr_sz = rd32(0);
        } else {
            if (rm_i1) rm_i1->Release();
            return D3DRMERR_BADFILE_;
        }
        if (hdr_sz < 40 || hdr_sz > raw_sz - hdr_base) {
            if (rm_i1) rm_i1->Release();
            return D3DRMERR_BADFILE_;
        }
        int32_t bw = (int32_t)rd32(hdr_base + 4);
        int32_t bh_signed = (int32_t)rd32(hdr_base + 8);
        uint16_t bpp = rd16(hdr_base + 14);
        uint32_t clr_used = rd32(hdr_base + 32);
        uint64_t ah = bh_signed < 0 ? (uint64_t)(-(int64_t)bh_signed) : (uint64_t)bh_signed;
        if (bw <= 0 || ah == 0 || ah > (uint64_t)INT32_MAX || (bpp != 8 && bpp != 24 && bpp != 32)) {
            if (rm_i1) rm_i1->Release();
            return D3DRMERR_BADFILE_;
        }
        if (is_dib_only) {
            uint32_t ncolors = (bpp == 8) ? (clr_used ? std::min(clr_used, 256u) : 256u) : 0u;
            pix_off = hdr_sz + ncolors * 4u;
        }
        uint32_t w = (uint32_t)bw;
        uint32_t h = (uint32_t)ah;
        bool src_top_down = bh_signed < 0;
        uint64_t row_bytes64 = (uint64_t)w * (bpp / 8u);
        uint64_t padded_stride64 = (row_bytes64 + 3ull) & ~3ull;
        uint64_t src_stride64 = padded_stride64;
        if (pix_off > raw_sz) {
            if (rm_i1) rm_i1->Release();
            return D3DRMERR_BADFILE_;
        }
        size_t avail_pix = raw_sz - pix_off;
        uint64_t need_padded = 0, need_tight = 0;
        if (!tt::checked_mul(padded_stride64, (uint64_t)h, &need_padded) || need_padded > avail_pix) {
            if (tt::checked_mul(row_bytes64, (uint64_t)h, &need_tight) && need_tight <= avail_pix) src_stride64 = row_bytes64;
            else { if (rm_i1) rm_i1->Release(); return D3DRMERR_BADFILE_; }
        }
        size_t src_stride = (size_t)src_stride64;
        /* v1 keeps bottom-up BMP rows as stored (upside_down=FALSE); v2/v3 flip rows (upside_down=TRUE). */
        bool want_flip = flip_y_ ? src_top_down : !src_top_down;
        D3DRMIMAGE_ img{};
        img.width = (int)w;
        img.height = (int)h;
        img.aspectx = 1;
        img.aspecty = 1;
        TryVec<BYTE> pixels;
        TryVec<D3DRMPALETTEENTRY_> pal;
        if (bpp == 8) {
            uint64_t pal_off = (uint64_t)hdr_base + (uint64_t)hdr_sz;
            uint32_t ncolors = clr_used ? clr_used : 256u;
            if (ncolors > 256u) ncolors = 256u;
            if (pal_off > raw_sz || (uint64_t)ncolors * 4u > raw_sz - pal_off) {
                if (rm_i1) rm_i1->Release();
                return D3DRMERR_BADFILE_;
            }
            if (!pal.try_resize(ncolors)) { if (rm_i1) rm_i1->Release(); return E_OUTOFMEMORY; }
            for (uint32_t k = 0; k < ncolors; k++) {
                const BYTE *q = raw_p + (size_t)pal_off + k * 4u;
                pal[k] = { q[2], q[1], q[0], 1 /* D3DRMPALETTE_READONLY */ };
            }
            size_t dst_stride = w, pix_bytes = 0;
            if (!tt::checked_mul(dst_stride, (size_t)h, &pix_bytes) || !pixels.try_resize(pix_bytes, 0)) {
                if (rm_i1) rm_i1->Release();
                return E_OUTOFMEMORY;
            }
            for (uint32_t y = 0; y < h; y++) {
                uint32_t sy = want_flip ? (h - 1u - y) : y;
                memcpy(pixels.data() + (size_t)y * dst_stride, raw_p + pix_off + (size_t)sy * src_stride, w);
            }
            img.depth = 8;
            img.rgb = 0;
            img.bytes_per_line = (int)dst_stride;
            img.red_mask = 0xff; img.green_mask = 0xff; img.blue_mask = 0xff; img.alpha_mask = 0;
            img.palette_size = (int)ncolors;
        } else if (bpp == 32) {
            size_t dst_stride = 0, pix_bytes = 0;
            if (!tt::checked_mul((size_t)w, (size_t)4u, &dst_stride) || dst_stride > (size_t)INT32_MAX ||
                !tt::checked_mul(dst_stride, (size_t)h, &pix_bytes) || !pixels.try_resize(pix_bytes, 0)) {
                if (rm_i1) rm_i1->Release();
                return E_OUTOFMEMORY;
            }
            for (uint32_t y = 0; y < h; y++) {
                uint32_t sy = want_flip ? (h - 1u - y) : y;
                memcpy(pixels.data() + (size_t)y * dst_stride, raw_p + pix_off + (size_t)sy * src_stride, dst_stride);
            }
            img.depth = 32;
            img.rgb = 1;
            img.bytes_per_line = (int)dst_stride;
            img.red_mask = 0xff0000; img.green_mask = 0x00ff00; img.blue_mask = 0x0000ff; img.alpha_mask = 0xff000000u;
            img.palette_size = 0;
        } else {
            /* 24bpp: palettize if pixel count <= 256 (matching Windows d3drm), else 32bpp BGRX */
            if ((uint64_t)w * h <= 256u) {
                size_t dst_stride = ((size_t)w + 3u) & ~3u;
                size_t pix_bytes = dst_stride * (size_t)h;
                if (!pixels.try_resize(pix_bytes, 0) || !pal.try_reserve((size_t)w * h)) {
                    if (rm_i1) rm_i1->Release();
                    return E_OUTOFMEMORY;
                }
                for (uint32_t y = 0; y < h; y++) {
                    uint32_t sy = want_flip ? (h - 1u - y) : y;
                    const BYTE *srow = raw_p + pix_off + (size_t)sy * src_stride;
                    BYTE *drow = pixels.data() + (size_t)y * dst_stride;
                    for (uint32_t x = 0; x < w; x++) {
                        BYTE b = srow[x * 3u], g = srow[x * 3u + 1u], r = srow[x * 3u + 2u];
                        drow[x] = (BYTE)pal.size();
                        if (!pal.try_push_back({ r, g, b, 1 /* D3DRMPALETTE_READONLY */ })) {
                            if (rm_i1) rm_i1->Release();
                            return E_OUTOFMEMORY;
                        }
                    }
                }
                img.depth = 8;
                img.rgb = 0;
                img.bytes_per_line = (int)dst_stride;
                img.red_mask = 0xff; img.green_mask = 0xff; img.blue_mask = 0xff; img.alpha_mask = 0;
                img.palette_size = (int)pal.size();
            } else {
                size_t dst_stride = 0, pix_bytes = 0;
                if (!tt::checked_mul((size_t)w, (size_t)4u, &dst_stride) || dst_stride > (size_t)INT32_MAX ||
                    !tt::checked_mul(dst_stride, (size_t)h, &pix_bytes) || !pixels.try_resize(pix_bytes, 0)) {
                    if (rm_i1) rm_i1->Release();
                    return E_OUTOFMEMORY;
                }
                for (uint32_t y = 0; y < h; y++) {
                    uint32_t sy = want_flip ? (h - 1u - y) : y;
                    const BYTE *srow = raw_p + pix_off + (size_t)sy * src_stride;
                    BYTE *drow = pixels.data() + (size_t)y * dst_stride;
                    for (uint32_t x = 0; x < w; x++) {
                        drow[(size_t)x * 4u + 0u] = srow[(size_t)x * 3u + 0u];
                        drow[(size_t)x * 4u + 1u] = srow[(size_t)x * 3u + 1u];
                        drow[(size_t)x * 4u + 2u] = srow[(size_t)x * 3u + 2u];
                        drow[(size_t)x * 4u + 3u] = 0xff;
                    }
                }
                img.depth = 32;
                img.rgb = 1;
                img.bytes_per_line = (int)dst_stride;
                img.red_mask = 0xff0000; img.green_mask = 0x00ff00; img.blue_mask = 0x0000ff; img.alpha_mask = 0;
                img.palette_size = 0;
            }
        }
        tt::SysvScopedLock l(st_.mu);
        if (inited_) return D3DRMERR_BADOBJECT_;
        owned_pixels_ = std::move(pixels);
        owned_pal_ = std::move(pal);
        owned_img_ = img;
        owned_img_.buffer1 = owned_pixels_.empty() ? nullptr : owned_pixels_.data();
        owned_img_.buffer2 = nullptr;
        owned_img_.palette = owned_pal_.empty() ? nullptr : owned_pal_.data();
        inited_ = true;
        image_ = &owned_img_;
        owner_ref_ = rm_i1;
        return D3DRM_OK_;
    }
    HRESULT init_from_resource2(HANDLE mod, const char *name, const char *type)
    {
        if (!name || !type) return D3DRMERR_BADVALUE_;
        if ((uintptr_t)name >= 0x10000u) {
            size_t n = 0;
            if (!d3drm_peek_len(name, &n) || n == 0) return D3DRMERR_BADVALUE_;
        }
        if ((uintptr_t)type >= 0x10000u) {
            size_t n = 0;
            if (!d3drm_peek_len(type, &n) || n == 0) return D3DRMERR_BADVALUE_;
        }
        static void *s_fr = nullptr, *s_lr = nullptr, *s_lk = nullptr, *s_sz = nullptr;
        auto pFr = (HANDLE (WINAPI *)(HANDLE, const char *, const char *))tt_cached_builtin(&s_fr, "kernel32", "FindResourceA");
        auto pLr = (HANDLE (WINAPI *)(HANDLE, HANDLE))tt_cached_builtin(&s_lr, "kernel32", "LoadResource");
        auto pLk = (void *(WINAPI *)(HANDLE))tt_cached_builtin(&s_lk, "kernel32", "LockResource");
        auto pSz = (DWORD (WINAPI *)(HANDLE, HANDLE))tt_cached_builtin(&s_sz, "kernel32", "SizeofResource");
        if (!pFr || !pLr || !pLk || !pSz) return D3DRMERR_NOTFOUND_;
        HANDLE hr = pFr(mod, name, type);
        if (!hr) return D3DRMERR_NOTFOUND_;
        HANDLE hg = pLr(mod, hr);
        if (!hg) return D3DRMERR_NOTFOUND_;
        DWORD rsz = pSz(mod, hr);
        const void *rp = pLk(hg);
        if (!rp || !rsz || !tt_mem_readable(rp, rsz)) return D3DRMERR_BADFILE_;
        tt::IUnknown *rm_i1 = grab_creator_i1<true>();
        bool is_dib = ((uintptr_t)type == 2u /* RT_BITMAP */) || !(rsz >= 2 && ((const BYTE *)rp)[0] == 'B' && ((const BYTE *)rp)[1] == 'M');
        return init_from_bmp_bytes((const BYTE *)rp, rsz, is_dib, rm_i1);
    }
    HRESULT init_file(const char *fn, bool from_load_tex)
    {
        size_t slen = 0;
        if (!fn || !d3drm_peek_len(fn, &slen) || slen == 0)
            return from_load_tex ? D3DRMERR_FILENOTFOUND_ : D3DRMERR_BADOBJECT_;
        tt::IUnknown *rm_i1 = grab_creator_i1<true>();
        {
            tt::SysvScopedLock l(st_.mu);
            if (inited_) {
                /* Windows leaks the AddRef on IDirect3DRM when InitFromFile is called on an
                 * already-initialized texture (tested by Wine d3drm.c:6441-6500). */
                return D3DRMERR_BADOBJECT_;
            }
        }
        tt::TryBuf pbuf;
        int cr = d3drm_peek_cstr(fn, pbuf);
        if (cr <= 0) {
            if (rm_i1) rm_i1->Release();
            return cr < 0 ? E_OUTOFMEMORY : (from_load_tex ? D3DRMERR_FILENOTFOUND_ : D3DRMERR_BADOBJECT_);
        }
        char *upath = tt_win_to_unix(pbuf.data());
        if (!upath) { if (rm_i1) rm_i1->Release(); return from_load_tex ? D3DRMERR_FILENOTFOUND_ : D3DRMERR_BADOBJECT_; }
        int fd = tt_open_regular_ro(upath);
        int open_err = errno;
        free(upath);
        if (fd < 0) {
            if (rm_i1) rm_i1->Release();
            if (open_err == EISDIR || open_err == EINVAL) return D3DRMERR_BADFILE_;
            return from_load_tex ? D3DRMERR_FILENOTFOUND_ : D3DRMERR_BADOBJECT_;
        }
        tt::TryBuf raw_buf;
        {
            BYTE chunk[2048];
            for (;;) {
                ssize_t got = tt_read_some_fd(fd, chunk, sizeof(chunk));
                if (got < 0) { close(fd); if (rm_i1) rm_i1->Release(); return D3DRMERR_BADFILE_; }
                if (got == 0) break;
                if (!raw_buf.append(chunk, (size_t)got)) { close(fd); if (rm_i1) rm_i1->Release(); return E_OUTOFMEMORY; }
            }
        }
        close(fd);
        return init_from_bmp_bytes((const BYTE *)raw_buf.data(), raw_buf.size(), false, rm_i1);
    }
    HRESULT init_surface(tt::IUnknown *s)
    {
        if (!s) return D3DRMERR_BADOBJECT_;
        {
            tt::SysvScopedLock l(st_.mu);
            if (surface_) return D3DRMERR_BADOBJECT_;
            if (inited_) {
                /* Windows leaks an AddRef on IDirect3DRM when InitFromSurface is called on an
                 * image-initialized texture (tested by Wine d3drm.c:7658-7664). */
                l.unlock();
                (void)grab_creator_i1<true>();
                return D3DRMERR_BADOBJECT_;
            }
        }
        tt::SelfPin self_pin(this);
        ComBox<tt::IUnknown> next = retain_com(s), old;
        if (!next) return E_OUTOFMEMORY;
        {
            tt::SysvScopedLock l(st_.mu);
            if (surface_) return D3DRMERR_BADOBJECT_;
            if (inited_) {
                l.unlock();
                (void)grab_creator_i1<true>();
                return D3DRMERR_BADOBJECT_;
            }
            old = std::move(surface_);
            surface_ = std::move(next);
            inited_ = true;
        }
        return D3DRM_OK_;
    }
    HRESULT clone(tt::IUnknown *outer, const GUID &iid, void **out)
    {
        if (outer) return CLASS_E_NOAGGREGATION;
        if (!tt_probe_out_ptr(out)) return E_POINTER;
        auto *c = new (std::nothrow) D3DRMTexture();
        if (!c) return E_OUTOFMEMORY;
        {
            tt::SysvScopedLock l(st_.mu);
            if (image_ == &owned_img_) {
                if (!c->owned_pixels_.try_copy_from(owned_pixels_) || !c->owned_pal_.try_copy_from(owned_pal_)) {
                    l.unlock();
                    c->release();
                    return E_OUTOFMEMORY;
                }
                c->owned_img_ = owned_img_;
                c->owned_img_.buffer1 = c->owned_pixels_.empty() ? nullptr : c->owned_pixels_.data();
                c->owned_img_.palette = c->owned_pal_.empty() ? nullptr : c->owned_pal_.data();
                c->image_ = &c->owned_img_;
            } else {
                c->image_ = image_;
            }
            c->inited_ = inited_;
            c->colors_ = colors_;
            c->shades_ = shades_;
            c->decal_w_ = decal_w_;
            c->decal_h_ = decal_h_;
        }
        HRESULT hr = c->qi(iid, out);
        c->release();
        return hr;
    }
};

/* ------------------------------------------------------------------ Face */

struct ID3DRMFace2 : ID3DRMObject {
    virtual HRESULT WINAPI AddVertex(D3DVALUE x, D3DVALUE y, D3DVALUE z) = 0;
    virtual HRESULT WINAPI AddVertexAndNormalIndexed(DWORD v, DWORD n) = 0;
    virtual HRESULT WINAPI SetColorRGB(D3DVALUE r, D3DVALUE g, D3DVALUE b) = 0;
    virtual HRESULT WINAPI SetColor(D3DCOLOR c) = 0;
    virtual HRESULT WINAPI SetTexture(tt::IUnknown *tex) = 0;
    virtual HRESULT WINAPI SetTextureCoordinates(DWORD v, D3DVALUE tu, D3DVALUE tv) = 0;
    virtual HRESULT WINAPI SetMaterial(tt::IUnknown *mat) = 0;
    virtual HRESULT WINAPI SetTextureTopology(BOOL wu, BOOL wv) = 0;
    virtual HRESULT WINAPI GetVertex(DWORD idx, D3DVECTOR_ *v, D3DVECTOR_ *n) = 0;
    virtual HRESULT WINAPI GetVertices(DWORD *count, D3DVECTOR_ *v, D3DVECTOR_ *n) = 0;
    virtual HRESULT WINAPI GetTextureCoordinates(DWORD v, D3DVALUE *tu, D3DVALUE *tv) = 0;
    virtual HRESULT WINAPI GetTextureTopology(BOOL *wu, BOOL *wv) = 0;
    virtual HRESULT WINAPI GetNormal(D3DVECTOR_ *n) = 0;
    virtual HRESULT WINAPI GetTexture(tt::IUnknown **tex) = 0;
    virtual HRESULT WINAPI GetMaterial(tt::IUnknown **mat) = 0;
    virtual int WINAPI GetVertexCount() = 0;
    virtual int WINAPI GetVertexIndex(DWORD which) = 0;
    virtual int WINAPI GetTextureCoordinateIndex(DWORD which) = 0;
    virtual D3DCOLOR WINAPI GetColor() = 0;
};

class D3DRMFace final : public ID3DRMFace2 {
    ObjState st_{"Face"};
    std::vector<D3DVECTOR_> verts_;
    std::vector<D3DVECTOR_> norms_;
    std::vector<std::pair<D3DVALUE, D3DVALUE>> uvs_;
    D3DCOLOR color_ = 0xffffffffu;
    BOOL wrap_u_ = FALSE, wrap_v_ = FALSE;
    ComBox<tt::IUnknown> tex_, mat_;
public:
    ~D3DRMFace() = default;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<D3DRMFace *>(p);
        if (!self || tt_unwind_ending) return;
        if (self->st_.has_destroy_cbs() || self->tex_ || self->mat_) {
            tt::UnwindUndo retry(self, destroy);
            self->st_.drain_destroy_cbs(self);
            drain_combox(self->tex_);
            drain_combox(self->mat_);
            retry.end();
        }
        delete self;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt_com_qi_publish(out, nullptr)) return E_POINTER;
        GUID g{};
        if (!tt_probe_read_guid(tt_refiid_ptr(iid), &g)) return E_INVALIDARG;
        if (tt_guid_eq(g, IID_IUnknown_) || tt_guid_eq(g, IID_IDirect3DRMObject_) ||
            tt_guid_eq(g, IID_IDirect3DRMFace_) || tt_guid_eq(g, IID_IDirect3DRMFace2_)) {
            AddRef(); return tt_com_qi_publish_ref(out, this, this);
        }
        return CLASS_E_CLASSNOTAVAILABLE_;
    }
    ULONG WINAPI AddRef() override { return (ULONG)st_.ref.fetch_add(1, std::memory_order_relaxed) + 1; }
    ULONG WINAPI Release() override
    {
        LONG r = st_.ref.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (r == 0) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }
    HRESULT WINAPI Clone(tt::IUnknown *outer, const GUID &iid, void **out) override
    {
        if (outer) return CLASS_E_NOAGGREGATION;
        if (!tt_probe_out_ptr(out)) return E_POINTER;
        auto *f = new (std::nothrow) D3DRMFace();
        if (!f) return E_OUTOFMEMORY;
        bool oom = false;
        {
            tt::SysvScopedLock l(st_.mu);
            if (!tt::try_vec_grow(f->verts_, verts_.size()) ||
                !tt::try_vec_grow(f->norms_, norms_.size()) ||
                !tt::try_vec_grow(f->uvs_, uvs_.size())) {
                oom = true;
            } else {
                f->verts_.assign(verts_.begin(), verts_.end());
                f->norms_.assign(norms_.begin(), norms_.end());
                f->uvs_.assign(uvs_.begin(), uvs_.end());
                f->color_ = color_;
            }
        }
        if (oom) { f->Release(); return E_OUTOFMEMORY; }
        HRESULT hr = f->QueryInterface(iid, out);
        f->Release();
        return hr;
    }
    D3DRM_OBJ_METHODS(st_, this)
    HRESULT WINAPI AddVertex(D3DVALUE x, D3DVALUE y, D3DVALUE z) override
    {
        tt::SysvScopedLock l(st_.mu);
        if (!tt::try_vec_grow(verts_, verts_.size() + 1) ||
            !tt::try_vec_grow(norms_, norms_.size() + 1) ||
            !tt::try_vec_grow(uvs_, uvs_.size() + 1))
            return E_OUTOFMEMORY;
        verts_.push_back({ x, y, z });
        norms_.push_back({ 0.0f, 0.0f, 0.0f });
        uvs_.push_back({ 0.0f, 0.0f });
        return D3DRM_OK_;
    }
    bool add_vert_norm(const D3DVECTOR_ &v, const D3DVECTOR_ &n, D3DVALUE tu, D3DVALUE tv)
    {
        tt::SysvScopedLock l(st_.mu);
        if (!tt::try_vec_grow(verts_, verts_.size() + 1) ||
            !tt::try_vec_grow(norms_, norms_.size() + 1) ||
            !tt::try_vec_grow(uvs_, uvs_.size() + 1))
            return false;
        verts_.push_back(v);
        norms_.push_back(n);
        uvs_.push_back({ tu, tv });
        return true;
    }
    HRESULT WINAPI AddVertexAndNormalIndexed(DWORD, DWORD) override { return D3DRM_OK_; }
    HRESULT WINAPI SetColorRGB(D3DVALUE r, D3DVALUE g, D3DVALUE b) override { tt::SysvScopedLock l(st_.mu); color_ = make_rgba(r, g, b, 1.0f); return D3DRM_OK_; }
    HRESULT WINAPI SetColor(D3DCOLOR c) override { tt::ScopedLock l(st_.mu); color_ = c; return D3DRM_OK_; }
    HRESULT WINAPI SetTexture(tt::IUnknown *t) override
    {
        tt::SelfPin self_pin(this);
        ComBox<tt::IUnknown> next = retain_com(t), old;
        if (t && !next) return E_OUTOFMEMORY;
        { tt::SysvScopedLock l(st_.mu); old = std::move(tex_); tex_ = std::move(next); }
        return D3DRM_OK_;
    }
    HRESULT WINAPI SetTextureCoordinates(DWORD v, D3DVALUE tu, D3DVALUE tv) override
    {
        tt::ScopedLock l(st_.mu);
        if (v >= uvs_.size()) return D3DRMERR_BADVALUE_;
        uvs_[v] = { tu, tv };
        return D3DRM_OK_;
    }
    HRESULT WINAPI SetMaterial(tt::IUnknown *m) override
    {
        tt::SelfPin self_pin(this);
        ComBox<tt::IUnknown> next = retain_com(m), old;
        if (m && !next) return E_OUTOFMEMORY;
        { tt::SysvScopedLock l(st_.mu); old = std::move(mat_); mat_ = std::move(next); }
        return D3DRM_OK_;
    }
    HRESULT WINAPI SetTextureTopology(BOOL wu, BOOL wv) override { tt::ScopedLock l(st_.mu); wrap_u_ = wu ? TRUE : FALSE; wrap_v_ = wv ? TRUE : FALSE; return D3DRM_OK_; }
    HRESULT WINAPI GetVertex(DWORD idx, D3DVECTOR_ *v, D3DVECTOR_ *n) override
    {
        if ((v && !tt_mem_writable(v, sizeof *v)) || (n && !tt_mem_writable(n, sizeof *n))) return E_INVALIDARG;
        D3DVECTOR_ lv{}, ln{};
        {
            tt::SysvScopedLock l(st_.mu);
            if (idx >= verts_.size()) return D3DRMERR_BADVALUE_;
            lv = verts_[idx];
            ln = norms_[idx];
        }
        if ((v && !tt_poke_copy(v, &lv, sizeof lv)) || (n && !tt_poke_copy(n, &ln, sizeof ln))) return E_INVALIDARG;
        return D3DRM_OK_;
    }
    HRESULT WINAPI GetVertices(DWORD *cnt, D3DVECTOR_ *v, D3DVECTOR_ *n) override
    {
        DWORD cap = 0;
        if (!cnt || !tt_mem_writable(cnt, 4) || !tt_peek_copy(&cap, cnt, sizeof(cap))) return E_INVALIDARG;
        std::vector<D3DVECTOR_> vs, ns;
        DWORD k = 0;
        bool oom = false;
        {
            tt::SysvScopedLock l(st_.mu);
            k = (DWORD)verts_.size();
            if ((v || n) && cap >= k) {
                if ((v && !tt::try_vec_grow(vs, verts_.size())) ||
                    (n && !tt::try_vec_grow(ns, norms_.size()))) {
                    oom = true;
                } else {
                    if (v) vs.assign(verts_.begin(), verts_.end());
                    if (n) ns.assign(norms_.begin(), norms_.end());
                }
            }
        }
        if (oom) return E_OUTOFMEMORY;
        if (v || n) {
            if (cap < k) { (void)d3drm_poke(cnt, k); return D3DRMERR_BADVALUE_; }
            if ((v && k && !tt_probe_write_array(v, k, sizeof(D3DVECTOR_))) ||
                (n && k && !tt_probe_write_array(n, k, sizeof(D3DVECTOR_))))
                return E_INVALIDARG;
            if ((v && k && !tt_poke_copy(v, vs.data(), (size_t)k * sizeof(D3DVECTOR_))) ||
                (n && k && !tt_poke_copy(n, ns.data(), (size_t)k * sizeof(D3DVECTOR_))))
                return E_INVALIDARG;
        }
        return d3drm_poke(cnt, k) ? D3DRM_OK_ : E_INVALIDARG;
    }
    HRESULT WINAPI GetTextureCoordinates(DWORD v, D3DVALUE *tu, D3DVALUE *tv) override
    {
        if ((tu && !tt_mem_writable(tu, 4)) || (tv && !tt_mem_writable(tv, 4))) return E_INVALIDARG;
        std::pair<D3DVALUE, D3DVALUE> uv{};
        {
            tt::ScopedLock l(st_.mu);
            if (v >= uvs_.size()) return D3DRMERR_BADVALUE_;
            uv = uvs_[v];
        }
        if ((tu && !d3drm_poke(tu, uv.first)) || (tv && !d3drm_poke(tv, uv.second))) return E_INVALIDARG;
        return D3DRM_OK_;
    }
    HRESULT WINAPI GetTextureTopology(BOOL *wu, BOOL *wv) override
    {
        if ((wu && !tt_mem_writable(wu, 4)) || (wv && !tt_mem_writable(wv, 4))) return E_INVALIDARG;
        BOOL lu, lv;
        { tt::ScopedLock l(st_.mu); lu = wrap_u_; lv = wrap_v_; }
        if ((wu && !d3drm_poke(wu, lu)) || (wv && !d3drm_poke(wv, lv))) return E_INVALIDARG;
        return D3DRM_OK_;
    }
    HRESULT WINAPI TT_NOSP GetNormal(D3DVECTOR_ *n) override
    {
        if (!n || !tt_mem_writable(n, sizeof *n)) return E_INVALIDARG;
        D3DVECTOR_ out = { 0.0f, 0.0f, 1.0f };
        {
            tt::ScopedLock l(st_.mu);
            if (verts_.size() >= 3) {
                D3DVECTOR_ a = { verts_[1].x - verts_[0].x, verts_[1].y - verts_[0].y, verts_[1].z - verts_[0].z };
                D3DVECTOR_ b = { verts_[2].x - verts_[0].x, verts_[2].y - verts_[0].y, verts_[2].z - verts_[0].z };
                D3DVECTOR_ c = { a.y * b.z - a.z * b.y, a.z * b.x - a.x * b.z, a.x * b.y - a.y * b.x };
                float len = sqrtf(c.x * c.x + c.y * c.y + c.z * c.z);
                if (len > 0.0f) { c.x /= len; c.y /= len; c.z /= len; out = c; }
            }
        }
        return tt_poke_copy(n, &out, sizeof out) ? D3DRM_OK_ : E_INVALIDARG;
    }
    HRESULT WINAPI GetTexture(tt::IUnknown **out) override
    {
        if (!tt_probe_out_ptr((void **)out)) return E_INVALIDARG;
        ComBoxPin<tt::IUnknown> cur;
        { tt::SysvScopedLock l(st_.mu); cur.set(ComBox<tt::IUnknown>(tex_)); }
        if (cur && tt::com_addref_safe(cur.get())) {
            if (!d3drm_poke(out, cur.get())) { tt::com_release_safe(cur.get()); return E_INVALIDARG; }
        }
        return D3DRM_OK_;
    }
    HRESULT WINAPI GetMaterial(tt::IUnknown **out) override
    {
        if (!tt_probe_out_ptr((void **)out)) return E_INVALIDARG;
        ComBoxPin<tt::IUnknown> cur;
        { tt::SysvScopedLock l(st_.mu); cur.set(ComBox<tt::IUnknown>(mat_)); }
        if (cur && tt::com_addref_safe(cur.get())) {
            if (!d3drm_poke(out, cur.get())) { tt::com_release_safe(cur.get()); return E_INVALIDARG; }
        }
        return D3DRM_OK_;
    }
    int WINAPI GetVertexCount() override { tt::ScopedLock l(st_.mu); return (int)verts_.size(); }
    int WINAPI GetVertexIndex(DWORD w) override { tt::ScopedLock l(st_.mu); return w < verts_.size() ? (int)w : -1; }
    int WINAPI GetTextureCoordinateIndex(DWORD w) override { tt::ScopedLock l(st_.mu); return w < uvs_.size() ? (int)w : -1; }
    D3DCOLOR WINAPI GetColor() override { tt::ScopedLock l(st_.mu); return color_; }
};

/* ------------------------------------------------------------------ Mesh */

struct ID3DRMMesh : ID3DRMObject {
    virtual HRESULT WINAPI Scale(D3DVALUE sx, D3DVALUE sy, D3DVALUE sz) = 0;
    virtual HRESULT WINAPI Translate(D3DVALUE tx, D3DVALUE ty, D3DVALUE tz) = 0;
    virtual HRESULT WINAPI GetBox(D3DRMBOX_ *box) = 0;
    virtual HRESULT WINAPI AddGroup(unsigned vCount, unsigned fCount, unsigned vPerFace, unsigned *fData, D3DRMGROUPINDEX *returnId) = 0;
    virtual HRESULT WINAPI SetVertices(D3DRMGROUPINDEX id, unsigned index, unsigned count, D3DRMVERTEX_ *values) = 0;
    virtual HRESULT WINAPI SetGroupColor(D3DRMGROUPINDEX id, D3DCOLOR value) = 0;
    virtual HRESULT WINAPI SetGroupColorRGB(D3DRMGROUPINDEX id, D3DVALUE r, D3DVALUE g, D3DVALUE b) = 0;
    virtual HRESULT WINAPI SetGroupMapping(D3DRMGROUPINDEX id, D3DRMMAPPING value) = 0;
    virtual HRESULT WINAPI SetGroupQuality(D3DRMGROUPINDEX id, D3DRMRENDERQUALITY value) = 0;
    virtual HRESULT WINAPI SetGroupMaterial(D3DRMGROUPINDEX id, tt::IUnknown *mat) = 0;
    virtual HRESULT WINAPI SetGroupTexture(D3DRMGROUPINDEX id, tt::IUnknown *tex) = 0;
    virtual unsigned WINAPI GetGroupCount() = 0;
    virtual HRESULT WINAPI GetGroup(D3DRMGROUPINDEX id, unsigned *vCount, unsigned *fCount, unsigned *vPerFace, DWORD *fDataSize, unsigned *fData) = 0;
    virtual HRESULT WINAPI GetVertices(D3DRMGROUPINDEX id, DWORD index, DWORD count, D3DRMVERTEX_ *out) = 0;
    virtual D3DCOLOR WINAPI GetGroupColor(D3DRMGROUPINDEX id) = 0;
    virtual D3DRMMAPPING WINAPI GetGroupMapping(D3DRMGROUPINDEX id) = 0;
    virtual D3DRMRENDERQUALITY WINAPI GetGroupQuality(D3DRMGROUPINDEX id) = 0;
    virtual HRESULT WINAPI GetGroupMaterial(D3DRMGROUPINDEX id, tt::IUnknown **mat) = 0;
    virtual HRESULT WINAPI GetGroupTexture(D3DRMGROUPINDEX id, tt::IUnknown **tex) = 0;
};

class D3DRMMesh final : public ID3DRMMesh {
    struct Group {
        TryVec<D3DRMVERTEX_> verts;
        TryVec<unsigned> face_data;
        unsigned fcount = 0, vpf = 0;
        D3DCOLOR color = 0xffffffffu;
        D3DRMMAPPING mapping = 0;
        D3DRMRENDERQUALITY quality = D3DRMRENDER_GOURAUD_;
        ComBox<tt::IUnknown> mat, tex;
    };
    ObjState st_{"Mesh"};
    std::vector<Group> groups_;
public:
    ~D3DRMMesh() = default;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<D3DRMMesh *>(p);
        if (!self || tt_unwind_ending) return;
        if (self->st_.has_destroy_cbs() || !self->groups_.empty()) {
            tt::UnwindUndo retry(self, destroy);
            self->st_.drain_destroy_cbs(self);
            while (!self->groups_.empty()) {
                auto &g = self->groups_.back();
                drain_combox(g.mat);
                drain_combox(g.tex);
                self->groups_.pop_back();
            }
            retry.end();
        }
        delete self;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt_com_qi_publish(out, nullptr)) return E_POINTER;
        GUID g{};
        if (!tt_probe_read_guid(tt_refiid_ptr(iid), &g)) return E_INVALIDARG;
        if (tt_guid_eq(g, IID_IUnknown_) || tt_guid_eq(g, IID_IDirect3DRMObject_) ||
            tt_guid_eq(g, IID_IDirect3DRMVisual_) || tt_guid_eq(g, IID_IDirect3DRMMesh_)) {
            AddRef(); return tt_com_qi_publish_ref(out, this, this);
        }
        return CLASS_E_CLASSNOTAVAILABLE_;
    }
    ULONG WINAPI AddRef() override { return (ULONG)st_.ref.fetch_add(1, std::memory_order_relaxed) + 1; }
    ULONG WINAPI Release() override
    {
        LONG r = st_.ref.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (r == 0) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }
    HRESULT WINAPI Clone(tt::IUnknown *outer, const GUID &iid, void **out) override
    {
        if (outer) return CLASS_E_NOAGGREGATION;
        if (!tt_probe_out_ptr(out)) return E_POINTER;
        auto *m = new (std::nothrow) D3DRMMesh();
        if (!m) return E_OUTOFMEMORY;
        bool oom = false;
        {
            tt::SysvScopedLock l(st_.mu);
            if (!tt::try_vec_grow(m->groups_, groups_.size())) {
                oom = true;
            } else {
                for (const auto &src : groups_) {
                    Group dst;
                    if (!dst.verts.try_copy_from(src.verts) || !dst.face_data.try_copy_from(src.face_data)) { oom = true; break; }
                    dst.fcount = src.fcount; dst.vpf = src.vpf; dst.color = src.color;
                    dst.mapping = src.mapping; dst.quality = src.quality; dst.mat = src.mat; dst.tex = src.tex;
                    m->groups_.push_back(std::move(dst));
                }
            }
        }
        if (oom) { m->Release(); return E_OUTOFMEMORY; }
        HRESULT hr = m->QueryInterface(iid, out);
        m->Release();
        return hr;
    }
    D3DRM_OBJ_METHODS(st_, this)
    HRESULT WINAPI Scale(D3DVALUE sx, D3DVALUE sy, D3DVALUE sz) override
    {
        tt::ScopedLock l(st_.mu);
        for (auto &g : groups_) for (auto &v : g.verts) { v.position.x *= sx; v.position.y *= sy; v.position.z *= sz; }
        return D3DRM_OK_;
    }
    HRESULT WINAPI Translate(D3DVALUE tx, D3DVALUE ty, D3DVALUE tz) override
    {
        tt::ScopedLock l(st_.mu);
        for (auto &g : groups_) for (auto &v : g.verts) { v.position.x += tx; v.position.y += ty; v.position.z += tz; }
        return D3DRM_OK_;
    }
    HRESULT WINAPI TT_NOSP GetBox(D3DRMBOX_ *box) override
    {
        if (!box || !tt_mem_writable(box, sizeof *box)) return E_INVALIDARG;
        D3DRMBOX_ b = {};
        {
            tt::ScopedLock l(st_.mu);
            bool any = false;
            for (auto &g : groups_) {
                for (auto &v : g.verts) {
                    if (!any) { b.min = b.max = v.position; any = true; }
                    else {
                        b.min.x = std::min(b.min.x, v.position.x); b.min.y = std::min(b.min.y, v.position.y); b.min.z = std::min(b.min.z, v.position.z);
                        b.max.x = std::max(b.max.x, v.position.x); b.max.y = std::max(b.max.y, v.position.y); b.max.z = std::max(b.max.z, v.position.z);
                    }
                }
            }
        }
        return tt_poke_copy(box, &b, sizeof b) ? D3DRM_OK_ : E_INVALIDARG;
    }
    [[gnu::noinline]] HRESULT add_group_impl(unsigned vc, unsigned fc, unsigned vpf, unsigned *fdata, D3DRMGROUPINDEX *ret)
    {
        if (!ret || !tt_mem_writable(ret, sizeof *ret)) return E_INVALIDARG;
        size_t vbytes = 0;
        if (!tt::checked_mul((size_t)vc, sizeof(D3DRMVERTEX_), &vbytes) ||
            (vbytes && !d3drm_can_commit(vbytes)))
            return E_OUTOFMEMORY;
        Group g;
        if (!g.verts.try_resize(vc)) return E_OUTOFMEMORY;
        if (fc && fdata) {
            if (vpf) {
                size_t total = 0, fbytes = 0, combined = 0;
                if (!tt::checked_mul((size_t)fc, (size_t)vpf, &total) ||
                    !tt::checked_mul(total, sizeof(unsigned), &fbytes) ||
                    !tt::checked_add(vbytes, fbytes, &combined))
                    return E_OUTOFMEMORY;
                if (!tt_probe_read_array(fdata, total, sizeof(unsigned))) return E_INVALIDARG;
                if (!d3drm_can_commit(combined)) return E_OUTOFMEMORY;
                if (!g.face_data.try_resize(total)) return E_OUTOFMEMORY;
                if (total && !tt_peek_copy(g.face_data.data(), fdata, fbytes)) return E_INVALIDARG;
            } else {
                size_t idx = 0;
                for (unsigned f = 0; f < fc; f++) {
                    unsigned n = 0;
                    if (!tt_peek_copy(&n, fdata + idx, sizeof(n))) return E_INVALIDARG;
                    size_t cnt = 0, next_idx = 0, cbytes = 0;
                    if (!tt::checked_add((size_t)n, (size_t)1, &cnt) ||
                        !tt::checked_add(idx, cnt, &next_idx) ||
                        !tt::checked_mul(cnt, sizeof(unsigned), &cbytes))
                        return E_OUTOFMEMORY;
                    if (!tt_probe_read_array(fdata + idx, cnt, sizeof(unsigned))) return E_INVALIDARG;
                    size_t base = g.face_data.size();
                    if (!g.face_data.try_resize(next_idx)) return E_OUTOFMEMORY;
                    if (!tt_peek_copy(g.face_data.data() + base, fdata + idx, cbytes)) return E_INVALIDARG;
                    idx = next_idx;
                }
            }
        }
        g.fcount = fc;
        g.vpf = vpf;
        D3DRMGROUPINDEX gid = 0;
        {
            tt::SysvScopedLock l(st_.mu);
            if (!d3drm_vec_ready(groups_)) return E_OUTOFMEMORY;
            gid = (D3DRMGROUPINDEX)groups_.size();
            groups_.push_back(std::move(g));
        }
        if (!d3drm_poke(ret, gid)) {
            tt::SysvScopedLock l(st_.mu);
            if (groups_.size() == (size_t)gid + 1) groups_.pop_back();
            return E_INVALIDARG;
        }
        return D3DRM_OK_;
    }
    HRESULT WINAPI TT_NOSP AddGroup(unsigned vc, unsigned fc, unsigned vpf, unsigned *fdata, D3DRMGROUPINDEX *ret) override
    {
        return add_group_impl(vc, fc, vpf, fdata, ret);
    }
    HRESULT WINAPI SetVertices(D3DRMGROUPINDEX id, unsigned idx, unsigned cnt, D3DRMVERTEX_ *vals) override
    {
        if (cnt && !tt_probe_read_array(vals, cnt, sizeof(D3DRMVERTEX_))) return E_INVALIDARG;
        D3DRMVERTEX_ *snap = nullptr;
        if (cnt) {
            size_t vbytes = 0;
            if (!tt::checked_mul((size_t)cnt, sizeof(D3DRMVERTEX_), &vbytes)) return E_OUTOFMEMORY;
            snap = (D3DRMVERTEX_ *)malloc(vbytes);
            if (!snap) return E_OUTOFMEMORY;
            if (!tt_peek_copy(snap, vals, vbytes)) { free(snap); return E_INVALIDARG; }
        }
        HRESULT hr = D3DRM_OK_;
        {
            tt::SysvScopedLock l(st_.mu);
            if (id < 0 || (size_t)id >= groups_.size()) hr = D3DRMERR_BADVALUE_;
            else {
                auto &v = groups_[(size_t)id].verts;
                if ((uint64_t)idx + cnt > v.size()) hr = D3DRMERR_BADVALUE_;
                else if (cnt) memcpy(v.data() + idx, snap, (size_t)cnt * sizeof(D3DRMVERTEX_));
            }
        }
        free(snap);
        return hr;
    }
    HRESULT WINAPI SetGroupColor(D3DRMGROUPINDEX id, D3DCOLOR c) override
    {
        tt::ScopedLock l(st_.mu);
        if (id == -1) { for (auto &g : groups_) g.color = c; return D3DRM_OK_; }
        if (id < 0 || (size_t)id >= groups_.size()) return D3DRMERR_BADVALUE_;
        groups_[(size_t)id].color = c; return D3DRM_OK_;
    }
    HRESULT WINAPI SetGroupColorRGB(D3DRMGROUPINDEX id, D3DVALUE r, D3DVALUE g, D3DVALUE b) override { return SetGroupColor(id, make_rgba(r, g, b, 1.0f)); }
    HRESULT WINAPI SetGroupMapping(D3DRMGROUPINDEX id, D3DRMMAPPING m) override
    {
        tt::ScopedLock l(st_.mu);
        if (id == -1) { for (auto &g : groups_) g.mapping = m; return D3DRM_OK_; }
        if (id < 0 || (size_t)id >= groups_.size()) return D3DRMERR_BADVALUE_;
        groups_[(size_t)id].mapping = m; return D3DRM_OK_;
    }
    HRESULT WINAPI SetGroupQuality(D3DRMGROUPINDEX id, D3DRMRENDERQUALITY q) override
    {
        tt::ScopedLock l(st_.mu);
        if (id == -1) { for (auto &g : groups_) g.quality = q; return D3DRM_OK_; }
        if (id < 0 || (size_t)id >= groups_.size()) return D3DRMERR_BADVALUE_;
        groups_[(size_t)id].quality = q; return D3DRM_OK_;
    }
    HRESULT WINAPI SetGroupMaterial(D3DRMGROUPINDEX id, tt::IUnknown *m) override
    {
        tt::SelfPin self_pin(this);
        ComBox<tt::IUnknown> next = retain_com(m);
        if (m && !next) return E_OUTOFMEMORY;
        std::vector<ComBox<tt::IUnknown>> olds;
        {
            tt::SysvScopedLock l(st_.mu);
            if (id == -1) {
                if (!tt::try_vec_grow(olds, groups_.size())) return E_OUTOFMEMORY;
                for (auto &g : groups_) {
                    if (g.mat) olds.push_back(std::move(g.mat));
                    g.mat = next;
                }
            } else {
                if (id < 0 || (size_t)id >= groups_.size()) return D3DRMERR_BADVALUE_;
                if (groups_[(size_t)id].mat) {
                    if (!tt::try_vec_grow(olds, olds.size() + 1)) return E_OUTOFMEMORY;
                    olds.push_back(std::move(groups_[(size_t)id].mat));
                }
                groups_[(size_t)id].mat = next;
            }
        }
        return D3DRM_OK_;
    }
    HRESULT WINAPI SetGroupTexture(D3DRMGROUPINDEX id, tt::IUnknown *t) override
    {
        tt::SelfPin self_pin(this);
        ComBox<tt::IUnknown> next = retain_com(t);
        if (t && !next) return E_OUTOFMEMORY;
        std::vector<ComBox<tt::IUnknown>> olds;
        {
            tt::SysvScopedLock l(st_.mu);
            if (id == -1) {
                if (!tt::try_vec_grow(olds, groups_.size())) return E_OUTOFMEMORY;
                for (auto &g : groups_) {
                    if (g.tex) olds.push_back(std::move(g.tex));
                    g.tex = next;
                }
            } else {
                if (id < 0 || (size_t)id >= groups_.size()) return D3DRMERR_BADVALUE_;
                if (groups_[(size_t)id].tex) {
                    if (!tt::try_vec_grow(olds, olds.size() + 1)) return E_OUTOFMEMORY;
                    olds.push_back(std::move(groups_[(size_t)id].tex));
                }
                groups_[(size_t)id].tex = next;
            }
        }
        return D3DRM_OK_;
    }
    unsigned WINAPI GetGroupCount() override { tt::ScopedLock l(st_.mu); return (unsigned)groups_.size(); }
    HRESULT WINAPI GetGroup(D3DRMGROUPINDEX id, unsigned *vc, unsigned *fc, unsigned *vpf, DWORD *fdsz, unsigned *fdata) override
    {
        if ((vc && !tt_mem_writable(vc, 4)) || (fc && !tt_mem_writable(fc, 4)) ||
            (vpf && !tt_mem_writable(vpf, 4)) || (fdsz && !tt_mem_writable(fdsz, 4)))
            return E_INVALIDARG;
        DWORD cap = 0;
        if (fdsz && !tt_peek_copy(&cap, fdsz, sizeof(cap))) return E_INVALIDARG;
        unsigned lvc = 0, lfc = 0, lvpf = 0;
        DWORD need = 0;
        TryVec<unsigned> fd;
        bool oom = false;
        {
            tt::SysvScopedLock l(st_.mu);
            if (id < 0 || (size_t)id >= groups_.size()) return D3DRMERR_BADVALUE_;
            auto &g = groups_[(size_t)id];
            lvc = (unsigned)g.verts.size();
            lfc = g.fcount;
            lvpf = g.vpf;
            need = (DWORD)g.face_data.size();
            if (fdsz && fdata && cap >= need && need) oom = !fd.try_copy_from(g.face_data);
        }
        if (oom) return E_OUTOFMEMORY;
        if (vc && !tt_poke_copy(vc, &lvc, sizeof(lvc))) return E_INVALIDARG;
        if (fc && !tt_poke_copy(fc, &lfc, sizeof(lfc))) return E_INVALIDARG;
        if (vpf && !tt_poke_copy(vpf, &lvpf, sizeof(lvpf))) return E_INVALIDARG;
        if (fdsz) {
            if (fdata) {
                if (cap < need) { (void)tt_poke_copy(fdsz, &need, sizeof(need)); return D3DRMERR_BADVALUE_; }
                if (need && (!tt_probe_write_array(fdata, need, sizeof(unsigned)) || !tt_poke_copy(fdata, fd.data(), (size_t)need * sizeof(unsigned))))
                    return E_INVALIDARG;
            }
            if (!tt_poke_copy(fdsz, &need, sizeof(need))) return E_INVALIDARG;
        }
        return D3DRM_OK_;
    }
    HRESULT WINAPI GetVertices(D3DRMGROUPINDEX id, DWORD idx, DWORD cnt, D3DRMVERTEX_ *out) override
    {
        if (cnt && !tt_probe_write_array(out, cnt, sizeof(D3DRMVERTEX_))) return E_INVALIDARG;
        TryVec<D3DRMVERTEX_> snap;
        if (cnt && !snap.try_reserve(cnt)) return E_OUTOFMEMORY;
        {
            tt::SysvScopedLock l(st_.mu);
            if (id < 0 || (size_t)id >= groups_.size()) return D3DRMERR_BADVALUE_;
            auto &v = groups_[(size_t)id].verts;
            if ((uint64_t)idx + cnt > v.size()) return D3DRMERR_BADVALUE_;
            if (cnt) snap.try_assign(v.data() + idx, cnt);
        }
        if (cnt && !tt_poke_copy(out, snap.data(), (size_t)cnt * sizeof(D3DRMVERTEX_))) return E_INVALIDARG;
        return D3DRM_OK_;
    }
    D3DCOLOR WINAPI GetGroupColor(D3DRMGROUPINDEX id) override { tt::ScopedLock l(st_.mu); return (id >= 0 && (size_t)id < groups_.size()) ? groups_[(size_t)id].color : 0; }
    D3DRMMAPPING WINAPI GetGroupMapping(D3DRMGROUPINDEX id) override { tt::ScopedLock l(st_.mu); return (id >= 0 && (size_t)id < groups_.size()) ? groups_[(size_t)id].mapping : 0; }
    D3DRMRENDERQUALITY WINAPI GetGroupQuality(D3DRMGROUPINDEX id) override { tt::ScopedLock l(st_.mu); return (id >= 0 && (size_t)id < groups_.size()) ? groups_[(size_t)id].quality : 0; }
    HRESULT WINAPI GetGroupMaterial(D3DRMGROUPINDEX id, tt::IUnknown **out) override
    {
        if (!tt_probe_out_ptr((void **)out)) return E_INVALIDARG;
        ComBoxPin<tt::IUnknown> cur;
        {
            tt::SysvScopedLock l(st_.mu);
            if (id < 0 || (size_t)id >= groups_.size()) return D3DRMERR_BADVALUE_;
            cur.set(ComBox<tt::IUnknown>(groups_[(size_t)id].mat));
        }
        if (cur && tt::com_addref_safe(cur.get())) {
            if (!d3drm_poke(out, cur.get())) { tt::com_release_safe(cur.get()); return E_INVALIDARG; }
        }
        return D3DRM_OK_;
    }
    HRESULT WINAPI GetGroupTexture(D3DRMGROUPINDEX id, tt::IUnknown **out) override
    {
        if (!tt_probe_out_ptr((void **)out)) return E_INVALIDARG;
        ComBoxPin<tt::IUnknown> cur;
        {
            tt::SysvScopedLock l(st_.mu);
            if (id < 0 || (size_t)id >= groups_.size()) return D3DRMERR_BADVALUE_;
            cur.set(ComBox<tt::IUnknown>(groups_[(size_t)id].tex));
        }
        if (cur && tt::com_addref_safe(cur.get())) {
            if (!d3drm_poke(out, cur.get())) { tt::com_release_safe(cur.get()); return E_INVALIDARG; }
        }
        return D3DRM_OK_;
    }
};

/* ------------------------------------------------------------------ X-file loader */

struct XNode {
    std::string type, name;
    std::vector<double> nums;
    std::vector<std::string> strs;
    std::vector<XNode> children;
    bool is_ref = false;
};

struct XBuf {
    char *data = nullptr;
    size_t len = 0;
    ~XBuf() { free(data); }
};

struct D3DRMSeqStream_ : tt::IUnknown {
    virtual HRESULT WINAPI Read(void *, ULONG, ULONG *) = 0;
};

static HRESULT xfile_read_source(void *source, D3DRMLOADOPTIONS flags, XBuf &out)
{
    DWORD mode = flags & D3DRMLOAD_SOURCE_MASK_;
    if (mode == D3DRMLOAD_FROMMEMORY_) {
        D3DRMLOADMEMORY_ m{};
        if (!source || !tt_peek_copy(&m, source, sizeof(m))) return E_INVALIDARG;
        if (!m.lpMemory) return E_INVALIDARG;
        if (m.dSize < 16u) return D3DRMERR_BADFILE_;
        size_t alloc_sz = 0;
        if (!tt::checked_add<size_t>((size_t)m.dSize, 1u, &alloc_sz)) return E_OUTOFMEMORY;
        if (!tt_mem_readable(m.lpMemory, m.dSize)) return E_INVALIDARG;
        char *buf = (char *)malloc(alloc_sz);
        if (!buf) return E_OUTOFMEMORY;
        if (!tt_peek_copy(buf, m.lpMemory, m.dSize)) { free(buf); return E_INVALIDARG; }
        buf[m.dSize] = 0;
        out.data = buf;
        out.len = m.dSize;
        return D3DRM_OK_;
    }
    if (mode == D3DRMLOAD_FROMFILE_) {
        tt::TryBuf pbuf;
        int cr = d3drm_peek_cstr((const char *)source, pbuf);
        if (cr <= 0) return cr < 0 ? E_OUTOFMEMORY : E_INVALIDARG;
        char *upath = tt_win_to_unix(pbuf.data());
        if (!upath) return D3DRMERR_NOTFOUND_;
        int fd = tt_open_regular_ro(upath);
        int open_err = errno;
        free(upath);
        if (fd < 0) return (open_err == EISDIR || open_err == EINVAL) ? D3DRMERR_BADFILE_ : D3DRMERR_NOTFOUND_;
        tt::TryBuf fbuf;
        {
            char chunk[2048];
            for (;;) {
                ssize_t got = tt_read_some_fd(fd, chunk, sizeof(chunk));
                if (got < 0) { close(fd); return D3DRMERR_BADFILE_; }
                if (got == 0) break;
                if (!fbuf.append(chunk, (size_t)got)) { close(fd); return E_OUTOFMEMORY; }
            }
        }
        close(fd);
        if (fbuf.size() < 16) return D3DRMERR_BADFILE_;
        size_t alloc_sz = 0;
        if (!tt::checked_add(fbuf.size(), (size_t)1u, &alloc_sz)) return E_OUTOFMEMORY;
        out.data = (char *)malloc(alloc_sz);
        if (!out.data) return E_OUTOFMEMORY;
        memcpy(out.data, fbuf.data(), fbuf.size());
        out.data[fbuf.size()] = 0;
        out.len = fbuf.size();
        return D3DRM_OK_;
    }
    if (mode == D3DRMLOAD_FROMRESOURCE_) {
        D3DRMLOADRESOURCE_ r{};
        if (!source || !tt_mem_readable(source, sizeof(r)) || !tt_peek_copy(&r, source, sizeof(r))) return E_INVALIDARG;
        using find_t = HANDLE (WINAPI *)(HANDLE, const char *, const char *);
        using load_t = HANDLE (WINAPI *)(HANDLE, HANDLE);
        using lock_t = void *(WINAPI *)(HANDLE);
        using size_t_fn = DWORD (WINAPI *)(HANDLE, HANDLE);
        static void *s_find = nullptr, *s_load = nullptr, *s_lock = nullptr, *s_size = nullptr;
        auto pFind = (find_t)tt_cached_builtin(&s_find, "kernel32", "FindResourceA");
        auto pLoad = (load_t)tt_cached_builtin(&s_load, "kernel32", "LoadResource");
        auto pLock = (lock_t)tt_cached_builtin(&s_lock, "kernel32", "LockResource");
        auto pSize = (size_t_fn)tt_cached_builtin(&s_size, "kernel32", "SizeofResource");
        if (!pFind || !pLoad || !pLock || !pSize) return D3DRMERR_NOTFOUND_;
        HANDLE hrsrc = pFind(r.hModule, r.lpName, r.lpType);
        if (!hrsrc) return D3DRMERR_NOTFOUND_;
        DWORD sz = pSize(r.hModule, hrsrc);
        if (sz < 16u) return D3DRMERR_BADFILE_;
        size_t alloc_sz = 0;
        if (!tt::checked_add<size_t>((size_t)sz, 1u, &alloc_sz)) return E_OUTOFMEMORY;
        HANDLE hg = pLoad(r.hModule, hrsrc);
        void *ptr = hg ? pLock(hg) : nullptr;
        if (!ptr || !tt_mem_readable(ptr, sz)) return D3DRMERR_BADFILE_;
        out.data = (char *)malloc(alloc_sz);
        if (!out.data) return E_OUTOFMEMORY;
        if (!tt_peek_copy(out.data, ptr, sz)) {
            free(out.data);
            out.data = nullptr;
            return D3DRMERR_BADFILE_;
        }
        out.data[sz] = 0;
        out.len = sz;
        return D3DRM_OK_;
    }
    if (mode == D3DRMLOAD_FROMSTREAM_) {
        auto *stm = static_cast<D3DRMSeqStream_ *>(source);
        if (!tt_probe_com_iface(stm, 4, true)) return E_INVALIDARG;
        tt::TryBuf buf;
        HRESULT hr = tt_istream_read_all(stm, buf);
        if (SUCCEEDED(hr)) {
            size_t alloc_sz = 0;
            if (buf.size() < 16u) hr = D3DRMERR_BADFILE_;
            else if (!tt::checked_add(buf.size(), (size_t)1u, &alloc_sz)) hr = E_OUTOFMEMORY;
            else {
                out.data = (char *)malloc(alloc_sz);
                if (!out.data) hr = E_OUTOFMEMORY;
                else {
                    memcpy(out.data, buf.data(), buf.size());
                    out.data[buf.size()] = 0;
                    out.len = buf.size();
                }
            }
        }
        return hr;
    }
    return D3DRMERR_BADVALUE_;
}

static bool x_is_ident0(unsigned char c) { return isalpha(c) || c == '_'; }
static bool x_is_ident(unsigned char c) { return isalnum(c) || c == '_' || c == '-'; }

template <class T> static bool d3drm_vec_ready(std::vector<T> &v, size_t add)
{
    size_t need = 0;
    if (!tt::checked_add(v.size(), add, &need) || need > v.max_size()) return false;
    if (need <= v.capacity()) return true;
    size_t cap = v.capacity() ? v.capacity() : 16;
    while (cap < need) {
        size_t dbl = 0;
        if (!tt::checked_mul(cap, (size_t)2, &dbl)) { cap = need; break; }
        cap = dbl;
    }
    if (cap > v.max_size()) cap = v.max_size();
    size_t bytes = 0;
    if (!tt::checked_mul(cap, sizeof(T), &bytes) || !tt::try_alloc_probe(bytes)) {
        if (cap == need) return false;
        if (!tt::checked_mul(need, sizeof(T), &bytes) || !tt::try_alloc_probe(bytes)) return false;
        cap = need;
    }
    v.reserve(cap);
    return true;
}
static bool x_to_count(double v, size_t max_v, size_t &out)
{
    if (!isfinite(v) || v < 0.0 || v > (double)max_v) return false;
    out = (size_t)v;
    return true;
}
static bool x_to_u32(double v, DWORD &out)
{
    if (!isfinite(v) || v < 0.0 || v > (double)0xffffffffu) return false;
    out = (DWORD)v;
    return true;
}

struct XTextParser {
    const char *s;
    size_t len, pos = 0, nodes = 0;

    void skip_ws()
    {
        while (pos < len) {
            unsigned char c = (unsigned char)s[pos];
            if (isspace(c)) { pos++; continue; }
            if (c == '#' || (c == '/' && pos + 1 < len && s[pos + 1] == '/')) {
                while (pos < len && s[pos] != '\n') pos++;
                continue;
            }
            break;
        }
    }
    bool read_ident(std::string &out)
    {
        skip_ws();
        if (pos >= len || !x_is_ident0((unsigned char)s[pos])) return false;
        size_t start = pos++;
        while (pos < len && x_is_ident((unsigned char)s[pos])) pos++;
        out.clear();
        if (!tt::try_str_reserve(out, pos - start)) return false;
        out.assign(s + start, pos - start);
        return true;
    }
    bool read_string(std::string &out)
    {
        skip_ws();
        if (pos >= len || s[pos] != '"') return false;
        pos++;
        out.clear();
        while (pos < len && s[pos] != '"') {
            if (s[pos] == '\\' && pos + 1 < len) pos++;
            if (!tt::try_str_reserve(out, out.size() + 1u)) return false;
            out.push_back(s[pos++]);
        }
        if (pos >= len) return false;
        pos++;
        return true;
    }
    void skip_angle()
    {
        if (pos < len && s[pos] == '<') {
            pos++;
            while (pos < len && s[pos] != '>') pos++;
            if (pos < len) pos++;
        }
    }
    bool skip_braces()
    {
        skip_ws();
        if (pos >= len || s[pos] != '{') return false;
        pos++;
        int depth = 1;
        while (pos < len && depth > 0) {
            skip_ws();
            if (pos >= len) return false;
            if (s[pos] == '"') { std::string tmp; if (!read_string(tmp)) return false; }
            else if (s[pos] == '{') { depth++; pos++; }
            else if (s[pos] == '}') { depth--; pos++; }
            else pos++;
        }
        return depth == 0;
    }
    bool parse_node(XNode &node, int depth)
    {
        (void)depth;
        if (tt_stack_ends(65536)) return false;
        if (!read_ident(node.type)) return false;
        skip_ws();
        if (pos < len && x_is_ident0((unsigned char)s[pos])) read_ident(node.name);
        skip_ws();
        if (pos >= len || s[pos] != '{') return false;
        pos++;
        while (pos < len) {
            skip_ws();
            if (pos >= len) return false;
            char c = s[pos];
            if (c == '}') { pos++; return true; }
            if (c == ';' || c == ',') { pos++; continue; }
            if (c == '<') { skip_angle(); continue; }
            if (c == '"') {
                std::string str;
                if (!read_string(str) || !d3drm_vec_ready(node.strs)) return false;
                node.strs.push_back(std::move(str));
                continue;
            }
            if (c == '{') {
                pos++;
                XNode ref;
                ref.is_ref = true;
                skip_ws();
                if (pos < len && x_is_ident0((unsigned char)s[pos])) read_ident(ref.name);
                skip_ws();
                if (pos < len && s[pos] == '<') skip_angle();
                skip_ws();
                if (pos >= len || s[pos] != '}') return false;
                pos++;
                if (!ref.name.empty()) {
                    if (!d3drm_vec_ready(node.children)) return false;
                    node.children.push_back(std::move(ref));
                }
                continue;
            }
            if (isdigit((unsigned char)c) || c == '-' || c == '+' || c == '.') {
                char *end = nullptr;
                double v = strtod(s + pos, &end);
                if (end == s + pos || !isfinite(v) || !d3drm_vec_ready(node.nums)) return false;
                pos = (size_t)(end - s);
                node.nums.push_back(v);
                continue;
            }
            if (x_is_ident0((unsigned char)c)) {
                XNode child;
                if (!parse_node(child, depth + 1) || !d3drm_vec_ready(node.children)) return false;
                node.children.push_back(std::move(child));
                continue;
            }
            return false;
        }
        return false;
    }
    bool parse_all(std::vector<XNode> &roots)
    {
        while (pos < len) {
            skip_ws();
            if (pos >= len) break;
            size_t save = pos;
            std::string kw;
            if (!read_ident(kw)) return false;
            if (strcasecmp(kw.c_str(), "template") == 0) {
                std::string tname;
                if (!read_ident(tname)) return false;
                if (!skip_braces()) return false;
                continue;
            }
            pos = save;
            XNode n;
            if (!parse_node(n, 0) || !d3drm_vec_ready(roots)) return false;
            roots.push_back(std::move(n));
        }
        return true;
    }
};

struct XBinParser {
    const BYTE *b;
    size_t len, pos = 0, nodes = 0;
    bool f64;

    bool read_u16(uint16_t &v)
    {
        if (2u > len - pos) return false;
        memcpy(&v, b + pos, 2); pos += 2; return true;
    }
    bool read_u32(uint32_t &v)
    {
        if (4u > len - pos) return false;
        memcpy(&v, b + pos, 4); pos += 4; return true;
    }
    bool read_str_payload(std::string &out)
    {
        uint32_t n = 0;
        if (!read_u32(n) || (size_t)n > len - pos) return false;
        out.clear();
        if (!tt::try_str_reserve(out, (size_t)n)) return false;
        out.assign((const char *)b + pos, n);
        pos += n;
        return true;
    }
    bool skip_payload(uint16_t tok)
    {
        uint32_t n = 0;
        if (tok == 1 || tok == 2) { if (!read_u32(n) || (size_t)n > len - pos) return false; pos += n; return true; }
        if (tok == 3) { if (4u > len - pos) return false; pos += 4; return true; }
        if (tok == 5) { if (16u > len - pos) return false; pos += 16; return true; }
        if (tok == 6) { if (!read_u32(n) || (size_t)n > (len - pos) / 4) return false; pos += (size_t)n * 4; return true; }
        if (tok == 7) {
            size_t esz = f64 ? 8 : 4;
            if (!read_u32(n) || (size_t)n > (len - pos) / esz) return false;
            pos += (size_t)n * esz;
            return true;
        }
        return true;
    }
    bool skip_template()
    {
        int depth = 0;
        while (pos < len) {
            uint16_t t = 0;
            if (!read_u16(t)) return false;
            if (t == 10) depth++;
            else if (t == 11) { if (--depth <= 0) return true; }
            else if (!skip_payload(t)) return false;
        }
        return false;
    }
    bool parse_body(XNode &node, int depth)
    {
        (void)depth;
        if (tt_stack_ends(65536)) return false;
        while (pos < len) {
            uint16_t t = 0;
            if (!read_u16(t)) return false;
            if (t == 11) return true;
            if (t == 19 || t == 20) continue;
            if (t == 5) { if (16u > len - pos) return false; pos += 16; continue; }
            if (t == 3) {
                uint32_t v = 0;
                if (!read_u32(v) || !d3drm_vec_ready(node.nums)) return false;
                node.nums.push_back((double)v);
                continue;
            }
            if (t == 6) {
                uint32_t cnt = 0;
                if (!read_u32(cnt) || (size_t)cnt > (len - pos) / 4 || !d3drm_vec_ready(node.nums, cnt))
                    return false;
                for (uint32_t i = 0; i < cnt; i++) {
                    uint32_t v = 0;
                    memcpy(&v, b + pos, 4); pos += 4;
                    node.nums.push_back((double)v);
                }
                continue;
            }
            if (t == 7) {
                uint32_t cnt = 0;
                size_t esz = f64 ? 8 : 4;
                if (!read_u32(cnt) || (size_t)cnt > (len - pos) / esz || !d3drm_vec_ready(node.nums, cnt))
                    return false;
                for (uint32_t i = 0; i < cnt; i++) {
                    double v = 0.0;
                    if (f64) { memcpy(&v, b + pos, 8); pos += 8; }
                    else { float fv; memcpy(&fv, b + pos, 4); pos += 4; v = (double)fv; }
                    if (!isfinite(v)) return false;
                    node.nums.push_back(v);
                }
                continue;
            }
            if (t == 2) {
                std::string s;
                if (!read_str_payload(s) || !d3drm_vec_ready(node.strs)) return false;
                node.strs.push_back(std::move(s));
                continue;
            }
            if (t == 10) {
                XNode ref;
                ref.is_ref = true;
                while (pos < len) {
                    uint16_t rt = 0;
                    if (!read_u16(rt)) return false;
                    if (rt == 11) break;
                    if (rt == 1) { if (!read_str_payload(ref.name)) return false; }
                    else if (!skip_payload(rt)) return false;
                }
                if (!ref.name.empty()) {
                    if (!d3drm_vec_ready(node.children)) return false;
                    node.children.push_back(std::move(ref));
                }
                continue;
            }
            if (t == 1) {
                XNode child;
                if (!read_str_payload(child.type)) return false;
                uint16_t nt = 0;
                if (!read_u16(nt)) return false;
                if (nt == 1) {
                    if (!read_str_payload(child.name)) return false;
                    if (!read_u16(nt)) return false;
                }
                if (nt != 10) return false;
                if (!parse_body(child, depth + 1) || !d3drm_vec_ready(node.children)) return false;
                node.children.push_back(std::move(child));
                continue;
            }
            return false;
        }
        return false;
    }
    bool parse_all(std::vector<XNode> &roots)
    {
        while (pos < len) {
            uint16_t t = 0;
            if (!read_u16(t)) return false;
            if (t == 31) { if (!skip_template()) return false; continue; }
            if (t == 19 || t == 20) continue;
            if (t == 1) {
                XNode n;
                if (!read_str_payload(n.type)) return false;
                uint16_t nt = 0;
                if (!read_u16(nt)) return false;
                if (nt == 1) {
                    if (!read_str_payload(n.name)) return false;
                    if (!read_u16(nt)) return false;
                }
                if (nt != 10) return false;
                if (!parse_body(n, 0) || !d3drm_vec_ready(roots)) return false;
                roots.push_back(std::move(n));
                continue;
            }
            return false;
        }
        return true;
    }
};

static HRESULT xfile_parse(const char *data, size_t len, std::vector<XNode> &roots)
{
    if (len < 16 || memcmp(data, "xof ", 4) != 0) return D3DRMERR_BADFILE_;
    if (data[4] != '0' || data[5] != '3' || !isdigit((unsigned char)data[6]) || !isdigit((unsigned char)data[7]))
        return D3DRMERR_BADFILE_;
    bool is_txt = memcmp(data + 8, "txt ", 4) == 0;
    bool is_bin = memcmp(data + 8, "bin ", 4) == 0;
    bool is_f32 = memcmp(data + 12, "0032", 4) == 0;
    bool is_f64 = memcmp(data + 12, "0064", 4) == 0;
    if ((!is_txt && !is_bin) || (!is_f32 && !is_f64)) return D3DRMERR_BADFILE_;
    bool ok = false;
    if (is_txt) {
        XTextParser p{ data + 16, len - 16 };
        ok = p.parse_all(roots);
    } else {
        XBinParser p{ (const BYTE *)data + 16, len - 16, 0, 0, is_f64 };
        ok = p.parse_all(roots);
    }
    if (!ok) return D3DRMERR_BADFILE_;
    for (const auto &n : roots) {
        if (strcasecmp(n.type.c_str(), "Header") == 0) {
            if (n.nums.size() < 2 || n.nums[0] != 1.0 || n.nums[1] != 0.0)
                return D3DRMERR_BADFILE_;
        }
    }
    return D3DRM_OK_;
}

static const XNode *xfile_find_node(const std::vector<XNode> &nodes, const char *type,
                                    const char *by_name, bool by_pos, DWORD &pos_rem)
{
    for (const auto &n : nodes) {
        if (n.is_ref) continue;
        if (strcasecmp(n.type.c_str(), type) == 0) {
            if (by_name) {
                if (strcasecmp(n.name.c_str(), by_name) == 0) return &n;
            } else if (by_pos) {
                if (pos_rem == 0) return &n;
                pos_rem--;
            } else {
                return &n;
            }
        }
        if (const XNode *hit = xfile_find_node(n.children, type, by_name, by_pos, pos_rem))
            return hit;
    }
    return nullptr;
}

/* ------------------------------------------------------------------ MeshBuilder */

struct ID3DRMMeshBuilder2 : ID3DRMObject {
    virtual HRESULT WINAPI Load(void *, void *, D3DRMLOADOPTIONS, void *, void *) = 0;
    virtual HRESULT WINAPI Save(const char *, DWORD, D3DRMSAVEOPTIONS) = 0;
    virtual HRESULT WINAPI Scale(D3DVALUE, D3DVALUE, D3DVALUE) = 0;
    virtual HRESULT WINAPI Translate(D3DVALUE, D3DVALUE, D3DVALUE) = 0;
    virtual HRESULT WINAPI SetColorSource(DWORD) = 0;
    virtual HRESULT WINAPI GetBox(D3DRMBOX_ *) = 0;
    virtual HRESULT WINAPI GenerateNormals() = 0;
    virtual DWORD WINAPI GetColorSource() = 0;
    virtual HRESULT WINAPI AddMesh(ID3DRMMesh *) = 0;
    virtual HRESULT WINAPI AddMeshBuilder(ID3DRMMeshBuilder2 *) = 0;
    virtual HRESULT WINAPI AddFrame(tt::IUnknown *) = 0;
    virtual HRESULT WINAPI AddFace(ID3DRMFace2 *) = 0;
    virtual HRESULT WINAPI AddFaces(DWORD, D3DVECTOR_ *, DWORD, D3DVECTOR_ *, DWORD *, ID3DRMArray **) = 0;
    virtual HRESULT WINAPI ReserveSpace(DWORD, DWORD, DWORD) = 0;
    virtual HRESULT WINAPI SetColorRGB(D3DVALUE, D3DVALUE, D3DVALUE) = 0;
    virtual HRESULT WINAPI SetColor(D3DCOLOR) = 0;
    virtual HRESULT WINAPI SetTexture(tt::IUnknown *) = 0;
    virtual HRESULT WINAPI SetMaterial(tt::IUnknown *) = 0;
    virtual HRESULT WINAPI SetTextureTopology(BOOL, BOOL) = 0;
    virtual HRESULT WINAPI SetQuality(D3DRMRENDERQUALITY) = 0;
    virtual HRESULT WINAPI SetPerspective(BOOL) = 0;
    virtual HRESULT WINAPI SetVertex(DWORD, D3DVALUE, D3DVALUE, D3DVALUE) = 0;
    virtual HRESULT WINAPI SetNormal(DWORD, D3DVALUE, D3DVALUE, D3DVALUE) = 0;
    virtual HRESULT WINAPI SetTextureCoordinates(DWORD, D3DVALUE, D3DVALUE) = 0;
    virtual HRESULT WINAPI SetVertexColor(DWORD, D3DCOLOR) = 0;
    virtual HRESULT WINAPI SetVertexColorRGB(DWORD, D3DVALUE, D3DVALUE, D3DVALUE) = 0;
    virtual HRESULT WINAPI GetFaces(ID3DRMArray **) = 0;
    virtual HRESULT WINAPI GetVertices(DWORD *, D3DVECTOR_ *, DWORD *, D3DVECTOR_ *, DWORD *, DWORD *) = 0;
    virtual HRESULT WINAPI GetTextureCoordinates(DWORD, D3DVALUE *, D3DVALUE *) = 0;
    virtual int WINAPI AddVertex(D3DVALUE, D3DVALUE, D3DVALUE) = 0;
    virtual int WINAPI AddNormal(D3DVALUE, D3DVALUE, D3DVALUE) = 0;
    virtual HRESULT WINAPI CreateFace(ID3DRMFace2 **) = 0;
    virtual D3DRMRENDERQUALITY WINAPI GetQuality() = 0;
    virtual BOOL WINAPI GetPerspective() = 0;
    virtual int WINAPI GetFaceCount() = 0;
    virtual int WINAPI GetVertexCount() = 0;
    virtual D3DCOLOR WINAPI GetVertexColor(DWORD) = 0;
    virtual HRESULT WINAPI CreateMesh(ID3DRMMesh **) = 0;
    virtual HRESULT WINAPI GenerateNormals2(D3DVALUE, DWORD) = 0;
    virtual HRESULT WINAPI GetFace(DWORD, ID3DRMFace2 **) = 0;
};

struct ID3DRMMeshBuilder3 : ID3DRMObject {
    virtual HRESULT WINAPI Load(void *, void *, D3DRMLOADOPTIONS, void *, void *) = 0;
    virtual HRESULT WINAPI Save(const char *, DWORD, D3DRMSAVEOPTIONS) = 0;
    virtual HRESULT WINAPI Scale(D3DVALUE, D3DVALUE, D3DVALUE) = 0;
    virtual HRESULT WINAPI Translate(D3DVALUE, D3DVALUE, D3DVALUE) = 0;
    virtual HRESULT WINAPI SetColorSource(DWORD) = 0;
    virtual HRESULT WINAPI GetBox(D3DRMBOX_ *) = 0;
    virtual HRESULT WINAPI GenerateNormals(D3DVALUE, DWORD) = 0;
    virtual DWORD WINAPI GetColorSource() = 0;
    virtual HRESULT WINAPI AddMesh(ID3DRMMesh *) = 0;
    virtual HRESULT WINAPI AddMeshBuilder(ID3DRMMeshBuilder3 *, DWORD) = 0;
    virtual HRESULT WINAPI AddFrame(tt::IUnknown *) = 0;
    virtual HRESULT WINAPI AddFace(ID3DRMFace2 *) = 0;
    virtual HRESULT WINAPI AddFaces(DWORD, D3DVECTOR_ *, DWORD, D3DVECTOR_ *, DWORD *, ID3DRMArray **) = 0;
    virtual HRESULT WINAPI ReserveSpace(DWORD, DWORD, DWORD) = 0;
    virtual HRESULT WINAPI SetColorRGB(D3DVALUE, D3DVALUE, D3DVALUE) = 0;
    virtual HRESULT WINAPI SetColor(D3DCOLOR) = 0;
    virtual HRESULT WINAPI SetTexture(tt::IUnknown *) = 0;
    virtual HRESULT WINAPI SetMaterial(tt::IUnknown *) = 0;
    virtual HRESULT WINAPI SetTextureTopology(BOOL, BOOL) = 0;
    virtual HRESULT WINAPI SetQuality(D3DRMRENDERQUALITY) = 0;
    virtual HRESULT WINAPI SetPerspective(BOOL) = 0;
    virtual HRESULT WINAPI SetVertex(DWORD, D3DVALUE, D3DVALUE, D3DVALUE) = 0;
    virtual HRESULT WINAPI SetNormal(DWORD, D3DVALUE, D3DVALUE, D3DVALUE) = 0;
    virtual HRESULT WINAPI SetTextureCoordinates(DWORD, D3DVALUE, D3DVALUE) = 0;
    virtual HRESULT WINAPI SetVertexColor(DWORD, D3DCOLOR) = 0;
    virtual HRESULT WINAPI SetVertexColorRGB(DWORD, D3DVALUE, D3DVALUE, D3DVALUE) = 0;
    virtual HRESULT WINAPI GetFaces(ID3DRMArray **) = 0;
    virtual HRESULT WINAPI GetGeometry(DWORD *, D3DVECTOR_ *, DWORD *, D3DVECTOR_ *, DWORD *, DWORD *) = 0;
    virtual HRESULT WINAPI GetTextureCoordinates(DWORD, D3DVALUE *, D3DVALUE *) = 0;
    virtual int WINAPI AddVertex(D3DVALUE, D3DVALUE, D3DVALUE) = 0;
    virtual int WINAPI AddNormal(D3DVALUE, D3DVALUE, D3DVALUE) = 0;
    virtual HRESULT WINAPI CreateFace(ID3DRMFace2 **) = 0;
    virtual D3DRMRENDERQUALITY WINAPI GetQuality() = 0;
    virtual BOOL WINAPI GetPerspective() = 0;
    virtual int WINAPI GetFaceCount() = 0;
    virtual int WINAPI GetVertexCount() = 0;
    virtual D3DCOLOR WINAPI GetVertexColor(DWORD) = 0;
    virtual HRESULT WINAPI CreateMesh(ID3DRMMesh **) = 0;
    virtual HRESULT WINAPI GetFace(DWORD, ID3DRMFace2 **) = 0;
    virtual HRESULT WINAPI GetVertex(DWORD, D3DVECTOR_ *) = 0;
    virtual HRESULT WINAPI GetNormal(DWORD, D3DVECTOR_ *) = 0;
    virtual HRESULT WINAPI DeleteVertices(DWORD, DWORD) = 0;
    virtual HRESULT WINAPI DeleteNormals(DWORD, DWORD) = 0;
    virtual HRESULT WINAPI DeleteFace(ID3DRMFace2 *) = 0;
    virtual HRESULT WINAPI Empty(DWORD) = 0;
    virtual HRESULT WINAPI Optimize(DWORD) = 0;
    virtual HRESULT WINAPI AddFacesIndexed(DWORD, DWORD *, DWORD *, DWORD *) = 0;
    virtual HRESULT WINAPI CreateSubMesh(tt::IUnknown **) = 0;
    virtual HRESULT WINAPI GetParentMesh(DWORD, tt::IUnknown **) = 0;
    virtual HRESULT WINAPI GetSubMeshes(DWORD *, tt::IUnknown **) = 0;
    virtual HRESULT WINAPI DeleteSubMesh(tt::IUnknown *) = 0;
    virtual HRESULT WINAPI Enable(DWORD) = 0;
    virtual HRESULT WINAPI GetEnable(DWORD *) = 0;
    virtual HRESULT WINAPI AddTriangles(DWORD, DWORD, DWORD, void *) = 0;
    virtual HRESULT WINAPI SetVertices(DWORD, DWORD, D3DVECTOR_ *) = 0;
    virtual HRESULT WINAPI GetVertices(DWORD, DWORD *, D3DVECTOR_ *) = 0;
    virtual HRESULT WINAPI SetNormals(DWORD, DWORD, D3DVECTOR_ *) = 0;
    virtual HRESULT WINAPI GetNormals(DWORD, DWORD *, D3DVECTOR_ *) = 0;
    virtual int WINAPI GetNormalCount() = 0;
};

class D3DRMMeshBuilder final {
public:
    ObjState st_{"Builder"};
    struct RefBox {
        std::atomic<LONG> refs{1};
        tt::IUnknown *obj;
        explicit RefBox(tt::IUnknown *o) : obj(o) {}
        void inc() { refs.fetch_add(1, std::memory_order_relaxed); }
        void dec() { if (refs.fetch_sub(1, std::memory_order_acq_rel) == 1) TT_COM_COLD(tt::IUnknown *o = obj; delete this; tt::com_release_safe(o)); }
    };
    struct LoadedMat {
        D3DCOLOR color = 0xffffffffu;
        D3DRMMaterial *mat = nullptr;
        RefBox *tex = nullptr;
    };
    struct LoadedFace {
        std::vector<DWORD> vidx;
        std::vector<DWORD> nidx;
        int mat_idx = -1;
    };
    TryVec<D3DVECTOR_> verts_, norms_;
    TryVec<UvPair> uvs_;
    TryVec<D3DCOLOR> vcolors_;
    TryVec<DWORD> face_data_;
    std::vector<ComBox<ID3DRMFace2>> faces_;
    std::vector<LoadedMat> loaded_mats_;
    std::vector<LoadedFace> loaded_faces_;
    DWORD color_source_ = 0;
    D3DCOLOR color_ = 0xffffffffu;
    D3DRMRENDERQUALITY quality_ = D3DRMRENDER_GOURAUD_;
    BOOL perspective_ = FALSE;
    DWORD enabled_ = 1;
    RefBox *tex_ = nullptr, *mat_ = nullptr;

    static void track_builder(D3DRMMeshBuilder *b);
    static void untrack_builder(D3DRMMeshBuilder *b);
    static D3DRMMeshBuilder *from_unknown(tt::IUnknown *u);

    ~D3DRMMeshBuilder() = default;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<D3DRMMeshBuilder *>(p);
        if (!self || tt_unwind_ending) return;
        { tt::SysvScopedLock l(g_d3drm_lock); untrack_builder(self); }
        if (self->st_.has_destroy_cbs() || !self->faces_.empty() || !self->loaded_mats_.empty() || self->tex_ || self->mat_) {
            tt::UnwindUndo retry(self, destroy);
            self->st_.drain_destroy_cbs(&self->i2);
            drain_combox_vec(self->faces_);
            while (!self->loaded_mats_.empty()) {
                auto &lm = self->loaded_mats_.back();
                if (D3DRMMaterial *m = lm.mat) { lm.mat = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); m->Release(); }
                if (RefBox *t = lm.tex) { lm.tex = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); t->dec(); }
                self->loaded_mats_.pop_back();
            }
            if (RefBox *t = self->tex_) { self->tex_ = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); t->dec(); }
            if (RefBox *m = self->mat_) { self->mat_ = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); m->dec(); }
            retry.end();
        }
        delete self;
    }
    ULONG AddRef() { return addref(); }
    ULONG Release() { return release(); }
    ULONG addref() { return (ULONG)st_.ref.fetch_add(1, std::memory_order_relaxed) + 1; }
    ULONG release()
    {
        LONG r = st_.ref.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (r == 0) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }
    HRESULT qi(const GUID &iid, void **out)
    {
        if (!tt_com_qi_publish(out, nullptr)) return E_POINTER;
        GUID g{};
        if (!tt_probe_read_guid(tt_refiid_ptr(iid), &g)) return E_INVALIDARG;
        if (tt_guid_eq(g, IID_IUnknown_) || tt_guid_eq(g, IID_IDirect3DRMObject_) ||
            tt_guid_eq(g, IID_IDirect3DRMVisual_) || tt_guid_eq(g, IID_IDirect3DRMMeshBuilder_) ||
            tt_guid_eq(g, IID_IDirect3DRMMeshBuilder2_)) {
            addref(); return tt_com_qi_publish_ref(out, &i2, &i2);
        }
        if (tt_guid_eq(g, IID_IDirect3DRMMeshBuilder3_)) { addref(); return tt_com_qi_publish_ref(out, &i3, &i3); }
        return CLASS_E_CLASSNOTAVAILABLE_;
    }
    HRESULT scale_impl(D3DVALUE sx, D3DVALUE sy, D3DVALUE sz)
    {
        tt::ScopedLock l(st_.mu);
        for (auto &v : verts_) { v.x *= sx; v.y *= sy; v.z *= sz; }
        return D3DRM_OK_;
    }
    HRESULT translate_impl(D3DVALUE tx, D3DVALUE ty, D3DVALUE tz)
    {
        tt::ScopedLock l(st_.mu);
        for (auto &v : verts_) { v.x += tx; v.y += ty; v.z += tz; }
        return D3DRM_OK_;
    }
    static bool try_copy_loaded_faces(std::vector<LoadedFace> &dst, const std::vector<LoadedFace> &src)
    {
        dst.clear();
        if (!tt::try_vec_grow(dst, src.size())) return false;
        for (const auto &lf : src) {
            LoadedFace c;
            if (!tt::try_vec_grow(c.vidx, lf.vidx.size()) || !tt::try_vec_grow(c.nidx, lf.nidx.size()))
                return false;
            c.vidx.assign(lf.vidx.begin(), lf.vidx.end());
            c.nidx.assign(lf.nidx.begin(), lf.nidx.end());
            c.mat_idx = lf.mat_idx;
            dst.push_back(std::move(c));
        }
        return true;
    }
    HRESULT generate_normals_impl(D3DVALUE crease, DWORD flags)
    {
        tt::SysvScopedLock l(st_.mu);
        if (verts_.empty()) return D3DRM_OK_;
        std::vector<std::vector<DWORD>> polys;
        if (!loaded_faces_.empty()) {
            if (!tt::try_vec_grow(polys, loaded_faces_.size())) return E_OUTOFMEMORY;
            for (const auto &lf : loaded_faces_) {
                std::vector<DWORD> poly;
                if (!tt::try_vec_grow(poly, lf.vidx.size())) return E_OUTOFMEMORY;
                poly.assign(lf.vidx.begin(), lf.vidx.end());
                polys.push_back(std::move(poly));
            }
        } else if (!face_data_.empty()) {
            bool had_norms = !norms_.empty();
            size_t pos = 0;
            while (pos < face_data_.size()) {
                DWORD nv = face_data_[pos++];
                if (nv == 0) break;
                size_t step = had_norms ? 2u : 1u;
                if ((size_t)nv > (face_data_.size() - pos) / step) break;
                std::vector<DWORD> poly;
                if (!tt::try_vec_grow(poly, (size_t)nv) || !tt::try_vec_grow(polys, polys.size() + 1))
                    return E_OUTOFMEMORY;
                for (DWORD k = 0; k < nv; k++) poly.push_back(face_data_[pos + (size_t)k * step]);
                polys.push_back(std::move(poly));
                pos += (size_t)nv * step;
            }
        }
        if (polys.empty()) return D3DRM_OK_;
        std::vector<D3DVECTOR_> fnorms;
        if (!tt::try_vec_grow(fnorms, polys.size())) return E_OUTOFMEMORY;
        fnorms.assign(polys.size(), { 0.0f, 0.0f, 1.0f });
        for (size_t fi = 0; fi < polys.size(); fi++) {
            const auto &p = polys[fi];
            if (p.size() < 3) continue;
            D3DVECTOR_ n{ 0.0f, 0.0f, 0.0f };
            for (size_t k = 0; k < p.size(); k++) {
                DWORD ia = p[k], ib = p[(k + 1) % p.size()];
                if (ia >= verts_.size() || ib >= verts_.size()) continue;
                const D3DVECTOR_ &a = verts_[ia], &b = verts_[ib];
                n.x += (a.y - b.y) * (a.z + b.z);
                n.y += (a.z - b.z) * (a.x + b.x);
                n.z += (a.x - b.x) * (a.y + b.y);
            }
            float len = sqrtf(n.x * n.x + n.y * n.y + n.z * n.z);
            if (len > 1e-8f) fnorms[fi] = { n.x / len, n.y / len, n.z / len };
        }
        bool use_crease = (flags & 2u /* D3DRMGENERATENORMALS_USECREASE */) != 0;
        float cos_c = use_crease ? cosf(crease) : -2.0f;
        std::vector<std::vector<size_t>> v_faces;
        if (!tt::try_vec_grow(v_faces, verts_.size())) return E_OUTOFMEMORY;
        v_faces.resize(verts_.size());
        for (size_t fi = 0; fi < polys.size(); fi++) {
            for (DWORD vi : polys[fi]) {
                if (vi < verts_.size()) {
                    if (!tt::try_vec_grow(v_faces[vi], v_faces[vi].size() + 1)) return E_OUTOFMEMORY;
                    v_faces[vi].push_back(fi);
                }
            }
        }
        TryVec<D3DVECTOR_> new_norms;
        TryVec<DWORD> new_fd;
        std::vector<std::vector<DWORD>> new_loaded_nidx;
        if (!tt::try_vec_grow(new_loaded_nidx, loaded_faces_.size())) return E_OUTOFMEMORY;
        new_loaded_nidx.resize(loaded_faces_.size());
        if (!use_crease) {
            if (!new_norms.try_resize(verts_.size(), { 0.0f, 0.0f, 1.0f })) return E_OUTOFMEMORY;
            for (size_t vi = 0; vi < verts_.size(); vi++) {
                D3DVECTOR_ acc{ 0.0f, 0.0f, 0.0f };
                for (size_t fi : v_faces[vi]) {
                    acc.x += fnorms[fi].x; acc.y += fnorms[fi].y; acc.z += fnorms[fi].z;
                }
                float len = sqrtf(acc.x * acc.x + acc.y * acc.y + acc.z * acc.z);
                if (len > 1e-8f) new_norms[vi] = { acc.x / len, acc.y / len, acc.z / len };
            }
            for (size_t fi = 0; fi < polys.size(); fi++) {
                if (!new_fd.try_push_back((DWORD)polys[fi].size())) return E_OUTOFMEMORY;
                for (DWORD vi : polys[fi]) {
                    if (!new_fd.try_push_back(vi) || !new_fd.try_push_back(vi)) return E_OUTOFMEMORY;
                }
                if (fi < loaded_faces_.size()) {
                    if (!tt::try_vec_grow(new_loaded_nidx[fi], loaded_faces_[fi].vidx.size())) return E_OUTOFMEMORY;
                    new_loaded_nidx[fi].assign(loaded_faces_[fi].vidx.begin(), loaded_faces_[fi].vidx.end());
                }
            }
        } else {
            for (size_t fi = 0; fi < polys.size(); fi++) {
                if (!new_fd.try_push_back((DWORD)polys[fi].size())) return E_OUTOFMEMORY;
                for (DWORD vi : polys[fi]) {
                    D3DVECTOR_ acc = fnorms[fi];
                    if (vi < verts_.size()) {
                        for (size_t ofi : v_faces[vi]) {
                            if (ofi == fi) continue;
                            float d = fnorms[fi].x * fnorms[ofi].x + fnorms[fi].y * fnorms[ofi].y + fnorms[fi].z * fnorms[ofi].z;
                            if (d >= cos_c) {
                                acc.x += fnorms[ofi].x; acc.y += fnorms[ofi].y; acc.z += fnorms[ofi].z;
                            }
                        }
                    }
                    float len = sqrtf(acc.x * acc.x + acc.y * acc.y + acc.z * acc.z);
                    D3DVECTOR_ nn = (len > 1e-8f) ? D3DVECTOR_{ acc.x / len, acc.y / len, acc.z / len } : fnorms[fi];
                    DWORD ni = (DWORD)new_norms.size();
                    if (!new_norms.try_push_back(nn)) return E_OUTOFMEMORY;
                    if (!new_fd.try_push_back(vi) || !new_fd.try_push_back(ni)) return E_OUTOFMEMORY;
                    if (fi < loaded_faces_.size()) {
                        if (!tt::try_vec_grow(new_loaded_nidx[fi], new_loaded_nidx[fi].size() + 1)) return E_OUTOFMEMORY;
                        new_loaded_nidx[fi].push_back(ni);
                    }
                }
            }
        }
        if (!new_fd.try_push_back(0)) return E_OUTOFMEMORY;
        norms_.swap(new_norms);
        face_data_.swap(new_fd);
        for (size_t fi = 0; fi < loaded_faces_.size(); fi++)
            loaded_faces_[fi].nidx.swap(new_loaded_nidx[fi]);
        return D3DRM_OK_;
    }

    struct RawTri { D3DVECTOR_ v0, v1, v2; D3DCOLOR color; ULONG face_idx; };
    void collect_triangles(std::vector<RawTri> &out)
    {
        tt::SysvScopedLock l(st_.mu);
        if (verts_.empty()) return;
        auto emit_poly = [&](const std::vector<DWORD> &poly, ULONG fidx, D3DCOLOR col) {
            if (poly.size() < 3) return;
            DWORD i0 = poly[0];
            if (i0 >= verts_.size()) return;
            for (size_t k = 1; k + 1 < poly.size(); k++) {
                DWORD i1 = poly[k], i2 = poly[k + 1];
                if (i1 < verts_.size() && i2 < verts_.size() && tt::try_vec_grow(out, out.size() + 1))
                    out.push_back({ verts_[i0], verts_[i1], verts_[i2], col, fidx });
            }
        };
        if (!loaded_faces_.empty()) {
            for (size_t fi = 0; fi < loaded_faces_.size(); fi++) {
                D3DCOLOR c = color_;
                int mi = loaded_faces_[fi].mat_idx;
                if (mi >= 0 && (size_t)mi < loaded_mats_.size()) c = loaded_mats_[(size_t)mi].color;
                emit_poly(loaded_faces_[fi].vidx, (ULONG)fi, c);
            }
            return;
        }
        bool had_norms = !norms_.empty();
        size_t pos = 0;
        ULONG fidx = 0;
        std::vector<DWORD> poly;
        while (pos < face_data_.size()) {
            DWORD nv = face_data_[pos++];
            if (nv == 0) break;
            size_t step = had_norms ? 2u : 1u;
            if ((size_t)nv > (face_data_.size() - pos) / step) break;
            poly.clear();
            if (!tt::try_vec_grow(poly, (size_t)nv)) break;
            for (DWORD k = 0; k < nv; k++) poly.push_back(face_data_[pos + (size_t)k * step]);
            emit_poly(poly, fidx++, color_);
            pos += (size_t)nv * step;
        }
    }

    HRESULT TT_NOSP get_box_impl(D3DRMBOX_ *box)
    {
        if (!box || !tt_mem_writable(box, sizeof *box)) return E_INVALIDARG;
        D3DRMBOX_ b{};
        {
            tt::ScopedLock l(st_.mu);
            if (!verts_.empty()) {
                b = { verts_[0], verts_[0] };
                for (const auto &v : verts_) {
                    b.min.x = std::min(b.min.x, v.x); b.min.y = std::min(b.min.y, v.y); b.min.z = std::min(b.min.z, v.z);
                    b.max.x = std::max(b.max.x, v.x); b.max.y = std::max(b.max.y, v.y); b.max.z = std::max(b.max.z, v.z);
                }
            }
        }
        return tt_poke_copy(box, &b, sizeof b) ? D3DRM_OK_ : E_INVALIDARG;
    }
    HRESULT add_faces_impl(DWORD vc, D3DVECTOR_ *v, DWORD nc, D3DVECTOR_ *n, DWORD *fdata, ID3DRMArray **arr)
    {
        if (arr && !tt_probe_out_ptr((void **)arr)) return E_INVALIDARG;
        if (vc && !tt_probe_read_array(v, vc, sizeof(D3DVECTOR_))) return E_INVALIDARG;
        if (nc && !tt_probe_read_array(n, nc, sizeof(D3DVECTOR_))) return E_INVALIDARG;
        if (!fdata || !tt_mem_readable(fdata, sizeof(DWORD))) return E_INVALIDARG;
        TryVec<D3DVECTOR_> vsnap, nsnap;
        if (vc) {
            if (!vsnap.try_resize(vc)) return E_OUTOFMEMORY;
            if (!tt_peek_copy(vsnap.data(), v, (size_t)vc * sizeof(D3DVECTOR_))) return E_INVALIDARG;
        }
        if (nc) {
            if (!nsnap.try_resize(nc)) return E_OUTOFMEMORY;
            if (!tt_peek_copy(nsnap.data(), n, (size_t)nc * sizeof(D3DVECTOR_))) return E_INVALIDARG;
        }
        TryVec<DWORD> parsed;
        size_t pos = 0;
        std::vector<ComBox<ID3DRMFace2>> created_faces;
        while (true) {
            size_t pos_bytes = 0;
            DWORD nverts = 0;
            if (!tt::checked_mul(pos, sizeof(DWORD), &pos_bytes) ||
                !tt_peek_copy(&nverts, (const BYTE *)fdata + pos_bytes, sizeof(DWORD)))
                return E_INVALIDARG;
            if (nverts == 0) { if (!parsed.try_push_back(0)) return E_OUTOFMEMORY; break; }
            size_t mul_n = 0, need = 0, next_pos = 0;
            if (!tt::checked_mul((size_t)nverts, (size_t)(nc ? 2u : 1u), &mul_n) ||
                !tt::checked_add((size_t)1, mul_n, &need) ||
                !tt::checked_add(pos, need, &next_pos))
                return D3DRMERR_BADVALUE_;
            if (!tt_probe_read_array(fdata + pos, need, sizeof(DWORD))) return E_INVALIDARG;
            TryVec<DWORD> fchunk;
            if (!fchunk.try_resize(need)) return E_OUTOFMEMORY;
            if (!tt_peek_copy(fchunk.data(), fdata + pos, need * sizeof(DWORD))) return E_INVALIDARG;
            fchunk[0] = nverts;
            auto *face = new (std::nothrow) D3DRMFace();
            if (!face) return E_OUTOFMEMORY;
            for (DWORD i = 0; i < nverts; i++) {
                DWORD vi = fchunk[1 + (nc ? (size_t)i * 2u : (size_t)i)];
                if (vi < vc && face->AddVertex(vsnap[vi].x, vsnap[vi].y, vsnap[vi].z) < 0) {
                    face->Release();
                    return E_OUTOFMEMORY;
                }
            }
            ComBox<ID3DRMFace2> fbox = adopt_com(static_cast<ID3DRMFace2 *>(face));
            if (!fbox) return E_OUTOFMEMORY;
            if (!tt::try_vec_grow(created_faces, created_faces.size() + 1)) return E_OUTOFMEMORY;
            created_faces.push_back(std::move(fbox));
            if (!parsed.try_append(fchunk.data(), need)) return E_OUTOFMEMORY;
            pos = next_pos;
        }
        for (;;) {
            size_t need_v = 0, need_n = 0, need_f = 0, need_faces = 0;
            {
                tt::SysvScopedLock l(st_.mu);
                size_t tv = 0, tn = 0, tf = 0, tfc = 0;
                if (!tt::checked_add(verts_.size(), (size_t)vc, &tv) || tv > UINT32_MAX ||
                    !tt::checked_add(norms_.size(), (size_t)nc, &tn) || tn > UINT32_MAX ||
                    !tt::checked_add(face_data_.size(), parsed.size(), &tf) || tf > UINT32_MAX ||
                    !tt::checked_add(faces_.size(), created_faces.size(), &tfc))
                    return E_OUTOFMEMORY;
                if (tv <= verts_.capacity() && tv <= uvs_.capacity() && tv <= vcolors_.capacity() &&
                    tn <= norms_.capacity() && tf <= face_data_.capacity() && tfc <= faces_.capacity()) {
                    verts_.try_append(vsnap.data(), vc);
                    uvs_.try_resize(verts_.size(), { 0.0f, 0.0f });
                    vcolors_.try_resize(verts_.size(), color_);
                    norms_.try_append(nsnap.data(), nc);
                    face_data_.try_append(parsed.data(), parsed.size());
                    for (auto &f : created_faces) faces_.push_back(f);
                    break;
                }
                need_v = tv; need_n = tn; need_f = tf; need_faces = tfc;
            }
            TryVec<D3DVECTOR_> nv, nn;
            TryVec<UvPair> nuv;
            TryVec<D3DCOLOR> ncol;
            TryVec<DWORD> nfd;
            std::vector<ComBox<ID3DRMFace2>> nfaces;
            if ((need_v && (!nv.try_reserve(need_v) || !nuv.try_reserve(need_v) || !ncol.try_reserve(need_v))) ||
                (need_n && !nn.try_reserve(need_n)) ||
                (need_f && !nfd.try_reserve(need_f)) ||
                (need_faces && !tt::try_vec_grow(nfaces, need_faces)))
                return E_OUTOFMEMORY;
            {
                tt::SysvScopedLock l(st_.mu);
                size_t tv = 0, tn = 0, tf = 0, tfc = 0;
                if (!tt::checked_add(verts_.size(), (size_t)vc, &tv) || tv > UINT32_MAX ||
                    !tt::checked_add(norms_.size(), (size_t)nc, &tn) || tn > UINT32_MAX ||
                    !tt::checked_add(face_data_.size(), parsed.size(), &tf) || tf > UINT32_MAX ||
                    !tt::checked_add(faces_.size(), created_faces.size(), &tfc))
                    return E_OUTOFMEMORY;
                if (tv > nv.capacity() || tn > nn.capacity() || tf > nfd.capacity() || tfc > nfaces.capacity()) continue;
                if (tv > verts_.capacity()) { nv.try_copy_from(verts_); verts_.swap(nv); }
                if (tv > uvs_.capacity()) { nuv.try_copy_from(uvs_); uvs_.swap(nuv); }
                if (tv > vcolors_.capacity()) { ncol.try_copy_from(vcolors_); vcolors_.swap(ncol); }
                if (tn > norms_.capacity()) { nn.try_copy_from(norms_); norms_.swap(nn); }
                if (tf > face_data_.capacity()) { nfd.try_copy_from(face_data_); face_data_.swap(nfd); }
                if (tfc > faces_.capacity()) { nfaces.assign(faces_.begin(), faces_.end()); faces_.swap(nfaces); }
                verts_.try_append(vsnap.data(), vc);
                uvs_.try_resize(verts_.size(), { 0.0f, 0.0f });
                vcolors_.try_resize(verts_.size(), color_);
                norms_.try_append(nsnap.data(), nc);
                face_data_.try_append(parsed.data(), parsed.size());
                for (auto &f : created_faces) faces_.push_back(f);
                break;
            }
        }
        if (arr) {
            std::vector<tt::IUnknown *> items;
            if (!tt::try_vec_grow(items, created_faces.size())) return E_OUTOFMEMORY;
            for (auto &f : created_faces) { f.get()->AddRef(); items.push_back(f.get()); }
            auto *a = new (std::nothrow) D3DRMArray(IID_IDirect3DRMFaceArray_, std::move(items));
            if (!a) { for (auto *p : items) p->Release(); return E_OUTOFMEMORY; }
            if (!d3drm_poke(arr, static_cast<ID3DRMArray *>(a))) { a->Release(); return E_INVALIDARG; }
        }
        return D3DRM_OK_;
    }
    HRESULT get_geom_impl(DWORD *vc, D3DVECTOR_ *v, DWORD *nc, D3DVECTOR_ *n, DWORD *fdsz, DWORD *fd)
    {
        if ((v && !vc) || (n && !nc) || (fd && !fdsz)) return D3DRMERR_BADVALUE_;
        if ((vc && !tt_mem_writable(vc, 4)) || (nc && !tt_mem_writable(nc, 4)) || (fdsz && !tt_mem_writable(fdsz, 4)))
            return E_INVALIDARG;
        DWORD vcap = 0, ncap = 0, fcap = 0;
        if ((vc && !tt_peek_copy(&vcap, vc, sizeof(vcap))) ||
            (nc && !tt_peek_copy(&ncap, nc, sizeof(ncap))) ||
            (fdsz && !tt_peek_copy(&fcap, fdsz, sizeof(fcap))))
            return E_INVALIDARG;
        TryVec<D3DVECTOR_> vs, ns;
        TryVec<DWORD> fs;
        DWORD vsz = 0, nsz = 0, fsz = 0;
        bool oom = false;
        {
            tt::SysvScopedLock l(st_.mu);
            vsz = (DWORD)verts_.size();
            nsz = (DWORD)norms_.size();
            fsz = (DWORD)face_data_.size();
            if (vc && v && vcap >= vsz && !vs.try_copy_from(verts_)) oom = true;
            if (!oom && nc && n && ncap >= nsz && !ns.try_copy_from(norms_)) oom = true;
            if (!oom && fdsz && fd && fcap >= fsz && !fs.try_copy_from(face_data_)) oom = true;
        }
        if (oom) return E_OUTOFMEMORY;
        if ((vc && v && vcap < vsz) || (nc && n && ncap < nsz) || (fdsz && fd && fcap < fsz)) {
            if (vc && v && vcap < vsz) (void)tt_poke_copy(vc, &vsz, sizeof(vsz));
            if (nc && n && ncap < nsz) (void)tt_poke_copy(nc, &nsz, sizeof(nsz));
            if (fdsz && fd && fcap < fsz) (void)tt_poke_copy(fdsz, &fsz, sizeof(fsz));
            return D3DRMERR_BADVALUE_;
        }
        if ((vc && v && vsz && !tt_probe_write_array(v, vsz, sizeof(D3DVECTOR_))) ||
            (nc && n && nsz && !tt_probe_write_array(n, nsz, sizeof(D3DVECTOR_))) ||
            (fdsz && fd && fsz && !tt_probe_write_array(fd, fsz, sizeof(DWORD))))
            return E_INVALIDARG;
        if (vc) {
            if (v && vsz && !tt_poke_copy(v, vs.data(), (size_t)vsz * sizeof(D3DVECTOR_))) return E_INVALIDARG;
            if (!tt_poke_copy(vc, &vsz, sizeof(vsz))) return E_INVALIDARG;
        }
        if (nc) {
            if (n && nsz && !tt_poke_copy(n, ns.data(), (size_t)nsz * sizeof(D3DVECTOR_))) return E_INVALIDARG;
            if (!tt_poke_copy(nc, &nsz, sizeof(nsz))) return E_INVALIDARG;
        }
        if (fdsz) {
            if (fd && fsz && !tt_poke_copy(fd, fs.data(), (size_t)fsz * sizeof(DWORD))) return E_INVALIDARG;
            if (!tt_poke_copy(fdsz, &fsz, sizeof(fsz))) return E_INVALIDARG;
        }
        return D3DRM_OK_;
    }
    HRESULT load_xnode(const XNode &node, D3DRMLOADTEXTURECALLBACK_ tex_cb, void *tex_ctx)
    {
        const auto &nums = node.nums;
        size_t nverts = 0;
        if (nums.size() < 2 || !x_to_count(nums[0], (nums.size() - 2u) / 3u, nverts)) return D3DRMERR_BADFILE_;
        struct LoadXState {
            std::vector<D3DVECTOR_> verts;
            std::vector<LoadedFace> lfaces;
            std::vector<D3DVECTOR_> norms;
            std::vector<UvPair> uvs;
            std::vector<LoadedMat> lmats;
            static void drop(LoadXState *s)
            {
                while (!s->lmats.empty()) {
                    LoadedMat &lm = s->lmats.back();
                    if (D3DRMMaterial *m = lm.mat) { lm.mat = nullptr; m->Release(); }
                    if (RefBox *t = lm.tex) { lm.tex = nullptr; t->dec(); }
                    s->lmats.pop_back();
                }
            }
        };
        tt::Box<LoadXState, LoadXState::drop> xs;
        if (!xs) return E_OUTOFMEMORY;
        auto &verts = xs->verts;
        auto &lfaces = xs->lfaces;
        auto &norms = xs->norms;
        auto &uvs = xs->uvs;
        auto &lmats = xs->lmats;
        if (!d3drm_vec_ready(verts, nverts)) return E_OUTOFMEMORY;
        verts.resize(nverts);
        for (size_t i = 0; i < nverts; i++) {
            verts[i] = { (D3DVALUE)nums[1u + i * 3u], (D3DVALUE)nums[1u + i * 3u + 1u], (D3DVALUE)nums[1u + i * 3u + 2u] };
        }
        size_t pos = 1u + nverts * 3u;
        size_t nfaces = 0;
        if (pos >= nums.size()) return D3DRMERR_BADFILE_;
        if (!x_to_count(nums[pos], nums.size() - pos - 1u, nfaces)) return D3DRMERR_BADFILE_;
        pos++;
        if (!d3drm_vec_ready(lfaces, nfaces)) return E_OUTOFMEMORY;
        lfaces.resize(nfaces);
        for (size_t f = 0; f < nfaces; f++) {
            size_t nv = 0;
            if (pos >= nums.size() || !x_to_count(nums[pos], nums.size() - pos - 1u, nv)) return D3DRMERR_BADFILE_;
            pos++;
            if (!d3drm_vec_ready(lfaces[f].vidx, nv)) return E_OUTOFMEMORY;
            lfaces[f].vidx.resize(nv);
            for (size_t k = 0; k < nv; k++) {
                DWORD vi = 0;
                lfaces[f].vidx[k] = x_to_u32(nums[pos++], vi) ? vi : 0u;
            }
        }
        /* Optional child blocks: MeshNormals, MeshTextureCoords, MeshMaterialList */
        bool has_norms = false;
        if (!d3drm_vec_ready(uvs, nverts)) return E_OUTOFMEMORY;
        uvs.assign(nverts, { 0.0f, 0.0f });
        for (const auto &ch : node.children) {
            if (ch.is_ref) continue;
            if (strcasecmp(ch.type.c_str(), "MeshNormals") == 0) {
                const auto &cn = ch.nums;
                size_t nn = 0;
                if (cn.size() >= 2 && x_to_count(cn[0], (cn.size() - 2u) / 3u, nn)) {
                    if (!d3drm_vec_ready(norms, nn)) return E_OUTOFMEMORY;
                    norms.resize(nn);
                    for (size_t i = 0; i < nn; i++)
                        norms[i] = { (D3DVALUE)cn[1u + i * 3u], (D3DVALUE)cn[1u + i * 3u + 1u], (D3DVALUE)cn[1u + i * 3u + 2u] };
                    size_t np = 1u + nn * 3u;
                    size_t nfn = 0;
                    if (np < cn.size() && x_to_count(cn[np++], (size_t)UINT32_MAX, nfn)) {
                        for (size_t f = 0; f < nfn && f < nfaces && np < cn.size(); f++) {
                            size_t nv = 0;
                            if (!x_to_count(cn[np], cn.size() - np - 1u, nv)) break;
                            np++;
                            if (!d3drm_vec_ready(lfaces[f].nidx, nv)) return E_OUTOFMEMORY;
                            lfaces[f].nidx.resize(nv);
                            for (size_t k = 0; k < nv; k++) {
                                DWORD ni = 0;
                                lfaces[f].nidx[k] = x_to_u32(cn[np++], ni) ? ni : 0u;
                            }
                        }
                    }
                    has_norms = true;
                }
            } else if (strcasecmp(ch.type.c_str(), "MeshTextureCoords") == 0) {
                const auto &cn = ch.nums;
                size_t nuv = 0;
                if (!cn.empty() && x_to_count(cn[0], (size_t)UINT32_MAX, nuv)) {
                    size_t cap = std::min(nuv, std::min(nverts, (cn.size() - 1u) / 2u));
                    for (size_t i = 0; i < cap; i++)
                        uvs[i] = { (D3DVALUE)cn[1u + i * 2u], (D3DVALUE)cn[1u + i * 2u + 1u] };
                }
            } else if (strcasecmp(ch.type.c_str(), "MeshMaterialList") == 0) {
                const auto &cn = ch.nums;
                size_t nm = 0, nfi = 0;
                if (cn.size() >= 2 && x_to_count(cn[0], (size_t)UINT32_MAX, nm) && x_to_count(cn[1], (size_t)UINT32_MAX, nfi)) {
                    for (const auto &mc : ch.children) {
                        if (mc.is_ref || strcasecmp(mc.type.c_str(), "Material") != 0) continue;
                        if (lmats.size() >= nm) break;
                        const auto &mn = mc.nums;
                        LoadedMat lm;
                        if (mn.size() >= 4)
                            lm.color = make_rgba((D3DVALUE)mn[0], (D3DVALUE)mn[1], (D3DVALUE)mn[2], (D3DVALUE)mn[3]);
                        D3DVALUE power = mn.size() >= 5 ? (D3DVALUE)mn[4] : 0.0f;
                        auto *mat = new (std::nothrow) D3DRMMaterial(power);
                        if (!mat) return E_OUTOFMEMORY;
                        if (mn.size() >= 8) mat->SetSpecular((D3DVALUE)mn[5], (D3DVALUE)mn[6], (D3DVALUE)mn[7]);
                        if (mn.size() >= 11) mat->SetEmissive((D3DVALUE)mn[8], (D3DVALUE)mn[9], (D3DVALUE)mn[10]);
                        lm.mat = mat;
                        if (tex_cb && tt_code_callable((const void *)tex_cb)) {
                            for (const auto &tc : mc.children) {
                                if (!tc.is_ref && strcasecmp(tc.type.c_str(), "TextureFilename") == 0 && !tc.strs.empty()) {
                                    struct TexStage { tt::IUnknown *tex; char name[1]; };
                                    size_t tlen = tc.strs[0].size(), st_sz = 0;
                                    if (!tt::checked_add(offsetof(TexStage, name) + 1u, tlen, &st_sz)) break;
                                    auto *st = static_cast<TexStage *>(tt_heap_alloc(st_sz, true));
                                    if (!st) break;
                                    memcpy(st->name, tc.strs[0].c_str(), tlen + 1);
                                    tt::UnwindUndo mat_undo(mat, [](void *p) { static_cast<D3DRMMaterial *>(p)->Release(); });
                                    tt::UnwindUndo tn_undo(st, tt_heap_free);
                                    HRESULT thr;
                                    { tt::AppCall app; thr = tex_cb(st->name, tex_ctx, &st->tex); }
                                    tt::IUnknown *tex = st->tex;
                                    tn_undo.end();
                                    tt_heap_free(st);
                                    mat_undo.end();
                                    if (SUCCEEDED(thr) && tex) {
                                        lm.tex = new (std::nothrow) RefBox(tex);
                                        if (!lm.tex) tt::com_release_safe(tex);
                                    }
                                    break;
                                }
                            }
                        }
                        if (!d3drm_vec_ready(lmats)) {
                            if (lm.mat) lm.mat->Release();
                            if (lm.tex) lm.tex->dec();
                            return E_OUTOFMEMORY;
                        }
                        lmats.push_back(lm);
                    }
                    if (!lmats.empty()) {
                        size_t avail = std::min(nfi, cn.size() - 2u);
                        for (size_t f = 0; f < nfaces; f++) {
                            size_t mid = 0;
                            if (avail > 0) {
                                size_t src = f < avail ? f : avail - 1u;
                                if (!x_to_count(cn[2u + src], lmats.size() - 1u, mid)) mid = 0;
                            }
                            lfaces[f].mat_idx = (int)mid;
                        }
                    }
                }
            }
        }
        /* Generate smooth vertex normals in double precision when MeshNormals is absent */
        if (!has_norms) {
            std::vector<double> nx, ny, nz;
            if (!d3drm_vec_ready(nx, nverts) || !d3drm_vec_ready(ny, nverts) || !d3drm_vec_ready(nz, nverts))
                return E_OUTOFMEMORY;
            nx.assign(nverts, 0.0); ny.assign(nverts, 0.0); nz.assign(nverts, 0.0);
            for (const auto &lf : lfaces) {
                if (lf.vidx.size() >= 3) {
                    DWORD i0 = lf.vidx[0], i1 = lf.vidx[1], i2 = lf.vidx[2];
                    if (i0 < nverts && i1 < nverts && i2 < nverts) {
                        double e1x = (double)verts[i1].x - verts[i0].x;
                        double e1y = (double)verts[i1].y - verts[i0].y;
                        double e1z = (double)verts[i1].z - verts[i0].z;
                        double e2x = (double)verts[i2].x - verts[i0].x;
                        double e2y = (double)verts[i2].y - verts[i0].y;
                        double e2z = (double)verts[i2].z - verts[i0].z;
                        double fnx = e1y * e2z - e1z * e2y;
                        double fny = e1z * e2x - e1x * e2z;
                        double fnz = e1x * e2y - e1y * e2x;
                        double len = sqrt(fnx * fnx + fny * fny + fnz * fnz);
                        if (isfinite(len) && len > 0.0) {
                            fnx /= len; fny /= len; fnz /= len;
                            for (DWORD vi : lf.vidx) {
                                if (vi < nverts) { nx[vi] += fnx; ny[vi] += fny; nz[vi] += fnz; }
                            }
                        }
                    }
                }
            }
            if (!d3drm_vec_ready(norms, nverts)) return E_OUTOFMEMORY;
            norms.assign(nverts, { 0.0f, 0.0f, 0.0f });
            for (size_t i = 0; i < nverts; i++) {
                double len = sqrt(nx[i] * nx[i] + ny[i] * ny[i] + nz[i] * nz[i]);
                if (isfinite(len) && len > 0.0)
                    norms[i] = { (D3DVALUE)(nx[i] / len), (D3DVALUE)(ny[i] / len), (D3DVALUE)(nz[i] / len) };
            }
            for (auto &lf : lfaces) {
                if (!d3drm_vec_ready(lf.nidx, lf.vidx.size())) return E_OUTOFMEMORY;
                lf.nidx = lf.vidx;
            }
        } else {
            for (auto &lf : lfaces) {
                if (lf.nidx.size() != lf.vidx.size()) {
                    if (!d3drm_vec_ready(lf.nidx, lf.vidx.size())) return E_OUTOFMEMORY;
                    lf.nidx = lf.vidx;
                }
            }
        }
        /* Build D3DRMFace objects (carrying copied vertex/normal data) */
        std::vector<ID3DRMFace2 *> new_faces;
        if (!d3drm_vec_ready(new_faces, nfaces)) return E_OUTOFMEMORY;
        for (const auto &lf : lfaces) {
            auto *face = new (std::nothrow) D3DRMFace();
            if (!face) {
                for (auto *f : new_faces) f->Release();
                return E_OUTOFMEMORY;
            }
            for (size_t k = 0; k < lf.vidx.size(); k++) {
                DWORD vi = lf.vidx[k], ni = k < lf.nidx.size() ? lf.nidx[k] : vi;
                D3DVECTOR_ vp = vi < nverts ? verts[vi] : D3DVECTOR_{ 0.0f, 0.0f, 0.0f };
                D3DVECTOR_ np = ni < norms.size() ? norms[ni] : D3DVECTOR_{ 0.0f, 0.0f, 0.0f };
                D3DVALUE tu = vi < uvs.size() ? uvs[vi].first : 0.0f;
                D3DVALUE tv = vi < uvs.size() ? uvs[vi].second : 0.0f;
                if (!face->add_vert_norm(vp, np, tu, tv)) {
                    face->Release();
                    for (auto *f : new_faces) f->Release();
                    return E_OUTOFMEMORY;
                }
            }
            if (lf.mat_idx >= 0 && (size_t)lf.mat_idx < lmats.size()) {
                face->SetColor(lmats[(size_t)lf.mat_idx].color);
                if (lmats[(size_t)lf.mat_idx].mat) face->SetMaterial(lmats[(size_t)lf.mat_idx].mat);
                if (lmats[(size_t)lf.mat_idx].tex) face->SetTexture(lmats[(size_t)lf.mat_idx].tex->obj);
            }
            new_faces.push_back(face);
        }

        /* Append consistently across all geometry arrays (matches Windows D3DRM Load semantics) */
        std::vector<ComBox<ID3DRMFace2>> new_face_boxes;
        bool oom = !d3drm_vec_ready(new_face_boxes, new_faces.size());
        for (size_t i = 0; !oom && i < new_faces.size(); i++) {
            ComBox<ID3DRMFace2> fb = adopt_com(new_faces[i]);
            new_faces[i] = nullptr;
            if (!fb) { oom = true; break; }
            new_face_boxes.push_back(std::move(fb));
        }
        if (!oom) {
            tt::SysvScopedLock l(st_.mu);
            size_t tv = 0, tn = 0, tf = 0, tm = 0;
            if (!tt::checked_add(verts_.size(), verts.size(), &tv) || tv > UINT32_MAX ||
                !tt::checked_add(norms_.size(), norms.size(), &tn) || tn > UINT32_MAX ||
                !tt::checked_add(loaded_faces_.size(), lfaces.size(), &tf) || tf > UINT32_MAX ||
                !tt::checked_add(loaded_mats_.size(), lmats.size(), &tm) || tm > (size_t)INT32_MAX ||
                !d3drm_vec_ready(loaded_faces_, lfaces.size()) ||
                !d3drm_vec_ready(loaded_mats_, lmats.size()) ||
                !d3drm_vec_ready(faces_, new_face_boxes.size())) {
                oom = true;
            } else {
                DWORD vbase = (DWORD)verts_.size();
                DWORD nbase = (DWORD)norms_.size();
                int mbase = (int)loaded_mats_.size();
                size_t ubase = uvs_.size();
                size_t vcbase = vcolors_.size();
                size_t fdbase = face_data_.size();
                size_t lfbase = loaded_faces_.size();
                bool popped_term = false;
                if (!verts_.try_append(verts.data(), verts.size()) ||
                    !norms_.try_append(norms.data(), norms.size()) ||
                    !uvs_.try_append(uvs.data(), uvs.size()) ||
                    !vcolors_.try_resize(verts_.size(), color_)) {
                    oom = true;
                } else {
                    if (!face_data_.empty() && face_data_.back() == 0u) { face_data_.pop_back(); popped_term = true; }
                    for (auto &lf : lfaces) {
                        if (!face_data_.try_push_back((DWORD)lf.vidx.size())) { oom = true; break; }
                        for (size_t k = 0; k < lf.vidx.size(); k++) {
                            lf.vidx[k] += vbase;
                            if (k < lf.nidx.size()) lf.nidx[k] += nbase;
                            if (!face_data_.try_push_back(lf.vidx[k]) ||
                                !face_data_.try_push_back(k < lf.nidx.size() ? lf.nidx[k] : lf.vidx[k])) { oom = true; break; }
                        }
                        if (oom) break;
                        if (lf.mat_idx >= 0) lf.mat_idx += mbase;
                        loaded_faces_.push_back(std::move(lf));
                    }
                    if (!oom && !face_data_.try_push_back(0u)) oom = true;
                    if (!oom) {
                        for (auto &lm : lmats) loaded_mats_.push_back(lm);
                        lmats.clear();
                        for (auto &fb : new_face_boxes) faces_.push_back(std::move(fb));
                    }
                }
                if (oom) {
                    (void)verts_.try_resize(vbase);
                    (void)norms_.try_resize(nbase);
                    (void)uvs_.try_resize(ubase);
                    (void)vcolors_.try_resize(vcbase);
                    (void)face_data_.try_resize(popped_term ? (fdbase - 1) : fdbase);
                    if (popped_term) (void)face_data_.try_push_back(0u);
                    loaded_faces_.resize(lfbase);
                }
            }
        }
        if (oom) {
            for (auto *f : new_faces) if (f) f->Release();
            new_face_boxes.clear();
            return E_OUTOFMEMORY;
        }
        if (!node.name.empty()) st_.set_name(node.name.c_str());
        return D3DRM_OK_;
    }

    HRESULT load_impl(void *source, void *obj_id, D3DRMLOADOPTIONS flags, void *tex_cb, void *tex_ctx)
    {
        if (tex_cb && !tt_code_callable(tex_cb)) return D3DRMERR_BADVALUE_;
        addref();
        tt::UnwindUndo self_undo(this, [](void *p) { static_cast<D3DRMMeshBuilder *>(p)->release(); });
        auto *roots = new (std::nothrow) std::vector<XNode>();
        if (!roots) { self_undo.end(); release(); return E_OUTOFMEMORY; }
        tt::UnwindUndo roots_undo(roots, [](void *p) { delete static_cast<std::vector<XNode> *>(p); });
        HRESULT hr;
        {
            XBuf buf;
            hr = xfile_read_source(source, flags, buf);
            if (SUCCEEDED(hr)) hr = xfile_parse(buf.data, buf.len, *roots);
        }
        if (FAILED(hr)) { roots_undo.end(); delete roots; self_undo.end(); release(); return hr; }
        const XNode *hit = nullptr;
        {
            const char *by_name = nullptr;
            tt::TryBuf name_buf;
            bool by_pos = false;
            DWORD pos_rem = 0;
            if ((flags & D3DRMLOAD_BYNAME_) && obj_id) {
                size_t n = 0;
                if (!d3drm_peek_len((const char *)obj_id, &n)) {
                    roots_undo.end(); delete roots; self_undo.end(); release(); return E_INVALIDARG;
                }
                if ((n && !name_buf.append(obj_id, n)) || !name_buf.append("", 1)) {
                    roots_undo.end(); delete roots; self_undo.end(); release(); return E_OUTOFMEMORY;
                }
                by_name = name_buf.data();
            } else if ((flags & D3DRMLOAD_BYPOSITION_) && obj_id) {
                if (!tt_peek_copy(&pos_rem, obj_id, sizeof(DWORD))) {
                    roots_undo.end(); delete roots; self_undo.end(); release(); return E_INVALIDARG;
                }
                by_pos = true;
            }
            hit = xfile_find_node(*roots, "Mesh", by_name, by_pos, pos_rem);
        }
        if (!hit) { roots_undo.end(); delete roots; self_undo.end(); release(); return D3DRMERR_NOTFOUND_; }
        hr = load_xnode(*hit, (D3DRMLOADTEXTURECALLBACK_)tex_cb, tex_ctx);
        roots_undo.end();
        delete roots;
        self_undo.end();
        release();
        return hr;
    }

    HRESULT create_mesh_impl(ID3DRMMesh **out)
    {
        if (!tt_probe_out_ptr((void **)out)) return E_INVALIDARG;
        auto *m = new (std::nothrow) D3DRMMesh();
        if (!m) return E_OUTOFMEMORY;
        TryVec<D3DVECTOR_> verts, norms;
        TryVec<UvPair> uvs;
        TryVec<D3DCOLOR> vcolors;
        std::vector<LoadedFace> lfaces;
        std::vector<LoadedMat> lmats;
        D3DCOLOR def_color;
        D3DRMRENDERQUALITY qual;
        RefBox *def_mat = nullptr, *def_tex = nullptr;
        bool oom = false;
        {
            tt::SysvScopedLock l(st_.mu);
            if (!verts.try_copy_from(verts_) || !norms.try_copy_from(norms_) ||
                !uvs.try_copy_from(uvs_) || !vcolors.try_copy_from(vcolors_) ||
                !try_copy_loaded_faces(lfaces, loaded_faces_) ||
                !tt::try_vec_grow(lmats, loaded_mats_.size())) {
                oom = true;
            } else {
                lmats.assign(loaded_mats_.begin(), loaded_mats_.end());
                for (auto &lm : lmats) { if (lm.mat) lm.mat->inc_ref(); if (lm.tex) lm.tex->inc(); }
                def_color = color_; qual = quality_;
                def_mat = mat_; if (def_mat) def_mat->inc();
                def_tex = tex_; if (def_tex) def_tex->inc();
            }
        }
        if (oom) { m->Release(); return E_OUTOFMEMORY; }
        auto emit_group = [&](const std::vector<const LoadedFace *> &gfaces, D3DCOLOR gcolor,
                              tt::IUnknown *gmat, tt::IUnknown *gtex) -> bool {
            if (gfaces.empty()) return true;
            std::vector<D3DRMVERTEX_> gverts;
            std::unordered_map<uint64_t, unsigned> vmap;
            unsigned vpf = (unsigned)gfaces[0]->vidx.size();
            for (const auto *lf : gfaces) if (lf->vidx.size() != vpf) { vpf = 0; break; }
            std::vector<unsigned> fdata;
            for (const auto *lf : gfaces) {
                if (vpf == 0) {
                    if (!tt::try_vec_grow(fdata, fdata.size() + 1)) return false;
                    fdata.push_back((unsigned)lf->vidx.size());
                }
                for (size_t k = 0; k < lf->vidx.size(); k++) {
                    DWORD vi = lf->vidx[k], ni = k < lf->nidx.size() ? lf->nidx[k] : vi;
                    uint64_t key = ((uint64_t)vi << 32) | ni;
                    auto it = vmap.find(key);
                    unsigned local;
                    if (it != vmap.end()) {
                        local = it->second;
                    } else {
                        if (!tt::try_vec_grow(gverts, gverts.size() + 1) || !tt::try_hash_insert_probe(vmap))
                            return false;
                        local = (unsigned)gverts.size();
                        vmap.emplace(key, local);
                        D3DRMVERTEX_ vx = {};
                        vx.position = vi < verts.size() ? verts[vi] : D3DVECTOR_{ 0.0f, 0.0f, 0.0f };
                        vx.normal = ni < norms.size() ? norms[ni] : D3DVECTOR_{ 0.0f, 0.0f, 1.0f };
                        vx.tu = vi < uvs.size() ? uvs[vi].first : 0.0f;
                        vx.tv = vi < uvs.size() ? uvs[vi].second : 0.0f;
                        vx.color = vi < vcolors.size() ? vcolors[vi] : gcolor;
                        gverts.push_back(vx);
                    }
                    if (!tt::try_vec_grow(fdata, fdata.size() + 1)) return false;
                    fdata.push_back(local);
                }
            }
            D3DRMGROUPINDEX gid = 0;
            if (SUCCEEDED(m->AddGroup((unsigned)gverts.size(), (unsigned)gfaces.size(), vpf,
                                      fdata.empty() ? nullptr : fdata.data(), &gid))) {
                if (!gverts.empty()) m->SetVertices(gid, 0, (unsigned)gverts.size(), gverts.data());
                m->SetGroupColor(gid, gcolor);
                m->SetGroupQuality(gid, qual);
                if (gmat) m->SetGroupMaterial(gid, gmat);
                if (gtex) m->SetGroupTexture(gid, gtex);
            }
            return true;
        };
        if (!lfaces.empty()) {
            if (!lmats.empty()) {
                for (int mi = (int)lmats.size() - 1; !oom && mi >= 0; mi--) {
                    std::vector<const LoadedFace *> gf;
                    for (const auto &lf : lfaces) {
                        if (lf.mat_idx == mi) {
                            if (!tt::try_vec_grow(gf, gf.size() + 1)) { oom = true; break; }
                            gf.push_back(&lf);
                        }
                    }
                    if (!oom && !emit_group(gf, lmats[(size_t)mi].color, lmats[(size_t)mi].mat, lmats[(size_t)mi].tex ? lmats[(size_t)mi].tex->obj : nullptr))
                        oom = true;
                }
                if (!oom) {
                    std::vector<const LoadedFace *> unmat;
                    for (const auto &lf : lfaces) {
                        if (lf.mat_idx < 0 || (size_t)lf.mat_idx >= lmats.size()) {
                            if (!tt::try_vec_grow(unmat, unmat.size() + 1)) { oom = true; break; }
                            unmat.push_back(&lf);
                        }
                    }
                    if (!oom && !emit_group(unmat, def_color, def_mat ? def_mat->obj : nullptr, def_tex ? def_tex->obj : nullptr))
                        oom = true;
                }
            } else {
                std::vector<const LoadedFace *> gf;
                if (!tt::try_vec_grow(gf, lfaces.size())) oom = true;
                else {
                    for (const auto &lf : lfaces) gf.push_back(&lf);
                    if (!emit_group(gf, def_color, def_mat ? def_mat->obj : nullptr, def_tex ? def_tex->obj : nullptr))
                        oom = true;
                }
            }
            if (oom) {
                for (auto &lm : lmats) { if (lm.mat) lm.mat->Release(); if (lm.tex) lm.tex->dec(); }
                if (def_mat) def_mat->dec();
                if (def_tex) def_tex->dec();
                m->Release();
                return E_OUTOFMEMORY;
            }
        } else if (!verts.empty()) {
            D3DRMGROUPINDEX gid = 0;
            TryVec<D3DRMVERTEX_> mv;
            if (!mv.try_resize(verts.size()) || FAILED(m->AddGroup((unsigned)verts.size(), 0, 0, nullptr, &gid))) {
                for (auto &lm : lmats) { if (lm.mat) lm.mat->Release(); if (lm.tex) lm.tex->dec(); }
                if (def_mat) def_mat->dec();
                if (def_tex) def_tex->dec();
                m->Release();
                return E_OUTOFMEMORY;
            }
            for (size_t i = 0; i < verts.size(); i++) {
                mv[i].position = verts[i];
                mv[i].normal = i < norms.size() ? norms[i] : D3DVECTOR_{ 0.0f, 0.0f, 1.0f };
                mv[i].tu = i < uvs.size() ? uvs[i].first : 0.0f;
                mv[i].tv = i < uvs.size() ? uvs[i].second : 0.0f;
                mv[i].color = i < vcolors.size() ? vcolors[i] : def_color;
            }
            m->SetVertices(gid, 0, (unsigned)mv.size(), mv.data());
            m->SetGroupColor(gid, def_color);
            m->SetGroupQuality(gid, qual);
            if (def_mat && def_mat->obj) m->SetGroupMaterial(gid, def_mat->obj);
            if (def_tex && def_tex->obj) m->SetGroupTexture(gid, def_tex->obj);
        }
        for (auto &lm : lmats) { if (lm.mat) lm.mat->Release(); if (lm.tex) lm.tex->dec(); }
        if (def_mat) def_mat->dec();
        if (def_tex) def_tex->dec();
        if (!d3drm_poke(out, static_cast<ID3DRMMesh *>(m))) { m->Release(); return E_INVALIDARG; }
        return D3DRM_OK_;
    }

    struct I2 final : ID3DRMMeshBuilder2 {
        D3DRMMeshBuilder *b;
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return b->qi(iid, out); }
        ULONG WINAPI AddRef() override { return b->addref(); }
        ULONG WINAPI Release() override { return b->release(); }
        HRESULT WINAPI Clone(tt::IUnknown *o, const GUID &iid, void **out) override
        {
            if (o) return CLASS_E_NOAGGREGATION;
            if (!tt_probe_out_ptr(out)) return E_POINTER;
            auto *c = new (std::nothrow) D3DRMMeshBuilder();
            if (!c) return E_OUTOFMEMORY;
            bool oom = false;
            {
                tt::SysvScopedLock l(b->st_.mu);
                if (!c->verts_.try_copy_from(b->verts_) || !c->norms_.try_copy_from(b->norms_) ||
                    !c->uvs_.try_copy_from(b->uvs_) || !c->vcolors_.try_copy_from(b->vcolors_) ||
                    !c->face_data_.try_copy_from(b->face_data_) ||
                    !try_copy_loaded_faces(c->loaded_faces_, b->loaded_faces_) ||
                    !tt::try_vec_grow(c->loaded_mats_, b->loaded_mats_.size())) {
                    oom = true;
                } else {
                    c->loaded_mats_.assign(b->loaded_mats_.begin(), b->loaded_mats_.end());
                    for (auto &lm : c->loaded_mats_) { if (lm.mat) lm.mat->inc_ref(); if (lm.tex) lm.tex->inc(); }
                    c->tex_ = b->tex_; if (c->tex_) c->tex_->inc();
                    c->mat_ = b->mat_; if (c->mat_) c->mat_->inc();
                    c->color_ = b->color_; c->quality_ = b->quality_;
                }
            }
            if (oom) { c->release(); return E_OUTOFMEMORY; }
            for (const auto &lf : c->loaded_faces_) {
                auto *face = new (std::nothrow) D3DRMFace();
                if (!face) { c->release(); return E_OUTOFMEMORY; }
                for (size_t k = 0; k < lf.vidx.size(); k++) {
                    DWORD vi = lf.vidx[k], ni = k < lf.nidx.size() ? lf.nidx[k] : vi;
                    D3DVECTOR_ vp = vi < c->verts_.size() ? c->verts_[vi] : D3DVECTOR_{ 0.0f, 0.0f, 0.0f };
                    D3DVECTOR_ np = ni < c->norms_.size() ? c->norms_[ni] : D3DVECTOR_{ 0.0f, 0.0f, 0.0f };
                    D3DVALUE tu = vi < c->uvs_.size() ? c->uvs_[vi].first : 0.0f;
                    D3DVALUE tv = vi < c->uvs_.size() ? c->uvs_[vi].second : 0.0f;
                    if (!face->add_vert_norm(vp, np, tu, tv)) { face->Release(); c->release(); return E_OUTOFMEMORY; }
                }
                if (lf.mat_idx >= 0 && (size_t)lf.mat_idx < c->loaded_mats_.size()) {
                    face->SetColor(c->loaded_mats_[(size_t)lf.mat_idx].color);
                    if (c->loaded_mats_[(size_t)lf.mat_idx].mat) face->SetMaterial(c->loaded_mats_[(size_t)lf.mat_idx].mat);
                    if (c->loaded_mats_[(size_t)lf.mat_idx].tex) face->SetTexture(c->loaded_mats_[(size_t)lf.mat_idx].tex->obj);
                }
                ComBox<ID3DRMFace2> fb = adopt_com(static_cast<ID3DRMFace2 *>(face));
                if (!fb || !tt::try_vec_grow(c->faces_, c->faces_.size() + 1)) { c->release(); return E_OUTOFMEMORY; }
                c->faces_.push_back(std::move(fb));
            }
            HRESULT hr = c->qi(iid, out); c->release(); return hr;
        }
        D3DRM_OBJ_METHODS(b->st_, this)
        HRESULT WINAPI Load(void *src, void *oid, D3DRMLOADOPTIONS fl, void *cb, void *ctx) override { return b->load_impl(src, oid, fl, cb, ctx); }
        HRESULT WINAPI Save(const char *fn, DWORD, D3DRMSAVEOPTIONS) override
        {
            tt::TryBuf pbuf;
            int cr = d3drm_peek_cstr(fn, pbuf);
            if (cr <= 0) return cr < 0 ? E_OUTOFMEMORY : D3DRMERR_BADVALUE_;
            TryVec<D3DVECTOR_> vs;
            std::vector<LoadedFace> lfs;
            std::string mname;
            bool oom = false;
            {
                tt::SysvScopedLock l(b->st_.mu);
                if (!vs.try_copy_from(b->verts_) ||
                    !try_copy_loaded_faces(lfs, b->loaded_faces_) ||
                    !tt::try_str_reserve(mname, b->st_.name.size())) {
                    oom = true;
                } else {
                    mname.assign(b->st_.name);
                }
            }
            if (oom) return E_OUTOFMEMORY;
            tt::TryBuf x;
            auto app_s = [&](const char *s) { return x.append(s, strlen(s)); };
            if (!app_s("xof 0302txt 0064\r\nMesh ")) return E_OUTOFMEMORY;
            if (!mname.empty() && (!x.append(mname.data(), mname.size()) || !x.append(" ", 1))) return E_OUTOFMEMORY;
            if (!app_s("{\r\n ")) return E_OUTOFMEMORY;
            char num[192];
            auto app_n = [&](int n) {
                if (n <= 0) return true;
                size_t len = (size_t)n < sizeof(num) ? (size_t)n : sizeof(num) - 1;
                return x.append(num, len);
            };
            if (!app_n(snprintf(num, sizeof(num), "%zu;\r\n", vs.size()))) return E_OUTOFMEMORY;
            for (size_t i = 0; i < vs.size(); ++i) {
                if (!app_n(snprintf(num, sizeof(num), " %.6f;%.6f;%.6f;%s\r\n", vs[i].x, vs[i].y, vs[i].z,
                                    (i + 1 < vs.size()) ? "," : ";")))
                    return E_OUTOFMEMORY;
            }
            if (!app_n(snprintf(num, sizeof(num), " %zu;\r\n", lfs.size()))) return E_OUTOFMEMORY;
            for (size_t i = 0; i < lfs.size(); ++i) {
                if (!app_n(snprintf(num, sizeof(num), " %zu;", lfs[i].vidx.size()))) return E_OUTOFMEMORY;
                for (size_t k = 0; k < lfs[i].vidx.size(); ++k) {
                    if (!app_n(snprintf(num, sizeof(num), "%u%s", lfs[i].vidx[k], (k + 1 < lfs[i].vidx.size()) ? "," : ";")))
                        return E_OUTOFMEMORY;
                }
                if (!app_s((i + 1 < lfs.size()) ? ",\r\n" : ";\r\n")) return E_OUTOFMEMORY;
            }
            if (!app_s("}\r\n")) return E_OUTOFMEMORY;
            return tt_save_file(pbuf.data(), x.data(), x.size()) ? D3DRMERR_BADFILE_ : D3DRM_OK_;   /* (inferred) */
        }
        HRESULT WINAPI Scale(D3DVALUE x, D3DVALUE y, D3DVALUE z) override { return b->scale_impl(x, y, z); }
        HRESULT WINAPI Translate(D3DVALUE x, D3DVALUE y, D3DVALUE z) override { return b->translate_impl(x, y, z); }
        HRESULT WINAPI SetColorSource(DWORD s) override { tt::ScopedLock l(b->st_.mu); b->color_source_ = s; return D3DRM_OK_; }
        HRESULT WINAPI TT_NOSP GetBox(D3DRMBOX_ *box) override { return b->get_box_impl(box); }
        HRESULT WINAPI GenerateNormals() override { return b->generate_normals_impl(0.0f, 0u); }
        DWORD WINAPI GetColorSource() override { tt::ScopedLock l(b->st_.mu); return b->color_source_; }
        HRESULT WINAPI AddMesh(ID3DRMMesh *m) override { return m ? D3DRM_OK_ : D3DRMERR_BADVALUE_; }
        HRESULT WINAPI AddMeshBuilder(ID3DRMMeshBuilder2 *m) override { return m ? D3DRM_OK_ : D3DRMERR_BADVALUE_; }
        HRESULT WINAPI AddFrame(tt::IUnknown *f) override { return f ? D3DRM_OK_ : D3DRMERR_BADVALUE_; }
        HRESULT WINAPI AddFace(ID3DRMFace2 *f) override
        {
            if (!f) return D3DRMERR_BADVALUE_;
            tt::SelfPin self_pin(b);
            ComBox<ID3DRMFace2> box = retain_com(f);
            if (!box) return E_OUTOFMEMORY;
            tt::SysvScopedLock l(b->st_.mu);
            if (!tt::try_vec_grow(b->faces_, b->faces_.size() + 1)) return E_OUTOFMEMORY;
            b->faces_.push_back(std::move(box));
            return D3DRM_OK_;
        }
        HRESULT WINAPI AddFaces(DWORD vc, D3DVECTOR_ *v, DWORD nc, D3DVECTOR_ *n, DWORD *fd, ID3DRMArray **arr) override { return b->add_faces_impl(vc, v, nc, n, fd, arr); }
        HRESULT WINAPI ReserveSpace(DWORD vc, DWORD nc, DWORD fc) override
        {
            size_t vbytes = 0, nbytes = 0, fbytes = 0, total = 0;
            if (!tt::checked_mul((size_t)vc, sizeof(D3DVECTOR_) + sizeof(UvPair) + sizeof(D3DCOLOR), &vbytes) ||
                !tt::checked_mul((size_t)nc, sizeof(D3DVECTOR_), &nbytes) ||
                !tt::checked_mul((size_t)fc, sizeof(ComBox<ID3DRMFace2>), &fbytes) ||
                !tt::checked_add(vbytes, nbytes, &total) ||
                !tt::checked_add(total, fbytes, &total) ||
                (total && !d3drm_can_commit(total)))
                return E_OUTOFMEMORY;
            TryVec<D3DVECTOR_> nv, nn;
            TryVec<UvPair> nuv;
            TryVec<D3DCOLOR> ncol;
            if (vc && (!nv.try_reserve(vc) || !nuv.try_reserve(vc) || !ncol.try_reserve(vc))) return E_OUTOFMEMORY;
            if (nc && !nn.try_reserve(nc)) return E_OUTOFMEMORY;
            if (fbytes && !tt::try_alloc_probe(fbytes)) return E_OUTOFMEMORY;
            {
                tt::SysvScopedLock l(b->st_.mu);
                if (vc > b->verts_.capacity() && nv.capacity() >= b->verts_.size()) { nv.try_copy_from(b->verts_); b->verts_.swap(nv); }
                if (vc > b->uvs_.capacity() && nuv.capacity() >= b->uvs_.size()) { nuv.try_copy_from(b->uvs_); b->uvs_.swap(nuv); }
                if (vc > b->vcolors_.capacity() && ncol.capacity() >= b->vcolors_.size()) { ncol.try_copy_from(b->vcolors_); b->vcolors_.swap(ncol); }
                if (nc > b->norms_.capacity() && nn.capacity() >= b->norms_.size()) { nn.try_copy_from(b->norms_); b->norms_.swap(nn); }
            }
            return D3DRM_OK_;
        }
        HRESULT WINAPI SetColorRGB(D3DVALUE r, D3DVALUE g, D3DVALUE bl) override { tt::SysvScopedLock l(b->st_.mu); b->color_ = make_rgba(r, g, bl, 1.0f); return D3DRM_OK_; }
        HRESULT WINAPI SetColor(D3DCOLOR c) override { tt::ScopedLock l(b->st_.mu); b->color_ = c; return D3DRM_OK_; }
        HRESULT WINAPI SetTexture(tt::IUnknown *t) override
        {
            tt::SelfPin self_pin(b);
            RefBox *nb = nullptr;
            if (t) {
                if (!tt::com_addref_safe(t)) return D3DRMERR_BADOBJECT_;
                nb = new (std::nothrow) RefBox(t);
                if (!nb) { tt::com_release_safe(t); return E_OUTOFMEMORY; }
            }
            RefBox *o = nullptr;
            { tt::SysvScopedLock l(b->st_.mu); o = b->tex_; b->tex_ = nb; }
            if (o) o->dec();
            return D3DRM_OK_;
        }
        HRESULT WINAPI SetMaterial(tt::IUnknown *m) override
        {
            tt::SelfPin self_pin(b);
            RefBox *nb = nullptr;
            if (m) {
                if (!tt::com_addref_safe(m)) return D3DRMERR_BADOBJECT_;
                nb = new (std::nothrow) RefBox(m);
                if (!nb) { tt::com_release_safe(m); return E_OUTOFMEMORY; }
            }
            RefBox *o = nullptr;
            { tt::SysvScopedLock l(b->st_.mu); o = b->mat_; b->mat_ = nb; }
            if (o) o->dec();
            return D3DRM_OK_;
        }
        HRESULT WINAPI SetTextureTopology(BOOL, BOOL) override { return D3DRM_OK_; }
        HRESULT WINAPI SetQuality(D3DRMRENDERQUALITY q) override { tt::ScopedLock l(b->st_.mu); b->quality_ = q; return D3DRM_OK_; }
        HRESULT WINAPI SetPerspective(BOOL p) override { tt::ScopedLock l(b->st_.mu); b->perspective_ = p ? TRUE : FALSE; return D3DRM_OK_; }
        HRESULT WINAPI SetVertex(DWORD idx, D3DVALUE x, D3DVALUE y, D3DVALUE z) override { tt::ScopedLock l(b->st_.mu); if (idx >= b->verts_.size()) return D3DRMERR_BADVALUE_; b->verts_[idx] = { x, y, z }; return D3DRM_OK_; }
        HRESULT WINAPI SetNormal(DWORD idx, D3DVALUE x, D3DVALUE y, D3DVALUE z) override { tt::ScopedLock l(b->st_.mu); if (idx >= b->norms_.size()) return D3DRMERR_BADVALUE_; b->norms_[idx] = { x, y, z }; return D3DRM_OK_; }
        HRESULT WINAPI SetTextureCoordinates(DWORD idx, D3DVALUE tu, D3DVALUE tv) override { tt::ScopedLock l(b->st_.mu); if (idx >= b->uvs_.size()) return D3DRMERR_BADVALUE_; b->uvs_[idx] = { tu, tv }; return D3DRM_OK_; }
        HRESULT WINAPI SetVertexColor(DWORD idx, D3DCOLOR c) override { tt::ScopedLock l(b->st_.mu); if (idx >= b->vcolors_.size()) return D3DRMERR_BADVALUE_; b->vcolors_[idx] = c; return D3DRM_OK_; }
        HRESULT WINAPI SetVertexColorRGB(DWORD idx, D3DVALUE r, D3DVALUE g, D3DVALUE bl) override { return SetVertexColor(idx, make_rgba(r, g, bl, 1.0f)); }
        HRESULT WINAPI GetFaces(ID3DRMArray **out) override
        {
            if (!tt_probe_out_ptr((void **)out)) return E_INVALIDARG;
            HeapVecPin<ComBox<ID3DRMFace2>> snap;
            if (!snap) return E_OUTOFMEMORY;
            {
                tt::SysvScopedLock l(b->st_.mu);
                if (!tt::try_vec_grow(snap.vec(), b->faces_.size())) return E_OUTOFMEMORY;
                snap.vec().assign(b->faces_.begin(), b->faces_.end());
            }
            return d3drm_make_array(IID_IDirect3DRMFaceArray_, snap.vec(), out);
        }
        HRESULT WINAPI GetVertices(DWORD *vc, D3DVECTOR_ *v, DWORD *nc, D3DVECTOR_ *n, DWORD *fdsz, DWORD *fd) override { return b->get_geom_impl(vc, v, nc, n, fdsz, fd); }
        HRESULT WINAPI GetTextureCoordinates(DWORD idx, D3DVALUE *tu, D3DVALUE *tv) override
        {
            if ((tu && !tt_mem_writable(tu, 4)) || (tv && !tt_mem_writable(tv, 4))) return E_INVALIDARG;
            UvPair uv{};
            {
                tt::ScopedLock l(b->st_.mu);
                if (idx >= b->uvs_.size()) return D3DRMERR_BADVALUE_;
                uv = b->uvs_[idx];
            }
            if ((tu && !d3drm_poke(tu, uv.first)) || (tv && !d3drm_poke(tv, uv.second))) return E_INVALIDARG;
            return D3DRM_OK_;
        }
        int WINAPI AddVertex(D3DVALUE x, D3DVALUE y, D3DVALUE z) override
        {
            tt::SysvScopedLock l(b->st_.mu);
            int idx = (int)b->verts_.size();
            if (!b->verts_.try_push_back({ x, y, z })) return -1;
            if (!b->uvs_.try_push_back({ 0.0f, 0.0f })) { b->verts_.pop_back(); return -1; }
            if (!b->vcolors_.try_push_back(b->color_)) { b->uvs_.pop_back(); b->verts_.pop_back(); return -1; }
            return idx;
        }
        int WINAPI AddNormal(D3DVALUE x, D3DVALUE y, D3DVALUE z) override
        {
            tt::SysvScopedLock l(b->st_.mu);
            int idx = (int)b->norms_.size();
            if (!b->norms_.try_push_back({ x, y, z })) return -1;
            return idx;
        }
        HRESULT WINAPI CreateFace(ID3DRMFace2 **out) override
        {
            if (!tt_probe_out_ptr((void **)out)) return E_INVALIDARG;
            auto *f = new (std::nothrow) D3DRMFace();
            if (!f) return E_OUTOFMEMORY;
            ComBox<ID3DRMFace2> box = retain_com(static_cast<ID3DRMFace2 *>(f));
            if (!box) { f->Release(); return E_OUTOFMEMORY; }
            bool oom = false;
            {
                tt::SysvScopedLock l(b->st_.mu);
                if (!tt::try_vec_grow(b->faces_, b->faces_.size() + 1)) oom = true;
                else b->faces_.push_back(std::move(box));
            }
            if (oom) { box.reset(); f->Release(); return E_OUTOFMEMORY; }
            if (!d3drm_poke(out, static_cast<ID3DRMFace2 *>(f))) {
                ComBox<ID3DRMFace2> drop;
                {
                    tt::SysvScopedLock l(b->st_.mu);
                    for (auto it = b->faces_.end(); it != b->faces_.begin(); ) {
                        --it;
                        if (*it && it->get() == static_cast<ID3DRMFace2 *>(f)) {
                            drop = std::move(*it);
                            b->faces_.erase(it);
                            break;
                        }
                    }
                }
                drop.reset();
                f->Release();
                return E_INVALIDARG;
            }
            return D3DRM_OK_;
        }
        D3DRMRENDERQUALITY WINAPI GetQuality() override { tt::ScopedLock l(b->st_.mu); return b->quality_; }
        BOOL WINAPI GetPerspective() override { tt::ScopedLock l(b->st_.mu); return b->perspective_; }
        int WINAPI GetFaceCount() override { tt::ScopedLock l(b->st_.mu); return (int)b->faces_.size(); }
        int WINAPI GetVertexCount() override { tt::ScopedLock l(b->st_.mu); return (int)b->verts_.size(); }
        D3DCOLOR WINAPI GetVertexColor(DWORD idx) override { tt::ScopedLock l(b->st_.mu); return idx < b->vcolors_.size() ? b->vcolors_[idx] : 0; }
        HRESULT WINAPI CreateMesh(ID3DRMMesh **out) override { return b->create_mesh_impl(out); }
        HRESULT WINAPI GenerateNormals2(D3DVALUE cr, DWORD fl) override { return b->generate_normals_impl(cr, fl); }
        HRESULT WINAPI GetFace(DWORD idx, ID3DRMFace2 **out) override
        {
            if (!tt_probe_out_ptr((void **)out)) return E_INVALIDARG;
            ComBoxPin<ID3DRMFace2> cur;
            {
                tt::SysvScopedLock l(b->st_.mu);
                if (idx >= b->faces_.size()) return D3DRMERR_BADVALUE_;
                cur.set(ComBox<ID3DRMFace2>(b->faces_[idx]));
            }
            if (!tt::com_addref_safe(cur.get())) return E_POINTER;
            if (!d3drm_poke(out, cur.get())) { tt::com_release_safe(cur.get()); return E_INVALIDARG; }
            return D3DRM_OK_;
        }
    } i2;

    struct I3 final : ID3DRMMeshBuilder3 {
        D3DRMMeshBuilder *b;
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return b->qi(iid, out); }
        ULONG WINAPI AddRef() override { return b->addref(); }
        ULONG WINAPI Release() override { return b->release(); }
        HRESULT WINAPI Clone(tt::IUnknown *o, const GUID &iid, void **out) override { return b->i2.Clone(o, iid, out); }
        D3DRM_OBJ_METHODS(b->st_, this)
        HRESULT WINAPI Load(void *a, void *c, D3DRMLOADOPTIONS d, void *e, void *f) override { return b->i2.Load(a, c, d, e, f); }
        HRESULT WINAPI Save(const char *a, DWORD c, D3DRMSAVEOPTIONS d) override { return b->i2.Save(a, c, d); }
        HRESULT WINAPI Scale(D3DVALUE x, D3DVALUE y, D3DVALUE z) override { return b->scale_impl(x, y, z); }
        HRESULT WINAPI Translate(D3DVALUE x, D3DVALUE y, D3DVALUE z) override { return b->translate_impl(x, y, z); }
        HRESULT WINAPI SetColorSource(DWORD s) override { return b->i2.SetColorSource(s); }
        HRESULT WINAPI TT_NOSP GetBox(D3DRMBOX_ *box) override { return b->get_box_impl(box); }
        HRESULT WINAPI GenerateNormals(D3DVALUE cr, DWORD fl) override { return b->generate_normals_impl(cr, fl); }
        DWORD WINAPI GetColorSource() override { return b->i2.GetColorSource(); }
        HRESULT WINAPI AddMesh(ID3DRMMesh *m) override { return b->i2.AddMesh(m); }
        HRESULT WINAPI AddMeshBuilder(ID3DRMMeshBuilder3 *m, DWORD) override { return m ? D3DRM_OK_ : D3DRMERR_BADVALUE_; }
        HRESULT WINAPI AddFrame(tt::IUnknown *f) override { return b->i2.AddFrame(f); }
        HRESULT WINAPI AddFace(ID3DRMFace2 *f) override { return b->i2.AddFace(f); }
        HRESULT WINAPI AddFaces(DWORD vc, D3DVECTOR_ *v, DWORD nc, D3DVECTOR_ *n, DWORD *fd, ID3DRMArray **arr) override { return b->add_faces_impl(vc, v, nc, n, fd, arr); }
        HRESULT WINAPI ReserveSpace(DWORD vc, DWORD nc, DWORD fc) override { return b->i2.ReserveSpace(vc, nc, fc); }
        HRESULT WINAPI SetColorRGB(D3DVALUE r, D3DVALUE g, D3DVALUE bl) override { return b->i2.SetColorRGB(r, g, bl); }
        HRESULT WINAPI SetColor(D3DCOLOR c) override { return b->i2.SetColor(c); }
        HRESULT WINAPI SetTexture(tt::IUnknown *t) override { return b->i2.SetTexture(t); }
        HRESULT WINAPI SetMaterial(tt::IUnknown *m) override { return b->i2.SetMaterial(m); }
        HRESULT WINAPI SetTextureTopology(BOOL wu, BOOL wv) override { return b->i2.SetTextureTopology(wu, wv); }
        HRESULT WINAPI SetQuality(D3DRMRENDERQUALITY q) override { return b->i2.SetQuality(q); }
        HRESULT WINAPI SetPerspective(BOOL p) override { return b->i2.SetPerspective(p); }
        HRESULT WINAPI SetVertex(DWORD idx, D3DVALUE x, D3DVALUE y, D3DVALUE z) override { return b->i2.SetVertex(idx, x, y, z); }
        HRESULT WINAPI SetNormal(DWORD idx, D3DVALUE x, D3DVALUE y, D3DVALUE z) override { return b->i2.SetNormal(idx, x, y, z); }
        HRESULT WINAPI SetTextureCoordinates(DWORD idx, D3DVALUE tu, D3DVALUE tv) override { return b->i2.SetTextureCoordinates(idx, tu, tv); }
        HRESULT WINAPI SetVertexColor(DWORD idx, D3DCOLOR c) override { return b->i2.SetVertexColor(idx, c); }
        HRESULT WINAPI SetVertexColorRGB(DWORD idx, D3DVALUE r, D3DVALUE g, D3DVALUE bl) override { return b->i2.SetVertexColorRGB(idx, r, g, bl); }
        HRESULT WINAPI GetFaces(ID3DRMArray **arr) override { return b->i2.GetFaces(arr); }
        HRESULT WINAPI GetGeometry(DWORD *vc, D3DVECTOR_ *v, DWORD *nc, D3DVECTOR_ *n, DWORD *fdsz, DWORD *fd) override { return b->get_geom_impl(vc, v, nc, n, fdsz, fd); }
        HRESULT WINAPI GetTextureCoordinates(DWORD idx, D3DVALUE *tu, D3DVALUE *tv) override { return b->i2.GetTextureCoordinates(idx, tu, tv); }
        int WINAPI AddVertex(D3DVALUE x, D3DVALUE y, D3DVALUE z) override { return b->i2.AddVertex(x, y, z); }
        int WINAPI AddNormal(D3DVALUE x, D3DVALUE y, D3DVALUE z) override { return b->i2.AddNormal(x, y, z); }
        HRESULT WINAPI CreateFace(ID3DRMFace2 **out) override { return b->i2.CreateFace(out); }
        D3DRMRENDERQUALITY WINAPI GetQuality() override { return b->i2.GetQuality(); }
        BOOL WINAPI GetPerspective() override { return b->i2.GetPerspective(); }
        int WINAPI GetFaceCount() override { return b->i2.GetFaceCount(); }
        int WINAPI GetVertexCount() override { return b->i2.GetVertexCount(); }
        D3DCOLOR WINAPI GetVertexColor(DWORD idx) override { return b->i2.GetVertexColor(idx); }
        HRESULT WINAPI CreateMesh(ID3DRMMesh **out) override { return b->create_mesh_impl(out); }
        HRESULT WINAPI GetFace(DWORD idx, ID3DRMFace2 **out) override { return b->i2.GetFace(idx, out); }
        HRESULT WINAPI TT_NOSP GetVertex(DWORD idx, D3DVECTOR_ *v) override
        {
            if (!v || !tt_mem_writable(v, sizeof *v)) return E_INVALIDARG;
            D3DVECTOR_ lv{};
            {
                tt::ScopedLock l(b->st_.mu);
                if (idx >= b->verts_.size()) return D3DRMERR_BADVALUE_;
                lv = b->verts_[idx];
            }
            return tt_poke_copy(v, &lv, sizeof lv) ? D3DRM_OK_ : E_INVALIDARG;
        }
        HRESULT WINAPI TT_NOSP GetNormal(DWORD idx, D3DVECTOR_ *n) override
        {
            if (!n || !tt_mem_writable(n, sizeof *n)) return E_INVALIDARG;
            D3DVECTOR_ ln{};
            {
                tt::ScopedLock l(b->st_.mu);
                if (idx >= b->norms_.size()) return D3DRMERR_BADVALUE_;
                ln = b->norms_[idx];
            }
            return tt_poke_copy(n, &ln, sizeof ln) ? D3DRM_OK_ : E_INVALIDARG;
        }
        HRESULT WINAPI DeleteVertices(DWORD first, DWORD cnt) override
        {
            tt::SysvScopedLock l(b->st_.mu);
            if ((uint64_t)first + cnt > b->verts_.size()) return D3DRMERR_BADVALUE_;
            b->verts_.erase(b->verts_.begin() + first, b->verts_.begin() + first + cnt);
            b->uvs_.erase(b->uvs_.begin() + first, b->uvs_.begin() + first + cnt);
            b->vcolors_.erase(b->vcolors_.begin() + first, b->vcolors_.begin() + first + cnt);
            return D3DRM_OK_;
        }
        HRESULT WINAPI DeleteNormals(DWORD first, DWORD cnt) override
        {
            tt::SysvScopedLock l(b->st_.mu);
            if ((uint64_t)first + cnt > b->norms_.size()) return D3DRMERR_BADVALUE_;
            b->norms_.erase(b->norms_.begin() + first, b->norms_.begin() + first + cnt);
            return D3DRM_OK_;
        }
        HRESULT WINAPI DeleteFace(ID3DRMFace2 *f) override
        {
            if (!f) return D3DRMERR_BADVALUE_;
            ComBox<ID3DRMFace2> drop;
            {
                tt::ScopedLock l(b->st_.mu);
                for (auto it = b->faces_.begin(); it != b->faces_.end(); ++it) {
                    if (*it && it->get() == f) { drop = std::move(*it); b->faces_.erase(it); break; }
                }
            }
            if (!drop) return D3DRMERR_NOTFOUND_;
            return D3DRM_OK_;
        }
        HRESULT WINAPI Empty(DWORD) override
        {
            std::vector<ComBox<ID3DRMFace2>> drop;
            std::vector<LoadedMat> drop_m;
            {
                tt::SysvScopedLock l(b->st_.mu);
                b->verts_.clear(); b->norms_.clear(); b->uvs_.clear(); b->vcolors_.clear(); b->face_data_.clear();
                b->loaded_faces_.clear();
                drop_m.swap(b->loaded_mats_);
                drop.swap(b->faces_);
            }
            drop.clear();
            for (auto &lm : drop_m) { if (lm.mat) lm.mat->Release(); if (lm.tex) lm.tex->dec(); }
            return D3DRM_OK_;
        }
        HRESULT WINAPI Optimize(DWORD) override { return D3DRM_OK_; }
        HRESULT WINAPI AddFacesIndexed(DWORD, DWORD *indices, DWORD *idx_first, DWORD *cnt) override
        {
            if (!indices || !idx_first || !cnt) return E_INVALIDARG;
            DWORD first = 0, count = 0;
            if (!tt_probe_peek_copy(&first, idx_first, sizeof first) || !tt_probe_peek_copy(&count, cnt, sizeof count))
                return E_INVALIDARG;
            if (count == 0) return D3DRM_OK_;
            size_t bytes = 0;
            if (!tt::checked_mul((size_t)count, sizeof(DWORD), &bytes) || !tt_mem_readable(indices, bytes))
                return E_INVALIDARG;
            std::vector<DWORD> raw;
            if (!tt::try_vec_grow(raw, (size_t)count)) return E_OUTOFMEMORY;
            raw.resize((size_t)count);
            if (!tt_probe_peek_copy(raw.data(), indices, bytes)) return E_INVALIDARG;
            size_t nfaces = 0;
            for (size_t pos = 0; pos < raw.size(); ) {
                DWORD n = raw[pos++];
                if (n == 0) break;
                if (n > raw.size() - pos) return D3DRMERR_BADVALUE_;
                pos += n;
                nfaces++;
            }
            if (!nfaces) return D3DRM_OK_;
            tt::SysvScopedLock l(b->st_.mu);
            size_t total = 0;
            if (!tt::checked_add(b->loaded_faces_.size(), nfaces, &total) ||
                !tt::try_vec_grow(b->loaded_faces_, total))
                return E_OUTOFMEMORY;
            size_t orig_faces = b->loaded_faces_.size();
            for (size_t pos = 0; pos < raw.size(); ) {
                DWORD n = raw[pos++];
                if (n == 0) break;
                LoadedFace lf;
                if (!tt::try_vec_grow(lf.vidx, (size_t)n)) {
                    b->loaded_faces_.resize(orig_faces);
                    return E_OUTOFMEMORY;
                }
                for (DWORD k = 0; k < n; ++k) lf.vidx.push_back(first + raw[pos++]);
                b->loaded_faces_.push_back(std::move(lf));
            }
            return D3DRM_OK_;
        }
        HRESULT WINAPI CreateSubMesh(tt::IUnknown **out) override
        {
            if (!tt_probe_out_ptr((void **)out)) return E_INVALIDARG;
            auto *sm = new (std::nothrow) D3DRMMeshBuilder();
            if (!sm) return E_OUTOFMEMORY;
            if (!d3drm_poke(out, static_cast<tt::IUnknown *>(&sm->i3))) { sm->release(); return E_INVALIDARG; }
            return D3DRM_OK_;
        }
        HRESULT WINAPI GetParentMesh(DWORD, tt::IUnknown **out) override
        {
            return tt_probe_out_ptr((void **)out) ? D3DRM_OK_ : E_INVALIDARG;
        }
        HRESULT WINAPI GetSubMeshes(DWORD *cnt, tt::IUnknown **) override
        {
            return (cnt && d3drm_poke(cnt, (DWORD)0)) ? D3DRM_OK_ : E_INVALIDARG;
        }
        HRESULT WINAPI DeleteSubMesh(tt::IUnknown *) override { return D3DRMERR_NOTFOUND_; }
        HRESULT WINAPI Enable(DWORD v) override { tt::ScopedLock l(b->st_.mu); b->enabled_ = v; return D3DRM_OK_; }
        HRESULT WINAPI GetEnable(DWORD *v) override { if (!v || !tt_mem_writable(v, 4)) return E_INVALIDARG; DWORD e; { tt::ScopedLock l(b->st_.mu); e = b->enabled_; } return d3drm_poke(v, e) ? D3DRM_OK_ : E_INVALIDARG; }
        HRESULT WINAPI AddTriangles(DWORD, DWORD format, DWORD vcount, void *data) override
        {
            if (vcount == 0) return D3DRM_OK_;
            if (!data) return E_INVALIDARG;
            size_t stride = sizeof(D3DVECTOR_);
            if (format == 1 /* D3DRMFVF_NORMAL-like */ || format == 2) stride = sizeof(D3DVECTOR_) * 2;
            if (!tt_probe_read_array(data, vcount, stride)) return E_INVALIDARG;
            TryVec<D3DVECTOR_> vs;
            if (!vs.try_resize(vcount)) return E_OUTOFMEMORY;
            for (DWORD i = 0; i < vcount; ++i) {
                if (!tt_probe_peek_copy(&vs[i], (const BYTE *)data + (size_t)i * stride, sizeof(D3DVECTOR_)))
                    return E_INVALIDARG;
            }
            size_t tri_cnt = vcount / 3u;
            std::vector<LoadedFace> staged_faces;
            if (tri_cnt) {
                if (!tt::try_vec_grow(staged_faces, tri_cnt)) return E_OUTOFMEMORY;
                for (size_t i = 0; i + 2 < (size_t)vcount; i += 3) {
                    LoadedFace lf;
                    if (!tt::try_vec_grow(lf.vidx, 3)) return E_OUTOFMEMORY;
                    lf.vidx.push_back((DWORD)i);
                    lf.vidx.push_back((DWORD)(i + 1));
                    lf.vidx.push_back((DWORD)(i + 2));
                    staged_faces.push_back(std::move(lf));
                }
            }
            tt::SysvScopedLock l(b->st_.mu);
            size_t base_sz = b->verts_.size(), total = 0, new_faces = 0;
            if (!tt::checked_add(base_sz, (size_t)vcount, &total) || total > UINT32_MAX ||
                !tt::checked_add(b->loaded_faces_.size(), tri_cnt, &new_faces) ||
                !b->verts_.try_reserve(total) ||
                !b->uvs_.try_reserve(total) ||
                !b->vcolors_.try_reserve(total) ||
                !tt::try_vec_grow(b->loaded_faces_, new_faces))
                return E_OUTOFMEMORY;
            DWORD base = (DWORD)base_sz;
            b->verts_.try_append(vs.data(), vcount);
            b->uvs_.try_resize(total, { 0.0f, 0.0f });
            b->vcolors_.try_resize(total, b->color_);
            for (auto &lf : staged_faces) {
                for (DWORD &idx : lf.vidx) idx += base;
                b->loaded_faces_.push_back(std::move(lf));
            }
            return D3DRM_OK_;
        }
        HRESULT WINAPI SetVertices(DWORD start, DWORD cnt, D3DVECTOR_ *v) override
        {
            size_t need = 0;
            if ((uint64_t)start + cnt > UINT32_MAX || !tt::checked_add((size_t)start, (size_t)cnt, &need))
                return E_OUTOFMEMORY;
            if (cnt && !tt_probe_read_array(v, cnt, sizeof(D3DVECTOR_))) return E_INVALIDARG;
            TryVec<D3DVECTOR_> snap;
            if (cnt) {
                if (!snap.try_resize(cnt)) return E_OUTOFMEMORY;
                if (!tt_peek_copy(snap.data(), v, (size_t)cnt * sizeof(D3DVECTOR_))) return E_INVALIDARG;
            }
            for (;;) {
                {
                    tt::SysvScopedLock l(b->st_.mu);
                    if (need <= b->verts_.capacity() && need <= b->uvs_.capacity() && need <= b->vcolors_.capacity()) {
                        if (need > b->verts_.size()) {
                            b->verts_.try_resize(need);
                            b->uvs_.try_resize(need, { 0.0f, 0.0f });
                            b->vcolors_.try_resize(need, b->color_);
                        }
                        if (cnt) memcpy(b->verts_.data() + start, snap.data(), (size_t)cnt * sizeof(D3DVECTOR_));
                        return D3DRM_OK_;
                    }
                }
                TryVec<D3DVECTOR_> nv;
                TryVec<UvPair> nuv;
                TryVec<D3DCOLOR> ncol;
                if (!nv.try_reserve(need) || !nuv.try_reserve(need) || !ncol.try_reserve(need)) return E_OUTOFMEMORY;
                {
                    tt::SysvScopedLock l(b->st_.mu);
                    if (b->verts_.size() > nv.capacity()) continue;
                    if (need > b->verts_.capacity()) { nv.try_copy_from(b->verts_); b->verts_.swap(nv); }
                    if (need > b->uvs_.capacity()) { nuv.try_copy_from(b->uvs_); b->uvs_.swap(nuv); }
                    if (need > b->vcolors_.capacity()) { ncol.try_copy_from(b->vcolors_); b->vcolors_.swap(ncol); }
                    if (need > b->verts_.size()) {
                        b->verts_.try_resize(need);
                        b->uvs_.try_resize(need, { 0.0f, 0.0f });
                        b->vcolors_.try_resize(need, b->color_);
                    }
                    if (cnt) memcpy(b->verts_.data() + start, snap.data(), (size_t)cnt * sizeof(D3DVECTOR_));
                    return D3DRM_OK_;
                }
            }
        }
        HRESULT WINAPI GetVertices(DWORD start, DWORD *cnt, D3DVECTOR_ *v) override
        {
            DWORD want = 0;
            if (!cnt || !tt_mem_writable(cnt, 4) || !tt_peek_copy(&want, cnt, sizeof(want))) return E_INVALIDARG;
            DWORD avail = 0, n = 0;
            TryVec<D3DVECTOR_> snap;
            bool oom = false;
            {
                tt::SysvScopedLock l(b->st_.mu);
                if (start > b->verts_.size()) return D3DRMERR_BADVALUE_;
                avail = (DWORD)(b->verts_.size() - start);
                if (v) {
                    n = std::min(avail, want);
                    if (n && !snap.try_assign(b->verts_.data() + start, n)) oom = true;
                }
            }
            if (oom) return E_OUTOFMEMORY;
            if (v) {
                if (n && (!tt_probe_write_array(v, n, sizeof(D3DVECTOR_)) || !tt_poke_copy(v, snap.data(), (size_t)n * sizeof(D3DVECTOR_))))
                    return E_INVALIDARG;
                if (!tt_poke_copy(cnt, &n, sizeof(n))) return E_INVALIDARG;
            } else {
                if (!tt_poke_copy(cnt, &avail, sizeof(avail))) return E_INVALIDARG;
            }
            return D3DRM_OK_;
        }
        HRESULT WINAPI SetNormals(DWORD start, DWORD cnt, D3DVECTOR_ *n) override
        {
            size_t need = 0;
            if ((uint64_t)start + cnt > UINT32_MAX || !tt::checked_add((size_t)start, (size_t)cnt, &need))
                return E_OUTOFMEMORY;
            if (cnt && !tt_probe_read_array(n, cnt, sizeof(D3DVECTOR_))) return E_INVALIDARG;
            TryVec<D3DVECTOR_> snap;
            if (cnt) {
                if (!snap.try_resize(cnt)) return E_OUTOFMEMORY;
                if (!tt_peek_copy(snap.data(), n, (size_t)cnt * sizeof(D3DVECTOR_))) return E_INVALIDARG;
            }
            for (;;) {
                {
                    tt::SysvScopedLock l(b->st_.mu);
                    if (need <= b->norms_.capacity()) {
                        if (need > b->norms_.size()) b->norms_.try_resize(need);
                        if (cnt) memcpy(b->norms_.data() + start, snap.data(), (size_t)cnt * sizeof(D3DVECTOR_));
                        return D3DRM_OK_;
                    }
                }
                TryVec<D3DVECTOR_> nn;
                if (!nn.try_reserve(need)) return E_OUTOFMEMORY;
                {
                    tt::SysvScopedLock l(b->st_.mu);
                    if (b->norms_.size() > nn.capacity()) continue;
                    if (need > b->norms_.capacity()) { nn.try_copy_from(b->norms_); b->norms_.swap(nn); }
                    if (need > b->norms_.size()) b->norms_.try_resize(need);
                    if (cnt) memcpy(b->norms_.data() + start, snap.data(), (size_t)cnt * sizeof(D3DVECTOR_));
                    return D3DRM_OK_;
                }
            }
        }
        HRESULT WINAPI GetNormals(DWORD start, DWORD *cnt, D3DVECTOR_ *n) override
        {
            DWORD want = 0;
            if (!cnt || !tt_mem_writable(cnt, 4) || !tt_peek_copy(&want, cnt, sizeof(want))) return E_INVALIDARG;
            DWORD avail = 0, k = 0;
            TryVec<D3DVECTOR_> snap;
            bool oom = false;
            {
                tt::SysvScopedLock l(b->st_.mu);
                if (start > b->norms_.size()) return D3DRMERR_BADVALUE_;
                avail = (DWORD)(b->norms_.size() - start);
                if (n) {
                    k = std::min(avail, want);
                    if (k && !snap.try_assign(b->norms_.data() + start, k)) oom = true;
                }
            }
            if (oom) return E_OUTOFMEMORY;
            if (n) {
                if (k && (!tt_probe_write_array(n, k, sizeof(D3DVECTOR_)) || !tt_poke_copy(n, snap.data(), (size_t)k * sizeof(D3DVECTOR_))))
                    return E_INVALIDARG;
                if (!tt_poke_copy(cnt, &k, sizeof(k))) return E_INVALIDARG;
            } else {
                if (!tt_poke_copy(cnt, &avail, sizeof(avail))) return E_INVALIDARG;
            }
            return D3DRM_OK_;
        }
        int WINAPI GetNormalCount() override { tt::ScopedLock l(b->st_.mu); return (int)b->norms_.size(); }
    } i3;

    D3DRMMeshBuilder() { i2.b = this; i3.b = this; track_builder(this); }
};

static std::vector<D3DRMMeshBuilder *> g_live_builders;
void D3DRMMeshBuilder::track_builder(D3DRMMeshBuilder *b)
{
    tt::SysvScopedLock l(g_d3drm_lock);
    if (tt::try_vec_grow(g_live_builders, g_live_builders.size() + 1))
        g_live_builders.push_back(b);
}
void D3DRMMeshBuilder::untrack_builder(D3DRMMeshBuilder *b)
{
    g_live_builders.erase(std::remove(g_live_builders.begin(), g_live_builders.end(), b), g_live_builders.end());
}
D3DRMMeshBuilder *D3DRMMeshBuilder::from_unknown(tt::IUnknown *u)
{
    if (!u) return nullptr;
    tt::SysvScopedLock l(g_d3drm_lock);
    for (auto *b : g_live_builders) {
        if (((void *)u == (void *)&b->i2 || (void *)u == (void *)&b->i3) && b->st_.try_addref())
            return b;
    }
    return nullptr;
}

/* ------------------------------------------------------------------ Frame */

struct ID3DRMFrame2 : ID3DRMObject {
    virtual HRESULT WINAPI AddChild(tt::IUnknown *) = 0;
    virtual HRESULT WINAPI AddLight(ID3DRMLight *) = 0;
    virtual HRESULT WINAPI AddMoveCallback(D3DRMFRAMEMOVECALLBACK_, void *) = 0;
    virtual HRESULT WINAPI AddTransform(DWORD, D3DRMMATRIX4D_) = 0;
    virtual HRESULT WINAPI AddTranslation(DWORD, D3DVALUE, D3DVALUE, D3DVALUE) = 0;
    virtual HRESULT WINAPI AddScale(DWORD, D3DVALUE, D3DVALUE, D3DVALUE) = 0;
    virtual HRESULT WINAPI AddRotation(DWORD, D3DVALUE, D3DVALUE, D3DVALUE, D3DVALUE) = 0;
    virtual HRESULT WINAPI AddVisual(tt::IUnknown *) = 0;
    virtual HRESULT WINAPI GetChildren(ID3DRMArray **) = 0;
    virtual D3DCOLOR WINAPI GetColor() = 0;
    virtual HRESULT WINAPI GetLights(ID3DRMArray **) = 0;
    virtual DWORD WINAPI GetMaterialMode() = 0;
    virtual HRESULT WINAPI GetParent(tt::IUnknown **) = 0;
    virtual HRESULT WINAPI GetPosition(tt::IUnknown *, D3DVECTOR_ *) = 0;
    virtual HRESULT WINAPI GetRotation(tt::IUnknown *, D3DVECTOR_ *, D3DVALUE *) = 0;
    virtual HRESULT WINAPI GetScene(tt::IUnknown **) = 0;
    virtual DWORD WINAPI GetSortMode() = 0;
    virtual HRESULT WINAPI GetTexture(tt::IUnknown **) = 0;
    virtual HRESULT WINAPI GetTransform(D3DRMMATRIX4D_) = 0;
    virtual HRESULT WINAPI GetVelocity(tt::IUnknown *, D3DVECTOR_ *, BOOL) = 0;
    virtual HRESULT WINAPI GetOrientation(tt::IUnknown *, D3DVECTOR_ *, D3DVECTOR_ *) = 0;
    virtual HRESULT WINAPI GetVisuals(ID3DRMArray **) = 0;
    virtual HRESULT WINAPI GetTextureTopology(BOOL *, BOOL *) = 0;
    virtual HRESULT WINAPI InverseTransform(D3DVECTOR_ *, D3DVECTOR_ *) = 0;
    virtual HRESULT WINAPI Load(void *, void *, D3DRMLOADOPTIONS, void *, void *) = 0;
    virtual HRESULT WINAPI LookAt(tt::IUnknown *, tt::IUnknown *, DWORD) = 0;
    virtual HRESULT WINAPI Move(D3DVALUE) = 0;
    virtual HRESULT WINAPI DeleteChild(tt::IUnknown *) = 0;
    virtual HRESULT WINAPI DeleteLight(ID3DRMLight *) = 0;
    virtual HRESULT WINAPI DeleteMoveCallback(D3DRMFRAMEMOVECALLBACK_, void *) = 0;
    virtual HRESULT WINAPI DeleteVisual(tt::IUnknown *) = 0;
    virtual D3DCOLOR WINAPI GetSceneBackground() = 0;
    virtual HRESULT WINAPI GetSceneBackgroundDepth(tt::IUnknown **) = 0;
    virtual D3DCOLOR WINAPI GetSceneFogColor() = 0;
    virtual BOOL WINAPI GetSceneFogEnable() = 0;
    virtual DWORD WINAPI GetSceneFogMode() = 0;
    virtual HRESULT WINAPI GetSceneFogParams(D3DVALUE *, D3DVALUE *, D3DVALUE *) = 0;
    virtual HRESULT WINAPI SetSceneBackground(D3DCOLOR) = 0;
    virtual HRESULT WINAPI SetSceneBackgroundRGB(D3DVALUE, D3DVALUE, D3DVALUE) = 0;
    virtual HRESULT WINAPI SetSceneBackgroundDepth(tt::IUnknown *) = 0;
    virtual HRESULT WINAPI SetSceneBackgroundImage(tt::IUnknown *) = 0;
    virtual HRESULT WINAPI SetSceneFogEnable(BOOL) = 0;
    virtual HRESULT WINAPI SetSceneFogColor(D3DCOLOR) = 0;
    virtual HRESULT WINAPI SetSceneFogMode(DWORD) = 0;
    virtual HRESULT WINAPI SetSceneFogParams(D3DVALUE, D3DVALUE, D3DVALUE) = 0;
    virtual HRESULT WINAPI SetColor(D3DCOLOR) = 0;
    virtual HRESULT WINAPI SetColorRGB(D3DVALUE, D3DVALUE, D3DVALUE) = 0;
    virtual DWORD WINAPI GetZbufferMode() = 0;
    virtual HRESULT WINAPI SetMaterialMode(DWORD) = 0;
    virtual HRESULT WINAPI SetOrientation(tt::IUnknown *, D3DVALUE, D3DVALUE, D3DVALUE, D3DVALUE, D3DVALUE, D3DVALUE) = 0;
    virtual HRESULT WINAPI SetPosition(tt::IUnknown *, D3DVALUE, D3DVALUE, D3DVALUE) = 0;
    virtual HRESULT WINAPI SetRotation(tt::IUnknown *, D3DVALUE, D3DVALUE, D3DVALUE, D3DVALUE) = 0;
    virtual HRESULT WINAPI SetSortMode(DWORD) = 0;
    virtual HRESULT WINAPI SetTexture(tt::IUnknown *) = 0;
    virtual HRESULT WINAPI SetTextureTopology(BOOL, BOOL) = 0;
    virtual HRESULT WINAPI SetVelocity(tt::IUnknown *, D3DVALUE, D3DVALUE, D3DVALUE, BOOL) = 0;
    virtual HRESULT WINAPI SetZbufferMode(DWORD) = 0;
    virtual HRESULT WINAPI Transform(D3DVECTOR_ *, D3DVECTOR_ *) = 0;
    virtual HRESULT WINAPI AddMoveCallback2(D3DRMFRAMEMOVECALLBACK_, void *, DWORD) = 0;
    virtual HRESULT WINAPI GetBox(D3DRMBOX_ *) = 0;
    virtual BOOL WINAPI GetBoxEnable() = 0;
    virtual HRESULT WINAPI GetAxes(D3DVECTOR_ *, D3DVECTOR_ *) = 0;
    virtual HRESULT WINAPI GetMaterial(tt::IUnknown **) = 0;
    virtual BOOL WINAPI GetInheritAxes() = 0;
    virtual HRESULT WINAPI GetHierarchyBox(D3DRMBOX_ *) = 0;
    virtual HRESULT WINAPI SetBox(D3DRMBOX_ *) = 0;
    virtual HRESULT WINAPI SetBoxEnable(BOOL) = 0;
    virtual HRESULT WINAPI SetAxes(D3DVALUE, D3DVALUE, D3DVALUE, D3DVALUE, D3DVALUE, D3DVALUE) = 0;
    virtual HRESULT WINAPI SetInheritAxes(BOOL) = 0;
    virtual HRESULT WINAPI SetMaterial(tt::IUnknown *) = 0;
    virtual HRESULT WINAPI SetQuaternion(tt::IUnknown *, D3DRMQUATERNION_ *) = 0;
    virtual HRESULT WINAPI RayPick(tt::IUnknown *, D3DRMRAY_ *, DWORD, ID3DRMPickedArray **) = 0;
    virtual HRESULT WINAPI Save(const char *, DWORD, D3DRMSAVEOPTIONS) = 0;
};

struct ID3DRMFrame3 : ID3DRMObject {
    virtual HRESULT WINAPI AddChild(tt::IUnknown *) = 0;
    virtual HRESULT WINAPI AddLight(ID3DRMLight *) = 0;
    virtual HRESULT WINAPI AddMoveCallback(D3DRMFRAMEMOVECALLBACK_, void *, DWORD) = 0;
    virtual HRESULT WINAPI AddTransform(DWORD, D3DRMMATRIX4D_) = 0;
    virtual HRESULT WINAPI AddTranslation(DWORD, D3DVALUE, D3DVALUE, D3DVALUE) = 0;
    virtual HRESULT WINAPI AddScale(DWORD, D3DVALUE, D3DVALUE, D3DVALUE) = 0;
    virtual HRESULT WINAPI AddRotation(DWORD, D3DVALUE, D3DVALUE, D3DVALUE, D3DVALUE) = 0;
    virtual HRESULT WINAPI AddVisual(tt::IUnknown *) = 0;
    virtual HRESULT WINAPI GetChildren(ID3DRMArray **) = 0;
    virtual D3DCOLOR WINAPI GetColor() = 0;
    virtual HRESULT WINAPI GetLights(ID3DRMArray **) = 0;
    virtual DWORD WINAPI GetMaterialMode() = 0;
    virtual HRESULT WINAPI GetParent(tt::IUnknown **) = 0;
    virtual HRESULT WINAPI GetPosition(tt::IUnknown *, D3DVECTOR_ *) = 0;
    virtual HRESULT WINAPI GetRotation(tt::IUnknown *, D3DVECTOR_ *, D3DVALUE *) = 0;
    virtual HRESULT WINAPI GetScene(tt::IUnknown **) = 0;
    virtual DWORD WINAPI GetSortMode() = 0;
    virtual HRESULT WINAPI GetTexture(tt::IUnknown **) = 0;
    virtual HRESULT WINAPI GetTransform(tt::IUnknown *, D3DRMMATRIX4D_) = 0;
    virtual HRESULT WINAPI GetVelocity(tt::IUnknown *, D3DVECTOR_ *, BOOL) = 0;
    virtual HRESULT WINAPI GetOrientation(tt::IUnknown *, D3DVECTOR_ *, D3DVECTOR_ *) = 0;
    virtual HRESULT WINAPI GetVisuals(DWORD *, tt::IUnknown **) = 0;
    virtual HRESULT WINAPI InverseTransform(D3DVECTOR_ *, D3DVECTOR_ *) = 0;
    virtual HRESULT WINAPI Load(void *, void *, D3DRMLOADOPTIONS, void *, void *) = 0;
    virtual HRESULT WINAPI LookAt(tt::IUnknown *, tt::IUnknown *, DWORD) = 0;
    virtual HRESULT WINAPI Move(D3DVALUE) = 0;
    virtual HRESULT WINAPI DeleteChild(tt::IUnknown *) = 0;
    virtual HRESULT WINAPI DeleteLight(ID3DRMLight *) = 0;
    virtual HRESULT WINAPI DeleteMoveCallback(D3DRMFRAMEMOVECALLBACK_, void *) = 0;
    virtual HRESULT WINAPI DeleteVisual(tt::IUnknown *) = 0;
    virtual D3DCOLOR WINAPI GetSceneBackground() = 0;
    virtual HRESULT WINAPI GetSceneBackgroundDepth(tt::IUnknown **) = 0;
    virtual D3DCOLOR WINAPI GetSceneFogColor() = 0;
    virtual BOOL WINAPI GetSceneFogEnable() = 0;
    virtual DWORD WINAPI GetSceneFogMode() = 0;
    virtual HRESULT WINAPI GetSceneFogParams(D3DVALUE *, D3DVALUE *, D3DVALUE *) = 0;
    virtual HRESULT WINAPI SetSceneBackground(D3DCOLOR) = 0;
    virtual HRESULT WINAPI SetSceneBackgroundRGB(D3DVALUE, D3DVALUE, D3DVALUE) = 0;
    virtual HRESULT WINAPI SetSceneBackgroundDepth(tt::IUnknown *) = 0;
    virtual HRESULT WINAPI SetSceneBackgroundImage(tt::IUnknown *) = 0;
    virtual HRESULT WINAPI SetSceneFogEnable(BOOL) = 0;
    virtual HRESULT WINAPI SetSceneFogColor(D3DCOLOR) = 0;
    virtual HRESULT WINAPI SetSceneFogMode(DWORD) = 0;
    virtual HRESULT WINAPI SetSceneFogParams(D3DVALUE, D3DVALUE, D3DVALUE) = 0;
    virtual HRESULT WINAPI SetColor(D3DCOLOR) = 0;
    virtual HRESULT WINAPI SetColorRGB(D3DVALUE, D3DVALUE, D3DVALUE) = 0;
    virtual DWORD WINAPI GetZbufferMode() = 0;
    virtual HRESULT WINAPI SetMaterialMode(DWORD) = 0;
    virtual HRESULT WINAPI SetOrientation(tt::IUnknown *, D3DVALUE, D3DVALUE, D3DVALUE, D3DVALUE, D3DVALUE, D3DVALUE) = 0;
    virtual HRESULT WINAPI SetPosition(tt::IUnknown *, D3DVALUE, D3DVALUE, D3DVALUE) = 0;
    virtual HRESULT WINAPI SetRotation(tt::IUnknown *, D3DVALUE, D3DVALUE, D3DVALUE, D3DVALUE) = 0;
    virtual HRESULT WINAPI SetSortMode(DWORD) = 0;
    virtual HRESULT WINAPI SetTexture(tt::IUnknown *) = 0;
    virtual HRESULT WINAPI SetVelocity(tt::IUnknown *, D3DVALUE, D3DVALUE, D3DVALUE, BOOL) = 0;
    virtual HRESULT WINAPI SetZbufferMode(DWORD) = 0;
    virtual HRESULT WINAPI Transform(D3DVECTOR_ *, D3DVECTOR_ *) = 0;
    virtual HRESULT WINAPI GetBox(D3DRMBOX_ *) = 0;
    virtual BOOL WINAPI GetBoxEnable() = 0;
    virtual HRESULT WINAPI GetAxes(D3DVECTOR_ *, D3DVECTOR_ *) = 0;
    virtual HRESULT WINAPI GetMaterial(tt::IUnknown **) = 0;
    virtual BOOL WINAPI GetInheritAxes() = 0;
    virtual HRESULT WINAPI GetHierarchyBox(D3DRMBOX_ *) = 0;
    virtual HRESULT WINAPI SetBox(D3DRMBOX_ *) = 0;
    virtual HRESULT WINAPI SetBoxEnable(BOOL) = 0;
    virtual HRESULT WINAPI SetAxes(D3DVALUE, D3DVALUE, D3DVALUE, D3DVALUE, D3DVALUE, D3DVALUE) = 0;
    virtual HRESULT WINAPI SetInheritAxes(BOOL) = 0;
    virtual HRESULT WINAPI SetMaterial(tt::IUnknown *) = 0;
    virtual HRESULT WINAPI SetQuaternion(tt::IUnknown *, D3DRMQUATERNION_ *) = 0;
    virtual HRESULT WINAPI RayPick(tt::IUnknown *, D3DRMRAY_ *, DWORD, ID3DRMPickedArray **) = 0;
    virtual HRESULT WINAPI Save(const char *, DWORD, D3DRMSAVEOPTIONS) = 0;
    virtual HRESULT WINAPI TransformVectors(tt::IUnknown *, DWORD, D3DVECTOR_ *, D3DVECTOR_ *) = 0;
    virtual HRESULT WINAPI InverseTransformVectors(tt::IUnknown *, DWORD, D3DVECTOR_ *, D3DVECTOR_ *) = 0;
    virtual HRESULT WINAPI SetTraversalOptions(DWORD) = 0;
    virtual HRESULT WINAPI GetTraversalOptions(DWORD *) = 0;
    virtual HRESULT WINAPI SetSceneFogMethod(DWORD) = 0;
    virtual HRESULT WINAPI GetSceneFogMethod(DWORD *) = 0;
    virtual HRESULT WINAPI SetMaterialOverride(D3DRMMATERIALOVERRIDE_ *) = 0;
    virtual HRESULT WINAPI GetMaterialOverride(D3DRMMATERIALOVERRIDE_ *) = 0;
};

struct MoveCb { D3DRMFRAMEMOVECALLBACK_ cb; void *ctx; DWORD flags; bool v3; };

class D3DRMFrame final {
public:
    ObjState st_{"Frame"};
    D3DRMFrame *parent_ = nullptr;
    std::vector<D3DRMFrame *> children_;
    std::vector<ComBox<tt::IUnknown>> visuals_;
    std::vector<ComBox<ID3DRMLight>> lights_;
    std::vector<MoveCb> move_cbs_;
    D3DRMMATRIX4D_ xform_;
    D3DCOLOR color_ = 0xffffffffu, bg_color_ = 0xff000000u, fog_color_ = 0xffffffffu;
    BOOL fog_enable_ = FALSE;
    DWORD fog_mode_ = 0, fog_method_ = 1;
    D3DVALUE fog_start_ = 0.0f, fog_end_ = 1.0f, fog_density_ = 1.0f;
    DWORD mat_mode_ = 0, sort_mode_ = 0, zbuf_mode_ = 0, traversal_opts_ = 3 /* RENDER | PICK */;
    BOOL wrap_u_ = FALSE, wrap_v_ = FALSE, box_enable_ = FALSE, box_set_ = FALSE, inherit_axes_ = TRUE;
    D3DRMBOX_ box_ = {};
    D3DVECTOR_ vel_ = { 0, 0, 0 }, rot_axis_ = { 0, 0, 1 }, axis_dir_ = { 0, 0, 1 }, axis_up_ = { 0, 1, 0 };
    D3DVALUE rot_theta_ = 0.0f;
    ComBox<tt::IUnknown> tex_, mat_, bg_depth_, bg_img_, mat_override_tex_;
    D3DRMMATERIALOVERRIDE_ mat_override_ = {};

    static D3DRMFrame *from_unknown_locked(tt::IUnknown *u);
    static D3DRMFrame *from_unknown(tt::IUnknown *u);
    static void track_frame(D3DRMFrame *f);
    static void untrack_frame(D3DRMFrame *f);

    D3DRMFrame() { mat_identity(xform_); i2.f = this; i3.f = this; track_frame(this); }
    ~D3DRMFrame() = default;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<D3DRMFrame *>(p);
        if (!self || tt_unwind_ending) return;
        {
            tt::SysvScopedLock l(g_d3drm_lock);
            untrack_frame(self);
            for (auto *c : self->children_) if (c) c->parent_ = nullptr;
        }
        if (self->st_.has_destroy_cbs() || !self->children_.empty() || !self->visuals_.empty() ||
            !self->lights_.empty() || self->tex_ || self->mat_ || self->bg_depth_ || self->bg_img_ ||
            self->mat_override_tex_) {
            tt::UnwindUndo retry(self, destroy);
            self->st_.drain_destroy_cbs(&self->i2);
            while (!self->children_.empty()) {
                D3DRMFrame *c = self->children_.back();
                self->children_.pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (c) c->release();
            }
            drain_combox_vec(self->visuals_);
            drain_combox_vec(self->lights_);
            drain_combox(self->tex_);
            drain_combox(self->mat_);
            drain_combox(self->bg_depth_);
            drain_combox(self->bg_img_);
            drain_combox(self->mat_override_tex_);
            retry.end();
        }
        delete self;
    }
    ULONG AddRef() { return addref(); }
    ULONG Release() { return release(); }
    ULONG addref() { return (ULONG)st_.ref.fetch_add(1, std::memory_order_relaxed) + 1; }
    ULONG release()
    {
        LONG r = st_.ref.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (r == 0) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }
    HRESULT qi(const GUID &iid, void **out)
    {
        if (!tt_com_qi_publish(out, nullptr)) return E_POINTER;
        GUID g{};
        if (!tt_probe_read_guid(tt_refiid_ptr(iid), &g)) return E_INVALIDARG;
        if (tt_guid_eq(g, IID_IUnknown_) || tt_guid_eq(g, IID_IDirect3DRMObject_) ||
            tt_guid_eq(g, IID_IDirect3DRMVisual_) || tt_guid_eq(g, IID_IDirect3DRMFrame_) ||
            tt_guid_eq(g, IID_IDirect3DRMFrame2_)) {
            addref(); return tt_com_qi_publish_ref(out, &i2, &i2);
        }
        if (tt_guid_eq(g, IID_IDirect3DRMFrame3_)) { addref(); return tt_com_qi_publish_ref(out, &i3, &i3); }
        return CLASS_E_CLASSNOTAVAILABLE_;
    }
    HRESULT add_child(tt::IUnknown *child_u)
    {
        if (!child_u) return D3DRMERR_BADOBJECT_;
        tt::SysvScopedLock l(g_d3drm_lock);
        if (st_.ref.load(std::memory_order_acquire) <= 0) return D3DRMERR_BADVALUE_;
        D3DRMFrame *c = from_unknown_locked(child_u);
        if (!c || c == this) return D3DRMERR_BADVALUE_;
        if (c->parent_ == this) return D3DRM_OK_;
        /* Prevent cycles in the scene graph (this being a descendant of c). */
        for (D3DRMFrame *p = parent_; p; p = p->parent_)
            if (p == c) return D3DRMERR_BADVALUE_;
        if (!tt::try_vec_grow(children_, children_.size() + 1)) return E_OUTOFMEMORY;
        if (c->parent_) {
            auto &v = c->parent_->children_;
            v.erase(std::remove(v.begin(), v.end(), c), v.end());
            /* Transfer the old parent's ref directly to this parent (no refcount drop under lock). */
        } else {
            if (!c->st_.try_addref()) return D3DRMERR_BADVALUE_;
        }
        c->parent_ = this;
        children_.push_back(c);
        return D3DRM_OK_;
    }
    HRESULT del_child(tt::IUnknown *child_u)
    {
        if (!child_u) return D3DRMERR_BADOBJECT_;
        D3DRMFrame *c = nullptr;
        {
            tt::SysvScopedLock l(g_d3drm_lock);
            D3DRMFrame *cand = from_unknown_locked(child_u);
            if (!cand) return D3DRMERR_BADVALUE_;
            auto it = std::find(children_.begin(), children_.end(), cand);
            if (it != children_.end()) {
                children_.erase(it);
                cand->parent_ = nullptr;
                c = cand;
            }
        }
        if (!c) return D3DRMERR_NOTFOUND_;
        c->release();
        return D3DRM_OK_;
    }
    HRESULT add_light(ID3DRMLight *lt)
    {
        if (!lt) return D3DRMERR_BADOBJECT_;
        tt::SelfPin self_pin(this);
        ComBox<ID3DRMLight> box = retain_com(lt);
        if (!box) return E_OUTOFMEMORY;
        tt::SysvScopedLock l(st_.mu);
        bool exists = false;
        for (auto &e : lights_) if (e && e.get() == lt) { exists = true; break; }
        if (!exists) {
            if (!tt::try_vec_grow(lights_, lights_.size() + 1)) return E_OUTOFMEMORY;
            lights_.push_back(std::move(box));
        }
        return D3DRM_OK_;
    }
    HRESULT del_light(ID3DRMLight *lt)
    {
        if (!lt) return D3DRMERR_BADOBJECT_;
        ComBox<ID3DRMLight> drop;
        {
            tt::ScopedLock l(st_.mu);
            for (auto it = lights_.begin(); it != lights_.end(); ++it) {
                if (*it && it->get() == lt) { drop = std::move(*it); lights_.erase(it); break; }
            }
        }
        if (!drop) return D3DRMERR_NOTFOUND_;
        return D3DRM_OK_;
    }
    HRESULT add_visual(tt::IUnknown *vis)
    {
        if (!vis) return D3DRMERR_BADOBJECT_;
        tt::SelfPin self_pin(this);
        ComBox<tt::IUnknown> box = retain_com(vis);
        if (!box) return E_OUTOFMEMORY;
        tt::SysvScopedLock l(st_.mu);
        bool exists = false;
        for (auto &e : visuals_) if (e && e.get() == vis) { exists = true; break; }
        if (!exists) {
            if (!tt::try_vec_grow(visuals_, visuals_.size() + 1)) return E_OUTOFMEMORY;
            visuals_.push_back(std::move(box));
        }
        return D3DRM_OK_;
    }
    HRESULT del_visual(tt::IUnknown *vis)
    {
        if (!vis) return D3DRMERR_BADOBJECT_;
        ComBox<tt::IUnknown> drop;
        {
            tt::ScopedLock l(st_.mu);
            for (auto it = visuals_.begin(); it != visuals_.end(); ++it) {
                if (*it && it->get() == vis) { drop = std::move(*it); visuals_.erase(it); break; }
            }
        }
        if (!drop) return D3DRMERR_NOTFOUND_;
        return D3DRM_OK_;
    }
    HRESULT add_xform(DWORD combine, const D3DRMMATRIX4D_ m)
    {
        D3DRMMATRIX4D_ tmp;
        if (!m || combine > 2 || !tt_peek_copy(tmp, m, sizeof tmp)) return D3DRMERR_BADVALUE_;
        tt::SysvScopedLock l(st_.mu);
        mat_combine(xform_, combine, tmp);
        return D3DRM_OK_;
    }
    HRESULT add_translation(DWORD combine, D3DVALUE x, D3DVALUE y, D3DVALUE z)
    {
        if (combine > 2) return D3DRMERR_BADVALUE_;
        D3DRMMATRIX4D_ m; mat_identity(m);
        m[3][0] = x; m[3][1] = y; m[3][2] = z;
        tt::SysvScopedLock l(st_.mu); mat_combine(xform_, combine, m); return D3DRM_OK_;
    }
    HRESULT add_scale(DWORD combine, D3DVALUE sx, D3DVALUE sy, D3DVALUE sz)
    {
        if (combine > 2) return D3DRMERR_BADVALUE_;
        D3DRMMATRIX4D_ m; mat_identity(m);
        m[0][0] = sx; m[1][1] = sy; m[2][2] = sz;
        tt::SysvScopedLock l(st_.mu); mat_combine(xform_, combine, m); return D3DRM_OK_;
    }
    HRESULT add_rotation(DWORD combine, D3DVALUE ax, D3DVALUE ay, D3DVALUE az, D3DVALUE theta)
    {
        if (combine > 2) return D3DRMERR_BADVALUE_;
        float len = sqrtf(ax * ax + ay * ay + az * az);
        if (len > 0.0f) { ax /= len; ay /= len; az /= len; }
        else { ax = 1.0f; ay = 0.0f; az = 0.0f; }
        float s = sinf(theta * 0.5f), w = cosf(theta * 0.5f);
        float x = ax * s, y = ay * s, z = az * s;
        D3DRMMATRIX4D_ m; mat_identity(m);
        m[0][0] = 1.0f - 2.0f * (y * y + z * z); m[0][1] = 2.0f * (x * y - z * w); m[0][2] = 2.0f * (x * z + y * w);
        m[1][0] = 2.0f * (x * y + z * w); m[1][1] = 1.0f - 2.0f * (x * x + z * z); m[1][2] = 2.0f * (y * z - x * w);
        m[2][0] = 2.0f * (x * z - y * w); m[2][1] = 2.0f * (y * z + x * w); m[2][2] = 1.0f - 2.0f * (x * x + y * y);
        tt::SysvScopedLock l(st_.mu); mat_combine(xform_, combine, m); return D3DRM_OK_;
    }
    HRESULT get_children(ID3DRMArray **out)
    {
        if (!tt_probe_out_ptr((void **)out)) return E_INVALIDARG;
        std::vector<tt::IUnknown *> items;
        {
            tt::SysvScopedLock l(g_d3drm_lock);
            if (!tt::try_vec_grow(items, children_.size())) return E_OUTOFMEMORY;
            for (auto *c : children_) {
                if (c->st_.try_addref()) items.push_back(&c->i2);
            }
        }
        auto *a = new (std::nothrow) D3DRMArray(IID_IDirect3DRMFrameArray_, std::move(items));
        if (!a) { for (auto *p : items) p->Release(); return E_OUTOFMEMORY; }
        if (!d3drm_poke(out, static_cast<ID3DRMArray *>(a))) { a->Release(); return E_INVALIDARG; }
        return D3DRM_OK_;
    }
    HRESULT get_lights(ID3DRMArray **out)
    {
        if (!tt_probe_out_ptr((void **)out)) return E_INVALIDARG;
        HeapVecPin<ComBox<ID3DRMLight>> snap;
        if (!snap) return E_OUTOFMEMORY;
        {
            tt::SysvScopedLock l(st_.mu);
            if (!tt::try_vec_grow(snap.vec(), lights_.size())) return E_OUTOFMEMORY;
            snap.vec().assign(lights_.begin(), lights_.end());
        }
        return d3drm_make_array(IID_IDirect3DRMLightArray_, snap.vec(), out);
    }
    HRESULT get_parent(tt::IUnknown **out, bool v3)
    {
        if (!tt_probe_out_ptr((void **)out)) return D3DRMERR_BADVALUE_;
        tt::IUnknown *res = nullptr;
        {
            tt::ScopedLock l(g_d3drm_lock);
            if (parent_ && parent_->st_.try_addref())
                res = v3 ? static_cast<tt::IUnknown *>(&parent_->i3) : static_cast<tt::IUnknown *>(&parent_->i2);
        }
        if (!d3drm_poke(out, res)) { if (res) res->Release(); return D3DRMERR_BADVALUE_; }
        return D3DRM_OK_;
    }
    HRESULT get_scene(tt::IUnknown **out, bool v3)
    {
        if (!tt_probe_out_ptr((void **)out)) return D3DRMERR_BADVALUE_;
        tt::IUnknown *res = nullptr;
        {
            tt::ScopedLock l(g_d3drm_lock);
            D3DRMFrame *slow = this, *fast = this;
            while (fast->parent_) {
                fast = fast->parent_;
                if (!fast->parent_) break;
                fast = fast->parent_;
                slow = slow->parent_;
                if (fast == slow) { fast = nullptr; break; }
            }
            if (fast && fast->st_.try_addref())
                res = v3 ? static_cast<tt::IUnknown *>(&fast->i3) : static_cast<tt::IUnknown *>(&fast->i2);
        }
        if (!d3drm_poke(out, res)) { if (res) res->Release(); return D3DRMERR_BADVALUE_; }
        return res ? D3DRM_OK_ : D3DRMERR_BADOBJECT_;
    }
    void world_matrix(D3DRMMATRIX4D_ out)
    {
        std::vector<D3DRMFrame *> chain;
        {
            tt::SysvScopedLock l(g_d3drm_lock);
            D3DRMFrame *slow = this, *fast = this;
            for (D3DRMFrame *cur = this; cur; cur = cur->parent_) {
                if (!tt::try_vec_grow(chain, chain.size() + 1)) break;
                if (!cur->st_.try_addref()) break;
                chain.push_back(cur);
                if (fast && fast->parent_) {
                    fast = fast->parent_->parent_;
                    slow = slow->parent_;
                    if (fast && fast == slow) break;
                } else {
                    fast = nullptr;
                }
            }
        }
        mat_identity(out);
        for (size_t i = chain.size(); i > 0; i--) {
            D3DRMMATRIX4D_ local;
            { tt::SysvScopedLock l(chain[i - 1]->st_.mu); memcpy(local, chain[i - 1]->xform_, sizeof local); }
            mat_mul(out, local, out);
            chain[i - 1]->release();
        }
    }
    D3DRMFrame *grab_root_scene()
    {
        tt::SysvScopedLock l(g_d3drm_lock);
        D3DRMFrame *slow = this, *fast = this;
        while (fast->parent_) {
            fast = fast->parent_;
            if (!fast->parent_) return fast->st_.try_addref() ? fast : nullptr;
            fast = fast->parent_;
            slow = slow->parent_;
            if (fast == slow) return nullptr;
        }
        return fast->st_.try_addref() ? fast : nullptr;
    }
    HRESULT look_at_impl(tt::IUnknown *target_u, tt::IUnknown *ref_u, DWORD constraint)
    {
        (void)ref_u;
        if (!target_u) return D3DRMERR_BADOBJECT_;
        D3DRMFrame *tgt = from_unknown(target_u);
        if (!tgt) return D3DRMERR_BADOBJECT_;
        D3DRMMATRIX4D_ self_w, tgt_w;
        world_matrix(self_w);
        tgt->world_matrix(tgt_w);
        tgt->release();
        D3DVECTOR_ dir = { tgt_w[3][0] - self_w[3][0], tgt_w[3][1] - self_w[3][1], tgt_w[3][2] - self_w[3][2] };
        if (constraint == 1u /* D3DRMCONSTRAIN_Y */) dir.y = 0.0f;
        else if (constraint == 2u /* D3DRMCONSTRAIN_X */) dir.x = 0.0f;
        float dlen = sqrtf(dir.x * dir.x + dir.y * dir.y + dir.z * dir.z);
        if (dlen < 1e-8f) return D3DRM_OK_;
        dir.x /= dlen; dir.y /= dlen; dir.z /= dlen;
        D3DVECTOR_ up = { 0.0f, 1.0f, 0.0f };
        if (fabsf(dir.y) > 0.999f) up = { 0.0f, 0.0f, -1.0f };
        float rx = up.y * dir.z - up.z * dir.y;
        float ry = up.z * dir.x - up.x * dir.z;
        float rz = up.x * dir.y - up.y * dir.x;
        float rlen = sqrtf(rx * rx + ry * ry + rz * rz);
        if (rlen > 1e-8f) { rx /= rlen; ry /= rlen; rz /= rlen; }
        else { rx = 1.0f; ry = 0.0f; rz = 0.0f; }
        float ux = dir.y * rz - dir.z * ry;
        float uy = dir.z * rx - dir.x * rz;
        float uz = dir.x * ry - dir.y * rx;
        tt::SysvScopedLock l(st_.mu);
        xform_[0][0] = rx;    xform_[0][1] = ry;    xform_[0][2] = rz;
        xform_[1][0] = ux;    xform_[1][1] = uy;    xform_[1][2] = uz;
        xform_[2][0] = dir.x; xform_[2][1] = dir.y; xform_[2][2] = dir.z;
        return D3DRM_OK_;
    }
    static void drop_frame_vec(std::vector<D3DRMFrame *> *v)
    {
        while (!v->empty()) {
            D3DRMFrame *f = v->back();
            v->pop_back();
            if (f) f->release();
        }
    }
    HRESULT move_impl(D3DVALUE delta)
    {
        tt::UnwindUndo self_undo(this, [](void *p) { static_cast<D3DRMFrame *>(p)->release(); });
        addref();
        tt::Box<std::vector<MoveCb>> cbs;
        tt::Box<std::vector<D3DRMFrame *>, drop_frame_vec> kids;
        if (!cbs || !kids) { self_undo.end(); release(); return E_OUTOFMEMORY; }
        {
            tt::SysvScopedLock l(st_.mu);
            xform_[3][0] += vel_.x * delta;
            xform_[3][1] += vel_.y * delta;
            xform_[3][2] += vel_.z * delta;
            float angle = rot_theta_ * delta;
            float alen = sqrtf(rot_axis_.x * rot_axis_.x + rot_axis_.y * rot_axis_.y + rot_axis_.z * rot_axis_.z);
            if (fabsf(angle) > 1e-8f && alen > 1e-8f) {
                float ax = rot_axis_.x / alen, ay = rot_axis_.y / alen, az = rot_axis_.z / alen;
                float s = sinf(angle * 0.5f), w = cosf(angle * 0.5f);
                float qx = ax * s, qy = ay * s, qz = az * s;
                D3DRMMATRIX4D_ rm;
                mat_identity(rm);
                rm[0][0] = 1.0f - 2.0f * (qy * qy + qz * qz); rm[0][1] = 2.0f * (qx * qy - qz * w); rm[0][2] = 2.0f * (qx * qz + qy * w);
                rm[1][0] = 2.0f * (qx * qy + qz * w); rm[1][1] = 1.0f - 2.0f * (qx * qx + qz * qz); rm[1][2] = 2.0f * (qy * qz - qx * w);
                rm[2][0] = 2.0f * (qx * qz - qy * w); rm[2][1] = 2.0f * (qy * qz + qx * w); rm[2][2] = 1.0f - 2.0f * (qx * qx + qy * qy);
                D3DRMMATRIX4D_ cur;
                memcpy(cur, xform_, sizeof cur);
                for (int r = 0; r < 3; r++)
                    for (int c = 0; c < 3; c++)
                        xform_[r][c] = cur[r][0] * rm[0][c] + cur[r][1] * rm[1][c] + cur[r][2] * rm[2][c];
            }
            if (tt::try_vec_grow(*cbs, move_cbs_.size()))
                cbs->assign(move_cbs_.begin(), move_cbs_.end());
        }
        for (auto &c : *cbs) if (tt_code_callable((const void *)c.cb)) { tt::AppCall app; c.cb(c.v3 ? (void *)&i3 : (void *)&i2, c.ctx, delta); }
        {
            tt::SysvScopedLock l(g_d3drm_lock);
            if (tt::try_vec_grow(*kids, children_.size())) {
                for (auto *k : children_) {
                    if (k->st_.try_addref()) kids->push_back(k);
                }
            }
        }
        for (size_t i = 0; i < kids->size(); i++) {
            D3DRMFrame *k = (*kids)[i];
            k->move_impl(delta);
            (*kids)[i] = nullptr;
            k->release();
        }
        self_undo.end();
        release();
        return D3DRM_OK_;
    }

    struct LoadWork {
        D3DRMFrame *parent;
        D3DRMFrame *frame;
        const XNode *node;
        size_t idx;
    };
    static void drop_load_work(std::vector<LoadWork> *v)
    {
        while (!v->empty()) {
            LoadWork &w = v->back();
            D3DRMFrame *f = (w.parent && w.frame) ? w.frame : nullptr;
            w.frame = nullptr;
            v->pop_back();
            if (f) f->release();
        }
    }
    HRESULT load_xnode(const XNode &node, D3DRMLOADTEXTURECALLBACK_ tex_cb, void *tex_ctx,
                       std::vector<std::pair<std::string, tt::IUnknown *>> *named)
    {
        tt::Box<std::vector<LoadWork>, drop_load_work> stack;
        tt::Box<std::unordered_set<const XNode *>> seen;
        if (!stack || !seen) return E_OUTOFMEMORY;
        if (!tt::try_vec_grow(*stack, 1u) || !tt::try_hash_insert_probe(*seen, 1u)) return E_OUTOFMEMORY;
        seen->insert(&node);
        if (!node.name.empty()) st_.set_name(node.name.c_str());
        stack->push_back({ nullptr, this, &node, 0 });
        while (!stack->empty()) {
            LoadWork &top = stack->back();
            if (top.idx >= top.node->children.size()) {
                D3DRMFrame *p = top.parent;
                D3DRMFrame *f = top.frame;
                top.frame = nullptr;
                stack->pop_back();
                if (p && f) {
                    p->add_child(&f->i2);
                    f->release();
                }
                continue;
            }
            D3DRMFrame *cur_frame = top.frame;
            const XNode &ch = top.node->children[top.idx++];
            if (ch.is_ref) {
                if (named) {
                    for (const auto &kv : *named) {
                        if (strcasecmp(kv.first.c_str(), ch.name.c_str()) == 0) {
                            cur_frame->add_visual(kv.second);
                            break;
                        }
                    }
                }
                continue;
            }
            if (strcasecmp(ch.type.c_str(), "FrameTransformMatrix") == 0 && ch.nums.size() >= 16) {
                tt::SysvScopedLock l(cur_frame->st_.mu);
                for (int r = 0; r < 4; r++)
                    for (int c = 0; c < 4; c++)
                        cur_frame->xform_[r][c] = (D3DVALUE)ch.nums[(size_t)(r * 4 + c)];
            } else if (strcasecmp(ch.type.c_str(), "Mesh") == 0) {
                auto *mb = new (std::nothrow) D3DRMMeshBuilder();
                if (!mb) return E_OUTOFMEMORY;
                tt::UnwindUndo mb_undo(mb, [](void *p) { static_cast<D3DRMMeshBuilder *>(p)->release(); });
                HRESULT hr = mb->load_xnode(ch, tex_cb, tex_ctx);
                if (SUCCEEDED(hr)) cur_frame->add_visual(&mb->i2);
                mb_undo.end();
                mb->release();
                if (FAILED(hr)) return hr;
            } else if (strcasecmp(ch.type.c_str(), "Frame") == 0) {
                if (seen->count(&ch)) return D3DRMERR_BADFILE_;
                if (!tt::try_vec_grow(*stack, stack->size() + 1u)) return E_OUTOFMEMORY;
                auto *cf = new (std::nothrow) D3DRMFrame();
                if (!cf) return E_OUTOFMEMORY;
                if (!ch.name.empty()) cf->st_.set_name(ch.name.c_str());
                if (!tt::try_hash_insert_probe(*seen, 1u)) { cf->release(); return E_OUTOFMEMORY; }
                seen->insert(&ch);
                stack->push_back({ cur_frame, cf, &ch, 0 });
            }
        }
        return D3DRM_OK_;
    }
    HRESULT load_impl(void *source, void *obj_id, D3DRMLOADOPTIONS flags, void *tex_cb, void *tex_ctx)
    {
        if (tex_cb && !tt_code_callable(tex_cb)) return D3DRMERR_BADVALUE_;
        addref();
        tt::UnwindUndo self_undo(this, [](void *p) { static_cast<D3DRMFrame *>(p)->release(); });
        auto *roots = new (std::nothrow) std::vector<XNode>();
        if (!roots) { self_undo.end(); release(); return E_OUTOFMEMORY; }
        tt::UnwindUndo roots_undo(roots, [](void *p) { delete static_cast<std::vector<XNode> *>(p); });
        HRESULT hr;
        {
            XBuf buf;
            hr = xfile_read_source(source, flags, buf);
            if (SUCCEEDED(hr)) hr = xfile_parse(buf.data, buf.len, *roots);
        }
        if (FAILED(hr)) { roots_undo.end(); delete roots; self_undo.end(); release(); return hr; }
        const XNode *fr = nullptr;
        const XNode *ms = nullptr;
        {
            const char *by_name = nullptr;
            tt::TryBuf name_buf;
            bool by_pos = false;
            DWORD orig_pos = 0, pos_rem = 0;
            if ((flags & D3DRMLOAD_BYNAME_) && obj_id) {
                size_t n = 0;
                if (!d3drm_peek_len((const char *)obj_id, &n)) {
                    roots_undo.end(); delete roots; self_undo.end(); release(); return E_INVALIDARG;
                }
                if ((n && !name_buf.append(obj_id, n)) || !name_buf.append("", 1)) {
                    roots_undo.end(); delete roots; self_undo.end(); release(); return E_OUTOFMEMORY;
                }
                by_name = name_buf.data();
            } else if ((flags & D3DRMLOAD_BYPOSITION_) && obj_id) {
                if (!tt_peek_copy(&orig_pos, obj_id, sizeof(DWORD))) {
                    roots_undo.end(); delete roots; self_undo.end(); release(); return E_INVALIDARG;
                }
                pos_rem = orig_pos;
                by_pos = true;
            }
            fr = xfile_find_node(*roots, "Frame", by_name, by_pos, pos_rem);
            DWORD pos2 = orig_pos;
            ms = fr ? nullptr : xfile_find_node(*roots, "Mesh", by_name, by_pos, pos2);
        }
        if (fr) {
            hr = load_xnode(*fr, (D3DRMLOADTEXTURECALLBACK_)tex_cb, tex_ctx, nullptr);
        } else if (ms) {
            auto *mb = new (std::nothrow) D3DRMMeshBuilder();
            if (!mb) hr = E_OUTOFMEMORY;
            else {
                tt::UnwindUndo mb_undo(mb, [](void *p) { static_cast<D3DRMMeshBuilder *>(p)->release(); });
                hr = mb->load_xnode(*ms, (D3DRMLOADTEXTURECALLBACK_)tex_cb, tex_ctx);
                if (SUCCEEDED(hr)) add_visual(&mb->i2);
                mb_undo.end();
                mb->release();
            }
        } else {
            hr = D3DRMERR_NOTFOUND_;
        }
        roots_undo.end();
        delete roots;
        self_undo.end();
        release();
        return hr;
    }

    struct I2 final : ID3DRMFrame2 {
        D3DRMFrame *f;
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return f->qi(iid, out); }
        ULONG WINAPI AddRef() override { return f->addref(); }
        ULONG WINAPI Release() override { return f->release(); }
        HRESULT WINAPI Clone(tt::IUnknown *o, const GUID &iid, void **out) override
        {
            if (o) return CLASS_E_NOAGGREGATION;
            if (!tt_probe_out_ptr(out)) return E_POINTER;
            auto *c = new (std::nothrow) D3DRMFrame();
            if (!c) return E_OUTOFMEMORY;
            { tt::SysvScopedLock l(f->st_.mu); memcpy(c->xform_, f->xform_, sizeof f->xform_); c->color_ = f->color_; c->bg_color_ = f->bg_color_; }
            HRESULT hr = c->qi(iid, out); c->release(); return hr;
        }
        D3DRM_OBJ_METHODS(f->st_, this)
        HRESULT WINAPI AddChild(tt::IUnknown *c) override { return f->add_child(c); }
        HRESULT WINAPI AddLight(ID3DRMLight *lt) override { return f->add_light(lt); }
        HRESULT WINAPI AddMoveCallback(D3DRMFRAMEMOVECALLBACK_ cb, void *ctx) override { return AddMoveCallback2(cb, ctx, 0); }
        HRESULT WINAPI AddTransform(DWORD c, D3DRMMATRIX4D_ m) override { return f->add_xform(c, m); }
        HRESULT WINAPI AddTranslation(DWORD c, D3DVALUE x, D3DVALUE y, D3DVALUE z) override { return f->add_translation(c, x, y, z); }
        HRESULT WINAPI AddScale(DWORD c, D3DVALUE sx, D3DVALUE sy, D3DVALUE sz) override { return f->add_scale(c, sx, sy, sz); }
        HRESULT WINAPI AddRotation(DWORD c, D3DVALUE ax, D3DVALUE ay, D3DVALUE az, D3DVALUE th) override { return f->add_rotation(c, ax, ay, az, th); }
        HRESULT WINAPI AddVisual(tt::IUnknown *v) override { return f->add_visual(v); }
        HRESULT WINAPI GetChildren(ID3DRMArray **out) override { return f->get_children(out); }
        D3DCOLOR WINAPI GetColor() override { tt::ScopedLock l(f->st_.mu); return f->color_; }
        HRESULT WINAPI GetLights(ID3DRMArray **out) override { return f->get_lights(out); }
        DWORD WINAPI GetMaterialMode() override { tt::ScopedLock l(f->st_.mu); return f->mat_mode_; }
        HRESULT WINAPI GetParent(tt::IUnknown **out) override { return f->get_parent(out, false); }
        HRESULT WINAPI TT_NOSP GetPosition(tt::IUnknown *, D3DVECTOR_ *p) override
        {
            if (!p || !tt_mem_writable(p, sizeof *p)) return E_INVALIDARG;
            D3DVECTOR_ pos{};
            { tt::ScopedLock l(f->st_.mu); pos = { f->xform_[3][0], f->xform_[3][1], f->xform_[3][2] }; }
            return tt_poke_copy(p, &pos, sizeof pos) ? D3DRM_OK_ : E_INVALIDARG;
        }
        HRESULT WINAPI TT_NOSP GetRotation(tt::IUnknown *, D3DVECTOR_ *ax, D3DVALUE *th) override
        {
            if (!ax || !th || !tt_mem_writable(ax, sizeof *ax) || !tt_mem_writable(th, 4)) return E_INVALIDARG;
            D3DVECTOR_ la{}; uint32_t lt = 0;
            { tt::ScopedLock l(f->st_.mu); la = f->rot_axis_; memcpy(&lt, &f->rot_theta_, 4); }
            if (!tt_poke_copy(ax, &la, sizeof la) || !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(th), lt)) return E_INVALIDARG;
            return D3DRM_OK_;
        }
        HRESULT WINAPI GetScene(tt::IUnknown **out) override { return f->get_scene(out, false); }
        DWORD WINAPI GetSortMode() override { tt::ScopedLock l(f->st_.mu); return f->sort_mode_; }
        HRESULT WINAPI GetTexture(tt::IUnknown **out) override
        {
            if (!tt_probe_out_ptr((void **)out)) return E_INVALIDARG;
            ComBoxPin<tt::IUnknown> cur;
            { tt::SysvScopedLock l(f->st_.mu); cur.set(ComBox<tt::IUnknown>(f->tex_)); }
            if (cur && tt::com_addref_safe(cur.get())) {
                if (!d3drm_poke(out, cur.get())) { tt::com_release_safe(cur.get()); return E_INVALIDARG; }
            }
            return D3DRM_OK_;
        }
        HRESULT WINAPI GetTransform(D3DRMMATRIX4D_ m) override
        {
            if (!m || !tt_mem_writable(m, sizeof(D3DRMMATRIX4D_))) return E_INVALIDARG;
            D3DRMMATRIX4D_ cur;
            { tt::SysvScopedLock l(f->st_.mu); memcpy(cur, f->xform_, sizeof(D3DRMMATRIX4D_)); }
            return tt_poke_copy(m, cur, sizeof(D3DRMMATRIX4D_)) ? D3DRM_OK_ : E_INVALIDARG;
        }
        HRESULT WINAPI GetVelocity(tt::IUnknown *, D3DVECTOR_ *v, BOOL) override
        {
            if (!v || !tt_mem_writable(v, sizeof *v)) return E_INVALIDARG;
            D3DVECTOR_ lv{};
            { tt::SysvScopedLock l(f->st_.mu); lv = f->vel_; }
            return tt_poke_copy(v, &lv, sizeof lv) ? D3DRM_OK_ : E_INVALIDARG;
        }
        HRESULT WINAPI __attribute__((no_stack_protector)) GetOrientation(tt::IUnknown *, D3DVECTOR_ *dir, D3DVECTOR_ *up) override
        {
            if ((dir && !tt_mem_writable(dir, sizeof *dir)) || (up && !tt_mem_writable(up, sizeof *up))) return E_INVALIDARG;
            D3DVECTOR_ ld{}, lu{};
            {
                tt::ScopedLock l(f->st_.mu);
                ld = { f->xform_[2][0], f->xform_[2][1], f->xform_[2][2] };
                lu = { f->xform_[1][0], f->xform_[1][1], f->xform_[1][2] };
            }
            if ((dir && !tt_poke_copy(dir, &ld, sizeof ld)) || (up && !tt_poke_copy(up, &lu, sizeof lu))) return E_INVALIDARG;
            return D3DRM_OK_;
        }
        HRESULT WINAPI GetVisuals(ID3DRMArray **out) override
        {
            if (!tt_probe_out_ptr((void **)out)) return E_INVALIDARG;
            HeapVecPin<ComBox<tt::IUnknown>> snap;
            if (!snap) return E_OUTOFMEMORY;
            {
                tt::SysvScopedLock l(f->st_.mu);
                if (!tt::try_vec_grow(snap.vec(), f->visuals_.size())) return E_OUTOFMEMORY;
                snap.vec().assign(f->visuals_.begin(), f->visuals_.end());
            }
            return d3drm_make_array(IID_IDirect3DRMVisualArray_, snap.vec(), out);
        }
        HRESULT WINAPI __attribute__((no_stack_protector)) GetTextureTopology(BOOL *wu, BOOL *wv) override
        {
            if ((wu && !tt_mem_writable(wu, 4)) || (wv && !tt_mem_writable(wv, 4))) return E_INVALIDARG;
            BOOL lu, lv;
            { tt::ScopedLock l(f->st_.mu); lu = f->wrap_u_; lv = f->wrap_v_; }
            if ((wu && !d3drm_poke(wu, lu)) || (wv && !d3drm_poke(wv, lv))) return E_INVALIDARG;
            return D3DRM_OK_;
        }
        HRESULT WINAPI InverseTransform(D3DVECTOR_ *d, D3DVECTOR_ *s) override
        {
            D3DVECTOR_ sv{};
            if (!d || !s || !tt_mem_writable(d, sizeof *d) || !tt_peek_copy(&sv, s, sizeof sv)) return E_INVALIDARG;
            D3DRMMATRIX4D_ cur, inv;
            { tt::SysvScopedLock l(f->st_.mu); memcpy(cur, f->xform_, sizeof cur); }
            if (!mat_invert(inv, cur)) return D3DRMERR_BADVALUE_;
            D3DVECTOR_ dv = vec_transform(inv, sv);
            return tt_poke_copy(d, &dv, sizeof dv) ? D3DRM_OK_ : E_INVALIDARG;
        }
        HRESULT WINAPI Load(void *src, void *oid, D3DRMLOADOPTIONS fl, void *cb, void *ctx) override { return f->load_impl(src, oid, fl, cb, ctx); }
        HRESULT WINAPI LookAt(tt::IUnknown *tgt, tt::IUnknown *ref, DWORD c) override { return f->look_at_impl(tgt, ref, c); }
        HRESULT WINAPI Move(D3DVALUE d) override { return f->move_impl(d); }
        HRESULT WINAPI DeleteChild(tt::IUnknown *c) override { return f->del_child(c); }
        HRESULT WINAPI DeleteLight(ID3DRMLight *lt) override { return f->del_light(lt); }
        HRESULT WINAPI DeleteMoveCallback(D3DRMFRAMEMOVECALLBACK_ cb, void *ctx) override
        {
            if (!cb) return D3DRMERR_BADVALUE_;
            tt::SysvScopedLock l(f->st_.mu);
            for (auto it = f->move_cbs_.begin(); it != f->move_cbs_.end(); ++it)
                if (it->cb == cb && it->ctx == ctx) { f->move_cbs_.erase(it); return D3DRM_OK_; }
            return D3DRMERR_NOTFOUND_;
        }
        HRESULT WINAPI DeleteVisual(tt::IUnknown *v) override { return f->del_visual(v); }
        D3DCOLOR WINAPI GetSceneBackground() override { tt::ScopedLock l(f->st_.mu); return f->bg_color_; }
        HRESULT WINAPI GetSceneBackgroundDepth(tt::IUnknown **out) override
        {
            if (!tt_probe_out_ptr((void **)out)) return E_INVALIDARG;
            ComBoxPin<tt::IUnknown> cur;
            { tt::SysvScopedLock l(f->st_.mu); cur.set(ComBox<tt::IUnknown>(f->bg_depth_)); }
            if (cur && tt::com_addref_safe(cur.get())) {
                if (!d3drm_poke(out, cur.get())) { tt::com_release_safe(cur.get()); return E_INVALIDARG; }
            }
            return D3DRM_OK_;
        }
        D3DCOLOR WINAPI GetSceneFogColor() override { tt::ScopedLock l(f->st_.mu); return f->fog_color_; }
        BOOL WINAPI GetSceneFogEnable() override { tt::ScopedLock l(f->st_.mu); return f->fog_enable_; }
        DWORD WINAPI GetSceneFogMode() override { tt::ScopedLock l(f->st_.mu); return f->fog_mode_; }
        HRESULT WINAPI GetSceneFogParams(D3DVALUE *s, D3DVALUE *e, D3DVALUE *d) override
        {
            if ((s && !tt_mem_writable(s, 4)) || (e && !tt_mem_writable(e, 4)) || (d && !tt_mem_writable(d, 4))) return E_INVALIDARG;
            uint32_t ls, le, ld;
            { tt::ScopedLock l(f->st_.mu); memcpy(&ls, &f->fog_start_, 4); memcpy(&le, &f->fog_end_, 4); memcpy(&ld, &f->fog_density_, 4); }
            if ((s && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(s), ls)) ||
                (e && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(e), le)) ||
                (d && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(d), ld)))
                return E_INVALIDARG;
            return D3DRM_OK_;
        }
        HRESULT WINAPI SetSceneBackground(D3DCOLOR c) override { tt::ScopedLock l(f->st_.mu); f->bg_color_ = c; return D3DRM_OK_; }
        HRESULT WINAPI SetSceneBackgroundRGB(D3DVALUE r, D3DVALUE g, D3DVALUE b) override { tt::SysvScopedLock l(f->st_.mu); f->bg_color_ = make_rgba(r, g, b, 1.0f); return D3DRM_OK_; }
        HRESULT WINAPI SetSceneBackgroundDepth(tt::IUnknown *s) override { tt::SelfPin sp(f); ComBox<tt::IUnknown> n = retain_com(s), o; if (s && !n) return E_OUTOFMEMORY; { tt::SysvScopedLock l(f->st_.mu); o = std::move(f->bg_depth_); f->bg_depth_ = std::move(n); } return D3DRM_OK_; }
        HRESULT WINAPI SetSceneBackgroundImage(tt::IUnknown *t) override { tt::SelfPin sp(f); ComBox<tt::IUnknown> n = retain_com(t), o; if (t && !n) return E_OUTOFMEMORY; { tt::SysvScopedLock l(f->st_.mu); o = std::move(f->bg_img_); f->bg_img_ = std::move(n); } return D3DRM_OK_; }
        HRESULT WINAPI SetSceneFogEnable(BOOL e) override { tt::ScopedLock l(f->st_.mu); f->fog_enable_ = e ? TRUE : FALSE; return D3DRM_OK_; }
        HRESULT WINAPI SetSceneFogColor(D3DCOLOR c) override { tt::ScopedLock l(f->st_.mu); f->fog_color_ = c; return D3DRM_OK_; }
        HRESULT WINAPI SetSceneFogMode(DWORD m) override { tt::ScopedLock l(f->st_.mu); f->fog_mode_ = m; return D3DRM_OK_; }
        HRESULT WINAPI SetSceneFogParams(D3DVALUE s, D3DVALUE e, D3DVALUE d) override { tt::ScopedLock l(f->st_.mu); f->fog_start_ = s; f->fog_end_ = e; f->fog_density_ = d; return D3DRM_OK_; }
        HRESULT WINAPI SetColor(D3DCOLOR c) override { tt::ScopedLock l(f->st_.mu); f->color_ = c; return D3DRM_OK_; }
        HRESULT WINAPI SetColorRGB(D3DVALUE r, D3DVALUE g, D3DVALUE b) override { tt::SysvScopedLock l(f->st_.mu); f->color_ = make_rgba(r, g, b, 1.0f); return D3DRM_OK_; }
        DWORD WINAPI GetZbufferMode() override { tt::ScopedLock l(f->st_.mu); return f->zbuf_mode_; }
        HRESULT WINAPI SetMaterialMode(DWORD m) override { tt::ScopedLock l(f->st_.mu); f->mat_mode_ = m; return D3DRM_OK_; }
        HRESULT WINAPI SetOrientation(tt::IUnknown *, D3DVALUE dx, D3DVALUE dy, D3DVALUE dz, D3DVALUE ux, D3DVALUE uy, D3DVALUE uz) override
        {
            float dl = sqrtf(dx * dx + dy * dy + dz * dz);
            if (!(dl > 0.0f)) return D3DRMERR_BADVALUE_;
            dx /= dl; dy /= dl; dz /= dl;
            float rx = uy * dz - uz * dy, ry = uz * dx - ux * dz, rz = ux * dy - uy * dx;
            float rl = sqrtf(rx * rx + ry * ry + rz * rz);
            if (!(rl > 0.0f)) return D3DRMERR_BADVALUE_;
            rx /= rl; ry /= rl; rz /= rl;
            float nx = dy * rz - dz * ry, ny = dz * rx - dx * rz, nz = dx * ry - dy * rx;
            tt::ScopedLock l(f->st_.mu);
            f->xform_[0][0] = rx; f->xform_[0][1] = ry; f->xform_[0][2] = rz;
            f->xform_[1][0] = nx; f->xform_[1][1] = ny; f->xform_[1][2] = nz;
            f->xform_[2][0] = dx; f->xform_[2][1] = dy; f->xform_[2][2] = dz;
            return D3DRM_OK_;
        }
        HRESULT WINAPI SetPosition(tt::IUnknown *, D3DVALUE x, D3DVALUE y, D3DVALUE z) override { tt::ScopedLock l(f->st_.mu); f->xform_[3][0] = x; f->xform_[3][1] = y; f->xform_[3][2] = z; return D3DRM_OK_; }
        HRESULT WINAPI SetRotation(tt::IUnknown *, D3DVALUE ax, D3DVALUE ay, D3DVALUE az, D3DVALUE th) override { tt::ScopedLock l(f->st_.mu); f->rot_axis_ = { ax, ay, az }; f->rot_theta_ = th; return D3DRM_OK_; }
        HRESULT WINAPI SetSortMode(DWORD m) override { tt::ScopedLock l(f->st_.mu); f->sort_mode_ = m; return D3DRM_OK_; }
        HRESULT WINAPI SetTexture(tt::IUnknown *t) override { tt::SelfPin sp(f); ComBox<tt::IUnknown> n = retain_com(t), o; if (t && !n) return E_OUTOFMEMORY; { tt::SysvScopedLock l(f->st_.mu); o = std::move(f->tex_); f->tex_ = std::move(n); } return D3DRM_OK_; }
        HRESULT WINAPI SetTextureTopology(BOOL wu, BOOL wv) override { tt::ScopedLock l(f->st_.mu); f->wrap_u_ = wu ? TRUE : FALSE; f->wrap_v_ = wv ? TRUE : FALSE; return D3DRM_OK_; }
        HRESULT WINAPI SetVelocity(tt::IUnknown *, D3DVALUE x, D3DVALUE y, D3DVALUE z, BOOL) override { tt::ScopedLock l(f->st_.mu); f->vel_ = { x, y, z }; return D3DRM_OK_; }
        HRESULT WINAPI SetZbufferMode(DWORD m) override { tt::ScopedLock l(f->st_.mu); f->zbuf_mode_ = m; return D3DRM_OK_; }
        HRESULT WINAPI Transform(D3DVECTOR_ *d, D3DVECTOR_ *s) override
        {
            D3DVECTOR_ sv{};
            if (!d || !s || !tt_mem_writable(d, sizeof *d) || !tt_peek_copy(&sv, s, sizeof sv)) return E_INVALIDARG;
            D3DRMMATRIX4D_ cur;
            { tt::SysvScopedLock l(f->st_.mu); memcpy(cur, f->xform_, sizeof cur); }
            D3DVECTOR_ dv = vec_transform(cur, sv);
            if (!tt_poke_copy(d, &dv, sizeof dv)) return E_INVALIDARG;
            return D3DRM_OK_;
        }
        HRESULT WINAPI AddMoveCallback2(D3DRMFRAMEMOVECALLBACK_ cb, void *ctx, DWORD flags) override
        {
            if (!cb) return D3DRMERR_BADVALUE_;
            tt::SysvScopedLock l(f->st_.mu);
            if (!tt::try_vec_grow(f->move_cbs_, f->move_cbs_.size() + 1)) return E_OUTOFMEMORY;
            f->move_cbs_.push_back({ cb, ctx, flags, false });
            return D3DRM_OK_;
        }
        HRESULT WINAPI GetBox(D3DRMBOX_ *box) override
        {
            if (!box || !tt_mem_writable(box, sizeof *box)) return E_INVALIDARG;
            D3DRMBOX_ b{};
            {
                tt::SysvScopedLock l(f->st_.mu);
                if (!f->box_set_) return D3DRMERR_BOXNOTSET_;
                b = f->box_;
            }
            if (!tt_poke_copy(box, &b, sizeof b)) return E_INVALIDARG;
            return D3DRM_OK_;
        }
        BOOL WINAPI GetBoxEnable() override { tt::ScopedLock l(f->st_.mu); return f->box_enable_; }
        HRESULT WINAPI GetAxes(D3DVECTOR_ *dir, D3DVECTOR_ *up) override
        {
            if ((dir && !tt_mem_writable(dir, sizeof *dir)) || (up && !tt_mem_writable(up, sizeof *up))) return E_INVALIDARG;
            D3DVECTOR_ ld{}, lu{};
            { tt::SysvScopedLock l(f->st_.mu); ld = f->axis_dir_; lu = f->axis_up_; }
            if ((dir && !tt_poke_copy(dir, &ld, sizeof ld)) || (up && !tt_poke_copy(up, &lu, sizeof lu))) return E_INVALIDARG;
            return D3DRM_OK_;
        }
        HRESULT WINAPI GetMaterial(tt::IUnknown **out) override
        {
            if (!tt_probe_out_ptr((void **)out)) return E_INVALIDARG;
            ComBoxPin<tt::IUnknown> cur;
            { tt::SysvScopedLock l(f->st_.mu); cur.set(ComBox<tt::IUnknown>(f->mat_)); }
            if (cur && tt::com_addref_safe(cur.get())) {
                if (!d3drm_poke(out, cur.get())) { tt::com_release_safe(cur.get()); return E_INVALIDARG; }
            }
            return D3DRM_OK_;
        }
        BOOL WINAPI GetInheritAxes() override { tt::ScopedLock l(f->st_.mu); return f->inherit_axes_; }
        HRESULT WINAPI GetHierarchyBox(D3DRMBOX_ *box) override { return GetBox(box); }
        HRESULT WINAPI TT_NOSP SetBox(D3DRMBOX_ *box) override
        {
            D3DRMBOX_ b{};
            if (!box || !tt_peek_copy(&b, box, sizeof b)) return E_INVALIDARG;
            tt::ScopedLock l(f->st_.mu); f->box_ = b; f->box_set_ = TRUE; return D3DRM_OK_;
        }
        HRESULT WINAPI SetBoxEnable(BOOL e) override { tt::ScopedLock l(f->st_.mu); f->box_enable_ = e ? TRUE : FALSE; return D3DRM_OK_; }
        HRESULT WINAPI SetAxes(D3DVALUE dx, D3DVALUE dy, D3DVALUE dz, D3DVALUE ux, D3DVALUE uy, D3DVALUE uz) override
        {
            tt::ScopedLock l(f->st_.mu); f->axis_dir_ = { dx, dy, dz }; f->axis_up_ = { ux, uy, uz }; return D3DRM_OK_;
        }
        HRESULT WINAPI SetInheritAxes(BOOL v) override { tt::ScopedLock l(f->st_.mu); f->inherit_axes_ = v ? TRUE : FALSE; return D3DRM_OK_; }
        HRESULT WINAPI SetMaterial(tt::IUnknown *m) override { tt::SelfPin sp(f); ComBox<tt::IUnknown> n = retain_com(m), o; if (m && !n) return E_OUTOFMEMORY; { tt::SysvScopedLock l(f->st_.mu); o = std::move(f->mat_); f->mat_ = std::move(n); } return D3DRM_OK_; }
        HRESULT WINAPI TT_NOSP SetQuaternion(tt::IUnknown *, D3DRMQUATERNION_ *q) override
        {
            if (!q) return E_INVALIDARG;
            D3DRMQUATERNION_ qv;
            if (!tt_peek_copy(&qv, q, sizeof qv)) return E_INVALIDARG;
            float w = qv.s, x = qv.v.x, y = qv.v.y, z = qv.v.z;
            tt::ScopedLock l(f->st_.mu);
            f->xform_[0][0] = 1.0f - 2.0f * (y * y + z * z); f->xform_[0][1] = 2.0f * (x * y - z * w); f->xform_[0][2] = 2.0f * (x * z + y * w);
            f->xform_[1][0] = 2.0f * (x * y + z * w); f->xform_[1][1] = 1.0f - 2.0f * (x * x + z * z); f->xform_[1][2] = 2.0f * (y * z - x * w);
            f->xform_[2][0] = 2.0f * (x * z - y * w); f->xform_[2][1] = 2.0f * (y * z + x * w); f->xform_[2][2] = 1.0f - 2.0f * (x * x + y * y);
            return D3DRM_OK_;
        }
        HRESULT WINAPI RayPick(tt::IUnknown *, D3DRMRAY_ *ray, DWORD, ID3DRMPickedArray **out) override
        {
            if (!tt_probe_out_ptr((void **)out)) return D3DRMERR_BADVALUE_;
            D3DRMRAY_ rval{};
            if (!ray || !tt_peek_copy(&rval, ray, sizeof(rval))) return D3DRMERR_BADVALUE_;
            tt::SelfPin self_pin(f);
            HeapVecPin<ComBox<tt::IUnknown>> snap;
            if (!snap) return E_OUTOFMEMORY;
            {
                tt::SysvScopedLock l(f->st_.mu);
                if (!tt::try_vec_grow(snap.vec(), f->visuals_.size())) return E_OUTOFMEMORY;
                snap.vec().assign(f->visuals_.begin(), f->visuals_.end());
            }
            tt::CallRefs refs;
            HeapVecPin<D3DRMPickEntry> hits;
            if (!hits || !d3drm_vec_ready(hits.vec(), snap.vec().size())) return E_OUTOFMEMORY;
            for (const auto &v : snap.vec()) {
                if (v && v.get() && tt::com_addref_safe(v.get())) {
                    refs.hold(v.get(), d3drm_rel_unk);
                    D3DRMPickEntry e{};
                    e.visual = v.get();
                    f->addref();
                    e.frame = static_cast<ID3DRMFrame2 *>(&f->i2);
                    refs.hold(e.frame, d3drm_rel_unk);
                    e.desc.vPosition = rval.dvPos;
                    e.desc.dvNormal = { 0.0f, 1.0f, 0.0f };
                    hits.vec().push_back(e);
                }
            }
            auto *arr = new (std::nothrow) D3DRMPickedArray(IID_IDirect3DRMPicked2Array_, true, std::move(hits.vec()));
            if (!arr) return E_OUTOFMEMORY;
            for (const auto &e : arr->entries()) { refs.give(e.frame); refs.give(e.visual); }
            if (!d3drm_poke(out, static_cast<ID3DRMPickedArray *>(arr))) { arr->Release(); return D3DRMERR_BADVALUE_; }
            return D3DRM_OK_;
        }
        HRESULT WINAPI Save(const char *fn, DWORD, D3DRMSAVEOPTIONS) override
        {
            tt::TryBuf pbuf;
            int cr = d3drm_peek_cstr(fn, pbuf);
            if (cr <= 0) return cr < 0 ? E_OUTOFMEMORY : D3DRMERR_BADVALUE_;
            D3DRMMATRIX4D_ m{};
            std::string fname;
            {
                tt::SysvScopedLock l(f->st_.mu);
                memcpy(m, f->xform_, sizeof(m));
                if (!tt::try_str_reserve(fname, f->st_.name.size())) return E_OUTOFMEMORY;
                fname.assign(f->st_.name);
            }
            tt::TryBuf text;
            auto app_s = [&](const char *s) { return text.append(s, strlen(s)); };
            if (!app_s("xof 0302txt 0064\r\nFrame ") ||
                (!fname.empty() && !text.append(fname.data(), fname.size())) ||
                !app_s(" {\r\n FrameTransformMatrix {\r\n  "))
                return E_OUTOFMEMORY;
            for (int r = 0; r < 4; r++) {
                for (int c = 0; c < 4; c++) {
                    char nb[64];
                    int n = snprintf(nb, sizeof(nb), "%.6f", m[r][c]);
                    if (n > 0 && !text.append(nb, (size_t)n < sizeof(nb) ? (size_t)n : sizeof(nb) - 1)) return E_OUTOFMEMORY;
                    if ((r != 3 || c != 3) && !text.append(",", 1)) return E_OUTOFMEMORY;
                }
            }
            if (!app_s(";;\r\n }\r\n}\r\n")) return E_OUTOFMEMORY;
            return tt_save_file(pbuf.data(), text.data(), text.size()) ? D3DRMERR_BADFILE_ : D3DRM_OK_;   /* (inferred) */
        }
    } i2;

    struct I3 final : ID3DRMFrame3 {
        D3DRMFrame *f;
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return f->qi(iid, out); }
        ULONG WINAPI AddRef() override { return f->addref(); }
        ULONG WINAPI Release() override { return f->release(); }
        HRESULT WINAPI Clone(tt::IUnknown *o, const GUID &iid, void **out) override { return f->i2.Clone(o, iid, out); }
        D3DRM_OBJ_METHODS(f->st_, this)
        HRESULT WINAPI AddChild(tt::IUnknown *c) override { return f->add_child(c); }
        HRESULT WINAPI AddLight(ID3DRMLight *lt) override { return f->add_light(lt); }
        HRESULT WINAPI AddMoveCallback(D3DRMFRAMEMOVECALLBACK_ cb, void *ctx, DWORD fl) override
        {
            if (!cb) return D3DRMERR_BADVALUE_;
            tt::SysvScopedLock l(f->st_.mu);
            if (!tt::try_vec_grow(f->move_cbs_, f->move_cbs_.size() + 1)) return E_OUTOFMEMORY;
            f->move_cbs_.push_back({ cb, ctx, fl, true });
            return D3DRM_OK_;
        }
        HRESULT WINAPI AddTransform(DWORD c, D3DRMMATRIX4D_ m) override { return f->add_xform(c, m); }
        HRESULT WINAPI AddTranslation(DWORD c, D3DVALUE x, D3DVALUE y, D3DVALUE z) override { return f->add_translation(c, x, y, z); }
        HRESULT WINAPI AddScale(DWORD c, D3DVALUE sx, D3DVALUE sy, D3DVALUE sz) override { return f->add_scale(c, sx, sy, sz); }
        HRESULT WINAPI AddRotation(DWORD c, D3DVALUE ax, D3DVALUE ay, D3DVALUE az, D3DVALUE th) override { return f->add_rotation(c, ax, ay, az, th); }
        HRESULT WINAPI AddVisual(tt::IUnknown *v) override { return f->add_visual(v); }
        HRESULT WINAPI GetChildren(ID3DRMArray **out) override { return f->get_children(out); }
        D3DCOLOR WINAPI GetColor() override { return f->i2.GetColor(); }
        HRESULT WINAPI GetLights(ID3DRMArray **out) override { return f->get_lights(out); }
        DWORD WINAPI GetMaterialMode() override { return f->i2.GetMaterialMode(); }
        HRESULT WINAPI GetParent(tt::IUnknown **out) override { return f->get_parent(out, true); }
        HRESULT WINAPI TT_NOSP GetPosition(tt::IUnknown *r, D3DVECTOR_ *p) override { return f->i2.GetPosition(r, p); }
        HRESULT WINAPI TT_NOSP GetRotation(tt::IUnknown *r, D3DVECTOR_ *ax, D3DVALUE *th) override { return f->i2.GetRotation(r, ax, th); }
        HRESULT WINAPI GetScene(tt::IUnknown **out) override { return f->get_scene(out, true); }
        DWORD WINAPI GetSortMode() override { return f->i2.GetSortMode(); }
        HRESULT WINAPI GetTexture(tt::IUnknown **out) override { return f->i2.GetTexture(out); }
        HRESULT WINAPI GetTransform(tt::IUnknown *, D3DRMMATRIX4D_ m) override { return f->i2.GetTransform(m); }
        HRESULT WINAPI GetVelocity(tt::IUnknown *r, D3DVECTOR_ *v, BOOL wr) override { return f->i2.GetVelocity(r, v, wr); }
        HRESULT WINAPI __attribute__((no_stack_protector)) GetOrientation(tt::IUnknown *r, D3DVECTOR_ *d, D3DVECTOR_ *u) override { return f->i2.GetOrientation(r, d, u); }
        HRESULT WINAPI GetVisuals(DWORD *cnt, tt::IUnknown **vis) override
        {
            if (!cnt || !tt_mem_writable(cnt, 4)) return E_INVALIDARG;
            HeapVecPin<ComBox<tt::IUnknown>> snap;
            if (!snap) return E_OUTOFMEMORY;
            {
                tt::SysvScopedLock l(f->st_.mu);
                if (!tt::try_vec_grow(snap.vec(), f->visuals_.size())) return E_OUTOFMEMORY;
                snap.vec().assign(f->visuals_.begin(), f->visuals_.end());
            }
            DWORD k = (DWORD)snap.vec().size();
            if (vis) {
                DWORD avail = 0;
                if (!tt_probe_peek_copy(&avail, cnt, 4)) return E_INVALIDARG;
                if (avail < k) { (void)d3drm_poke(cnt, k); return D3DRMERR_BADVALUE_; }
                if (k && (!tt_probe_write_array(vis, k, sizeof(void *)) || !tt_poke_zero(vis, (size_t)k * sizeof(void *))))
                    return E_INVALIDARG;
                tt::CallRefs refs;
                HeapVecPin<tt::IUnknown *> out_vis;
                if (!out_vis) return E_OUTOFMEMORY;
                if (!tt::try_vec_grow(out_vis.vec(), k)) return E_OUTOFMEMORY;
                for (DWORD i = 0; i < k; i++) {
                    if (snap.vec()[i] && snap.vec()[i].get() && tt::com_addref_safe(snap.vec()[i].get())) {
                        refs.hold(snap.vec()[i].get(), d3drm_rel_unk);
                        out_vis.vec().push_back(snap.vec()[i].get());
                    }
                }
                k = (DWORD)out_vis.vec().size();
                if (!d3drm_poke(cnt, k)) return E_INVALIDARG;
                if (k && !tt_probe_poke_copy(vis, out_vis.vec().data(), (size_t)k * sizeof(tt::IUnknown *))) {
                    (void)d3drm_poke(cnt, (DWORD)0);
                    tt_poke_zero_rollback(vis, (size_t)k * sizeof(tt::IUnknown *));
                    return E_INVALIDARG;
                }
                for (auto *p : out_vis.vec()) refs.give(p);
                return D3DRM_OK_;
            }
            if (!d3drm_poke(cnt, k)) return E_INVALIDARG;
            return D3DRM_OK_;
        }
        HRESULT WINAPI InverseTransform(D3DVECTOR_ *d, D3DVECTOR_ *s) override { return f->i2.InverseTransform(d, s); }
        HRESULT WINAPI Load(void *a, void *b, D3DRMLOADOPTIONS c, void *d, void *e) override { return f->i2.Load(a, b, c, d, e); }
        HRESULT WINAPI LookAt(tt::IUnknown *t, tt::IUnknown *r, DWORD c) override { return f->i2.LookAt(t, r, c); }
        HRESULT WINAPI Move(D3DVALUE d) override { return f->move_impl(d); }
        HRESULT WINAPI DeleteChild(tt::IUnknown *c) override { return f->del_child(c); }
        HRESULT WINAPI DeleteLight(ID3DRMLight *lt) override { return f->del_light(lt); }
        HRESULT WINAPI DeleteMoveCallback(D3DRMFRAMEMOVECALLBACK_ cb, void *ctx) override { return f->i2.DeleteMoveCallback(cb, ctx); }
        HRESULT WINAPI DeleteVisual(tt::IUnknown *v) override { return f->del_visual(v); }
        D3DCOLOR WINAPI GetSceneBackground() override { return f->i2.GetSceneBackground(); }
        HRESULT WINAPI GetSceneBackgroundDepth(tt::IUnknown **out) override { return f->i2.GetSceneBackgroundDepth(out); }
        D3DCOLOR WINAPI GetSceneFogColor() override { return f->i2.GetSceneFogColor(); }
        BOOL WINAPI GetSceneFogEnable() override { return f->i2.GetSceneFogEnable(); }
        DWORD WINAPI GetSceneFogMode() override { return f->i2.GetSceneFogMode(); }
        HRESULT WINAPI GetSceneFogParams(D3DVALUE *s, D3DVALUE *e, D3DVALUE *d) override { return f->i2.GetSceneFogParams(s, e, d); }
        HRESULT WINAPI SetSceneBackground(D3DCOLOR c) override { return f->i2.SetSceneBackground(c); }
        HRESULT WINAPI SetSceneBackgroundRGB(D3DVALUE r, D3DVALUE g, D3DVALUE b) override { return f->i2.SetSceneBackgroundRGB(r, g, b); }
        HRESULT WINAPI SetSceneBackgroundDepth(tt::IUnknown *s) override { return f->i2.SetSceneBackgroundDepth(s); }
        HRESULT WINAPI SetSceneBackgroundImage(tt::IUnknown *t) override { return f->i2.SetSceneBackgroundImage(t); }
        HRESULT WINAPI SetSceneFogEnable(BOOL e) override { return f->i2.SetSceneFogEnable(e); }
        HRESULT WINAPI SetSceneFogColor(D3DCOLOR c) override { return f->i2.SetSceneFogColor(c); }
        HRESULT WINAPI SetSceneFogMode(DWORD m) override { return f->i2.SetSceneFogMode(m); }
        HRESULT WINAPI SetSceneFogParams(D3DVALUE s, D3DVALUE e, D3DVALUE d) override { return f->i2.SetSceneFogParams(s, e, d); }
        HRESULT WINAPI SetColor(D3DCOLOR c) override { return f->i2.SetColor(c); }
        HRESULT WINAPI SetColorRGB(D3DVALUE r, D3DVALUE g, D3DVALUE b) override { return f->i2.SetColorRGB(r, g, b); }
        DWORD WINAPI GetZbufferMode() override { return f->i2.GetZbufferMode(); }
        HRESULT WINAPI SetMaterialMode(DWORD m) override { return f->i2.SetMaterialMode(m); }
        HRESULT WINAPI SetOrientation(tt::IUnknown *r, D3DVALUE a, D3DVALUE b, D3DVALUE c, D3DVALUE d, D3DVALUE e, D3DVALUE g) override { return f->i2.SetOrientation(r, a, b, c, d, e, g); }
        HRESULT WINAPI SetPosition(tt::IUnknown *r, D3DVALUE x, D3DVALUE y, D3DVALUE z) override { return f->i2.SetPosition(r, x, y, z); }
        HRESULT WINAPI SetRotation(tt::IUnknown *r, D3DVALUE x, D3DVALUE y, D3DVALUE z, D3DVALUE th) override { return f->i2.SetRotation(r, x, y, z, th); }
        HRESULT WINAPI SetSortMode(DWORD m) override { return f->i2.SetSortMode(m); }
        HRESULT WINAPI SetTexture(tt::IUnknown *t) override { return f->i2.SetTexture(t); }
        HRESULT WINAPI SetVelocity(tt::IUnknown *r, D3DVALUE x, D3DVALUE y, D3DVALUE z, BOOL wr) override { return f->i2.SetVelocity(r, x, y, z, wr); }
        HRESULT WINAPI SetZbufferMode(DWORD m) override { return f->i2.SetZbufferMode(m); }
        HRESULT WINAPI Transform(D3DVECTOR_ *d, D3DVECTOR_ *s) override { return f->i2.Transform(d, s); }
        HRESULT WINAPI GetBox(D3DRMBOX_ *b) override { return f->i2.GetBox(b); }
        BOOL WINAPI GetBoxEnable() override { return f->i2.GetBoxEnable(); }
        HRESULT WINAPI GetAxes(D3DVECTOR_ *d, D3DVECTOR_ *u) override { return f->i2.GetAxes(d, u); }
        HRESULT WINAPI GetMaterial(tt::IUnknown **m) override { return f->i2.GetMaterial(m); }
        BOOL WINAPI GetInheritAxes() override { return f->i2.GetInheritAxes(); }
        HRESULT WINAPI GetHierarchyBox(D3DRMBOX_ *b) override { return f->i2.GetHierarchyBox(b); }
        HRESULT WINAPI TT_NOSP SetBox(D3DRMBOX_ *b) override { return f->i2.SetBox(b); }
        HRESULT WINAPI SetBoxEnable(BOOL e) override { return f->i2.SetBoxEnable(e); }
        HRESULT WINAPI SetAxes(D3DVALUE a, D3DVALUE b, D3DVALUE c, D3DVALUE d, D3DVALUE e, D3DVALUE g) override { return f->i2.SetAxes(a, b, c, d, e, g); }
        HRESULT WINAPI SetInheritAxes(BOOL v) override { return f->i2.SetInheritAxes(v); }
        HRESULT WINAPI SetMaterial(tt::IUnknown *m) override { return f->i2.SetMaterial(m); }
        HRESULT WINAPI TT_NOSP SetQuaternion(tt::IUnknown *r, D3DRMQUATERNION_ *q) override { return f->i2.SetQuaternion(r, q); }
        HRESULT WINAPI RayPick(tt::IUnknown *r, D3DRMRAY_ *ray, DWORD fl, ID3DRMPickedArray **out) override { return f->i2.RayPick(r, ray, fl, out); }
        HRESULT WINAPI Save(const char *fn, DWORD fmt, D3DRMSAVEOPTIONS fl) override { return f->i2.Save(fn, fmt, fl); }
        HRESULT WINAPI TransformVectors(tt::IUnknown *, DWORD cnt, D3DVECTOR_ *dst, D3DVECTOR_ *src) override
        {
            if (cnt && (!tt_probe_write_array(dst, cnt, sizeof(D3DVECTOR_)) || !tt_probe_read_array(src, cnt, sizeof(D3DVECTOR_))))
                return E_INVALIDARG;
            D3DRMMATRIX4D_ cur;
            { tt::SysvScopedLock l(f->st_.mu); memcpy(cur, f->xform_, sizeof cur); }
            for (DWORD i = 0; i < cnt; i++) {
                D3DVECTOR_ sv{};
                if (!tt_peek_copy(&sv, src + i, sizeof(sv))) return E_INVALIDARG;
                D3DVECTOR_ dv = vec_transform(cur, sv);
                if (!tt_poke_copy(dst + i, &dv, sizeof(dv))) return E_INVALIDARG;
            }
            return D3DRM_OK_;
        }
        HRESULT WINAPI InverseTransformVectors(tt::IUnknown *, DWORD cnt, D3DVECTOR_ *dst, D3DVECTOR_ *src) override
        {
            if (cnt && (!tt_probe_write_array(dst, cnt, sizeof(D3DVECTOR_)) || !tt_probe_read_array(src, cnt, sizeof(D3DVECTOR_))))
                return E_INVALIDARG;
            D3DRMMATRIX4D_ cur, inv;
            { tt::SysvScopedLock l(f->st_.mu); memcpy(cur, f->xform_, sizeof cur); }
            if (!mat_invert(inv, cur)) return D3DRMERR_BADVALUE_;
            for (DWORD i = 0; i < cnt; i++) {
                D3DVECTOR_ sv{};
                if (!tt_peek_copy(&sv, src + i, sizeof(sv))) return E_INVALIDARG;
                D3DVECTOR_ dv = vec_transform(inv, sv);
                if (!tt_poke_copy(dst + i, &dv, sizeof(dv))) return E_INVALIDARG;
            }
            return D3DRM_OK_;
        }
        HRESULT WINAPI SetTraversalOptions(DWORD fl) override { if (fl & ~3u) return D3DRMERR_BADVALUE_; tt::ScopedLock l(f->st_.mu); f->traversal_opts_ = fl; return D3DRM_OK_; }
        HRESULT WINAPI GetTraversalOptions(DWORD *fl) override { if (!fl || !tt_mem_writable(fl, 4)) return E_INVALIDARG; DWORD v; { tt::ScopedLock l(f->st_.mu); v = f->traversal_opts_; } return d3drm_poke(fl, v) ? D3DRM_OK_ : E_INVALIDARG; }
        HRESULT WINAPI SetSceneFogMethod(DWORD m) override { tt::ScopedLock l(f->st_.mu); f->fog_method_ = m; return D3DRM_OK_; }
        HRESULT WINAPI GetSceneFogMethod(DWORD *m) override { if (!m || !tt_mem_writable(m, 4)) return E_INVALIDARG; DWORD v; { tt::ScopedLock l(f->st_.mu); v = f->fog_method_; } return d3drm_poke(m, v) ? D3DRM_OK_ : E_INVALIDARG; }
        HRESULT WINAPI TT_NOSP SetMaterialOverride(D3DRMMATERIALOVERRIDE_ *ov) override
        {
            if (!ov) return E_INVALIDARG;
            D3DRMMATERIALOVERRIDE_ copy;
            if (!tt_peek_copy(&copy, ov, sizeof copy) || copy.dwSize != sizeof copy) return E_INVALIDARG;
            tt::SelfPin self_pin(f);
            ComBox<tt::IUnknown> next_tex;
            if (copy.dwFlags & 0x40u /* D3DRMMATERIALOVERRIDE_TEXTURE */) {
                next_tex = retain_com(copy.lpD3DRMTex);
                if (copy.lpD3DRMTex && !next_tex) return E_OUTOFMEMORY;
            } else {
                copy.lpD3DRMTex = nullptr;
            }
            ComBox<tt::IUnknown> old_tex;
            {
                tt::SysvScopedLock l(f->st_.mu);
                old_tex = std::move(f->mat_override_tex_);
                f->mat_override_tex_ = std::move(next_tex);
                f->mat_override_ = copy;
            }
            return D3DRM_OK_;
        }
        HRESULT WINAPI GetMaterialOverride(D3DRMMATERIALOVERRIDE_ *ov) override
        {
            if (!ov || !tt_mem_writable(ov, sizeof *ov)) return E_INVALIDARG;
            D3DRMMATERIALOVERRIDE_ copy;
            ComBoxPin<tt::IUnknown> cur_tex;
            {
                tt::SysvScopedLock l(f->st_.mu);
                copy = f->mat_override_;
                cur_tex.set(ComBox<tt::IUnknown>(f->mat_override_tex_));
            }
            if (cur_tex && tt::com_addref_safe(cur_tex.get())) copy.lpD3DRMTex = cur_tex.get();
            else copy.lpD3DRMTex = nullptr;
            copy.dwSize = sizeof copy;
            if (!tt_probe_poke_copy(ov, &copy, sizeof copy)) {
                if (copy.lpD3DRMTex) tt::com_release_safe(copy.lpD3DRMTex);
                return E_INVALIDARG;
            }
            return D3DRM_OK_;
        }
    } i3;
};

static std::vector<D3DRMFrame *> g_live_frames;
void D3DRMFrame::track_frame(D3DRMFrame *f)
{
    tt::SysvScopedLock l(g_d3drm_lock);
    if (tt::try_vec_grow(g_live_frames, g_live_frames.size() + 1))
        g_live_frames.push_back(f);
}
void D3DRMFrame::untrack_frame(D3DRMFrame *f)
{
    /* Caller holds g_d3drm_lock. */
    g_live_frames.erase(std::remove(g_live_frames.begin(), g_live_frames.end(), f), g_live_frames.end());
}
D3DRMFrame *D3DRMFrame::from_unknown_locked(tt::IUnknown *u)
{
    /* Caller holds g_d3drm_lock. */
    if (!u) return nullptr;
    for (auto *f : g_live_frames) {
        if (((void *)u == (void *)&f->i2 || (void *)u == (void *)&f->i3) &&
            f->st_.ref.load(std::memory_order_acquire) > 0)
            return f;
    }
    return nullptr;
}
D3DRMFrame *D3DRMFrame::from_unknown(tt::IUnknown *u)
{
    if (!u) return nullptr;
    tt::SysvScopedLock l(g_d3drm_lock);
    D3DRMFrame *f = from_unknown_locked(u);
    if (f && f->st_.try_addref()) return f;
    return nullptr;
}

/* ------------------------------------------------------------------ Device & Viewport */

struct ID3DRMDevice3 : ID3DRMObject {
    virtual HRESULT WINAPI Init(ULONG w, ULONG h) = 0;
    virtual HRESULT WINAPI InitFromD3D(tt::IUnknown *, tt::IUnknown *) = 0;
    virtual HRESULT WINAPI InitFromClipper(tt::IUnknown *, GUID *, int, int) = 0;
    virtual HRESULT WINAPI Update() = 0;
    virtual HRESULT WINAPI AddUpdateCallback(D3DRMUPDATECALLBACK_, void *) = 0;
    virtual HRESULT WINAPI DeleteUpdateCallback(D3DRMUPDATECALLBACK_, void *) = 0;
    virtual HRESULT WINAPI SetBufferCount(DWORD) = 0;
    virtual DWORD WINAPI GetBufferCount() = 0;
    virtual HRESULT WINAPI SetDither(BOOL) = 0;
    virtual HRESULT WINAPI SetShades(DWORD) = 0;
    virtual HRESULT WINAPI SetQuality(D3DRMRENDERQUALITY) = 0;
    virtual HRESULT WINAPI SetTextureQuality(DWORD) = 0;
    virtual HRESULT WINAPI GetViewports(ID3DRMArray **) = 0;
    virtual BOOL WINAPI GetDither() = 0;
    virtual DWORD WINAPI GetShades() = 0;
    virtual DWORD WINAPI GetHeight() = 0;
    virtual DWORD WINAPI GetWidth() = 0;
    virtual DWORD WINAPI GetTrianglesDrawn() = 0;
    virtual DWORD WINAPI GetWireframeOptions() = 0;
    virtual D3DRMRENDERQUALITY WINAPI GetQuality() = 0;
    virtual D3DCOLORMODEL WINAPI GetColorModel() = 0;
    virtual DWORD WINAPI GetTextureQuality() = 0;
    virtual HRESULT WINAPI GetDirect3DDevice(tt::IUnknown **) = 0;
    virtual HRESULT WINAPI InitFromD3D2(tt::IUnknown *, tt::IUnknown *) = 0;
    virtual HRESULT WINAPI InitFromSurface(GUID *, tt::IUnknown *, tt::IUnknown *) = 0;
    virtual HRESULT WINAPI SetRenderMode(DWORD) = 0;
    virtual DWORD WINAPI GetRenderMode() = 0;
    virtual HRESULT WINAPI GetDirect3DDevice2(tt::IUnknown **) = 0;
    virtual HRESULT WINAPI FindPreferredTextureFormat(DWORD, DWORD, void *) = 0;
    virtual HRESULT WINAPI RenderStateChange(DWORD, DWORD, DWORD) = 0;
    virtual HRESULT WINAPI LightStateChange(DWORD, DWORD, DWORD) = 0;
    virtual HRESULT WINAPI GetStateChangeOptions(DWORD, DWORD, DWORD *) = 0;
    virtual HRESULT WINAPI SetStateChangeOptions(DWORD, DWORD, DWORD) = 0;
};

struct ID3DRMWinDevice : ID3DRMObject {
    virtual HRESULT WINAPI HandlePaint(HDC hdc) = 0;
    virtual HRESULT WINAPI HandleActivate(WORD wparam) = 0;
};

class D3DRMViewport;
class Direct3DRM;

struct D3DRM_DDSD1_ {
    DWORD dwSize, dwFlags, dwHeight, dwWidth;
    LONG lPitch;
    DWORD dwBackBufferCount, dwMipMapCount, dwAlphaBitDepth, dwReserved;
    void *lpSurface;
    DWORD ck[8];
    DWORD pf[8];
    DWORD caps[4];
    DWORD dwTextureStage;
};
constexpr DWORD D3DRM_SD1_SIZE = TT_64 ? 120 : 108;

struct D3DExecBufDesc_ {
    DWORD dwSize, dwFlags, dwCaps, dwBufferSize;
    void *lpData;
};
struct D3DExecuteData_ {
    DWORD dwSize, dwVertexOffset, dwVertexCount, dwInstructionOffset, dwInstructionLength, dwHVertexOffset;
    DWORD dsFlags, dsStatus;
    LONG  drExtent[4];
};
static_assert(sizeof(D3DExecuteData_) == 48, "D3DEXECUTEDATA layout");

struct ID3DExecBuf_ : tt::IUnknown {
    virtual HRESULT WINAPI Initialize(void *, void *) = 0;
    virtual HRESULT WINAPI Lock(D3DExecBufDesc_ *desc) = 0;
    virtual HRESULT WINAPI Unlock() = 0;
    virtual HRESULT WINAPI SetExecuteData(void *) = 0;
    virtual HRESULT WINAPI GetExecuteData(void *) = 0;
    virtual HRESULT WINAPI Validate(DWORD *, void *, void *, DWORD) = 0;
    virtual HRESULT WINAPI Optimize(DWORD) = 0;
};
class D3DExecBufImpl final : public tt::Com<D3DExecBufImpl, ID3DExecBuf_> {
public:
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    tt::Malloc<BYTE> data_;
    size_t size_ = 0;
    DWORD caps_ = 1;
    D3DExecuteData_ exec_data_{};
    D3DExecBufImpl(BYTE *data, size_t sz, DWORD caps) : data_(data), size_(sz), caps_(caps) { exec_data_.dwSize = sizeof(D3DExecuteData_); }
    ~D3DExecBufImpl() { pthread_mutex_destroy(&mu_); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        static constexpr GUID IID_ID3DExecBuf_ = { 0x4417c145, 0x33ad, 0x11cf, { 0x81, 0x6f, 0x00, 0x00, 0xc0, 0x20, 0x15, 0x6e } };
        return qi(iid, out, { &IID_ID3DExecBuf_ });
    }
    HRESULT WINAPI Initialize(void *, void *) override { return S_OK; }
    HRESULT WINAPI TT_NOSP Lock(D3DExecBufDesc_ *desc) override
    {
        D3DExecBufDesc_ d{};
        if (!desc || !tt_mem_writable(desc, sizeof(d)) || !tt_peek_copy(&d, desc, sizeof(d))) return E_INVALIDARG;
        d.dwFlags = 1u | 2u | 4u;
        d.dwCaps = caps_;
        d.dwBufferSize = (DWORD)size_;
        d.lpData = size_ ? data_.get() : nullptr;
        return tt_poke_copy(desc, &d, sizeof(d)) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI Unlock() override { return S_OK; }
    HRESULT WINAPI SetExecuteData(void *data) override
    {
        D3DExecuteData_ ed{};
        if (!data || !tt_peek_copy(&ed, data, sizeof(ed))) return E_INVALIDARG;
        if (ed.dwSize < sizeof(D3DExecuteData_)) return E_INVALIDARG;
        ed.dwSize = sizeof(D3DExecuteData_);
        tt::SysvScopedLock l(mu_);
        exec_data_ = ed;
        return S_OK;
    }
    HRESULT WINAPI GetExecuteData(void *data) override
    {
        DWORD sz = 0;
        if (!data || !tt_mem_writable(data, sizeof(D3DExecuteData_)) || !tt_peek_copy(&sz, data, sizeof(sz))) return E_INVALIDARG;
        if (sz && sz < sizeof(D3DExecuteData_)) return E_INVALIDARG;
        D3DExecuteData_ ed{};
        { tt::SysvScopedLock l(mu_); ed = exec_data_; }
        return tt_poke_copy(data, &ed, sizeof(ed)) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI Validate(DWORD *off, void *, void *, DWORD) override
    {
        if (off && !d3drm_poke(off, (DWORD)0)) return E_INVALIDARG;
        return S_OK;
    }
    HRESULT WINAPI Optimize(DWORD) override { return S_OK; }
};

/* Minimal IDirect3DDevice (v1) / IDirect3DDevice2 (v2) / IDirect3DDevice3 (v3) wrapper over a DirectDraw render-target surface */
struct ID3DDevice1_ : tt::IUnknown {
    virtual HRESULT WINAPI Initialize(void *, GUID *, void *) = 0;
    virtual HRESULT WINAPI GetCaps(void *, void *) = 0;
    virtual HRESULT WINAPI SwapTextureHandles(void *, void *) = 0;
    virtual HRESULT WINAPI CreateExecuteBuffer(void *, void **, void *) = 0;
    virtual HRESULT WINAPI GetStats(void *) = 0;
    virtual HRESULT WINAPI Execute(void *, void *, DWORD) = 0;
    virtual HRESULT WINAPI AddViewport(void *) = 0;
    virtual HRESULT WINAPI DeleteViewport(void *) = 0;
    virtual HRESULT WINAPI NextViewport(void *, void **, DWORD) = 0;
    virtual HRESULT WINAPI Pick(void *, void *, DWORD, void *) = 0;
    virtual HRESULT WINAPI GetPickRecords(DWORD *, void *) = 0;
    virtual HRESULT WINAPI EnumTextureFormats(void *, void *) = 0;
    virtual HRESULT WINAPI CreateMatrix(DWORD *) = 0;
    virtual HRESULT WINAPI SetMatrix(DWORD, void *) = 0;
    virtual HRESULT WINAPI GetMatrix(DWORD, void *) = 0;
    virtual HRESULT WINAPI DeleteMatrix(DWORD) = 0;
    virtual HRESULT WINAPI BeginScene() = 0;
    virtual HRESULT WINAPI EndScene() = 0;
    virtual HRESULT WINAPI GetDirect3D(void **) = 0;
};

struct ID3DDevice2_ : tt::IUnknown {
    virtual HRESULT WINAPI GetCaps(void *, void *) = 0;
    virtual HRESULT WINAPI SwapTextureHandles(void *, void *) = 0;
    virtual HRESULT WINAPI GetStats(void *) = 0;
    virtual HRESULT WINAPI AddViewport(void *) = 0;
    virtual HRESULT WINAPI DeleteViewport(void *) = 0;
    virtual HRESULT WINAPI NextViewport(void *, void **, DWORD) = 0;
    virtual HRESULT WINAPI EnumTextureFormats(void *, void *) = 0;
    virtual HRESULT WINAPI BeginScene() = 0;
    virtual HRESULT WINAPI EndScene() = 0;
    virtual HRESULT WINAPI GetDirect3D(void **) = 0;
    virtual HRESULT WINAPI SetCurrentViewport(void *) = 0;
    virtual HRESULT WINAPI GetCurrentViewport(void **) = 0;
    virtual HRESULT WINAPI SetRenderTarget(tt::IUnknown *, DWORD) = 0;
    virtual HRESULT WINAPI GetRenderTarget(tt::IUnknown **) = 0;
    virtual HRESULT WINAPI Begin(DWORD, DWORD, DWORD) = 0;
    virtual HRESULT WINAPI BeginIndexed(DWORD, DWORD, void *, DWORD, DWORD) = 0;
    virtual HRESULT WINAPI Vertex(void *) = 0;
    virtual HRESULT WINAPI Index(WORD) = 0;
    virtual HRESULT WINAPI End(DWORD) = 0;
    virtual HRESULT WINAPI GetRenderState(DWORD, DWORD *) = 0;
    virtual HRESULT WINAPI SetRenderState(DWORD, DWORD) = 0;
    virtual HRESULT WINAPI GetLightState(DWORD, DWORD *) = 0;
    virtual HRESULT WINAPI SetLightState(DWORD, DWORD) = 0;
    virtual HRESULT WINAPI SetTransform(DWORD, void *) = 0;
    virtual HRESULT WINAPI GetTransform(DWORD, void *) = 0;
    virtual HRESULT WINAPI MultiplyTransform(DWORD, void *) = 0;
    virtual HRESULT WINAPI DrawPrimitive(DWORD, DWORD, void *, DWORD, DWORD) = 0;
    virtual HRESULT WINAPI DrawIndexedPrimitive(DWORD, DWORD, void *, DWORD, WORD *, DWORD, DWORD) = 0;
    virtual HRESULT WINAPI SetClipStatus(void *) = 0;
    virtual HRESULT WINAPI GetClipStatus(void *) = 0;
};

struct ID3DDevice3_ : tt::IUnknown {
    virtual HRESULT WINAPI GetCaps(void *, void *) = 0;
    virtual HRESULT WINAPI GetStats(void *) = 0;
    virtual HRESULT WINAPI AddViewport(void *) = 0;
    virtual HRESULT WINAPI DeleteViewport(void *) = 0;
    virtual HRESULT WINAPI NextViewport(void *, void **, DWORD) = 0;
    virtual HRESULT WINAPI EnumTextureFormats(void *, void *) = 0;
    virtual HRESULT WINAPI BeginScene() = 0;
    virtual HRESULT WINAPI EndScene() = 0;
    virtual HRESULT WINAPI GetDirect3D(void **) = 0;
    virtual HRESULT WINAPI SetCurrentViewport(void *) = 0;
    virtual HRESULT WINAPI GetCurrentViewport(void **) = 0;
    virtual HRESULT WINAPI SetRenderTarget(tt::IUnknown *, DWORD) = 0;
    virtual HRESULT WINAPI GetRenderTarget(tt::IUnknown **) = 0;
};

class D3DRM_D3DDevice1 final {
    struct SurfHolder {
        LONG refs = 1;
        tt::IUnknown *ptr = nullptr;
        explicit SurfHolder(tt::IUnknown *p) : ptr(p) {}
        static SurfHolder *create(tt::IUnknown *p)
        {
            bool ok = p && tt::com_addref_safe(p);
            auto *h = new (std::nothrow) SurfHolder(ok ? p : nullptr);
            if (!h && ok) tt::com_release_safe(p);
            return h;
        }
        void grab() { __atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
        void drop()
        {
            if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL) == 0) TT_COM_COLD({
                tt::IUnknown *p = ptr;
                delete this;
                tt::com_release_safe(p);
            });
        }
    };
    struct Mat4_ { float m[16]; };
    struct D3DClipStatus_ { DWORD dwFlags, dwStatus; float minx, maxx, miny, maxy, minz, maxz; };
    struct DDPixelFormat_ { DWORD dwSize, dwFlags, dwFourCC, dwRGBBitCount, dwRBitMask, dwGBitMask, dwBBitMask, dwRGBAlphaBitMask; };
    struct DDSurfDesc_ {
        DWORD dwSize, dwFlags, dwHeight, dwWidth;
        LONG  lPitch;
        DWORD dwBackBufferCount, dwMipMapCount, dwAlphaBitDepth, dwReserved;
        void *lpSurface;
        DWORD ck[8];
        DDPixelFormat_ ddpfPixelFormat;
        DWORD ddsCaps;
    };
    static_assert(sizeof(D3DClipStatus_) == 32, "D3DCLIPSTATUS layout");
    static_assert(sizeof(DDPixelFormat_) == 32, "DDPIXELFORMAT layout");
    static_assert(sizeof(DDSurfDesc_) == (TT_64 ? 120 : 108), "DDSURFACEDESC layout");

    static Mat4_ identity_mat4()
    {
        Mat4_ r{};
        r.m[0] = r.m[5] = r.m[10] = r.m[15] = 1.0f;
        return r;
    }
    static Mat4_ mul_mat4(const Mat4_ &a, const Mat4_ &b)
    {
        Mat4_ r{};
        for (int row = 0; row < 4; ++row)
            for (int col = 0; col < 4; ++col) {
                float s = 0.0f;
                for (int k = 0; k < 4; ++k) s += a.m[row * 4 + k] * b.m[k * 4 + col];
                r.m[row * 4 + col] = s;
            }
        return r;
    }

    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    SurfHolder *surf_ = nullptr;
    std::vector<ComBox<tt::IUnknown>> vps_;
    ComBox<tt::IUnknown> cur_vp_;
    std::unordered_map<DWORD, Mat4_> matrices_;
    std::unordered_map<DWORD, Mat4_> transforms_;
    D3DClipStatus_ clip_status_{};

    HRESULT enum_tex_formats(void *cb_p, void *ctx, bool pf_only)
    {
        if (!tt_code_callable(cb_p)) return E_INVALIDARG;
        static constexpr DDPixelFormat_ fmts[] = {
            { sizeof(DDPixelFormat_), 0x40u,        0, 32, 0x00FF0000u, 0x0000FF00u, 0x000000FFu, 0 },
            { sizeof(DDPixelFormat_), 0x41u,        0, 32, 0x00FF0000u, 0x0000FF00u, 0x000000FFu, 0xFF000000u },
            { sizeof(DDPixelFormat_), 0x40u,        0, 16, 0xF800u,     0x07E0u,     0x001Fu,     0 },
            { sizeof(DDPixelFormat_), 0x41u,        0, 16, 0x7C00u,     0x03E0u,     0x001Fu,     0x8000u },
            { sizeof(DDPixelFormat_), 0x41u,        0, 16, 0x0F00u,     0x00F0u,     0x000Fu,     0xF000u },
            { sizeof(DDPixelFormat_), 0x40u,        0, 24, 0x00FF0000u, 0x0000FF00u, 0x000000FFu, 0 },
        };
        grab_ref();
        tt::UnwindUndo self_undo(this, [](void *p) { static_cast<D3DRM_D3DDevice1 *>(p)->release(); });
        for (const auto &pf : fmts) {
            HRESULT r = 0;
            if (pf_only) {
                typedef HRESULT (WINAPI *cb_pf_t)(DDPixelFormat_ *, void *);
                DDPixelFormat_ local = pf;
                { tt::AppCall app; r = ((cb_pf_t)cb_p)(&local, ctx); }
            } else {
                typedef HRESULT (WINAPI *cb_sd_t)(DDSurfDesc_ *, void *);
                DDSurfDesc_ sd{};
                sd.dwSize = sizeof(DDSurfDesc_);
                sd.dwFlags = 0x1000u /* DDSD_PIXELFORMAT */;
                sd.ddpfPixelFormat = pf;
                { tt::AppCall app; r = ((cb_sd_t)cb_p)(&sd, ctx); }
            }
            if (r == 0 /* D3DENUMRET_CANCEL */) break;
        }
        self_undo.end();
        release();
        return S_OK;
    }

    SurfHolder *get_surf_holder()
    {
        pthread_mutex_lock(&mu_);
        SurfHolder *h = surf_;
        if (h) h->grab();
        pthread_mutex_unlock(&mu_);
        return h;
    }

    static HRESULT fill_caps(void *hw, void *hel)
    {
        if (!hw && !hel) return E_INVALIDARG;
        auto fill_one = [](void *dst) -> HRESULT {
            if (!dst) return S_OK;
            DWORD sz = 0;
            if (!tt_mem_writable(dst, sizeof(DWORD)) || !tt_peek_copy(&sz, dst, sizeof(sz))) return E_INVALIDARG;
            if (sz < 16 || !tt_mem_writable(dst, sz)) return E_INVALIDARG;
            if (!tt_poke_zero(dst, sz)) return E_INVALIDARG;
            DWORD hdr[4] = { sz, 0x3FFu, 2u /* D3DCOLOR_RGB */, 0x1Fu };
            if (!tt_poke_copy(dst, hdr, sizeof(hdr))) return E_INVALIDARG;
            return S_OK;
        };
        HRESULT hr = fill_one(hw);
        if (FAILED(hr)) return hr;
        return fill_one(hel);
    }

    static HRESULT fill_stats(void *stats)
    {
        DWORD sz = 0;
        if (!stats || !tt_mem_writable(stats, sizeof(DWORD)) || !tt_peek_copy(&sz, stats, sizeof(sz))) return E_INVALIDARG;
        if (sz < 32 || !tt_mem_writable(stats, sz)) return E_INVALIDARG;
        if (!tt_poke_zero(stats, sz) || !tt_poke_copy(stats, &sz, sizeof(sz))) return E_INVALIDARG;
        return S_OK;
    }

    HRESULT add_vp(void *vp)
    {
        if (!vp) return E_INVALIDARG;
        tt::SelfPin self_pin(this);
        auto *u = static_cast<tt::IUnknown *>(vp);
        ComBox<tt::IUnknown> b = retain_com(u);
        if (!b) return E_OUTOFMEMORY;
        tt::SysvScopedLock l(mu_);
        for (const auto &e : vps_) if (e && e.get() == u) return S_OK;
        if (!tt::try_vec_grow(vps_, vps_.size() + 1)) return E_OUTOFMEMORY;
        vps_.push_back(std::move(b));
        return S_OK;
    }

    HRESULT del_vp(void *vp)
    {
        if (!vp) return E_INVALIDARG;
        ComBox<tt::IUnknown> drop, drop_cur;
        {
            tt::ScopedLock l(mu_);
            for (auto it = vps_.begin(); it != vps_.end(); ++it) {
                if (*it && it->get() == vp) { drop = std::move(*it); vps_.erase(it); break; }
            }
            if (cur_vp_ && cur_vp_.get() == vp) drop_cur = std::move(cur_vp_);
        }
        return drop ? S_OK : (HRESULT)0x88760304u; /* D3DERR_NOVIEWPORTS */
    }

    HRESULT next_vp(void *ref, void **out, DWORD flags)
    {
        if (!tt_probe_out_ptr(out)) return E_INVALIDARG;
        ComBoxPin<tt::IUnknown> hit;
        {
            tt::SysvScopedLock l(mu_);
            if (vps_.empty()) return (HRESULT)0x88760304u;
            if (flags == 2 /* D3DNEXT_HEAD */) hit.set(ComBox<tt::IUnknown>(vps_.front()));
            else if (flags == 4 /* D3DNEXT_TAIL */) hit.set(ComBox<tt::IUnknown>(vps_.back()));
            else {
                for (size_t i = 0; i < vps_.size(); ++i) {
                    if (vps_[i] && vps_[i].get() == ref) {
                        if (i + 1 < vps_.size()) hit.set(ComBox<tt::IUnknown>(vps_[i + 1]));
                        break;
                    }
                }
            }
        }
        if (!hit) return (HRESULT)0x88760304u;
        if (!tt::com_addref_safe(hit.get())) return E_POINTER;
        if (!d3drm_poke(out, static_cast<void *>(hit.get()))) { tt::com_release_safe(hit.get()); return E_POINTER; }
        return S_OK;
    }

    HRESULT set_cur_vp(void *vp)
    {
        if (!vp) return E_INVALIDARG;
        tt::SelfPin self_pin(this);
        ComBox<tt::IUnknown> nb = retain_com(static_cast<tt::IUnknown *>(vp)), old;
        if (!nb) return E_OUTOFMEMORY;
        { tt::SysvScopedLock l(mu_); old = std::move(cur_vp_); cur_vp_ = std::move(nb); }
        return S_OK;
    }

    HRESULT get_cur_vp(void **out)
    {
        if (!tt_probe_out_ptr(out)) return E_INVALIDARG;
        ComBoxPin<tt::IUnknown> cur;
        { tt::SysvScopedLock l(mu_); cur.set(ComBox<tt::IUnknown>(cur_vp_)); }
        if (!cur) return (HRESULT)0x88760307u; /* D3DERR_NOCURRENTVIEWPORT */
        if (!tt::com_addref_safe(cur.get())) return E_POINTER;
        if (!d3drm_poke(out, static_cast<void *>(cur.get()))) { tt::com_release_safe(cur.get()); return E_POINTER; }
        return S_OK;
    }

    HRESULT get_d3d(void **out)
    {
        if (!tt_probe_out_ptr(out)) return E_INVALIDARG;
        SurfHolder *h = get_surf_holder();
        if (h) {
            tt::UnwindUndo h_undo(h, [](void *p) { if (p && !tt_unwind_ending) static_cast<SurfHolder *>(p)->drop(); });
            if (h->ptr) {
                void *q = nullptr;
                HRESULT hr = d3drm_qi_safe(h->ptr, IID_IDirect3D1_, &q);
                h_undo.end();
                h->drop();
                if (SUCCEEDED(hr) && q) {
                    if (!d3drm_poke(out, q)) { tt::com_release_safe((tt::IUnknown *)q); return E_POINTER; }
                    return S_OK;
                }
            } else {
                h_undo.end();
                h->drop();
            }
        }
        typedef HRESULT (WINAPI *ddc_t)(GUID *, void **, void *);
        static void *s_ddc = nullptr;
        auto pDdc = (ddc_t)tt_cached_builtin(&s_ddc, "ddraw", "DirectDrawCreate");
        if (pDdc) {
            tt::IUnknown *dd = nullptr;
            if (SUCCEEDED(pDdc(nullptr, (void **)&dd, nullptr)) && dd) {
                tt::CallRefs refs;
                refs.hold(dd, d3drm_rel_unk);
                void *q = nullptr;
                HRESULT hr = d3drm_qi_safe(dd, IID_IDirect3D1_, &q);
                if (SUCCEEDED(hr) && q) {
                    if (!d3drm_poke(out, q)) { tt::com_release_safe(static_cast<tt::IUnknown *>(q)); return E_POINTER; }
                    return S_OK;
                }
            }
        }
        return E_NOINTERFACE;
    }

public:
    std::atomic<LONG> ref_{1};
    std::atomic<DWORD> next_mat_{1};

    HRESULT set_rt(tt::IUnknown *s)
    {
        if (!s) return E_INVALIDARG;
        tt::SelfPin self_pin(this);
        SurfHolder *nh = SurfHolder::create(s);
        if (!nh) return E_OUTOFMEMORY;
        pthread_mutex_lock(&mu_);
        SurfHolder *old = surf_;
        surf_ = nh;
        pthread_mutex_unlock(&mu_);
        if (old) old->drop();
        return S_OK;
    }
    HRESULT get_rt(tt::IUnknown **out, bool v4)
    {
        if (!tt_probe_out_ptr((void **)out)) return E_POINTER;
        SurfHolder *h = get_surf_holder();
        if (!h || !h->ptr) { if (h) h->drop(); return E_FAIL; }
        tt::UnwindUndo h_undo(h, [](void *p) { if (p && !tt_unwind_ending) static_cast<SurfHolder *>(p)->drop(); });
        HRESULT hr = S_OK;
        if (v4) {
            static constexpr GUID IID_DDSurf4_ = { 0x0b2b8630, 0xad35, 0x11d0, { 0x8e, 0xa6, 0x00, 0x60, 0x97, 0x97, 0xea, 0x5b } };
            void *q = nullptr;
            if (FAILED(d3drm_qi_safe(h->ptr, IID_DDSurf4_, &q)) || !q) {
                if (!tt::com_addref_safe(h->ptr)) hr = E_POINTER;
                else if (!d3drm_poke(out, h->ptr)) { tt::com_release_safe(h->ptr); hr = E_POINTER; }
            } else if (!d3drm_poke(out, static_cast<tt::IUnknown *>(q))) {
                tt::com_release_safe(static_cast<tt::IUnknown *>(q));
                hr = E_POINTER;
            }
        } else {
            if (!tt::com_addref_safe(h->ptr)) hr = E_POINTER;
            else if (!d3drm_poke(out, h->ptr)) { tt::com_release_safe(h->ptr); hr = E_POINTER; }
        }
        h_undo.end();
        h->drop();
        return hr;
    }
    HRESULT qi(const GUID &iid, void **out)
    {
        if (!tt_com_qi_publish(out, nullptr)) return E_POINTER;
        GUID g{};
        if (!tt_probe_read_guid(tt_refiid_ptr(iid), &g)) return E_INVALIDARG;
        static constexpr GUID IID_ID3DDevice1_ = { 0x64108800, 0x957d, 0x11d0, { 0x89, 0xab, 0x00, 0xa0, 0xc9, 0x05, 0x41, 0x29 } };
        static constexpr GUID IID_ID3DDevice2_ = { 0x93281501, 0x8cf8, 0x11d0, { 0x89, 0xab, 0x00, 0xa0, 0xc9, 0x05, 0x41, 0x29 } };
        static constexpr GUID IID_ID3DDevice3_ = { 0xb0ab3b60, 0x33d7, 0x11d1, { 0xa9, 0x81, 0x00, 0xc0, 0x4f, 0xd7, 0xb1, 0x74 } };
        if (tt_guid_eq(g, IID_IUnknown_) || tt_guid_eq(g, IID_ID3DDevice1_)) { grab_ref(); return tt_com_qi_publish_ref(out, &i1, &i1); }
        if (tt_guid_eq(g, IID_ID3DDevice2_)) { grab_ref(); return tt_com_qi_publish_ref(out, &i2, &i2); }
        if (tt_guid_eq(g, IID_ID3DDevice3_)) { grab_ref(); return tt_com_qi_publish_ref(out, &i3, &i3); }
        SurfHolder *h = get_surf_holder();
        HRESULT hr = E_NOINTERFACE;
        if (h) {
            tt::UnwindUndo h_undo(h, [](void *p) { if (p && !tt_unwind_ending) static_cast<SurfHolder *>(p)->drop(); });
            if (h->ptr) hr = d3drm_qi_safe(h->ptr, g, out);
            h_undo.end();
            h->drop();
        }
        return hr;
    }
    void grab_ref() { ref_.fetch_add(1, std::memory_order_relaxed); }
    ULONG AddRef() { return addref(); }
    ULONG Release() { return release(); }
    ULONG addref() { return (ULONG)ref_.fetch_add(1, std::memory_order_relaxed) + 1; }
    [[gnu::noinline, gnu::cold]] static void destroy(void *q)
    {
        auto *self = static_cast<D3DRM_D3DDevice1 *>(q);
        if (!self || tt_unwind_ending) return;
        if (self->surf_ || self->cur_vp_ || !self->vps_.empty()) {
            tt::UnwindUndo retry(self, destroy);
            if (SurfHolder *s = self->surf_) {
                self->surf_ = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                s->drop();
            }
            drain_combox(self->cur_vp_);
            drain_combox_vec(self->vps_);
            retry.end();
        }
        delete self;
    }
    ULONG release()
    {
        LONG r = ref_.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (r == 0) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }

    struct V1 final : ID3DDevice1_ {
        D3DRM_D3DDevice1 *p;
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return p->qi(iid, out); }
        ULONG WINAPI AddRef() override { return p->addref(); }
        ULONG WINAPI Release() override { return p->release(); }
        HRESULT WINAPI Initialize(void *, GUID *, void *) override { return S_OK; }
        HRESULT WINAPI GetCaps(void *hw, void *hel) override { return p->fill_caps(hw, hel); }
        HRESULT WINAPI SwapTextureHandles(void *t1, void *t2) override { return (t1 && t2) ? S_OK : E_INVALIDARG; }
        HRESULT WINAPI CreateExecuteBuffer(void *desc_raw, void **out, void *outer) override
        {
            if (!tt_probe_out_ptr(out)) return E_POINTER;
            void *zero = nullptr;
            if (!tt_poke_copy(out, &zero, sizeof zero)) return E_POINTER;
            if (outer) return CLASS_E_NOAGGREGATION;
            D3DExecBufDesc_ d{};
            if (!desc_raw || !tt_peek_copy(&d, desc_raw, sizeof d)) return E_INVALIDARG;
            if (d.dwSize < sizeof(D3DExecBufDesc_)) return E_INVALIDARG;
            size_t sz = d.dwBufferSize ? (size_t)d.dwBufferSize : 64u;
            BYTE *raw = (BYTE *)calloc(1, sz);
            if (!raw) return E_OUTOFMEMORY;
            auto *eb = new (std::nothrow) D3DExecBufImpl(raw, sz, d.dwCaps ? d.dwCaps : 1u);
            if (!eb) { free(raw); return E_OUTOFMEMORY; }
            void *res = eb;
            if (!tt_poke_copy(out, &res, sizeof res)) { eb->Release(); return E_POINTER; }
            return S_OK;
        }
        HRESULT WINAPI GetStats(void *st) override { return p->fill_stats(st); }
        HRESULT WINAPI Execute(void *, void *, DWORD) override { return S_OK; }
        HRESULT WINAPI AddViewport(void *vp) override { return p->add_vp(vp); }
        HRESULT WINAPI DeleteViewport(void *vp) override { return p->del_vp(vp); }
        HRESULT WINAPI NextViewport(void *ref, void **out, DWORD fl) override { return p->next_vp(ref, out, fl); }
        HRESULT WINAPI Pick(void *eb, void *vp, DWORD, void *rect) override { return (eb && vp && rect && tt_mem_readable(rect, 16)) ? S_OK : E_INVALIDARG; }
        HRESULT WINAPI GetPickRecords(DWORD *cnt, void *) override { return (cnt && d3drm_poke(cnt, (DWORD)0)) ? S_OK : E_INVALIDARG; }
        HRESULT WINAPI EnumTextureFormats(void *cb, void *ctx) override { return p->enum_tex_formats(cb, ctx, false); }
        HRESULT WINAPI CreateMatrix(DWORD *h) override
        {
            if (!h || !tt_mem_writable(h, sizeof(*h))) return E_INVALIDARG;
            DWORD id = p->next_mat_.fetch_add(1, std::memory_order_relaxed);
            if (!id) id = p->next_mat_.fetch_add(1, std::memory_order_relaxed);
            {
                tt::SysvScopedLock l(p->mu_);
                if (!p->matrices_.count(id) && !tt::try_hash_insert_probe(p->matrices_))
                    return E_OUTOFMEMORY;
                p->matrices_[id] = identity_mat4();
            }
            if (!d3drm_poke(h, id)) {
                tt::SysvScopedLock l(p->mu_);
                p->matrices_.erase(id);
                return E_INVALIDARG;
            }
            return S_OK;
        }
        HRESULT WINAPI SetMatrix(DWORD h, void *mat) override
        {
            Mat4_ m{};
            if (!mat || !tt_peek_copy(&m, mat, sizeof(m))) return E_INVALIDARG;
            tt::SysvScopedLock l(p->mu_);
            auto it = p->matrices_.find(h);
            if (it == p->matrices_.end()) return E_INVALIDARG;
            it->second = m;
            return S_OK;
        }
        HRESULT WINAPI GetMatrix(DWORD h, void *mat) override
        {
            if (!mat || !tt_mem_writable(mat, sizeof(Mat4_))) return E_INVALIDARG;
            Mat4_ m{};
            {
                tt::SysvScopedLock l(p->mu_);
                auto it = p->matrices_.find(h);
                if (it == p->matrices_.end()) return E_INVALIDARG;
                m = it->second;
            }
            return tt_poke_copy(mat, &m, sizeof(m)) ? S_OK : E_INVALIDARG;
        }
        HRESULT WINAPI DeleteMatrix(DWORD h) override
        {
            tt::SysvScopedLock l(p->mu_);
            return p->matrices_.erase(h) ? S_OK : E_INVALIDARG;
        }
        HRESULT WINAPI BeginScene() override { return S_OK; }
        HRESULT WINAPI EndScene() override { return S_OK; }
        HRESULT WINAPI GetDirect3D(void **out) override { return p->get_d3d(out); }
    } i1;

    struct V2 final : ID3DDevice2_ {
        D3DRM_D3DDevice1 *p;
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return p->qi(iid, out); }
        ULONG WINAPI AddRef() override { return p->addref(); }
        ULONG WINAPI Release() override { return p->release(); }
        HRESULT WINAPI GetCaps(void *hw, void *hel) override { return p->fill_caps(hw, hel); }
        HRESULT WINAPI SwapTextureHandles(void *t1, void *t2) override { return (t1 && t2) ? S_OK : E_INVALIDARG; }
        HRESULT WINAPI GetStats(void *st) override { return p->fill_stats(st); }
        HRESULT WINAPI AddViewport(void *vp) override { return p->add_vp(vp); }
        HRESULT WINAPI DeleteViewport(void *vp) override { return p->del_vp(vp); }
        HRESULT WINAPI NextViewport(void *ref, void **out, DWORD fl) override { return p->next_vp(ref, out, fl); }
        HRESULT WINAPI EnumTextureFormats(void *cb, void *ctx) override { return p->enum_tex_formats(cb, ctx, false); }
        HRESULT WINAPI BeginScene() override { return S_OK; }
        HRESULT WINAPI EndScene() override { return S_OK; }
        HRESULT WINAPI GetDirect3D(void **out) override { return p->get_d3d(out); }
        HRESULT WINAPI SetCurrentViewport(void *vp) override { return p->set_cur_vp(vp); }
        HRESULT WINAPI GetCurrentViewport(void **out) override { return p->get_cur_vp(out); }
        HRESULT WINAPI SetRenderTarget(tt::IUnknown *s, DWORD) override { return p->set_rt(s); }
        HRESULT WINAPI GetRenderTarget(tt::IUnknown **out) override { return p->get_rt(out, false); }
        HRESULT WINAPI Begin(DWORD, DWORD, DWORD) override { return S_OK; }
        HRESULT WINAPI BeginIndexed(DWORD, DWORD, void *, DWORD, DWORD) override { return S_OK; }
        HRESULT WINAPI Vertex(void *) override { return S_OK; }
        HRESULT WINAPI Index(WORD) override { return S_OK; }
        HRESULT WINAPI End(DWORD) override { return S_OK; }
        HRESULT WINAPI GetRenderState(DWORD, DWORD *v) override { if (v && !d3drm_poke(v, (DWORD)0)) return E_INVALIDARG; return S_OK; }
        HRESULT WINAPI SetRenderState(DWORD, DWORD) override { return S_OK; }
        HRESULT WINAPI GetLightState(DWORD, DWORD *v) override { if (v && !d3drm_poke(v, (DWORD)0)) return E_INVALIDARG; return S_OK; }
        HRESULT WINAPI SetLightState(DWORD, DWORD) override { return S_OK; }
        HRESULT WINAPI SetTransform(DWORD state, void *mat) override
        {
            Mat4_ m{};
            if (!mat || !tt_peek_copy(&m, mat, sizeof(m))) return E_INVALIDARG;
            tt::SysvScopedLock l(p->mu_);
            if (!p->transforms_.count(state) && !tt::try_hash_insert_probe(p->transforms_))
                return E_OUTOFMEMORY;
            p->transforms_[state] = m;
            return S_OK;
        }
        HRESULT WINAPI GetTransform(DWORD state, void *mat) override
        {
            if (!mat || !tt_mem_writable(mat, sizeof(Mat4_))) return E_INVALIDARG;
            Mat4_ m{};
            {
                tt::SysvScopedLock l(p->mu_);
                auto it = p->transforms_.find(state);
                m = (it != p->transforms_.end()) ? it->second : identity_mat4();
            }
            return tt_poke_copy(mat, &m, sizeof(m)) ? S_OK : E_INVALIDARG;
        }
        HRESULT WINAPI MultiplyTransform(DWORD state, void *mat) override
        {
            Mat4_ rhs{};
            if (!mat || !tt_peek_copy(&rhs, mat, sizeof(rhs))) return E_INVALIDARG;
            tt::SysvScopedLock l(p->mu_);
            auto it = p->transforms_.find(state);
            Mat4_ cur = (it != p->transforms_.end()) ? it->second : identity_mat4();
            if (it == p->transforms_.end()) {
                if (!tt::try_hash_insert_probe(p->transforms_)) return E_OUTOFMEMORY;
                p->transforms_.emplace(state, mul_mat4(rhs, cur));
            } else {
                it->second = mul_mat4(rhs, cur);
            }
            return S_OK;
        }
        HRESULT WINAPI DrawPrimitive(DWORD, DWORD, void *, DWORD, DWORD) override { return S_OK; }
        HRESULT WINAPI DrawIndexedPrimitive(DWORD, DWORD, void *, DWORD, WORD *, DWORD, DWORD) override { return S_OK; }
        HRESULT WINAPI SetClipStatus(void *cs) override
        {
            D3DClipStatus_ v{};
            if (!cs || !tt_peek_copy(&v, cs, sizeof(v))) return E_INVALIDARG;
            tt::SysvScopedLock l(p->mu_);
            p->clip_status_ = v;
            return S_OK;
        }
        HRESULT WINAPI GetClipStatus(void *cs) override
        {
            if (!cs || !tt_mem_writable(cs, sizeof(D3DClipStatus_))) return E_INVALIDARG;
            D3DClipStatus_ v{};
            { tt::SysvScopedLock l(p->mu_); v = p->clip_status_; }
            return tt_poke_copy(cs, &v, sizeof(v)) ? S_OK : E_INVALIDARG;
        }
    } i2;

    struct V3 final : ID3DDevice3_ {
        D3DRM_D3DDevice1 *p;
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return p->qi(iid, out); }
        ULONG WINAPI AddRef() override { return p->addref(); }
        ULONG WINAPI Release() override { return p->release(); }
        HRESULT WINAPI GetCaps(void *hw, void *hel) override { return p->fill_caps(hw, hel); }
        HRESULT WINAPI GetStats(void *st) override { return p->fill_stats(st); }
        HRESULT WINAPI AddViewport(void *vp) override { return p->add_vp(vp); }
        HRESULT WINAPI DeleteViewport(void *vp) override { return p->del_vp(vp); }
        HRESULT WINAPI NextViewport(void *ref, void **out, DWORD fl) override { return p->next_vp(ref, out, fl); }
        HRESULT WINAPI EnumTextureFormats(void *cb, void *ctx) override { return p->enum_tex_formats(cb, ctx, true); }
        HRESULT WINAPI BeginScene() override { return S_OK; }
        HRESULT WINAPI EndScene() override { return S_OK; }
        HRESULT WINAPI GetDirect3D(void **out) override { return p->get_d3d(out); }
        HRESULT WINAPI SetCurrentViewport(void *vp) override { return p->set_cur_vp(vp); }
        HRESULT WINAPI GetCurrentViewport(void **out) override { return p->get_cur_vp(out); }
        HRESULT WINAPI SetRenderTarget(tt::IUnknown *s, DWORD) override { return p->set_rt(s); }
        HRESULT WINAPI GetRenderTarget(tt::IUnknown **out) override { return p->get_rt(out, true); }
    } i3;

    explicit D3DRM_D3DDevice1(SurfHolder *sh = nullptr) : surf_(sh)
    {
        i1.p = this; i2.p = this; i3.p = this;
    }
    static D3DRM_D3DDevice1 *create(tt::IUnknown *s)
    {
        SurfHolder *sh = s ? SurfHolder::create(s) : nullptr;
        auto *dev = new (std::nothrow) D3DRM_D3DDevice1(sh);
        if (!dev && sh) sh->drop();
        return dev;
    }
    ~D3DRM_D3DDevice1()
    {
        pthread_mutex_destroy(&mu_);
    }
};

class D3DRMDevice final {
public:
    ObjState st_{"Device"};
    DWORD width_ = 0, height_ = 0, buf_count_ = 2, shades_ = 32;
    BOOL dither_ = TRUE;
    D3DRMRENDERQUALITY quality_ = D3DRMRENDER_GOURAUD_;
    DWORD tex_quality_ = 0, render_mode_ = 0;
    std::vector<D3DRMViewport *> viewports_; /* weak pointers guarded by g_d3drm_lock */
    Direct3DRM *owner_ = nullptr;            /* weak pointer guarded by g_d3drm_lock */
    tt::IUnknown *owner_ref_ = nullptr;      /* strong ref on Direct3DRM when created via CreateDeviceFromClipper */
    tt::IUnknown *clipper_ = nullptr;
    tt::IUnknown *ddraw_ = nullptr;
    tt::IUnknown *primary_ = nullptr;
    ComBox<tt::IUnknown> target_;
    D3DRM_D3DDevice1 *d3d_dev_ = nullptr;
    std::atomic<DWORD> triangles_drawn_{0};

    static D3DRMDevice *from_unknown_locked(tt::IUnknown *u);
    static void track_device(D3DRMDevice *d);
    static void untrack_device(D3DRMDevice *d);
    HRESULT get_viewports_impl(ID3DRMArray **out);
    void detach_viewports_locked();
    void detach_owner_locked();

    HRESULT WINAPI __attribute__((noinline)) clone_impl(tt::IUnknown *outer, const GUID &iid, void **out)
    {
        if (outer) return CLASS_E_NOAGGREGATION;
        if (!tt_probe_out_ptr(out)) return E_POINTER;
        auto *c = new (std::nothrow) D3DRMDevice();
        if (!c) return E_OUTOFMEMORY;
        {
            tt::SysvScopedLock l(st_.mu);
            c->width_ = width_; c->height_ = height_; c->buf_count_ = buf_count_; c->shades_ = shades_;
            c->dither_ = dither_; c->quality_ = quality_; c->tex_quality_ = tex_quality_; c->render_mode_ = render_mode_;
        }
        HRESULT hr = c->qi(iid, out);
        c->release();
        return hr;
    }

    template <bool Sysv = false>
    HRESULT init_dims(ULONG w, ULONG h)
    {
        if (!w || !h) return D3DRMERR_BADVALUE_;
        std::conditional_t<Sysv, tt::SysvScopedLock, tt::ScopedLock> l(st_.mu);
        width_ = w; height_ = h;
        return D3DRM_OK_;
    }
    struct I3 final : ID3DRMDevice3 {
        D3DRMDevice *d;
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return d->qi(iid, out); }
        ULONG WINAPI AddRef() override { return d->addref(); }
        ULONG WINAPI Release() override { return d->release(); }
        HRESULT WINAPI Clone(tt::IUnknown *o, const GUID &iid, void **out) override { if (o) return CLASS_E_NOAGGREGATION; return d->clone_impl(o, iid, out); }
        D3DRM_OBJ_METHODS(d->st_, this)
        HRESULT WINAPI Init(ULONG w, ULONG h) override { return d->init_dims<false>(w, h); }
        HRESULT WINAPI InitFromD3D(tt::IUnknown *a, tt::IUnknown *b) override { return (a && b) ? D3DRM_OK_ : D3DRMERR_BADVALUE_; }
        HRESULT WINAPI InitFromClipper(tt::IUnknown *clip, GUID *, int w, int h) override
        {
            if (!clip || !tt_probe_com_iface(clip, 3, true) || w <= 0 || h <= 0) return D3DRMERR_BADVALUE_;
            tt::CallRefs refs;
            d->addref();
            refs.hold(d, [](void *p) { static_cast<D3DRMDevice *>(p)->release(); });
            tt::IUnknown *dd = nullptr, *prim = nullptr, *rt = nullptr;
            typedef HRESULT (WINAPI *ddc_t)(GUID *, void **, void *);
            static void *s_ddc = nullptr;
            auto pDdc = (ddc_t)tt_cached_builtin(&s_ddc, "ddraw", "DirectDrawCreate");
            if (pDdc && SUCCEEDED(pDdc(nullptr, (void **)&dd, nullptr)) && dd) {
                refs.hold(dd, d3drm_rel_unk);
                void *fnSetCoop = nullptr, *fnCreateSurf = nullptr;
                if (tt_peek_com_slot(dd, 20, &fnSetCoop) && tt_peek_com_slot(dd, 6, &fnCreateSurf, false)) {
                    auto pSetCoop = (HRESULT (WINAPI *)(void *, HWND, DWORD))fnSetCoop;
                    auto pCreateSurf = (HRESULT (WINAPI *)(void *, D3DRM_DDSD1_ *, void **, void *))fnCreateSurf;
                    { tt::AppCall app; pSetCoop(dd, nullptr, 8 /* DDSCL_NORMAL */); }
                    D3DRM_DDSD1_ sd{};
                    sd.dwSize = D3DRM_SD1_SIZE;
                    sd.dwFlags = 1 /* DDSD_CAPS */;
                    sd.caps[0] = 0x00000200u /* DDSCAPS_PRIMARYSURFACE */;
                    HRESULT chr;
                    { tt::AppCall app; chr = pCreateSurf(dd, &sd, (void **)&prim, nullptr); }
                    if (SUCCEEDED(chr) && prim) {
                        refs.hold(prim, d3drm_rel_unk);
                        void *fnSetClip = nullptr;
                        if (tt_peek_com_slot(prim, 28, &fnSetClip)) {
                            auto pSetClip = (HRESULT (WINAPI *)(void *, void *))fnSetClip;
                            { tt::AppCall app; pSetClip(prim, clip); }
                        }
                    } else { prim = nullptr; }
                    D3DRM_DDSD1_ rtsd{};
                    rtsd.dwSize = D3DRM_SD1_SIZE;
                    rtsd.dwFlags = 1u | 2u | 4u /* DDSD_CAPS | DDSD_HEIGHT | DDSD_WIDTH */;
                    rtsd.dwWidth = (DWORD)w;
                    rtsd.dwHeight = (DWORD)h;
                    rtsd.caps[0] = 0x00000040u | 0x00002000u /* DDSCAPS_OFFSCREENPLAIN | DDSCAPS_3DDEVICE */;
                    { tt::AppCall app; chr = pCreateSurf(dd, &rtsd, (void **)&rt, nullptr); }
                    if (SUCCEEDED(chr) && rt) {
                        refs.hold(rt, d3drm_rel_unk);
                        D3DRM_DDSD1_ zsd{};
                        zsd.dwSize = D3DRM_SD1_SIZE;
                        zsd.dwFlags = 1u | 2u | 4u | 0x00000040u /* DDSD_CAPS | DDSD_HEIGHT | DDSD_WIDTH | DDSD_ZBUFFERBITDEPTH */;
                        zsd.dwWidth = (DWORD)w;
                        zsd.dwHeight = (DWORD)h;
                        zsd.dwMipMapCount = 16; /* union with dwZBufferBitDepth */
                        zsd.caps[0] = 0x00020000u /* DDSCAPS_ZBUFFER */;
                        tt::IUnknown *zbuf = nullptr;
                        { tt::AppCall app; chr = pCreateSurf(dd, &zsd, (void **)&zbuf, nullptr); }
                        if (SUCCEEDED(chr) && zbuf) {
                            refs.hold(zbuf, d3drm_rel_unk);
                            void *fnAttach = nullptr;
                            if (tt_peek_com_slot(rt, 3, &fnAttach)) {
                                auto pAttach = (HRESULT (WINAPI *)(void *, void *))fnAttach; /* IDirectDrawSurface::AddAttachedSurface */
                                { tt::AppCall app; pAttach(rt, zbuf); }
                            }
                            refs.undo(zbuf);
                        }
                    } else { rt = nullptr; }
                }
            }
            D3DRM_D3DDevice1 *dev1 = rt ? D3DRM_D3DDevice1::create(rt) : nullptr;
            if (dev1) refs.hold(dev1, [](void *p) { static_cast<D3DRM_D3DDevice1 *>(p)->release(); });
            if (!tt::com_addref_safe(clip)) return D3DRMERR_BADVALUE_;
            refs.hold(clip, d3drm_rel_unk);
            ComBox<tt::IUnknown> rt_box;
            if (rt) {
                refs.give(rt);
                rt_box = adopt_com(rt);
                if (!rt_box) return E_OUTOFMEMORY;
            }
            tt::IUnknown *old_clip = nullptr, *old_dd = nullptr, *old_prim = nullptr;
            ComBox<tt::IUnknown> old_rt;
            D3DRM_D3DDevice1 *old_dev = nullptr;
            {
                tt::SysvScopedLock l(d->st_.mu);
                d->width_ = (DWORD)w; d->height_ = (DWORD)h;
                old_clip = d->clipper_; d->clipper_ = clip;
                old_dd = d->ddraw_; d->ddraw_ = dd;
                old_prim = d->primary_; d->primary_ = prim;
                old_rt = std::move(d->target_); d->target_ = std::move(rt_box);
                old_dev = d->d3d_dev_; d->d3d_dev_ = dev1;
            }
            refs.give(clip);
            if (dev1) refs.give(dev1);
            if (prim) refs.give(prim);
            if (dd) refs.give(dd);
            if (old_clip) refs.hold(old_clip, d3drm_rel_unk);
            if (old_dd) refs.hold(old_dd, d3drm_rel_unk);
            if (old_prim) refs.hold(old_prim, d3drm_rel_unk);
            if (old_dev) refs.hold(old_dev, [](void *p) { static_cast<D3DRM_D3DDevice1 *>(p)->release(); });
            return D3DRM_OK_;
        }
        HRESULT WINAPI Update() override { return D3DRM_OK_; }
        HRESULT WINAPI AddUpdateCallback(D3DRMUPDATECALLBACK_ cb, void *) override { return cb ? D3DRM_OK_ : D3DRMERR_BADVALUE_; }
        HRESULT WINAPI DeleteUpdateCallback(D3DRMUPDATECALLBACK_ cb, void *) override { return cb ? D3DRM_OK_ : D3DRMERR_BADVALUE_; }
        HRESULT WINAPI SetBufferCount(DWORD c) override { if (c == 0) return D3DRMERR_BADVALUE_; tt::ScopedLock l(d->st_.mu); d->buf_count_ = c; return D3DRM_OK_; }
        DWORD WINAPI GetBufferCount() override { tt::ScopedLock l(d->st_.mu); return d->buf_count_; }
        HRESULT WINAPI SetDither(BOOL v) override { tt::ScopedLock l(d->st_.mu); d->dither_ = v ? TRUE : FALSE; return D3DRM_OK_; }
        HRESULT WINAPI SetShades(DWORD s) override { tt::ScopedLock l(d->st_.mu); d->shades_ = s; return D3DRM_OK_; }
        HRESULT WINAPI SetQuality(D3DRMRENDERQUALITY q) override { tt::ScopedLock l(d->st_.mu); d->quality_ = q; return D3DRM_OK_; }
        HRESULT WINAPI SetTextureQuality(DWORD q) override { tt::ScopedLock l(d->st_.mu); d->tex_quality_ = q; return D3DRM_OK_; }
        HRESULT WINAPI GetViewports(ID3DRMArray **out) override { return d->get_viewports_impl(out); }
        BOOL WINAPI GetDither() override { tt::ScopedLock l(d->st_.mu); return d->dither_; }
        DWORD WINAPI GetShades() override { tt::ScopedLock l(d->st_.mu); return d->shades_; }
        DWORD WINAPI GetHeight() override { tt::ScopedLock l(d->st_.mu); return d->height_; }
        DWORD WINAPI GetWidth() override { tt::ScopedLock l(d->st_.mu); return d->width_; }
        DWORD WINAPI GetTrianglesDrawn() override { return d->triangles_drawn_.load(std::memory_order_relaxed); }
        DWORD WINAPI GetWireframeOptions() override { return 0; }
        D3DRMRENDERQUALITY WINAPI GetQuality() override { tt::ScopedLock l(d->st_.mu); return d->quality_; }
        D3DCOLORMODEL WINAPI GetColorModel() override { return 2 /* D3DCOLOR_RGB */; }
        DWORD WINAPI GetTextureQuality() override { tt::ScopedLock l(d->st_.mu); return d->tex_quality_; }
        HRESULT WINAPI GetDirect3DDevice(tt::IUnknown **out) override
        {
            if (!tt_probe_out_ptr((void **)out)) return D3DRMERR_BADVALUE_;
            D3DRM_D3DDevice1 *dev = nullptr;
            {
                tt::ScopedLock l(d->st_.mu);
                dev = d->d3d_dev_;
                if (dev) dev->grab_ref();
            }
            if (!dev) return E_NOINTERFACE;
            if (!d3drm_poke(out, static_cast<tt::IUnknown *>(&dev->i1))) { dev->release(); return D3DRMERR_BADVALUE_; }
            return D3DRM_OK_;
        }
        HRESULT WINAPI InitFromD3D2(tt::IUnknown *a, tt::IUnknown *b) override { return (a && b) ? D3DRM_OK_ : D3DRMERR_BADVALUE_; }
        HRESULT WINAPI InitFromSurface(GUID *, tt::IUnknown *dd, tt::IUnknown *surf) override
        {
            if (!dd || !surf || !tt_probe_com_iface(dd, 3, true) || !tt_probe_com_iface(surf, 3, true))
                return D3DRMERR_BADDEVICE_;
            tt::CallRefs refs;
            d->addref();
            refs.hold(d, [](void *p) { static_cast<D3DRMDevice *>(p)->release(); });
            struct SurfStage {
                D3DRM_DDSD1_ sd;
                DWORD zcaps[4];
                tt::IUnknown *existing_z;
                D3DRM_DDSD1_ zsd;
                tt::IUnknown *zbuf;
            };
            auto *st = (SurfStage *)tt_heap_alloc(sizeof(SurfStage), true);
            if (!st) return E_OUTOFMEMORY;
            refs.hold(st, tt_heap_free);
            st->sd.dwSize = D3DRM_SD1_SIZE;
            DWORD w = 0, h = 0;
            bool got_desc = false;
            void *fnGetDesc = nullptr;
            if (tt_peek_com_slot(surf, 22, &fnGetDesc)) {
                auto pGetDesc = (HRESULT (WINAPI *)(void *, D3DRM_DDSD1_ *))fnGetDesc; /* IDirectDrawSurface::GetSurfaceDesc */
                HRESULT ghr;
                { tt::AppCall app; ghr = pGetDesc(surf, &st->sd); }
                if (SUCCEEDED(ghr)) { w = st->sd.dwWidth; h = st->sd.dwHeight; got_desc = true; }
            }
            if (got_desc && !(st->sd.caps[0] & 0x00002000u /* DDSCAPS_3DDEVICE */)) return DDERR_INVALIDCAPS_;
            D3DRM_D3DDevice1 *dev1 = D3DRM_D3DDevice1::create(surf);
            if (!dev1) return E_OUTOFMEMORY;
            refs.hold(dev1, [](void *p) { static_cast<D3DRM_D3DDevice1 *>(p)->release(); });
            void *fnGetAtt = nullptr;
            if (tt_peek_com_slot(surf, 12, &fnGetAtt)) {
                st->zcaps[0] = 0x00020000u /* DDSCAPS_ZBUFFER */;
                st->existing_z = nullptr;
                auto pGetAtt = (HRESULT (WINAPI *)(void *, void *, void **))fnGetAtt; /* IDirectDrawSurface::GetAttachedSurface */
                HRESULT ahr;
                { tt::AppCall app; ahr = pGetAtt(surf, st->zcaps, (void **)&st->existing_z); }
                tt::IUnknown *existing_z = st->existing_z;
                bool has_z = SUCCEEDED(ahr) && existing_z;
                if (existing_z) tt::com_release_safe(existing_z);
                void *fnCreateSurf = nullptr;
                if (!has_z && w && h && tt_peek_com_slot(dd, 6, &fnCreateSurf)) {
                    auto pCreateSurf = (HRESULT (WINAPI *)(void *, D3DRM_DDSD1_ *, void **, void *))fnCreateSurf;
                    st->zsd.dwSize = D3DRM_SD1_SIZE;
                    st->zsd.dwFlags = 1u | 2u | 4u | 0x00000040u /* DDSD_CAPS | DDSD_HEIGHT | DDSD_WIDTH | DDSD_ZBUFFERBITDEPTH */;
                    st->zsd.dwWidth = w;
                    st->zsd.dwHeight = h;
                    st->zsd.dwMipMapCount = 16;
                    st->zsd.caps[0] = 0x00020000u /* DDSCAPS_ZBUFFER */;
                    st->zbuf = nullptr;
                    HRESULT chr;
                    { tt::AppCall app; chr = pCreateSurf(dd, &st->zsd, (void **)&st->zbuf, nullptr); }
                    tt::IUnknown *zbuf = st->zbuf;
                    if (SUCCEEDED(chr) && zbuf) {
                        refs.hold(zbuf, d3drm_rel_unk);
                        void *fnAttach = nullptr;
                        if (tt_peek_com_slot(surf, 3, &fnAttach)) {
                            auto pAttach = (HRESULT (WINAPI *)(void *, void *))fnAttach; /* IDirectDrawSurface::AddAttachedSurface */
                            { tt::AppCall app; pAttach(surf, zbuf); }
                        }
                        refs.undo(zbuf);
                    }
                }
            }
            if (!tt::com_addref_safe(dd)) return D3DRMERR_BADDEVICE_;
            refs.hold(dd, d3drm_rel_unk);
            if (!tt::com_addref_safe(surf)) return D3DRMERR_BADDEVICE_;
            refs.hold(surf, d3drm_rel_unk);
            refs.give(surf);
            ComBox<tt::IUnknown> surf_box = adopt_com(surf);
            if (!surf_box) return E_OUTOFMEMORY;
            tt::IUnknown *old_clip = nullptr, *old_prim = nullptr, *old_dd = nullptr;
            ComBox<tt::IUnknown> old_rt;
            D3DRM_D3DDevice1 *old_dev = nullptr;
            {
                tt::SysvScopedLock l(d->st_.mu);
                if (w) d->width_ = w;
                if (h) d->height_ = h;
                old_clip = d->clipper_; d->clipper_ = nullptr;
                old_prim = d->primary_; d->primary_ = nullptr;
                old_dd = d->ddraw_; d->ddraw_ = dd;
                old_rt = std::move(d->target_); d->target_ = std::move(surf_box);
                old_dev = d->d3d_dev_; d->d3d_dev_ = dev1;
            }
            refs.give(dd);
            refs.give(dev1);
            if (old_clip) refs.hold(old_clip, d3drm_rel_unk);
            if (old_dd) refs.hold(old_dd, d3drm_rel_unk);
            if (old_prim) refs.hold(old_prim, d3drm_rel_unk);
            if (old_dev) refs.hold(old_dev, [](void *p) { static_cast<D3DRM_D3DDevice1 *>(p)->release(); });
            return D3DRM_OK_;
        }
        HRESULT WINAPI SetRenderMode(DWORD m) override { tt::ScopedLock l(d->st_.mu); d->render_mode_ = m; return D3DRM_OK_; }
        DWORD WINAPI GetRenderMode() override { tt::ScopedLock l(d->st_.mu); return d->render_mode_; }
        HRESULT WINAPI GetDirect3DDevice2(tt::IUnknown **out) override
        {
            if (!tt_probe_out_ptr((void **)out)) return D3DRMERR_BADVALUE_;
            D3DRM_D3DDevice1 *dev = nullptr;
            {
                tt::ScopedLock l(d->st_.mu);
                dev = d->d3d_dev_;
                if (dev) dev->grab_ref();
            }
            if (!dev) return E_NOINTERFACE;
            if (!d3drm_poke(out, static_cast<tt::IUnknown *>(&dev->i2))) { dev->release(); return D3DRMERR_BADVALUE_; }
            return D3DRM_OK_;
        }
        HRESULT WINAPI FindPreferredTextureFormat(DWORD bit_depths, DWORD flags, void *lpDDPF) override
        {
            struct DDPF_ { DWORD dwSize, dwFlags, dwFourCC, dwRGBBitCount, dwRBitMask, dwGBitMask, dwBBitMask, dwAlphaMask; };
            DDPF_ pf{};
            if (!lpDDPF || !tt_mem_writable(lpDDPF, 32) || !tt_peek_copy(&pf, lpDDPF, sizeof(pf))) return E_INVALIDARG;
            if (pf.dwSize < sizeof(pf)) return E_INVALIDARG;
            memset(&pf, 0, sizeof(pf));
            pf.dwSize = sizeof(pf);
            bool want_alpha = (flags & 1u) != 0;
            pf.dwFlags = 0x40u /* DDPF_RGB */ | (want_alpha ? 0x01u /* DDPF_ALPHAPIXELS */ : 0u);
            if ((bit_depths & 0x400u /* DDBD_16 */) && !(bit_depths & 0x100u /* DDBD_32 */)) {
                pf.dwRGBBitCount = 16;
                pf.dwRBitMask = want_alpha ? 0x7C00u : 0xF800u;
                pf.dwGBitMask = want_alpha ? 0x03E0u : 0x07E0u;
                pf.dwBBitMask = 0x001Fu;
                pf.dwAlphaMask = want_alpha ? 0x8000u : 0u;
            } else {
                pf.dwRGBBitCount = 32;
                pf.dwRBitMask = 0x00FF0000u;
                pf.dwGBitMask = 0x0000FF00u;
                pf.dwBBitMask = 0x000000FFu;
                pf.dwAlphaMask = want_alpha ? 0xFF000000u : 0u;
            }
            return tt_poke_copy(lpDDPF, &pf, sizeof(pf)) ? D3DRM_OK_ : E_INVALIDARG;
        }
        HRESULT WINAPI RenderStateChange(DWORD, DWORD, DWORD) override { return D3DRM_OK_; }
        HRESULT WINAPI LightStateChange(DWORD, DWORD, DWORD) override { return D3DRM_OK_; }
        HRESULT WINAPI GetStateChangeOptions(DWORD, DWORD, DWORD *fl) override { return (fl && d3drm_poke(fl, (DWORD)0)) ? D3DRM_OK_ : E_INVALIDARG; }
        HRESULT WINAPI SetStateChangeOptions(DWORD, DWORD, DWORD) override { return D3DRM_OK_; }
    } i3;

    struct IWin final : ID3DRMWinDevice {
        D3DRMDevice *d;
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return d->qi(iid, out); }
        ULONG WINAPI AddRef() override { return d->addref(); }
        ULONG WINAPI Release() override { return d->release(); }
        HRESULT WINAPI Clone(tt::IUnknown *o, const GUID &iid, void **out) override { if (o) return CLASS_E_NOAGGREGATION; return d->clone_impl(o, iid, out); }
        D3DRM_OBJ_METHODS(d->st_, this)
        HRESULT WINAPI HandlePaint(HDC) override { return D3DRM_OK_; }
        HRESULT WINAPI HandleActivate(WORD) override { return D3DRM_OK_; }
    } iwin;

    D3DRMDevice() { i3.d = this; iwin.d = this; track_device(this); }
    ~D3DRMDevice() = default;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<D3DRMDevice *>(p);
        if (!self || tt_unwind_ending) return;
        {
            tt::SysvScopedLock l(g_d3drm_lock);
            untrack_device(self);
            self->detach_viewports_locked();
            self->detach_owner_locked();
        }
        if (self->st_.has_destroy_cbs() || self->d3d_dev_ || self->target_ ||
            self->primary_ || self->ddraw_ || self->clipper_ || self->owner_ref_) {
            tt::UnwindUndo retry(self, destroy);
            self->st_.drain_destroy_cbs(&self->i3);
            if (D3DRM_D3DDevice1 *dd = self->d3d_dev_) { self->d3d_dev_ = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); dd->release(); }
            drain_combox(self->target_);
            if (tt::IUnknown *u = self->primary_) { self->primary_ = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); tt::com_release_safe(u); }
            if (tt::IUnknown *u = self->ddraw_) { self->ddraw_ = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); tt::com_release_safe(u); }
            if (tt::IUnknown *u = self->clipper_) { self->clipper_ = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); tt::com_release_safe(u); }
            if (tt::IUnknown *u = self->owner_ref_) { self->owner_ref_ = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); tt::com_release_safe(u); }
            retry.end();
        }
        delete self;
    }
    ULONG AddRef() { return addref(); }
    ULONG Release() { return release(); }
    ULONG addref() { return (ULONG)st_.ref.fetch_add(1, std::memory_order_relaxed) + 1; }
    ULONG release()
    {
        LONG r = st_.ref.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (r == 0) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }
    HRESULT qi(const GUID &iid, void **out)
    {
        if (!tt_com_qi_publish(out, nullptr)) return E_POINTER;
        GUID g{};
        if (!tt_probe_read_guid(tt_refiid_ptr(iid), &g)) return E_INVALIDARG;
        if (tt_guid_eq(g, IID_IUnknown_) || tt_guid_eq(g, IID_IDirect3DRMObject_) ||
            tt_guid_eq(g, IID_IDirect3DRMDevice_) || tt_guid_eq(g, IID_IDirect3DRMDevice2_) ||
            tt_guid_eq(g, IID_IDirect3DRMDevice3_)) {
            addref(); return tt_com_qi_publish_ref(out, &i3, &i3);
        }
        if (tt_guid_eq(g, IID_IDirect3DRMWinDevice_)) { addref(); return tt_com_qi_publish_ref(out, &iwin, &iwin); }
        return CLASS_E_CLASSNOTAVAILABLE_;
    }
};

struct ID3DRMViewport : ID3DRMObject {
    virtual HRESULT WINAPI Init(tt::IUnknown *, tt::IUnknown *, DWORD, DWORD, DWORD, DWORD) = 0;
    virtual HRESULT WINAPI Clear() = 0;
    virtual HRESULT WINAPI Render(tt::IUnknown *) = 0;
    virtual HRESULT WINAPI SetFront(D3DVALUE) = 0;
    virtual HRESULT WINAPI SetBack(D3DVALUE) = 0;
    virtual HRESULT WINAPI SetField(D3DVALUE) = 0;
    virtual HRESULT WINAPI SetUniformScaling(BOOL) = 0;
    virtual HRESULT WINAPI SetCamera(tt::IUnknown *) = 0;
    virtual HRESULT WINAPI SetProjection(DWORD) = 0;
    virtual HRESULT WINAPI Transform(D3DRMVECTOR4D_ *, D3DVECTOR_ *) = 0;
    virtual HRESULT WINAPI InverseTransform(D3DVECTOR_ *, D3DRMVECTOR4D_ *) = 0;
    virtual HRESULT WINAPI Configure(LONG, LONG, DWORD, DWORD) = 0;
    virtual HRESULT WINAPI ForceUpdate(DWORD, DWORD, DWORD, DWORD) = 0;
    virtual HRESULT WINAPI SetPlane(D3DVALUE, D3DVALUE, D3DVALUE, D3DVALUE) = 0;
    virtual HRESULT WINAPI GetCamera(tt::IUnknown **) = 0;
    virtual HRESULT WINAPI GetDevice(tt::IUnknown **) = 0;
    virtual HRESULT WINAPI GetPlane(D3DVALUE *, D3DVALUE *, D3DVALUE *, D3DVALUE *) = 0;
    virtual HRESULT WINAPI Pick(LONG, LONG, ID3DRMPickedArray **) = 0;
    virtual BOOL WINAPI GetUniformScaling() = 0;
    virtual LONG WINAPI GetX() = 0;
    virtual LONG WINAPI GetY() = 0;
    virtual DWORD WINAPI GetWidth() = 0;
    virtual DWORD WINAPI GetHeight() = 0;
    virtual D3DVALUE WINAPI GetField() = 0;
    virtual D3DVALUE WINAPI GetBack() = 0;
    virtual D3DVALUE WINAPI GetFront() = 0;
    virtual DWORD WINAPI GetProjection() = 0;
    virtual HRESULT WINAPI GetDirect3DViewport(tt::IUnknown **) = 0;
};

struct ID3DRMViewport2 : ID3DRMObject {
    virtual HRESULT WINAPI Init(tt::IUnknown *, tt::IUnknown *, DWORD, DWORD, DWORD, DWORD) = 0;
    virtual HRESULT WINAPI Clear(DWORD flags) = 0;
    virtual HRESULT WINAPI Render(tt::IUnknown *) = 0;
    virtual HRESULT WINAPI SetFront(D3DVALUE) = 0;
    virtual HRESULT WINAPI SetBack(D3DVALUE) = 0;
    virtual HRESULT WINAPI SetField(D3DVALUE) = 0;
    virtual HRESULT WINAPI SetUniformScaling(BOOL) = 0;
    virtual HRESULT WINAPI SetCamera(tt::IUnknown *) = 0;
    virtual HRESULT WINAPI SetProjection(DWORD) = 0;
    virtual HRESULT WINAPI Transform(D3DRMVECTOR4D_ *, D3DVECTOR_ *) = 0;
    virtual HRESULT WINAPI InverseTransform(D3DVECTOR_ *, D3DRMVECTOR4D_ *) = 0;
    virtual HRESULT WINAPI Configure(LONG, LONG, DWORD, DWORD) = 0;
    virtual HRESULT WINAPI ForceUpdate(DWORD, DWORD, DWORD, DWORD) = 0;
    virtual HRESULT WINAPI SetPlane(D3DVALUE, D3DVALUE, D3DVALUE, D3DVALUE) = 0;
    virtual HRESULT WINAPI GetCamera(tt::IUnknown **) = 0;
    virtual HRESULT WINAPI GetDevice(tt::IUnknown **) = 0;
    virtual HRESULT WINAPI GetPlane(D3DVALUE *, D3DVALUE *, D3DVALUE *, D3DVALUE *) = 0;
    virtual HRESULT WINAPI Pick(LONG, LONG, ID3DRMPickedArray **) = 0;
    virtual BOOL WINAPI GetUniformScaling() = 0;
    virtual LONG WINAPI GetX() = 0;
    virtual LONG WINAPI GetY() = 0;
    virtual DWORD WINAPI GetWidth() = 0;
    virtual DWORD WINAPI GetHeight() = 0;
    virtual D3DVALUE WINAPI GetField() = 0;
    virtual D3DVALUE WINAPI GetBack() = 0;
    virtual D3DVALUE WINAPI GetFront() = 0;
    virtual DWORD WINAPI GetProjection() = 0;
    virtual HRESULT WINAPI GetDirect3DViewport(tt::IUnknown **) = 0;
    virtual HRESULT WINAPI TransformVectors(DWORD, D3DRMVECTOR4D_ *, D3DVECTOR_ *) = 0;
    virtual HRESULT WINAPI InverseTransformVectors(DWORD, D3DVECTOR_ *, D3DRMVECTOR4D_ *) = 0;
};

struct D3DVIEWPORT_ {
    DWORD dwSize, dwX, dwY, dwWidth, dwHeight;
    float dvScaleX, dvScaleY, dvMaxX, dvMaxY, dvMinZ, dvMaxZ;
};
struct IDirect3DViewport_ : tt::IUnknown {
    virtual HRESULT WINAPI Initialize(tt::IUnknown *) = 0;
    virtual HRESULT WINAPI GetViewport(D3DVIEWPORT_ *) = 0;
    virtual HRESULT WINAPI SetViewport(D3DVIEWPORT_ *) = 0;
    virtual HRESULT WINAPI TransformVertices(DWORD, void *, DWORD, DWORD *) = 0;
    virtual HRESULT WINAPI LightElements(DWORD, void *) = 0;
    virtual HRESULT WINAPI SetBackground(DWORD) = 0;
    virtual HRESULT WINAPI GetBackground(DWORD *, BOOL *) = 0;
    virtual HRESULT WINAPI SetBackgroundDepth(tt::IUnknown *) = 0;
    virtual HRESULT WINAPI GetBackgroundDepth(tt::IUnknown **, BOOL *) = 0;
    virtual HRESULT WINAPI Clear(DWORD, void *, DWORD) = 0;
    virtual HRESULT WINAPI AddLight(tt::IUnknown *) = 0;
    virtual HRESULT WINAPI DeleteLight(tt::IUnknown *) = 0;
    virtual HRESULT WINAPI NextLight(tt::IUnknown *, tt::IUnknown **, DWORD) = 0;
    virtual HRESULT WINAPI GetViewport2(D3DVIEWPORT_ *) = 0;
    virtual HRESULT WINAPI SetViewport2(D3DVIEWPORT_ *) = 0;
};
TT_GUID(IID_IDirect3DViewport_,  0x4417c146, 0x33ad, 0x11cf, 0x81, 0x6f, 0x00, 0x00, 0xc0, 0x20, 0x15, 0x6e);
TT_GUID(IID_IDirect3DViewport2_, 0x93281500, 0x8cf8, 0x11d0, 0x89, 0xab, 0x00, 0xa0, 0xc9, 0x05, 0x41, 0x29);

class D3DViewportImpl final : public IDirect3DViewport_ {
public:
    std::atomic<LONG> ref_{1};
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    DWORD x_ = 0, y_ = 0, w_ = 0, h_ = 0;

    void set_rect(DWORD x, DWORD y, DWORD w, DWORD h) { tt::ScopedLock l(mu_); x_ = x; y_ = y; w_ = w; h_ = h; }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt_com_qi_publish(out, nullptr)) return E_POINTER;
        GUID g{};
        if (!tt_probe_read_guid(tt_refiid_ptr(iid), &g)) return E_INVALIDARG;
        if (tt_guid_eq(g, IID_IUnknown_) || tt_guid_eq(g, IID_IDirect3DViewport_) || tt_guid_eq(g, IID_IDirect3DViewport2_)) {
            AddRef(); return tt_com_qi_publish_ref(out, this, this);
        }
        return E_NOINTERFACE;
    }
    ~D3DViewportImpl() { pthread_mutex_destroy(&mu_); }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<D3DViewportImpl *>(p);
        if (!self || tt_unwind_ending) return;
        if (!self->lights_.empty()) {
            tt::UnwindUndo retry(self, destroy);
            drain_combox_vec(self->lights_);
            retry.end();
        }
        delete self;
    }
    ULONG WINAPI AddRef() override { return (ULONG)ref_.fetch_add(1, std::memory_order_relaxed) + 1; }
    ULONG WINAPI Release() override
    {
        LONG r = ref_.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (r == 0) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }
    HRESULT WINAPI Initialize(tt::IUnknown *) override { return S_OK; }
    HRESULT WINAPI GetViewport(D3DVIEWPORT_ *vp) override
    {
        if (!vp || !tt_mem_writable(vp, sizeof *vp)) return E_INVALIDARG;
        DWORD sz = 0;
        if (!tt_peek_copy(&sz, &vp->dwSize, sizeof sz) || sz < sizeof *vp) return E_INVALIDARG;
        DWORD x, y, w, h;
        { tt::SysvScopedLock l(mu_); x = x_; y = y_; w = w_; h = h_; }
        D3DVIEWPORT_ out{};
        out.dwSize = sz;
        out.dwX = x; out.dwY = y; out.dwWidth = w; out.dwHeight = h;
        float scale = (w > h) ? ((float)w / 2.0f) : ((float)h / 2.0f);
        out.dvScaleX = scale; out.dvScaleY = scale;
        out.dvMaxX = scale > 0.0f ? ((float)w / (2.0f * scale)) : 0.0f;
        out.dvMaxY = scale > 0.0f ? ((float)h / (2.0f * scale)) : 0.0f;
        out.dvMinZ = 0.0f; out.dvMaxZ = 1.0f;
        if (!tt_poke_copy(vp, &out, sizeof out)) return E_INVALIDARG;
        return S_OK;
    }
    HRESULT WINAPI SetViewport(D3DVIEWPORT_ *vp) override
    {
        D3DVIEWPORT_ in{};
        if (!vp || !tt_mem_readable(vp, sizeof in) || !tt_peek_copy(&in, vp, sizeof in) || in.dwSize < sizeof in)
            return E_INVALIDARG;
        tt::SysvScopedLock l(mu_);
        x_ = in.dwX; y_ = in.dwY; w_ = in.dwWidth; h_ = in.dwHeight;
        return S_OK;
    }
    std::vector<ComBox<tt::IUnknown>> lights_;
    HRESULT WINAPI TransformVertices(DWORD cnt, void *data, DWORD, DWORD *offscreen) override
    {
        if (!data || !tt_mem_readable(data, sizeof(DWORD))) return E_INVALIDARG;
        if (offscreen && !d3drm_poke(offscreen, (DWORD)0)) return E_INVALIDARG;
        (void)cnt;
        return S_OK;
    }
    HRESULT WINAPI LightElements(DWORD cnt, void *data) override
    {
        if (cnt > 0 && (!data || !tt_mem_readable(data, sizeof(DWORD)))) return E_INVALIDARG;
        return S_OK;
    }
    HRESULT WINAPI SetBackground(DWORD) override { return S_OK; }
    HRESULT WINAPI GetBackground(DWORD *m, BOOL *v) override
    {
        if ((m && !tt_mem_writable(m, sizeof(*m))) || (v && !tt_mem_writable(v, sizeof(*v)))) return E_INVALIDARG;
        if ((m && !d3drm_poke(m, (DWORD)0)) || (v && !d3drm_poke(v, (BOOL)FALSE))) return E_INVALIDARG;
        return S_OK;
    }
    HRESULT WINAPI SetBackgroundDepth(tt::IUnknown *) override { return S_OK; }
    HRESULT WINAPI GetBackgroundDepth(tt::IUnknown **out, BOOL *v) override
    {
        if (v && !tt_mem_writable(v, sizeof(*v))) return E_INVALIDARG;
        if (out && !tt_probe_out_ptr((void **)out)) return E_INVALIDARG;
        if (v && !d3drm_poke(v, (BOOL)FALSE)) return E_INVALIDARG;
        return S_OK;
    }
    HRESULT WINAPI Clear(DWORD, void *, DWORD) override { return S_OK; }
    HRESULT WINAPI AddLight(tt::IUnknown *lt) override
    {
        if (!lt) return E_INVALIDARG;
        tt::SelfPin self_pin(this);
        ComBox<tt::IUnknown> b = retain_com(lt);
        if (!b) return E_OUTOFMEMORY;
        tt::SysvScopedLock l(mu_);
        for (const auto &e : lights_) if (e && e.get() == lt) return S_OK;
        if (!tt::try_vec_grow(lights_, lights_.size() + 1)) return E_OUTOFMEMORY;
        lights_.push_back(std::move(b));
        return S_OK;
    }
    HRESULT WINAPI DeleteLight(tt::IUnknown *lt) override
    {
        if (!lt) return E_INVALIDARG;
        ComBox<tt::IUnknown> drop;
        {
            tt::ScopedLock l(mu_);
            for (auto it = lights_.begin(); it != lights_.end(); ++it) {
                if (*it && it->get() == lt) { drop = std::move(*it); lights_.erase(it); break; }
            }
        }
        return drop ? S_OK : (HRESULT)0x887602EDu; /* D3DERR_LIGHTNOTINVIEWPORT */
    }
    HRESULT WINAPI NextLight(tt::IUnknown *ref, tt::IUnknown **out, DWORD flags) override
    {
        if (!tt_probe_out_ptr((void **)out)) return E_INVALIDARG;
        ComBoxPin<tt::IUnknown> hit;
        {
            tt::SysvScopedLock l(mu_);
            if (lights_.empty()) return (HRESULT)0x887602ECu;
            if (flags == 2 /* D3DNEXT_HEAD */) hit.set(ComBox<tt::IUnknown>(lights_.front()));
            else if (flags == 4 /* D3DNEXT_TAIL */) hit.set(ComBox<tt::IUnknown>(lights_.back()));
            else {
                for (size_t i = 0; i < lights_.size(); ++i) {
                    if (lights_[i] && lights_[i].get() == ref) {
                        if (i + 1 < lights_.size()) hit.set(ComBox<tt::IUnknown>(lights_[i + 1]));
                        break;
                    }
                }
            }
        }
        if (!hit) return (HRESULT)0x887602ECu;
        if (!tt::com_addref_safe(hit.get())) return E_POINTER;
        if (!d3drm_poke(out, hit.get())) { tt::com_release_safe(hit.get()); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI GetViewport2(D3DVIEWPORT_ *vp) override
    {
        if (!vp || !tt_mem_writable(vp, sizeof *vp)) return E_INVALIDARG;
        DWORD sz = 0;
        if (!tt_peek_copy(&sz, &vp->dwSize, sizeof sz) || sz < sizeof *vp) return E_INVALIDARG;
        DWORD x, y, w, h;
        { tt::SysvScopedLock l(mu_); x = x_; y = y_; w = w_; h = h_; }
        D3DVIEWPORT_ out{};
        out.dwSize = sz;
        out.dwX = x;
        out.dwY = y;
        out.dwWidth = w;
        out.dwHeight = h;
        out.dvScaleX = -1.0f; /* dvClipX */
        out.dvScaleY = 1.0f;  /* dvClipY */
        out.dvMaxX = 2.0f;    /* dvClipWidth */
        out.dvMaxY = 2.0f;    /* dvClipHeight */
        out.dvMinZ = 0.0f;
        out.dvMaxZ = 1.0f;
        if (!tt_poke_copy(vp, &out, sizeof out)) return E_INVALIDARG;
        return S_OK;
    }
    HRESULT WINAPI SetViewport2(D3DVIEWPORT_ *vp) override { return SetViewport(vp); }
};

class D3DRMViewport final {
public:
    ObjState st_{"Viewport"};
    ComBox<tt::IUnknown> device_, camera_;
    ComBox<D3DViewportImpl> d3d_vp_;
    D3DRMDevice *dev_obj_ = nullptr; /* weak pointer guarded by g_d3drm_lock */
    LONG x_ = 0, y_ = 0;
    DWORD w_ = 0, h_ = 0;
    D3DVALUE front_ = 1.0f, back_ = 100.0f, left_ = -0.5f, right_ = 0.5f, bottom_ = -0.5f, top_ = 0.5f;
    BOOL uniform_ = TRUE;
    DWORD proj_ = 0;
    std::vector<float> zbuf_;
    DWORD zbuf_w_ = 0, zbuf_h_ = 0;

    struct VpParams {
        LONG x, y;
        DWORD w, h;
        float front, back, left, right, bottom, top;
        DWORD proj;
        D3DRMMATRIX4D_ view;
        D3DRMMATRIX4D_ cam_world;
    };
    void snapshot_vp(VpParams &vp, D3DRMFrame **cam_out = nullptr)
    {
        ComBoxPin<tt::IUnknown> cam_com;
        {
            tt::SysvScopedLock l(st_.mu);
            vp.x = x_; vp.y = y_; vp.w = w_; vp.h = h_;
            vp.front = front_; vp.back = back_;
            vp.left = left_; vp.right = right_; vp.bottom = bottom_; vp.top = top_;
            vp.proj = proj_;
            cam_com.set(ComBox<tt::IUnknown>(camera_));
        }
        mat_identity(vp.cam_world);
        mat_identity(vp.view);
        D3DRMFrame *cf = cam_com ? D3DRMFrame::from_unknown(cam_com.get()) : nullptr;
        if (cf) {
            cf->world_matrix(vp.cam_world);
            if (!mat_invert(vp.view, vp.cam_world)) mat_identity(vp.view);
            if (cam_out) *cam_out = cf; else cf->release();
        } else if (cam_out) {
            *cam_out = nullptr;
        }
    }
    static void vp_transform_pt(const VpParams &vp, const D3DVECTOR_ &s, D3DRMVECTOR4D_ &d)
    {
        D3DVECTOR_ c = vec_transform(vp.view, s);
        float rw = vp.right - vp.left; if (fabsf(rw) < 1e-8f) rw = 1.0f;
        float rh = vp.top - vp.bottom; if (fabsf(rh) < 1e-8f) rh = 1.0f;
        float depth = vp.back - vp.front; if (fabsf(depth) < 1e-8f) depth = 1.0f;
        float fw = (float)vp.w, fh = (float)vp.h;
        if (vp.proj == 1u /* D3DRMPROJECT_ORTHOGRAPHIC */) {
            d.x = (float)vp.x + fw * (c.x - vp.left) / rw;
            d.y = (float)vp.y + fh * (vp.top - c.y) / rh;
            d.z = (c.z - vp.front) / depth;
            d.w = 1.0f;
        } else {
            float nx = (c.x * vp.front - vp.left * c.z) / rw;
            float ny = (vp.top * c.z - c.y * vp.front) / rh;
            d.x = (float)vp.x * c.z + fw * nx;
            d.y = (float)vp.y * c.z + fh * ny;
            d.z = vp.back * (c.z - vp.front) / depth;
            d.w = c.z;
        }
    }
    static void vp_inverse_transform_pt(const VpParams &vp, const D3DRMVECTOR4D_ &s, D3DVECTOR_ &d)
    {
        float w = fabsf(s.w) > 1e-8f ? s.w : 1.0f;
        float sx = s.x / w, sy = s.y / w, sz = s.z / w;
        float fw = vp.w ? (float)vp.w : 1.0f;
        float fh = vp.h ? (float)vp.h : 1.0f;
        float rw = vp.right - vp.left;
        float rh = vp.top - vp.bottom;
        float u = (sx - (float)vp.x) / fw;
        float v = (sy - (float)vp.y) / fh;
        D3DVECTOR_ c{};
        if (vp.proj == 1u) {
            c.x = vp.left + u * rw;
            c.y = vp.top - v * rh;
            c.z = vp.front + sz * (vp.back - vp.front);
        } else {
            float denom = vp.back - sz * (vp.back - vp.front);
            c.z = fabsf(denom) > 1e-8f ? (vp.front * vp.back) / denom : vp.front;
            float inv_f = fabsf(vp.front) > 1e-8f ? (c.z / vp.front) : 1.0f;
            c.x = (vp.left + u * rw) * inv_f;
            c.y = (vp.top - v * rh) * inv_f;
        }
        d = vec_transform(vp.cam_world, c);
    }
    static uint32_t d3drm_pack_ddpf(D3DCOLOR argb, DWORD bpp, DWORD rm, DWORD gm, DWORD bm)
    {
        uint32_t r = (argb >> 16) & 0xFFu, g = (argb >> 8) & 0xFFu, b = argb & 0xFFu, a = (argb >> 24) & 0xFFu;
        if (bpp == 32) {
            if (rm == 0x000000FFu) return (a << 24) | (b << 16) | (g << 8) | r;
            return (a << 24) | (r << 16) | (g << 8) | b;
        }
        if (bpp == 24) return (r << 16) | (g << 8) | b;
        if (bpp == 16) {
            if (gm == 0x07E0u) return ((r >> 3) << 11) | ((g >> 2) << 5) | (b >> 3);
            return ((r >> 3) << 10) | ((g >> 3) << 5) | (b >> 3);
        }
        return argb;
    }
    static void d3drm_put_pixel(BYTE *base, LONG pitch, DWORD bpp, LONG px, LONG py, uint32_t packed)
    {
        BYTE *row = base + (int64_t)py * (int64_t)pitch;
        if (bpp == 32) memcpy(row + (size_t)px * 4u, &packed, 4);
        else if (bpp == 24) { BYTE *q = row + (size_t)px * 3u; q[0] = (BYTE)packed; q[1] = (BYTE)(packed >> 8); q[2] = (BYTE)(packed >> 16); }
        else if (bpp == 16) { uint16_t v = (uint16_t)packed; memcpy(row + (size_t)px * 2u, &v, 2); }
    }
    static bool d3drm_validate_locked_surface(const D3DRM_DDSD1_ &sd, LONG vx, LONG vy, DWORD vw, DWORD vh,
                                              LONG &x0, LONG &y0, LONG &x1, LONG &y1,
                                              DWORD &bpp, DWORD &rm, DWORD &gm, DWORD &bm)
    {
        if (!sd.lpSurface || !sd.dwWidth || !sd.dwHeight || sd.lPitch <= 0) return false;
        bpp = sd.pf[3] ? sd.pf[3] : 32u;
        if (bpp != 16u && bpp != 24u && bpp != 32u) return false;
        rm = sd.pf[4] ? sd.pf[4] : (bpp == 16u ? 0xF800u : 0x00FF0000u);
        gm = sd.pf[5] ? sd.pf[5] : (bpp == 16u ? 0x07E0u : 0x0000FF00u);
        bm = sd.pf[6] ? sd.pf[6] : (bpp == 16u ? 0x001Fu : 0x000000FFu);
        int64_t ex = (int64_t)vx + (int64_t)vw;
        int64_t ey = (int64_t)vy + (int64_t)vh;
        int64_t sw = (int64_t)sd.dwWidth, sh = (int64_t)sd.dwHeight;
        int64_t cx0 = std::max<int64_t>(0, vx);
        int64_t cy0 = std::max<int64_t>(0, vy);
        int64_t cx1 = std::min<int64_t>(sw, ex);
        int64_t cy1 = std::min<int64_t>(sh, ey);
        if (cx0 >= cx1 || cy0 >= cy1 || cx1 > INT32_MAX || cy1 > INT32_MAX) return false;
        size_t row_bytes = 0, last_off = 0, total = 0;
        if (!tt::checked_mul((size_t)cx1, (size_t)(bpp / 8u), &row_bytes) ||
            !tt::checked_mul((size_t)(cy1 - 1), (size_t)sd.lPitch, &last_off) ||
            !tt::checked_add(last_off, row_bytes, &total) ||
            !tt_mem_writable(sd.lpSurface, total))
            return false;
        x0 = (LONG)cx0; y0 = (LONG)cy0; x1 = (LONG)cx1; y1 = (LONG)cy1;
        return true;
    }
    D3DRMDevice *grab_dev_obj()
    {
        tt::SysvScopedLock l(g_d3drm_lock);
        if (dev_obj_ && dev_obj_->st_.try_addref()) return dev_obj_;
        return nullptr;
    }
    tt::IUnknown *grab_target_surface(D3DRMDevice **dev_out = nullptr)
    {
        D3DRMDevice *d = grab_dev_obj();
        if (dev_out) *dev_out = d;
        if (!d) return nullptr;
        ComBoxPin<tt::IUnknown> cur;
        {
            tt::SysvScopedLock l(d->st_.mu);
            cur.set(ComBox<tt::IUnknown>(d->target_));
        }
        tt::IUnknown *rt = nullptr;
        if (cur && tt::com_addref_safe(cur.get())) rt = cur.get();
        if (!dev_out) d->release();
        return rt;
    }
    struct SceneTri {
        D3DVECTOR_ w0, w1, w2;
        D3DCOLOR color;
        ULONG face_idx;
        D3DRMMeshBuilder *builder;
        D3DRMFrame *frame;
    };
    static void drop_scene_tris(std::vector<SceneTri> *v)
    {
        while (!v->empty()) {
            SceneTri &t = v->back();
            if (D3DRMMeshBuilder *b = t.builder) { t.builder = nullptr; b->release(); }
            if (D3DRMFrame *f = t.frame) { t.frame = nullptr; f->release(); }
            v->pop_back();
        }
    }
    static void collect_scene_tris(D3DRMFrame *f, const D3DRMMATRIX4D_ parent_m, std::vector<SceneTri> &out)
    {
        if (!f || tt_stack_ends(16384u)) return;
        D3DRMMATRIX4D_ local, world;
        std::vector<ComBox<tt::IUnknown>> vis_snap;
        {
            tt::SysvScopedLock l(f->st_.mu);
            memcpy(local, f->xform_, sizeof local);
            if (tt::try_vec_grow(vis_snap, f->visuals_.size()))
                vis_snap.assign(f->visuals_.begin(), f->visuals_.end());
        }
        mat_mul(world, local, parent_m);
        for (const auto &v : vis_snap) {
            if (!v || !v.get()) continue;
            D3DRMMeshBuilder *mb = D3DRMMeshBuilder::from_unknown(v.get());
            if (!mb) continue;
            std::vector<D3DRMMeshBuilder::RawTri> rts;
            mb->collect_triangles(rts);
            for (const auto &t : rts) {
                if (!tt::try_vec_grow(out, out.size() + 1)) break;
                mb->addref();
                f->addref();
                out.push_back({ vec_transform(world, t.v0), vec_transform(world, t.v1), vec_transform(world, t.v2),
                                t.color, t.face_idx, mb, f });
            }
            mb->release();
        }
        std::vector<D3DRMFrame *> kids;
        {
            tt::SysvScopedLock l(g_d3drm_lock);
            if (tt::try_vec_grow(kids, f->children_.size())) {
                for (auto *c : f->children_) if (c->st_.try_addref()) kids.push_back(c);
            }
        }
        for (auto *c : kids) {
            collect_scene_tris(c, world, out);
            c->release();
        }
    }
    HRESULT clear_impl(DWORD flags)
    {
        bool clear_target = (flags & 1u /* D3DRMCLEAR_TARGET */) != 0;
        bool clear_zbuf   = (flags & 2u /* D3DRMCLEAR_ZBUFFER */) != 0;
        if (!clear_target && !clear_zbuf) return D3DRM_OK_;
        VpParams vp{};
        D3DRMFrame *cam = nullptr;
        snapshot_vp(vp, &cam);
        D3DCOLOR bg = 0xFF000000u;
        if (cam) {
            if (clear_target) {
                D3DRMFrame *scene = cam->grab_root_scene();
                if (scene) {
                    { tt::SysvScopedLock l(scene->st_.mu); bg = scene->bg_color_; }
                    scene->release();
                }
            }
            cam->release();
        }
        if (clear_zbuf && vp.w && vp.h) {
            size_t npix = 0;
            if (tt::checked_mul((size_t)vp.w, (size_t)vp.h, &npix)) {
                std::vector<float> fresh;
                if (tt::try_vec_grow(fresh, npix)) {
                    fresh.assign(npix, 1.0f);
                    tt::SysvScopedLock l(st_.mu);
                    zbuf_.swap(fresh);
                    zbuf_w_ = vp.w; zbuf_h_ = vp.h;
                }
            }
        }
        if (!clear_target) return D3DRM_OK_;
        tt::IUnknown *rt = grab_target_surface();
        if (!rt) return D3DRM_OK_;
        tt::CallRefs refs;
        refs.hold(rt, d3drm_rel_unk);
        void *fnLock = nullptr, *fnUnlock = nullptr;
        if (tt_peek_com_slot(rt, 25, &fnLock) && tt_peek_com_slot(rt, 32, &fnUnlock, false)) {
            auto pLock = (HRESULT (WINAPI *)(void *, void *, D3DRM_DDSD1_ *, DWORD, HANDLE))fnLock;
            auto pUnlock = (HRESULT (WINAPI *)(void *, void *))fnUnlock;
            auto *sd = (D3DRM_DDSD1_ *)tt_heap_alloc(sizeof(D3DRM_DDSD1_), true);
            if (!sd) return E_OUTOFMEMORY;
            refs.hold(sd, tt_heap_free);
            sd->dwSize = D3DRM_SD1_SIZE;
            HRESULT lhr;
            { tt::AppCall app; lhr = pLock(rt, nullptr, sd, 1u /* DDLOCK_WAIT */, nullptr); }
            if (SUCCEEDED(lhr)) {
                LONG x0 = 0, y0 = 0, x1 = 0, y1 = 0;
                DWORD bpp = 0, rm = 0, gm = 0, bm = 0;
                if (d3drm_validate_locked_surface(*sd, vp.x, vp.y, vp.w, vp.h, x0, y0, x1, y1, bpp, rm, gm, bm)) {
                    uint32_t packed = d3drm_pack_ddpf(bg, bpp, rm, gm, bm);
                    for (LONG py = y0; py < y1; py++)
                        for (LONG px = x0; px < x1; px++)
                            d3drm_put_pixel((BYTE *)sd->lpSurface, sd->lPitch, bpp, px, py, packed);
                }
                { tt::AppCall app; pUnlock(rt, nullptr); }
            }
        }
        return D3DRM_OK_;
    }
    HRESULT render_impl(tt::IUnknown *frame_u)
    {
        if (!frame_u) return D3DRMERR_BADVALUE_;
        tt::CallRefs refs;
        addref();
        refs.hold(this, [](void *p) { static_cast<D3DRMViewport *>(p)->release(); });
        D3DRMFrame *root = D3DRMFrame::from_unknown(frame_u);
        if (!root) return D3DRM_OK_;
        VpParams vp{};
        snapshot_vp(vp);
        tt::Box<std::vector<SceneTri>, drop_scene_tris> tris;
        if (!tris) { root->release(); return E_OUTOFMEMORY; }
        D3DRMMATRIX4D_ ident;
        mat_identity(ident);
        collect_scene_tris(root, ident, *tris);
        root->release();

        D3DRMDevice *dev = nullptr;
        tt::IUnknown *rt = grab_target_surface(&dev);
        if (dev) refs.hold(dev, [](void *p) { static_cast<D3DRMDevice *>(p)->release(); });
        if (rt) refs.hold(rt, d3drm_rel_unk);

        DWORD drawn = 0;
        bool locked = false, valid_surf = false;
        D3DRM_DDSD1_ sd{};
        sd.dwSize = D3DRM_SD1_SIZE;
        HRESULT (WINAPI *pUnlock)(void *, void *) = nullptr;
        LONG vx0 = 0, vy0 = 0, vx1 = 0, vy1 = 0;
        DWORD bpp = 32u, rm = 0x00FF0000u, gm = 0x0000FF00u, bm = 0x000000FFu;
        void *fnLock = nullptr, *fnUnlock = nullptr;
        if (rt && tt_peek_com_slot(rt, 25, &fnLock) && tt_peek_com_slot(rt, 32, &fnUnlock, false)) {
            auto pLock = (HRESULT (WINAPI *)(void *, void *, D3DRM_DDSD1_ *, DWORD, HANDLE))fnLock;
            pUnlock = (HRESULT (WINAPI *)(void *, void *))fnUnlock;
            auto *sd_buf = (D3DRM_DDSD1_ *)tt_heap_alloc(sizeof(D3DRM_DDSD1_), true);
            if (!sd_buf) return E_OUTOFMEMORY;
            refs.hold(sd_buf, tt_heap_free);
            sd_buf->dwSize = D3DRM_SD1_SIZE;
            HRESULT lhr;
            { tt::AppCall app; lhr = pLock(rt, nullptr, sd_buf, 1u /* DDLOCK_WAIT */, nullptr); }
            if (SUCCEEDED(lhr)) {
                sd = *sd_buf;
                locked = true;
                valid_surf = d3drm_validate_locked_surface(sd, vp.x, vp.y, vp.w, vp.h, vx0, vy0, vx1, vy1, bpp, rm, gm, bm);
            }
            refs.undo(sd_buf);
        }
        /* Swap zbuf out once under st_.mu (zero per-pixel locking). */
        std::vector<float> local_z;
        DWORD zw = 0, zh = 0;
        if (valid_surf) {
            tt::SysvScopedLock l(st_.mu);
            local_z.swap(zbuf_);
            zw = zbuf_w_; zh = zbuf_h_;
        }

        for (const auto &t : *tris) {
            D3DRMVECTOR4D_ p0, p1, p2;
            vp_transform_pt(vp, t.w0, p0);
            vp_transform_pt(vp, t.w1, p1);
            vp_transform_pt(vp, t.w2, p2);
            if (p0.w <= 1e-5f || p1.w <= 1e-5f || p2.w <= 1e-5f) continue;
            float x0 = p0.x / p0.w, y0 = p0.y / p0.w, z0 = p0.z / p0.w;
            float x1 = p1.x / p1.w, y1 = p1.y / p1.w, z1 = p1.z / p1.w;
            float x2 = p2.x / p2.w, y2 = p2.y / p2.w, z2 = p2.z / p2.w;
            if (!isfinite(x0) || !isfinite(y0) || !isfinite(x1) || !isfinite(y1) || !isfinite(x2) || !isfinite(y2)) continue;
            float area = (x1 - x0) * (y2 - y0) - (y1 - y0) * (x2 - x0);
            if (fabsf(area) < 1e-5f) continue;
            drawn++;
            if (!valid_surf) continue;
            float fminx = std::max((float)vx0, std::min({ x0, x1, x2 }));
            float fmaxx = std::min((float)(vx1 - 1), std::max({ x0, x1, x2 }));
            float fminy = std::max((float)vy0, std::min({ y0, y1, y2 }));
            float fmaxy = std::min((float)(vy1 - 1), std::max({ y0, y1, y2 }));
            if (fminx > fmaxx || fminy > fmaxy) continue;
            LONG minx = std::max(vx0, (LONG)floorf(fminx));
            LONG maxx = std::min(vx1 - 1, (LONG)ceilf(fmaxx));
            LONG miny = std::max(vy0, (LONG)floorf(fminy));
            LONG maxy = std::min(vy1 - 1, (LONG)ceilf(fmaxy));
            uint32_t packed = d3drm_pack_ddpf(t.color, bpp, rm, gm, bm);
            float inv_a = 1.0f / area;
            for (LONG py = miny; py <= maxy; py++) {
                float fy = (float)py + 0.5f;
                for (LONG px = minx; px <= maxx; px++) {
                    float fx = (float)px + 0.5f;
                    float w0 = ((x1 - fx) * (y2 - fy) - (y1 - fy) * (x2 - fx)) * inv_a;
                    float w1 = ((x2 - fx) * (y0 - fy) - (y2 - fy) * (x0 - fx)) * inv_a;
                    float w2 = 1.0f - w0 - w1;
                    if (w0 < -1e-4f || w1 < -1e-4f || w2 < -1e-4f) continue;
                    float z = w0 * z0 + w1 * z1 + w2 * z2;
                    if (z < 0.0f || z > 1.0f) continue;
                    if (!local_z.empty()) {
                        LONG lx = px - vp.x, ly = py - vp.y;
                        if (lx >= 0 && ly >= 0 && (DWORD)lx < zw && (DWORD)ly < zh) {
                            size_t zi = (size_t)ly * zw + (size_t)lx;
                            if (zi < local_z.size()) {
                                if (z > local_z[zi]) continue;
                                local_z[zi] = z;
                            }
                        }
                    }
                    d3drm_put_pixel((BYTE *)sd.lpSurface, sd.lPitch, bpp, px, py, packed);
                }
            }
        }
        if (valid_surf && !local_z.empty()) {
            tt::SysvScopedLock l(st_.mu);
            if (zbuf_.empty()) zbuf_.swap(local_z);
        }
        std::vector<float>().swap(local_z);
        if (locked && pUnlock) { tt::AppCall app; pUnlock(rt, nullptr); }
        if (dev && drawn) dev->triangles_drawn_.fetch_add(drawn, std::memory_order_relaxed);
        return D3DRM_OK_;
    }
    HRESULT pick_impl(LONG x, LONG y, ID3DRMPickedArray **out)
    {
        if (!tt_probe_out_ptr((void **)out)) return D3DRMERR_BADVALUE_;
        VpParams vp{};
        D3DRMFrame *cam = nullptr;
        snapshot_vp(vp, &cam);
        std::vector<D3DRMPickEntry> entries;
        if (cam) {
            D3DRMFrame *scene = cam->grab_root_scene();
            cam->release();
            if (scene) {
                D3DRMVECTOR4D_ s_near{ (float)x + 0.5f, (float)y + 0.5f, 0.0f, 1.0f };
                D3DRMVECTOR4D_ s_far { (float)x + 0.5f, (float)y + 0.5f, 1.0f, 1.0f };
                D3DVECTOR_ p_near{}, p_far{};
                vp_inverse_transform_pt(vp, s_near, p_near);
                vp_inverse_transform_pt(vp, s_far, p_far);
                D3DVECTOR_ rdir{ p_far.x - p_near.x, p_far.y - p_near.y, p_far.z - p_near.z };
                float rlen = sqrtf(rdir.x * rdir.x + rdir.y * rdir.y + rdir.z * rdir.z);
                if (rlen > 1e-8f) {
                    rdir.x /= rlen; rdir.y /= rlen; rdir.z /= rlen;
                    std::vector<SceneTri> tris;
                    D3DRMMATRIX4D_ ident;
                    mat_identity(ident);
                    collect_scene_tris(scene, ident, tris);
                    struct HitRec { float dist; D3DRMPickEntry e; };
                    std::vector<HitRec> hits;
                    for (const auto &t : tris) {
                        D3DVECTOR_ e1{ t.w1.x - t.w0.x, t.w1.y - t.w0.y, t.w1.z - t.w0.z };
                        D3DVECTOR_ e2{ t.w2.x - t.w0.x, t.w2.y - t.w0.y, t.w2.z - t.w0.z };
                        D3DVECTOR_ h{ rdir.y * e2.z - rdir.z * e2.y, rdir.z * e2.x - rdir.x * e2.z, rdir.x * e2.y - rdir.y * e2.x };
                        float det = e1.x * h.x + e1.y * h.y + e1.z * h.z;
                        if (fabsf(det) < 1e-7f) continue;
                        float inv_det = 1.0f / det;
                        D3DVECTOR_ s{ p_near.x - t.w0.x, p_near.y - t.w0.y, p_near.z - t.w0.z };
                        float u = (s.x * h.x + s.y * h.y + s.z * h.z) * inv_det;
                        if (u < -1e-4f || u > 1.0001f) continue;
                        D3DVECTOR_ q{ s.y * e1.z - s.z * e1.y, s.z * e1.x - s.x * e1.z, s.x * e1.y - s.y * e1.x };
                        float vv = (rdir.x * q.x + rdir.y * q.y + rdir.z * q.z) * inv_det;
                        if (vv < -1e-4f || u + vv > 1.0001f) continue;
                        float dist = (e2.x * q.x + e2.y * q.y + e2.z * q.z) * inv_det;
                        if (dist < 0.0f || dist > rlen) continue;
                        D3DRMPickEntry pe{};
                        t.builder->addref();
                        t.frame->addref();
                        pe.visual = &t.builder->i2;
                        pe.frame = &t.frame->i2;
                        pe.desc.ulFaceIdx = t.face_idx;
                        pe.desc.lGroupIdx = 0;
                        pe.desc.vPosition = { p_near.x + rdir.x * dist, p_near.y + rdir.y * dist, p_near.z + rdir.z * dist };
                        pe.desc.dcColor = t.color;
                        if (!d3drm_vec_ready(hits)) {
                            t.builder->release();
                            t.frame->release();
                            for (auto &hr : hits) {
                                if (hr.e.visual) tt::com_release_safe(hr.e.visual);
                                if (hr.e.frame) tt::com_release_safe(hr.e.frame);
                            }
                            for (auto &tr : tris) { tr.builder->release(); tr.frame->release(); }
                            scene->release();
                            return E_OUTOFMEMORY;
                        }
                        hits.push_back({ dist, pe });
                    }
                    for (auto &t : tris) { t.builder->release(); t.frame->release(); }
                    std::sort(hits.begin(), hits.end(), [](const HitRec &a, const HitRec &b) { return a.dist < b.dist; });
                    if (!d3drm_vec_ready(entries, hits.size())) {
                        for (auto &hr : hits) {
                            if (hr.e.visual) tt::com_release_safe(hr.e.visual);
                            if (hr.e.frame) tt::com_release_safe(hr.e.frame);
                        }
                        scene->release();
                        return E_OUTOFMEMORY;
                    }
                    for (auto &hr : hits) entries.push_back(hr.e);
                }
                scene->release();
            }
        }
        auto *arr = new (std::nothrow) D3DRMPickedArray(IID_IDirect3DRMPickedArray_, false, std::move(entries));
        if (!arr) {
            for (auto &e : entries) {
                if (e.visual) tt::com_release_safe(e.visual);
                if (e.frame) tt::com_release_safe(e.frame);
            }
            return E_OUTOFMEMORY;
        }
        if (!d3drm_poke(out, static_cast<ID3DRMPickedArray *>(arr))) { arr->Release(); return D3DRMERR_BADVALUE_; }
        return D3DRM_OK_;
    }

    HRESULT init_impl(tt::IUnknown *dev, tt::IUnknown *cam, DWORD x, DWORD y, DWORD w, DWORD h)
    {
        if (!dev || !cam) return D3DRMERR_BADOBJECT_;
        tt::SelfPin self_pin(this);
        ComBoxPin<tt::IUnknown> nc(retain_com(cam));
        if (!nc) return E_OUTOFMEMORY;
        bool is_native_dev = false;
        {
            tt::SysvScopedLock l(g_d3drm_lock);
            D3DRMDevice *d = D3DRMDevice::from_unknown_locked(dev);
            if (d) {
                is_native_dev = true;
                DWORD dw = 0, dh = 0;
                { tt::SysvScopedLock dl(d->st_.mu); dw = d->width_; dh = d->height_; }
                if (dw > 0 && dh > 0 && ((uint64_t)x + w > dw || (uint64_t)y + h > dh)) return D3DRMERR_BADVALUE_;
            }
        }
        ComBoxPin<tt::IUnknown> nd;
        if (!is_native_dev) {
            nd.set(retain_com(dev));
            if (!nd) return E_OUTOFMEMORY;
        }
        bool attached_dev = false;
        {
            tt::SysvScopedLock l(g_d3drm_lock);
            D3DRMDevice *d = D3DRMDevice::from_unknown_locked(dev);
            if (d) {
                DWORD dw = 0, dh = 0;
                { tt::SysvScopedLock dl(d->st_.mu); dw = d->width_; dh = d->height_; }
                if (dw > 0 && dh > 0 && ((uint64_t)x + w > dw || (uint64_t)y + h > dh)) return D3DRMERR_BADVALUE_;
            }
            if (st_.ref.load(std::memory_order_acquire) > 0 && d && d != dev_obj_ &&
                !tt::try_vec_grow(d->viewports_, d->viewports_.size() + 1))
                return E_OUTOFMEMORY;
            if (dev_obj_) {
                auto &v = dev_obj_->viewports_;
                v.erase(std::remove(v.begin(), v.end(), this), v.end());
                dev_obj_ = nullptr;
            }
            if (st_.ref.load(std::memory_order_acquire) > 0 && d) {
                dev_obj_ = d;
                d->viewports_.push_back(this);
                attached_dev = true;
            }
        }
        if (attached_dev) nd.reset();
        else if (!nd) {
            nd.set(retain_com(dev));
            if (!nd) return E_OUTOFMEMORY;
        }
        ComBox<tt::IUnknown> oc;
        {
            tt::SysvScopedLock l(st_.mu);
            ComHolder<tt::IUnknown> *od_raw = device_.detach();
            oc = std::move(camera_);
            device_ = nd.take(); camera_ = nc.take();
            nd.set(od_raw);
            x_ = (LONG)x; y_ = (LONG)y; w_ = w; h_ = h;
            if (d3d_vp_) {
                tt::SysvScopedLock dl(d3d_vp_->mu_);
                d3d_vp_->x_ = x; d3d_vp_->y_ = y; d3d_vp_->w_ = w; d3d_vp_->h_ = h;
            }
        }
        return D3DRM_OK_;
    }
    HRESULT get_device_impl(tt::IUnknown **out)
    {
        if (!tt_probe_out_ptr((void **)out)) return D3DRMERR_BADVALUE_;
        tt::IUnknown *dev = nullptr;
        {
            tt::SysvScopedLock l(g_d3drm_lock);
            if (dev_obj_ && dev_obj_->st_.try_addref()) dev = &dev_obj_->i3;
        }
        if (dev) {
            if (!d3drm_poke(out, dev)) { dev->Release(); return D3DRMERR_BADVALUE_; }
            return D3DRM_OK_;
        }
        ComBoxPin<tt::IUnknown> cur;
        { tt::SysvScopedLock l(st_.mu); cur.set(ComBox<tt::IUnknown>(device_)); }
        if (cur && tt::com_addref_safe(cur.get())) {
            if (!d3drm_poke(out, cur.get())) { tt::com_release_safe(cur.get()); return D3DRMERR_BADVALUE_; }
        }
        return D3DRM_OK_;
    }
    HRESULT get_camera_impl(tt::IUnknown **out, bool v3)
    {
        if (!tt_probe_out_ptr((void **)out)) return D3DRMERR_BADVALUE_;
        ComBoxPin<tt::IUnknown> cur;
        { tt::SysvScopedLock l(st_.mu); cur.set(ComBox<tt::IUnknown>(camera_)); }
        if (!cur) return D3DRM_OK_;
        void *q = nullptr;
        if (d3drm_qi_safe(cur.get(), v3 ? IID_IDirect3DRMFrame3_ : IID_IDirect3DRMFrame_, &q) == D3DRM_OK_ && q) {
            if (!d3drm_poke(out, static_cast<tt::IUnknown *>(q))) {
                tt::com_release_safe(static_cast<tt::IUnknown *>(q));
                return D3DRMERR_BADVALUE_;
            }
            return D3DRM_OK_;
        }
        if (tt::com_addref_safe(cur.get())) {
            if (!d3drm_poke(out, cur.get())) { tt::com_release_safe(cur.get()); return D3DRMERR_BADVALUE_; }
        }
        return D3DRM_OK_;
    }

    struct I1 final : ID3DRMViewport {
        D3DRMViewport *v;
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return v->qi(iid, out); }
        ULONG WINAPI AddRef() override { return v->addref(); }
        ULONG WINAPI Release() override { return v->release(); }
        HRESULT WINAPI Clone(tt::IUnknown *o, const GUID &iid, void **out) override
        {
            if (o) return CLASS_E_NOAGGREGATION;
            if (!tt_probe_out_ptr(out)) return E_POINTER;
            auto *c = new (std::nothrow) D3DRMViewport();
            if (!c) return E_OUTOFMEMORY;
            {
                tt::SysvScopedLock l(v->st_.mu);
                c->x_ = v->x_; c->y_ = v->y_; c->w_ = v->w_; c->h_ = v->h_;
                c->front_ = v->front_; c->back_ = v->back_;
                c->left_ = v->left_; c->right_ = v->right_; c->bottom_ = v->bottom_; c->top_ = v->top_;
                c->uniform_ = v->uniform_; c->proj_ = v->proj_;
                c->camera_ = v->camera_; c->device_ = v->device_;
            }
            HRESULT hr = c->qi(iid, out);
            c->release();
            return hr;
        }
        D3DRM_OBJ_METHODS(v->st_, this)
        HRESULT WINAPI Init(tt::IUnknown *d, tt::IUnknown *c, DWORD x, DWORD y, DWORD w, DWORD h) override { return v->init_impl(d, c, x, y, w, h); }
        HRESULT WINAPI Clear() override { return v->clear_impl(3u); }
        HRESULT WINAPI Render(tt::IUnknown *f) override { return v->render_impl(f); }
        HRESULT WINAPI SetFront(D3DVALUE val) override { if (!(val > 0.0f)) return D3DRMERR_BADVALUE_; tt::ScopedLock l(v->st_.mu); v->front_ = val; return D3DRM_OK_; }
        HRESULT WINAPI SetBack(D3DVALUE val) override { if (!(val > 0.0f)) return D3DRMERR_BADVALUE_; tt::ScopedLock l(v->st_.mu); v->back_ = val; return D3DRM_OK_; }
        HRESULT WINAPI SetField(D3DVALUE val) override { if (!(val > 0.0f)) return D3DRMERR_BADVALUE_; tt::ScopedLock l(v->st_.mu); v->left_ = -val; v->right_ = val; v->bottom_ = -val; v->top_ = val; return D3DRM_OK_; }
        HRESULT WINAPI SetUniformScaling(BOOL u) override { tt::ScopedLock l(v->st_.mu); v->uniform_ = u ? TRUE : FALSE; return D3DRM_OK_; }
        HRESULT WINAPI SetCamera(tt::IUnknown *c) override { if (!c) return D3DRMERR_BADOBJECT_; tt::SelfPin sp(v); ComBox<tt::IUnknown> n = retain_com(c), o; if (!n) return E_OUTOFMEMORY; { tt::SysvScopedLock l(v->st_.mu); o = std::move(v->camera_); v->camera_ = std::move(n); } return D3DRM_OK_; }
        HRESULT WINAPI SetProjection(DWORD p) override { if (p > 3) return D3DRMERR_BADVALUE_; tt::ScopedLock l(v->st_.mu); v->proj_ = p; return D3DRM_OK_; }
        HRESULT WINAPI Transform(D3DRMVECTOR4D_ *d, D3DVECTOR_ *s) override
        {
            D3DVECTOR_ sv{};
            if (!d || !s || !tt_mem_writable(d, sizeof *d) || !tt_peek_copy(&sv, s, sizeof sv)) return E_INVALIDARG;
            VpParams vp{};
            v->snapshot_vp(vp);
            D3DRMVECTOR4D_ res{};
            vp_transform_pt(vp, sv, res);
            return tt_poke_copy(d, &res, sizeof res) ? D3DRM_OK_ : E_INVALIDARG;
        }
        HRESULT WINAPI InverseTransform(D3DVECTOR_ *d, D3DRMVECTOR4D_ *s) override
        {
            D3DRMVECTOR4D_ sv{};
            if (!d || !s || !tt_mem_writable(d, sizeof *d) || !tt_peek_copy(&sv, s, sizeof sv)) return E_INVALIDARG;
            VpParams vp{};
            v->snapshot_vp(vp);
            D3DVECTOR_ res{};
            vp_inverse_transform_pt(vp, sv, res);
            return tt_poke_copy(d, &res, sizeof res) ? D3DRM_OK_ : E_INVALIDARG;
        }
        HRESULT WINAPI Configure(LONG x, LONG y, DWORD w, DWORD h) override
        {
            if (!w || !h) return D3DRMERR_BADVALUE_;
            tt::ScopedLock l(v->st_.mu);
            v->x_ = x; v->y_ = y; v->w_ = w; v->h_ = h;
            if (v->d3d_vp_) v->d3d_vp_->set_rect((DWORD)x, (DWORD)y, w, h);
            return D3DRM_OK_;
        }
        HRESULT WINAPI ForceUpdate(DWORD, DWORD, DWORD, DWORD) override { return D3DRM_OK_; }
        HRESULT WINAPI SetPlane(D3DVALUE lf, D3DVALUE rt, D3DVALUE bt, D3DVALUE tp) override { tt::ScopedLock l(v->st_.mu); v->left_ = lf; v->right_ = rt; v->bottom_ = bt; v->top_ = tp; return D3DRM_OK_; }
        HRESULT WINAPI GetCamera(tt::IUnknown **out) override { return v->get_camera_impl(out, false); }
        HRESULT WINAPI GetDevice(tt::IUnknown **out) override { return v->get_device_impl(out); }
        HRESULT WINAPI GetPlane(D3DVALUE *lf, D3DVALUE *rt, D3DVALUE *bt, D3DVALUE *tp) override
        {
            if ((lf && !tt_mem_writable(lf, 4)) || (rt && !tt_mem_writable(rt, 4)) || (bt && !tt_mem_writable(bt, 4)) || (tp && !tt_mem_writable(tp, 4))) return E_INVALIDARG;
            uint32_t ll, lr, lb, lt;
            { tt::ScopedLock l(v->st_.mu); memcpy(&ll, &v->left_, 4); memcpy(&lr, &v->right_, 4); memcpy(&lb, &v->bottom_, 4); memcpy(&lt, &v->top_, 4); }
            if ((lf && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(lf), ll)) ||
                (rt && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(rt), lr)) ||
                (bt && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(bt), lb)) ||
                (tp && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(tp), lt)))
                return E_INVALIDARG;
            return D3DRM_OK_;
        }
        HRESULT WINAPI Pick(LONG x, LONG y, ID3DRMPickedArray **out) override { return v->pick_impl(x, y, out); }
        BOOL WINAPI GetUniformScaling() override { tt::ScopedLock l(v->st_.mu); return v->uniform_; }
        LONG WINAPI GetX() override { tt::ScopedLock l(v->st_.mu); return v->x_; }
        LONG WINAPI GetY() override { tt::ScopedLock l(v->st_.mu); return v->y_; }
        DWORD WINAPI GetWidth() override { tt::ScopedLock l(v->st_.mu); return v->w_; }
        DWORD WINAPI GetHeight() override { tt::ScopedLock l(v->st_.mu); return v->h_; }
        D3DVALUE WINAPI GetField() override { tt::ScopedLock l(v->st_.mu); return (v->right_ - v->left_) * 0.5f; }
        D3DVALUE WINAPI GetBack() override { tt::ScopedLock l(v->st_.mu); return v->back_; }
        D3DVALUE WINAPI GetFront() override { tt::ScopedLock l(v->st_.mu); return v->front_; }
        DWORD WINAPI GetProjection() override { tt::ScopedLock l(v->st_.mu); return v->proj_; }
        HRESULT WINAPI GetDirect3DViewport(tt::IUnknown **out) override
        {
            if (!tt_probe_out_ptr((void **)out)) return E_INVALIDARG;
            ComBox<D3DViewportImpl> vp;
            {
                tt::SysvScopedLock l(v->st_.mu);
                if (!v->d3d_vp_) {
                    D3DViewportImpl *dv = new (std::nothrow) D3DViewportImpl();
                    if (!dv) return E_OUTOFMEMORY;
                    dv->x_ = (DWORD)v->x_; dv->y_ = (DWORD)v->y_; dv->w_ = v->w_; dv->h_ = v->h_;
                    v->d3d_vp_ = adopt_com(dv);
                    if (!v->d3d_vp_) return E_OUTOFMEMORY;
                }
                vp = v->d3d_vp_;
            }
            vp->AddRef();
            if (!d3drm_poke(out, static_cast<tt::IUnknown *>(vp.get()))) { vp->Release(); return E_INVALIDARG; }
            return D3DRM_OK_;
        }
    } i1;

    struct I2 final : ID3DRMViewport2 {
        D3DRMViewport *v;
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return v->qi(iid, out); }
        ULONG WINAPI AddRef() override { return v->addref(); }
        ULONG WINAPI Release() override { return v->release(); }
        HRESULT WINAPI Clone(tt::IUnknown *o, const GUID &iid, void **out) override { return v->i1.Clone(o, iid, out); }
        D3DRM_OBJ_METHODS(v->st_, this)
        HRESULT WINAPI Init(tt::IUnknown *d, tt::IUnknown *c, DWORD x, DWORD y, DWORD w, DWORD h) override { return v->init_impl(d, c, x, y, w, h); }
        HRESULT WINAPI Clear(DWORD flags) override { return v->clear_impl(flags); }
        HRESULT WINAPI Render(tt::IUnknown *f) override { return v->i1.Render(f); }
        HRESULT WINAPI SetFront(D3DVALUE val) override { return v->i1.SetFront(val); }
        HRESULT WINAPI SetBack(D3DVALUE val) override { return v->i1.SetBack(val); }
        HRESULT WINAPI SetField(D3DVALUE val) override { return v->i1.SetField(val); }
        HRESULT WINAPI SetUniformScaling(BOOL u) override { return v->i1.SetUniformScaling(u); }
        HRESULT WINAPI SetCamera(tt::IUnknown *c) override { return v->i1.SetCamera(c); }
        HRESULT WINAPI SetProjection(DWORD p) override { return v->i1.SetProjection(p); }
        HRESULT WINAPI Transform(D3DRMVECTOR4D_ *d, D3DVECTOR_ *s) override { return v->i1.Transform(d, s); }
        HRESULT WINAPI InverseTransform(D3DVECTOR_ *d, D3DRMVECTOR4D_ *s) override { return v->i1.InverseTransform(d, s); }
        HRESULT WINAPI Configure(LONG x, LONG y, DWORD w, DWORD h) override { return v->i1.Configure(x, y, w, h); }
        HRESULT WINAPI ForceUpdate(DWORD a, DWORD b, DWORD c, DWORD d) override { return v->i1.ForceUpdate(a, b, c, d); }
        HRESULT WINAPI SetPlane(D3DVALUE a, D3DVALUE b, D3DVALUE c, D3DVALUE d) override { return v->i1.SetPlane(a, b, c, d); }
        HRESULT WINAPI GetCamera(tt::IUnknown **out) override { return v->get_camera_impl(out, true); }
        HRESULT WINAPI GetDevice(tt::IUnknown **out) override { return v->get_device_impl(out); }
        HRESULT WINAPI GetPlane(D3DVALUE *a, D3DVALUE *b, D3DVALUE *c, D3DVALUE *d) override { return v->i1.GetPlane(a, b, c, d); }
        HRESULT WINAPI Pick(LONG x, LONG y, ID3DRMPickedArray **out) override { return v->i1.Pick(x, y, out); }
        BOOL WINAPI GetUniformScaling() override { return v->i1.GetUniformScaling(); }
        LONG WINAPI GetX() override { return v->i1.GetX(); }
        LONG WINAPI GetY() override { return v->i1.GetY(); }
        DWORD WINAPI GetWidth() override { return v->i1.GetWidth(); }
        DWORD WINAPI GetHeight() override { return v->i1.GetHeight(); }
        D3DVALUE WINAPI GetField() override { return v->i1.GetField(); }
        D3DVALUE WINAPI GetBack() override { return v->i1.GetBack(); }
        D3DVALUE WINAPI GetFront() override { return v->i1.GetFront(); }
        DWORD WINAPI GetProjection() override { return v->i1.GetProjection(); }
        HRESULT WINAPI GetDirect3DViewport(tt::IUnknown **out) override { return v->i1.GetDirect3DViewport(out); }
        HRESULT WINAPI TransformVectors(DWORD cnt, D3DRMVECTOR4D_ *dst, D3DVECTOR_ *src) override
        {
            if (cnt && (!tt_probe_write_array(dst, cnt, sizeof(D3DRMVECTOR4D_)) || !tt_probe_read_array(src, cnt, sizeof(D3DVECTOR_))))
                return E_INVALIDARG;
            VpParams vp{};
            v->snapshot_vp(vp);
            for (DWORD i = 0; i < cnt; i++) {
                D3DVECTOR_ sv{};
                D3DRMVECTOR4D_ dv{};
                if (!tt_peek_copy(&sv, src + i, sizeof(sv))) return E_INVALIDARG;
                vp_transform_pt(vp, sv, dv);
                if (!tt_poke_copy(dst + i, &dv, sizeof(dv))) return E_INVALIDARG;
            }
            return D3DRM_OK_;
        }
        HRESULT WINAPI InverseTransformVectors(DWORD cnt, D3DVECTOR_ *dst, D3DRMVECTOR4D_ *src) override
        {
            if (cnt && (!tt_probe_write_array(dst, cnt, sizeof(D3DVECTOR_)) || !tt_probe_read_array(src, cnt, sizeof(D3DRMVECTOR4D_))))
                return E_INVALIDARG;
            VpParams vp{};
            v->snapshot_vp(vp);
            for (DWORD i = 0; i < cnt; i++) {
                D3DRMVECTOR4D_ sv{};
                D3DVECTOR_ dv{};
                if (!tt_peek_copy(&sv, src + i, sizeof(sv))) return E_INVALIDARG;
                vp_inverse_transform_pt(vp, sv, dv);
                if (!tt_poke_copy(dst + i, &dv, sizeof(dv))) return E_INVALIDARG;
            }
            return D3DRM_OK_;
        }
    } i2;

    D3DRMViewport() { i1.v = this; i2.v = this; }
    ~D3DRMViewport() = default;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<D3DRMViewport *>(p);
        if (!self || tt_unwind_ending) return;
        {
            tt::SysvScopedLock l(g_d3drm_lock);
            if (self->dev_obj_) {
                auto &v = self->dev_obj_->viewports_;
                v.erase(std::remove(v.begin(), v.end(), self), v.end());
                self->dev_obj_ = nullptr;
            }
        }
        if (self->st_.has_destroy_cbs() || self->d3d_vp_ || self->camera_ || self->device_) {
            tt::UnwindUndo retry(self, destroy);
            self->st_.drain_destroy_cbs(&self->i1);
            drain_combox(self->d3d_vp_);
            drain_combox(self->camera_);
            drain_combox(self->device_);
            retry.end();
        }
        delete self;
    }
    ULONG AddRef() { return addref(); }
    ULONG Release() { return release(); }
    ULONG addref() { return (ULONG)st_.ref.fetch_add(1, std::memory_order_relaxed) + 1; }
    ULONG release()
    {
        LONG r = st_.ref.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (r == 0) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }
    HRESULT qi(const GUID &iid, void **out)
    {
        if (!tt_com_qi_publish(out, nullptr)) return E_POINTER;
        GUID g{};
        if (!tt_probe_read_guid(tt_refiid_ptr(iid), &g)) return E_INVALIDARG;
        if (tt_guid_eq(g, IID_IUnknown_) || tt_guid_eq(g, IID_IDirect3DRMObject_) || tt_guid_eq(g, IID_IDirect3DRMViewport_)) {
            addref(); return tt_com_qi_publish_ref(out, &i1, &i1);
        }
        if (tt_guid_eq(g, IID_IDirect3DRMViewport2_)) { addref(); return tt_com_qi_publish_ref(out, &i2, &i2); }
        return CLASS_E_CLASSNOTAVAILABLE_;
    }
};

static std::vector<D3DRMDevice *> g_live_devices;
void D3DRMDevice::track_device(D3DRMDevice *d)
{
    tt::SysvScopedLock l(g_d3drm_lock);
    if (tt::try_vec_grow(g_live_devices, g_live_devices.size() + 1))
        g_live_devices.push_back(d);
}
void D3DRMDevice::untrack_device(D3DRMDevice *d)
{
    /* Caller holds g_d3drm_lock. */
    g_live_devices.erase(std::remove(g_live_devices.begin(), g_live_devices.end(), d), g_live_devices.end());
}
D3DRMDevice *D3DRMDevice::from_unknown_locked(tt::IUnknown *u)
{
    /* Caller holds g_d3drm_lock. */
    if (!u) return nullptr;
    for (auto *d : g_live_devices) {
        if (((void *)u == (void *)&d->i3 || (void *)u == (void *)&d->iwin) &&
            d->st_.ref.load(std::memory_order_acquire) > 0)
            return d;
    }
    return nullptr;
}
void D3DRMDevice::detach_viewports_locked()
{
    /* Caller holds g_d3drm_lock. */
    for (auto *vp : viewports_) {
        if (vp->dev_obj_ == this) vp->dev_obj_ = nullptr;
    }
    viewports_.clear();
}
HRESULT D3DRMDevice::get_viewports_impl(ID3DRMArray **out)
{
    if (!tt_probe_out_ptr((void **)out)) return E_INVALIDARG;
    std::vector<tt::IUnknown *> items;
    {
        tt::SysvScopedLock l(g_d3drm_lock);
        if (!tt::try_vec_grow(items, viewports_.size())) return E_OUTOFMEMORY;
        for (auto *vp : viewports_) {
            if (vp->st_.try_addref()) items.push_back(&vp->i1);
        }
    }
    auto *a = new (std::nothrow) D3DRMArray(IID_IDirect3DRMViewportArray_, std::move(items));
    if (!a) { for (auto *p : items) p->Release(); return E_OUTOFMEMORY; }
    if (!d3drm_poke(out, static_cast<ID3DRMArray *>(a))) { a->Release(); return E_INVALIDARG; }
    return D3DRM_OK_;
}

/* ------------------------------------------------------------------ Wrap, Animation, AnimationSet, UserVisual */

struct ID3DRMWrap : ID3DRMObject {
    virtual HRESULT WINAPI Init(DWORD, tt::IUnknown *, D3DVALUE, D3DVALUE, D3DVALUE, D3DVALUE, D3DVALUE, D3DVALUE, D3DVALUE, D3DVALUE, D3DVALUE, D3DVALUE, D3DVALUE, D3DVALUE, D3DVALUE) = 0;
    virtual HRESULT WINAPI Apply(tt::IUnknown *) = 0;
    virtual HRESULT WINAPI ApplyRelative(tt::IUnknown *, tt::IUnknown *) = 0;
};

class D3DRMWrap final : public ID3DRMWrap {
    ObjState st_{"Wrap"};
    DWORD type_ = 0;
    D3DVALUE ox_ = 0, oy_ = 0, oz_ = 0, dx_ = 0, dy_ = 0, dz_ = 1, ux_ = 0, uy_ = 1, uz_ = 0, ou_ = 0, ov_ = 0, su_ = 1, sv_ = 1;
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt_com_qi_publish(out, nullptr)) return E_POINTER;
        GUID g{};
        if (!tt_probe_read_guid(tt_refiid_ptr(iid), &g)) return E_INVALIDARG;
        if (tt_guid_eq(g, IID_IUnknown_) || tt_guid_eq(g, IID_IDirect3DRMObject_) || tt_guid_eq(g, IID_IDirect3DRMWrap_)) {
            AddRef(); return tt_com_qi_publish_ref(out, this, this);
        }
        return CLASS_E_CLASSNOTAVAILABLE_;
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<D3DRMWrap *>(p);
        if (!self || tt_unwind_ending) return;
        if (self->st_.has_destroy_cbs()) {
            tt::UnwindUndo retry(self, destroy);
            self->st_.drain_destroy_cbs(self);
            retry.end();
        }
        delete self;
    }
    ULONG WINAPI AddRef() override { return (ULONG)st_.ref.fetch_add(1, std::memory_order_relaxed) + 1; }
    ULONG WINAPI Release() override
    {
        LONG r = st_.ref.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (r == 0) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }
    HRESULT WINAPI Clone(tt::IUnknown *o, const GUID &iid, void **out) override
    {
        if (o) return CLASS_E_NOAGGREGATION;
        if (!tt_probe_out_ptr(out)) return E_POINTER;
        auto *w = new (std::nothrow) D3DRMWrap();
        if (!w) return E_OUTOFMEMORY;
        HRESULT hr = w->QueryInterface(iid, out); w->Release(); return hr;
    }
    D3DRM_OBJ_METHODS(st_, this)
    template <bool Sysv = false>
    HRESULT init_wrap(DWORD type, D3DVALUE ox, D3DVALUE oy, D3DVALUE oz,
                      D3DVALUE dx, D3DVALUE dy, D3DVALUE dz, D3DVALUE ux, D3DVALUE uy, D3DVALUE uz,
                      D3DVALUE ou, D3DVALUE ov, D3DVALUE su, D3DVALUE sv)
    {
        if (type > 5) return D3DRMERR_BADVALUE_;
        std::conditional_t<Sysv, tt::SysvScopedLock, tt::ScopedLock> l(st_.mu);
        type_ = type; ox_ = ox; oy_ = oy; oz_ = oz; dx_ = dx; dy_ = dy; dz_ = dz;
        ux_ = ux; uy_ = uy; uz_ = uz; ou_ = ou; ov_ = ov; su_ = su; sv_ = sv;
        return D3DRM_OK_;
    }
    HRESULT WINAPI Init(DWORD type, tt::IUnknown *, D3DVALUE ox, D3DVALUE oy, D3DVALUE oz,
                        D3DVALUE dx, D3DVALUE dy, D3DVALUE dz, D3DVALUE ux, D3DVALUE uy, D3DVALUE uz,
                        D3DVALUE ou, D3DVALUE ov, D3DVALUE su, D3DVALUE sv) override
    {
        return init_wrap<false>(type, ox, oy, oz, dx, dy, dz, ux, uy, uz, ou, ov, su, sv);
    }
    HRESULT WINAPI Apply(tt::IUnknown *obj) override { return obj ? D3DRM_OK_ : D3DRMERR_BADVALUE_; }
    HRESULT WINAPI ApplyRelative(tt::IUnknown *, tt::IUnknown *obj) override { return obj ? D3DRM_OK_ : D3DRMERR_BADVALUE_; }
};

struct ID3DRMAnimation2 : ID3DRMObject {
    virtual HRESULT WINAPI SetOptions(D3DRMANIMATIONOPTIONS) = 0;
    virtual HRESULT WINAPI AddRotateKey(D3DVALUE, D3DRMQUATERNION_ *) = 0;
    virtual HRESULT WINAPI AddPositionKey(D3DVALUE, D3DVALUE, D3DVALUE, D3DVALUE) = 0;
    virtual HRESULT WINAPI AddScaleKey(D3DVALUE, D3DVALUE, D3DVALUE, D3DVALUE) = 0;
    virtual HRESULT WINAPI DeleteKey(D3DVALUE) = 0;
    virtual HRESULT WINAPI SetFrame(tt::IUnknown *) = 0;
    virtual HRESULT WINAPI SetTime(D3DVALUE) = 0;
    virtual D3DRMANIMATIONOPTIONS WINAPI GetOptions() = 0;
    virtual HRESULT WINAPI GetFrame(tt::IUnknown **) = 0;
    virtual HRESULT WINAPI DeleteKeyByID(DWORD) = 0;
    virtual HRESULT WINAPI AddKey(D3DRMANIMATIONKEY_ *) = 0;
    virtual HRESULT WINAPI ModifyKey(D3DRMANIMATIONKEY_ *) = 0;
    virtual HRESULT WINAPI GetKeys(D3DVALUE, D3DVALUE, DWORD *, D3DRMANIMATIONKEY_ *) = 0;
};

class D3DRMAnimation final : public ID3DRMAnimation2 {
    ObjState st_{"Animation"};
    D3DRMANIMATIONOPTIONS opts_ = 0;
    ComBox<tt::IUnknown> frame_;
    DWORD next_id_ = 1;
    std::vector<D3DRMANIMATIONKEY_> keys_;
public:
    ~D3DRMAnimation() = default;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<D3DRMAnimation *>(p);
        if (!self || tt_unwind_ending) return;
        if (self->st_.has_destroy_cbs() || self->frame_) {
            tt::UnwindUndo retry(self, destroy);
            self->st_.drain_destroy_cbs(self);
            drain_combox(self->frame_);
            retry.end();
        }
        delete self;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt_com_qi_publish(out, nullptr)) return E_POINTER;
        GUID g{};
        if (!tt_probe_read_guid(tt_refiid_ptr(iid), &g)) return E_INVALIDARG;
        if (tt_guid_eq(g, IID_IUnknown_) || tt_guid_eq(g, IID_IDirect3DRMObject_) ||
            tt_guid_eq(g, IID_IDirect3DRMAnimation_) || tt_guid_eq(g, IID_IDirect3DRMAnimation2_)) {
            AddRef(); return tt_com_qi_publish_ref(out, this, this);
        }
        return CLASS_E_CLASSNOTAVAILABLE_;
    }
    ULONG WINAPI AddRef() override { return (ULONG)st_.ref.fetch_add(1, std::memory_order_relaxed) + 1; }
    ULONG WINAPI Release() override
    {
        LONG r = st_.ref.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (r == 0) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }
    HRESULT WINAPI Clone(tt::IUnknown *o, const GUID &iid, void **out) override
    {
        if (o) return CLASS_E_NOAGGREGATION;
        if (!tt_probe_out_ptr(out)) return E_POINTER;
        auto *a = new (std::nothrow) D3DRMAnimation();
        if (!a) return E_OUTOFMEMORY;
        bool oom = false;
        {
            tt::SysvScopedLock l(st_.mu);
            if (!tt::try_vec_grow(a->keys_, keys_.size())) {
                oom = true;
            } else {
                a->opts_ = opts_;
                a->keys_.assign(keys_.begin(), keys_.end());
            }
        }
        if (oom) { a->Release(); return E_OUTOFMEMORY; }
        HRESULT hr = a->QueryInterface(iid, out); a->Release(); return hr;
    }
    D3DRM_OBJ_METHODS(st_, this)
    HRESULT WINAPI SetOptions(D3DRMANIMATIONOPTIONS o) override { tt::ScopedLock l(st_.mu); opts_ = o; return D3DRM_OK_; }
    HRESULT WINAPI AddRotateKey(D3DVALUE t, D3DRMQUATERNION_ *q) override
    {
        D3DRMQUATERNION_ qv{};
        if (!q || !tt_peek_copy(&qv, q, sizeof qv)) return E_INVALIDARG;
        D3DRMANIMATIONKEY_ k = {}; k.dwSize = sizeof k; k.dwKeyType = D3DRMANIMATION_ROTATEKEY_; k.dvTime = t; k.dqRotateKey = qv;
        tt::SysvScopedLock l(st_.mu);
        if (!tt::try_vec_grow(keys_, keys_.size() + 1)) return E_OUTOFMEMORY;
        k.dwID = next_id_++; keys_.push_back(k); return D3DRM_OK_;
    }
    HRESULT WINAPI AddPositionKey(D3DVALUE t, D3DVALUE x, D3DVALUE y, D3DVALUE z) override
    {
        D3DRMANIMATIONKEY_ k = {}; k.dwSize = sizeof k; k.dwKeyType = D3DRMANIMATION_POSITIONKEY_; k.dvTime = t; k.dvPositionKey = { x, y, z };
        tt::SysvScopedLock l(st_.mu);
        if (!tt::try_vec_grow(keys_, keys_.size() + 1)) return E_OUTOFMEMORY;
        k.dwID = next_id_++; keys_.push_back(k); return D3DRM_OK_;
    }
    HRESULT WINAPI AddScaleKey(D3DVALUE t, D3DVALUE x, D3DVALUE y, D3DVALUE z) override
    {
        D3DRMANIMATIONKEY_ k = {}; k.dwSize = sizeof k; k.dwKeyType = D3DRMANIMATION_SCALEKEY_; k.dvTime = t; k.dvScaleKey = { x, y, z };
        tt::SysvScopedLock l(st_.mu);
        if (!tt::try_vec_grow(keys_, keys_.size() + 1)) return E_OUTOFMEMORY;
        k.dwID = next_id_++; keys_.push_back(k); return D3DRM_OK_;
    }
    HRESULT WINAPI DeleteKey(D3DVALUE t) override
    {
        tt::SysvScopedLock l(st_.mu);
        size_t before = keys_.size();
        keys_.erase(std::remove_if(keys_.begin(), keys_.end(), [&](const D3DRMANIMATIONKEY_ &k) { return k.dvTime == t; }), keys_.end());
        return keys_.size() < before ? D3DRM_OK_ : D3DRMERR_NOSUCHKEY_;
    }
    HRESULT WINAPI SetFrame(tt::IUnknown *f) override
    {
        tt::SelfPin self_pin(this);
        ComBox<tt::IUnknown> next = retain_com(f), old;
        if (f && !next) return E_OUTOFMEMORY;
        { tt::SysvScopedLock l(st_.mu); old = std::move(frame_); frame_ = std::move(next); }
        return D3DRM_OK_;
    }
    HRESULT WINAPI SetTime(D3DVALUE) override { return D3DRM_OK_; }
    D3DRMANIMATIONOPTIONS WINAPI GetOptions() override { tt::ScopedLock l(st_.mu); return opts_; }
    HRESULT WINAPI GetFrame(tt::IUnknown **out) override
    {
        if (!tt_probe_out_ptr((void **)out)) return E_INVALIDARG;
        ComBoxPin<tt::IUnknown> cur;
        { tt::SysvScopedLock l(st_.mu); cur.set(ComBox<tt::IUnknown>(frame_)); }
        if (cur && tt::com_addref_safe(cur.get())) {
            if (!d3drm_poke(out, cur.get())) { tt::com_release_safe(cur.get()); return E_INVALIDARG; }
        }
        return D3DRM_OK_;
    }
    HRESULT WINAPI DeleteKeyByID(DWORD id) override
    {
        tt::SysvScopedLock l(st_.mu);
        for (auto it = keys_.begin(); it != keys_.end(); ++it)
            if (it->dwID == id) { keys_.erase(it); return D3DRM_OK_; }
        return D3DRMERR_NOSUCHKEY_;
    }
    HRESULT WINAPI AddKey(D3DRMANIMATIONKEY_ *k) override
    {
        D3DRMANIMATIONKEY_ kv{};
        if (!k || !tt_peek_copy(&kv, k, sizeof kv) || kv.dwSize != sizeof kv) return D3DRMERR_BADVALUE_;
        tt::SysvScopedLock l(st_.mu);
        if (!tt::try_vec_grow(keys_, keys_.size() + 1)) return E_OUTOFMEMORY;
        if (!kv.dwID) kv.dwID = next_id_++;
        keys_.push_back(kv);
        return D3DRM_OK_;
    }
    HRESULT WINAPI TT_NOSP ModifyKey(D3DRMANIMATIONKEY_ *k) override
    {
        D3DRMANIMATIONKEY_ kv{};
        if (!k || !tt_peek_copy(&kv, k, sizeof kv) || kv.dwSize != sizeof kv) return D3DRMERR_BADVALUE_;
        tt::ScopedLock l(st_.mu);
        for (auto &e : keys_) if (e.dwID == kv.dwID) { e = kv; return D3DRM_OK_; }
        return D3DRMERR_NOSUCHKEY_;
    }
    HRESULT WINAPI GetKeys(D3DVALUE tmin, D3DVALUE tmax, DWORD *cnt, D3DRMANIMATIONKEY_ *out) override
    {
        DWORD want = 0;
        if (!cnt || !tt_mem_writable(cnt, 4) || !tt_peek_copy(&want, cnt, sizeof(want))) return E_INVALIDARG;
        std::vector<D3DRMANIMATIONKEY_> hit;
        {
            tt::SysvScopedLock l(st_.mu);
            for (const auto &k : keys_) {
                if (k.dvTime >= tmin && k.dvTime <= tmax) {
                    if (!tt::try_vec_grow(hit, hit.size() + 1)) return E_OUTOFMEMORY;
                    hit.push_back(k);
                }
            }
        }
        if (out) {
            DWORD n = std::min((DWORD)hit.size(), want);
            if (n && (!tt_probe_write_array(out, n, sizeof(D3DRMANIMATIONKEY_)) || !tt_poke_copy(out, hit.data(), (size_t)n * sizeof(D3DRMANIMATIONKEY_))))
                return E_INVALIDARG;
            if (!tt_poke_copy(cnt, &n, sizeof(n))) return E_INVALIDARG;
        } else {
            DWORD n = (DWORD)hit.size();
            if (!tt_poke_copy(cnt, &n, sizeof(n))) return E_INVALIDARG;
        }
        return D3DRM_OK_;
    }
};

struct ID3DRMAnimationSet2 : ID3DRMObject {
    virtual HRESULT WINAPI AddAnimation(tt::IUnknown *) = 0;
    virtual HRESULT WINAPI Load(void *, void *, D3DRMLOADOPTIONS, void *, void *, tt::IUnknown *) = 0;
    virtual HRESULT WINAPI DeleteAnimation(tt::IUnknown *) = 0;
    virtual HRESULT WINAPI SetTime(D3DVALUE) = 0;
    virtual HRESULT WINAPI GetAnimations(ID3DRMArray **) = 0;
};

class D3DRMAnimationSet final : public ID3DRMAnimationSet2 {
    ObjState st_{"AnimationSet"};
    std::vector<ComBox<tt::IUnknown>> anims_;
public:
    ~D3DRMAnimationSet() = default;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<D3DRMAnimationSet *>(p);
        if (!self || tt_unwind_ending) return;
        if (self->st_.has_destroy_cbs() || !self->anims_.empty()) {
            tt::UnwindUndo retry(self, destroy);
            self->st_.drain_destroy_cbs(self);
            drain_combox_vec(self->anims_);
            retry.end();
        }
        delete self;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt_com_qi_publish(out, nullptr)) return E_POINTER;
        GUID g{};
        if (!tt_probe_read_guid(tt_refiid_ptr(iid), &g)) return E_INVALIDARG;
        if (tt_guid_eq(g, IID_IUnknown_) || tt_guid_eq(g, IID_IDirect3DRMObject_) ||
            tt_guid_eq(g, IID_IDirect3DRMAnimationSet_) || tt_guid_eq(g, IID_IDirect3DRMAnimationSet2_)) {
            AddRef(); return tt_com_qi_publish_ref(out, this, this);
        }
        return CLASS_E_CLASSNOTAVAILABLE_;
    }
    ULONG WINAPI AddRef() override { return (ULONG)st_.ref.fetch_add(1, std::memory_order_relaxed) + 1; }
    ULONG WINAPI Release() override
    {
        LONG r = st_.ref.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (r == 0) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }
    HRESULT WINAPI Clone(tt::IUnknown *o, const GUID &iid, void **out) override
    {
        if (o) return CLASS_E_NOAGGREGATION;
        if (!tt_probe_out_ptr(out)) return E_POINTER;
        auto *s = new (std::nothrow) D3DRMAnimationSet();
        if (!s) return E_OUTOFMEMORY;
        HRESULT hr = s->QueryInterface(iid, out); s->Release(); return hr;
    }
    D3DRM_OBJ_METHODS(st_, this)
    HRESULT WINAPI AddAnimation(tt::IUnknown *a) override
    {
        if (!a) return D3DRMERR_BADVALUE_;
        tt::SelfPin self_pin(this);
        ComBox<tt::IUnknown> box = retain_com(a);
        if (!box) return E_OUTOFMEMORY;
        tt::SysvScopedLock l(st_.mu);
        bool exists = false;
        for (auto &e : anims_) if (e && e.get() == a) { exists = true; break; }
        if (!exists) {
            if (!tt::try_vec_grow(anims_, anims_.size() + 1)) return E_OUTOFMEMORY;
            anims_.push_back(std::move(box));
        }
        return D3DRM_OK_;
    }
    HRESULT WINAPI Load(void *src, void *oid, D3DRMLOADOPTIONS fl, void *, void *, tt::IUnknown *) override
    {
        XBuf xb;
        HRESULT hr = xfile_read_source(src, fl, xb);
        if (FAILED(hr)) return hr;
        std::vector<XNode> roots;
        hr = xfile_parse(xb.data, xb.len, roots);
        if (FAILED(hr)) return hr;
        (void)oid;
        for (const auto &n : roots) {
            if (n.type == "AnimationSet") {
                for (const auto &ch : n.children) {
                    if (ch.type == "Animation") {
                        auto *a = new (std::nothrow) D3DRMAnimation();
                        if (!a) return E_OUTOFMEMORY;
                        if (!ch.name.empty()) a->SetName(ch.name.c_str());
                        AddAnimation(a);
                        a->Release();
                    }
                }
            }
        }
        return D3DRM_OK_;
    }
    HRESULT WINAPI DeleteAnimation(tt::IUnknown *a) override
    {
        if (!a) return D3DRMERR_BADVALUE_;
        ComBox<tt::IUnknown> drop;
        {
            tt::ScopedLock l(st_.mu);
            for (auto it = anims_.begin(); it != anims_.end(); ++it) {
                if (*it && it->get() == a) { drop = std::move(*it); anims_.erase(it); break; }
            }
        }
        if (!drop) return D3DRMERR_NOTFOUND_;
        return D3DRM_OK_;
    }
    HRESULT WINAPI SetTime(D3DVALUE) override { return D3DRM_OK_; }
    HRESULT WINAPI GetAnimations(ID3DRMArray **out) override
    {
        if (!tt_probe_out_ptr((void **)out)) return E_INVALIDARG;
        HeapVecPin<ComBox<tt::IUnknown>> snap;
        if (!snap) return E_OUTOFMEMORY;
        {
            tt::SysvScopedLock l(st_.mu);
            if (!tt::try_vec_grow(snap.vec(), anims_.size())) return E_OUTOFMEMORY;
            snap.vec().assign(anims_.begin(), anims_.end());
        }
        return d3drm_make_array(IID_IDirect3DRMAnimationArray_, snap.vec(), out);
    }
};

struct ID3DRMShadow2 : ID3DRMObject {
    virtual HRESULT WINAPI Init(tt::IUnknown *visual, ID3DRMLight *light, D3DVALUE px, D3DVALUE py, D3DVALUE pz, D3DVALUE nx, D3DVALUE ny, D3DVALUE nz) = 0;
    virtual HRESULT WINAPI GetVisual(tt::IUnknown **visual) = 0;
    virtual HRESULT WINAPI SetVisual(tt::IUnknown *visual, DWORD flags) = 0;
    virtual HRESULT WINAPI GetLight(ID3DRMLight **light) = 0;
    virtual HRESULT WINAPI SetLight(ID3DRMLight *light, DWORD flags) = 0;
    virtual HRESULT WINAPI GetPlane(D3DVALUE *px, D3DVALUE *py, D3DVALUE *pz, D3DVALUE *nx, D3DVALUE *ny, D3DVALUE *nz) = 0;
    virtual HRESULT WINAPI SetPlane(D3DVALUE px, D3DVALUE py, D3DVALUE pz, D3DVALUE nx, D3DVALUE ny, D3DVALUE nz, DWORD flags) = 0;
    virtual HRESULT WINAPI GetOptions(DWORD *flags) = 0;
    virtual HRESULT WINAPI SetOptions(DWORD flags) = 0;
};

class D3DRMShadow final : public ID3DRMShadow2 {
    ObjState st_{"Shadow"};
    ComBox<tt::IUnknown> visual_;
    ComBox<ID3DRMLight> light_;
    D3DVECTOR_ pt_{ 0, 0, 0 }, norm_{ 0, 1, 0 };
    DWORD options_ = 0;
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt_com_qi_publish(out, nullptr)) return E_POINTER;
        GUID g{};
        if (!tt_probe_read_guid(tt_refiid_ptr(iid), &g)) return E_INVALIDARG;
        if (tt_guid_eq(g, IID_IUnknown_) || tt_guid_eq(g, IID_IDirect3DRMObject_) ||
            tt_guid_eq(g, IID_IDirect3DRMVisual_) || tt_guid_eq(g, IID_IDirect3DRMShadow_) ||
            tt_guid_eq(g, IID_IDirect3DRMShadow2_)) {
            AddRef(); return tt_com_qi_publish_ref(out, this, this);
        }
        return CLASS_E_CLASSNOTAVAILABLE_;
    }
    ~D3DRMShadow() = default;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<D3DRMShadow *>(p);
        if (!self || tt_unwind_ending) return;
        if (self->st_.has_destroy_cbs() || self->visual_ || self->light_) {
            tt::UnwindUndo retry(self, destroy);
            self->st_.drain_destroy_cbs(self);
            drain_combox(self->visual_);
            drain_combox(self->light_);
            retry.end();
        }
        delete self;
    }
    ULONG WINAPI AddRef() override { return (ULONG)st_.ref.fetch_add(1, std::memory_order_relaxed) + 1; }
    ULONG WINAPI Release() override { LONG r = st_.ref.fetch_sub(1, std::memory_order_acq_rel) - 1; if (r == 0) TT_COM_COLD(destroy(this)); return (ULONG)r; }
    HRESULT WINAPI Clone(tt::IUnknown *o, const GUID &iid, void **out) override
    {
        if (o) return CLASS_E_NOAGGREGATION;
        if (!tt_probe_out_ptr(out)) return E_POINTER;
        auto *c = new (std::nothrow) D3DRMShadow();
        if (!c) return E_OUTOFMEMORY;
        { tt::SysvScopedLock l(st_.mu); c->visual_ = visual_; c->light_ = light_; c->pt_ = pt_; c->norm_ = norm_; c->options_ = options_; }
        HRESULT hr = c->QueryInterface(iid, out); c->Release(); return hr;
    }
    D3DRM_OBJ_METHODS(st_, this)
    HRESULT WINAPI Init(tt::IUnknown *v, ID3DRMLight *lt, D3DVALUE px, D3DVALUE py, D3DVALUE pz, D3DVALUE nx, D3DVALUE ny, D3DVALUE nz) override
    {
        if (!v || !lt || !tt_probe_com_iface(v, 3, true) || !tt_probe_com_iface(lt, 3, true)) return D3DRMERR_BADOBJECT_;
        tt::SelfPin self_pin(this);
        ComBoxPin<tt::IUnknown> nv(retain_com(v));
        if (!nv) return E_OUTOFMEMORY;
        ComBoxPin<ID3DRMLight> nl(retain_com(lt));
        if (!nl) return E_OUTOFMEMORY;
        ComBox<ID3DRMLight> ol;
        {
            tt::SysvScopedLock l(st_.mu);
            ComHolder<tt::IUnknown> *ov_raw = visual_.detach();
            ol = std::move(light_);
            visual_ = nv.take(); light_ = nl.take();
            nv.set(ov_raw);
            pt_ = { px, py, pz }; norm_ = { nx, ny, nz };
        }
        return D3DRM_OK_;
    }
    HRESULT WINAPI GetVisual(tt::IUnknown **out) override
    {
        if (!tt_probe_out_ptr((void **)out)) return E_INVALIDARG;
        ComBoxPin<tt::IUnknown> v;
        { tt::SysvScopedLock l(st_.mu); v.set(ComBox<tt::IUnknown>(visual_)); }
        if (v && v.get()) {
            if (!tt::com_addref_safe(v.get())) return E_POINTER;
            if (!d3drm_poke(out, v.get())) { tt::com_release_safe(v.get()); return E_POINTER; }
        }
        return D3DRM_OK_;
    }
    HRESULT WINAPI SetVisual(tt::IUnknown *v, DWORD) override
    {
        if (v && !tt_probe_com_iface(v, 3, true)) return D3DRMERR_BADOBJECT_;
        tt::SelfPin self_pin(this);
        ComBox<tt::IUnknown> nv, ov;
        if (v) { nv = retain_com(v); if (!nv) return E_OUTOFMEMORY; }
        { tt::SysvScopedLock l(st_.mu); ov = std::move(visual_); visual_ = std::move(nv); }
        return D3DRM_OK_;
    }
    HRESULT WINAPI GetLight(ID3DRMLight **out) override
    {
        if (!tt_probe_out_ptr((void **)out)) return E_INVALIDARG;
        ComBoxPin<ID3DRMLight> lt;
        { tt::SysvScopedLock l(st_.mu); lt.set(ComBox<ID3DRMLight>(light_)); }
        if (lt && lt.get()) {
            if (!tt::com_addref_safe(lt.get())) return E_POINTER;
            if (!d3drm_poke(out, lt.get())) { tt::com_release_safe(lt.get()); return E_POINTER; }
        }
        return D3DRM_OK_;
    }
    HRESULT WINAPI SetLight(ID3DRMLight *lt, DWORD) override
    {
        if (lt && !tt_probe_com_iface(lt, 3, true)) return D3DRMERR_BADOBJECT_;
        tt::SelfPin self_pin(this);
        ComBox<ID3DRMLight> nl, ol;
        if (lt) { nl = retain_com(lt); if (!nl) return E_OUTOFMEMORY; }
        { tt::SysvScopedLock l(st_.mu); ol = std::move(light_); light_ = std::move(nl); }
        return D3DRM_OK_;
    }
    HRESULT WINAPI GetPlane(D3DVALUE *px, D3DVALUE *py, D3DVALUE *pz, D3DVALUE *nx, D3DVALUE *ny, D3DVALUE *nz) override
    {
        if ((px && !tt_mem_writable(px, sizeof(D3DVALUE))) || (py && !tt_mem_writable(py, sizeof(D3DVALUE))) ||
            (pz && !tt_mem_writable(pz, sizeof(D3DVALUE))) || (nx && !tt_mem_writable(nx, sizeof(D3DVALUE))) ||
            (ny && !tt_mem_writable(ny, sizeof(D3DVALUE))) || (nz && !tt_mem_writable(nz, sizeof(D3DVALUE))))
            return E_INVALIDARG;
        D3DVECTOR_ p{}, n{};
        { tt::ScopedLock l(st_.mu); p = pt_; n = norm_; }
        if ((px && !d3drm_poke(px, p.x)) || (py && !d3drm_poke(py, p.y)) || (pz && !d3drm_poke(pz, p.z)) ||
            (nx && !d3drm_poke(nx, n.x)) || (ny && !d3drm_poke(ny, n.y)) || (nz && !d3drm_poke(nz, n.z)))
            return E_INVALIDARG;
        return D3DRM_OK_;
    }
    HRESULT WINAPI SetPlane(D3DVALUE px, D3DVALUE py, D3DVALUE pz, D3DVALUE nx, D3DVALUE ny, D3DVALUE nz, DWORD) override
    {
        tt::ScopedLock l(st_.mu);
        pt_ = { px, py, pz };
        norm_ = { nx, ny, nz };
        return D3DRM_OK_;
    }
    HRESULT WINAPI GetOptions(DWORD *fl) override { if (!fl || !tt_mem_writable(fl, 4)) return E_INVALIDARG; DWORD v; { tt::ScopedLock l(st_.mu); v = options_; } return d3drm_poke(fl, v) ? D3DRM_OK_ : E_INVALIDARG; }
    HRESULT WINAPI SetOptions(DWORD fl) override { tt::ScopedLock l(st_.mu); options_ = fl; return D3DRM_OK_; }
};

struct ID3DRMProgressiveMesh : ID3DRMObject {
    virtual HRESULT WINAPI Load(void *src, void *oid, D3DRMLOADOPTIONS fl, void *cb, void *arg) = 0;
    virtual HRESULT WINAPI GetLoadStatus(void *status) = 0;
    virtual HRESULT WINAPI SetMinRenderDetail(D3DVALUE detail) = 0;
    virtual HRESULT WINAPI Abort(DWORD flags) = 0;
    virtual HRESULT WINAPI GetFaceDetail(DWORD *cnt) = 0;
    virtual HRESULT WINAPI GetVertexDetail(DWORD *cnt) = 0;
    virtual HRESULT WINAPI SetFaceDetail(DWORD cnt) = 0;
    virtual HRESULT WINAPI SetVertexDetail(DWORD cnt) = 0;
    virtual HRESULT WINAPI GetFaceDetailRange(DWORD *min_f, DWORD *max_f) = 0;
    virtual HRESULT WINAPI GetVertexDetailRange(DWORD *min_v, DWORD *max_v) = 0;
    virtual HRESULT WINAPI GetDetail(D3DVALUE *detail) = 0;
    virtual HRESULT WINAPI SetDetail(D3DVALUE detail) = 0;
    virtual HRESULT WINAPI RegisterEvents(HANDLE ev, DWORD flags, DWORD reserved) = 0;
    virtual HRESULT WINAPI CreateMesh(ID3DRMMesh **out) = 0;
    virtual HRESULT WINAPI Duplicate(ID3DRMProgressiveMesh **out) = 0;
    virtual HRESULT WINAPI GetBox(D3DRMBOX_ *box) = 0;
    virtual HRESULT WINAPI SetQuality(D3DRMRENDERQUALITY q) = 0;
    virtual HRESULT WINAPI GetQuality(D3DRMRENDERQUALITY *q) = 0;
};

class D3DRMProgressiveMesh final : public ID3DRMProgressiveMesh {
    ObjState st_{"ProgressiveMesh"};
    D3DVALUE detail_ = 1.0f, min_detail_ = 0.0f;
    DWORD face_detail_ = 0, vert_detail_ = 0;
    D3DRMRENDERQUALITY quality_ = D3DRMRENDER_GOURAUD_;
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt_com_qi_publish(out, nullptr)) return E_POINTER;
        GUID g{};
        if (!tt_probe_read_guid(tt_refiid_ptr(iid), &g)) return E_INVALIDARG;
        if (tt_guid_eq(g, IID_IUnknown_) || tt_guid_eq(g, IID_IDirect3DRMObject_) ||
            tt_guid_eq(g, IID_IDirect3DRMVisual_) || tt_guid_eq(g, IID_IDirect3DRMProgressiveMesh_)) {
            AddRef(); return tt_com_qi_publish_ref(out, this, this);
        }
        return CLASS_E_CLASSNOTAVAILABLE_;
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<D3DRMProgressiveMesh *>(p);
        if (!self || tt_unwind_ending) return;
        if (self->st_.has_destroy_cbs()) {
            tt::UnwindUndo retry(self, destroy);
            self->st_.drain_destroy_cbs(self);
            retry.end();
        }
        delete self;
    }
    ULONG WINAPI AddRef() override { return (ULONG)st_.ref.fetch_add(1, std::memory_order_relaxed) + 1; }
    ULONG WINAPI Release() override { LONG r = st_.ref.fetch_sub(1, std::memory_order_acq_rel) - 1; if (r == 0) TT_COM_COLD(destroy(this)); return (ULONG)r; }
    HRESULT WINAPI Clone(tt::IUnknown *o, const GUID &iid, void **out) override
    {
        if (o) return CLASS_E_NOAGGREGATION;
        if (!tt_probe_out_ptr(out)) return E_POINTER;
        auto *c = new (std::nothrow) D3DRMProgressiveMesh();
        if (!c) return E_OUTOFMEMORY;
        { tt::SysvScopedLock l(st_.mu); c->detail_ = detail_; c->min_detail_ = min_detail_; c->face_detail_ = face_detail_; c->vert_detail_ = vert_detail_; c->quality_ = quality_; }
        HRESULT hr = c->QueryInterface(iid, out); c->Release(); return hr;
    }
    D3DRM_OBJ_METHODS(st_, this)
    HRESULT WINAPI Load(void *src, void *, D3DRMLOADOPTIONS fl, void *, void *) override
    {
        XBuf xb;
        return xfile_read_source(src, fl, xb);
    }
    HRESULT WINAPI GetLoadStatus(void *st) override { DWORD sz = 0; if (!st || !tt_mem_writable(st, 4) || !tt_peek_copy(&sz, st, 4)) return E_INVALIDARG; if (sz >= 4 && sz <= 256 && tt_poke_zero(st, sz)) (void)tt_poke_copy(st, &sz, 4); return D3DRM_OK_; }
    HRESULT WINAPI SetMinRenderDetail(D3DVALUE d) override { tt::ScopedLock l(st_.mu); min_detail_ = d; return D3DRM_OK_; }
    HRESULT WINAPI Abort(DWORD) override { return D3DRM_OK_; }
    HRESULT WINAPI GetFaceDetail(DWORD *c) override { if (!c || !tt_mem_writable(c, 4)) return E_INVALIDARG; DWORD v; { tt::ScopedLock l(st_.mu); v = face_detail_; } return d3drm_poke(c, v) ? D3DRM_OK_ : E_INVALIDARG; }
    HRESULT WINAPI GetVertexDetail(DWORD *c) override { if (!c || !tt_mem_writable(c, 4)) return E_INVALIDARG; DWORD v; { tt::ScopedLock l(st_.mu); v = vert_detail_; } return d3drm_poke(c, v) ? D3DRM_OK_ : E_INVALIDARG; }
    HRESULT WINAPI SetFaceDetail(DWORD c) override { tt::ScopedLock l(st_.mu); face_detail_ = c; return D3DRM_OK_; }
    HRESULT WINAPI SetVertexDetail(DWORD c) override { tt::ScopedLock l(st_.mu); vert_detail_ = c; return D3DRM_OK_; }
    HRESULT WINAPI GetFaceDetailRange(DWORD *mn, DWORD *mx) override { if ((mn && !tt_mem_writable(mn, 4)) || (mx && !tt_mem_writable(mx, 4))) return E_INVALIDARG; DWORD v; { tt::ScopedLock l(st_.mu); v = face_detail_; } if ((mn && !d3drm_poke(mn, (DWORD)0)) || (mx && !d3drm_poke(mx, v))) return E_INVALIDARG; return D3DRM_OK_; }
    HRESULT WINAPI GetVertexDetailRange(DWORD *mn, DWORD *mx) override { if ((mn && !tt_mem_writable(mn, 4)) || (mx && !tt_mem_writable(mx, 4))) return E_INVALIDARG; DWORD v; { tt::ScopedLock l(st_.mu); v = vert_detail_; } if ((mn && !d3drm_poke(mn, (DWORD)0)) || (mx && !d3drm_poke(mx, v))) return E_INVALIDARG; return D3DRM_OK_; }
    HRESULT WINAPI GetDetail(D3DVALUE *d) override { if (!d || !tt_mem_writable(d, 4)) return E_INVALIDARG; D3DVALUE v; { tt::ScopedLock l(st_.mu); v = detail_; } return d3drm_poke(d, v) ? D3DRM_OK_ : E_INVALIDARG; }
    HRESULT WINAPI SetDetail(D3DVALUE d) override { if (d < 0.0f || d > 1.0f) return D3DRMERR_BADVALUE_; tt::ScopedLock l(st_.mu); detail_ = d; return D3DRM_OK_; }
    HRESULT WINAPI RegisterEvents(HANDLE, DWORD, DWORD) override { return D3DRM_OK_; }
    HRESULT WINAPI CreateMesh(ID3DRMMesh **out) override { if (!tt_probe_out_ptr((void **)out)) return E_INVALIDARG; auto *m = new (std::nothrow) D3DRMMesh(); if (!m) return E_OUTOFMEMORY; if (!d3drm_poke(out, static_cast<ID3DRMMesh *>(m))) { m->Release(); return E_INVALIDARG; } return D3DRM_OK_; }
    HRESULT WINAPI Duplicate(ID3DRMProgressiveMesh **out) override { return Clone(nullptr, IID_IDirect3DRMProgressiveMesh_, (void **)out); }
    HRESULT WINAPI GetBox(D3DRMBOX_ *box) override { return (box && tt_poke_zero(box, sizeof(*box))) ? D3DRM_OK_ : E_INVALIDARG; }
    HRESULT WINAPI SetQuality(D3DRMRENDERQUALITY q) override { tt::ScopedLock l(st_.mu); quality_ = q; return D3DRM_OK_; }
    HRESULT WINAPI GetQuality(D3DRMRENDERQUALITY *q) override { if (!q || !tt_mem_writable(q, 4)) return E_INVALIDARG; D3DRMRENDERQUALITY v; { tt::ScopedLock l(st_.mu); v = quality_; } return d3drm_poke(q, v) ? D3DRM_OK_ : E_INVALIDARG; }
};

struct ID3DRMClippedVisual : ID3DRMObject {
    virtual HRESULT WINAPI Init(tt::IUnknown *visual) = 0;
    virtual HRESULT WINAPI AddPlane(tt::IUnknown *ref, D3DVECTOR_ *pt, D3DVECTOR_ *norm, DWORD flags, DWORD *id) = 0;
    virtual HRESULT WINAPI DeletePlane(DWORD id, DWORD flags) = 0;
    virtual HRESULT WINAPI GetPlaneIDs(DWORD *cnt, DWORD *ids, DWORD flags) = 0;
    virtual HRESULT WINAPI GetPlane(DWORD id, tt::IUnknown *ref, D3DVECTOR_ *pt, D3DVECTOR_ *norm, DWORD flags) = 0;
    virtual HRESULT WINAPI SetPlane(DWORD id, tt::IUnknown *ref, D3DVECTOR_ *pt, D3DVECTOR_ *norm, DWORD flags) = 0;
};

class D3DRMClippedVisual final : public ID3DRMClippedVisual {
    struct Plane { DWORD id; D3DVECTOR_ pt, norm; };
    ObjState st_{"ClippedVisual"};
    ComBox<tt::IUnknown> visual_;
    std::vector<Plane> planes_;
    DWORD next_id_ = 1;
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt_com_qi_publish(out, nullptr)) return E_POINTER;
        GUID g{};
        if (!tt_probe_read_guid(tt_refiid_ptr(iid), &g)) return E_INVALIDARG;
        if (tt_guid_eq(g, IID_IUnknown_) || tt_guid_eq(g, IID_IDirect3DRMObject_) ||
            tt_guid_eq(g, IID_IDirect3DRMVisual_) || tt_guid_eq(g, IID_IDirect3DRMClippedVisual_)) {
            AddRef(); return tt_com_qi_publish_ref(out, this, this);
        }
        return CLASS_E_CLASSNOTAVAILABLE_;
    }
    ~D3DRMClippedVisual() = default;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<D3DRMClippedVisual *>(p);
        if (!self || tt_unwind_ending) return;
        if (self->st_.has_destroy_cbs() || self->visual_) {
            tt::UnwindUndo retry(self, destroy);
            self->st_.drain_destroy_cbs(self);
            drain_combox(self->visual_);
            retry.end();
        }
        delete self;
    }
    ULONG WINAPI AddRef() override { return (ULONG)st_.ref.fetch_add(1, std::memory_order_relaxed) + 1; }
    ULONG WINAPI Release() override { LONG r = st_.ref.fetch_sub(1, std::memory_order_acq_rel) - 1; if (r == 0) TT_COM_COLD(destroy(this)); return (ULONG)r; }
    HRESULT WINAPI Clone(tt::IUnknown *o, const GUID &iid, void **out) override
    {
        if (o) return CLASS_E_NOAGGREGATION;
        if (!tt_probe_out_ptr(out)) return E_POINTER;
        auto *c = new (std::nothrow) D3DRMClippedVisual();
        if (!c) return E_OUTOFMEMORY;
        bool oom = false;
        {
            tt::SysvScopedLock l(st_.mu);
            if (!tt::try_vec_grow(c->planes_, planes_.size())) {
                oom = true;
            } else {
                c->visual_ = visual_;
                c->planes_.assign(planes_.begin(), planes_.end());
                c->next_id_ = next_id_;
            }
        }
        if (oom) { c->Release(); return E_OUTOFMEMORY; }
        HRESULT hr = c->QueryInterface(iid, out); c->Release(); return hr;
    }
    D3DRM_OBJ_METHODS(st_, this)
    HRESULT WINAPI Init(tt::IUnknown *v) override
    {
        if (!v) return D3DRMERR_BADOBJECT_;
        tt::SelfPin self_pin(this);
        ComBox<tt::IUnknown> nv = retain_com(v), ov;
        if (!nv) return E_OUTOFMEMORY;
        { tt::SysvScopedLock l(st_.mu); ov = std::move(visual_); visual_ = std::move(nv); }
        return D3DRM_OK_;
    }
    HRESULT WINAPI AddPlane(tt::IUnknown *, D3DVECTOR_ *pt, D3DVECTOR_ *norm, DWORD, DWORD *id) override
    {
        D3DVECTOR_ p{}, n{};
        if (!pt || !norm || !id || !tt_probe_peek_copy(&p, pt, sizeof p) || !tt_probe_peek_copy(&n, norm, sizeof n) || !tt_mem_writable(id, 4))
            return E_INVALIDARG;
        DWORD pid = 0;
        {
            tt::SysvScopedLock l(st_.mu);
            if (!tt::try_vec_grow(planes_, planes_.size() + 1)) return E_OUTOFMEMORY;
            pid = next_id_++;
            planes_.push_back({ pid, p, n });
        }
        if (!tt_probe_poke_copy(id, &pid, sizeof pid)) {
            tt::SysvScopedLock l(st_.mu);
            for (auto it = planes_.begin(); it != planes_.end(); ++it) {
                if (it->id == pid) { planes_.erase(it); break; }
            }
            return E_INVALIDARG;
        }
        return D3DRM_OK_;
    }
    HRESULT WINAPI DeletePlane(DWORD id, DWORD) override
    {
        tt::SysvScopedLock l(st_.mu);
        for (auto it = planes_.begin(); it != planes_.end(); ++it) {
            if (it->id == id) { planes_.erase(it); return D3DRM_OK_; }
        }
        return D3DRMERR_NOTFOUND_;
    }
    HRESULT WINAPI GetPlaneIDs(DWORD *cnt, DWORD *ids, DWORD) override
    {
        DWORD want = 0;
        if (!cnt || !tt_mem_writable(cnt, 4) || !tt_peek_copy(&want, cnt, sizeof(want))) return E_INVALIDARG;
        std::vector<DWORD> snap;
        DWORD total = 0;
        {
            tt::SysvScopedLock l(st_.mu);
            total = (DWORD)planes_.size();
            if (ids) {
                DWORD n = std::min(want, total);
                if (!tt::try_vec_grow(snap, (size_t)n)) return E_OUTOFMEMORY;
                for (DWORD i = 0; i < n; ++i) snap.push_back(planes_[i].id);
            }
        }
        if (!ids) return tt_poke_copy(cnt, &total, sizeof(total)) ? D3DRM_OK_ : E_INVALIDARG;
        DWORD n = (DWORD)snap.size();
        if (n && (!tt_probe_write_array(ids, n, 4) || !tt_poke_copy(ids, snap.data(), (size_t)n * 4)))
            return E_INVALIDARG;
        return tt_poke_copy(cnt, &n, sizeof(n)) ? D3DRM_OK_ : E_INVALIDARG;
    }
    HRESULT WINAPI TT_NOSP GetPlane(DWORD id, tt::IUnknown *, D3DVECTOR_ *pt, D3DVECTOR_ *norm, DWORD) override
    {
        if ((pt && !tt_mem_writable(pt, sizeof(*pt))) || (norm && !tt_mem_writable(norm, sizeof(*norm)))) return E_INVALIDARG;
        bool found = false;
        D3DVECTOR_ lpt{}, lnorm{};
        {
            tt::ScopedLock l(st_.mu);
            for (const auto &p : planes_) {
                if (p.id == id) { lpt = p.pt; lnorm = p.norm; found = true; break; }
            }
        }
        if (!found) return D3DRMERR_NOTFOUND_;
        if ((pt && !tt_poke_copy(pt, &lpt, sizeof lpt)) || (norm && !tt_poke_copy(norm, &lnorm, sizeof lnorm))) return E_INVALIDARG;
        return D3DRM_OK_;
    }
    HRESULT WINAPI TT_NOSP SetPlane(DWORD id, tt::IUnknown *, D3DVECTOR_ *pt, D3DVECTOR_ *norm, DWORD) override
    {
        D3DVECTOR_ pv{}, nv{};
        if ((pt && !tt_peek_copy(&pv, pt, sizeof pv)) || (norm && !tt_peek_copy(&nv, norm, sizeof nv))) return E_INVALIDARG;
        tt::ScopedLock l(st_.mu);
        for (auto &p : planes_) {
            if (p.id == id) { if (pt) p.pt = pv; if (norm) p.norm = nv; return D3DRM_OK_; }
        }
        return D3DRMERR_NOTFOUND_;
    }
};

struct ID3DRMUserVisual : ID3DRMObject {
    virtual HRESULT WINAPI Init(D3DRMUSERVISUALCALLBACK_, void *) = 0;
};

class D3DRMUserVisual final : public ID3DRMUserVisual {
    ObjState st_{"UserVisual"};
    D3DRMUSERVISUALCALLBACK_ cb_ = nullptr;
    void *ctx_ = nullptr;
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt_com_qi_publish(out, nullptr)) return E_POINTER;
        GUID g{};
        if (!tt_probe_read_guid(tt_refiid_ptr(iid), &g)) return E_INVALIDARG;
        if (tt_guid_eq(g, IID_IUnknown_) || tt_guid_eq(g, IID_IDirect3DRMObject_) ||
            tt_guid_eq(g, IID_IDirect3DRMVisual_) || tt_guid_eq(g, IID_IDirect3DRMUserVisual_)) {
            AddRef(); return tt_com_qi_publish_ref(out, this, this);
        }
        return CLASS_E_CLASSNOTAVAILABLE_;
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<D3DRMUserVisual *>(p);
        if (!self || tt_unwind_ending) return;
        if (self->st_.has_destroy_cbs()) {
            tt::UnwindUndo retry(self, destroy);
            self->st_.drain_destroy_cbs(self);
            retry.end();
        }
        delete self;
    }
    ULONG WINAPI AddRef() override { return (ULONG)st_.ref.fetch_add(1, std::memory_order_relaxed) + 1; }
    ULONG WINAPI Release() override
    {
        LONG r = st_.ref.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (r == 0) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }
    HRESULT WINAPI Clone(tt::IUnknown *o, const GUID &iid, void **out) override
    {
        if (o) return CLASS_E_NOAGGREGATION;
        if (!tt_probe_out_ptr(out)) return E_POINTER;
        auto *u = new (std::nothrow) D3DRMUserVisual();
        if (!u) return E_OUTOFMEMORY;
        { tt::SysvScopedLock l(st_.mu); u->cb_ = cb_; u->ctx_ = ctx_; }
        HRESULT hr = u->QueryInterface(iid, out); u->Release(); return hr;
    }
    D3DRM_OBJ_METHODS(st_, this)
    template <bool Sysv = false>
    HRESULT init_uv(D3DRMUSERVISUALCALLBACK_ cb, void *ctx)
    {
        if (!cb) return D3DRMERR_BADVALUE_;
        std::conditional_t<Sysv, tt::SysvScopedLock, tt::ScopedLock> l(st_.mu);
        cb_ = cb; ctx_ = ctx; return D3DRM_OK_;
    }
    HRESULT WINAPI Init(D3DRMUSERVISUALCALLBACK_ cb, void *ctx) override
    {
        return init_uv<false>(cb, ctx);
    }
};

/* ------------------------------------------------------------------ Root IDirect3DRM / 2 / 3 */

struct ID3DRM1 : tt::IUnknown {
    virtual HRESULT WINAPI CreateObject(const GUID &, tt::IUnknown *, const GUID &, void **) = 0;
    virtual HRESULT WINAPI CreateFrame(tt::IUnknown *, void **) = 0;
    virtual HRESULT WINAPI CreateMesh(void **) = 0;
    virtual HRESULT WINAPI CreateMeshBuilder(void **) = 0;
    virtual HRESULT WINAPI CreateFace(void **) = 0;
    virtual HRESULT WINAPI CreateAnimation(void **) = 0;
    virtual HRESULT WINAPI CreateAnimationSet(void **) = 0;
    virtual HRESULT WINAPI CreateTexture(D3DRMIMAGE_ *, void **) = 0;
    virtual HRESULT WINAPI CreateLight(DWORD, D3DCOLOR, void **) = 0;
    virtual HRESULT WINAPI CreateLightRGB(DWORD, D3DVALUE, D3DVALUE, D3DVALUE, void **) = 0;
    virtual HRESULT WINAPI CreateMaterial(D3DVALUE, void **) = 0;
    virtual HRESULT WINAPI CreateDevice(DWORD, DWORD, void **) = 0;
    virtual HRESULT WINAPI CreateDeviceFromSurface(GUID *, tt::IUnknown *, tt::IUnknown *, void **) = 0;
    virtual HRESULT WINAPI CreateDeviceFromD3D(tt::IUnknown *, tt::IUnknown *, void **) = 0;
    virtual HRESULT WINAPI CreateDeviceFromClipper(tt::IUnknown *, GUID *, int, int, void **) = 0;
    virtual HRESULT WINAPI CreateTextureFromSurface(tt::IUnknown *, void **) = 0;
    virtual HRESULT WINAPI CreateShadow(tt::IUnknown *, ID3DRMLight *, D3DVALUE, D3DVALUE, D3DVALUE, D3DVALUE, D3DVALUE, D3DVALUE, void **) = 0;
    virtual HRESULT WINAPI CreateViewport(tt::IUnknown *, tt::IUnknown *, DWORD, DWORD, DWORD, DWORD, void **) = 0;
    virtual HRESULT WINAPI CreateWrap(DWORD, tt::IUnknown *, D3DVALUE, D3DVALUE, D3DVALUE, D3DVALUE, D3DVALUE, D3DVALUE, D3DVALUE, D3DVALUE, D3DVALUE, D3DVALUE, D3DVALUE, D3DVALUE, D3DVALUE, void **) = 0;
    virtual HRESULT WINAPI CreateUserVisual(D3DRMUSERVISUALCALLBACK_, void *, void **) = 0;
    virtual HRESULT WINAPI LoadTexture(const char *, void **) = 0;
    virtual HRESULT WINAPI LoadTextureFromResource(HANDLE, void **) = 0;
    virtual HRESULT WINAPI SetSearchPath(const char *) = 0;
    virtual HRESULT WINAPI AddSearchPath(const char *) = 0;
    virtual HRESULT WINAPI GetSearchPath(DWORD *, char *) = 0;
    virtual HRESULT WINAPI SetDefaultTextureColors(DWORD) = 0;
    virtual HRESULT WINAPI SetDefaultTextureShades(DWORD) = 0;
    virtual HRESULT WINAPI GetDevices(ID3DRMArray **) = 0;
    virtual HRESULT WINAPI GetNamedObject(const char *, void **) = 0;
    virtual HRESULT WINAPI EnumerateObjects(D3DRMOBJECTCALLBACK_, void *) = 0;
    virtual HRESULT WINAPI Load(void *, void *, GUID **, DWORD, D3DRMLOADOPTIONS, void *, void *, void *, void *, tt::IUnknown *) = 0;
    virtual HRESULT WINAPI Tick(D3DVALUE) = 0;
};

struct ID3DRM2 : tt::IUnknown {
    virtual HRESULT WINAPI CreateObject(const GUID &, tt::IUnknown *, const GUID &, void **) = 0;
    virtual HRESULT WINAPI CreateFrame(tt::IUnknown *, void **) = 0;
    virtual HRESULT WINAPI CreateMesh(void **) = 0;
    virtual HRESULT WINAPI CreateMeshBuilder(void **) = 0;
    virtual HRESULT WINAPI CreateFace(void **) = 0;
    virtual HRESULT WINAPI CreateAnimation(void **) = 0;
    virtual HRESULT WINAPI CreateAnimationSet(void **) = 0;
    virtual HRESULT WINAPI CreateTexture(D3DRMIMAGE_ *, void **) = 0;
    virtual HRESULT WINAPI CreateLight(DWORD, D3DCOLOR, void **) = 0;
    virtual HRESULT WINAPI CreateLightRGB(DWORD, D3DVALUE, D3DVALUE, D3DVALUE, void **) = 0;
    virtual HRESULT WINAPI CreateMaterial(D3DVALUE, void **) = 0;
    virtual HRESULT WINAPI CreateDevice(DWORD, DWORD, void **) = 0;
    virtual HRESULT WINAPI CreateDeviceFromSurface(GUID *, tt::IUnknown *, tt::IUnknown *, void **) = 0;
    virtual HRESULT WINAPI CreateDeviceFromD3D(tt::IUnknown *, tt::IUnknown *, void **) = 0;
    virtual HRESULT WINAPI CreateDeviceFromClipper(tt::IUnknown *, GUID *, int, int, void **) = 0;
    virtual HRESULT WINAPI CreateTextureFromSurface(tt::IUnknown *, void **) = 0;
    virtual HRESULT WINAPI CreateShadow(tt::IUnknown *, ID3DRMLight *, D3DVALUE, D3DVALUE, D3DVALUE, D3DVALUE, D3DVALUE, D3DVALUE, void **) = 0;
    virtual HRESULT WINAPI CreateViewport(tt::IUnknown *, tt::IUnknown *, DWORD, DWORD, DWORD, DWORD, void **) = 0;
    virtual HRESULT WINAPI CreateWrap(DWORD, tt::IUnknown *, D3DVALUE, D3DVALUE, D3DVALUE, D3DVALUE, D3DVALUE, D3DVALUE, D3DVALUE, D3DVALUE, D3DVALUE, D3DVALUE, D3DVALUE, D3DVALUE, D3DVALUE, void **) = 0;
    virtual HRESULT WINAPI CreateUserVisual(D3DRMUSERVISUALCALLBACK_, void *, void **) = 0;
    virtual HRESULT WINAPI LoadTexture(const char *, void **) = 0;
    virtual HRESULT WINAPI LoadTextureFromResource(HANDLE, const char *, const char *, void **) = 0;
    virtual HRESULT WINAPI SetSearchPath(const char *) = 0;
    virtual HRESULT WINAPI AddSearchPath(const char *) = 0;
    virtual HRESULT WINAPI GetSearchPath(DWORD *, char *) = 0;
    virtual HRESULT WINAPI SetDefaultTextureColors(DWORD) = 0;
    virtual HRESULT WINAPI SetDefaultTextureShades(DWORD) = 0;
    virtual HRESULT WINAPI GetDevices(ID3DRMArray **) = 0;
    virtual HRESULT WINAPI GetNamedObject(const char *, void **) = 0;
    virtual HRESULT WINAPI EnumerateObjects(D3DRMOBJECTCALLBACK_, void *) = 0;
    virtual HRESULT WINAPI Load(void *, void *, GUID **, DWORD, D3DRMLOADOPTIONS, void *, void *, void *, void *, tt::IUnknown *) = 0;
    virtual HRESULT WINAPI Tick(D3DVALUE) = 0;
    virtual HRESULT WINAPI CreateProgressiveMesh(void **) = 0;
};

struct ID3DRM3 : tt::IUnknown {
    virtual HRESULT WINAPI CreateObject(const GUID &, tt::IUnknown *, const GUID &, void **) = 0;
    virtual HRESULT WINAPI CreateFrame(tt::IUnknown *, void **) = 0;
    virtual HRESULT WINAPI CreateMesh(void **) = 0;
    virtual HRESULT WINAPI CreateMeshBuilder(void **) = 0;
    virtual HRESULT WINAPI CreateFace(void **) = 0;
    virtual HRESULT WINAPI CreateAnimation(void **) = 0;
    virtual HRESULT WINAPI CreateAnimationSet(void **) = 0;
    virtual HRESULT WINAPI CreateTexture(D3DRMIMAGE_ *, void **) = 0;
    virtual HRESULT WINAPI CreateLight(DWORD, D3DCOLOR, void **) = 0;
    virtual HRESULT WINAPI CreateLightRGB(DWORD, D3DVALUE, D3DVALUE, D3DVALUE, void **) = 0;
    virtual HRESULT WINAPI CreateMaterial(D3DVALUE, void **) = 0;
    virtual HRESULT WINAPI CreateDevice(DWORD, DWORD, void **) = 0;
    virtual HRESULT WINAPI CreateDeviceFromSurface(GUID *, tt::IUnknown *, tt::IUnknown *, DWORD, void **) = 0;
    virtual HRESULT WINAPI CreateDeviceFromD3D(tt::IUnknown *, tt::IUnknown *, void **) = 0;
    virtual HRESULT WINAPI CreateDeviceFromClipper(tt::IUnknown *, GUID *, int, int, void **) = 0;
    virtual HRESULT WINAPI CreateTextureFromSurface(tt::IUnknown *, void **) = 0;
    virtual HRESULT WINAPI CreateShadow(tt::IUnknown *, ID3DRMLight *, D3DVALUE, D3DVALUE, D3DVALUE, D3DVALUE, D3DVALUE, D3DVALUE, void **) = 0;
    virtual HRESULT WINAPI CreateViewport(tt::IUnknown *, tt::IUnknown *, DWORD, DWORD, DWORD, DWORD, void **) = 0;
    virtual HRESULT WINAPI CreateWrap(DWORD, tt::IUnknown *, D3DVALUE, D3DVALUE, D3DVALUE, D3DVALUE, D3DVALUE, D3DVALUE, D3DVALUE, D3DVALUE, D3DVALUE, D3DVALUE, D3DVALUE, D3DVALUE, D3DVALUE, void **) = 0;
    virtual HRESULT WINAPI CreateUserVisual(D3DRMUSERVISUALCALLBACK_, void *, void **) = 0;
    virtual HRESULT WINAPI LoadTexture(const char *, void **) = 0;
    virtual HRESULT WINAPI LoadTextureFromResource(HANDLE, const char *, const char *, void **) = 0;
    virtual HRESULT WINAPI SetSearchPath(const char *) = 0;
    virtual HRESULT WINAPI AddSearchPath(const char *) = 0;
    virtual HRESULT WINAPI GetSearchPath(DWORD *, char *) = 0;
    virtual HRESULT WINAPI SetDefaultTextureColors(DWORD) = 0;
    virtual HRESULT WINAPI SetDefaultTextureShades(DWORD) = 0;
    virtual HRESULT WINAPI GetDevices(ID3DRMArray **) = 0;
    virtual HRESULT WINAPI GetNamedObject(const char *, void **) = 0;
    virtual HRESULT WINAPI EnumerateObjects(D3DRMOBJECTCALLBACK_, void *) = 0;
    virtual HRESULT WINAPI Load(void *, void *, GUID **, DWORD, D3DRMLOADOPTIONS, void *, void *, void *, void *, tt::IUnknown *) = 0;
    virtual HRESULT WINAPI Tick(D3DVALUE) = 0;
    virtual HRESULT WINAPI CreateProgressiveMesh(void **) = 0;
    virtual HRESULT WINAPI RegisterClient(const GUID &, DWORD *) = 0;
    virtual HRESULT WINAPI UnregisterClient(const GUID &) = 0;
    virtual HRESULT WINAPI CreateClippedVisual(tt::IUnknown *, void **) = 0;
    virtual HRESULT WINAPI SetOptions(DWORD) = 0;
    virtual HRESULT WINAPI GetOptions(DWORD *) = 0;
};

class Direct3DRM final {
public:
    std::atomic<LONG> total_ref_{1}, ref1_{1}, ref2_{0}, ref3_{0};
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::string search_path_;
    DWORD def_tex_colors_ = 8, def_tex_shades_ = 16;
    DWORD options_ = 1 /* D3DRMOPTIONS_LEFTHANDED */;
    DWORD next_client_id_ = 1;
    std::vector<std::pair<GUID, DWORD>> clients_;
    std::vector<D3DRMDevice *> devices_;   /* weak pointers guarded by g_d3drm_lock */
    std::vector<D3DRMTexture *> textures_; /* weak pointers guarded by g_d3drm_lock */

    Direct3DRM() { i1.r = this; i2.r = this; i3.r = this; g_dll_objects.fetch_add(1, std::memory_order_relaxed); }
    ~Direct3DRM()
    {
        {
            tt::SysvScopedLock l(g_d3drm_lock);
            for (auto *d : devices_) {
                if (d->owner_ == this) d->owner_ = nullptr;
            }
            devices_.clear();
            for (auto *t : textures_) {
                if (t->creator_ == this) t->creator_ = nullptr;
            }
            textures_.clear();
        }
        pthread_mutex_destroy(&mu_);
        g_dll_objects.fetch_sub(1, std::memory_order_relaxed);
    }
    void attach_device(D3DRMDevice *d)
    {
        tt::SysvScopedLock l(g_d3drm_lock);
        if (d->owner_) d->detach_owner_locked();
        if (tt::try_vec_grow(devices_, devices_.size() + 1)) {
            d->owner_ = this;
            devices_.push_back(d);
        }
    }
    void attach_texture(D3DRMTexture *t)
    {
        tt::SysvScopedLock l(g_d3drm_lock);
        if (t->creator_) t->detach_creator_locked();
        if (tt::try_vec_grow(textures_, textures_.size() + 1)) {
            t->creator_ = this;
            textures_.push_back(t);
        }
    }
    bool try_addref_i1()
    {
        LONG cur = total_ref_.load(std::memory_order_acquire);
        while (cur > 0) {
            if (total_ref_.compare_exchange_weak(cur, cur + 1, std::memory_order_acq_rel, std::memory_order_acquire)) {
                ref1_.fetch_add(1, std::memory_order_relaxed);
                return true;
            }
        }
        return false;
    }
    ULONG addref_if(std::atomic<LONG> &r)
    {
        total_ref_.fetch_add(1, std::memory_order_relaxed);
        return (ULONG)r.fetch_add(1, std::memory_order_relaxed) + 1;
    }
    ULONG release_if(std::atomic<LONG> &r)
    {
        LONG ir = r.fetch_sub(1, std::memory_order_acq_rel) - 1;
        LONG tot = total_ref_.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (tot == 0) TT_COM_DELETE_THIS();
        return (ULONG)ir;
    }
    HRESULT qi(const GUID &iid, void **out)
    {
        if (!tt_com_qi_publish(out, nullptr)) return E_POINTER;
        GUID g{};
        if (!tt_probe_read_guid(tt_refiid_ptr(iid), &g)) return E_INVALIDARG;
        if (tt_guid_eq(g, IID_IUnknown_) || tt_guid_eq(g, IID_IDirect3DRM_)) { addref_if(ref1_); return tt_com_qi_publish_ref(out, &i1, &i1); }
        if (tt_guid_eq(g, IID_IDirect3DRM2_)) { addref_if(ref2_); return tt_com_qi_publish_ref(out, &i2, &i2); }
        if (tt_guid_eq(g, IID_IDirect3DRM3_)) { addref_if(ref3_); return tt_com_qi_publish_ref(out, &i3, &i3); }
        return CLASS_E_CLASSNOTAVAILABLE_;
    }

    D3DRMFrame *new_frame(tt::IUnknown *parent)
    {
        auto *f = new (std::nothrow) D3DRMFrame();
        if (!f) return nullptr;
        if (parent) {
            D3DRMFrame *pf = D3DRMFrame::from_unknown(parent);
            if (pf) {
                pf->add_child(&f->i2);
                pf->release();
            }
        }
        return f;
    }

    HRESULT create_object(const GUID &clsid, tt::IUnknown *outer, const GUID &iid, void **out)
    {
        if (!tt_probe_out_ptr(out)) return D3DRMERR_BADVALUE_;
        GUID c{}, g{};
        if (!tt_probe_guid_ref(clsid, &c) || !tt_probe_guid_ref(iid, &g)) return D3DRMERR_BADVALUE_;
        if (outer) return CLASS_E_NOAGGREGATION;
        if (tt_guid_eq(c, CLSID_CDirect3DRMDevice_)) {
            auto *o = new (std::nothrow) D3DRMDevice();
            if (!o) return E_OUTOFMEMORY;
            HRESULT hr = o->qi(g, out);
            o->release();
            return hr;
        }
        if (tt_guid_eq(c, CLSID_CDirect3DRMViewport_)) {
            auto *o = new (std::nothrow) D3DRMViewport();
            if (!o) return E_OUTOFMEMORY;
            HRESULT hr = o->qi(g, out);
            o->release();
            return hr;
        }
        if (tt_guid_eq(c, CLSID_CDirect3DRMFrame_)) {
            auto *o = new_frame(nullptr);
            if (!o) return E_OUTOFMEMORY;
            addref_if(ref1_); o->st_.d3drm_ref = this;
            HRESULT hr = o->qi(g, out);
            o->release();
            return hr;
        }
        if (tt_guid_eq(c, CLSID_CDirect3DRMMesh_)) {
            auto *o = new (std::nothrow) D3DRMMesh();
            if (!o) return E_OUTOFMEMORY;
            addref_if(ref1_); o->attach_d3drm(this);
            HRESULT hr = o->QueryInterface(g, out);
            o->Release();
            return hr;
        }
        if (tt_guid_eq(c, CLSID_CDirect3DRMMeshBuilder_)) {
            auto *o = new (std::nothrow) D3DRMMeshBuilder();
            if (!o) return E_OUTOFMEMORY;
            addref_if(ref1_); o->st_.d3drm_ref = this;
            HRESULT hr = o->qi(g, out);
            o->release();
            return hr;
        }
        if (tt_guid_eq(c, CLSID_CDirect3DRMFace_)) {
            auto *o = new (std::nothrow) D3DRMFace();
            if (!o) return E_OUTOFMEMORY;
            HRESULT hr = o->QueryInterface(g, out);
            o->Release();
            return hr;
        }
        if (tt_guid_eq(c, CLSID_CDirect3DRMLight_)) {
            auto *o = new (std::nothrow) D3DRMLight();
            if (!o) return E_OUTOFMEMORY;
            addref_if(ref1_); o->attach_d3drm(this);
            HRESULT hr = o->QueryInterface(g, out);
            o->Release();
            return hr;
        }
        if (tt_guid_eq(c, CLSID_CDirect3DRMTexture_)) {
            auto *o = new (std::nothrow) D3DRMTexture();
            if (!o) return E_OUTOFMEMORY;
            if (tt_guid_eq(g, IID_IDirect3DRMTexture_)) o->flip_y_ = true;
            attach_texture(o);
            HRESULT hr = o->qi(g, out);
            o->release();
            return hr;
        }
        if (tt_guid_eq(c, CLSID_CDirect3DRMWrap_)) {
            auto *o = new (std::nothrow) D3DRMWrap();
            if (!o) return E_OUTOFMEMORY;
            HRESULT hr = o->QueryInterface(g, out);
            o->Release();
            return hr;
        }
        if (tt_guid_eq(c, CLSID_CDirect3DRMMaterial_)) {
            auto *o = new (std::nothrow) D3DRMMaterial();
            if (!o) return E_OUTOFMEMORY;
            addref_if(ref1_); o->attach_d3drm(this);
            HRESULT hr = o->QueryInterface(g, out);
            o->Release();
            return hr;
        }
        if (tt_guid_eq(c, CLSID_CDirect3DRMAnimation_)) {
            auto *o = new (std::nothrow) D3DRMAnimation();
            if (!o) return E_OUTOFMEMORY;
            addref_if(ref1_); o->attach_d3drm(this);
            HRESULT hr = o->QueryInterface(g, out);
            o->Release();
            return hr;
        }
        if (tt_guid_eq(c, CLSID_CDirect3DRMAnimationSet_)) {
            auto *o = new (std::nothrow) D3DRMAnimationSet();
            if (!o) return E_OUTOFMEMORY;
            HRESULT hr = o->QueryInterface(g, out);
            o->Release();
            return hr;
        }
        if (tt_guid_eq(c, CLSID_CDirect3DRMUserVisual_)) {
            auto *o = new (std::nothrow) D3DRMUserVisual();
            if (!o) return E_OUTOFMEMORY;
            HRESULT hr = o->QueryInterface(g, out);
            o->Release();
            return hr;
        }
        return (HRESULT)0x80040110u /* CLASSFACTORY_E_FIRST */;
    }

    HRESULT create_frame(tt::IUnknown *parent, void **out, bool v3)
    {
        if (!tt_probe_out_ptr(out)) return E_INVALIDARG;
        auto *f = new_frame(parent);
        if (!f) return E_OUTOFMEMORY;
        if (!d3drm_poke(out, v3 ? (void *)&f->i3 : (void *)&f->i2)) {
            if (parent) {
                if (D3DRMFrame *pf = D3DRMFrame::from_unknown(parent)) {
                    pf->del_child(&f->i2);
                    pf->release();
                }
            }
            f->release();
            return E_INVALIDARG;
        }
        return D3DRM_OK_;
    }
    HRESULT create_mesh(void **out)
    {
        if (!tt_probe_out_ptr(out)) return E_INVALIDARG;
        auto *m = new (std::nothrow) D3DRMMesh();
        if (!m) return E_OUTOFMEMORY;
        if (!d3drm_poke(out, (void *)m)) { m->Release(); return E_INVALIDARG; }
        return D3DRM_OK_;
    }
    HRESULT create_mesh_builder(void **out, bool v3)
    {
        if (!tt_probe_out_ptr(out)) return E_INVALIDARG;
        auto *b = new (std::nothrow) D3DRMMeshBuilder();
        if (!b) return E_OUTOFMEMORY;
        if (!d3drm_poke(out, v3 ? (void *)&b->i3 : (void *)&b->i2)) { b->i2.Release(); return E_INVALIDARG; }
        return D3DRM_OK_;
    }
    HRESULT create_face(void **out)
    {
        if (!tt_probe_out_ptr(out)) return E_INVALIDARG;
        auto *f = new (std::nothrow) D3DRMFace();
        if (!f) return E_OUTOFMEMORY;
        if (!d3drm_poke(out, (void *)f)) { f->Release(); return E_INVALIDARG; }
        return D3DRM_OK_;
    }
    HRESULT create_animation(void **out)
    {
        if (!tt_probe_out_ptr(out)) return E_INVALIDARG;
        auto *a = new (std::nothrow) D3DRMAnimation();
        if (!a) return E_OUTOFMEMORY;
        if (!d3drm_poke(out, (void *)a)) { a->Release(); return E_INVALIDARG; }
        return D3DRM_OK_;
    }
    HRESULT create_animation_set(void **out)
    {
        if (!tt_probe_out_ptr(out)) return E_INVALIDARG;
        auto *s = new (std::nothrow) D3DRMAnimationSet();
        if (!s) return E_OUTOFMEMORY;
        if (!d3drm_poke(out, (void *)s)) { s->Release(); return E_INVALIDARG; }
        return D3DRM_OK_;
    }
    HRESULT load_texture(const char *fn, void **out, int ver)
    {
        if (!tt_probe_out_ptr(out)) return D3DRMERR_BADVALUE_;
        if (!fn) return (ver == 1) ? D3DRMERR_BADVALUE_ : D3DRMERR_FILENOTFOUND_;
        auto *t = new (std::nothrow) D3DRMTexture();
        if (!t) return E_OUTOFMEMORY;
        t->flip_y_ = (ver == 1);
        attach_texture(t);
        HRESULT hr = t->init_file(fn, true);
        if (hr != D3DRM_OK_) { t->release(); return hr; }
        if (!d3drm_poke(out, (ver == 3) ? (void *)&t->i3 : (void *)&t->i2)) { t->release(); return D3DRMERR_BADVALUE_; }
        return D3DRM_OK_;
    }
    HRESULT create_texture(D3DRMIMAGE_ *img, void **out, bool v3)
    {
        if (!tt_probe_out_ptr(out)) return D3DRMERR_BADVALUE_;
        auto *t = new (std::nothrow) D3DRMTexture();
        if (!t) return E_OUTOFMEMORY;
        attach_texture(t);
        HRESULT hr = t->init_image<true>(img);
        if (hr != D3DRM_OK_) { t->release(); return hr; }
        if (!d3drm_poke(out, v3 ? (void *)&t->i3 : (void *)&t->i2)) { t->release(); return D3DRMERR_BADVALUE_; }
        return D3DRM_OK_;
    }
    HRESULT create_texture_from_surface(tt::IUnknown *surf, void **out, bool v3)
    {
        if (!tt_probe_out_ptr(out)) return D3DRMERR_BADVALUE_;
        auto *t = new (std::nothrow) D3DRMTexture();
        if (!t) return E_OUTOFMEMORY;
        tt::CallRefs refs;
        refs.hold(t, [](void *p) { static_cast<D3DRMTexture *>(p)->release(); });
        attach_texture(t);
        HRESULT hr = t->init_surface(surf);
        if (hr != D3DRM_OK_) return hr;
        if (!d3drm_poke(out, v3 ? (void *)&t->i3 : (void *)&t->i2)) return D3DRMERR_BADVALUE_;
        refs.give(t);
        return D3DRM_OK_;
    }
    HRESULT create_light(DWORD type, D3DCOLOR color, void **out)
    {
        if (!tt_probe_out_ptr(out)) return D3DRMERR_BADVALUE_;
        if (type > 4) return D3DRMERR_BADVALUE_;
        auto *lt = new (std::nothrow) D3DRMLight(type, color);
        if (!lt) return E_OUTOFMEMORY;
        if (!d3drm_poke(out, (void *)lt)) { lt->Release(); return D3DRMERR_BADVALUE_; }
        return D3DRM_OK_;
    }
    HRESULT create_material(D3DVALUE power, void **out)
    {
        if (!tt_probe_out_ptr(out)) return E_INVALIDARG;
        auto *m = new (std::nothrow) D3DRMMaterial(power);
        if (!m) return E_OUTOFMEMORY;
        if (!d3drm_poke(out, (void *)m)) { m->Release(); return E_INVALIDARG; }
        return D3DRM_OK_;
    }
    HRESULT create_device(DWORD w, DWORD h, void **out)
    {
        if (!tt_probe_out_ptr(out)) return E_INVALIDARG;
        auto *d = new (std::nothrow) D3DRMDevice();
        if (!d) return E_OUTOFMEMORY;
        HRESULT hr = d->init_dims<true>(w, h);
        if (hr != D3DRM_OK_) { d->release(); return hr; }
        attach_device(d);
        if (!d3drm_poke(out, (void *)&d->i3)) { d->release(); return E_INVALIDARG; }
        return D3DRM_OK_;
    }
    HRESULT create_viewport(tt::IUnknown *dev, tt::IUnknown *cam, DWORD x, DWORD y, DWORD w, DWORD h, void **out, bool v2)
    {
        if (!tt_probe_out_ptr(out)) return D3DRMERR_BADVALUE_;
        auto *vp = new (std::nothrow) D3DRMViewport();
        if (!vp) return E_OUTOFMEMORY;
        HRESULT hr = vp->init_impl(dev, cam, x, y, w, h);
        if (hr != D3DRM_OK_) { vp->release(); return hr; }
        if (!d3drm_poke(out, v2 ? (void *)&vp->i2 : (void *)&vp->i1)) { vp->release(); return D3DRMERR_BADVALUE_; }
        return D3DRM_OK_;
    }
    HRESULT create_wrap(DWORD type, tt::IUnknown *ref, D3DVALUE ox, D3DVALUE oy, D3DVALUE oz,
                        D3DVALUE dx, D3DVALUE dy, D3DVALUE dz, D3DVALUE ux, D3DVALUE uy, D3DVALUE uz,
                        D3DVALUE ou, D3DVALUE ov, D3DVALUE su, D3DVALUE sv, void **out)
    {
        if (!tt_probe_out_ptr(out)) return E_INVALIDARG;
        auto *w = new (std::nothrow) D3DRMWrap();
        if (!w) return E_OUTOFMEMORY;
        HRESULT hr = w->init_wrap<true>(type, ox, oy, oz, dx, dy, dz, ux, uy, uz, ou, ov, su, sv);
        if (hr != D3DRM_OK_) { w->Release(); return hr; }
        if (!d3drm_poke(out, (void *)w)) { w->Release(); return E_INVALIDARG; }
        return D3DRM_OK_;
    }
    HRESULT create_user_visual(D3DRMUSERVISUALCALLBACK_ cb, void *ctx, void **out)
    {
        if (!tt_probe_out_ptr(out)) return E_INVALIDARG;
        auto *u = new (std::nothrow) D3DRMUserVisual();
        if (!u) return E_OUTOFMEMORY;
        HRESULT hr = u->init_uv<true>(cb, ctx);
        if (hr != D3DRM_OK_) { u->Release(); return hr; }
        if (!d3drm_poke(out, (void *)u)) { u->Release(); return E_INVALIDARG; }
        return D3DRM_OK_;
    }
    HRESULT set_search_path(const char *p)
    {
        if (!p) { tt::SysvScopedLock l(mu_); search_path_.clear(); return D3DRM_OK_; }
        size_t n = 0;
        if (!d3drm_peek_len(p, &n)) return E_INVALIDARG;
        std::string tmp;
        if (!tt_probe_try_resize_str(tmp, n)) return E_OUTOFMEMORY;
        if (n && !tt_probe_peek_copy(tmp.data(), p, n)) return E_INVALIDARG;
        tt::SysvScopedLock l(mu_); search_path_.swap(tmp); return D3DRM_OK_;
    }
    HRESULT add_search_path(const char *p)
    {
        if (!p) return D3DRMERR_BADVALUE_;
        size_t n = 0;
        if (!d3drm_peek_len(p, &n)) return E_INVALIDARG;
        std::string tmp;
        if (!tt_probe_try_resize_str(tmp, n)) return E_OUTOFMEMORY;
        if (n && !tt_probe_peek_copy(tmp.data(), p, n)) return E_INVALIDARG;
        tt::SysvScopedLock l(mu_);
        size_t sep = search_path_.empty() ? 0u : 1u, need = 0;
        if (!tt::checked_add(search_path_.size(), sep, &need) ||
            !tt::checked_add(need, n, &need) ||
            !tt::try_str_reserve(search_path_, need))
            return E_OUTOFMEMORY;
        if (sep) search_path_.push_back(';');
        search_path_.append(tmp);
        return D3DRM_OK_;
    }
    HRESULT get_search_path(DWORD *sz, char *out)
    {
        DWORD cap = 0;
        if (!sz || !tt_mem_writable(sz, sizeof(DWORD)) || !tt_peek_copy(&cap, sz, sizeof(cap))) return E_INVALIDARG;
        std::string snap;
        {
            tt::SysvScopedLock l(mu_);
            if (!tt::try_str_reserve(snap, search_path_.size())) return E_OUTOFMEMORY;
            snap.assign(search_path_);
        }
        DWORD req = (DWORD)(snap.size() + 1);
        if (out) {
            if (cap < req || !tt_mem_writable(out, req) || !tt_poke_copy(out, snap.c_str(), req)) return E_INVALIDARG;
        }
        if (!tt_poke_copy(sz, &req, sizeof(req))) return E_INVALIDARG;
        return D3DRM_OK_;
    }
    HRESULT get_devices(ID3DRMArray **out)
    {
        if (!tt_probe_out_ptr((void **)out)) return E_INVALIDARG;
        std::vector<tt::IUnknown *> items;
        {
            tt::SysvScopedLock l(g_d3drm_lock);
            if (!tt::try_vec_grow(items, devices_.size())) return E_OUTOFMEMORY;
            for (auto *d : devices_) {
                if (d->st_.try_addref()) items.push_back(&d->i3);
            }
        }
        auto *a = new (std::nothrow) D3DRMArray(IID_IDirect3DRMDeviceArray_, std::move(items));
        if (!a) { for (auto *p : items) p->Release(); return E_OUTOFMEMORY; }
        if (!d3drm_poke(out, static_cast<ID3DRMArray *>(a))) { a->Release(); return E_INVALIDARG; }
        return D3DRM_OK_;
    }
    HRESULT register_client(const GUID &guid, DWORD *id)
    {
        GUID g{};
        if (!tt_probe_guid_ref(guid, &g) || !id || !tt_mem_writable(id, 4))
            return E_INVALIDARG;
        DWORD cid = 0;
        bool inserted = false;
        {
            tt::SysvScopedLock l(mu_);
            bool found = false;
            for (auto &c : clients_) if (tt_guid_eq(c.first, g)) { cid = c.second; found = true; break; }
            if (!found) {
                if (!tt::try_vec_grow(clients_, clients_.size() + 1)) return E_OUTOFMEMORY;
                cid = next_client_id_++;
                clients_.push_back({ g, cid });
                inserted = true;
            }
        }
        if (!d3drm_poke(id, cid)) {
            if (inserted) {
                tt::SysvScopedLock l(mu_);
                for (auto it = clients_.begin(); it != clients_.end(); ++it) {
                    if (it->second == cid && tt_guid_eq(it->first, g)) { clients_.erase(it); break; }
                }
            }
            return E_INVALIDARG;
        }
        return D3DRM_OK_;
    }
    HRESULT unregister_client(const GUID &guid)
    {
        GUID g{};
        if (!tt_probe_guid_ref(guid, &g)) return E_INVALIDARG;
        tt::SysvScopedLock l(mu_);
        for (auto it = clients_.begin(); it != clients_.end(); ++it)
            if (tt_guid_eq(it->first, g)) { clients_.erase(it); return D3DRM_OK_; }
        return D3DRMERR_CLIENTNOTREGISTERED_;
    }

    HRESULT load_impl(void *source, void *obj_id, GUID **iids, DWORD num_iids, D3DRMLOADOPTIONS flags,
                      void *load_cb_raw, void *load_arg, void *tex_cb_raw, void *tex_arg, tt::IUnknown *parent_frame)
    {
        (void)obj_id;
        if (load_cb_raw && !tt_code_callable(load_cb_raw)) return D3DRMERR_BADVALUE_;
        if (tex_cb_raw && !tt_code_callable(tex_cb_raw)) return D3DRMERR_BADVALUE_;
        if (num_iids && !tt_probe_read_array(iids, num_iids, sizeof(GUID *))) return E_INVALIDARG;
        bool has_mb = false, has_fr = false;
        GUID want_mb_guid = {}, want_fr_guid = {};
        for (DWORD i = 0; i < num_iids; i++) {
            GUID *gp = nullptr;
            if (!tt_probe_peek_copy(&gp, iids + i, sizeof gp) || !tt_probe_read_guid(gp)) return E_INVALIDARG;
            GUID g = {};
            if (!tt_probe_peek_copy(&g, gp, sizeof g)) return E_INVALIDARG;
            if (!has_mb && (tt_guid_eq(g, IID_IDirect3DRMMeshBuilder_) || tt_guid_eq(g, IID_IDirect3DRMMeshBuilder2_) || tt_guid_eq(g, IID_IDirect3DRMMeshBuilder3_))) {
                want_mb_guid = g; has_mb = true;
            }
            if (!has_fr && (tt_guid_eq(g, IID_IDirect3DRMFrame_) || tt_guid_eq(g, IID_IDirect3DRMFrame2_) || tt_guid_eq(g, IID_IDirect3DRMFrame3_))) {
                want_fr_guid = g; has_fr = true;
            }
        }
        using NamedVec = std::vector<std::pair<std::string, tt::IUnknown *>>;
        struct NamedDrop {
            static void drop(NamedVec *v)
            {
                while (!v->empty()) {
                    tt::IUnknown *u = v->back().second;
                    v->pop_back();
                    if (u) tt::com_release_safe(u);
                }
            }
        };
        tt::Box<std::vector<XNode>> roots;
        tt::Box<NamedVec, NamedDrop::drop> named;
        if (!roots || !named) return E_OUTOFMEMORY;
        HRESULT hr;
        {
            XBuf buf;
            hr = xfile_read_source(source, flags, buf);
            if (SUCCEEDED(hr)) hr = xfile_parse(buf.data, buf.len, *roots);
        }
        if (FAILED(hr)) return hr;
        auto load_cb = (D3DRMLOADCALLBACK_)load_cb_raw;
        auto tex_cb = (D3DRMLOADTEXTURECALLBACK_)tex_cb_raw;
        for (const auto &node : *roots) {
            if (node.is_ref) continue;
            if (strcasecmp(node.type.c_str(), "Mesh") == 0) {
                auto *mb = new (std::nothrow) D3DRMMeshBuilder();
                if (!mb) { hr = E_OUTOFMEMORY; break; }
                tt::UnwindUndo mb_undo(mb, [](void *p) { static_cast<D3DRMMeshBuilder *>(p)->release(); });
                hr = mb->load_xnode(node, tex_cb, tex_arg);
                if (FAILED(hr)) { mb_undo.end(); mb->release(); break; }
                if (!node.name.empty()) {
                    if (!tt::try_vec_grow(*named, named->size() + 1u)) {
                        mb_undo.end(); mb->release(); hr = E_OUTOFMEMORY; break;
                    }
                    mb->addref();
                    named->push_back({ node.name, &mb->i2 });
                }
                if (has_mb && load_cb) {
                    tt::IUnknown *obj = tt_guid_eq(want_mb_guid, IID_IDirect3DRMMeshBuilder3_) ? (tt::IUnknown *)&mb->i3 : (tt::IUnknown *)&mb->i2;
                    auto *cb_iid = (GUID *)tt_heap_alloc(sizeof(GUID), false);
                    if (!cb_iid) { mb_undo.end(); mb->release(); hr = E_OUTOFMEMORY; break; }
                    *cb_iid = want_mb_guid;
                    { tt::UnwindUndo iid_undo(cb_iid, tt_heap_free); tt::AppCall app; load_cb(obj, cb_iid, load_arg); }
                    tt_heap_free(cb_iid);
                }
                mb_undo.end();
                mb->release();
            } else if (strcasecmp(node.type.c_str(), "Frame") == 0) {
                auto *fr = new (std::nothrow) D3DRMFrame();
                if (!fr) { hr = E_OUTOFMEMORY; break; }
                tt::UnwindUndo fr_undo(fr, [](void *p) { static_cast<D3DRMFrame *>(p)->release(); });
                hr = fr->load_xnode(node, tex_cb, tex_arg, named.p);
                if (FAILED(hr)) { fr_undo.end(); fr->release(); break; }
                if (parent_frame) {
                    D3DRMFrame *pf = D3DRMFrame::from_unknown(parent_frame);
                    if (pf) { pf->add_child(&fr->i2); pf->release(); }
                }
                if (has_fr && load_cb) {
                    tt::IUnknown *obj = tt_guid_eq(want_fr_guid, IID_IDirect3DRMFrame3_) ? (tt::IUnknown *)&fr->i3 : (tt::IUnknown *)&fr->i2;
                    auto *cb_iid = (GUID *)tt_heap_alloc(sizeof(GUID), false);
                    if (!cb_iid) { fr_undo.end(); fr->release(); hr = E_OUTOFMEMORY; break; }
                    *cb_iid = want_fr_guid;
                    { tt::UnwindUndo iid_undo(cb_iid, tt_heap_free); tt::AppCall app; load_cb(obj, cb_iid, load_arg); }
                    tt_heap_free(cb_iid);
                }
                fr_undo.end();
                fr->release();
            }
        }
        return hr;
    }

    struct I1 final : ID3DRM1 {
        Direct3DRM *r;
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return r->qi(iid, out); }
        ULONG WINAPI AddRef() override { return r->addref_if(r->ref1_); }
        ULONG WINAPI Release() override { return r->release_if(r->ref1_); }
        HRESULT WINAPI CreateObject(const GUID &c, tt::IUnknown *o, const GUID &i, void **out) override { return r->create_object(c, o, i, out); }
        HRESULT WINAPI CreateFrame(tt::IUnknown *p, void **out) override { return r->create_frame(p, out, false); }
        HRESULT WINAPI CreateMesh(void **out) override { return r->create_mesh(out); }
        HRESULT WINAPI CreateMeshBuilder(void **out) override { return r->create_mesh_builder(out, false); }
        HRESULT WINAPI CreateFace(void **out) override { return r->create_face(out); }
        HRESULT WINAPI CreateAnimation(void **out) override { return r->create_animation(out); }
        HRESULT WINAPI CreateAnimationSet(void **out) override { return r->create_animation_set(out); }
        HRESULT WINAPI CreateTexture(D3DRMIMAGE_ *img, void **out) override { return r->create_texture(img, out, false); }
        HRESULT WINAPI CreateLight(DWORD t, D3DCOLOR c, void **out) override { return r->create_light(t, c, out); }
        HRESULT WINAPI CreateLightRGB(DWORD t, D3DVALUE rr, D3DVALUE gg, D3DVALUE bb, void **out) override { return r->create_light(t, make_rgba(rr, gg, bb, 1.0f), out); }
        HRESULT WINAPI CreateMaterial(D3DVALUE p, void **out) override { return r->create_material(p, out); }
        HRESULT WINAPI CreateDevice(DWORD w, DWORD h, void **out) override { return r->create_device(w, h, out); }
        HRESULT WINAPI __attribute__((noinline)) CreateDeviceFromSurface(GUID *g, tt::IUnknown *dd, tt::IUnknown *s, void **out) override
        {
            if (!tt_probe_out_ptr(out)) return D3DRMERR_BADVALUE_;
            if (!dd || !s) return D3DRMERR_BADDEVICE_;
            auto *d = new (std::nothrow) D3DRMDevice();
            if (!d) return E_OUTOFMEMORY;
            tt::CallRefs refs;
            refs.hold(d, [](void *p) { static_cast<D3DRMDevice *>(p)->release(); });
            HRESULT hr = d->i3.InitFromSurface(g, dd, s);
            if (hr != D3DRM_OK_) return hr;
            r->i1.AddRef();
            d->owner_ref_ = &r->i1;
            r->attach_device(d);
            if (!d3drm_poke(out, (void *)&d->i3)) return D3DRMERR_BADVALUE_;
            refs.give(d);
            return D3DRM_OK_;
        }
        HRESULT WINAPI __attribute__((noinline)) CreateDeviceFromD3D(tt::IUnknown *d3d, tt::IUnknown *dev, void **out) override
        {
            if (!tt_probe_out_ptr(out)) return E_INVALIDARG;
            auto *d = new (std::nothrow) D3DRMDevice();
            if (!d) return E_OUTOFMEMORY;
            tt::CallRefs refs;
            refs.hold(d, [](void *p) { static_cast<D3DRMDevice *>(p)->release(); });
            HRESULT hr = d->i3.InitFromD3D(d3d, dev);
            if (hr != D3DRM_OK_) return hr;
            r->attach_device(d);
            if (!d3drm_poke(out, (void *)&d->i3)) return E_INVALIDARG;
            refs.give(d);
            return D3DRM_OK_;
        }
        HRESULT WINAPI __attribute__((noinline)) CreateDeviceFromClipper(tt::IUnknown *clip, GUID *g, int w, int h, void **out) override
        {
            if (!tt_probe_out_ptr(out)) return D3DRMERR_BADVALUE_;
            if (!clip || w <= 0 || h <= 0) return D3DRMERR_BADVALUE_;
            auto *d = new (std::nothrow) D3DRMDevice();
            if (!d) return E_OUTOFMEMORY;
            tt::CallRefs refs;
            refs.hold(d, [](void *p) { static_cast<D3DRMDevice *>(p)->release(); });
            HRESULT hr = d->i3.InitFromClipper(clip, g, w, h);
            if (hr != D3DRM_OK_) return hr;
            AddRef();
            d->owner_ref_ = this;
            r->attach_device(d);
            if (!d3drm_poke(out, (void *)&d->i3)) return D3DRMERR_BADVALUE_;
            refs.give(d);
            return D3DRM_OK_;
        }
        HRESULT WINAPI CreateTextureFromSurface(tt::IUnknown *s, void **out) override { return r->create_texture_from_surface(s, out, false); }
        HRESULT WINAPI CreateShadow(tt::IUnknown *vis, ID3DRMLight *lt, D3DVALUE px, D3DVALUE py, D3DVALUE pz, D3DVALUE nx, D3DVALUE ny, D3DVALUE nz, void **out) override
        {
            if (!tt_probe_out_ptr(out)) return D3DRMERR_BADVALUE_;
            if (!vis || !lt) return D3DRMERR_BADOBJECT_;
            auto *sh = new (std::nothrow) D3DRMShadow();
            if (!sh) return E_OUTOFMEMORY;
            HRESULT hr = sh->Init(vis, lt, px, py, pz, nx, ny, nz);
            if (FAILED(hr)) { sh->Release(); return hr; }
            if (!d3drm_poke(out, (void *)sh)) { sh->Release(); return D3DRMERR_BADVALUE_; }
            return D3DRM_OK_;
        }
        HRESULT WINAPI CreateViewport(tt::IUnknown *dev, tt::IUnknown *cam, DWORD x, DWORD y, DWORD w, DWORD h, void **out) override { return r->create_viewport(dev, cam, x, y, w, h, out, false); }
        HRESULT WINAPI CreateWrap(DWORD t, tt::IUnknown *ref, D3DVALUE a, D3DVALUE b, D3DVALUE c, D3DVALUE d, D3DVALUE e, D3DVALUE f, D3DVALUE g, D3DVALUE h, D3DVALUE i, D3DVALUE j, D3DVALUE k, D3DVALUE l, D3DVALUE m, void **out) override { return r->create_wrap(t, ref, a, b, c, d, e, f, g, h, i, j, k, l, m, out); }
        HRESULT WINAPI CreateUserVisual(D3DRMUSERVISUALCALLBACK_ cb, void *ctx, void **out) override { return r->create_user_visual(cb, ctx, out); }
        HRESULT WINAPI LoadTexture(const char *fn, void **out) override { return r->load_texture(fn, out, 1); }
        HRESULT WINAPI LoadTextureFromResource(HANDLE hrsrc, void **out) override
        {
            if (!tt_probe_out_ptr(out)) return D3DRMERR_BADVALUE_;
            if (!hrsrc) return D3DRMERR_BADVALUE_;
            auto *t = new (std::nothrow) D3DRMTexture();
            if (!t) return E_OUTOFMEMORY;
            r->attach_texture(t);
            HRESULT hr = t->i2.InitFromResource(hrsrc);
            if (FAILED(hr)) { t->release(); return hr; }
            if (!d3drm_poke(out, (void *)&t->i2)) { t->release(); return D3DRMERR_BADVALUE_; }
            return D3DRM_OK_;
        }
        HRESULT WINAPI SetSearchPath(const char *p) override { return r->set_search_path(p); }
        HRESULT WINAPI AddSearchPath(const char *p) override { return r->add_search_path(p); }
        HRESULT WINAPI GetSearchPath(DWORD *sz, char *p) override { return r->get_search_path(sz, p); }
        HRESULT WINAPI SetDefaultTextureColors(DWORD c) override { tt::ScopedLock l(r->mu_); r->def_tex_colors_ = c; return D3DRM_OK_; }
        HRESULT WINAPI SetDefaultTextureShades(DWORD s) override { tt::ScopedLock l(r->mu_); r->def_tex_shades_ = s; return D3DRM_OK_; }
        HRESULT WINAPI GetDevices(ID3DRMArray **out) override { return r->get_devices(out); }
        HRESULT WINAPI GetNamedObject(const char *, void **out) override { if (out) tt_probe_out_ptr(out); return D3DRMERR_NOTFOUND_; }
        HRESULT WINAPI EnumerateObjects(D3DRMOBJECTCALLBACK_ cb, void *) override { return cb ? D3DRM_OK_ : D3DRMERR_BADVALUE_; }
        HRESULT WINAPI Load(void *src, void *oid, GUID **iids, DWORD niids, D3DRMLOADOPTIONS fl, void *lcb, void *larg, void *tcb, void *targ, tt::IUnknown *pf) override
        { return r->load_impl(src, oid, iids, niids, fl, lcb, larg, tcb, targ, pf); }
        HRESULT WINAPI Tick(D3DVALUE delta) override
        {
            tt::Box<std::vector<D3DRMFrame *>, D3DRMFrame::drop_frame_vec> roots;
            if (!roots) return E_OUTOFMEMORY;
            bool oom = false;
            {
                tt::SysvScopedLock l(g_d3drm_lock);
                if (!tt::try_vec_grow(*roots, g_live_frames.size())) {
                    oom = true;
                } else {
                    for (auto *f : g_live_frames) {
                        if (!f->parent_ && f->st_.try_addref()) roots->push_back(f);
                    }
                }
            }
            if (oom) return E_OUTOFMEMORY;
            for (size_t i = 0; i < roots->size(); i++) {
                D3DRMFrame *f = (*roots)[i];
                f->move_impl(delta);
                (*roots)[i] = nullptr;
                f->release();
            }
            return D3DRM_OK_;
        }
    } i1;

    struct I2 final : ID3DRM2 {
        Direct3DRM *r;
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return r->qi(iid, out); }
        ULONG WINAPI AddRef() override { return r->addref_if(r->ref2_); }
        ULONG WINAPI Release() override { return r->release_if(r->ref2_); }
        HRESULT WINAPI CreateObject(const GUID &c, tt::IUnknown *o, const GUID &i, void **out) override { return r->create_object(c, o, i, out); }
        HRESULT WINAPI CreateFrame(tt::IUnknown *p, void **out) override { return r->create_frame(p, out, false); }
        HRESULT WINAPI CreateMesh(void **out) override { return r->create_mesh(out); }
        HRESULT WINAPI CreateMeshBuilder(void **out) override { return r->create_mesh_builder(out, false); }
        HRESULT WINAPI CreateFace(void **out) override { return r->create_face(out); }
        HRESULT WINAPI CreateAnimation(void **out) override { return r->create_animation(out); }
        HRESULT WINAPI CreateAnimationSet(void **out) override { return r->create_animation_set(out); }
        HRESULT WINAPI CreateTexture(D3DRMIMAGE_ *img, void **out) override { return r->create_texture(img, out, false); }
        HRESULT WINAPI CreateLight(DWORD t, D3DCOLOR c, void **out) override { return r->create_light(t, c, out); }
        HRESULT WINAPI CreateLightRGB(DWORD t, D3DVALUE rr, D3DVALUE gg, D3DVALUE bb, void **out) override { return r->create_light(t, make_rgba(rr, gg, bb, 1.0f), out); }
        HRESULT WINAPI CreateMaterial(D3DVALUE p, void **out) override { return r->create_material(p, out); }
        HRESULT WINAPI CreateDevice(DWORD w, DWORD h, void **out) override { return r->create_device(w, h, out); }
        HRESULT WINAPI __attribute__((noinline)) CreateDeviceFromSurface(GUID *g, tt::IUnknown *dd, tt::IUnknown *s, void **out) override { return r->i1.CreateDeviceFromSurface(g, dd, s, out); }
        HRESULT WINAPI __attribute__((noinline)) CreateDeviceFromD3D(tt::IUnknown *d3d, tt::IUnknown *dev, void **out) override { return r->i1.CreateDeviceFromD3D(d3d, dev, out); }
        HRESULT WINAPI __attribute__((noinline)) CreateDeviceFromClipper(tt::IUnknown *clip, GUID *g, int w, int h, void **out) override { return r->i1.CreateDeviceFromClipper(clip, g, w, h, out); }
        HRESULT WINAPI CreateTextureFromSurface(tt::IUnknown *s, void **out) override { return r->create_texture_from_surface(s, out, false); }
        HRESULT WINAPI CreateShadow(tt::IUnknown *a, ID3DRMLight *b, D3DVALUE c, D3DVALUE d, D3DVALUE e, D3DVALUE f, D3DVALUE g, D3DVALUE h, void **out) override { return r->i1.CreateShadow(a, b, c, d, e, f, g, h, out); }
        HRESULT WINAPI CreateViewport(tt::IUnknown *dev, tt::IUnknown *cam, DWORD x, DWORD y, DWORD w, DWORD h, void **out) override { return r->create_viewport(dev, cam, x, y, w, h, out, false); }
        HRESULT WINAPI CreateWrap(DWORD t, tt::IUnknown *ref, D3DVALUE a, D3DVALUE b, D3DVALUE c, D3DVALUE d, D3DVALUE e, D3DVALUE f, D3DVALUE g, D3DVALUE h, D3DVALUE i, D3DVALUE j, D3DVALUE k, D3DVALUE l, D3DVALUE m, void **out) override { return r->create_wrap(t, ref, a, b, c, d, e, f, g, h, i, j, k, l, m, out); }
        HRESULT WINAPI CreateUserVisual(D3DRMUSERVISUALCALLBACK_ cb, void *ctx, void **out) override { return r->create_user_visual(cb, ctx, out); }
        HRESULT WINAPI LoadTexture(const char *fn, void **out) override { return r->load_texture(fn, out, 2); }
        HRESULT WINAPI LoadTextureFromResource(HANDLE hmod, const char *name, const char *type, void **out) override
        {
            if (!tt_probe_out_ptr(out)) return D3DRMERR_BADVALUE_;
            if (!name || !type) return D3DRMERR_BADVALUE_;
            using find_t = HANDLE (WINAPI *)(HANDLE, const char *, const char *);
            static void *s_find = nullptr;
            auto pFind = (find_t)tt_cached_builtin(&s_find, "kernel32", "FindResourceA");
            if (!pFind || !pFind(hmod, name, type)) return D3DRMERR_NOTFOUND_;
            auto *t = new (std::nothrow) D3DRMTexture();
            if (!t) return E_OUTOFMEMORY;
            r->attach_texture(t);
            HRESULT hr = t->i2.InitFromResource2(hmod, name, type);
            if (FAILED(hr)) { t->release(); return hr; }
            if (!d3drm_poke(out, (void *)&t->i2)) { t->release(); return D3DRMERR_BADVALUE_; }
            return D3DRM_OK_;
        }
        HRESULT WINAPI SetSearchPath(const char *p) override { return r->set_search_path(p); }
        HRESULT WINAPI AddSearchPath(const char *p) override { return r->add_search_path(p); }
        HRESULT WINAPI GetSearchPath(DWORD *sz, char *p) override { return r->get_search_path(sz, p); }
        HRESULT WINAPI SetDefaultTextureColors(DWORD c) override { return r->i1.SetDefaultTextureColors(c); }
        HRESULT WINAPI SetDefaultTextureShades(DWORD s) override { return r->i1.SetDefaultTextureShades(s); }
        HRESULT WINAPI GetDevices(ID3DRMArray **out) override { return r->get_devices(out); }
        HRESULT WINAPI GetNamedObject(const char *n, void **out) override { return r->i1.GetNamedObject(n, out); }
        HRESULT WINAPI EnumerateObjects(D3DRMOBJECTCALLBACK_ cb, void *ctx) override { return r->i1.EnumerateObjects(cb, ctx); }
        HRESULT WINAPI Load(void *a, void *b, GUID **c, DWORD d, D3DRMLOADOPTIONS e, void *f, void *g, void *h, void *i, tt::IUnknown *j) override { return r->i1.Load(a, b, c, d, e, f, g, h, i, j); }
        HRESULT WINAPI Tick(D3DVALUE v) override { return r->i1.Tick(v); }
        HRESULT WINAPI CreateProgressiveMesh(void **out) override
        {
            if (!tt_probe_out_ptr(out)) return D3DRMERR_BADVALUE_;
            auto *pm = new (std::nothrow) D3DRMProgressiveMesh();
            if (!pm) return E_OUTOFMEMORY;
            if (!d3drm_poke(out, (void *)pm)) { pm->Release(); return D3DRMERR_BADVALUE_; }
            return D3DRM_OK_;
        }
    } i2;

    struct I3 final : ID3DRM3 {
        Direct3DRM *r;
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return r->qi(iid, out); }
        ULONG WINAPI AddRef() override { return r->addref_if(r->ref3_); }
        ULONG WINAPI Release() override { return r->release_if(r->ref3_); }
        HRESULT WINAPI CreateObject(const GUID &c, tt::IUnknown *o, const GUID &i, void **out) override { return r->create_object(c, o, i, out); }
        HRESULT WINAPI CreateFrame(tt::IUnknown *p, void **out) override { return r->create_frame(p, out, true); }
        HRESULT WINAPI CreateMesh(void **out) override { return r->create_mesh(out); }
        HRESULT WINAPI CreateMeshBuilder(void **out) override { return r->create_mesh_builder(out, true); }
        HRESULT WINAPI CreateFace(void **out) override { return r->create_face(out); }
        HRESULT WINAPI CreateAnimation(void **out) override { return r->create_animation(out); }
        HRESULT WINAPI CreateAnimationSet(void **out) override { return r->create_animation_set(out); }
        HRESULT WINAPI CreateTexture(D3DRMIMAGE_ *img, void **out) override { return r->create_texture(img, out, true); }
        HRESULT WINAPI CreateLight(DWORD t, D3DCOLOR c, void **out) override { return r->create_light(t, c, out); }
        HRESULT WINAPI CreateLightRGB(DWORD t, D3DVALUE rr, D3DVALUE gg, D3DVALUE bb, void **out) override { return r->create_light(t, make_rgba(rr, gg, bb, 1.0f), out); }
        HRESULT WINAPI CreateMaterial(D3DVALUE p, void **out) override { return r->create_material(p, out); }
        HRESULT WINAPI CreateDevice(DWORD w, DWORD h, void **out) override { return r->create_device(w, h, out); }
        HRESULT WINAPI CreateDeviceFromSurface(GUID *g, tt::IUnknown *dd, tt::IUnknown *s, DWORD, void **out) override { return r->i1.CreateDeviceFromSurface(g, dd, s, out); }
        HRESULT WINAPI __attribute__((noinline)) CreateDeviceFromD3D(tt::IUnknown *d3d, tt::IUnknown *dev, void **out) override { return r->i1.CreateDeviceFromD3D(d3d, dev, out); }
        HRESULT WINAPI __attribute__((noinline)) CreateDeviceFromClipper(tt::IUnknown *clip, GUID *g, int w, int h, void **out) override { return r->i1.CreateDeviceFromClipper(clip, g, w, h, out); }
        HRESULT WINAPI CreateTextureFromSurface(tt::IUnknown *s, void **out) override { return r->create_texture_from_surface(s, out, true); }
        HRESULT WINAPI CreateShadow(tt::IUnknown *a, ID3DRMLight *b, D3DVALUE c, D3DVALUE d, D3DVALUE e, D3DVALUE f, D3DVALUE g, D3DVALUE h, void **out) override { return r->i1.CreateShadow(a, b, c, d, e, f, g, h, out); }
        HRESULT WINAPI CreateViewport(tt::IUnknown *dev, tt::IUnknown *cam, DWORD x, DWORD y, DWORD w, DWORD h, void **out) override { return r->create_viewport(dev, cam, x, y, w, h, out, true); }
        HRESULT WINAPI CreateWrap(DWORD t, tt::IUnknown *ref, D3DVALUE a, D3DVALUE b, D3DVALUE c, D3DVALUE d, D3DVALUE e, D3DVALUE f, D3DVALUE g, D3DVALUE h, D3DVALUE i, D3DVALUE j, D3DVALUE k, D3DVALUE l, D3DVALUE m, void **out) override { return r->create_wrap(t, ref, a, b, c, d, e, f, g, h, i, j, k, l, m, out); }
        HRESULT WINAPI CreateUserVisual(D3DRMUSERVISUALCALLBACK_ cb, void *ctx, void **out) override { return r->create_user_visual(cb, ctx, out); }
        HRESULT WINAPI LoadTexture(const char *fn, void **out) override { return r->load_texture(fn, out, 3); }
        HRESULT WINAPI LoadTextureFromResource(HANDLE m, const char *n, const char *t, void **out) override { return r->i2.LoadTextureFromResource(m, n, t, out); }
        HRESULT WINAPI SetSearchPath(const char *p) override { return r->set_search_path(p); }
        HRESULT WINAPI AddSearchPath(const char *p) override { return r->add_search_path(p); }
        HRESULT WINAPI GetSearchPath(DWORD *sz, char *p) override { return r->get_search_path(sz, p); }
        HRESULT WINAPI SetDefaultTextureColors(DWORD c) override { return r->i1.SetDefaultTextureColors(c); }
        HRESULT WINAPI SetDefaultTextureShades(DWORD s) override { return r->i1.SetDefaultTextureShades(s); }
        HRESULT WINAPI GetDevices(ID3DRMArray **out) override { return r->get_devices(out); }
        HRESULT WINAPI GetNamedObject(const char *n, void **out) override { return r->i1.GetNamedObject(n, out); }
        HRESULT WINAPI EnumerateObjects(D3DRMOBJECTCALLBACK_ cb, void *ctx) override { return r->i1.EnumerateObjects(cb, ctx); }
        HRESULT WINAPI Load(void *a, void *b, GUID **c, DWORD d, D3DRMLOADOPTIONS e, void *f, void *g, void *h, void *i, tt::IUnknown *j) override { return r->i1.Load(a, b, c, d, e, f, g, h, i, j); }
        HRESULT WINAPI Tick(D3DVALUE v) override { return r->i1.Tick(v); }
        HRESULT WINAPI CreateProgressiveMesh(void **out) override { return r->i2.CreateProgressiveMesh(out); }
        HRESULT WINAPI RegisterClient(const GUID &g, DWORD *id) override { return r->register_client(g, id); }
        HRESULT WINAPI UnregisterClient(const GUID &g) override { return r->unregister_client(g); }
        HRESULT WINAPI CreateClippedVisual(tt::IUnknown *vis, void **out) override
        {
            if (!tt_probe_out_ptr(out)) return D3DRMERR_BADVALUE_;
            if (!vis) return D3DRMERR_BADOBJECT_;
            auto *cv = new (std::nothrow) D3DRMClippedVisual();
            if (!cv) return E_OUTOFMEMORY;
            HRESULT hr = cv->Init(vis);
            if (FAILED(hr)) { cv->Release(); return hr; }
            if (!d3drm_poke(out, (void *)cv)) { cv->Release(); return D3DRMERR_BADVALUE_; }
            return D3DRM_OK_;
        }
        HRESULT WINAPI SetOptions(DWORD fl) override { tt::ScopedLock l(r->mu_); r->options_ = fl; return D3DRM_OK_; }
        HRESULT WINAPI GetOptions(DWORD *fl) override { if (!fl) return E_INVALIDARG; DWORD v; { tt::SysvScopedLock l(r->mu_); v = r->options_; } return d3drm_poke(fl, v) ? D3DRM_OK_ : E_INVALIDARG; }
    } i3;
};

void D3DRMDevice::detach_owner_locked()
{
    /* Caller holds g_d3drm_lock. */
    if (owner_) {
        auto &v = owner_->devices_;
        v.erase(std::remove(v.begin(), v.end(), this), v.end());
        owner_ = nullptr;
    }
}
void D3DRMTexture::detach_creator_locked()
{
    /* Caller holds g_d3drm_lock. */
    if (creator_) {
        auto &v = creator_->textures_;
        v.erase(std::remove(v.begin(), v.end(), this), v.end());
        creator_ = nullptr;
    }
}
template <bool Sysv>
tt::IUnknown *D3DRMTexture::grab_creator_i1()
{
    std::conditional_t<Sysv, tt::SysvScopedLock, tt::ScopedLock> l(g_d3drm_lock);
    if (!creator_ || !creator_->try_addref_i1()) return nullptr;
    return &creator_->i1;
}

struct IClassFactory_ : tt::IUnknown {
    virtual HRESULT WINAPI CreateInstance(tt::IUnknown *outer, const GUID &iid, void **out) = 0;
    virtual HRESULT WINAPI LockServer(BOOL lock) = 0;
};

class D3DRMClassFactory final : public IClassFactory_ {
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt_com_qi_publish(out, nullptr)) return E_POINTER;
        GUID g{};
        if (!tt_probe_read_guid(tt_refiid_ptr(iid), &g)) return E_INVALIDARG;
        if (tt_guid_eq(g, IID_IUnknown_) || tt_guid_eq(g, IID_IClassFactory_)) { return tt_com_qi_publish(out, this) ? S_OK : E_POINTER; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return 2; }
    ULONG WINAPI Release() override { return 1; }
    HRESULT WINAPI CreateInstance(tt::IUnknown *outer, const GUID &iid, void **out) override
    {
        if (!tt_probe_out_ptr(out)) return E_POINTER;
        GUID g{};
        if (!tt_probe_guid_ref(iid, &g)) return E_INVALIDARG;
        if (outer) return CLASS_E_NOAGGREGATION;
        auto *rm = new (std::nothrow) Direct3DRM();
        if (!rm) return E_OUTOFMEMORY;
        HRESULT hr = rm->qi(g, out);
        rm->release_if(rm->ref1_);
        return hr;
    }
    HRESULT WINAPI LockServer(BOOL lock) override
    {
        if (lock) {
            g_server_locks.fetch_add(1, std::memory_order_acq_rel);
        } else {
            LONG cur = g_server_locks.load(std::memory_order_acquire);
            while (cur > 0 && !g_server_locks.compare_exchange_weak(cur, cur - 1, std::memory_order_acq_rel, std::memory_order_acquire)) {}
        }
        return S_OK;
    }
};

static D3DRMClassFactory g_cf;
static std::atomic<uint64_t> g_prng_state{0x9E3779B97F4A7C15ULL};

static uint32_t next_rand32()
{
    uint64_t s = g_prng_state.load(std::memory_order_relaxed);
    for (;;) {
        uint64_t n = s;
        n ^= n >> 12;
        n ^= n << 25;
        n ^= n >> 27;
        if (g_prng_state.compare_exchange_weak(s, n, std::memory_order_relaxed))
            return (uint32_t)((n * 0x2545F4914F6CDD1DULL) >> 32);
    }
}

static void d3drm_release_i1(Direct3DRM *r) { r->release_if(r->ref1_); }

} // namespace d3drm_impl

using namespace d3drm_impl;

/* ------------------------------------------------------------------ exports: color/vector/quaternion/matrix math */

static D3DCOLOR WINAPI tt_D3DRMCreateColorRGBA(D3DVALUE r, D3DVALUE g, D3DVALUE b, D3DVALUE a)
{
    return make_rgba(r, g, b, a);
}

static D3DCOLOR WINAPI tt_D3DRMCreateColorRGB(D3DVALUE r, D3DVALUE g, D3DVALUE b)
{
    return make_rgba(r, g, b, 1.0f);
}

static D3DVALUE WINAPI tt_D3DRMColorGetAlpha(D3DCOLOR c) { return (D3DVALUE)((c >> 24) & 0xffu) / 255.0f; }
static D3DVALUE WINAPI tt_D3DRMColorGetRed(D3DCOLOR c)   { return (D3DVALUE)((c >> 16) & 0xffu) / 255.0f; }
static D3DVALUE WINAPI tt_D3DRMColorGetGreen(D3DCOLOR c) { return (D3DVALUE)((c >> 8) & 0xffu) / 255.0f; }
static D3DVALUE WINAPI tt_D3DRMColorGetBlue(D3DCOLOR c)  { return (D3DVALUE)(c & 0xffu) / 255.0f; }

static D3DVECTOR_ *WINAPI TT_NOSP tt_D3DRMVectorAdd(D3DVECTOR_ *ret, D3DVECTOR_ *x, D3DVECTOR_ *y)
{
    D3DVECTOR_ a{}, b{};
    if (!ret || !x || !y || !tt_peek_copy(&a, x, sizeof a) || !tt_peek_copy(&b, y, sizeof b))
        return nullptr;
    D3DVECTOR_ t = { a.x + b.x, a.y + b.y, a.z + b.z };
    return tt_poke_copy(ret, &t, sizeof t) ? ret : nullptr;
}

static D3DVECTOR_ *WINAPI TT_NOSP tt_D3DRMVectorSubtract(D3DVECTOR_ *ret, D3DVECTOR_ *x, D3DVECTOR_ *y)
{
    D3DVECTOR_ a{}, b{};
    if (!ret || !x || !y || !tt_peek_copy(&a, x, sizeof a) || !tt_peek_copy(&b, y, sizeof b))
        return nullptr;
    D3DVECTOR_ t = { a.x - b.x, a.y - b.y, a.z - b.z };
    return tt_poke_copy(ret, &t, sizeof t) ? ret : nullptr;
}

static D3DVECTOR_ *WINAPI TT_NOSP tt_D3DRMVectorCrossProduct(D3DVECTOR_ *ret, D3DVECTOR_ *x, D3DVECTOR_ *y)
{
    D3DVECTOR_ a{}, b{};
    if (!ret || !x || !y || !tt_peek_copy(&a, x, sizeof a) || !tt_peek_copy(&b, y, sizeof b))
        return nullptr;
    D3DVECTOR_ t = {
        a.y * b.z - a.z * b.y,
        a.z * b.x - a.x * b.z,
        a.x * b.y - a.y * b.x,
    };
    return tt_poke_copy(ret, &t, sizeof t) ? ret : nullptr;
}

static D3DVALUE WINAPI TT_NOSP tt_D3DRMVectorDotProduct(D3DVECTOR_ *x, D3DVECTOR_ *y)
{
    D3DVECTOR_ a{}, b{};
    if (!x || !y || !tt_peek_copy(&a, x, sizeof a) || !tt_peek_copy(&b, y, sizeof b))
        return 0.0f;
    return a.x * b.x + a.y * b.y + a.z * b.z;
}

static D3DVALUE WINAPI TT_NOSP tt_D3DRMVectorModulus(D3DVECTOR_ *x)
{
    D3DVECTOR_ a{};
    if (!x || !tt_peek_copy(&a, x, sizeof a))
        return 0.0f;
    return (D3DVALUE)sqrt((double)a.x * a.x + (double)a.y * a.y + (double)a.z * a.z);
}

static D3DVECTOR_ *WINAPI TT_NOSP tt_D3DRMVectorScale(D3DVECTOR_ *ret, D3DVECTOR_ *x, D3DVALUE factor)
{
    D3DVECTOR_ a{};
    if (!ret || !x || !tt_peek_copy(&a, x, sizeof a))
        return nullptr;
    D3DVECTOR_ t = { factor * a.x, factor * a.y, factor * a.z };
    return tt_poke_copy(ret, &t, sizeof t) ? ret : nullptr;
}

static D3DVECTOR_ *WINAPI TT_NOSP tt_D3DRMVectorNormalize(D3DVECTOR_ *x)
{
    D3DVECTOR_ a{};
    if (!x || !tt_peek_copy(&a, x, sizeof a))
        return nullptr;
    double mod = sqrt((double)a.x * a.x + (double)a.y * a.y + (double)a.z * a.z);
    D3DVECTOR_ t;
    if (mod != 0.0) {
        double inv = 1.0 / mod;
        t = { (D3DVALUE)(a.x * inv), (D3DVALUE)(a.y * inv), (D3DVALUE)(a.z * inv) };
    } else {
        /* Windows D3DRM normalizes the zero vector to (1, 0, 0). */
        t = { 1.0f, 0.0f, 0.0f };
    }
    return tt_poke_copy(x, &t, sizeof t) ? x : nullptr;
}

static D3DVECTOR_ *WINAPI TT_NOSP tt_D3DRMVectorRandom(D3DVECTOR_ *ret)
{
    if (!ret || !tt_mem_writable(ret, sizeof *ret))
        return nullptr;
    D3DVECTOR_ v;
    v.x = (D3DVALUE)(next_rand32() & 0x7fffu);
    v.y = (D3DVALUE)(next_rand32() & 0x7fffu);
    v.z = (D3DVALUE)(next_rand32() & 0x7fffu);
    double mod = sqrt((double)v.x * v.x + (double)v.y * v.y + (double)v.z * v.z);
    if (mod != 0.0) {
        double inv = 1.0 / mod;
        v = { (D3DVALUE)(v.x * inv), (D3DVALUE)(v.y * inv), (D3DVALUE)(v.z * inv) };
    } else {
        v = { 1.0f, 0.0f, 0.0f };
    }
    return tt_poke_copy(ret, &v, sizeof v) ? ret : nullptr;
}

static D3DVECTOR_ *WINAPI TT_NOSP tt_D3DRMVectorReflect(D3DVECTOR_ *ret, D3DVECTOR_ *ray, D3DVECTOR_ *normal)
{
    D3DVECTOR_ r{}, n{};
    if (!ret || !ray || !normal || !tt_peek_copy(&r, ray, sizeof r) || !tt_peek_copy(&n, normal, sizeof n))
        return nullptr;
    double k = 2.0 * ((double)r.x * n.x + (double)r.y * n.y + (double)r.z * n.z);
    D3DVECTOR_ t = {
        (D3DVALUE)(k * n.x - r.x),
        (D3DVALUE)(k * n.y - r.y),
        (D3DVALUE)(k * n.z - r.z),
    };
    return tt_poke_copy(ret, &t, sizeof t) ? ret : nullptr;
}

static D3DRMQUATERNION_ *WINAPI TT_NOSP tt_D3DRMQuaternionMultiply(D3DRMQUATERNION_ *ret, D3DRMQUATERNION_ *x, D3DRMQUATERNION_ *y)
{
    D3DRMQUATERNION_ a{}, b{};
    if (!ret || !x || !y || !tt_peek_copy(&a, x, sizeof a) || !tt_peek_copy(&b, y, sizeof b))
        return nullptr;
    D3DRMQUATERNION_ t;
    t.s = a.s * b.s - (a.v.x * b.v.x + a.v.y * b.v.y + a.v.z * b.v.z);
    t.v.x = a.s * b.v.x + b.s * a.v.x + (a.v.y * b.v.z - a.v.z * b.v.y);
    t.v.y = a.s * b.v.y + b.s * a.v.y + (a.v.z * b.v.x - a.v.x * b.v.z);
    t.v.z = a.s * b.v.z + b.s * a.v.z + (a.v.x * b.v.y - a.v.y * b.v.x);
    return tt_poke_copy(ret, &t, sizeof t) ? ret : nullptr;
}

static void WINAPI TT_NOSP tt_D3DRMMatrixFromQuaternion(D3DRMMATRIX4D_ m, D3DRMQUATERNION_ *q)
{
    D3DRMQUATERNION_ qv{};
    if (!m || !q || !tt_mem_writable(m, sizeof(D3DRMMATRIX4D_)) || !tt_peek_copy(&qv, q, sizeof(qv)))
        return;
    double w = qv.s, x = qv.v.x, y = qv.v.y, z = qv.v.z;
    D3DRMMATRIX4D_ out;
    out[0][0] = (D3DVALUE)(1.0 - 2.0 * (y * y + z * z));
    out[0][1] = (D3DVALUE)(2.0 * (x * y - z * w));
    out[0][2] = (D3DVALUE)(2.0 * (x * z + y * w));
    out[0][3] = 0.0f;
    out[1][0] = (D3DVALUE)(2.0 * (x * y + z * w));
    out[1][1] = (D3DVALUE)(1.0 - 2.0 * (x * x + z * z));
    out[1][2] = (D3DVALUE)(2.0 * (y * z - x * w));
    out[1][3] = 0.0f;
    out[2][0] = (D3DVALUE)(2.0 * (x * z - y * w));
    out[2][1] = (D3DVALUE)(2.0 * (y * z + x * w));
    out[2][2] = (D3DVALUE)(1.0 - 2.0 * (x * x + y * y));
    out[2][3] = 0.0f;
    out[3][0] = 0.0f;
    out[3][1] = 0.0f;
    out[3][2] = 0.0f;
    out[3][3] = 1.0f;
    (void)tt_poke_copy(m, out, sizeof out);
}

static D3DRMQUATERNION_ *WINAPI TT_NOSP tt_D3DRMQuaternionFromRotation(D3DRMQUATERNION_ *ret, D3DVECTOR_ *axis, D3DVALUE theta)
{
    if (!ret || !axis) return nullptr;
    D3DVECTOR_ a;
    if (!tt_peek_copy(&a, axis, sizeof a))
        return nullptr;
    double mod = sqrt((double)a.x * a.x + (double)a.y * a.y + (double)a.z * a.z);
    if (mod != 0.0) { a.x = (D3DVALUE)(a.x / mod); a.y = (D3DVALUE)(a.y / mod); a.z = (D3DVALUE)(a.z / mod); }
    else { a.x = 1.0f; a.y = 0.0f; a.z = 0.0f; }
    double half = (double)theta * 0.5;
    double s = sin(half);
    D3DRMQUATERNION_ t;
    t.s = (D3DVALUE)cos(half);
    t.v.x = (D3DVALUE)(a.x * s);
    t.v.y = (D3DVALUE)(a.y * s);
    t.v.z = (D3DVALUE)(a.z * s);
    return tt_poke_copy(ret, &t, sizeof t) ? ret : nullptr;
}

static D3DRMQUATERNION_ *WINAPI TT_NOSP tt_D3DRMQuaternionSlerp(D3DRMQUATERNION_ *ret, D3DRMQUATERNION_ *x, D3DRMQUATERNION_ *y, D3DVALUE alpha)
{
    if (!ret || !x || !y) return nullptr;
    D3DRMQUATERNION_ a, b;
    if (!tt_peek_copy(&a, x, sizeof a) || !tt_peek_copy(&b, y, sizeof b))
        return nullptr;
    double dot = (double)a.s * b.s + (double)a.v.x * b.v.x + (double)a.v.y * b.v.y + (double)a.v.z * b.v.z;
    double sign = 1.0;
    if (dot < 0.0) {
        sign = -1.0;
        dot = -dot;
    }
    double w1 = 1.0 - (double)alpha;
    double w2 = (double)alpha;
    if (1.0 - dot > 0.001) {
        double theta = acos(dot);
        double sin_t = sin(theta);
        if (sin_t != 0.0) {
            w1 = sin(theta * w1) / sin_t;
            w2 = sin(theta * (double)alpha) / sin_t;
        }
    }
    w2 *= sign;
    D3DRMQUATERNION_ t;
    t.s   = (D3DVALUE)(w1 * a.s   + w2 * b.s);
    t.v.x = (D3DVALUE)(w1 * a.v.x + w2 * b.v.x);
    t.v.y = (D3DVALUE)(w1 * a.v.y + w2 * b.v.y);
    t.v.z = (D3DVALUE)(w1 * a.v.z + w2 * b.v.z);
    return tt_poke_copy(ret, &t, sizeof t) ? ret : nullptr;
}

static D3DVECTOR_ *WINAPI TT_NOSP tt_D3DRMVectorRotate(D3DVECTOR_ *ret, D3DVECTOR_ *x, D3DVECTOR_ *axis, D3DVALUE theta)
{
    D3DVECTOR_ v{}, a{};
    if (!ret || !x || !axis || !tt_peek_copy(&v, x, sizeof v) || !tt_peek_copy(&a, axis, sizeof a))
        return nullptr;
    double mod = sqrt((double)a.x * a.x + (double)a.y * a.y + (double)a.z * a.z);
    if (mod != 0.0) { a.x = (D3DVALUE)(a.x / mod); a.y = (D3DVALUE)(a.y / mod); a.z = (D3DVALUE)(a.z / mod); }
    else { a.x = 1.0f; a.y = 0.0f; a.z = 0.0f; }
    double half = (double)theta * 0.5;
    D3DVALUE c = (D3DVALUE)cos(half), s = (D3DVALUE)sin(half);
    D3DRMQUATERNION_ q1 = { c, { a.x * s, a.y * s, a.z * s } };
    D3DRMQUATERNION_ q2 = { c, { -a.x * s, -a.y * s, -a.z * s } };
    D3DRMQUATERNION_ q3 = { 0.0f, v };
    tt_D3DRMQuaternionMultiply(&q1, &q1, &q3);
    tt_D3DRMQuaternionMultiply(&q1, &q1, &q2);
    /* Windows D3DRM normalizes the rotated vector. */
    D3DVECTOR_ out = q1.v;
    double rmod = sqrt((double)out.x * out.x + (double)out.y * out.y + (double)out.z * out.z);
    if (rmod != 0.0) {
        double inv = 1.0 / rmod;
        out = { (D3DVALUE)(out.x * inv), (D3DVALUE)(out.y * inv), (D3DVALUE)(out.z * inv) };
    } else {
        out = { 1.0f, 0.0f, 0.0f };
    }
    return tt_poke_copy(ret, &out, sizeof out) ? ret : nullptr;
}

/* ------------------------------------------------------------------ exports: COM entry points */

static HRESULT WINAPI tt_Direct3DRMCreate(void **out)
{
    if (!tt_probe_out_ptr(out)) return E_INVALIDARG;
    auto *rm = new (std::nothrow) Direct3DRM();
    if (!rm) return E_OUTOFMEMORY;
    if (!d3drm_poke(out, (void *)&rm->i1)) { rm->i1.Release(); return E_INVALIDARG; }
    return S_OK;
}

static HRESULT WINAPI tt_DllCanUnloadNow(void)
{
    return (g_dll_objects.load(std::memory_order_acquire) == 0 &&
            g_server_locks.load(std::memory_order_acquire) == 0) ? S_OK : S_FALSE;
}

static HRESULT WINAPI TT_NOSP tt_DllGetClassObject(const GUID *rclsid, const GUID *riid, void **ppv)
{
    if (!tt_probe_out_ptr(ppv)) return E_INVALIDARG;
    GUID c{}, g{};
    if (!tt_probe_read_guid(rclsid, &c) || !tt_probe_read_guid(riid, &g)) return E_INVALIDARG;
    if (tt_guid_eq(c, CLSID_CDirect3DRM_)) return g_cf.QueryInterface(g, ppv);
    return CLASS_E_CLASSNOTAVAILABLE_;
}

TT_EXPORTS("d3drm", d3drm,
    TT_X(D3DRMColorGetAlpha),
    TT_X(D3DRMColorGetBlue),
    TT_X(D3DRMColorGetGreen),
    TT_X(D3DRMColorGetRed),
    TT_X(D3DRMCreateColorRGB),
    TT_X(D3DRMCreateColorRGBA),
    TT_X(D3DRMMatrixFromQuaternion),
    TT_X(D3DRMQuaternionFromRotation),
    TT_X(D3DRMQuaternionMultiply),
    TT_X(D3DRMQuaternionSlerp),
    TT_X(D3DRMVectorAdd),
    TT_X(D3DRMVectorCrossProduct),
    TT_X(D3DRMVectorDotProduct),
    TT_X(D3DRMVectorModulus),
    TT_X(D3DRMVectorNormalize),
    TT_X(D3DRMVectorRandom),
    TT_X(D3DRMVectorReflect),
    TT_X(D3DRMVectorRotate),
    TT_X(D3DRMVectorScale),
    TT_X(D3DRMVectorSubtract),
    TT_X(Direct3DRMCreate),
    TT_X(DllCanUnloadNow),
    TT_X(DllGetClassObject))
