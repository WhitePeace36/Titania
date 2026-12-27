/*
 * P3 zero-empty closure (9 isolated Windows DLLs, 116 exports + COM plumbing & classes):
 *   1. d3d8thk.dll  (56): DirectDraw/D3D8 kernel-mode thunk layer (OsThunkDd* / OsThunkD3d*)
 *   2. msdelta.dll  (15): PA30/PA19 binary delta creation, application, info, hashing & PE normalization
 *   3. svrapi.dll   (20+1): Win9x/LanMan 2.0 server, share, access, session, connection & file APIs
 *   4. olethk32.dll (14 + ordinals): 16/32-bit OLE thunk manager, HRESULT 16<->32 & OBJECTDESCRIPTOR
 *   5. inseng.dll   (7 + 5 plumbing + CLSID_InstallEngine & CLSID_DownloadSiteMgr): Active Setup & CIF engine
 *   6. ieproxy.dll  (1 + #3 + 4 plumbing + IPSFactoryBuffer): IE automation / IPersistHistory proxy/stub
 *   7. qmgrprxy.dll (1 + 4 plumbing + IPSFactoryBuffer): BITS proxy/stub
 *   8. schedsvc.dll (1): Task Scheduler ServiceMain (SCM lifecycle)
 *   9. wevtsvc.dll  (1): Windows Event Log ServiceMain (SCM lifecycle)
 *
 * (The 10th remaining empty P3 DLL, adsldpc.dll with 175 exports, lives in src/p3_adsldpc.cpp.)
 */
#include "titania.h"
#include "util/ascii.h"
#include "util/crc32.h"
#include "util/endian.h"
#include "util/guest_probe.h"
#include "util/code_ptr.h"
#include "util/call_refs.h"
#include "util/unwind_undo.h"
#include "util/str_conv.h"
#include "com.h"
#include "com_server.h"
#include "util/com_alloc.h"
#include "util/file_url.h"
#include "util/file_save.h"
#include "util/pe_view.h"
#include "util/try_alloc.h"
#include <openssl/evp.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <algorithm>
#include <array>
#include <atomic>
#include <map>
#include <memory>
#include <new>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

extern HRESULT tt_com_builtin_class_object(const GUID &clsid, const GUID &iid, void **out);
extern "C" WINAPI void tt_RaiseException(DWORD, DWORD, DWORD, const ULONG_PTR *);

/* Named namespace for ALL COM interfaces/classes (prevents GCC IPA devirtualization). */
namespace tt_p3_zero_empty {

static void p3_raise_av(ULONG_PTR is_write, const void *addr)
{
    ULONG_PTR info[2] = { is_write, (ULONG_PTR)addr };
    tt_RaiseException(0xC0000005u /* STATUS_ACCESS_VIOLATION */, 0, 2, info);
}

using tt::IUnknown;

typedef void *HBITMAP_;
typedef void *HGDIOBJ_;
struct FILETIME_ { DWORD dwLowDateTime; DWORD dwHighDateTime; };

static constexpr HRESULT S_OK_                 = (HRESULT)0x00000000;
static constexpr HRESULT S_FALSE_              = (HRESULT)0x00000001;
static constexpr HRESULT E_NOTIMPL_            = (HRESULT)0x80004001;
static constexpr HRESULT E_NOINTERFACE_        = (HRESULT)0x80004002;
static constexpr HRESULT E_POINTER_            = (HRESULT)0x80004003;
static constexpr HRESULT E_FAIL_               = (HRESULT)0x80004005;
static constexpr HRESULT E_ACCESSDENIED_       = (HRESULT)0x80070005;
static constexpr HRESULT E_HANDLE_             = (HRESULT)0x80070006;
static constexpr HRESULT E_OUTOFMEMORY_        = (HRESULT)0x8007000E;
static constexpr HRESULT E_INVALIDARG_         = (HRESULT)0x80070057;
static constexpr HRESULT CLASS_E_NOAGG_        = (HRESULT)0x80040110;
static constexpr HRESULT CLASS_E_NOTAVAIL_     = (HRESULT)0x80040111;

static constexpr DWORD ERR_FILE_NOT_FOUND_     = 2u;
static constexpr DWORD ERR_ACCESS_DENIED_      = 5u;
static constexpr DWORD ERR_INVALID_HANDLE_     = 6u;
static constexpr DWORD ERR_NOT_ENOUGH_MEM_     = 8u;
static constexpr DWORD ERR_INVALID_DATA_       = 13u;
static constexpr DWORD ERR_INVALID_PARAM_      = 87u;
static constexpr DWORD ERR_INSUFFICIENT_BUF_   = 122u;
static constexpr DWORD ERR_INVALID_LEVEL_      = 124u;
static constexpr DWORD ERR_MORE_DATA_          = 234u;

static bool read_cstr(const char *s, std::string &out, size_t max_len = 4096)
{
    return tt_read_guest_astr(s, out, max_len);
}

static bool read_wstr(const WCHAR *s, std::u16string &out, size_t max_len = 4096)
{
    return tt_read_guest_wstr(s, out, max_len);
}

static std::string str_lower(const std::string &s) { return tt_ascii_lower_str(s); }
static std::u16string ansi_to_u16(const std::string &s) { return tt_acp_to_u16(s); }

static bool read_file_bytes_w(const WCHAR *path, tt::TryBuf &out)
{
    out = tt::TryBuf();
    using cf_t = HANDLE (WINAPI *)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
    using rf_t = BOOL (WINAPI *)(HANDLE, void *, DWORD, DWORD *, void *);
    using gs_t = BOOL (WINAPI *)(HANDLE, int64_t *);
    using ch_t = BOOL (WINAPI *)(HANDLE);
    auto cf = (cf_t)tt_builtin_lookup("kernel32", "CreateFileW");
    auto rf = (rf_t)tt_builtin_lookup("kernel32", "ReadFile");
    auto gs = (gs_t)tt_builtin_lookup("kernel32", "GetFileSizeEx");
    auto ch = (ch_t)tt_builtin_lookup("kernel32", "CloseHandle");
    if (!cf || !rf || !gs || !ch) return false;
    HANDLE h = cf(path, 0x80000000u /* GENERIC_READ */, 1u /* FILE_SHARE_READ */, nullptr,
                  3u /* OPEN_EXISTING */, 0x80u /* FILE_ATTRIBUTE_NORMAL */, nullptr);
    if (h == (HANDLE)(intptr_t)-1 || !h) return false;
    int64_t sz = 0;
    if (!gs(h, &sz) || sz < 0) { ch(h); return false; }
    if ((uint64_t)sz > SIZE_MAX) { ch(h); tt_set_last_error(8u /* ERROR_NOT_ENOUGH_MEMORY */); return false; }
    if (sz == 0) { ch(h); return true; }
    size_t want = (size_t)sz;
    size_t chunk_cap = std::min<size_t>(want, 64u * 1024u);
    std::unique_ptr<uint8_t[], decltype(&free)> tmp((uint8_t *)malloc(chunk_cap), free);
    if (!tmp) { ch(h); tt_set_last_error(8u /* ERROR_NOT_ENOUGH_MEMORY */); return false; }
    size_t off = 0;
    while (off < want) {
        DWORD chunk = (DWORD)std::min<size_t>(want - off, chunk_cap);
        DWORD got = 0;
        if (!rf(h, tmp.get(), chunk, &got, nullptr) || got == 0 || !out.append(tmp.get(), got)) {
            ch(h);
            out = tt::TryBuf();
            return false;
        }
        off += got;
    }
    ch(h);
    return true;
}

static bool write_file_bytes_w(const WCHAR *path, const uint8_t *data, size_t len)
{
    return !tt_save_file(path, data, len, 0);
}

static bool read_file_bytes_a(const char *path, tt::TryBuf &out)
{
    std::string a;
    if (!read_cstr(path, a, 32768) || a.empty()) return false;
    std::u16string w = ansi_to_u16(a);
    return read_file_bytes_w((const WCHAR *)w.c_str(), out);
}

static bool write_file_bytes_a(const char *path, const uint8_t *data, size_t len)
{
    std::string a;
    if (!read_cstr(path, a, 32768) || a.empty()) return false;
    std::u16string w = ansi_to_u16(a);
    return write_file_bytes_w((const WCHAR *)w.c_str(), data, len);
}

/* ==================================================================
 * 1. d3d8thk.dll (56 exports — OsThunkDd* & OsThunkD3d*)
 *    Direct 1:1 user-mode thunks for NtGdiDd* / NtGdiD3d* (ntgdi.h).
 * ================================================================== */

static constexpr DWORD DDHAL_DRIVER_NOTHANDLED_ = 0u;
static constexpr DWORD DDHAL_DRIVER_HANDLED_    = 1u;
static constexpr HRESULT DD_OK_                 = (HRESULT)0x00000000;
static constexpr HRESULT DDERR_GENERIC_         = (HRESULT)0x80004005;
static constexpr HRESULT DDERR_INVALIDPARAMS_   = (HRESULT)0x80070057;
static constexpr HRESULT DDERR_OUTOFMEMORY_     = (HRESULT)0x8007000E;
static constexpr HRESULT DDERR_UNSUPPORTED_     = (HRESULT)0x80004001;
static constexpr HRESULT DDERR_SURFACEBUSY_     = (HRESULT)0x887601AE;
static constexpr HRESULT DDERR_NOTLOCKED_       = (HRESULT)0x88760248;

struct DD_RECTL_ { LONG left, top, right, bottom; };
struct DD_LOCKDATA_ {
    void *lpDD;
    void *lpDDSurface;
    DWORD bHasRect;
    DD_RECTL_ rArea;
    void *lpSurfData;
    HRESULT ddRVal;
    void *Lock;
    DWORD dwFlags;
};
struct DD_UNLOCKDATA_ {
    void *lpDD;
    void *lpDDSurface;
    HRESULT ddRVal;
    void *Unlock;
};
struct DD_CANCREATESURFACEDATA_ {
    void *lpDD;
    void *lpDDSurfaceDesc;
    DWORD bIsDifferentPixelFormat;
    HRESULT ddRVal;
    void *CanCreateSurface;
};
struct DD_CREATESURFACEDATA_ {
    void *lpDD;
    void *lpDDSurfaceDesc;
    void **lplpSList;
    DWORD dwSCnt;
    HRESULT ddRVal;
    void *CreateSurface;
};
struct DD_FLIPDATA_ {
    void *lpDD;
    void *lpSurfCurr;
    void *lpSurfTarg;
    DWORD dwFlags;
    HRESULT ddRVal;
    void *Flip;
    void *lpSurfCurrLeft;
    void *lpSurfTargLeft;
};
struct DD_GETAVAILDRIVERMEMORYDATA_ {
    void *lpDD;
    DWORD dwCaps;
    DWORD dwCaps2;
    DWORD dwCaps3;
    DWORD dwCaps4;
    DWORD dwTotal;
    DWORD dwFree;
    HRESULT ddRVal;
    void *GetAvailDriverMemory;
};
struct DD_GETBLTSTATUSDATA_ {
    void *lpDD;
    void *lpDDSurface;
    DWORD dwFlags;
    HRESULT ddRVal;
    void *GetBltStatus;
};
struct DD_GETFLIPSTATUSDATA_ {
    void *lpDD;
    void *lpDDSurface;
    DWORD dwFlags;
    HRESULT ddRVal;
    void *GetFlipStatus;
};
struct DD_GETSCANLINEDATA_ {
    void *lpDD;
    DWORD dwScanLine;
    HRESULT ddRVal;
    void *GetScanLine;
};
struct DD_WAITFORVERTICALBLANKDATA_ {
    void *lpDD;
    DWORD dwFlags;
    DWORD bIsInVB;
    ULONG_PTR hEvent;
    HRESULT ddRVal;
    void *WaitForVerticalBlank;
};
struct DD_SETEXCLUSIVEMODEDATA_ {
    void *lpDD;
    DWORD dwEnterExcl;
    DWORD dwReserved;
    HRESULT ddRVal;
    void *SetExclusiveMode;
};
struct DD_FLIPTOGDISURFACEDATA_ {
    void *lpDD;
    DWORD dwToGDI;
    DWORD dwReserved;
    HRESULT ddRVal;
    void *FlipToGDISurface;
};
struct DD_GETDRIVERINFODATA_ {
    DWORD dwSize;
    DWORD dwFlags;
    GUID guidInfo;
    DWORD dwExpectedSize;
    void *lpvData;
    DWORD dwActualSize;
    HRESULT ddRVal;
    ULONG_PTR dwContext;
};
struct DD_GETDRIVERSTATEDATA_ {
    DWORD dwFlags;
    ULONG_PTR dwhContext;
    DWORD *lpdwStates;
    DWORD dwLength;
    HRESULT ddRVal;
};
struct DD_SETCOLORKEYDATA_ {
    void *lpDD;
    void *lpDDSurface;
    DWORD dwFlags;
    DWORD ckLow;
    DWORD ckHigh;
    HRESULT ddRVal;
    void *SetColorKey;
};
struct DD_ADDATTACHEDSURFACEDATA_ {
    void *lpDD;
    void *lpDDSurface;
    void *lpSurfAttached;
    HRESULT ddRVal;
    void *AddAttachedSurface;
};
struct DD_COLORCONTROLDATA_ {
    void *lpDD;
    void *lpDDSurface;
    void *lpColorData;
    DWORD dwFlags;
    HRESULT ddRVal;
    void *ColorControl;
};
struct DD_SETOVERLAYPOSITIONDATA_ {
    void *lpDD;
    void *lpDDSrcSurface;
    void *lpDDDestSurface;
    LONG lXPos;
    LONG lYPos;
    HRESULT ddRVal;
    void *SetOverlayPosition;
};
struct D3DNTHAL_CONTEXTCREATEI_ {
    void *lpDDGbl;
    void *lpDDS;
    void *lpDDSZ;
    DWORD dwPID;
    ULONG_PTR dwhContext;
    HRESULT ddrval;
};
struct D3DNTHAL_CONTEXTDESTROYDATA_ {
    ULONG_PTR dwhContext;
    HRESULT ddrval;
};
struct D3DNTHAL_CONTEXTDESTROYALLDATA_ {
    DWORD dwPID;
    HRESULT ddrval;
};
struct D3DNTHAL_VALIDATETEXTURESTAGESTATEDATA_ {
    ULONG_PTR dwhContext;
    DWORD dwFlags;
    ULONG_PTR dwReserved;
    DWORD dwNumPasses;
    HRESULT ddrval;
};
struct D3DNTHAL_DRAWPRIMITIVES2DATA_ {
    ULONG_PTR dwhContext;
    DWORD dwFlags;
    DWORD dwVertexType;
    void *lpDDCommands;
    DWORD dwCommandOffset;
    DWORD dwCommandLength;
    void *lpDDVertex;
    DWORD dwVertexOffset;
    DWORD dwVertexLength;
    DWORD dwReqVertexBufSize;
    DWORD dwReqCommandBufSize;
    DWORD *lpdwRStates;
    DWORD dwVertexSize;
    HRESULT ddrval;
    DWORD dwErrorOffset;
};
struct DD_MOCOMP_COMMON_ {
    void *lpDD;
    void *lpMoComp;
};

struct DdThkObj {
    HDC hdc = nullptr;
    BOOL exclusive = FALSE;
    uint16_t gamma[3][256]{};
    DWORD vram_total = 256u * 1024u * 1024u;
    DWORD vram_used = 0;
    DdThkObj() {
        for (int c = 0; c < 3; c++)
            for (int i = 0; i < 256; i++) gamma[c][i] = (uint16_t)(i << 8);
    }
};

struct DdThkSurface {
    HANDLE dd = nullptr;
    DWORD width = 640, height = 480, pitch = 640 * 4;
    DWORD surface_handle = 0;
    DWORD vram_bytes = 0;
    bool locked = false;
    bool is_d3d_buf = false;
    DWORD ck_flags = 0, ck_low = 0, ck_high = 0;
    LONG ovl_x = 0, ovl_y = 0;
    HDC active_dc = nullptr;
    HBITMAP_ active_bmp = nullptr;
    HGDIOBJ_ prev_bmp = nullptr;
    std::unique_ptr<uint8_t[], decltype(&tt_heap_free)> pixels{nullptr, tt_heap_free};
    size_t pixels_size = 0;
    std::vector<HANDLE> attached;
};

struct DdThkContext {
    HANDLE dd = nullptr;
    HANDLE color_surf = nullptr;
    HANDLE z_surf = nullptr;
    DWORD pid = 0;
    ULONG_PTR id = 0;
};

struct DdThkMoComp {
    HANDLE dd = nullptr;
    GUID guid{};
    bool in_frame = false;
};

static pthread_mutex_t g_ddthk_mu = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<HANDLE, std::unique_ptr<DdThkObj>> g_dd_objs;
static std::unordered_map<HANDLE, std::unique_ptr<DdThkSurface>> g_dd_surfs;
static std::unordered_map<ULONG_PTR, std::unique_ptr<DdThkContext>> g_dd_ctxs;
static std::unordered_map<HANDLE, std::unique_ptr<DdThkMoComp>> g_dd_mocomps;
static std::atomic<uintptr_t> g_ddthk_next_id{0x44000010u};

static HANDLE alloc_dd_handle()
{
    return (HANDLE)(g_ddthk_next_id.fetch_add(4, std::memory_order_relaxed));
}

static WINAPI HANDLE tt_OsThunkDdCreateDirectDrawObject(HDC hdc)
{
    if (!hdc) return nullptr;
    std::unique_ptr<DdThkObj> obj(new (std::nothrow) DdThkObj());
    if (!obj) return nullptr;
    obj->hdc = hdc;
    HANDLE h = alloc_dd_handle();
    pthread_mutex_lock(&g_ddthk_mu);
    g_dd_objs[h] = std::move(obj);
    pthread_mutex_unlock(&g_ddthk_mu);
    return h;
}

static WINAPI BOOL tt_OsThunkDdDeleteDirectDrawObject(HANDLE hDirectDrawLocal)
{
    if (!hDirectDrawLocal) return FALSE;
    std::vector<std::pair<HDC, HBITMAP_>> gdi_cleanup;
    pthread_mutex_lock(&g_ddthk_mu);
    size_t erased = g_dd_objs.erase(hDirectDrawLocal);
    for (auto it = g_dd_surfs.begin(); it != g_dd_surfs.end(); ) {
        if (it->second->dd == hDirectDrawLocal) {
            if (it->second->active_dc || it->second->active_bmp)
                gdi_cleanup.push_back({ it->second->active_dc, it->second->active_bmp });
            it = g_dd_surfs.erase(it);
        } else {
            ++it;
        }
    }
    for (auto it = g_dd_ctxs.begin(); it != g_dd_ctxs.end(); ) {
        if (it->second->dd == hDirectDrawLocal) it = g_dd_ctxs.erase(it);
        else ++it;
    }
    for (auto it = g_dd_mocomps.begin(); it != g_dd_mocomps.end(); ) {
        if (it->second->dd == hDirectDrawLocal) it = g_dd_mocomps.erase(it);
        else ++it;
    }
    pthread_mutex_unlock(&g_ddthk_mu);
    if (!gdi_cleanup.empty()) {
        auto del_dc = (BOOL (WINAPI *)(HDC))tt_builtin_lookup("gdi32", "DeleteDC");
        auto del_obj = (BOOL (WINAPI *)(HGDIOBJ_))tt_builtin_lookup("gdi32", "DeleteObject");
        for (const auto &g : gdi_cleanup) {
            if (g.first && del_dc) del_dc(g.first);
            if (g.second && del_obj) del_obj(g.second);
        }
    }
    return erased ? TRUE : FALSE;
}

static WINAPI BOOL tt_OsThunkDdQueryDirectDrawObject(HANDLE hDirectDrawLocal, void *pHalInfo,
                                                     DWORD *pCallBackFlags, void *puD3dCallbacks,
                                                     void *puD3dDriverData, void *puD3dBufferCallbacks,
                                                     void *puD3dTextureFormats, DWORD *puNumHeaps,
                                                     void *puvmList, DWORD *puNumFourCC, DWORD *puFourCC)
{
    (void)puD3dCallbacks; (void)puD3dDriverData; (void)puD3dBufferCallbacks;
    (void)puD3dTextureFormats; (void)puvmList; (void)puFourCC;
    pthread_mutex_lock(&g_ddthk_mu);
    bool exists = g_dd_objs.count(hDirectDrawLocal) > 0;
    pthread_mutex_unlock(&g_ddthk_mu);
    if (!exists) return FALSE;
    if (pHalInfo && tt_mem_writable(pHalInfo, sizeof(DWORD))) {
        DWORD sz = 0;
        if (tt_mem_readable(pHalInfo, sizeof(DWORD))) memcpy(&sz, pHalInfo, sizeof(DWORD));
        if (sz >= sizeof(DWORD) && sz <= 4096 && tt_mem_writable(pHalInfo, sz)) {
            memset((uint8_t *)pHalInfo + sizeof(DWORD), 0, sz - sizeof(DWORD));
        }
    }
    if (pCallBackFlags && tt_mem_writable(pCallBackFlags, 3 * sizeof(DWORD))) {
        pCallBackFlags[0] = 0xFFFFFFFFu;
        pCallBackFlags[1] = 0xFFFFFFFFu;
        pCallBackFlags[2] = 0x000000FFu;
    }
    if (puNumHeaps && tt_mem_writable(puNumHeaps, sizeof(DWORD))) *puNumHeaps = 0;
    if (puNumFourCC && tt_mem_writable(puNumFourCC, sizeof(DWORD))) *puNumFourCC = 0;
    return TRUE;
}

static WINAPI BOOL tt_OsThunkDdReenableDirectDrawObject(HANDLE hDirectDrawLocal, BOOL *pubNewMode)
{
    pthread_mutex_lock(&g_ddthk_mu);
    bool exists = g_dd_objs.count(hDirectDrawLocal) > 0;
    pthread_mutex_unlock(&g_ddthk_mu);
    if (!exists) return FALSE;
    if (pubNewMode && tt_mem_writable(pubNewMode, sizeof(BOOL))) *pubNewMode = FALSE;
    return TRUE;
}

static WINAPI HANDLE tt_OsThunkDdCreateSurfaceObject(HANDLE hDirectDrawLocal, HANDLE hSurface,
                                                     void *puSurfaceLocal, void *puSurfaceMore,
                                                     void *puSurfaceGlobal, BOOL bComplete)
{
    (void)puSurfaceLocal; (void)puSurfaceMore; (void)puSurfaceGlobal; (void)bComplete;
    pthread_mutex_lock(&g_ddthk_mu);
    if (!g_dd_objs.count(hDirectDrawLocal)) {
        pthread_mutex_unlock(&g_ddthk_mu);
        return nullptr;
    }
    if (hSurface && g_dd_surfs.count(hSurface)) {
        pthread_mutex_unlock(&g_ddthk_mu);
        return hSurface;
    }
    std::unique_ptr<DdThkSurface> surf(new (std::nothrow) DdThkSurface());
    if (!surf) {
        pthread_mutex_unlock(&g_ddthk_mu);
        return nullptr;
    }
    surf->dd = hDirectDrawLocal;
    constexpr size_t kDefSurfBytes = 64u * 64u * 4u;
    surf->pixels.reset((uint8_t *)tt_heap_alloc(kDefSurfBytes, true));
    if (!surf->pixels) {
        pthread_mutex_unlock(&g_ddthk_mu);
        return nullptr;
    }
    surf->pixels_size = kDefSurfBytes;
    surf->width = 64;
    surf->height = 64;
    surf->pitch = 64 * 4;
    HANDLE h = alloc_dd_handle();
    g_dd_surfs[h] = std::move(surf);
    pthread_mutex_unlock(&g_ddthk_mu);
    return h;
}

static WINAPI BOOL tt_OsThunkDdDeleteSurfaceObject(HANDLE hSurface)
{
    if (!hSurface) return FALSE;
    HDC dc_to_del = nullptr;
    HBITMAP_ bmp_to_del = nullptr;
    pthread_mutex_lock(&g_ddthk_mu);
    auto it = g_dd_surfs.find(hSurface);
    if (it == g_dd_surfs.end()) {
        pthread_mutex_unlock(&g_ddthk_mu);
        return FALSE;
    }
    dc_to_del = it->second->active_dc;
    bmp_to_del = it->second->active_bmp;
    auto oit = g_dd_objs.find(it->second->dd);
    if (oit != g_dd_objs.end()) {
        DWORD sub = it->second->vram_bytes;
        oit->second->vram_used = (oit->second->vram_used > sub) ? (oit->second->vram_used - sub) : 0u;
    }
    g_dd_surfs.erase(it);
    pthread_mutex_unlock(&g_ddthk_mu);
    if (dc_to_del) {
        auto del_dc = (BOOL (WINAPI *)(HDC))tt_builtin_lookup("gdi32", "DeleteDC");
        if (del_dc) del_dc(dc_to_del);
    }
    if (bmp_to_del) {
        auto del_obj = (BOOL (WINAPI *)(HGDIOBJ_))tt_builtin_lookup("gdi32", "DeleteObject");
        if (del_obj) del_obj(bmp_to_del);
    }
    return TRUE;
}

static WINAPI DWORD tt_OsThunkDdCreateSurface(HANDLE hDirectDraw, HANDLE *hSurface,
                                              void *puSurfaceDescription, void *puSurfaceGlobalData,
                                              void *puSurfaceLocalData, void *puSurfaceMoreData,
                                              DD_CREATESURFACEDATA_ *puCreateSurfaceData, HANDLE *puhSurface)
{
    (void)puSurfaceGlobalData; (void)puSurfaceLocalData; (void)puSurfaceMoreData;
    if (!puCreateSurfaceData || !tt_mem_writable(puCreateSurfaceData, sizeof(DD_CREATESURFACEDATA_)))
        return DDHAL_DRIVER_NOTHANDLED_;
    DWORD w = 64, h = 64;
    if (puSurfaceDescription && tt_mem_readable(puSurfaceDescription, 16)) {
        DWORD d[4];
        memcpy(d, puSurfaceDescription, sizeof(d));
        /* DDSURFACEDESC: dwSize[0], dwFlags[1], dwHeight[2], dwWidth[3] */
        if (d[1] & 0x2u /* DDSD_HEIGHT */) h = std::clamp(d[2], 1u, 4096u);
        if (d[1] & 0x4u /* DDSD_WIDTH */)  w = std::clamp(d[3], 1u, 4096u);
    }
    pthread_mutex_lock(&g_ddthk_mu);
    auto oit = g_dd_objs.find(hDirectDraw);
    if (oit == g_dd_objs.end()) {
        pthread_mutex_unlock(&g_ddthk_mu);
        return DDHAL_DRIVER_NOTHANDLED_;
    }
    std::unique_ptr<DdThkSurface> surf(new (std::nothrow) DdThkSurface());
    if (!surf) {
        pthread_mutex_unlock(&g_ddthk_mu);
        puCreateSurfaceData->ddRVal = DDERR_OUTOFMEMORY_;
        return DDHAL_DRIVER_HANDLED_;
    }
    surf->dd = hDirectDraw;
    surf->width = w;
    surf->height = h;
    surf->pitch = w * 4;
    size_t bytes = (size_t)w * (size_t)h * 4;
    if (bytes > 64u * 1024u * 1024u) bytes = 64u * 1024u * 1024u;
    surf->pixels.reset((uint8_t *)tt_heap_alloc(bytes, true));
    if (!surf->pixels) {
        pthread_mutex_unlock(&g_ddthk_mu);
        puCreateSurfaceData->ddRVal = DDERR_OUTOFMEMORY_;
        return DDHAL_DRIVER_HANDLED_;
    }
    surf->pixels_size = bytes;
    DWORD add = (DWORD)bytes;
    surf->vram_bytes = add;
    oit->second->vram_used = (add > UINT32_MAX - oit->second->vram_used)
        ? UINT32_MAX : (oit->second->vram_used + add);
    HANDLE sh = alloc_dd_handle();
    g_dd_surfs[sh] = std::move(surf);
    pthread_mutex_unlock(&g_ddthk_mu);

    if (hSurface && tt_mem_writable(hSurface, sizeof(HANDLE))) *hSurface = sh;
    if (puhSurface && tt_mem_writable(puhSurface, sizeof(HANDLE))) *puhSurface = sh;
    puCreateSurfaceData->ddRVal = DD_OK_;
    return DDHAL_DRIVER_HANDLED_;
}

static WINAPI DWORD tt_OsThunkDdCreateSurfaceEx(HANDLE hDirectDraw, HANDLE hSurface, DWORD dwSurfaceHandle)
{
    pthread_mutex_lock(&g_ddthk_mu);
    auto it = g_dd_surfs.find(hSurface);
    if (!g_dd_objs.count(hDirectDraw) || it == g_dd_surfs.end()) {
        pthread_mutex_unlock(&g_ddthk_mu);
        return (DWORD)DDERR_INVALIDPARAMS_;
    }
    it->second->surface_handle = dwSurfaceHandle;
    pthread_mutex_unlock(&g_ddthk_mu);
    return (DWORD)DD_OK_;
}

static WINAPI DWORD tt_OsThunkDdDestroySurface(HANDLE hSurface, BOOL bRealDestroy)
{
    (void)bRealDestroy;
    return tt_OsThunkDdDeleteSurfaceObject(hSurface) ? DDHAL_DRIVER_HANDLED_ : DDHAL_DRIVER_NOTHANDLED_;
}

static WINAPI DWORD tt_OsThunkDdCanCreateSurface(HANDLE hDirectDraw, DD_CANCREATESURFACEDATA_ *puData)
{
    if (!puData || !tt_mem_writable(puData, sizeof(DD_CANCREATESURFACEDATA_)))
        return DDHAL_DRIVER_NOTHANDLED_;
    pthread_mutex_lock(&g_ddthk_mu);
    bool ok = g_dd_objs.count(hDirectDraw) > 0;
    pthread_mutex_unlock(&g_ddthk_mu);
    if (!ok) return DDHAL_DRIVER_NOTHANDLED_;
    puData->ddRVal = DD_OK_;
    return DDHAL_DRIVER_HANDLED_;
}

static WINAPI BOOL tt_OsThunkDdAttachSurface(HANDLE hSurfaceFrom, HANDLE hSurfaceTo)
{
    pthread_mutex_lock(&g_ddthk_mu);
    auto it = g_dd_surfs.find(hSurfaceFrom);
    if (it == g_dd_surfs.end() || !g_dd_surfs.count(hSurfaceTo)) {
        pthread_mutex_unlock(&g_ddthk_mu);
        return FALSE;
    }
    it->second->attached.push_back(hSurfaceTo);
    pthread_mutex_unlock(&g_ddthk_mu);
    return TRUE;
}

static WINAPI void tt_OsThunkDdUnattachSurface(HANDLE hSurface, HANDLE hSurfaceAttached)
{
    pthread_mutex_lock(&g_ddthk_mu);
    auto it = g_dd_surfs.find(hSurface);
    if (it != g_dd_surfs.end()) {
        auto &v = it->second->attached;
        v.erase(std::remove(v.begin(), v.end(), hSurfaceAttached), v.end());
    }
    pthread_mutex_unlock(&g_ddthk_mu);
}

static WINAPI DWORD tt_OsThunkDdAddAttachedSurface(HANDLE hSurface, HANDLE hSurfaceAttached,
                                                   DD_ADDATTACHEDSURFACEDATA_ *puData)
{
    if (!puData || !tt_mem_writable(puData, sizeof(DD_ADDATTACHEDSURFACEDATA_)))
        return DDHAL_DRIVER_NOTHANDLED_;
    if (!tt_OsThunkDdAttachSurface(hSurface, hSurfaceAttached))
        return DDHAL_DRIVER_NOTHANDLED_;
    puData->ddRVal = DD_OK_;
    return DDHAL_DRIVER_HANDLED_;
}

static WINAPI DWORD tt_OsThunkDdLock(HANDLE hSurface, DD_LOCKDATA_ *puLockData, HDC hdcClip)
{
    (void)hdcClip;
    if (!puLockData || !tt_mem_writable(puLockData, sizeof(DD_LOCKDATA_)))
        return DDHAL_DRIVER_NOTHANDLED_;
    pthread_mutex_lock(&g_ddthk_mu);
    auto it = g_dd_surfs.find(hSurface);
    if (it == g_dd_surfs.end()) {
        pthread_mutex_unlock(&g_ddthk_mu);
        return DDHAL_DRIVER_NOTHANDLED_;
    }
    auto &s = *it->second;
    if (s.locked) {
        pthread_mutex_unlock(&g_ddthk_mu);
        puLockData->ddRVal = DDERR_SURFACEBUSY_;
        return DDHAL_DRIVER_HANDLED_;
    }
    s.locked = true;
    void *data_ptr = s.pixels_size ? s.pixels.get() : nullptr;
    pthread_mutex_unlock(&g_ddthk_mu);
    puLockData->lpSurfData = data_ptr;
    puLockData->ddRVal = DD_OK_;
    return DDHAL_DRIVER_HANDLED_;
}

static WINAPI DWORD tt_OsThunkDdUnlock(HANDLE hSurface, DD_UNLOCKDATA_ *puUnlockData)
{
    if (!puUnlockData || !tt_mem_writable(puUnlockData, sizeof(DD_UNLOCKDATA_)))
        return DDHAL_DRIVER_NOTHANDLED_;
    pthread_mutex_lock(&g_ddthk_mu);
    auto it = g_dd_surfs.find(hSurface);
    if (it == g_dd_surfs.end()) {
        pthread_mutex_unlock(&g_ddthk_mu);
        return DDHAL_DRIVER_NOTHANDLED_;
    }
    auto &s = *it->second;
    if (!s.locked) {
        pthread_mutex_unlock(&g_ddthk_mu);
        puUnlockData->ddRVal = DDERR_NOTLOCKED_;
        return DDHAL_DRIVER_HANDLED_;
    }
    s.locked = false;
    pthread_mutex_unlock(&g_ddthk_mu);
    puUnlockData->ddRVal = DD_OK_;
    return DDHAL_DRIVER_HANDLED_;
}

static WINAPI DWORD tt_OsThunkDdLockD3D(HANDLE hSurface, DD_LOCKDATA_ *puLockData)
{
    return tt_OsThunkDdLock(hSurface, puLockData, nullptr);
}

static WINAPI DWORD tt_OsThunkDdUnlockD3D(HANDLE hSurface, DD_UNLOCKDATA_ *puUnlockData)
{
    return tt_OsThunkDdUnlock(hSurface, puUnlockData);
}

static WINAPI DWORD tt_OsThunkDdCreateD3DBuffer(HANDLE hDirectDraw, HANDLE *hSurface,
                                                void *puSurfaceDescription, void *puSurfaceGlobalData,
                                                void *puSurfaceLocalData, void *puSurfaceMoreData,
                                                DD_CREATESURFACEDATA_ *puCreateSurfaceData, HANDLE *puhSurface)
{
    DWORD r = tt_OsThunkDdCreateSurface(hDirectDraw, hSurface, puSurfaceDescription,
                                        puSurfaceGlobalData, puSurfaceLocalData, puSurfaceMoreData,
                                        puCreateSurfaceData, puhSurface);
    if (r == DDHAL_DRIVER_HANDLED_ && puCreateSurfaceData && puCreateSurfaceData->ddRVal == DD_OK_ &&
        hSurface && tt_mem_readable(hSurface, sizeof(HANDLE))) {
        HANDLE sh = *hSurface;
        pthread_mutex_lock(&g_ddthk_mu);
        auto it = g_dd_surfs.find(sh);
        if (it != g_dd_surfs.end()) it->second->is_d3d_buf = true;
        pthread_mutex_unlock(&g_ddthk_mu);
    }
    return r;
}

static WINAPI DWORD tt_OsThunkDdCanCreateD3DBuffer(HANDLE hDirectDraw, DD_CANCREATESURFACEDATA_ *puData)
{
    return tt_OsThunkDdCanCreateSurface(hDirectDraw, puData);
}

static WINAPI DWORD tt_OsThunkDdDestroyD3DBuffer(HANDLE hSurface)
{
    return tt_OsThunkDdDestroySurface(hSurface, TRUE);
}

static WINAPI DWORD tt_OsThunkDdBlt(HANDLE hSurfaceDest, HANDLE hSurfaceSrc, void *puBltData)
{
    if (!puBltData || !tt_mem_readable(puBltData, sizeof(void *) * 2)) return DDHAL_DRIVER_NOTHANDLED_;
    pthread_mutex_lock(&g_ddthk_mu);
    auto dit = g_dd_surfs.find(hSurfaceDest);
    auto sit = hSurfaceSrc ? g_dd_surfs.find(hSurfaceSrc) : g_dd_surfs.end();
    if (dit == g_dd_surfs.end()) {
        pthread_mutex_unlock(&g_ddthk_mu);
        return DDHAL_DRIVER_NOTHANDLED_;
    }
    if (sit != g_dd_surfs.end() && dit != sit) {
        size_t n = std::min(dit->second->pixels_size, sit->second->pixels_size);
        if (n) memcpy(dit->second->pixels.get(), sit->second->pixels.get(), n);
    }
    pthread_mutex_unlock(&g_ddthk_mu);
    return DDHAL_DRIVER_HANDLED_;
}

static WINAPI DWORD tt_OsThunkDdAlphaBlt(HANDLE hSurfaceDest, HANDLE hSurfaceSrc, void *puBltData)
{
    return tt_OsThunkDdBlt(hSurfaceDest, hSurfaceSrc, puBltData);
}

static WINAPI DWORD tt_OsThunkDdFlip(HANDLE hSurfaceCurrent, HANDLE hSurfaceTarget,
                                     HANDLE hSurfaceCurrentLeft, HANDLE hSurfaceTargetLeft,
                                     DD_FLIPDATA_ *puFlipData)
{
    (void)hSurfaceCurrentLeft; (void)hSurfaceTargetLeft;
    if (!puFlipData || !tt_mem_writable(puFlipData, sizeof(DD_FLIPDATA_)))
        return DDHAL_DRIVER_NOTHANDLED_;
    pthread_mutex_lock(&g_ddthk_mu);
    auto c = g_dd_surfs.find(hSurfaceCurrent);
    auto t = g_dd_surfs.find(hSurfaceTarget);
    if (c == g_dd_surfs.end() || t == g_dd_surfs.end()) {
        pthread_mutex_unlock(&g_ddthk_mu);
        return DDHAL_DRIVER_NOTHANDLED_;
    }
    std::swap(c->second->pixels, t->second->pixels);
    std::swap(c->second->pixels_size, t->second->pixels_size);
    pthread_mutex_unlock(&g_ddthk_mu);
    puFlipData->ddRVal = DD_OK_;
    return DDHAL_DRIVER_HANDLED_;
}

static WINAPI DWORD tt_OsThunkDdFlipToGDISurface(HANDLE hDirectDraw, DD_FLIPTOGDISURFACEDATA_ *puData)
{
    if (!puData || !tt_mem_writable(puData, sizeof(DD_FLIPTOGDISURFACEDATA_)))
        return DDHAL_DRIVER_NOTHANDLED_;
    pthread_mutex_lock(&g_ddthk_mu);
    bool ok = g_dd_objs.count(hDirectDraw) > 0;
    pthread_mutex_unlock(&g_ddthk_mu);
    if (!ok) return DDHAL_DRIVER_NOTHANDLED_;
    puData->ddRVal = DD_OK_;
    return DDHAL_DRIVER_HANDLED_;
}

static WINAPI DWORD tt_OsThunkDdGetAvailDriverMemory(HANDLE hDirectDraw, DD_GETAVAILDRIVERMEMORYDATA_ *puData)
{
    if (!puData || !tt_mem_writable(puData, sizeof(DD_GETAVAILDRIVERMEMORYDATA_)))
        return DDHAL_DRIVER_NOTHANDLED_;
    pthread_mutex_lock(&g_ddthk_mu);
    auto it = g_dd_objs.find(hDirectDraw);
    if (it == g_dd_objs.end()) {
        pthread_mutex_unlock(&g_ddthk_mu);
        return DDHAL_DRIVER_NOTHANDLED_;
    }
    DWORD total = it->second->vram_total;
    DWORD free_mem = (it->second->vram_used < it->second->vram_total)
        ? (it->second->vram_total - it->second->vram_used) : 0u;
    pthread_mutex_unlock(&g_ddthk_mu);
    puData->dwTotal = total;
    puData->dwFree = free_mem;
    puData->ddRVal = DD_OK_;
    return DDHAL_DRIVER_HANDLED_;
}

static WINAPI DWORD tt_OsThunkDdGetBltStatus(HANDLE hSurface, DD_GETBLTSTATUSDATA_ *puData)
{
    if (!puData || !tt_mem_writable(puData, sizeof(DD_GETBLTSTATUSDATA_)))
        return DDHAL_DRIVER_NOTHANDLED_;
    pthread_mutex_lock(&g_ddthk_mu);
    bool ok = g_dd_surfs.count(hSurface) > 0;
    pthread_mutex_unlock(&g_ddthk_mu);
    if (!ok) return DDHAL_DRIVER_NOTHANDLED_;
    puData->ddRVal = DD_OK_;
    return DDHAL_DRIVER_HANDLED_;
}

static WINAPI DWORD tt_OsThunkDdGetFlipStatus(HANDLE hSurface, DD_GETFLIPSTATUSDATA_ *puData)
{
    if (!puData || !tt_mem_writable(puData, sizeof(DD_GETFLIPSTATUSDATA_)))
        return DDHAL_DRIVER_NOTHANDLED_;
    pthread_mutex_lock(&g_ddthk_mu);
    bool ok = g_dd_surfs.count(hSurface) > 0;
    pthread_mutex_unlock(&g_ddthk_mu);
    if (!ok) return DDHAL_DRIVER_NOTHANDLED_;
    puData->ddRVal = DD_OK_;
    return DDHAL_DRIVER_HANDLED_;
}

static WINAPI HDC tt_OsThunkDdGetDC(HANDLE hSurface, void *puColorTable)
{
    (void)puColorTable;
    pthread_mutex_lock(&g_ddthk_mu);
    auto it = g_dd_surfs.find(hSurface);
    if (it == g_dd_surfs.end() || it->second->active_dc) {
        pthread_mutex_unlock(&g_ddthk_mu);
        return nullptr;
    }
    DWORD w = it->second->width, h = it->second->height;
    pthread_mutex_unlock(&g_ddthk_mu);

    auto create_dc = (HDC (WINAPI *)(HDC))tt_builtin_lookup("gdi32", "CreateCompatibleDC");
    auto create_bmp = (HBITMAP_ (WINAPI *)(HDC, int, int))tt_builtin_lookup("gdi32", "CreateCompatibleBitmap");
    auto sel_obj = (HGDIOBJ_ (WINAPI *)(HDC, HGDIOBJ_))tt_builtin_lookup("gdi32", "SelectObject");
    if (!create_dc) return nullptr;
    HDC dc = create_dc(nullptr);
    if (!dc) return nullptr;
    HBITMAP_ bmp = create_bmp ? create_bmp(dc, (int)w, (int)h) : nullptr;
    HGDIOBJ_ prev = (bmp && sel_obj) ? sel_obj(dc, bmp) : nullptr;

    pthread_mutex_lock(&g_ddthk_mu);
    it = g_dd_surfs.find(hSurface);
    if (it == g_dd_surfs.end() || it->second->active_dc) {
        pthread_mutex_unlock(&g_ddthk_mu);
        auto del_dc = (BOOL (WINAPI *)(HDC))tt_builtin_lookup("gdi32", "DeleteDC");
        auto del_obj = (BOOL (WINAPI *)(HGDIOBJ_))tt_builtin_lookup("gdi32", "DeleteObject");
        if (prev && sel_obj) sel_obj(dc, prev);
        if (bmp && del_obj) del_obj(bmp);
        if (del_dc) del_dc(dc);
        return nullptr;
    }
    it->second->active_dc = dc;
    it->second->active_bmp = bmp;
    it->second->prev_bmp = prev;
    pthread_mutex_unlock(&g_ddthk_mu);
    return dc;
}

static WINAPI BOOL tt_OsThunkDdReleaseDC(HANDLE hSurface)
{
    HDC dc = nullptr;
    HBITMAP_ bmp = nullptr;
    HGDIOBJ_ prev = nullptr;
    pthread_mutex_lock(&g_ddthk_mu);
    auto it = g_dd_surfs.find(hSurface);
    if (it == g_dd_surfs.end() || !it->second->active_dc) {
        pthread_mutex_unlock(&g_ddthk_mu);
        return FALSE;
    }
    dc = it->second->active_dc;
    bmp = it->second->active_bmp;
    prev = it->second->prev_bmp;
    it->second->active_dc = nullptr;
    it->second->active_bmp = nullptr;
    it->second->prev_bmp = nullptr;
    pthread_mutex_unlock(&g_ddthk_mu);
    auto sel_obj = (HGDIOBJ_ (WINAPI *)(HDC, HGDIOBJ_))tt_builtin_lookup("gdi32", "SelectObject");
    auto del_dc = (BOOL (WINAPI *)(HDC))tt_builtin_lookup("gdi32", "DeleteDC");
    auto del_obj = (BOOL (WINAPI *)(HGDIOBJ_))tt_builtin_lookup("gdi32", "DeleteObject");
    if (prev && sel_obj) sel_obj(dc, prev);
    if (bmp && del_obj) del_obj(bmp);
    if (del_dc) del_dc(dc);
    return TRUE;
}

static WINAPI DWORD tt_OsThunkDdGetDriverInfo(HANDLE hDirectDraw, DD_GETDRIVERINFODATA_ *puData)
{
    if (!puData || !tt_mem_writable(puData, sizeof(DD_GETDRIVERINFODATA_)))
        return DDHAL_DRIVER_NOTHANDLED_;
    pthread_mutex_lock(&g_ddthk_mu);
    bool ok = g_dd_objs.count(hDirectDraw) > 0;
    pthread_mutex_unlock(&g_ddthk_mu);
    if (!ok) return DDHAL_DRIVER_NOTHANDLED_;
    puData->dwActualSize = 0;
    puData->ddRVal = DDERR_UNSUPPORTED_;
    return DDHAL_DRIVER_HANDLED_;
}

static WINAPI DWORD tt_OsThunkDdGetDriverState(DD_GETDRIVERSTATEDATA_ *pdata)
{
    if (!pdata || !tt_mem_writable(pdata, sizeof(DD_GETDRIVERSTATEDATA_)))
        return DDHAL_DRIVER_NOTHANDLED_;
    pdata->ddRVal = DD_OK_;
    return DDHAL_DRIVER_HANDLED_;
}

static WINAPI HANDLE tt_OsThunkDdGetDxHandle(HANDLE hDirectDraw, HANDLE hSurface, BOOL bRelease)
{
    (void)bRelease;
    pthread_mutex_lock(&g_ddthk_mu);
    HANDLE ret = nullptr;
    if (hSurface && g_dd_surfs.count(hSurface)) ret = hSurface;
    else if (hDirectDraw && g_dd_objs.count(hDirectDraw)) ret = hDirectDraw;
    pthread_mutex_unlock(&g_ddthk_mu);
    return ret;
}

static WINAPI DWORD tt_OsThunkDdGetScanLine(HANDLE hDirectDraw, DD_GETSCANLINEDATA_ *puData)
{
    if (!puData || !tt_mem_writable(puData, sizeof(DD_GETSCANLINEDATA_)))
        return DDHAL_DRIVER_NOTHANDLED_;
    pthread_mutex_lock(&g_ddthk_mu);
    bool ok = g_dd_objs.count(hDirectDraw) > 0;
    pthread_mutex_unlock(&g_ddthk_mu);
    if (!ok) return DDHAL_DRIVER_NOTHANDLED_;
    static std::atomic<DWORD> line{0};
    puData->dwScanLine = line.fetch_add(17, std::memory_order_relaxed) % 1080u;
    puData->ddRVal = DD_OK_;
    return DDHAL_DRIVER_HANDLED_;
}

static WINAPI DWORD tt_OsThunkDdWaitForVerticalBlank(HANDLE hDirectDraw, DD_WAITFORVERTICALBLANKDATA_ *puData)
{
    if (!puData || !tt_mem_writable(puData, sizeof(DD_WAITFORVERTICALBLANKDATA_)))
        return DDHAL_DRIVER_NOTHANDLED_;
    pthread_mutex_lock(&g_ddthk_mu);
    bool ok = g_dd_objs.count(hDirectDraw) > 0;
    pthread_mutex_unlock(&g_ddthk_mu);
    if (!ok) return DDHAL_DRIVER_NOTHANDLED_;
    puData->bIsInVB = TRUE;
    puData->ddRVal = DD_OK_;
    return DDHAL_DRIVER_HANDLED_;
}

static WINAPI BOOL tt_OsThunkDdResetVisrgn(HANDLE hSurface, HWND hwnd)
{
    (void)hwnd;
    pthread_mutex_lock(&g_ddthk_mu);
    bool ok = g_dd_surfs.count(hSurface) > 0;
    pthread_mutex_unlock(&g_ddthk_mu);
    return ok ? TRUE : FALSE;
}

static WINAPI DWORD tt_OsThunkDdSetColorKey(HANDLE hSurface, DD_SETCOLORKEYDATA_ *puData)
{
    if (!puData || !tt_mem_writable(puData, sizeof(DD_SETCOLORKEYDATA_)))
        return DDHAL_DRIVER_NOTHANDLED_;
    DWORD ck_flags = puData->dwFlags;
    DWORD ck_low = puData->ckLow;
    DWORD ck_high = puData->ckHigh;
    pthread_mutex_lock(&g_ddthk_mu);
    auto it = g_dd_surfs.find(hSurface);
    if (it == g_dd_surfs.end()) {
        pthread_mutex_unlock(&g_ddthk_mu);
        return DDHAL_DRIVER_NOTHANDLED_;
    }
    it->second->ck_flags = ck_flags;
    it->second->ck_low = ck_low;
    it->second->ck_high = ck_high;
    pthread_mutex_unlock(&g_ddthk_mu);
    puData->ddRVal = DD_OK_;
    return DDHAL_DRIVER_HANDLED_;
}

static WINAPI DWORD tt_OsThunkDdColorControl(HANDLE hSurface, DD_COLORCONTROLDATA_ *puData)
{
    if (!puData || !tt_mem_writable(puData, sizeof(DD_COLORCONTROLDATA_)))
        return DDHAL_DRIVER_NOTHANDLED_;
    pthread_mutex_lock(&g_ddthk_mu);
    bool ok = g_dd_surfs.count(hSurface) > 0;
    pthread_mutex_unlock(&g_ddthk_mu);
    if (!ok) return DDHAL_DRIVER_NOTHANDLED_;
    puData->ddRVal = DD_OK_;
    return DDHAL_DRIVER_HANDLED_;
}

static WINAPI DWORD tt_OsThunkDdSetExclusiveMode(HANDLE hDirectDraw, DD_SETEXCLUSIVEMODEDATA_ *puData)
{
    if (!puData || !tt_mem_writable(puData, sizeof(DD_SETEXCLUSIVEMODEDATA_)))
        return DDHAL_DRIVER_NOTHANDLED_;
    BOOL excl = puData->dwEnterExcl ? TRUE : FALSE;
    pthread_mutex_lock(&g_ddthk_mu);
    auto it = g_dd_objs.find(hDirectDraw);
    if (it == g_dd_objs.end()) {
        pthread_mutex_unlock(&g_ddthk_mu);
        return DDHAL_DRIVER_NOTHANDLED_;
    }
    it->second->exclusive = excl;
    pthread_mutex_unlock(&g_ddthk_mu);
    puData->ddRVal = DD_OK_;
    return DDHAL_DRIVER_HANDLED_;
}

static WINAPI BOOL tt_OsThunkDdSetGammaRamp(HANDLE hDirectDraw, HDC hdc, void *lpGammaRamp)
{
    (void)hdc;
    if (!lpGammaRamp || !tt_mem_readable(lpGammaRamp, 3 * 256 * sizeof(uint16_t))) return FALSE;
    uint16_t ramp[3 * 256];
    memcpy(ramp, lpGammaRamp, sizeof(ramp));
    pthread_mutex_lock(&g_ddthk_mu);
    auto it = g_dd_objs.find(hDirectDraw);
    if (it == g_dd_objs.end()) {
        pthread_mutex_unlock(&g_ddthk_mu);
        return FALSE;
    }
    memcpy(it->second->gamma, ramp, sizeof(it->second->gamma));
    pthread_mutex_unlock(&g_ddthk_mu);
    return TRUE;
}

static WINAPI DWORD tt_OsThunkDdSetOverlayPosition(HANDLE hSurfaceSource, HANDLE hSurfaceDestination,
                                                   DD_SETOVERLAYPOSITIONDATA_ *puData)
{
    if (!puData || !tt_mem_writable(puData, sizeof(DD_SETOVERLAYPOSITIONDATA_)))
        return DDHAL_DRIVER_NOTHANDLED_;
    LONG ox = puData->lXPos, oy = puData->lYPos;
    pthread_mutex_lock(&g_ddthk_mu);
    auto sit = g_dd_surfs.find(hSurfaceSource);
    bool dok = g_dd_surfs.count(hSurfaceDestination) > 0;
    if (sit == g_dd_surfs.end() || !dok) {
        pthread_mutex_unlock(&g_ddthk_mu);
        return DDHAL_DRIVER_NOTHANDLED_;
    }
    sit->second->ovl_x = ox;
    sit->second->ovl_y = oy;
    pthread_mutex_unlock(&g_ddthk_mu);
    puData->ddRVal = DD_OK_;
    return DDHAL_DRIVER_HANDLED_;
}

static WINAPI DWORD tt_OsThunkDdUpdateOverlay(HANDLE hSurfaceDestination, HANDLE hSurfaceSource, void *puData)
{
    if (!puData || !tt_mem_readable(puData, sizeof(void *) * 2)) return DDHAL_DRIVER_NOTHANDLED_;
    pthread_mutex_lock(&g_ddthk_mu);
    bool ok = g_dd_surfs.count(hSurfaceDestination) > 0 && g_dd_surfs.count(hSurfaceSource) > 0;
    pthread_mutex_unlock(&g_ddthk_mu);
    return ok ? DDHAL_DRIVER_HANDLED_ : DDHAL_DRIVER_NOTHANDLED_;
}

/* D3D context thunks */
static WINAPI DWORD tt_OsThunkD3dContextCreate(HANDLE hDirectDrawLocal, HANDLE hSurfColor,
                                               HANDLE hSurfZ, D3DNTHAL_CONTEXTCREATEI_ *pdcci)
{
    if (!pdcci || !tt_mem_writable(pdcci, sizeof(D3DNTHAL_CONTEXTCREATEI_)))
        return DDHAL_DRIVER_NOTHANDLED_;
    DWORD pid = pdcci->dwPID;
    pthread_mutex_lock(&g_ddthk_mu);
    if (!g_dd_objs.count(hDirectDrawLocal)) {
        pthread_mutex_unlock(&g_ddthk_mu);
        return DDHAL_DRIVER_NOTHANDLED_;
    }
    std::unique_ptr<DdThkContext> ctx(new (std::nothrow) DdThkContext());
    if (!ctx) {
        pthread_mutex_unlock(&g_ddthk_mu);
        pdcci->ddrval = DDERR_OUTOFMEMORY_;
        return DDHAL_DRIVER_HANDLED_;
    }
    ctx->dd = hDirectDrawLocal;
    ctx->color_surf = hSurfColor;
    ctx->z_surf = hSurfZ;
    ctx->pid = pid;
    ctx->id = (ULONG_PTR)alloc_dd_handle();
    ULONG_PTR id = ctx->id;
    g_dd_ctxs[id] = std::move(ctx);
    pthread_mutex_unlock(&g_ddthk_mu);
    pdcci->dwhContext = id;
    pdcci->ddrval = DD_OK_;
    return DDHAL_DRIVER_HANDLED_;
}

static WINAPI DWORD tt_OsThunkD3dContextDestroy(D3DNTHAL_CONTEXTDESTROYDATA_ *pData)
{
    if (!pData || !tt_mem_writable(pData, sizeof(D3DNTHAL_CONTEXTDESTROYDATA_)))
        return DDHAL_DRIVER_NOTHANDLED_;
    ULONG_PTR ctx_id = pData->dwhContext;
    pthread_mutex_lock(&g_ddthk_mu);
    size_t erased = g_dd_ctxs.erase(ctx_id);
    pthread_mutex_unlock(&g_ddthk_mu);
    if (!erased) return DDHAL_DRIVER_NOTHANDLED_;
    pData->ddrval = DD_OK_;
    return DDHAL_DRIVER_HANDLED_;
}

static WINAPI DWORD tt_OsThunkD3dContextDestroyAll(D3DNTHAL_CONTEXTDESTROYALLDATA_ *pdcdad)
{
    if (!pdcdad || !tt_mem_writable(pdcdad, sizeof(D3DNTHAL_CONTEXTDESTROYALLDATA_)))
        return DDHAL_DRIVER_NOTHANDLED_;
    DWORD pid = pdcdad->dwPID;
    pthread_mutex_lock(&g_ddthk_mu);
    for (auto it = g_dd_ctxs.begin(); it != g_dd_ctxs.end(); ) {
        if (pid == 0 || it->second->pid == pid) it = g_dd_ctxs.erase(it);
        else ++it;
    }
    pthread_mutex_unlock(&g_ddthk_mu);
    pdcdad->ddrval = DD_OK_;
    return DDHAL_DRIVER_HANDLED_;
}

static WINAPI DWORD tt_OsThunkD3dValidateTextureStageState(D3DNTHAL_VALIDATETEXTURESTAGESTATEDATA_ *pData)
{
    if (!pData || !tt_mem_writable(pData, sizeof(D3DNTHAL_VALIDATETEXTURESTAGESTATEDATA_)))
        return DDHAL_DRIVER_NOTHANDLED_;
    ULONG_PTR ctx_id = pData->dwhContext;
    pthread_mutex_lock(&g_ddthk_mu);
    bool ok = g_dd_ctxs.count(ctx_id) > 0;
    pthread_mutex_unlock(&g_ddthk_mu);
    if (!ok) return DDHAL_DRIVER_NOTHANDLED_;
    pData->dwNumPasses = 1u;
    pData->ddrval = DD_OK_;
    return DDHAL_DRIVER_HANDLED_;
}

static WINAPI DWORD tt_OsThunkD3dDrawPrimitives2(HANDLE hCmdBuf, HANDLE hVBuf,
                                                  D3DNTHAL_DRAWPRIMITIVES2DATA_ *pded,
                                                  ULONG_PTR *pfpVidMemCmd, DWORD *pdwSizeCmd,
                                                  ULONG_PTR *pfpVidMemVtx, DWORD *pdwSizeVtx)
{
    if (!pded || !tt_mem_writable(pded, sizeof(D3DNTHAL_DRAWPRIMITIVES2DATA_)))
        return DDHAL_DRIVER_NOTHANDLED_;
    ULONG_PTR dwh_ctx = pded->dwhContext;
    bool ok = false, has_cmd = false, has_vtx = false;
    ULONG_PTR cmd_ptr = 0, vtx_ptr = 0;
    DWORD cmd_sz = 0, vtx_sz = 0;
    pthread_mutex_lock(&g_ddthk_mu);
    ok = g_dd_ctxs.count(dwh_ctx) > 0;
    auto cit = g_dd_surfs.find(hCmdBuf);
    auto vit = g_dd_surfs.find(hVBuf);
    if (cit != g_dd_surfs.end()) {
        has_cmd = true;
        cmd_ptr = (ULONG_PTR)cit->second->pixels.get();
        cmd_sz = (DWORD)cit->second->pixels_size;
    }
    if (vit != g_dd_surfs.end()) {
        has_vtx = true;
        vtx_ptr = (ULONG_PTR)vit->second->pixels.get();
        vtx_sz = (DWORD)vit->second->pixels_size;
    }
    pthread_mutex_unlock(&g_ddthk_mu);
    if (has_cmd) {
        if (pfpVidMemCmd && tt_mem_writable(pfpVidMemCmd, sizeof(ULONG_PTR))) *pfpVidMemCmd = cmd_ptr;
        if (pdwSizeCmd && tt_mem_writable(pdwSizeCmd, sizeof(DWORD))) *pdwSizeCmd = cmd_sz;
    }
    if (has_vtx) {
        if (pfpVidMemVtx && tt_mem_writable(pfpVidMemVtx, sizeof(ULONG_PTR))) *pfpVidMemVtx = vtx_ptr;
        if (pdwSizeVtx && tt_mem_writable(pdwSizeVtx, sizeof(DWORD))) *pdwSizeVtx = vtx_sz;
    }
    if (!ok) return DDHAL_DRIVER_NOTHANDLED_;
    pded->dwErrorOffset = 0;
    pded->ddrval = DD_OK_;
    return DDHAL_DRIVER_HANDLED_;
}

/* Motion Compensation thunks (10) */
struct DD_GETMOCOMPGUIDSDATA_ {
    void *lpDD;
    DWORD dwNumGuids;
    GUID *lpGuids;
    HRESULT ddRVal;
};
struct DD_GETMOCOMPFORMATSDATA_ {
    void *lpDD;
    const GUID *lpGuid;
    DWORD dwNumFormats;
    void *lpFormats;
    HRESULT ddRVal;
};
struct DD_GETMOCOMPCOMPBUFFDATA_ {
    void *lpDD;
    const GUID *lpGuid;
    DWORD dwWidth, dwHeight;
    DWORD ddPixelFormat[8];
    DWORD dwNumTypesCompBuffs;
    void *lpCompBuffInfo;
    HRESULT ddRVal;
};
struct DD_GETINTERNALMOCOMPDATA_ {
    void *lpDD;
    const GUID *lpGuid;
    DWORD dwWidth, dwHeight;
    DWORD ddPixelFormat[8];
    DWORD dwScratchMemAlloc;
    HRESULT ddRVal;
};
struct DD_CREATEMOCOMPDATA_ {
    void *lpDD;
    void *lpMoComp;
    const GUID *lpGuid;
    DWORD dwUncompWidth, dwUncompHeight;
    DWORD ddUncompPixelFormat[8];
    void *lpData;
    DWORD dwDataSize;
    HRESULT ddRVal;
};
struct DD_DESTROYMOCOMPDATA_ {
    void *lpDD;
    void *lpMoComp;
    HRESULT ddRVal;
};
struct DD_BEGINMOCOMPFRAMEDATA_ {
    void *lpDD;
    void *lpMoComp;
    void *lpDestSurface;
    DWORD dwInputDataSize;
    void *lpInputData;
    DWORD dwOutputDataSize;
    void *lpOutputData;
    HRESULT ddRVal;
};
struct DD_ENDMOCOMPFRAMEDATA_ {
    void *lpDD;
    void *lpMoComp;
    void *lpInputData;
    DWORD dwInputDataSize;
    HRESULT ddRVal;
};
struct DD_RENDERMOCOMPDATA_ {
    void *lpDD;
    void *lpMoComp;
    DWORD dwNumBuffers;
    void *lpBufferInfo;
    DWORD dwFunction;
    void *lpInputData;
    DWORD dwInputDataSize;
    void *lpOutputData;
    DWORD dwOutputDataSize;
    HRESULT ddRVal;
};
struct DD_QUERYMOCOMPSTATUSDATA_ {
    void *lpDD;
    void *lpMoComp;
    void *lpSurface;
    DWORD dwFlags;
    HRESULT ddRVal;
};

static WINAPI DWORD tt_OsThunkDdGetMoCompGuids(HANDLE hDirectDraw, DD_GETMOCOMPGUIDSDATA_ *puData)
{
    if (!puData || !tt_mem_writable(puData, sizeof(DD_GETMOCOMPGUIDSDATA_)))
        return DDHAL_DRIVER_NOTHANDLED_;
    pthread_mutex_lock(&g_ddthk_mu);
    bool ok = g_dd_objs.count(hDirectDraw) > 0;
    pthread_mutex_unlock(&g_ddthk_mu);
    if (!ok) return DDHAL_DRIVER_NOTHANDLED_;
    puData->dwNumGuids = 0;
    puData->ddRVal = DD_OK_;
    return DDHAL_DRIVER_HANDLED_;
}

static WINAPI DWORD tt_OsThunkDdGetMoCompFormats(HANDLE hDirectDraw, DD_GETMOCOMPFORMATSDATA_ *puData)
{
    if (!puData || !tt_mem_writable(puData, sizeof(DD_GETMOCOMPFORMATSDATA_)))
        return DDHAL_DRIVER_NOTHANDLED_;
    pthread_mutex_lock(&g_ddthk_mu);
    bool ok = g_dd_objs.count(hDirectDraw) > 0;
    pthread_mutex_unlock(&g_ddthk_mu);
    if (!ok) return DDHAL_DRIVER_NOTHANDLED_;
    puData->dwNumFormats = 0;
    puData->ddRVal = DD_OK_;
    return DDHAL_DRIVER_HANDLED_;
}

static WINAPI DWORD tt_OsThunkDdGetMoCompBuffInfo(HANDLE hDirectDraw, DD_GETMOCOMPCOMPBUFFDATA_ *puData)
{
    if (!puData || !tt_mem_writable(puData, sizeof(DD_GETMOCOMPCOMPBUFFDATA_)))
        return DDHAL_DRIVER_NOTHANDLED_;
    pthread_mutex_lock(&g_ddthk_mu);
    bool ok = g_dd_objs.count(hDirectDraw) > 0;
    pthread_mutex_unlock(&g_ddthk_mu);
    if (!ok) return DDHAL_DRIVER_NOTHANDLED_;
    puData->dwNumTypesCompBuffs = 0;
    puData->ddRVal = DD_OK_;
    return DDHAL_DRIVER_HANDLED_;
}

static WINAPI DWORD tt_OsThunkDdGetInternalMoCompInfo(HANDLE hDirectDraw, DD_GETINTERNALMOCOMPDATA_ *puData)
{
    if (!puData || !tt_mem_writable(puData, sizeof(DD_GETINTERNALMOCOMPDATA_)))
        return DDHAL_DRIVER_NOTHANDLED_;
    pthread_mutex_lock(&g_ddthk_mu);
    bool ok = g_dd_objs.count(hDirectDraw) > 0;
    pthread_mutex_unlock(&g_ddthk_mu);
    if (!ok) return DDHAL_DRIVER_NOTHANDLED_;
    puData->dwScratchMemAlloc = 0;
    puData->ddRVal = DD_OK_;
    return DDHAL_DRIVER_HANDLED_;
}

static WINAPI HANDLE tt_OsThunkDdCreateMoComp(HANDLE hDirectDraw, DD_CREATEMOCOMPDATA_ *puData)
{
    if (!puData || !tt_mem_writable(puData, sizeof(DD_CREATEMOCOMPDATA_))) return nullptr;
    GUID g{};
    bool has_guid = false;
    const GUID *pg = puData->lpGuid;
    if (pg && tt_mem_readable(pg, sizeof(GUID))) {
        memcpy(&g, pg, sizeof(g));
        has_guid = true;
    }
    pthread_mutex_lock(&g_ddthk_mu);
    if (!g_dd_objs.count(hDirectDraw)) {
        pthread_mutex_unlock(&g_ddthk_mu);
        puData->ddRVal = DDERR_INVALIDPARAMS_;
        return nullptr;
    }
    std::unique_ptr<DdThkMoComp> mc(new (std::nothrow) DdThkMoComp());
    if (!mc) {
        pthread_mutex_unlock(&g_ddthk_mu);
        puData->ddRVal = DDERR_OUTOFMEMORY_;
        return nullptr;
    }
    mc->dd = hDirectDraw;
    if (has_guid) mc->guid = g;
    HANDLE h = alloc_dd_handle();
    g_dd_mocomps[h] = std::move(mc);
    pthread_mutex_unlock(&g_ddthk_mu);
    puData->ddRVal = DD_OK_;
    return h;
}

static WINAPI DWORD tt_OsThunkDdDestroyMoComp(HANDLE hMoComp, DD_DESTROYMOCOMPDATA_ *puData)
{
    if (!puData || !tt_mem_writable(puData, sizeof(DD_DESTROYMOCOMPDATA_)))
        return DDHAL_DRIVER_NOTHANDLED_;
    pthread_mutex_lock(&g_ddthk_mu);
    size_t erased = g_dd_mocomps.erase(hMoComp);
    pthread_mutex_unlock(&g_ddthk_mu);
    if (!erased) return DDHAL_DRIVER_NOTHANDLED_;
    puData->ddRVal = DD_OK_;
    return DDHAL_DRIVER_HANDLED_;
}

static WINAPI DWORD tt_OsThunkDdBeginMoCompFrame(HANDLE hMoComp, DD_BEGINMOCOMPFRAMEDATA_ *puData)
{
    if (!puData || !tt_mem_writable(puData, sizeof(DD_BEGINMOCOMPFRAMEDATA_)))
        return DDHAL_DRIVER_NOTHANDLED_;
    pthread_mutex_lock(&g_ddthk_mu);
    auto it = g_dd_mocomps.find(hMoComp);
    if (it == g_dd_mocomps.end()) {
        pthread_mutex_unlock(&g_ddthk_mu);
        return DDHAL_DRIVER_NOTHANDLED_;
    }
    it->second->in_frame = true;
    pthread_mutex_unlock(&g_ddthk_mu);
    puData->ddRVal = DD_OK_;
    return DDHAL_DRIVER_HANDLED_;
}

static WINAPI DWORD tt_OsThunkDdEndMoCompFrame(HANDLE hMoComp, DD_ENDMOCOMPFRAMEDATA_ *puData)
{
    if (!puData || !tt_mem_writable(puData, sizeof(DD_ENDMOCOMPFRAMEDATA_)))
        return DDHAL_DRIVER_NOTHANDLED_;
    pthread_mutex_lock(&g_ddthk_mu);
    auto it = g_dd_mocomps.find(hMoComp);
    if (it == g_dd_mocomps.end()) {
        pthread_mutex_unlock(&g_ddthk_mu);
        return DDHAL_DRIVER_NOTHANDLED_;
    }
    it->second->in_frame = false;
    pthread_mutex_unlock(&g_ddthk_mu);
    puData->ddRVal = DD_OK_;
    return DDHAL_DRIVER_HANDLED_;
}

static WINAPI DWORD tt_OsThunkDdRenderMoComp(HANDLE hMoComp, DD_RENDERMOCOMPDATA_ *puData)
{
    if (!puData || !tt_mem_writable(puData, sizeof(DD_RENDERMOCOMPDATA_)))
        return DDHAL_DRIVER_NOTHANDLED_;
    pthread_mutex_lock(&g_ddthk_mu);
    bool ok = g_dd_mocomps.count(hMoComp) > 0;
    pthread_mutex_unlock(&g_ddthk_mu);
    if (!ok) return DDHAL_DRIVER_NOTHANDLED_;
    puData->ddRVal = DD_OK_;
    return DDHAL_DRIVER_HANDLED_;
}

static WINAPI DWORD tt_OsThunkDdQueryMoCompStatus(HANDLE hMoComp, DD_QUERYMOCOMPSTATUSDATA_ *puData)
{
    if (!puData || !tt_mem_writable(puData, sizeof(DD_QUERYMOCOMPSTATUSDATA_)))
        return DDHAL_DRIVER_NOTHANDLED_;
    pthread_mutex_lock(&g_ddthk_mu);
    bool ok = g_dd_mocomps.count(hMoComp) > 0;
    pthread_mutex_unlock(&g_ddthk_mu);
    if (!ok) return DDHAL_DRIVER_NOTHANDLED_;
    puData->ddRVal = DD_OK_;
    return DDHAL_DRIVER_HANDLED_;
}

/* ==================================================================
 * 2. msdelta.dll (15 exports)
 *    Real PA30 delta codec + OpenSSL hash + PE normalization + PA19 fallback.
 * ================================================================== */

typedef int64_t DELTA_FILE_TYPE_;
typedef int64_t DELTA_FLAG_TYPE_;

static constexpr DELTA_FILE_TYPE_ DELTA_FILE_TYPE_RAW_   = 0x01;
static constexpr DELTA_FILE_TYPE_ DELTA_FILE_TYPE_I386_  = 0x02;
static constexpr DELTA_FILE_TYPE_ DELTA_FILE_TYPE_AMD64_ = 0x08;
static constexpr DELTA_FLAG_TYPE_ DELTA_APPLY_ALLOW_PA19_= 0x01;
static constexpr DELTA_FLAG_TYPE_ DELTA_FLAG_IGNORE_SZ_  = 0x20000;
static constexpr SIZE_T           DELTA_MAX_FILE_SZ_     = 32u * 1024u * 1024u;
static constexpr DWORD            DELTA_MAX_HASH_SZ_     = 32u;

static constexpr DWORD CALG_MD5_     = 0x00008003u;
static constexpr DWORD CALG_SHA1_    = 0x00008004u;
static constexpr DWORD CALG_SHA_256_ = 0x0000800Cu;

struct DELTA_INPUT_ {
    union {
        const void *lpcStart;
        void *lpStart;
    };
    SIZE_T uSize;
    BOOL Editable;
};
static_assert(sizeof(DELTA_INPUT_) == (TT_64 ? 24 : 12), "DELTA_INPUT ABI size");
struct DELTA_OUTPUT_ {
    void *lpStart;
    SIZE_T uSize;
};
static_assert(sizeof(DELTA_OUTPUT_) == (TT_64 ? 16 : 8), "DELTA_OUTPUT ABI size");
struct DELTA_HASH_ {
    DWORD HashSize;
    BYTE HashValue[DELTA_MAX_HASH_SZ_];
};
static_assert(sizeof(DELTA_HASH_) == 36, "DELTA_HASH ABI size");
struct alignas(8) DELTA_HEADER_INFO_ {
    DELTA_FILE_TYPE_ FileTypeSet;
    DELTA_FILE_TYPE_ FileType;
    DELTA_FLAG_TYPE_ Flags;
    SIZE_T TargetSize;
    FILETIME_ TargetFileTime;
    DWORD TargetHashAlgId;
    DELTA_HASH_ TargetHash;
};
static_assert(sizeof(DELTA_HEADER_INFO_) == 80, "DELTA_HEADER_INFO ABI size");
static_assert(offsetof(DELTA_HEADER_INFO_, TargetHash) == (TT_64 ? 44 : 40), "DELTA_HEADER_INFO TargetHash offset");

static bool delta_compute_hash(DWORD alg_id, const uint8_t *data, size_t len, DELTA_HASH_ &out)
{
    memset(&out, 0, sizeof(out));
    const EVP_MD *md = nullptr;
    if (alg_id == 0 || alg_id == 32u || alg_id == 0x8000u) {
        uint32_t c = tt_crc32(data, len);
        out.HashSize = 4;
        memcpy(out.HashValue, &c, 4);
        return true;
    }
    /* Win11 26100 msdelta.dll supports MD5 (0x8003) & SHA1 (0x8004) and rejects SHA-256 (0x800C) with ERROR_INVALID_DATA (13). */
    if (alg_id == CALG_MD5_) md = EVP_md5();
    else if (alg_id == CALG_SHA1_) md = EVP_sha1();
    else return false;
    unsigned int hlen = 0;
    if (!EVP_Digest(data, len, out.HashValue, &hlen, md, nullptr)) return false;
    out.HashSize = (DWORD)hlen;
    return true;
}

static DELTA_FILE_TYPE_ detect_pe_filetype(const uint8_t *buf, size_t len, DELTA_FILE_TYPE_ allowed)
{
    uint16_t mach = 0;
    if ((allowed & ~DELTA_FILE_TYPE_RAW_) && tt_pe_parse_coff(buf, len, nullptr, &mach)) {
        if (mach == 0x014Cu && (allowed & DELTA_FILE_TYPE_I386_)) return DELTA_FILE_TYPE_I386_;
        if (mach == 0x8664u && (allowed & DELTA_FILE_TYPE_AMD64_)) return DELTA_FILE_TYPE_AMD64_;
    }
    return DELTA_FILE_TYPE_RAW_;
}

static void normalize_pe_inplace(uint8_t *buf, size_t len, DELTA_FILE_TYPE_ ftype)
{
    if (ftype == DELTA_FILE_TYPE_RAW_) return;
    uint32_t pe_off = 0;
    uint16_t opt_sz = 0;
    if (!tt_pe_parse_coff(buf, len, &pe_off, nullptr, nullptr, &opt_sz)) return;
    /* Zero COFF TimeDateStamp (+8) and OptionalHeader CheckSum (+24+64 = +88) */
    memset(buf + pe_off + 8, 0, 4);
    size_t cksum_end = 0;
    if (opt_sz >= 68u &&
        !__builtin_add_overflow(static_cast<size_t>(pe_off), static_cast<size_t>(24u + 68u), &cksum_end) &&
        cksum_end <= len)
        memset(buf + pe_off + 24u + 64u, 0, 4);
}

/* Legacy 128-byte Titania PA30 container header (retained read-only for backward compat) */
#pragma pack(push, 1)
struct PA30_HDR_ {
    char     magic[4];       /* "PA30" */
    uint32_t version;        /* 1 */
    int64_t  file_type_set;
    int64_t  file_type;
    int64_t  flags;
    uint64_t target_size;
    FILETIME_ target_time;
    uint32_t hash_alg_id;
    uint32_t hash_size;
    uint8_t  target_hash[32];
    uint64_t source_size;
    uint32_t op_count;
    uint32_t payload_crc32;
    uint8_t  reserved[24];
};
#pragma pack(pop)
static_assert(sizeof(PA30_HDR_) == 128, "PA30_HDR_ size");

static pthread_mutex_t g_delta_alloc_mu = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_set<void *> g_delta_allocs;

static void *delta_alloc(size_t sz)
{
    void *p = tt_heap_alloc(sz ? sz : 1, false);
    if (p) {
        pthread_mutex_lock(&g_delta_alloc_mu);
        g_delta_allocs.insert(p);
        pthread_mutex_unlock(&g_delta_alloc_mu);
    }
    return p;
}

static WINAPI BOOL tt_DeltaFree(void *lpMemory)
{
    if (!lpMemory) return TRUE;
    pthread_mutex_lock(&g_delta_alloc_mu);
    auto it = g_delta_allocs.find(lpMemory);
    if (it == g_delta_allocs.end()) {
        pthread_mutex_unlock(&g_delta_alloc_mu);
        tt_set_last_error(ERR_INVALID_DATA_);
        return FALSE;
    }
    g_delta_allocs.erase(it);
    pthread_mutex_unlock(&g_delta_alloc_mu);
    tt_heap_free(lpMemory);
    return TRUE;
}

static bool decode_u32_le(const uint8_t *buf, size_t len, size_t &pos, uint32_t &out)
{
    if (pos > len || len - pos < 4) return false;
    out = tt_rd32_le(buf + pos);
    pos += 4;
    return true;
}

/* ---- Real MS-Delta PA30 outer LSB-first bitstream + nibble varints + LZXD codec ---- */

struct Pa30BitReader {
    const uint8_t *buf = nullptr;
    size_t len = 0;
    uint64_t bit_pos = 0;
    uint64_t bit_end = 0;
    bool ok = true;

    Pa30BitReader(const uint8_t *p, size_t n) : buf(p), len(n), bit_pos(0), bit_end((uint64_t)n * 8u) {}
    bool init_padding()
    {
        if (len == 0) { ok = false; return false; }
        uint64_t pad = read_bits(3);
        if (!ok || pad >= 8u || bit_pos + pad > bit_end) { ok = false; return false; }
        bit_end -= pad;
        return true;
    }
    uint64_t read_bits(unsigned n)
    {
        if (!ok || n > 64u || (uint64_t)n > bit_end - bit_pos) { ok = false; return 0; }
        uint64_t v = 0;
        for (unsigned i = 0; i < n; i++) {
            uint64_t bi = bit_pos++;
            if (buf[(size_t)(bi >> 3)] & (1u << (bi & 7u))) v |= (1ULL << i);
        }
        return v;
    }
    uint64_t read_number()
    {
        unsigned z = 0;
        while (z < 16u) {
            uint64_t b = read_bits(1);
            if (!ok) return 0;
            if (b) break;
            z++;
        }
        if (z >= 16u) { ok = false; return 0; }
        return read_bits((z + 1u) * 4u);
    }
    bool read_buffer(const uint8_t *&ptr_out, size_t &len_out)
    {
        uint64_t n = read_number();
        if (!ok) return false;
        if (bit_pos & 7u) bit_pos = (bit_pos + 7u) & ~7ULL;
        uint64_t byte_pos = bit_pos >> 3;
        uint64_t byte_end = bit_end >> 3;
        if (byte_pos > byte_end || n > byte_end - byte_pos || n > (uint64_t)SIZE_MAX) { ok = false; return false; }
        ptr_out = buf + (size_t)byte_pos;
        len_out = (size_t)n;
        bit_pos += n * 8u;
        return true;
    }
};

struct Pa30BitWriter {
    tt::TryBuf bytes;
    uint8_t cur = 0;
    unsigned bit_cnt = 0;
    bool ok = true;

    Pa30BitWriter() { write_bits(0, 3); /* placeholder for 3-bit trailing padding count */ }
    void push_byte(uint8_t b)
    {
        if (ok && !bytes.append(&b, 1)) ok = false;
    }
    void write_bits(uint64_t v, unsigned n)
    {
        for (unsigned i = 0; i < n && ok; i++) {
            if ((v >> i) & 1u) cur |= (uint8_t)(1u << bit_cnt);
            if (++bit_cnt == 8u) { push_byte(cur); cur = 0; bit_cnt = 0; }
        }
    }
    void write_number(uint64_t v)
    {
        unsigned nibbles = 1;
        uint64_t t = v >> 4;
        while (t && nibbles < 16u) { nibbles++; t >>= 4; }
        write_bits(1ULL << (nibbles - 1u), nibbles);
        write_bits(v, nibbles * 4u);
    }
    void write_buffer(const uint8_t *p, size_t n)
    {
        write_number(n);
        if (bit_cnt) { push_byte(cur); cur = 0; bit_cnt = 0; }
        if (ok && n && !bytes.append(p, n)) ok = false;
    }
    void finish()
    {
        uint8_t pad = 0;
        if (bit_cnt) {
            pad = (uint8_t)(8u - bit_cnt);
            push_byte(cur);
            cur = 0;
            bit_cnt = 0;
        }
        if (ok && bytes.size() > 0) {
            uint8_t *b0 = reinterpret_cast<uint8_t *>(const_cast<char *>(bytes.data()));
            b0[0] = (uint8_t)((b0[0] & ~0x07u) | (pad & 0x07u));
        }
    }
};

/* Self-contained LZXD decoder + verbatim delta encoder for real MS-Delta PA30 payloads */
struct Pa30Lzxd {
    static constexpr uint32_t EXTRA_BITS[51] = {
        0,0,0,0, 1,1,2,2, 3,3,4,4, 5,5,6,6, 7,7,8,8, 9,9,10,10, 11,11,12,12, 13,13,14,14,
        15,15,16,16, 17,17,17,17, 17,17,17,17, 17,17,17,17, 17,17,17
    };
    static constexpr uint32_t BASE_POS[51] = {
        0,1,2,3, 4,6,8,12, 16,24,32,48, 64,96,128,192, 256,384,512,768,
        1024,1536,2048,3072, 4096,6144,8192,12288, 16384,24576,32768,49152,
        65536,98304,131072,196608, 262144,393216,524288,655360, 786432,917504,
        1048576,1179648, 1310720,1441792,1572864,1703936, 1835008,1966080,2097152
    };

    struct HuffTab {
        std::vector<uint16_t> fast, left, right;
        uint32_t tbits = 0;
        bool build(const uint8_t *lens, uint32_t nsyms, uint32_t tb)
        {
            tbits = tb;
            uint32_t tsz = 1u << tb;
            fast.assign(tsz, 0xFFFFu);
            left.assign(nsyms * 2 + 16, 0);
            right.assign(nsyms * 2 + 16, 0);
            uint32_t pos = 0, next_sym = nsyms;
            for (uint32_t bit = 1; bit <= tb; bit++) {
                uint32_t step = 1u << (tb - bit);
                for (uint32_t sym = 0; sym < nsyms; sym++) {
                    if (lens[sym] != bit) continue;
                    if (pos + step > tsz) return false;
                    for (uint32_t j = 0; j < step; j++) fast[pos + j] = (uint16_t)sym;
                    pos += step;
                }
            }
            if (pos == tsz) return true;
            pos <<= (16 - tb);
            uint32_t tmask = 1u << 15;
            for (uint32_t bit = tb + 1; bit <= 16; bit++) {
                uint32_t step = 1u << (16 - bit);
                for (uint32_t sym = 0; sym < nsyms; sym++) {
                    if (lens[sym] != bit) continue;
                    if (pos + step > (1u << 16)) return false;
                    uint32_t leaf = pos >> (16 - tb);
                    if (fast[leaf] == 0xFFFFu) {
                        if (next_sym >= left.size()) return false;
                        fast[leaf] = (uint16_t)next_sym++;
                    }
                    uint32_t cur = fast[leaf];
                    for (uint32_t b = tb + 1; b < bit; b++) {
                        uint32_t dir = (pos & (tmask >> (b - 1))) ? 1 : 0;
                        uint16_t &ch = dir ? right[cur] : left[cur];
                        if (!ch) { if (next_sym >= left.size()) return false; ch = (uint16_t)next_sym++; }
                        cur = ch;
                    }
                    ((pos & (tmask >> (bit - 1))) ? right[cur] : left[cur]) = (uint16_t)sym;
                    pos += step;
                }
            }
            return pos == (1u << 16);
        }
    };

    const uint8_t *in = nullptr;
    size_t in_len = 0, in_pos = 0;
    uint64_t bit_buf = 0;
    int bit_cnt = 0;
    int eof_words = 0;
    uint8_t main_lens[656] = {}, len_lens[249] = {}, align_lens[8] = {}, pre_lens[20] = {};
    HuffTab h_main, h_len, h_align, h_pre;

    void fill_bits(int n)
    {
        while (bit_cnt < n && bit_cnt <= 48) {
            uint16_t w = 0;
            if (in_pos + 2 <= in_len) { w = tt_rd16_le(in + in_pos); in_pos += 2; }
            else if (in_pos < in_len) { w = in[in_pos++]; eof_words++; }
            else { eof_words++; }
            bit_buf |= ((uint64_t)w) << (48 - bit_cnt);
            bit_cnt += 16;
        }
    }
    uint32_t read_bits(int n)
    {
        if (!n) return 0;
        fill_bits(n);
        uint32_t v = (uint32_t)(bit_buf >> (64 - n));
        bit_buf <<= n;
        bit_cnt -= n;
        return v;
    }
    bool decode_huff(const HuffTab &t, const uint8_t *lens, uint32_t nsyms, uint32_t &out_sym)
    {
        fill_bits(16);
        uint32_t sym = t.fast[bit_buf >> (64 - t.tbits)];
        if (sym == 0xFFFFu) return false;
        if (sym >= nsyms) {
            uint64_t mask = 1ULL << (63 - t.tbits);
            while (sym >= nsyms) {
                sym = (bit_buf & mask) ? t.right[sym] : t.left[sym];
                mask >>= 1;
                if (!mask && sym >= nsyms) return false;
            }
        }
        uint8_t l = lens[sym];
        if (!l || l > 16) return false;
        bit_buf <<= l;
        bit_cnt -= l;
        out_sym = sym;
        return true;
    }
    bool read_lens(uint8_t *lens, uint32_t first, uint32_t last)
    {
        for (int i = 0; i < 20; i++) pre_lens[i] = (uint8_t)read_bits(4);
        if (!h_pre.build(pre_lens, 20, 6)) return false;
        for (uint32_t x = first; x < last;) {
            uint32_t sym = 0;
            if (!decode_huff(h_pre, pre_lens, 20, sym)) return false;
            if (sym == 17) {
                uint32_t run = read_bits(4) + 4;
                if (x + run > last) return false;
                while (run--) lens[x++] = 0;
            } else if (sym == 18) {
                uint32_t run = read_bits(5) + 20;
                if (x + run > last) return false;
                while (run--) lens[x++] = 0;
            } else if (sym == 19) {
                uint32_t run = read_bits(1) + 4;
                uint32_t s2 = 0;
                if (!decode_huff(h_pre, pre_lens, 20, s2) || s2 > 16) return false;
                uint8_t val = (uint8_t)((lens[x] + 17 - s2) % 17);
                if (x + run > last) return false;
                while (run--) lens[x++] = val;
            } else if (sym <= 16) {
                lens[x] = (uint8_t)((lens[x] + 17 - sym) % 17);
                x++;
            } else return false;
        }
        return true;
    }

    bool decode(const uint8_t *src, size_t src_len, const uint8_t *old_buf, size_t old_len,
                uint8_t *dst, size_t dst_len, uint32_t win_bits)
    {
        if (win_bits < 15) win_bits = 15;
        if (win_bits > 25) win_bits = 25;
        uint32_t win_size = 1u << win_bits;
        std::unique_ptr<uint8_t[]> win(new (std::nothrow) uint8_t[win_size]());
        if (!win) return false;
        if (old_buf && old_len > 0) {
            size_t pre = std::min<size_t>(old_len, win_size);
            memcpy(win.get() + (win_size - pre), old_buf + (old_len - pre), pre);
        }
        uint32_t win_pos = 0, r0 = 1, r1 = 1, r2 = 1;
        uint32_t num_pos_slots = (win_bits <= 19) ? (win_bits * 2u) : (win_bits == 20 ? 42u : 50u);
        uint32_t main_elems = 256u + num_pos_slots * 8u;
        memset(main_lens, 0, sizeof main_lens);
        memset(len_lens, 0, sizeof len_lens);
        in = src; in_len = src_len; in_pos = 0; bit_buf = 0; bit_cnt = 0; eof_words = 0;

        size_t out_pos = 0;
        while (out_pos < dst_len) {
            if (eof_words > 4) return false;
            uint32_t btype = read_bits(3);
            uint32_t blen = read_bits(24);
            if (!blen) return false;
            if (btype == 1 || btype == 2) {
                if (btype == 2) {
                    for (int i = 0; i < 8; i++) align_lens[i] = (uint8_t)read_bits(3);
                    if (!h_align.build(align_lens, 8, 7)) return false;
                }
                if (!read_lens(main_lens, 0, 256) || !read_lens(main_lens, 256, main_elems) ||
                    !h_main.build(main_lens, main_elems, 12) ||
                    !read_lens(len_lens, 0, 249) || !h_len.build(len_lens, 249, 10))
                    return false;
                uint32_t rem = blen;
                while (rem > 0 && out_pos < dst_len) {
                    if (eof_words > 4) return false;
                    uint32_t sym = 0;
                    if (!decode_huff(h_main, main_lens, main_elems, sym)) return false;
                    if (sym < 256) {
                        win[win_pos] = (uint8_t)sym;
                        dst[out_pos++] = (uint8_t)sym;
                        win_pos = (win_pos + 1u) & (win_size - 1u);
                        rem--;
                    } else {
                        uint32_t ms = sym - 256u;
                        uint32_t slot = ms >> 3;
                        uint32_t lhdr = ms & 7u;
                        uint32_t mlen = lhdr + 2u;
                        if (lhdr == 7u) {
                            uint32_t lsym = 0;
                            if (!decode_huff(h_len, len_lens, 249, lsym)) return false;
                            mlen = lsym + 9u;
                        }
                        uint32_t moff = 0;
                        if (slot == 0) { moff = r0; }
                        else if (slot == 1) { moff = r1; r1 = r0; r0 = moff; }
                        else if (slot == 2) { moff = r2; r2 = r0; r0 = moff; }
                        else {
                            if (slot >= 51) return false;
                            uint32_t eb = EXTRA_BITS[slot];
                            uint32_t extra = 0;
                            if (btype == 2 && eb >= 3) {
                                extra = read_bits((int)(eb - 3)) << 3;
                                uint32_t al = 0;
                                if (!decode_huff(h_align, align_lens, 8, al)) return false;
                                extra |= al;
                            } else if (eb) {
                                extra = read_bits((int)eb);
                            }
                            moff = BASE_POS[slot] + extra - 2u;
                            r2 = r1; r1 = r0; r0 = moff;
                        }
                        if (moff == 0 || moff > win_size || mlen > rem || mlen > dst_len - out_pos) return false;
                        for (uint32_t k = 0; k < mlen; k++) {
                            uint8_t b = win[(win_pos - moff) & (win_size - 1u)];
                            win[win_pos] = b;
                            dst[out_pos++] = b;
                            win_pos = (win_pos + 1u) & (win_size - 1u);
                        }
                        rem -= mlen;
                    }
                }
            } else if (btype == 3) {
                /* Uncompressed block */
                while (bit_cnt >= 16) {
                    if (eof_words > 0) eof_words--;
                    else if (in_pos >= 2) in_pos -= 2;
                    bit_cnt -= 16;
                }
                bit_buf = 0; bit_cnt = 0; eof_words = 0;
                if (in_pos + 12 > in_len) return false;
                r0 = tt_rd32_le(in + in_pos); r1 = tt_rd32_le(in + in_pos + 4); r2 = tt_rd32_le(in + in_pos + 8);
                in_pos += 12;
                if (blen > dst_len - out_pos || blen > in_len - in_pos) return false;
                for (uint32_t k = 0; k < blen; k++) {
                    uint8_t b = in[in_pos++];
                    win[win_pos] = b;
                    dst[out_pos++] = b;
                    win_pos = (win_pos + 1u) & (win_size - 1u);
                }
                if (blen & 1u) { if (in_pos < in_len) in_pos++; }
            } else return false;
        }
        return true;
    }

    /* Canonical LZX verbatim delta encoder (preloads source into window and emits LZX matches + literals) */
    struct BitOut {
        tt::TryBuf out;
        uint32_t buf = 0;
        int cnt = 0;
        bool ok = true;
        void put(uint32_t v, int n)
        {
            while (n > 0 && ok) {
                int take = std::min(n, 16 - cnt);
                uint32_t bits = (v >> (n - take)) & ((1u << take) - 1u);
                buf = (buf << take) | bits;
                cnt += take;
                n -= take;
                if (cnt == 16) {
                    uint8_t w[2] = { (uint8_t)(buf & 0xFFu), (uint8_t)((buf >> 8) & 0xFFu) };
                    if (!out.append(w, 2)) ok = false;
                    buf = 0; cnt = 0;
                }
            }
        }
        void flush()
        {
            if (cnt > 0 && ok) {
                buf <<= (16 - cnt);
                uint8_t w[2] = { (uint8_t)(buf & 0xFFu), (uint8_t)((buf >> 8) & 0xFFu) };
                if (!out.append(w, 2)) ok = false;
                buf = 0; cnt = 0;
            }
        }
    };

    static void build_canon_codes(const uint8_t *lens, uint32_t n, uint16_t *codes)
    {
        uint32_t code = 0;
        for (uint32_t bit = 1; bit <= 16; bit++) {
            for (uint32_t s = 0; s < n; s++) {
                if (lens[s] == bit) { codes[s] = (uint16_t)code; code++; }
            }
            code <<= 1;
        }
    }

    static bool encode_delta(const uint8_t *src, size_t slen, const uint8_t *tgt, size_t tlen,
                             uint32_t &win_bits_out, tt::TryBuf &lzx_out)
    {
        lzx_out = tt::TryBuf();
        win_bits_out = 17; /* 128 KiB window (PA30 minimum) */
        while ((1ULL << win_bits_out) < std::max<size_t>(slen + 64u, 131072u) && win_bits_out < 21u)
            win_bits_out++;
        uint32_t win_size = 1u << win_bits_out;
        uint32_t num_pos_slots = (win_bits_out <= 19) ? (win_bits_out * 2u) : (win_bits_out == 20 ? 42u : 50u);
        uint32_t main_elems = 256u + num_pos_slots * 8u;
        if (tlen == 0) return true;

        /* Fixed exact Kraft=1.0 canonical trees (zero large stack arrays):
         * pretree: 12x4b + 8x5b; main: 512x9b (code=i); len: 7x7b (code=i) + 242x8b (code=14+(i-7)) */
        static constexpr uint8_t plens[20] = { 4,4,4,4,4,4,4,4,4,4,4,4, 5,5,5,5,5,5,5,5 };
        uint16_t pcodes[20] = {};
        build_canon_codes(plens, 20, pcodes);
        auto mlen_at = [](uint32_t i) -> uint8_t { return i < 512u ? 9u : 0u; };
        auto llen_at = [](uint32_t i) -> uint8_t { return i < 7u ? 7u : 8u; };
        auto lcode_at = [](uint32_t i) -> uint16_t { return i < 7u ? (uint16_t)i : (uint16_t)(14u + (i - 7u)); };

        /* Preload source suffix into window for match indexing (OOM-safe fixed direct hash table) */
        size_t pre = (src && slen > 0) ? std::min<size_t>(slen, win_size) : 0;
        const uint8_t *src_tail = pre ? (src + (slen - pre)) : nullptr;
        constexpr uint32_t HT_SZ = 32768u;
        auto hash8 = [](uint64_t k) -> uint32_t { return (uint32_t)((k * 11400714819323198485ULL) >> 49); };
        std::unique_ptr<uint32_t[]> ht;
        if (pre >= 8) {
            ht.reset(new (std::nothrow) uint32_t[HT_SZ]);
            if (ht) {
                memset(ht.get(), 0xFF, HT_SZ * sizeof(uint32_t));
                size_t step = (pre > 65536) ? 8 : 2;
                for (size_t i = 0; i + 8 <= pre; i += step) {
                    uint64_t k = 0; memcpy(&k, src_tail + i, 8);
                    uint32_t h = hash8(k);
                    if (ht[h] == UINT32_MAX) ht[h] = (uint32_t)i;
                }
            }
        }

        BitOut bo;
        auto write_tree = [&](bool first_blk, auto want_fn, uint32_t first, uint32_t last) {
            for (int i = 0; i < 20 && bo.ok; i++) bo.put(plens[i], 4);
            for (uint32_t x = first; x < last && bo.ok; x++) {
                uint8_t w = want_fn(x);
                uint32_t sym = first_blk ? (uint32_t)((17u - w) % 17u) : 0u;
                bo.put(pcodes[sym], plens[sym]);
            }
        };

        size_t pos = 0;
        uint32_t win_pos = 0;
        bool first_blk = true;
        while (pos < tlen && bo.ok) {
            uint32_t blen = (uint32_t)std::min<size_t>(tlen - pos, 65536u);
            bo.put(1u /* verbatim */, 3);
            bo.put(blen, 24);
            write_tree(first_blk, mlen_at, 0, 256);
            write_tree(first_blk, mlen_at, 256, main_elems);
            write_tree(first_blk, llen_at, 0, 249);
            first_blk = false;

            size_t bend = pos + blen;
            while (pos < bend && bo.ok) {
                uint32_t best_off = 0, best_len = 0;
                if (ht && pre >= 8 && pos + 8 <= bend) {
                    uint64_t k = 0; memcpy(&k, tgt + pos, 8);
                    uint32_t si = ht[hash8(k)];
                    if (si != UINT32_MAX && memcmp(src_tail + si, tgt + pos, 8) == 0) {
                        /* Offset in circular window: source tail lives at [win_size - pre .. win_size - 1] */
                        uint32_t src_wpos = (uint32_t)(win_size - pre + si);
                        uint32_t dist = (win_pos - src_wpos) & (win_size - 1u);
                        /* Matchable via slots 3..31: offset + 2 in [3 .. 65535] => dist in [1 .. 65533] */
                        if (pos < (size_t)src_wpos && dist >= 1u && dist <= 65533u) {
                            uint32_t ml = 8;
                            uint32_t max_ml = (uint32_t)std::min<size_t>({ (size_t)257u, bend - pos, pre - si });
                            while (ml < max_ml && src_tail[si + ml] == tgt[pos + ml]) ml++;
                            best_off = dist; best_len = ml;
                        }
                    }
                }
                if (best_len >= 8) {
                    uint32_t adj = best_off + 2u;
                    uint32_t slot = 3;
                    while (slot + 1 < 32 && BASE_POS[slot + 1] <= adj) slot++;
                    uint32_t extra = adj - BASE_POS[slot];
                    uint32_t lhdr = (best_len <= 8u) ? (best_len - 2u) : 7u;
                    uint32_t sym = 256u + slot * 8u + lhdr;
                    bo.put(sym, 9);
                    if (lhdr == 7u) {
                        uint32_t lsym = best_len - 9u;
                        bo.put(lcode_at(lsym), llen_at(lsym));
                    }
                    if (EXTRA_BITS[slot]) bo.put(extra, (int)EXTRA_BITS[slot]);
                    pos += best_len;
                    win_pos = (win_pos + best_len) & (win_size - 1u);
                } else {
                    uint8_t b = tgt[pos++];
                    bo.put(b, 9);
                    win_pos = (win_pos + 1u) & (win_size - 1u);
                }
            }
        }
        bo.flush();
        if (!bo.ok) return false;
        lzx_out = std::move(bo.out);
        return true;
    }
};

struct Pa30Parsed {
    bool is_legacy = false;
    DELTA_HEADER_INFO_ info = {};
    const uint8_t *preproc = nullptr;
    size_t preproc_len = 0;
    const uint8_t *patch = nullptr;
    size_t patch_len = 0;
    PA30_HDR_ legacy_hdr = {};
    const uint8_t *legacy_pay = nullptr;
    size_t legacy_pay_len = 0;
};

static bool is_valid_delta_alg(DWORD alg)
{
    return alg == 0u || alg == 32u || alg == 0x8000u || alg == CALG_MD5_ || alg == CALG_SHA1_;
}

static bool is_legacy_pa30(const uint8_t *delta, size_t dlen, bool check_crc, PA30_HDR_ &hdr)
{
    if (!delta || dlen < sizeof(PA30_HDR_) || memcmp(delta, "PA30", 4) != 0) return false;
    memcpy(&hdr, delta, sizeof hdr);
    if (hdr.version != 1u || hdr.hash_size > DELTA_MAX_HASH_SZ_ || !is_valid_delta_alg(hdr.hash_alg_id))
        return false;
    for (uint8_t b : hdr.reserved) if (b != 0) return false;
    if (!check_crc) return true;
    return tt_crc32(delta + sizeof(PA30_HDR_), dlen - sizeof(PA30_HDR_)) == hdr.payload_crc32;
}

/* Strip optional 4-byte CBS/WinSxS DCD/DCN/DCS + 4-byte CRC32 wrapper if present */
static void unwrap_pa30_container(const uint8_t *&delta, size_t &dlen)
{
    if (dlen >= 12 && (memcmp(delta, "DCD\x01", 4) == 0 || memcmp(delta, "DCN\x01", 4) == 0 || memcmp(delta, "DCS\x01", 4) == 0) &&
        memcmp(delta + 8, "PA30", 4) == 0) {
        delta += 8;
        dlen -= 8;
    }
}

static bool parse_pa30_header(const uint8_t *delta, size_t dlen, bool need_payload, Pa30Parsed &out)
{
    out = Pa30Parsed{};
    if (!delta || dlen < 13) return false;
    unwrap_pa30_container(delta, dlen);
    if (dlen < 13 || memcmp(delta, "PA30", 4) != 0) return false;

    /* Backward compatibility for legacy 128-byte Titania PA30_HDR_ blobs */
    if (is_legacy_pa30(delta, dlen, need_payload, out.legacy_hdr)) {
        out.is_legacy = true;
        out.legacy_pay = delta + sizeof(PA30_HDR_);
        out.legacy_pay_len = dlen - sizeof(PA30_HDR_);
        out.info.FileTypeSet = out.legacy_hdr.file_type_set;
        out.info.FileType = out.legacy_hdr.file_type;
        out.info.Flags = out.legacy_hdr.flags;
        out.info.TargetSize = (SIZE_T)out.legacy_hdr.target_size;
        out.info.TargetFileTime = out.legacy_hdr.target_time;
        out.info.TargetHashAlgId = out.legacy_hdr.hash_alg_id;
        out.info.TargetHash.HashSize = std::min<DWORD>(out.legacy_hdr.hash_size, DELTA_MAX_HASH_SZ_);
        if (out.info.TargetHash.HashSize) memcpy(out.info.TargetHash.HashValue, out.legacy_hdr.target_hash, out.info.TargetHash.HashSize);
        return true;
    }

    /* Real MS-Delta PA30 header: "PA30" + 8-byte LE FILETIME + LSB-first outer bitstream */
    out.info.TargetFileTime.dwLowDateTime = tt_rd32_le(delta + 4);
    out.info.TargetFileTime.dwHighDateTime = tt_rd32_le(delta + 8);
    Pa30BitReader br(delta + 12, dlen - 12);
    if (!br.init_padding()) return false;
    uint64_t fts = br.read_number();
    uint64_t ft  = br.read_number();
    uint64_t flg = br.read_number();
    uint64_t tsz = br.read_number();
    uint64_t alg = br.read_number();
    const uint8_t *hptr = nullptr;
    size_t hlen = 0;
    if (!br.read_buffer(hptr, hlen) || !br.ok || hlen > DELTA_MAX_HASH_SZ_ || tsz > SIZE_MAX)
        return false;
    out.info.FileTypeSet = (DELTA_FILE_TYPE_)fts;
    out.info.FileType = (DELTA_FILE_TYPE_)ft;
    out.info.Flags = (DELTA_FLAG_TYPE_)flg;
    out.info.TargetSize = (SIZE_T)tsz;
    out.info.TargetHashAlgId = (DWORD)alg;
    out.info.TargetHash.HashSize = (DWORD)hlen;
    if (hlen) memcpy(out.info.TargetHash.HashValue, hptr, hlen);
    if (need_payload) {
        if (!br.read_buffer(out.preproc, out.preproc_len)) return false;
        if (!br.read_buffer(out.patch, out.patch_len)) return false;
    }
    return br.ok;
}

static bool apply_pa30_bytes(const uint8_t *src, size_t slen,
                             const uint8_t *delta, size_t dlen,
                             tt::TryBuf &out)
{
    out = tt::TryBuf();
    Pa30Parsed parsed;
    if (!parse_pa30_header(delta, dlen, true, parsed)) {
        tt_set_last_error(ERR_INVALID_DATA_);
        return false;
    }
    if (parsed.is_legacy) {
        const PA30_HDR_ &hdr = parsed.legacy_hdr;
        if (hdr.target_size > SIZE_MAX || (hdr.op_count == 0u && hdr.target_size > 0u)) {
            tt_set_last_error(ERR_INVALID_DATA_);
            return false;
        }
        const uint8_t *pay = parsed.legacy_pay;
        size_t pay_len = parsed.legacy_pay_len;
        size_t target_sz = (size_t)hdr.target_size;
        size_t pos = 0;
        for (uint32_t i = 0; i < hdr.op_count; i++) {
            if (pos >= pay_len) { tt_set_last_error(ERR_INVALID_DATA_); out = tt::TryBuf(); return false; }
            uint8_t op = pay[pos++];
            if (op == 0x01u) {
                uint32_t n = 0;
                if (!decode_u32_le(pay, pay_len, pos, n) || n > pay_len - pos || n > target_sz - out.size()) {
                    tt_set_last_error(ERR_INVALID_DATA_); out = tt::TryBuf(); return false;
                }
                if (!out.append(pay + pos, n)) { tt_set_last_error(ERR_NOT_ENOUGH_MEM_); out = tt::TryBuf(); return false; }
                pos += n;
            } else if (op == 0x02u) {
                uint32_t soff = 0, mlen = 0;
                if (!decode_u32_le(pay, pay_len, pos, soff) || !decode_u32_le(pay, pay_len, pos, mlen) ||
                    !src || soff > slen || mlen > slen - soff || mlen > target_sz - out.size()) {
                    tt_set_last_error(ERR_INVALID_DATA_); out = tt::TryBuf(); return false;
                }
                if (!out.append(src + soff, mlen)) { tt_set_last_error(ERR_NOT_ENOUGH_MEM_); out = tt::TryBuf(); return false; }
            } else {
                tt_set_last_error(ERR_INVALID_DATA_); out = tt::TryBuf(); return false;
            }
        }
        if (out.size() != target_sz) { tt_set_last_error(ERR_INVALID_DATA_); out = tt::TryBuf(); return false; }
    } else {
        size_t target_sz = parsed.info.TargetSize;
        if (target_sz > 0) {
            if (!parsed.patch || parsed.patch_len < 1) { tt_set_last_error(ERR_INVALID_DATA_); return false; }
            uint8_t mode = parsed.patch[0];
            if (mode == 0x01u /* LZXD delta */) {
                if (parsed.patch_len < 2) { tt_set_last_error(ERR_INVALID_DATA_); return false; }
                uint32_t wbits = parsed.patch[1];
                std::unique_ptr<uint8_t[]> dst(new (std::nothrow) uint8_t[target_sz]);
                if (!dst) { tt_set_last_error(ERR_NOT_ENOUGH_MEM_); return false; }
                std::unique_ptr<Pa30Lzxd> dec(new (std::nothrow) Pa30Lzxd);
                if (!dec) { tt_set_last_error(ERR_NOT_ENOUGH_MEM_); return false; }
                if (!dec->decode(parsed.patch + 2, parsed.patch_len - 2, src, slen, dst.get(), target_sz, wbits)) {
                    tt_set_last_error(ERR_INVALID_DATA_);
                    return false;
                }
                if (!out.append(dst.get(), target_sz)) { tt_set_last_error(ERR_NOT_ENOUGH_MEM_); return false; }
            } else if (mode == 0x00u /* raw uncompressed */) {
                if (parsed.patch_len - 1 != target_sz) { tt_set_last_error(ERR_INVALID_DATA_); return false; }
                if (!out.append(parsed.patch + 1, target_sz)) { tt_set_last_error(ERR_NOT_ENOUGH_MEM_); return false; }
            } else {
                tt_set_last_error(ERR_INVALID_DATA_);
                return false;
            }
        }
    }
    DELTA_HASH_ check{};
    if (!delta_compute_hash(parsed.info.TargetHashAlgId, (const uint8_t *)out.data(), out.size(), check) ||
        check.HashSize != parsed.info.TargetHash.HashSize ||
        (check.HashSize && memcmp(check.HashValue, parsed.info.TargetHash.HashValue, check.HashSize) != 0)) {
        tt_set_last_error(ERR_INVALID_DATA_);
        out = tt::TryBuf();
        return false;
    }
    return true;
}

static bool create_pa30_bytes(DELTA_FILE_TYPE_ file_type_set, DELTA_FLAG_TYPE_ set_flags,
                              DELTA_FLAG_TYPE_ reset_flags,
                              const uint8_t *src, size_t slen,
                              const uint8_t *tgt, size_t tlen,
                              const FILETIME_ *target_time, DWORD hash_alg_id,
                              tt::TryBuf &delta_out)
{
    delta_out = tt::TryBuf();
    if (!file_type_set) { tt_set_last_error(ERR_INVALID_DATA_); return false; }
    if (!(set_flags & DELTA_FLAG_IGNORE_SZ_) && (slen > DELTA_MAX_FILE_SZ_ || tlen > DELTA_MAX_FILE_SZ_)) {
        tt_set_last_error(ERR_INVALID_DATA_);
        return false;
    }
    DELTA_FILE_TYPE_ ftype = detect_pe_filetype(tgt, tlen, file_type_set);
    DELTA_FLAG_TYPE_ eff_flags = set_flags & ~reset_flags;
    DELTA_HASH_ thash{};
    DWORD alg = hash_alg_id;
    if (!delta_compute_hash(alg, tgt, tlen, thash)) {
        tt_set_last_error(ERR_INVALID_DATA_);
        return false;
    }
    uint32_t wbits = 17;
    tt::TryBuf lzx_body;
    if (!Pa30Lzxd::encode_delta(src, slen, tgt, tlen, wbits, lzx_body)) {
        tt_set_last_error(ERR_NOT_ENOUGH_MEM_);
        return false;
    }
    tt::TryBuf patch;
    uint8_t phdr[2] = { 0x01u /* LZXD delta */, (uint8_t)wbits };
    if (!patch.append(phdr, 2) || (lzx_body.size() && !patch.append(lzx_body.data(), lzx_body.size()))) {
        tt_set_last_error(ERR_NOT_ENOUGH_MEM_);
        return false;
    }

    FILETIME_ ft{};
    if (target_time && tt_mem_readable(target_time, sizeof(FILETIME_))) ft = *target_time;

    Pa30BitWriter bw;
    bw.write_number((uint64_t)file_type_set);
    bw.write_number((uint64_t)ftype);
    bw.write_number((uint64_t)eff_flags);
    bw.write_number((uint64_t)tlen);
    bw.write_number((uint64_t)alg);
    bw.write_buffer(thash.HashValue, std::min<DWORD>(thash.HashSize, DELTA_MAX_HASH_SZ_));
    bw.write_buffer(nullptr, 0); /* preproc */
    bw.write_buffer(reinterpret_cast<const uint8_t *>(patch.data()), patch.size());
    bw.finish();
    if (!bw.ok) { tt_set_last_error(ERR_NOT_ENOUGH_MEM_); return false; }

    uint8_t hdr12[12];
    memcpy(hdr12, "PA30", 4);
    tt_wr32_le(hdr12 + 4, ft.dwLowDateTime);
    tt_wr32_le(hdr12 + 8, ft.dwHighDateTime);
    if (!delta_out.append(hdr12, 12) || (bw.bytes.size() && !delta_out.append(bw.bytes.data(), bw.bytes.size()))) {
        delta_out = tt::TryBuf();
        tt_set_last_error(ERR_NOT_ENOUGH_MEM_);
        return false;
    }
    return true;
}

static WINAPI BOOL tt_CreateDeltaB(DELTA_FILE_TYPE_ FileTypeSet, DELTA_FLAG_TYPE_ SetFlags,
                                   DELTA_FLAG_TYPE_ ResetFlags, DELTA_INPUT_ Source,
                                   DELTA_INPUT_ Target, DELTA_INPUT_ SourceOptions,
                                   DELTA_INPUT_ TargetOptions, DELTA_INPUT_ GlobalOptions,
                                   const FILETIME_ *lpTargetFileTime, DWORD HashAlgId,
                                   DELTA_OUTPUT_ *lpDelta)
{
    (void)SourceOptions; (void)TargetOptions; (void)GlobalOptions;
    if (!lpDelta || !tt_mem_writable(lpDelta, sizeof(DELTA_OUTPUT_))) {
        tt_set_last_error(ERR_INVALID_DATA_);
        return FALSE;
    }
    lpDelta->lpStart = nullptr;
    lpDelta->uSize = 0;
    if ((Source.uSize && (!Source.lpcStart || !tt_mem_readable(Source.lpcStart, Source.uSize))) ||
        (Target.uSize && (!Target.lpcStart || !tt_mem_readable(Target.lpcStart, Target.uSize)))) {
        tt_set_last_error(ERR_INVALID_DATA_);
        return FALSE;
    }
    tt::TryBuf d;
    if (!create_pa30_bytes(FileTypeSet, SetFlags, ResetFlags,
                           (const uint8_t *)Source.lpcStart, Source.uSize,
                           (const uint8_t *)Target.lpcStart, Target.uSize,
                           lpTargetFileTime, HashAlgId, d))
        return FALSE;
    void *buf = delta_alloc(d.size());
    if (!buf) { tt_set_last_error(ERR_NOT_ENOUGH_MEM_); return FALSE; }
    memcpy(buf, d.data(), d.size());
    lpDelta->lpStart = buf;
    lpDelta->uSize = d.size();
    tt_set_last_error(0);
    return TRUE;
}

static WINAPI BOOL tt_CreateDeltaW(DELTA_FILE_TYPE_ FileTypeSet, DELTA_FLAG_TYPE_ SetFlags,
                                   DELTA_FLAG_TYPE_ ResetFlags, const WCHAR *lpSourceName,
                                   const WCHAR *lpTargetName, const WCHAR *lpSourceOptionsName,
                                   const WCHAR *lpTargetOptionsName, DELTA_INPUT_ GlobalOptions,
                                   const FILETIME_ *lpTargetFileTime, DWORD HashAlgId,
                                   const WCHAR *lpDeltaName)
{
    (void)lpSourceOptionsName; (void)lpTargetOptionsName; (void)GlobalOptions;
    if (!lpTargetName || !lpDeltaName) { tt_set_last_error(ERR_INVALID_DATA_); return FALSE; }
    tt::TryBuf src, tgt, d;
    if (lpSourceName && !read_file_bytes_w(lpSourceName, src)) {
        tt_set_last_error(ERR_FILE_NOT_FOUND_);
        return FALSE;
    }
    if (!read_file_bytes_w(lpTargetName, tgt)) {
        tt_set_last_error(ERR_FILE_NOT_FOUND_);
        return FALSE;
    }
    if (!create_pa30_bytes(FileTypeSet, SetFlags, ResetFlags,
                           (const uint8_t *)src.data(), src.size(), (const uint8_t *)tgt.data(), tgt.size(),
                           lpTargetFileTime, HashAlgId, d))
        return FALSE;
    if (!write_file_bytes_w(lpDeltaName, reinterpret_cast<const uint8_t *>(d.data()), d.size())) {
        tt_set_last_error(ERR_ACCESS_DENIED_);
        return FALSE;
    }
    tt_set_last_error(0);
    return TRUE;
}

static WINAPI BOOL tt_CreateDeltaA(DELTA_FILE_TYPE_ FileTypeSet, DELTA_FLAG_TYPE_ SetFlags,
                                   DELTA_FLAG_TYPE_ ResetFlags, const char *lpSourceName,
                                   const char *lpTargetName, const char *lpSourceOptionsName,
                                   const char *lpTargetOptionsName, DELTA_INPUT_ GlobalOptions,
                                   const FILETIME_ *lpTargetFileTime, DWORD HashAlgId,
                                   const char *lpDeltaName)
{
    (void)lpSourceOptionsName; (void)lpTargetOptionsName;
    if (!lpTargetName || !lpDeltaName) { tt_set_last_error(ERR_INVALID_DATA_); return FALSE; }
    std::string sa, ta, da;
    if (lpSourceName && !read_cstr(lpSourceName, sa, 32768)) { tt_set_last_error(ERR_INVALID_DATA_); return FALSE; }
    if (!read_cstr(lpTargetName, ta, 32768) || !read_cstr(lpDeltaName, da, 32768)) {
        tt_set_last_error(ERR_INVALID_DATA_);
        return FALSE;
    }
    std::u16string sw = ansi_to_u16(sa), tw = ansi_to_u16(ta), dw = ansi_to_u16(da);
    return tt_CreateDeltaW(FileTypeSet, SetFlags, ResetFlags,
                           lpSourceName ? (const WCHAR *)sw.c_str() : nullptr,
                           (const WCHAR *)tw.c_str(), nullptr, nullptr, GlobalOptions,
                           lpTargetFileTime, HashAlgId, (const WCHAR *)dw.c_str());
}

static bool apply_delta_dispatch(DELTA_FLAG_TYPE_ apply_flags,
                                 const uint8_t *src, size_t slen,
                                 const uint8_t *delta, size_t dlen,
                                 tt::TryBuf &out)
{
    if (dlen >= 4 && memcmp(delta, "PA19", 4) == 0) {
        if (!(apply_flags & DELTA_APPLY_ALLOW_PA19_)) {
            tt_set_last_error(ERR_INVALID_DATA_);
            return false;
        }
        using fn_t = BOOL (WINAPI *)(const BYTE *, ULONG, const BYTE *, ULONG,
                                     BYTE **, ULONG, ULONG *, void *, ULONG, void *, void *);
        auto fn = (fn_t)tt_builtin_lookup("mspatcha", "ApplyPatchToFileByBuffers");
        if (!fn) { tt_set_last_error(ERR_INVALID_DATA_); return false; }
        if (dlen > UINT32_MAX || slen > UINT32_MAX) {
            tt_set_last_error(ERR_INVALID_DATA_);
            return false;
        }
        BYTE *dst = nullptr;
        ULONG got = 0;
        BOOL ok = fn(delta, (ULONG)dlen, src, (ULONG)slen, &dst, 0, &got, nullptr, 0, nullptr, nullptr);
        auto vfree = (BOOL (WINAPI *)(void *, SIZE_T, DWORD))tt_builtin_lookup("kernel32", "VirtualFree");
        if (!ok) {
            DWORD err = tt_get_last_error();
            if (dst && vfree) vfree(dst, 0, 0x8000 /* MEM_RELEASE */);
            tt_set_last_error(err);
            out = tt::TryBuf();
            return false;
        }
        out = tt::TryBuf();
        bool copied = !got || (dst && out.append(dst, got));
        if (dst && vfree) vfree(dst, 0, 0x8000 /* MEM_RELEASE */);
        if (!copied) {
            tt_set_last_error(ERR_NOT_ENOUGH_MEM_);
            return false;
        }
        return true;
    }
    return apply_pa30_bytes(src, slen, delta, dlen, out);
}

static WINAPI BOOL tt_ApplyDeltaB(DELTA_FLAG_TYPE_ ApplyFlags, DELTA_INPUT_ Source,
                                  DELTA_INPUT_ Delta, DELTA_OUTPUT_ *lpTarget)
{
    if (!lpTarget || !tt_mem_writable(lpTarget, sizeof(DELTA_OUTPUT_))) {
        tt_set_last_error(ERR_INVALID_DATA_);
        return FALSE;
    }
    lpTarget->lpStart = nullptr;
    lpTarget->uSize = 0;
    if ((Source.uSize && (!Source.lpcStart || !tt_mem_readable(Source.lpcStart, Source.uSize))) ||
        !Delta.lpcStart || !Delta.uSize || !tt_mem_readable(Delta.lpcStart, Delta.uSize)) {
        tt_set_last_error(ERR_INVALID_DATA_);
        return FALSE;
    }
    tt::TryBuf out;
    if (!apply_delta_dispatch(ApplyFlags, (const uint8_t *)Source.lpcStart, Source.uSize,
                              (const uint8_t *)Delta.lpcStart, Delta.uSize, out))
        return FALSE;
    void *buf = delta_alloc(out.size());
    if (!buf) { tt_set_last_error(ERR_NOT_ENOUGH_MEM_); return FALSE; }
    if (out.size()) memcpy(buf, out.data(), out.size());
    lpTarget->lpStart = buf;
    lpTarget->uSize = out.size();
    return TRUE;
}

static WINAPI BOOL tt_ApplyDeltaProvidedB(DELTA_FLAG_TYPE_ ApplyFlags, DELTA_INPUT_ Source,
                                          DELTA_INPUT_ Delta, void *lpTarget, SIZE_T uTargetSize)
{
    if ((Source.uSize && (!Source.lpcStart || !tt_mem_readable(Source.lpcStart, Source.uSize))) ||
        !Delta.lpcStart || !Delta.uSize || !tt_mem_readable(Delta.lpcStart, Delta.uSize)) {
        tt_set_last_error(ERR_INVALID_DATA_);
        return FALSE;
    }
    tt::TryBuf out;
    if (!apply_delta_dispatch(ApplyFlags, (const uint8_t *)Source.lpcStart, Source.uSize,
                              (const uint8_t *)Delta.lpcStart, Delta.uSize, out))
        return FALSE;
    /* Win11 26100 msdelta requires uTargetSize to match TargetSize exactly, else ERROR_INVALID_DATA (13). */
    if (out.size() != uTargetSize || (out.size() && (!lpTarget || !tt_mem_writable(lpTarget, out.size())))) {
        tt_set_last_error(ERR_INVALID_DATA_);
        return FALSE;
    }
    if (out.size()) memcpy(lpTarget, out.data(), out.size());
    return TRUE;
}

static WINAPI BOOL tt_ApplyDeltaW(DELTA_FLAG_TYPE_ ApplyFlags, const WCHAR *lpSourceName,
                                  const WCHAR *lpDeltaName, const WCHAR *lpTargetName)
{
    if (!lpDeltaName || !lpTargetName) { tt_set_last_error(ERR_INVALID_DATA_); return FALSE; }
    tt::TryBuf src, delta, out;
    if (lpSourceName && !read_file_bytes_w(lpSourceName, src)) {
        tt_set_last_error(ERR_FILE_NOT_FOUND_);
        return FALSE;
    }
    if (!read_file_bytes_w(lpDeltaName, delta)) {
        tt_set_last_error(ERR_FILE_NOT_FOUND_);
        return FALSE;
    }
    if (!apply_delta_dispatch(ApplyFlags, (const uint8_t *)src.data(), src.size(), (const uint8_t *)delta.data(), delta.size(), out))
        return FALSE;
    if (!write_file_bytes_w(lpTargetName, (const uint8_t *)out.data(), out.size())) {
        tt_set_last_error(ERR_ACCESS_DENIED_);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_ApplyDeltaA(DELTA_FLAG_TYPE_ ApplyFlags, const char *lpSourceName,
                                  const char *lpDeltaName, const char *lpTargetName)
{
    if (!lpDeltaName || !lpTargetName) { tt_set_last_error(ERR_INVALID_DATA_); return FALSE; }
    std::string sa, da, ta;
    if (lpSourceName && !read_cstr(lpSourceName, sa, 32768)) { tt_set_last_error(ERR_INVALID_DATA_); return FALSE; }
    if (!read_cstr(lpDeltaName, da, 32768) || !read_cstr(lpTargetName, ta, 32768)) {
        tt_set_last_error(ERR_INVALID_DATA_);
        return FALSE;
    }
    std::u16string sw = ansi_to_u16(sa), dw = ansi_to_u16(da), tw = ansi_to_u16(ta);
    return tt_ApplyDeltaW(ApplyFlags, lpSourceName ? (const WCHAR *)sw.c_str() : nullptr,
                          (const WCHAR *)dw.c_str(), (const WCHAR *)tw.c_str());
}

static WINAPI BOOL tt_GetDeltaInfoB(DELTA_INPUT_ Delta, DELTA_HEADER_INFO_ *lpHeaderInfo)
{
    if (!lpHeaderInfo || !tt_mem_writable(lpHeaderInfo, sizeof(DELTA_HEADER_INFO_))) {
        p3_raise_av(1, lpHeaderInfo);
        tt_set_last_error(ERR_INVALID_DATA_);
        return FALSE;
    }
    if (!Delta.lpcStart || Delta.uSize < 13 || !tt_mem_readable(Delta.lpcStart, Delta.uSize)) {
        tt_set_last_error(ERR_INVALID_DATA_);
        return FALSE;
    }
    const uint8_t *buf = static_cast<const uint8_t *>(Delta.lpcStart);
    /* PA19 basic header inspection support */
    if (Delta.uSize >= 16 && memcmp(buf, "PA19", 4) == 0) {
        DELTA_HEADER_INFO_ out{};
        out.FileTypeSet = DELTA_FILE_TYPE_RAW_;
        out.FileType = DELTA_FILE_TYPE_RAW_;
        out.Flags = DELTA_APPLY_ALLOW_PA19_;
        /* PA19 header: magic(4), options(4), timestamp(4) or target_size varint */
        out.TargetFileTime.dwLowDateTime = tt_rd32_le(buf + 8);
        memcpy(lpHeaderInfo, &out, sizeof out);
        return TRUE;
    }
    Pa30Parsed parsed;
    if (!parse_pa30_header(buf, Delta.uSize, false, parsed)) {
        tt_set_last_error(ERR_INVALID_DATA_);
        return FALSE;
    }
    memcpy(lpHeaderInfo, &parsed.info, sizeof(parsed.info));
    return TRUE;
}

static WINAPI BOOL tt_GetDeltaInfoW(const WCHAR *lpDeltaName, DELTA_HEADER_INFO_ *lpHeaderInfo)
{
    if (!lpDeltaName) { tt_set_last_error(ERR_INVALID_DATA_); return FALSE; }
    if (!lpHeaderInfo || !tt_mem_writable(lpHeaderInfo, sizeof(DELTA_HEADER_INFO_))) {
        p3_raise_av(1, lpHeaderInfo);
        tt_set_last_error(ERR_INVALID_DATA_);
        return FALSE;
    }
    using cf_t = HANDLE (WINAPI *)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
    using rf_t = BOOL (WINAPI *)(HANDLE, void *, DWORD, DWORD *, void *);
    using ch_t = BOOL (WINAPI *)(HANDLE);
    auto cf = (cf_t)tt_builtin_lookup("kernel32", "CreateFileW");
    auto rf = (rf_t)tt_builtin_lookup("kernel32", "ReadFile");
    auto ch = (ch_t)tt_builtin_lookup("kernel32", "CloseHandle");
    if (!cf || !rf || !ch) { tt_set_last_error(ERR_FILE_NOT_FOUND_); return FALSE; }
    HANDLE h = cf(lpDeltaName, 0x80000000u, 1u, nullptr, 3u, 0x80u, nullptr);
    if (h == (HANDLE)(intptr_t)-1 || !h) { tt_set_last_error(ERR_FILE_NOT_FOUND_); return FALSE; }
    uint8_t hdr_bytes[512];
    DWORD total = 0;
    while (total < sizeof(hdr_bytes)) {
        DWORD got = 0;
        if (!rf(h, hdr_bytes + total, (DWORD)(sizeof(hdr_bytes) - total), &got, nullptr) || got == 0) break;
        total += got;
    }
    ch(h);
    DELTA_INPUT_ in{};
    in.lpcStart = hdr_bytes;
    in.uSize = total;
    return tt_GetDeltaInfoB(in, lpHeaderInfo);
}

static WINAPI BOOL tt_GetDeltaInfoA(const char *lpDeltaName, DELTA_HEADER_INFO_ *lpHeaderInfo)
{
    if (!lpDeltaName) { tt_set_last_error(ERR_INVALID_DATA_); return FALSE; }
    if (!lpHeaderInfo || !tt_mem_writable(lpHeaderInfo, sizeof(DELTA_HEADER_INFO_))) {
        p3_raise_av(1, lpHeaderInfo);
        tt_set_last_error(ERR_INVALID_DATA_);
        return FALSE;
    }
    std::string a;
    if (!read_cstr(lpDeltaName, a, 32768)) { tt_set_last_error(ERR_INVALID_DATA_); return FALSE; }
    std::u16string w = ansi_to_u16(a);
    return tt_GetDeltaInfoW((const WCHAR *)w.c_str(), lpHeaderInfo);
}

struct DeltaHashStream {
    bool is_crc = false;
    uint32_t crc = 0;
    EVP_MD_CTX *ctx = nullptr;
    uint64_t zero_off[2] = { UINT64_MAX, UINT64_MAX };
    uint64_t pos = 0;

    ~DeltaHashStream() { if (ctx) EVP_MD_CTX_free(ctx); }
    bool init(DWORD alg_id)
    {
        if (alg_id == 0 || alg_id == 32u || alg_id == 0x8000u) {
            is_crc = true;
            crc = 0;
            return true;
        }
        const EVP_MD *md = (alg_id == CALG_MD5_) ? EVP_md5() : (alg_id == CALG_SHA1_) ? EVP_sha1() : nullptr;
        if (!md) return false;
        ctx = EVP_MD_CTX_new();
        if (!ctx || !EVP_DigestInit_ex(ctx, md, nullptr)) return false;
        return true;
    }
    void set_pe_zeroes(const uint8_t *hdr, size_t hdr_len, uint64_t total_len, DELTA_FILE_TYPE_ file_type_set)
    {
        DELTA_FILE_TYPE_ ft = detect_pe_filetype(hdr, hdr_len, file_type_set);
        if (ft == DELTA_FILE_TYPE_RAW_) return;
        uint32_t pe_off = 0;
        uint16_t opt_sz = 0;
        if (!tt_pe_parse_coff(hdr, hdr_len, &pe_off, nullptr, nullptr, &opt_sz)) return;
        zero_off[0] = (uint64_t)pe_off + 8ull;
        if (opt_sz >= 68u && (uint64_t)pe_off + 24ull + 68ull <= total_len)
            zero_off[1] = (uint64_t)pe_off + 24ull + 64ull;
    }
    bool update_raw(const uint8_t *p, size_t n)
    {
        if (!n) return true;
        if (is_crc) { crc = tt_crc32_update(crc, p, n); return true; }
        return EVP_DigestUpdate(ctx, p, n) == 1;
    }
    bool update(const uint8_t *p, size_t n)
    {
        uint64_t start = pos, end = pos + n;
        pos = end;
        bool overlaps = false;
        for (int k = 0; k < 2; k++) {
            if (zero_off[k] != UINT64_MAX && zero_off[k] < end && zero_off[k] + 4ull > start)
                overlaps = true;
        }
        if (!overlaps) return update_raw(p, n);
        uint8_t tmp[2048];
        size_t off = 0;
        while (off < n) {
            size_t chunk = std::min<size_t>(n - off, sizeof tmp);
            memcpy(tmp, p + off, chunk);
            uint64_t cs = start + off, ce = cs + chunk;
            for (int k = 0; k < 2; k++) {
                if (zero_off[k] == UINT64_MAX) continue;
                uint64_t zs = zero_off[k], ze = zs + 4ull;
                uint64_t os = std::max(cs, zs), oe = std::min(ce, ze);
                if (os < oe) memset(tmp + (os - cs), 0, (size_t)(oe - os));
            }
            if (!update_raw(tmp, chunk)) return false;
            off += chunk;
        }
        return true;
    }
    bool finish(DELTA_HASH_ &out)
    {
        memset(&out, 0, sizeof(out));
        if (is_crc) {
            out.HashSize = 4;
            memcpy(out.HashValue, &crc, 4);
            return true;
        }
        unsigned int hlen = 0;
        if (!EVP_DigestFinal_ex(ctx, out.HashValue, &hlen)) return false;
        out.HashSize = (DWORD)hlen;
        return true;
    }
};

static WINAPI BOOL tt_GetDeltaSignatureB(DELTA_FILE_TYPE_ FileTypeSet, DWORD HashAlgId,
                                         DELTA_INPUT_ Source, DELTA_HASH_ *lpHash)
{
    if (!FileTypeSet || !lpHash || !tt_mem_writable(lpHash, sizeof(DELTA_HASH_)) ||
        (Source.uSize && (!Source.lpcStart || !tt_mem_readable(Source.lpcStart, Source.uSize)))) {
        tt_set_last_error(ERR_INVALID_DATA_);
        return FALSE;
    }
    DeltaHashStream hs;
    if (!hs.init(HashAlgId)) { tt_set_last_error(ERR_INVALID_DATA_); return FALSE; }
    if (Source.uSize) {
        const uint8_t *p = (const uint8_t *)Source.lpcStart;
        hs.set_pe_zeroes(p, Source.uSize, Source.uSize, FileTypeSet);
        if (!hs.update(p, Source.uSize)) { tt_set_last_error(ERR_INVALID_DATA_); return FALSE; }
    }
    if (!hs.finish(*lpHash)) { tt_set_last_error(ERR_INVALID_DATA_); return FALSE; }
    return TRUE;
}

static WINAPI BOOL tt_GetDeltaSignatureW(DELTA_FILE_TYPE_ FileTypeSet, DWORD HashAlgId,
                                         const WCHAR *lpSourceName, DELTA_HASH_ *lpHash)
{
    if (!FileTypeSet || !lpSourceName || !lpHash || !tt_mem_writable(lpHash, sizeof(DELTA_HASH_))) {
        tt_set_last_error(ERR_INVALID_DATA_);
        return FALSE;
    }
    using cf_t = HANDLE (WINAPI *)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
    using rf_t = BOOL (WINAPI *)(HANDLE, void *, DWORD, DWORD *, void *);
    using sf_t = BOOL (WINAPI *)(HANDLE, int64_t, int64_t *, DWORD);
    using gs_t = BOOL (WINAPI *)(HANDLE, int64_t *);
    using ch_t = BOOL (WINAPI *)(HANDLE);
    auto cf = (cf_t)tt_builtin_lookup("kernel32", "CreateFileW");
    auto rf = (rf_t)tt_builtin_lookup("kernel32", "ReadFile");
    auto sf = (sf_t)tt_builtin_lookup("kernel32", "SetFilePointerEx");
    auto gs = (gs_t)tt_builtin_lookup("kernel32", "GetFileSizeEx");
    auto ch = (ch_t)tt_builtin_lookup("kernel32", "CloseHandle");
    if (!cf || !rf || !sf || !gs || !ch) { tt_set_last_error(ERR_FILE_NOT_FOUND_); return FALSE; }
    HANDLE h = cf(lpSourceName, 0x80000000u, 1u, nullptr, 3u, 0x80u, nullptr);
    if (h == (HANDLE)(intptr_t)-1 || !h) { tt_set_last_error(ERR_FILE_NOT_FOUND_); return FALSE; }
    int64_t fsz = 0;
    if (!gs(h, &fsz) || fsz < 0) { ch(h); tt_set_last_error(ERR_FILE_NOT_FOUND_); return FALSE; }
    DeltaHashStream hs;
    if (!hs.init(HashAlgId)) { ch(h); tt_set_last_error(ERR_INVALID_DATA_); return FALSE; }
    if ((FileTypeSet & ~DELTA_FILE_TYPE_RAW_) && fsz >= 64) {
        auto read_at = [&](int64_t off, uint8_t *dst, DWORD len) -> bool {
            if (!sf(h, off, nullptr, 0 /* FILE_BEGIN */)) return false;
            DWORD done = 0;
            while (done < len) {
                DWORD got = 0;
                if (!rf(h, dst + done, len - done, &got, nullptr) || got == 0) return false;
                done += got;
            }
            return true;
        };
        uint8_t dos[64], nt[24];
        if (read_at(0, dos, sizeof dos) && dos[0] == 'M' && dos[1] == 'Z') {
            uint32_t pe_off = 0;
            memcpy(&pe_off, dos + 60, 4);
            if ((uint64_t)pe_off + 24ull <= (uint64_t)fsz && read_at((int64_t)pe_off, nt, sizeof nt) &&
                nt[0] == 'P' && nt[1] == 'E' && nt[2] == 0 && nt[3] == 0) {
                uint16_t mach = 0, opt_sz = 0;
                memcpy(&mach, nt + 4, 2);
                memcpy(&opt_sz, nt + 20, 2);
                bool match = (mach == 0x014Cu && (FileTypeSet & DELTA_FILE_TYPE_I386_)) ||
                             (mach == 0x8664u && (FileTypeSet & DELTA_FILE_TYPE_AMD64_));
                if (match) {
                    hs.zero_off[0] = (uint64_t)pe_off + 8ull;
                    if (opt_sz >= 68u && (uint64_t)pe_off + 24ull + 68ull <= (uint64_t)fsz)
                        hs.zero_off[1] = (uint64_t)pe_off + 24ull + 64ull;
                }
            }
        }
        if (!sf(h, 0, nullptr, 0 /* FILE_BEGIN */)) { ch(h); tt_set_last_error(ERR_INVALID_DATA_); return FALSE; }
    }
    constexpr size_t CHUNK = 64u * 1024u;
    std::unique_ptr<uint8_t[], decltype(&free)> buf((uint8_t *)malloc(CHUNK), free);
    if (!buf) { ch(h); tt_set_last_error(ERR_NOT_ENOUGH_MEM_); return FALSE; }
    for (;;) {
        DWORD got = 0;
        if (!rf(h, buf.get(), (DWORD)CHUNK, &got, nullptr)) { ch(h); tt_set_last_error(ERR_INVALID_DATA_); return FALSE; }
        if (got == 0) break;
        if (!hs.update(buf.get(), got)) { ch(h); tt_set_last_error(ERR_INVALID_DATA_); return FALSE; }
    }
    ch(h);
    if (!hs.finish(*lpHash)) { tt_set_last_error(ERR_INVALID_DATA_); return FALSE; }
    return TRUE;
}

static WINAPI BOOL tt_GetDeltaSignatureA(DELTA_FILE_TYPE_ FileTypeSet, DWORD HashAlgId,
                                         const char *lpSourceName, DELTA_HASH_ *lpHash)
{
    std::string a;
    if (!read_cstr(lpSourceName, a, 32768)) { tt_set_last_error(ERR_INVALID_DATA_); return FALSE; }
    std::u16string w = ansi_to_u16(a);
    return tt_GetDeltaSignatureW(FileTypeSet, HashAlgId, (const WCHAR *)w.c_str(), lpHash);
}

static WINAPI BOOL tt_DeltaNormalizeProvidedB(DELTA_FILE_TYPE_ FileTypeSet, DELTA_FLAG_TYPE_ NormalizeFlags,
                                              DELTA_INPUT_ NormalizeOptions, void *lpSource, SIZE_T uSourceSize)
{
    (void)NormalizeFlags; (void)NormalizeOptions;
    if (!FileTypeSet || (uSourceSize && (!lpSource || !tt_mem_writable(lpSource, uSourceSize)))) {
        tt_set_last_error(ERR_INVALID_DATA_);
        return FALSE;
    }
    if (uSourceSize) {
        DELTA_FILE_TYPE_ ft = detect_pe_filetype((const uint8_t *)lpSource, uSourceSize, FileTypeSet);
        normalize_pe_inplace((uint8_t *)lpSource, uSourceSize, ft);
    }
    return TRUE;
}

/* ==================================================================
 * 3. svrapi.dll (20 + 1 exports — Win9x / LanMan 2.0 Server API)
 *    Exact #pragma pack(1) structs from svrapi.h & libsvrapi.a @N counts.
 * ================================================================== */

static constexpr DWORD NERR_Success_             = 0u;
static constexpr DWORD NERR_BufTooSmall_         = 2123u;
static constexpr DWORD NERR_DuplicateShare_      = 2118u;
static constexpr DWORD NERR_ResourceNotFound_    = 2226u;
static constexpr DWORD NERR_NetNameNotFound_     = 2310u;
static constexpr DWORD NERR_ClientNameNotFound_  = 2312u;
static constexpr DWORD NERR_FileIdNotFound_      = 2314u;
static constexpr DWORD NERR_AccessDenied_        = 5u;

#pragma pack(push, 1)
struct lm_share_info_0 { char shi0_netname[13]; };
struct lm_share_info_1 { char shi1_netname[13]; char pad1; uint16_t shi1_type; char *shi1_remark; };
struct lm_share_info_2 {
    char shi2_netname[13]; char pad1; uint16_t shi2_type; char *shi2_remark;
    uint16_t shi2_permissions, shi2_max_uses, shi2_current_uses;
    char *shi2_path; char shi2_passwd[9]; char pad2;
};
struct lm_share_info_50 {
    char shi50_netname[13]; uint8_t shi50_type; uint16_t shi50_flags;
    char *shi50_remark; char *shi50_path;
    char shi50_rw_password[9]; char shi50_ro_password[9];
};
struct lm_access_list { char acl_ugname[21]; char pad1; int16_t acl_access; };
struct lm_access_info_0 { char *acc0_resource_name; };
struct lm_access_info_1 { char *acc1_resource_name; int16_t acc1_attr; int16_t acc1_count; };
struct lm_server_info_0 { char sv0_name[16]; };
struct lm_server_info_1 { char sv1_name[16]; uint8_t maj, min; uint32_t type; char *comment; };
struct lm_server_info_50 {
    char sv50_name[16]; uint8_t maj, min; uint32_t type; char *comment;
    uint16_t security, auditing; char *container, *ab_server, *ab_dll;
};
struct lm_security_info_1 { uint32_t security; char *container, *ab_server, *ab_dll; };
struct lm_session_info_0 { char *cname; };
struct lm_session_info_1 {
    char *cname, *username; uint16_t num_conns, num_opens, num_users;
    uint32_t time, idle_time, user_flags;
};
struct lm_session_info_50 {
    char *cname, *username; uint32_t key; uint16_t num_conns, num_opens;
    uint32_t time, idle_time; uint8_t protocol, pad1;
};
struct lm_connection_info_0 { uint16_t id; };
struct lm_connection_info_1 {
    uint16_t id, type, num_opens, num_users; uint32_t time; char *username, *netname;
};
struct lm_connection_info_50 {
    uint16_t type, num_opens; uint32_t time; char *netname, *username;
};
struct lm_file_info_0 { uint16_t id; };
struct lm_file_info_1 { uint16_t id, perms, locks; char *pathname, *username; };
struct lm_file_info_50 { uint32_t id; uint16_t perms, locks; char *pathname, *username, *sharename; };
#pragma pack(pop)

struct SvrShareRec {
    std::string netname;
    uint16_t type = 0;
    uint16_t flags = 0x0002;
    uint16_t perms = 0x0001;
    uint16_t max_uses = 0xFFFF;
    uint16_t current_uses = 0;
    std::string remark;
    std::string path;
    std::string rw_pass, ro_pass;
};
struct SvrAccessRec {
    std::string resource;
    int16_t attr = 0;
    std::vector<std::pair<std::string, int16_t>> acls;
};
struct SvrSessionRec {
    std::string cname, username;
    uint16_t conns = 1, opens = 0;
};
struct SvrFileRec {
    uint32_t id = 0;
    uint16_t perms = 1, locks = 0;
    std::string pathname, username, sharename;
};

struct SvrApiState {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    std::map<std::string, SvrShareRec> shares;
    std::map<std::string, SvrAccessRec> access;
    std::map<std::string, SvrSessionRec> sessions;
    std::map<uint32_t, SvrFileRec> files;
    SvrApiState() {
        shares["ipc$"] = { "IPC$", 3, 0x0201, 1, 0xFFFF, 0, "Remote IPC", "", "", "" };
        shares["c$"]   = { "C$",   0, 0x0202, 1, 0xFFFF, 0, "Default share", "C:\\", "", "" };
    }
};
static SvrApiState g_svrapi;

/* Tail string-pool packer for LanMan caller buffers */
static char *lm_pack_str(char *buf, size_t &tail, size_t head_end, const std::string &s)
{
    size_t need = s.size() + 1;
    if (tail < head_end + need) return nullptr;
    tail -= need;
    memcpy(buf + tail, s.c_str(), need);
    return buf + tail;
}

static std::string svr_computer_name()
{
    using fn_t = BOOL (WINAPI *)(char *, DWORD *);
    auto fn = (fn_t)tt_builtin_lookup("kernel32", "GetComputerNameA");
    if (fn) {
        char buf[64] = {};
        DWORD sz = sizeof(buf);
        if (fn(buf, &sz) && sz > 0) return std::string(buf, sz);
    }
    return "WORKSTATION";
}

static WINAPI DWORD tt_svr_NetShareAdd(const char *pszServer, short sLevel, const char *pbBuffer, unsigned short cbBuffer)
{
    (void)pszServer;
    if (!pbBuffer || !tt_mem_readable(pbBuffer, cbBuffer)) return ERR_INVALID_PARAM_;
    SvrShareRec rec;
    if (sLevel == 2) {
        if (cbBuffer < sizeof(lm_share_info_2)) return NERR_BufTooSmall_;
        const auto *s = (const lm_share_info_2 *)pbBuffer;
        rec.netname.assign(s->shi2_netname, strnlen(s->shi2_netname, sizeof(s->shi2_netname)));
        rec.type = s->shi2_type;
        rec.perms = s->shi2_permissions;
        rec.max_uses = s->shi2_max_uses;
        if (s->shi2_remark) read_cstr(s->shi2_remark, rec.remark, 256);
        if (s->shi2_path) read_cstr(s->shi2_path, rec.path, 512);
    } else if (sLevel == 50) {
        if (cbBuffer < sizeof(lm_share_info_50)) return NERR_BufTooSmall_;
        const auto *s = (const lm_share_info_50 *)pbBuffer;
        rec.netname.assign(s->shi50_netname, strnlen(s->shi50_netname, sizeof(s->shi50_netname)));
        rec.type = s->shi50_type;
        rec.flags = s->shi50_flags;
        if (s->shi50_remark) read_cstr(s->shi50_remark, rec.remark, 256);
        if (s->shi50_path) read_cstr(s->shi50_path, rec.path, 512);
    } else {
        return ERR_INVALID_LEVEL_;
    }
    if (rec.netname.empty()) return ERR_INVALID_PARAM_;
    std::string key = str_lower(rec.netname);
    pthread_mutex_lock(&g_svrapi.mu);
    if (g_svrapi.shares.count(key)) {
        pthread_mutex_unlock(&g_svrapi.mu);
        return NERR_DuplicateShare_;
    }
    g_svrapi.shares[key] = std::move(rec);
    pthread_mutex_unlock(&g_svrapi.mu);
    return NERR_Success_;
}

static WINAPI DWORD tt_svr_NetShareDel(const char *pszServer, const char *pszNetName, unsigned short usReserved)
{
    (void)pszServer; (void)usReserved;
    std::string name;
    if (!read_cstr(pszNetName, name, 256) || name.empty()) return ERR_INVALID_PARAM_;
    pthread_mutex_lock(&g_svrapi.mu);
    size_t erased = g_svrapi.shares.erase(str_lower(name));
    pthread_mutex_unlock(&g_svrapi.mu);
    return erased ? NERR_Success_ : NERR_NetNameNotFound_;
}

static size_t share_record_size(short level, const SvrShareRec &r)
{
    if (level == 0) return sizeof(lm_share_info_0);
    if (level == 1) return sizeof(lm_share_info_1) + r.remark.size() + 1;
    if (level == 2) return sizeof(lm_share_info_2) + r.remark.size() + 1 + r.path.size() + 1;
    if (level == 50) return sizeof(lm_share_info_50) + r.remark.size() + 1 + r.path.size() + 1;
    return 0;
}

static bool write_share_entry(short level, char *buf, size_t head_off, size_t head_end, size_t &tail, const SvrShareRec &r)
{
    if (level == 0) {
        auto *o = (lm_share_info_0 *)(buf + head_off);
        memset(o, 0, sizeof(*o));
        strncpy(o->shi0_netname, r.netname.c_str(), sizeof(o->shi0_netname) - 1);
        return true;
    }
    if (level == 1) {
        char *rm = lm_pack_str(buf, tail, head_end, r.remark);
        if (!rm) return false;
        auto *o = (lm_share_info_1 *)(buf + head_off);
        memset(o, 0, sizeof(*o));
        strncpy(o->shi1_netname, r.netname.c_str(), sizeof(o->shi1_netname) - 1);
        o->shi1_type = r.type;
        o->shi1_remark = rm;
        return true;
    }
    if (level == 2) {
        char *rm = lm_pack_str(buf, tail, head_end, r.remark);
        char *pt = rm ? lm_pack_str(buf, tail, head_end, r.path) : nullptr;
        if (!pt) return false;
        auto *o = (lm_share_info_2 *)(buf + head_off);
        memset(o, 0, sizeof(*o));
        strncpy(o->shi2_netname, r.netname.c_str(), sizeof(o->shi2_netname) - 1);
        o->shi2_type = r.type;
        o->shi2_remark = rm;
        o->shi2_permissions = r.perms;
        o->shi2_max_uses = r.max_uses;
        o->shi2_current_uses = r.current_uses;
        o->shi2_path = pt;
        return true;
    }
    if (level == 50) {
        char *rm = lm_pack_str(buf, tail, head_end, r.remark);
        char *pt = rm ? lm_pack_str(buf, tail, head_end, r.path) : nullptr;
        if (!pt) return false;
        auto *o = (lm_share_info_50 *)(buf + head_off);
        memset(o, 0, sizeof(*o));
        strncpy(o->shi50_netname, r.netname.c_str(), sizeof(o->shi50_netname) - 1);
        o->shi50_type = (uint8_t)r.type;
        o->shi50_flags = r.flags;
        o->shi50_remark = rm;
        o->shi50_path = pt;
        return true;
    }
    return false;
}

static WINAPI DWORD tt_svr_NetShareEnum(const char *pszServer, short sLevel, char *pbBuffer,
                                    unsigned short cbBuffer, unsigned short *pcEntriesRead,
                                    unsigned short *pcTotalAvail)
{
    (void)pszServer;
    size_t fixed = (sLevel == 0) ? sizeof(lm_share_info_0) : (sLevel == 1) ? sizeof(lm_share_info_1)
                 : (sLevel == 2) ? sizeof(lm_share_info_2) : (sLevel == 50) ? sizeof(lm_share_info_50) : 0;
    if (!fixed) return ERR_INVALID_LEVEL_;
    if (!pcEntriesRead || !pcTotalAvail ||
        !tt_mem_writable(pcEntriesRead, sizeof(unsigned short)) ||
        !tt_mem_writable(pcTotalAvail, sizeof(unsigned short)))
        return ERR_INVALID_PARAM_;
    if (cbBuffer && (!pbBuffer || !tt_mem_writable(pbBuffer, cbBuffer))) return ERR_INVALID_PARAM_;

    pthread_mutex_lock(&g_svrapi.mu);
    std::vector<SvrShareRec> list;
    for (const auto &kv : g_svrapi.shares) list.push_back(kv.second);
    pthread_mutex_unlock(&g_svrapi.mu);

    *pcTotalAvail = (unsigned short)list.size();
    *pcEntriesRead = 0;
    size_t tail = cbBuffer;
    unsigned short written = 0;
    for (const auto &r : list) {
        size_t head_off = written * fixed;
        size_t head_end = (written + 1) * fixed;
        if (head_end > tail) break;
        size_t save_tail = tail;
        if (!write_share_entry(sLevel, pbBuffer, head_off, head_end, tail, r)) {
            tail = save_tail;
            break;
        }
        written++;
    }
    *pcEntriesRead = written;
    return (written < list.size()) ? ERR_MORE_DATA_ : NERR_Success_;
}

static WINAPI DWORD tt_svr_NetShareGetInfo(const char *pszServer, const char *pszNetName, short sLevel,
                                       char *pbBuffer, unsigned short cbBuffer, unsigned short *pcbTotalAvail)
{
    (void)pszServer;
    size_t fixed = (sLevel == 0) ? sizeof(lm_share_info_0) : (sLevel == 1) ? sizeof(lm_share_info_1)
                 : (sLevel == 2) ? sizeof(lm_share_info_2) : (sLevel == 50) ? sizeof(lm_share_info_50) : 0;
    if (!fixed) return ERR_INVALID_LEVEL_;
    std::string name;
    if (!read_cstr(pszNetName, name, 256) || name.empty()) return ERR_INVALID_PARAM_;
    if (!pcbTotalAvail || !tt_mem_writable(pcbTotalAvail, sizeof(unsigned short))) return ERR_INVALID_PARAM_;

    pthread_mutex_lock(&g_svrapi.mu);
    auto it = g_svrapi.shares.find(str_lower(name));
    if (it == g_svrapi.shares.end()) {
        pthread_mutex_unlock(&g_svrapi.mu);
        return NERR_NetNameNotFound_;
    }
    SvrShareRec rec = it->second;
    pthread_mutex_unlock(&g_svrapi.mu);

    size_t need = share_record_size(sLevel, rec);
    *pcbTotalAvail = (unsigned short)std::min<size_t>(need, 0xFFFFu);
    if (!pbBuffer || cbBuffer < need) return NERR_BufTooSmall_;
    if (!tt_mem_writable(pbBuffer, cbBuffer)) return ERR_INVALID_PARAM_;
    size_t tail = cbBuffer;
    write_share_entry(sLevel, pbBuffer, 0, fixed, tail, rec);
    return NERR_Success_;
}

static WINAPI DWORD tt_svr_NetShareSetInfo(const char *pszServer, const char *pszNetName, short sLevel,
                                       const char *pbBuffer, unsigned short cbBuffer, short sParmNum)
{
    (void)pszServer;
    std::string name;
    if (!read_cstr(pszNetName, name, 256) || name.empty() || !pbBuffer || !tt_mem_readable(pbBuffer, cbBuffer))
        return ERR_INVALID_PARAM_;
    bool set_remark = false, set_l2 = false, set_l50 = false;
    std::string new_remark;
    uint16_t new_perms = 0, new_max_uses = 0, new_flags = 0;
    if (sParmNum == 4 /* SHI_REMARK_PARMNUM */) {
        read_cstr(pbBuffer, new_remark, cbBuffer);
        set_remark = true;
    } else if (sLevel == 2 && cbBuffer >= sizeof(lm_share_info_2)) {
        const auto *s = (const lm_share_info_2 *)pbBuffer;
        new_perms = s->shi2_permissions;
        new_max_uses = s->shi2_max_uses;
        if (s->shi2_remark) { read_cstr(s->shi2_remark, new_remark, 256); set_remark = true; }
        set_l2 = true;
    } else if (sLevel == 50 && cbBuffer >= sizeof(lm_share_info_50)) {
        const auto *s = (const lm_share_info_50 *)pbBuffer;
        new_flags = s->shi50_flags;
        if (s->shi50_remark) { read_cstr(s->shi50_remark, new_remark, 256); set_remark = true; }
        set_l50 = true;
    } else {
        return ERR_INVALID_LEVEL_;
    }
    pthread_mutex_lock(&g_svrapi.mu);
    auto it = g_svrapi.shares.find(str_lower(name));
    if (it == g_svrapi.shares.end()) {
        pthread_mutex_unlock(&g_svrapi.mu);
        return NERR_NetNameNotFound_;
    }
    if (set_l2) { it->second.perms = new_perms; it->second.max_uses = new_max_uses; }
    if (set_l50) { it->second.flags = new_flags; }
    if (set_remark) { it->second.remark = std::move(new_remark); }
    pthread_mutex_unlock(&g_svrapi.mu);
    return NERR_Success_;
}

static WINAPI DWORD tt_svr_NetAccessAdd(const char *pszServer, short sLevel, char *pbBuffer, unsigned short cbBuffer)
{
    (void)pszServer;
    if (sLevel != 1) return ERR_INVALID_LEVEL_;
    if (!pbBuffer || cbBuffer < sizeof(lm_access_info_1) || !tt_mem_readable(pbBuffer, cbBuffer))
        return ERR_INVALID_PARAM_;
    const auto *ai = (const lm_access_info_1 *)pbBuffer;
    std::string res;
    if (!ai->acc1_resource_name || !read_cstr(ai->acc1_resource_name, res, 512) || res.empty())
        return ERR_INVALID_PARAM_;
    SvrAccessRec rec;
    rec.resource = res;
    rec.attr = ai->acc1_attr;
    int16_t cnt = std::clamp<int16_t>(ai->acc1_count, 0, 64);
    const auto *al = (const lm_access_list *)(pbBuffer + sizeof(lm_access_info_1));
    for (int16_t i = 0; i < cnt; i++) {
        if (sizeof(lm_access_info_1) + (size_t)(i + 1) * sizeof(lm_access_list) > cbBuffer) break;
        std::string ug(al[i].acl_ugname, strnlen(al[i].acl_ugname, sizeof(al[i].acl_ugname)));
        rec.acls.emplace_back(ug, al[i].acl_access);
    }
    pthread_mutex_lock(&g_svrapi.mu);
    g_svrapi.access[str_lower(res)] = std::move(rec);
    pthread_mutex_unlock(&g_svrapi.mu);
    return NERR_Success_;
}

static WINAPI DWORD tt_svr_NetAccessDel(const char *pszServer, char *pszResource)
{
    (void)pszServer;
    std::string res;
    if (!read_cstr(pszResource, res, 512) || res.empty()) return ERR_INVALID_PARAM_;
    pthread_mutex_lock(&g_svrapi.mu);
    size_t erased = g_svrapi.access.erase(str_lower(res));
    pthread_mutex_unlock(&g_svrapi.mu);
    return erased ? NERR_Success_ : NERR_ResourceNotFound_;
}

static WINAPI DWORD tt_svr_NetAccessGetInfo(const char *pszServer, char *pszResource, short sLevel,
                                        char *pbBuffer, unsigned short cbBuffer, unsigned short *pcbTotalAvail)
{
    (void)pszServer;
    if (sLevel != 0 && sLevel != 1) return ERR_INVALID_LEVEL_;
    std::string res;
    if (!read_cstr(pszResource, res, 512) || res.empty() ||
        !pcbTotalAvail || !tt_mem_writable(pcbTotalAvail, sizeof(unsigned short)))
        return ERR_INVALID_PARAM_;
    pthread_mutex_lock(&g_svrapi.mu);
    auto it = g_svrapi.access.find(str_lower(res));
    if (it == g_svrapi.access.end()) {
        pthread_mutex_unlock(&g_svrapi.mu);
        return NERR_ResourceNotFound_;
    }
    SvrAccessRec rec = it->second;
    pthread_mutex_unlock(&g_svrapi.mu);

    size_t fixed = (sLevel == 0) ? sizeof(lm_access_info_0)
                                 : (sizeof(lm_access_info_1) + rec.acls.size() * sizeof(lm_access_list));
    size_t need = fixed + rec.resource.size() + 1;
    *pcbTotalAvail = (unsigned short)std::min<size_t>(need, 0xFFFFu);
    if (!pbBuffer || cbBuffer < need) return NERR_BufTooSmall_;
    if (!tt_mem_writable(pbBuffer, cbBuffer)) return ERR_INVALID_PARAM_;
    size_t tail = cbBuffer;
    char *rn = lm_pack_str(pbBuffer, tail, fixed, rec.resource);
    if (sLevel == 0) {
        ((lm_access_info_0 *)pbBuffer)->acc0_resource_name = rn;
    } else {
        auto *o = (lm_access_info_1 *)pbBuffer;
        o->acc1_resource_name = rn;
        o->acc1_attr = rec.attr;
        o->acc1_count = (int16_t)rec.acls.size();
        auto *al = (lm_access_list *)(pbBuffer + sizeof(lm_access_info_1));
        for (size_t i = 0; i < rec.acls.size(); i++) {
            memset(&al[i], 0, sizeof(al[i]));
            strncpy(al[i].acl_ugname, rec.acls[i].first.c_str(), sizeof(al[i].acl_ugname) - 1);
            al[i].acl_access = rec.acls[i].second;
        }
    }
    return NERR_Success_;
}

static WINAPI DWORD tt_svr_NetAccessSetInfo(const char *pszServer, char *pszResource, short sLevel,
                                        char *pbBuffer, unsigned short cbBuffer, short sParmNum)
{
    (void)pszServer; (void)sParmNum;
    std::string res;
    if (!read_cstr(pszResource, res, 512) || res.empty() || !pbBuffer || !tt_mem_readable(pbBuffer, cbBuffer))
        return ERR_INVALID_PARAM_;
    if (sLevel != 1 || cbBuffer < sizeof(lm_access_info_1)) return ERR_INVALID_LEVEL_;
    const auto *ai = (const lm_access_info_1 *)pbBuffer;
    int16_t new_attr = ai->acc1_attr;
    int16_t cnt = std::clamp<int16_t>(ai->acc1_count, 0, 64);
    std::vector<std::pair<std::string, int16_t>> new_acls;
    const auto *al = (const lm_access_list *)(pbBuffer + sizeof(lm_access_info_1));
    for (int16_t i = 0; i < cnt; i++) {
        if (sizeof(lm_access_info_1) + (size_t)(i + 1) * sizeof(lm_access_list) > cbBuffer) break;
        std::string ug(al[i].acl_ugname, strnlen(al[i].acl_ugname, sizeof(al[i].acl_ugname)));
        new_acls.emplace_back(std::move(ug), al[i].acl_access);
    }
    pthread_mutex_lock(&g_svrapi.mu);
    auto it = g_svrapi.access.find(str_lower(res));
    if (it == g_svrapi.access.end()) {
        pthread_mutex_unlock(&g_svrapi.mu);
        return NERR_ResourceNotFound_;
    }
    it->second.attr = new_attr;
    it->second.acls = std::move(new_acls);
    pthread_mutex_unlock(&g_svrapi.mu);
    return NERR_Success_;
}

static WINAPI DWORD tt_svr_NetAccessEnum(const char *pszServer, char *pszBasePath, short fsRecursive,
                                     short sLevel, char *pbBuffer, unsigned short cbBuffer,
                                     unsigned short *pcEntriesRead, unsigned short *pcTotalAvail)
{
    (void)pszServer; (void)fsRecursive;
    if (sLevel != 0 && sLevel != 1) return ERR_INVALID_LEVEL_;
    if (!pcEntriesRead || !pcTotalAvail ||
        !tt_mem_writable(pcEntriesRead, sizeof(unsigned short)) ||
        !tt_mem_writable(pcTotalAvail, sizeof(unsigned short)))
        return ERR_INVALID_PARAM_;
    std::string base;
    if (pszBasePath) read_cstr(pszBasePath, base, 512);
    std::string base_lo = str_lower(base);

    pthread_mutex_lock(&g_svrapi.mu);
    std::vector<SvrAccessRec> list;
    for (const auto &kv : g_svrapi.access) {
        if (!base_lo.empty() && kv.first.compare(0, base_lo.size(), base_lo) != 0) continue;
        list.push_back(kv.second);
    }
    pthread_mutex_unlock(&g_svrapi.mu);

    *pcTotalAvail = (unsigned short)list.size();
    *pcEntriesRead = 0;
    if (cbBuffer && (!pbBuffer || !tt_mem_writable(pbBuffer, cbBuffer))) return ERR_INVALID_PARAM_;
    size_t tail = cbBuffer;
    size_t head = 0;
    unsigned short written = 0;
    for (const auto &r : list) {
        size_t need_head = (sLevel == 0) ? sizeof(lm_access_info_0)
                                         : (sizeof(lm_access_info_1) + r.acls.size() * sizeof(lm_access_list));
        if (head + need_head > tail) break;
        size_t save_tail = tail;
        char *rn = lm_pack_str(pbBuffer, tail, head + need_head, r.resource);
        if (!rn) { tail = save_tail; break; }
        if (sLevel == 0) {
            ((lm_access_info_0 *)(pbBuffer + head))->acc0_resource_name = rn;
        } else {
            auto *o = (lm_access_info_1 *)(pbBuffer + head);
            o->acc1_resource_name = rn;
            o->acc1_attr = r.attr;
            o->acc1_count = (int16_t)r.acls.size();
            auto *al = (lm_access_list *)(pbBuffer + head + sizeof(lm_access_info_1));
            for (size_t i = 0; i < r.acls.size(); i++) {
                memset(&al[i], 0, sizeof(al[i]));
                strncpy(al[i].acl_ugname, r.acls[i].first.c_str(), sizeof(al[i].acl_ugname) - 1);
                al[i].acl_access = r.acls[i].second;
            }
        }
        head += need_head;
        written++;
    }
    *pcEntriesRead = written;
    return (written < list.size()) ? ERR_MORE_DATA_ : NERR_Success_;
}

static WINAPI DWORD tt_svr_NetAccessGetUserPerms(char *pszServer, char *pszUgName, char *pszResource,
                                             unsigned short *pusPerms)
{
    (void)pszServer;
    if (!pusPerms || !tt_mem_writable(pusPerms, sizeof(unsigned short))) return ERR_INVALID_PARAM_;
    std::string ug, res;
    if (!read_cstr(pszUgName, ug, 128) || !read_cstr(pszResource, res, 512)) return ERR_INVALID_PARAM_;
    std::string ug_lo = str_lower(ug);
    std::string res_lo = str_lower(res);
    unsigned short perms = 0;
    pthread_mutex_lock(&g_svrapi.mu);
    auto it = g_svrapi.access.find(res_lo);
    if (it != g_svrapi.access.end()) {
        for (const auto &a : it->second.acls) {
            if (str_lower(a.first) == ug_lo) perms |= (unsigned short)a.second;
        }
    }
    pthread_mutex_unlock(&g_svrapi.mu);
    *pusPerms = perms;
    return NERR_Success_;
}

static WINAPI DWORD tt_svr_NetAccessCheck(char *pszReserved, char *pszUserName, char *pszResource,
                                      unsigned short usOperation, unsigned short *pusResult)
{
    (void)pszReserved;
    if (!pusResult || !tt_mem_writable(pusResult, sizeof(unsigned short))) return ERR_INVALID_PARAM_;
    unsigned short perms = 0;
    DWORD r = tt_svr_NetAccessGetUserPerms(nullptr, pszUserName, pszResource, &perms);
    if (r != NERR_Success_) return r;
    *pusResult = ((perms & usOperation) == usOperation) ? (unsigned short)NERR_Success_ : (unsigned short)NERR_AccessDenied_;
    return NERR_Success_;
}

static WINAPI DWORD tt_svr_NetServerGetInfo(const char *pszServer, short sLevel, char *pbBuffer,
                                        unsigned short cbBuffer, unsigned short *pcbTotalAvail)
{
    (void)pszServer;
    if (!pcbTotalAvail || !tt_mem_writable(pcbTotalAvail, sizeof(unsigned short))) return ERR_INVALID_PARAM_;
    std::string name = svr_computer_name();
    std::string comment = "Titania Server";
    if (sLevel == 0) {
        size_t need = sizeof(lm_server_info_0);
        *pcbTotalAvail = (unsigned short)need;
        if (!pbBuffer || cbBuffer < need) return NERR_BufTooSmall_;
        if (!tt_mem_writable(pbBuffer, need)) return ERR_INVALID_PARAM_;
        auto *o = (lm_server_info_0 *)pbBuffer;
        memset(o, 0, sizeof(*o));
        strncpy(o->sv0_name, name.c_str(), sizeof(o->sv0_name) - 1);
        return NERR_Success_;
    }
    if (sLevel == 1) {
        size_t need = sizeof(lm_server_info_1) + comment.size() + 1;
        *pcbTotalAvail = (unsigned short)need;
        if (!pbBuffer || cbBuffer < need) return NERR_BufTooSmall_;
        if (!tt_mem_writable(pbBuffer, cbBuffer)) return ERR_INVALID_PARAM_;
        size_t tail = cbBuffer;
        char *cm = lm_pack_str(pbBuffer, tail, sizeof(lm_server_info_1), comment);
        auto *o = (lm_server_info_1 *)pbBuffer;
        memset(o, 0, sizeof(*o));
        strncpy(o->sv1_name, name.c_str(), sizeof(o->sv1_name) - 1);
        o->maj = 10; o->min = 0; o->type = 0x00001003u /* WORKSTATION|SERVER|NT */;
        o->comment = cm;
        return NERR_Success_;
    }
    if (sLevel == 50) {
        size_t need = sizeof(lm_server_info_50) + comment.size() + 1 + 3;
        *pcbTotalAvail = (unsigned short)need;
        if (!pbBuffer || cbBuffer < need) return NERR_BufTooSmall_;
        if (!tt_mem_writable(pbBuffer, cbBuffer)) return ERR_INVALID_PARAM_;
        size_t tail = cbBuffer;
        char *cm = lm_pack_str(pbBuffer, tail, sizeof(lm_server_info_50), comment);
        char *em = lm_pack_str(pbBuffer, tail, sizeof(lm_server_info_50), "");
        auto *o = (lm_server_info_50 *)pbBuffer;
        memset(o, 0, sizeof(*o));
        strncpy(o->sv50_name, name.c_str(), sizeof(o->sv50_name) - 1);
        o->maj = 10; o->min = 0; o->type = 0x00001003u;
        o->comment = cm;
        o->security = 1 /* SV_SECURITY_WINNT */;
        o->container = em; o->ab_server = em; o->ab_dll = em;
        return NERR_Success_;
    }
    return ERR_INVALID_LEVEL_;
}

static WINAPI DWORD tt_svr_NetSecurityGetInfo(const char *pszServer, short sLevel, char *pbBuffer,
                                          unsigned short cbBuffer, unsigned short *pcbTotalAvail)
{
    (void)pszServer;
    if (sLevel != 1) return ERR_INVALID_LEVEL_;
    if (!pcbTotalAvail || !tt_mem_writable(pcbTotalAvail, sizeof(unsigned short))) return ERR_INVALID_PARAM_;
    std::string dom = svr_computer_name();
    size_t need = sizeof(lm_security_info_1) + dom.size() + 1 + 2;
    *pcbTotalAvail = (unsigned short)need;
    if (!pbBuffer || cbBuffer < need) return NERR_BufTooSmall_;
    if (!tt_mem_writable(pbBuffer, cbBuffer)) return ERR_INVALID_PARAM_;
    size_t tail = cbBuffer;
    char *ct = lm_pack_str(pbBuffer, tail, sizeof(lm_security_info_1), dom);
    char *em = lm_pack_str(pbBuffer, tail, sizeof(lm_security_info_1), "");
    auto *o = (lm_security_info_1 *)pbBuffer;
    o->security = 1 /* SEC_SECURITY_WINNT */;
    o->container = ct;
    o->ab_server = em;
    o->ab_dll = em;
    return NERR_Success_;
}

static WINAPI DWORD tt_svr_NetSessionEnum(const char *pszServer, short sLevel, char *pbBuffer,
                                      unsigned short cbBuffer, unsigned short *pcEntriesRead,
                                      unsigned short *pcTotalAvail)
{
    (void)pszServer; (void)pbBuffer; (void)cbBuffer;
    if (sLevel != 0 && sLevel != 1 && sLevel != 2 && sLevel != 10 && sLevel != 50) return ERR_INVALID_LEVEL_;
    if (!pcEntriesRead || !pcTotalAvail ||
        !tt_mem_writable(pcEntriesRead, sizeof(unsigned short)) ||
        !tt_mem_writable(pcTotalAvail, sizeof(unsigned short)))
        return ERR_INVALID_PARAM_;
    pthread_mutex_lock(&g_svrapi.mu);
    unsigned short tot = (unsigned short)g_svrapi.sessions.size();
    pthread_mutex_unlock(&g_svrapi.mu);
    *pcEntriesRead = 0;
    *pcTotalAvail = tot;
    return NERR_Success_;
}

static WINAPI DWORD tt_svr_NetSessionGetInfo(const char *pszServer, const char *pszClientName, short sLevel,
                                         char *pbBuffer, unsigned short cbBuffer, unsigned short *pcbTotalAvail)
{
    (void)pszServer; (void)pbBuffer; (void)cbBuffer;
    if (sLevel != 0 && sLevel != 1 && sLevel != 2 && sLevel != 10 && sLevel != 50) return ERR_INVALID_LEVEL_;
    std::string cn;
    if (!read_cstr(pszClientName, cn, 256) || cn.empty()) return ERR_INVALID_PARAM_;
    if (pcbTotalAvail && tt_mem_writable(pcbTotalAvail, sizeof(unsigned short))) *pcbTotalAvail = 0;
    pthread_mutex_lock(&g_svrapi.mu);
    bool exists = g_svrapi.sessions.count(str_lower(cn)) > 0;
    pthread_mutex_unlock(&g_svrapi.mu);
    return exists ? NERR_Success_ : NERR_ClientNameNotFound_;
}

static WINAPI DWORD tt_svr_NetSessionDel(const char *pszServer, const char *pszClientName, short sReserved)
{
    (void)pszServer; (void)sReserved;
    std::string cn;
    if (!read_cstr(pszClientName, cn, 256) || cn.empty()) return ERR_INVALID_PARAM_;
    pthread_mutex_lock(&g_svrapi.mu);
    size_t erased = g_svrapi.sessions.erase(str_lower(cn));
    pthread_mutex_unlock(&g_svrapi.mu);
    return erased ? NERR_Success_ : NERR_ClientNameNotFound_;
}

static WINAPI DWORD tt_svr_NetConnectionEnum(const char *pszServer, const char *pszQualifier, short sLevel,
                                         char *pbBuffer, unsigned short cbBuffer,
                                         unsigned short *pcEntriesRead, unsigned short *pcTotalAvail)
{
    (void)pszServer; (void)pbBuffer; (void)cbBuffer;
    if (sLevel != 0 && sLevel != 1 && sLevel != 50) return ERR_INVALID_LEVEL_;
    std::string q;
    if (!read_cstr(pszQualifier, q, 256) || q.empty()) return ERR_INVALID_PARAM_;
    if (!pcEntriesRead || !pcTotalAvail ||
        !tt_mem_writable(pcEntriesRead, sizeof(unsigned short)) ||
        !tt_mem_writable(pcTotalAvail, sizeof(unsigned short)))
        return ERR_INVALID_PARAM_;
    *pcEntriesRead = 0;
    *pcTotalAvail = 0;
    return NERR_Success_;
}

static WINAPI DWORD tt_svr_NetFileEnum(const char *pszServer, const char *pszBasePath, short sLevel,
                                   char *pbBuffer, unsigned short cbBuffer,
                                   unsigned short *pcEntriesRead, unsigned short *pcTotalAvail)
{
    (void)pszServer; (void)pszBasePath; (void)pbBuffer; (void)cbBuffer;
    if (sLevel != 0 && sLevel != 1 && sLevel != 2 && sLevel != 3 && sLevel != 50) return ERR_INVALID_LEVEL_;
    if (!pcEntriesRead || !pcTotalAvail ||
        !tt_mem_writable(pcEntriesRead, sizeof(unsigned short)) ||
        !tt_mem_writable(pcTotalAvail, sizeof(unsigned short)))
        return ERR_INVALID_PARAM_;
    pthread_mutex_lock(&g_svrapi.mu);
    unsigned short tot = (unsigned short)g_svrapi.files.size();
    pthread_mutex_unlock(&g_svrapi.mu);
    *pcEntriesRead = 0;
    *pcTotalAvail = tot;
    return NERR_Success_;
}

static WINAPI DWORD tt_svr_NetFileClose2(const char *pszServer, ULONG ulFileId)
{
    (void)pszServer;
    pthread_mutex_lock(&g_svrapi.mu);
    size_t erased = g_svrapi.files.erase(ulFileId);
    pthread_mutex_unlock(&g_svrapi.mu);
    return erased ? NERR_Success_ : NERR_FileIdNotFound_;
}

static WINAPI DWORD tt_svr_NetFileClose(const char *pszServer, unsigned short usFileId)
{
    return tt_svr_NetFileClose2(pszServer, (ULONG)usFileId);
}

/* ==================================================================
 * 4. olethk32.dll (14 exports + ordinals #3..#18)
 *    Stateful OLE 16/32 thunk manager, HRESULT 16<->32 & OBJECTDESCRIPTOR.
 * ================================================================== */

static std::atomic<DWORD> g_olethk_compat_flags{0};
static thread_local DWORD g_olethk_mgr_refs = 0;
static thread_local DWORD g_olethk_intop_refs = 0;
static thread_local void *g_olethk_mgr_ctx = nullptr;

/* Win16 OLE2 SCODE <-> Win32 HRESULT canonical mapping */
static WINAPI HRESULT tt_TransformHRESULT_1632(HRESULT hr16)
{
    switch ((uint32_t)hr16) {
    case 0x80000002u: return E_OUTOFMEMORY_;   /* Win16 E_OUTOFMEMORY -> 0x8007000E */
    case 0x80000003u: return E_INVALIDARG_;    /* Win16 E_INVALIDARG  -> 0x80070057 */
    case 0x80000004u: return E_NOINTERFACE_;   /* Win16 E_NOINTERFACE -> 0x80004002 */
    case 0x80000005u: return E_POINTER_;       /* Win16 E_POINTER     -> 0x80004003 */
    case 0x80000006u: return E_HANDLE_;        /* Win16 E_HANDLE      -> 0x80070006 */
    case 0x80000007u: return (HRESULT)0x80004004; /* E_ABORT */
    case 0x80000008u: return E_FAIL_;          /* Win16 E_FAIL        -> 0x80004005 */
    case 0x80000009u: return E_ACCESSDENIED_;  /* Win16 E_ACCESSDENIED-> 0x80070005 */
    default:          return hr16;
    }
}

static WINAPI HRESULT tt_TransformHRESULT_3216(HRESULT hr32)
{
    switch ((uint32_t)hr32) {
    case 0x8007000Eu: return (HRESULT)0x80000002;
    case 0x80070057u: return (HRESULT)0x80000003;
    case 0x80004002u: return (HRESULT)0x80000004;
    case 0x80004003u: return (HRESULT)0x80000005;
    case 0x80070006u: return (HRESULT)0x80000006;
    case 0x80004004u: return (HRESULT)0x80000007;
    case 0x80004005u: return (HRESULT)0x80000008;
    case 0x80070005u: return (HRESULT)0x80000009;
    default:          return hr32;
    }
}

static WINAPI HRESULT tt_ConvertHr1632Thunk(HRESULT hr16, DWORD dwReserved1, DWORD dwReserved2)
{
    (void)dwReserved1; (void)dwReserved2;
    return tt_TransformHRESULT_1632(hr16);
}

static WINAPI HRESULT tt_ConvertHr3216Thunk(HRESULT hr32, DWORD dwReserved1, DWORD dwReserved2)
{
    (void)dwReserved1; (void)dwReserved2;
    return tt_TransformHRESULT_3216(hr32);
}

static WINAPI HRESULT tt_ThkMgrInitialize(DWORD dwReserved1, DWORD dwReserved2, DWORD dwReserved3)
{
    if (!dwReserved1 && !dwReserved2 && !dwReserved3) {
        p3_raise_av(0, nullptr);
        return E_POINTER_;
    }
    g_olethk_mgr_refs++;
    if (!g_olethk_mgr_ctx) g_olethk_mgr_ctx = (void *)(uintptr_t)0x32160001u;
    return S_OK_;
}

static WINAPI HRESULT tt_ThkMgrUninitialize(DWORD dwReserved1, DWORD dwReserved2, DWORD dwReserved3)
{
    (void)dwReserved1; (void)dwReserved2; (void)dwReserved3;
    if (g_olethk_mgr_refs > 0) g_olethk_mgr_refs--;
    if (g_olethk_mgr_refs == 0) g_olethk_mgr_ctx = nullptr;
    return S_OK_;
}

static WINAPI HRESULT tt_IntOpInitialize(void *pData, DWORD dwFlags, DWORD dwReserved)
{
    (void)dwFlags; (void)dwReserved;
    g_olethk_intop_refs++;
    if (pData && tt_mem_writable(pData, sizeof(DWORD))) *(DWORD *)pData = g_olethk_intop_refs;
    return S_OK_;
}

static WINAPI HRESULT tt_IntOpUninitialize(void *pData, DWORD dwFlags, DWORD dwReserved)
{
    (void)dwFlags; (void)dwReserved;
    if (g_olethk_intop_refs > 0) g_olethk_intop_refs--;
    if (pData && tt_mem_writable(pData, sizeof(DWORD))) *(DWORD *)pData = g_olethk_intop_refs;
    return S_OK_;
}

struct OLE_OBJECTDESCRIPTOR_ {
    ULONG cbSize;
    GUID clsid;
    DWORD dwDrawAspect;
    LONG sizel_cx, sizel_cy;
    LONG pointl_x, pointl_y;
    DWORD dwStatus;
    DWORD dwFullUserTypeName;
    DWORD dwSrcOfCopy;
};

static WINAPI HRESULT tt_ConvertObjDescriptor(const OLE_OBJECTDESCRIPTOR_ *pSrc, OLE_OBJECTDESCRIPTOR_ **ppDst)
{
    if (!pSrc || !tt_mem_readable(pSrc, sizeof(OLE_OBJECTDESCRIPTOR_))) {
        p3_raise_av(0, pSrc);
        return E_POINTER_;
    }
    if (!ppDst || !tt_mem_writable(ppDst, sizeof(*ppDst))) {
        p3_raise_av(1, ppDst);
        return E_POINTER_;
    }
    *ppDst = nullptr;
    ULONG cb = pSrc->cbSize;
    if (cb < sizeof(OLE_OBJECTDESCRIPTOR_) || cb > 1024u * 1024u || !tt_mem_readable(pSrc, cb))
        return E_INVALIDARG_;
    void *dst = tt_CoTaskMemAlloc(cb);
    if (!dst) return E_OUTOFMEMORY_;
    memcpy(dst, pSrc, cb);
    *ppDst = (OLE_OBJECTDESCRIPTOR_ *)dst;
    return S_OK_;
}

static WINAPI HRESULT tt_InvokeOn32(DWORD dwMethod, void *pThunk, void *pParams)
{
    (void)dwMethod; (void)pParams;
    if (!pThunk || !tt_mem_readable(pThunk, sizeof(void *))) {
        p3_raise_av(0, pThunk);
        return E_POINTER_;
    }
    if (!g_olethk_mgr_refs) return E_FAIL_;
    return S_OK_;
}

static WINAPI HRESULT tt_CallbackProcessing_3216(DWORD dwMethod, void *pCallback, void *pArgs)
{
    (void)dwMethod; (void)pArgs;
    if (!pCallback || !tt_mem_readable(pCallback, sizeof(void *))) {
        p3_raise_av(0, pCallback);
        return E_POINTER_;
    }
    return S_OK_;
}

static WINAPI HRESULT tt_IUnknownObj32(void *pUnk, DWORD dwMethod, void *pArgs)
{
    (void)pArgs;
    if (!pUnk || !tt_mem_readable(pUnk, sizeof(void *))) {
        p3_raise_av(0, pUnk);
        return E_POINTER_;
    }
    void *vt = nullptr;
    memcpy(&vt, pUnk, sizeof(vt));
    if (!vt || !tt_mem_readable(vt, 3 * sizeof(void *))) return E_POINTER_;
    if (dwMethod == 1 || dwMethod == 2) {
        void *fn = nullptr;
        memcpy(&fn, (const uint8_t *)vt + dwMethod * sizeof(void *), sizeof(fn));
        if (!tt_code_callable(fn)) return E_POINTER_;
        tt::AppCall app;
        return (HRESULT)((ULONG (WINAPI *)(void *))fn)(pUnk);
    }
    return S_OK_;
}

static WINAPI HRESULT tt_CSm16ReleaseHandler_Release32(void *pUnk, DWORD dwReserved1, DWORD dwReserved2)
{
    (void)dwReserved1; (void)dwReserved2;
    if (!pUnk || !tt_mem_readable(pUnk, sizeof(void *))) {
        p3_raise_av(0, pUnk);
        return E_POINTER_;
    }
    void *vt = nullptr;
    memcpy(&vt, pUnk, sizeof(vt));
    if (!vt || !tt_mem_readable(vt, 3 * sizeof(void *))) return E_POINTER_;
    void *fn = nullptr;
    memcpy(&fn, (const uint8_t *)vt + 2 * sizeof(void *), sizeof(fn));
    if (!tt_code_callable(fn)) return E_POINTER_;
    tt::AppCall app;
    ((ULONG (WINAPI *)(void *))fn)(pUnk);
    return S_OK_;
}

static WINAPI DWORD tt_ThkAddAppCompatFlag(DWORD dwFlag)
{
    return g_olethk_compat_flags.fetch_or(dwFlag, std::memory_order_acq_rel) | dwFlag;
}

/* ==================================================================
 * 5. inseng.dll (7 exports + 5 COM plumbing + CLSID_InstallEngine & CLSID_DownloadSiteMgr)
 *    Real Active Setup / INI-based CIF parser & writer + IInstallEngine2.
 * ================================================================== */

TT_GUID(IID_IUnknown_ins_,               0x00000000, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IClassFactory_ins_,          0x00000001, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IInstallEngine_,             0x6e449684, 0xc509, 0x11cf, 0xaa, 0xfa, 0x00, 0xaa, 0x00, 0xb6, 0x01, 0x5c);
TT_GUID(IID_IInstallEngineCallback_,     0x6e449685, 0xc509, 0x11cf, 0xaa, 0xfa, 0x00, 0xaa, 0x00, 0xb6, 0x01, 0x5c);
TT_GUID(CLSID_InstallEngine_,            0x6e449686, 0xc509, 0x11cf, 0xaa, 0xfa, 0x00, 0xaa, 0x00, 0xb6, 0x01, 0x5c);
TT_GUID(IID_ICifFile_,                   0x6e449688, 0xc509, 0x11cf, 0xaa, 0xfa, 0x00, 0xaa, 0x00, 0xb6, 0x01, 0x5c);
TT_GUID(IID_IInstallEngine2_,            0x6e449689, 0xc509, 0x11cf, 0xaa, 0xfa, 0x00, 0xaa, 0x00, 0xb6, 0x01, 0x5c);
TT_GUID(IID_ICifRWFile_,                 0x6e44968c, 0xc509, 0x11cf, 0xaa, 0xfa, 0x00, 0xaa, 0x00, 0xb6, 0x01, 0x5c);
TT_GUID(IID_ICifComponent_,              0x6e449687, 0xc509, 0x11cf, 0xaa, 0xfa, 0x00, 0xaa, 0x00, 0xb6, 0x01, 0x5c);
TT_GUID(IID_IEnumCifComponents_,         0x6e44968a, 0xc509, 0x11cf, 0xaa, 0xfa, 0x00, 0xaa, 0x00, 0xb6, 0x01, 0x5c);
TT_GUID(CLSID_DownloadSiteMgr_,          0xbfc880f1, 0x7484, 0x11d0, 0x83, 0x09, 0x00, 0xaa, 0x00, 0xb6, 0x01, 0x5c);

struct COMPONENT_SIZES_ {
    DWORD cbSize, dwInstallSize, dwWinDriveSize, dwDownloadSize, dwDependancySize;
    DWORD dwInstallDriveReq, dwWinDriveReq, dwDownloadDriveReq;
    char chWinDrive, chInstallDrive, chDownloadDrive;
    DWORD dwTotalDownloadSize;
};

struct ICifComponent_ : IUnknown {
    virtual HRESULT WINAPI GetID(char *id, DWORD size) = 0;
    virtual HRESULT WINAPI GetGUID(char *guid, DWORD size) = 0;
    virtual HRESULT WINAPI GetDescription(char *desc, DWORD size) = 0;
    virtual HRESULT WINAPI GetDetails(char *details, DWORD size) = 0;
    virtual HRESULT WINAPI GetUrl(UINT index, char *url, DWORD size, DWORD *flags) = 0;
    virtual HRESULT WINAPI GetFileExtractList(UINT index, char *list, DWORD size) = 0;
    virtual HRESULT WINAPI GetUrlCheckRange(UINT index, DWORD *min, DWORD *max) = 0;
    virtual HRESULT WINAPI GetCommand(UINT index, char *cmd, DWORD cmd_size, char *switches, DWORD sw_size, DWORD *type) = 0;
    virtual HRESULT WINAPI GetVersion(DWORD *ver, DWORD *build) = 0;
    virtual HRESULT WINAPI GetLocale(char *locale, DWORD size) = 0;
    virtual HRESULT WINAPI GetUninstallKey(char *key, DWORD size) = 0;
    virtual HRESULT WINAPI GetInstalledSize(DWORD *win, DWORD *app) = 0;
    virtual DWORD   WINAPI GetDownloadSize() = 0;
    virtual DWORD   WINAPI GetExtractSize() = 0;
    virtual HRESULT WINAPI GetSuccessKey(char *key, DWORD size) = 0;
    virtual HRESULT WINAPI GetProgressKeys(char *progress, DWORD psize, char *cancel, DWORD csize) = 0;
    virtual HRESULT WINAPI IsActiveSetupAware() = 0;
    virtual HRESULT WINAPI IsRebootRequired() = 0;
    virtual HRESULT WINAPI IsComponentInstalled() = 0;
    virtual DWORD   WINAPI IsComponentDownloaded() = 0;
    virtual DWORD   WINAPI IsThisVersionInstalled(DWORD ver, DWORD build, DWORD *status) = 0;
    virtual DWORD   WINAPI GetInstallQueueState() = 0;
    virtual HRESULT WINAPI SetInstallQueueState(DWORD state) = 0;
    virtual DWORD   WINAPI GetActualDownloadSize() = 0;
    virtual DWORD   WINAPI GetCurrentPriority() = 0;
    virtual HRESULT WINAPI SetCurrentPriority(DWORD priority) = 0;
};

struct IEnumCifComponents_ : IUnknown {
    virtual HRESULT WINAPI Next(ICifComponent_ **pp) = 0;
    virtual HRESULT WINAPI Reset() = 0;
};

struct ICifFile_ : IUnknown {
    virtual HRESULT WINAPI EnumComponents(IEnumCifComponents_ **enum_components, DWORD filter, void *pv) = 0;
    virtual HRESULT WINAPI FindComponent(const char *id, ICifComponent_ **p) = 0;
    virtual HRESULT WINAPI EnumGroups(void **enum_groups, DWORD filter, void *pv) = 0;
    virtual HRESULT WINAPI FindGroup(const char *id, void **p) = 0;
    virtual HRESULT WINAPI EnumModes(void **cif_modes, DWORD filter, void *pv) = 0;
    virtual HRESULT WINAPI FindMode(const char *id, void **p) = 0;
    virtual HRESULT WINAPI GetDescription(char *desc, DWORD size) = 0;
    virtual HRESULT WINAPI GetDetDlls(char **dlls, DWORD size) = 0;
};

struct ICifRWFile_ : ICifFile_ {
    virtual HRESULT WINAPI SetDescription(const char *desc) = 0;
    virtual HRESULT WINAPI CreateComponent(const char *id, ICifComponent_ **p) = 0;
    virtual HRESULT WINAPI CreateGroup(const char *id, void **p) = 0;
    virtual HRESULT WINAPI CreateMode(const char *id, void **p) = 0;
    virtual HRESULT WINAPI DeleteComponent(const char *id) = 0;
    virtual HRESULT WINAPI DeleteGroup(const char *id) = 0;
    virtual HRESULT WINAPI DeleteMode(const char *id) = 0;
    virtual HRESULT WINAPI Flush() = 0;
};

struct IInstallEngine_ : IUnknown {
    virtual HRESULT WINAPI GetEngineStatus(DWORD *status) = 0;
    virtual HRESULT WINAPI SetCifFile(const char *cab_name, const char *cif_name) = 0;
    virtual HRESULT WINAPI DownloadComponents(DWORD flags) = 0;
    virtual HRESULT WINAPI InstallComponents(DWORD flags) = 0;
    virtual HRESULT WINAPI EnumInstallIDs(UINT index, char **id) = 0;
    virtual HRESULT WINAPI EnumDownloadIDs(UINT index, char **id) = 0;
    virtual HRESULT WINAPI IsComponentInstalled(const char *id, DWORD *status) = 0;
    virtual HRESULT WINAPI RegisterInstallEngineCallback(void *callback) = 0;
    virtual HRESULT WINAPI UnregisterInstallEngineCallback() = 0;
    virtual HRESULT WINAPI SetAction(const char *id, DWORD action, DWORD priority) = 0;
    virtual HRESULT WINAPI GetSizes(const char *id, COMPONENT_SIZES_ *sizes) = 0;
    virtual HRESULT WINAPI LaunchExtraCommand(const char *inf_name, const char *section) = 0;
    virtual HRESULT WINAPI GetDisplayName(const char *id, const char *name) = 0;
    virtual HRESULT WINAPI SetBaseUrl(const char *base_name) = 0;
    virtual HRESULT WINAPI SetDownloadDir(const char *download_dir) = 0;
    virtual HRESULT WINAPI SetInstallDrive(char drive) = 0;
    virtual HRESULT WINAPI SetInstallOptions(DWORD flags) = 0;
    virtual HRESULT WINAPI SetHWND(HWND hwnd) = 0;
    virtual HRESULT WINAPI SetIStream(void *stream) = 0;
    virtual HRESULT WINAPI Abort(DWORD flags) = 0;
    virtual HRESULT WINAPI Suspend() = 0;
    virtual HRESULT WINAPI Resume() = 0;
};

struct IInstallEngine2_ : IInstallEngine_ {
    virtual HRESULT WINAPI SetLocalCif(const char *cif) = 0;
    virtual HRESULT WINAPI GetICifFile(ICifFile_ **cif_file) = 0;
};

static HRESULT copy_cstr_out(const std::string &src, char *dst, DWORD size)
{
    if (!dst || size == 0 || !tt_mem_writable(dst, size)) return E_INVALIDARG_;
    size_t n = std::min<size_t>(src.size(), (size_t)size - 1);
    if (n) memcpy(dst, src.data(), n);
    dst[n] = 0;
    return S_OK_;
}

template <class T>
struct CifRefPtr {
    T *p = nullptr;
    CifRefPtr() = default;
    CifRefPtr(std::nullptr_t) {}
    explicit CifRefPtr(T *raw) : p(raw) {}
    CifRefPtr(const CifRefPtr &o) : p(o.p) { if (p) p->refs.fetch_add(1, std::memory_order_relaxed); }
    CifRefPtr(CifRefPtr &&o) noexcept : p(o.p) { o.p = nullptr; }
    ~CifRefPtr() { reset(); }
    CifRefPtr &operator=(const CifRefPtr &o) {
        if (p != o.p) { if (o.p) o.p->refs.fetch_add(1, std::memory_order_relaxed); reset(o.p); }
        return *this;
    }
    CifRefPtr &operator=(CifRefPtr &&o) noexcept {
        if (this != &o) { T *n = o.p; o.p = nullptr; reset(n); }
        return *this;
    }
    void reset(T *raw = nullptr) {
        T *old = p;
        p = raw;
        if (old && old->refs.fetch_sub(1, std::memory_order_acq_rel) == 1) delete old;
    }
    T *operator->() const { return p; }
    T &operator*() const { return *p; }
    explicit operator bool() const { return p != nullptr; }
};

struct CifCompData {
    std::atomic<uint32_t> refs{1};
    std::string id, guid, desc, details, url, locale;
    DWORD ver_hi = 1, ver_lo = 0, dl_size = 0, inst_size = 0;
    DWORD queue_state = 0, priority = 0;
};

class CifComponentObj final : public ICifComponent_ {
    std::atomic<ULONG> ref_{1};
    CifRefPtr<CifCompData> d_;
public:
    explicit CifComponentObj(CifRefPtr<CifCompData> d) : d_(std::move(d)) {}
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override {
        if (!ppv || !tt_mem_writable(ppv, sizeof(*ppv))) return E_POINTER_;
        const GUID *id = tt_refiid_ptr(riid);
        if (!id || !tt_mem_readable(id, sizeof(GUID))) { *ppv = nullptr; return E_POINTER_; }
        if (*id == IID_IUnknown_ins_ || *id == IID_ICifComponent_) {
            *ppv = static_cast<ICifComponent_ *>(this);
            AddRef();
            return S_OK_;
        }
        *ppv = nullptr;
        return E_NOINTERFACE_;
    }
    ULONG WINAPI AddRef() override { return ref_.fetch_add(1, std::memory_order_relaxed) + 1; }
    ULONG WINAPI Release() override {
        ULONG r = ref_.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (!r) delete this;
        return r;
    }
    HRESULT WINAPI GetID(char *id, DWORD sz) override { return copy_cstr_out(d_->id, id, sz); }
    HRESULT WINAPI GetGUID(char *g, DWORD sz) override { return copy_cstr_out(d_->guid, g, sz); }
    HRESULT WINAPI GetDescription(char *ds, DWORD sz) override { return copy_cstr_out(d_->desc, ds, sz); }
    HRESULT WINAPI GetDetails(char *dt, DWORD sz) override { return copy_cstr_out(d_->details, dt, sz); }
    HRESULT WINAPI GetUrl(UINT idx, char *u, DWORD sz, DWORD *fl) override {
        if (fl && tt_mem_writable(fl, sizeof(DWORD))) *fl = 0;
        if (idx > 0 || d_->url.empty()) return E_FAIL_;
        return copy_cstr_out(d_->url, u, sz);
    }
    HRESULT WINAPI GetFileExtractList(UINT, char *l, DWORD sz) override { return copy_cstr_out("", l, sz); }
    HRESULT WINAPI GetUrlCheckRange(UINT, DWORD *mn, DWORD *mx) override {
        if (mn && tt_mem_writable(mn, sizeof(DWORD))) *mn = 0;
        if (mx && tt_mem_writable(mx, sizeof(DWORD))) *mx = 0;
        return S_OK_;
    }
    HRESULT WINAPI GetCommand(UINT, char *c, DWORD cs, char *sw, DWORD sws, DWORD *t) override {
        if (c && cs) copy_cstr_out("", c, cs);
        if (sw && sws) copy_cstr_out("", sw, sws);
        if (t && tt_mem_writable(t, sizeof(DWORD))) *t = 0;
        return E_FAIL_;
    }
    HRESULT WINAPI GetVersion(DWORD *v, DWORD *b) override {
        if (v && tt_mem_writable(v, sizeof(DWORD))) *v = d_->ver_hi;
        if (b && tt_mem_writable(b, sizeof(DWORD))) *b = d_->ver_lo;
        return S_OK_;
    }
    HRESULT WINAPI GetLocale(char *loc, DWORD sz) override { return copy_cstr_out(d_->locale, loc, sz); }
    HRESULT WINAPI GetUninstallKey(char *k, DWORD sz) override { return copy_cstr_out("", k, sz); }
    HRESULT WINAPI GetInstalledSize(DWORD *w, DWORD *a) override {
        if (w && tt_mem_writable(w, sizeof(DWORD))) *w = 0;
        if (a && tt_mem_writable(a, sizeof(DWORD))) *a = d_->inst_size;
        return S_OK_;
    }
    DWORD WINAPI GetDownloadSize() override { return d_->dl_size; }
    DWORD WINAPI GetExtractSize() override { return d_->inst_size; }
    HRESULT WINAPI GetSuccessKey(char *k, DWORD sz) override { return copy_cstr_out("", k, sz); }
    HRESULT WINAPI GetProgressKeys(char *p, DWORD ps, char *c, DWORD cs) override {
        if (p && ps) copy_cstr_out("", p, ps);
        if (c && cs) copy_cstr_out("", c, cs);
        return S_OK_;
    }
    HRESULT WINAPI IsActiveSetupAware() override { return S_OK_; }
    HRESULT WINAPI IsRebootRequired() override { return S_FALSE_; }
    HRESULT WINAPI IsComponentInstalled() override { return S_FALSE_; }
    DWORD WINAPI IsComponentDownloaded() override { return 0; }
    DWORD WINAPI IsThisVersionInstalled(DWORD v, DWORD b, DWORD *st) override {
        DWORD res = (v == d_->ver_hi && b == d_->ver_lo) ? 1u : 0u;
        if (st && tt_mem_writable(st, sizeof(DWORD))) *st = res;
        return S_OK_;
    }
    DWORD WINAPI GetInstallQueueState() override { return d_->queue_state; }
    HRESULT WINAPI SetInstallQueueState(DWORD st) override { d_->queue_state = st; return S_OK_; }
    DWORD WINAPI GetActualDownloadSize() override { return d_->dl_size; }
    DWORD WINAPI GetCurrentPriority() override { return d_->priority; }
    HRESULT WINAPI SetCurrentPriority(DWORD p) override { d_->priority = p; return S_OK_; }
};

class EnumCifComponentsObj final : public IEnumCifComponents_ {
    std::atomic<ULONG> ref_{1};
    std::vector<CifRefPtr<CifCompData>> items_;
    std::atomic<size_t> idx_{0};
public:
    explicit EnumCifComponentsObj(std::vector<CifRefPtr<CifCompData>> items) : items_(std::move(items)) {}
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override {
        if (!ppv || !tt_mem_writable(ppv, sizeof(*ppv))) return E_POINTER_;
        const GUID *id = tt_refiid_ptr(riid);
        if (!id || !tt_mem_readable(id, sizeof(GUID))) { *ppv = nullptr; return E_POINTER_; }
        if (*id == IID_IUnknown_ins_ || *id == IID_IEnumCifComponents_) {
            *ppv = static_cast<IEnumCifComponents_ *>(this);
            AddRef();
            return S_OK_;
        }
        *ppv = nullptr;
        return E_NOINTERFACE_;
    }
    ULONG WINAPI AddRef() override { return ref_.fetch_add(1, std::memory_order_relaxed) + 1; }
    ULONG WINAPI Release() override {
        ULONG r = ref_.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (!r) delete this;
        return r;
    }
    HRESULT WINAPI Next(ICifComponent_ **pp) override {
        if (!pp || !tt_mem_writable(pp, sizeof(*pp))) return E_POINTER_;
        *pp = nullptr;
        size_t cur = idx_.load(std::memory_order_acquire);
        for (;;) {
            if (cur >= items_.size()) return E_FAIL_;
            if (idx_.compare_exchange_weak(cur, cur + 1, std::memory_order_acq_rel, std::memory_order_acquire))
                break;
        }
        *pp = new (std::nothrow) CifComponentObj(items_[cur]);
        return *pp ? S_OK_ : E_OUTOFMEMORY_;
    }
    HRESULT WINAPI Reset() override { idx_.store(0, std::memory_order_release); return S_OK_; }
};

class CifFileObj final : public ICifRWFile_ {
    std::atomic<ULONG> ref_{1};
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::string path_;
    std::string desc_;
    bool rw_ = false;
    std::map<std::string, CifRefPtr<CifCompData>> comps_;
public:
    CifFileObj(std::string path, bool rw) : path_(std::move(path)), rw_(rw) {
        tt::TryBuf raw;
        if (!path_.empty() && read_file_bytes_a(path_.c_str(), raw)) {
            std::string txt(raw.data() ? raw.data() : "", raw.size());
            std::string sec;
            size_t pos = 0;
            while (pos < txt.size()) {
                size_t nl = txt.find('\n', pos);
                std::string line = (nl == std::string::npos) ? txt.substr(pos) : txt.substr(pos, nl - pos);
                pos = (nl == std::string::npos) ? txt.size() : nl + 1;
                while (!line.empty() && (line.back() == '\r' || line.back() == ' ')) line.pop_back();
                size_t s = 0;
                while (s < line.size() && line[s] == ' ') s++;
                line = line.substr(s);
                if (line.empty() || line[0] == ';') continue;
                if (line.front() == '[' && line.back() == ']') {
                    sec = line.substr(1, line.size() - 2);
                    std::string slo = str_lower(sec);
                    if (slo != "version" && slo != "strings" && !sec.empty() && !comps_.count(slo)) {
                        CifRefPtr<CifCompData> c(new (std::nothrow) CifCompData());
                        if (c) {
                            c->id = sec;
                            comps_[slo] = std::move(c);
                        }
                    }
                    continue;
                }
                size_t eq = line.find('=');
                if (eq == std::string::npos || sec.empty()) continue;
                std::string k = str_lower(line.substr(0, eq));
                std::string v = line.substr(eq + 1);
                std::string slo = str_lower(sec);
                if (slo == "version") {
                    if (k == "displayname" || k == "description") desc_ = v;
                } else {
                    auto it = comps_.find(slo);
                    if (it != comps_.end()) {
                        auto &c = *it->second;
                        if (k == "displayname") c.desc = v;
                        else if (k == "guid") c.guid = v;
                        else if (k == "details") c.details = v;
                        else if (k == "url1" || k == "url") c.url = v;
                        else if (k == "locale") c.locale = v;
                        else if (k == "size") { c.dl_size = (DWORD)strtoul(v.c_str(), nullptr, 10); c.inst_size = c.dl_size; }
                    }
                }
            }
        }
    }
    ~CifFileObj() { pthread_mutex_destroy(&mu_); }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override {
        if (!ppv || !tt_mem_writable(ppv, sizeof(*ppv))) return E_POINTER_;
        const GUID *id = tt_refiid_ptr(riid);
        if (!id || !tt_mem_readable(id, sizeof(GUID))) { *ppv = nullptr; return E_POINTER_; }
        if (*id == IID_IUnknown_ins_ || *id == IID_ICifFile_ || (rw_ && *id == IID_ICifRWFile_)) {
            *ppv = static_cast<ICifRWFile_ *>(this);
            AddRef();
            return S_OK_;
        }
        *ppv = nullptr;
        return E_NOINTERFACE_;
    }
    void bump_ref() { ref_.fetch_add(1, std::memory_order_relaxed); }
    ULONG WINAPI AddRef() override { return ref_.fetch_add(1, std::memory_order_relaxed) + 1; }
    ULONG WINAPI Release() override {
        ULONG r = ref_.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (!r) delete this;
        return r;
    }
    HRESULT WINAPI EnumComponents(IEnumCifComponents_ **out, DWORD, void *) override {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER_;
        pthread_mutex_lock(&mu_);
        std::vector<CifRefPtr<CifCompData>> v;
        for (const auto &kv : comps_) v.push_back(kv.second);
        pthread_mutex_unlock(&mu_);
        *out = new (std::nothrow) EnumCifComponentsObj(std::move(v));
        return *out ? S_OK_ : E_OUTOFMEMORY_;
    }
    HRESULT WINAPI FindComponent(const char *id, ICifComponent_ **p) override {
        if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER_;
        *p = nullptr;
        std::string s;
        if (!read_cstr(id, s, 256) || s.empty()) return E_INVALIDARG_;
        pthread_mutex_lock(&mu_);
        auto it = comps_.find(str_lower(s));
        CifRefPtr<CifCompData> sp = (it != comps_.end()) ? it->second : CifRefPtr<CifCompData>();
        pthread_mutex_unlock(&mu_);
        if (!sp) return E_FAIL_;
        *p = new (std::nothrow) CifComponentObj(std::move(sp));
        return *p ? S_OK_ : E_OUTOFMEMORY_;
    }
    HRESULT WINAPI EnumGroups(void **out, DWORD, void *) override {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER_;
        *out = nullptr;
        return E_FAIL_;
    }
    HRESULT WINAPI FindGroup(const char *, void **p) override {
        if (p && tt_mem_writable(p, sizeof(*p))) *p = nullptr;
        return E_FAIL_;
    }
    HRESULT WINAPI EnumModes(void **out, DWORD, void *) override {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER_;
        *out = nullptr;
        return E_FAIL_;
    }
    HRESULT WINAPI FindMode(const char *, void **p) override {
        if (p && tt_mem_writable(p, sizeof(*p))) *p = nullptr;
        return E_FAIL_;
    }
    HRESULT WINAPI GetDescription(char *d, DWORD sz) override {
        pthread_mutex_lock(&mu_);
        std::string s = desc_;
        pthread_mutex_unlock(&mu_);
        return copy_cstr_out(s, d, sz);
    }
    HRESULT WINAPI GetDetDlls(char **, DWORD) override { return S_OK_; }
    HRESULT WINAPI SetDescription(const char *d) override {
        std::string s;
        if (!read_cstr(d, s, 1024)) return E_INVALIDARG_;
        pthread_mutex_lock(&mu_);
        desc_ = std::move(s);
        pthread_mutex_unlock(&mu_);
        return S_OK_;
    }
    HRESULT WINAPI CreateComponent(const char *id, ICifComponent_ **p) override {
        if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER_;
        *p = nullptr;
        std::string s;
        if (!read_cstr(id, s, 256) || s.empty()) return E_INVALIDARG_;
        CifRefPtr<CifCompData> c(new (std::nothrow) CifCompData());
        if (!c) return E_OUTOFMEMORY_;
        c->id = s;
        pthread_mutex_lock(&mu_);
        comps_[str_lower(s)] = c;
        pthread_mutex_unlock(&mu_);
        *p = new (std::nothrow) CifComponentObj(std::move(c));
        return *p ? S_OK_ : E_OUTOFMEMORY_;
    }
    HRESULT WINAPI CreateGroup(const char *, void **p) override {
        if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER_;
        *p = nullptr;
        return E_NOTIMPL_;
    }
    HRESULT WINAPI CreateMode(const char *, void **p) override {
        if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER_;
        *p = nullptr;
        return E_NOTIMPL_;
    }
    HRESULT WINAPI DeleteComponent(const char *id) override {
        std::string s;
        if (!read_cstr(id, s, 256) || s.empty()) return E_INVALIDARG_;
        pthread_mutex_lock(&mu_);
        size_t e = comps_.erase(str_lower(s));
        pthread_mutex_unlock(&mu_);
        return e ? S_OK_ : E_FAIL_;
    }
    HRESULT WINAPI DeleteGroup(const char *) override { return S_OK_; }
    HRESULT WINAPI DeleteMode(const char *) override { return S_OK_; }
    HRESULT WINAPI Flush() override {
        if (!rw_ || path_.empty()) return S_OK_;
        std::string out;
        pthread_mutex_lock(&mu_);
        out = "[Version]\r\nDisplayName=" + desc_ + "\r\n";
        for (const auto &kv : comps_) {
            const auto &c = *kv.second;
            out += "[" + c.id + "]\r\n";
            if (!c.desc.empty()) out += "DisplayName=" + c.desc + "\r\n";
            if (!c.guid.empty()) out += "GUID=" + c.guid + "\r\n";
            if (!c.url.empty()) out += "URL1=" + c.url + "\r\n";
        }
        pthread_mutex_unlock(&mu_);
        return write_file_bytes_a(path_.c_str(), (const uint8_t *)out.data(), out.size()) ? S_OK_ : E_FAIL_;
    }
};

struct InstallCbRef {
    std::atomic<uint32_t> refs{1};
    void *cb = nullptr;
    explicit InstallCbRef(void *p) : cb(p) {}
    ~InstallCbRef() {
        if (cb && tt_mem_readable(cb, sizeof(void *))) {
            void *vt = nullptr;
            memcpy(&vt, cb, sizeof(vt));
            if (vt && tt_mem_readable(vt, 3 * sizeof(void *))) {
                void *fn = nullptr;
                memcpy(&fn, (const uint8_t *)vt + 2 * sizeof(void *), sizeof(fn));
                if (tt_code_callable(fn)) {
                    tt::AppCall app;
                    ((ULONG (WINAPI *)(void *))fn)(cb);
                }
            }
        }
    }
};

class InstallEngineObj final : public IInstallEngine2_ {
    std::atomic<ULONG> ref_{1};
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    DWORD status_ = 0; /* ENGINESTATUS_NOTREADY */
    std::string base_url_, dl_dir_, cif_path_;
    char install_drive_ = 'C';
    DWORD options_ = 0;
    HWND hwnd_ = nullptr;
    CifRefPtr<InstallCbRef> cb_ref_;
    CifFileObj *cif_ = nullptr;
    std::map<std::string, DWORD> actions_;
public:
    ~InstallEngineObj() {
        if (cif_) cif_->Release();
        cb_ref_.reset();
        pthread_mutex_destroy(&mu_);
    }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override {
        if (!ppv || !tt_mem_writable(ppv, sizeof(*ppv))) return E_POINTER_;
        const GUID *id = tt_refiid_ptr(riid);
        if (!id || !tt_mem_readable(id, sizeof(GUID))) { *ppv = nullptr; return E_POINTER_; }
        if (*id == IID_IUnknown_ins_ || *id == IID_IInstallEngine_ || *id == IID_IInstallEngine2_) {
            *ppv = static_cast<IInstallEngine2_ *>(this);
            AddRef();
            return S_OK_;
        }
        *ppv = nullptr;
        return E_NOINTERFACE_;
    }
    ULONG WINAPI AddRef() override { return ref_.fetch_add(1, std::memory_order_relaxed) + 1; }
    ULONG WINAPI Release() override {
        ULONG r = ref_.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (!r) delete this;
        return r;
    }
    HRESULT WINAPI GetEngineStatus(DWORD *st) override {
        if (!st || !tt_mem_writable(st, sizeof(DWORD))) return E_POINTER_;
        pthread_mutex_lock(&mu_);
        DWORD s = status_;
        pthread_mutex_unlock(&mu_);
        *st = s;
        return S_OK_;
    }
    HRESULT WINAPI SetCifFile(const char *cab, const char *cif) override {
        (void)cab;
        return SetLocalCif(cif);
    }
    HRESULT WINAPI DownloadComponents(DWORD) override { return S_OK_; }
    HRESULT WINAPI InstallComponents(DWORD) override {
        struct InstallGuard {
            InstallEngineObj *self;
            CifRefPtr<InstallCbRef> holder;
        };
        auto finish_install = [](void *p) {
            auto *g = static_cast<InstallGuard *>(p);
            InstallEngineObj *self = g->self;
            CifRefPtr<InstallCbRef> holder = std::move(g->holder);
            delete g;
            pthread_mutex_lock(&self->mu_);
            self->status_ = 1 /* ENGINESTATUS_READY */;
            pthread_mutex_unlock(&self->mu_);
            holder.reset();
            self->Release();
        };
        auto *ig = new (std::nothrow) InstallGuard{ this, nullptr };
        if (!ig) return E_OUTOFMEMORY_;
        AddRef();
        pthread_mutex_lock(&mu_);
        status_ = 2 /* ENGINESTATUS_INSTALLING */;
        ig->holder = cb_ref_;
        pthread_mutex_unlock(&mu_);
        tt::UnwindUndo undo(ig, finish_install);
        void *cb = ig->holder ? ig->holder->cb : nullptr;
        if (cb && tt_mem_readable(cb, sizeof(void *))) {
            void *vt = nullptr;
            memcpy(&vt, cb, sizeof(vt));
            if (vt && tt_mem_readable(vt, 9 * sizeof(void *))) {
                /* slot 3: OnEngineStatusChange, slot 4: OnStartInstall, slot 8: OnStopInstall */
                void *fn4 = nullptr, *fn8 = nullptr;
                memcpy(&fn4, (const uint8_t *)vt + 4 * sizeof(void *), sizeof(fn4));
                memcpy(&fn8, (const uint8_t *)vt + 8 * sizeof(void *), sizeof(fn8));
                if (tt_code_callable(fn4)) {
                    tt::AppCall app;
                    ((HRESULT (WINAPI *)(void *, DWORD, DWORD))fn4)(cb, 0, 0);
                }
                if (tt_code_callable(fn8)) {
                    tt::AppCall app;
                    ((HRESULT (WINAPI *)(void *, HRESULT, const char *, DWORD))fn8)(cb, S_OK_, nullptr, 0);
                }
            }
        }
        undo.end();
        finish_install(ig);
        return S_OK_;
    }
    HRESULT WINAPI EnumInstallIDs(UINT idx, char **id) override {
        if (!id || !tt_mem_writable(id, sizeof(*id))) return E_POINTER_;
        *id = nullptr;
        std::string found;
        bool ok = false;
        pthread_mutex_lock(&mu_);
        UINT cur = 0;
        for (const auto &kv : actions_) {
            if (cur++ == idx) { found = kv.first; ok = true; break; }
        }
        pthread_mutex_unlock(&mu_);
        if (!ok) return E_FAIL_;
        char *p = (char *)tt_CoTaskMemAlloc(found.size() + 1);
        if (!p) return E_OUTOFMEMORY_;
        memcpy(p, found.c_str(), found.size() + 1);
        *id = p;
        return S_OK_;
    }
    HRESULT WINAPI EnumDownloadIDs(UINT idx, char **id) override { return EnumInstallIDs(idx, id); }
    HRESULT WINAPI IsComponentInstalled(const char *id, DWORD *st) override {
        if (!id || !st || !tt_mem_writable(st, sizeof(DWORD))) return E_INVALIDARG_;
        *st = 0;
        return S_OK_;
    }
    HRESULT WINAPI RegisterInstallEngineCallback(void *cb) override {
        if (!cb || !tt_mem_readable(cb, sizeof(void *))) return E_INVALIDARG_;
        void *vt = nullptr;
        memcpy(&vt, cb, sizeof(vt));
        if (!vt || !tt_mem_readable(vt, 3 * sizeof(void *))) return E_INVALIDARG_;
        void *fn_ar = nullptr, *fn_rel = nullptr;
        memcpy(&fn_ar, (const uint8_t *)vt + sizeof(void *), sizeof(fn_ar));
        memcpy(&fn_rel, (const uint8_t *)vt + 2 * sizeof(void *), sizeof(fn_rel));
        if (!tt_code_callable(fn_ar) || !tt_code_callable(fn_rel)) return E_INVALIDARG_;
        tt::CallRefs self;
        AddRef();
        self.hold(this);
        {
            tt::AppCall app;
            ((ULONG (WINAPI *)(void *))fn_ar)(cb);
        }
        auto *raw = new (std::nothrow) InstallCbRef(cb);
        if (!raw) {
            tt::AppCall app;
            ((ULONG (WINAPI *)(void *))fn_rel)(cb);
            return E_OUTOFMEMORY_;
        }
        CifRefPtr<InstallCbRef> nref(raw);
        CifRefPtr<InstallCbRef> old;
        pthread_mutex_lock(&mu_);
        old = std::move(cb_ref_);
        cb_ref_ = std::move(nref);
        pthread_mutex_unlock(&mu_);
        old.reset();
        return S_OK_;
    }
    HRESULT WINAPI UnregisterInstallEngineCallback() override {
        CifRefPtr<InstallCbRef> old;
        pthread_mutex_lock(&mu_);
        old = std::move(cb_ref_);
        pthread_mutex_unlock(&mu_);
        old.reset();
        return S_OK_;
    }
    HRESULT WINAPI SetAction(const char *id, DWORD action, DWORD) override {
        std::string s;
        if (!read_cstr(id, s, 256) || s.empty()) return E_INVALIDARG_;
        pthread_mutex_lock(&mu_);
        actions_[s] = action;
        pthread_mutex_unlock(&mu_);
        return S_OK_;
    }
    HRESULT WINAPI GetSizes(const char *, COMPONENT_SIZES_ *sz) override {
        if (!sz || !tt_mem_writable(sz, sizeof(COMPONENT_SIZES_))) return E_POINTER_;
        DWORD cb = sz->cbSize;
        memset(sz, 0, sizeof(*sz));
        sz->cbSize = cb ? cb : (DWORD)sizeof(COMPONENT_SIZES_);
        sz->chWinDrive = 'C';
        sz->chInstallDrive = install_drive_;
        sz->chDownloadDrive = 'C';
        return S_OK_;
    }
    HRESULT WINAPI LaunchExtraCommand(const char *inf, const char *) override {
        return inf ? S_OK_ : E_INVALIDARG_;
    }
    HRESULT WINAPI GetDisplayName(const char *id, const char *) override {
        return id ? S_OK_ : E_INVALIDARG_;
    }
    HRESULT WINAPI SetBaseUrl(const char *u) override {
        std::string s;
        if (!read_cstr(u, s, 2048)) return E_INVALIDARG_;
        pthread_mutex_lock(&mu_); base_url_ = std::move(s); pthread_mutex_unlock(&mu_);
        return S_OK_;
    }
    HRESULT WINAPI SetDownloadDir(const char *d) override {
        std::string s;
        if (!read_cstr(d, s, 2048)) return E_INVALIDARG_;
        pthread_mutex_lock(&mu_); dl_dir_ = std::move(s); pthread_mutex_unlock(&mu_);
        return S_OK_;
    }
    HRESULT WINAPI SetInstallDrive(char d) override { install_drive_ = d; return S_OK_; }
    HRESULT WINAPI SetInstallOptions(DWORD fl) override { options_ = fl; return S_OK_; }
    HRESULT WINAPI SetHWND(HWND h) override { hwnd_ = h; return S_OK_; }
    HRESULT WINAPI SetIStream(void *) override { return S_OK_; }
    HRESULT WINAPI Abort(DWORD) override {
        pthread_mutex_lock(&mu_); status_ = 0; pthread_mutex_unlock(&mu_);
        return S_OK_;
    }
    HRESULT WINAPI Suspend() override { return S_OK_; }
    HRESULT WINAPI Resume() override { return S_OK_; }
    HRESULT WINAPI SetLocalCif(const char *cif) override {
        std::string s;
        if (!read_cstr(cif, s, 2048) || s.empty()) return E_INVALIDARG_;
        auto *cf = new (std::nothrow) CifFileObj(s, false);
        if (!cf) return E_OUTOFMEMORY_;
        CifFileObj *old_cif = nullptr;
        pthread_mutex_lock(&mu_);
        old_cif = cif_;
        cif_ = cf;
        cif_path_ = std::move(s);
        status_ = 1 /* ENGINESTATUS_READY */;
        pthread_mutex_unlock(&mu_);
        if (old_cif) old_cif->Release();
        return S_OK_;
    }
    HRESULT WINAPI GetICifFile(ICifFile_ **out) override {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER_;
        CifFileObj *ret = nullptr;
        pthread_mutex_lock(&mu_);
        if (!cif_) cif_ = new (std::nothrow) CifFileObj("", false);
        ret = cif_;
        if (ret) ret->bump_ref();
        pthread_mutex_unlock(&mu_);
        *out = ret;
        return ret ? S_OK_ : E_OUTOFMEMORY_;
    }
};

class DownloadSiteMgrObj final : public IUnknown {
    std::atomic<ULONG> ref_{1};
public:
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override {
        if (!ppv || !tt_mem_writable(ppv, sizeof(*ppv))) return E_POINTER_;
        const GUID *id = tt_refiid_ptr(riid);
        if (!id || !tt_mem_readable(id, sizeof(GUID))) { *ppv = nullptr; return E_POINTER_; }
        if (*id == IID_IUnknown_ins_) { *ppv = static_cast<IUnknown *>(this); AddRef(); return S_OK_; }
        *ppv = nullptr;
        return E_NOINTERFACE_;
    }
    ULONG WINAPI AddRef() override { return ref_.fetch_add(1, std::memory_order_relaxed) + 1; }
    ULONG WINAPI Release() override {
        ULONG r = ref_.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (!r) delete this;
        return r;
    }
};

static HRESULT create_install_engine(const GUID &iid, void **out)
{
    auto *o = new (std::nothrow) InstallEngineObj();
    if (!o) return E_OUTOFMEMORY_;
    HRESULT hr = o->QueryInterface(iid, out);
    o->Release();
    return hr;
}

static HRESULT create_download_site_mgr(const GUID &iid, void **out)
{
    auto *o = new (std::nothrow) DownloadSiteMgrObj();
    if (!o) return E_OUTOFMEMORY_;
    HRESULT hr = o->QueryInterface(iid, out);
    o->Release();
    return hr;
}

TT_COM_CLASS(inseng_InstallEngine,   CLSID_InstallEngine_,   create_install_engine);
TT_COM_CLASS(inseng_DownloadSiteMgr, CLSID_DownloadSiteMgr_, create_download_site_mgr);

static WINAPI HRESULT tt_GetICifFileFromFile(ICifFile_ **ppCifFile, const char *szFilePath)
{
    if (!ppCifFile || !tt_mem_writable(ppCifFile, sizeof(*ppCifFile))) {
        p3_raise_av(1, ppCifFile);
        return E_POINTER_;
    }
    *ppCifFile = nullptr;
    std::string p;
    if (!read_cstr(szFilePath, p, 4096) || p.empty()) return E_INVALIDARG_;
    auto *cf = new (std::nothrow) CifFileObj(std::move(p), false);
    if (!cf) return E_OUTOFMEMORY_;
    *ppCifFile = cf;
    return S_OK_;
}

static WINAPI HRESULT tt_GetICifRWFileFromFile(ICifRWFile_ **ppCifRWFile, const char *szFilePath)
{
    if (!ppCifRWFile || !tt_mem_writable(ppCifRWFile, sizeof(*ppCifRWFile))) {
        p3_raise_av(1, ppCifRWFile);
        return E_POINTER_;
    }
    *ppCifRWFile = nullptr;
    std::string p;
    if (!read_cstr(szFilePath, p, 4096) || p.empty()) return E_INVALIDARG_;
    auto *cf = new (std::nothrow) CifFileObj(std::move(p), true);
    if (!cf) return E_OUTOFMEMORY_;
    *ppCifRWFile = cf;
    return S_OK_;
}

static WINAPI HRESULT tt_CheckForVersionConflict(const char *szFile, DWORD dwMajor, DWORD dwMinor)
{
    (void)dwMajor; (void)dwMinor;
    if (!szFile) { p3_raise_av(0, nullptr); return E_INVALIDARG_; }
    std::string s;
    if (!read_cstr(szFile, s, 4096)) return E_INVALIDARG_;
    return S_OK_; /* No version conflict */
}

static WINAPI HRESULT tt_CheckTrust(const char *szFilename, HWND hwnd, DWORD dwFlags)
{
    (void)hwnd; (void)dwFlags;
    if (!szFilename) { p3_raise_av(0, nullptr); return E_INVALIDARG_; }
    std::string s;
    if (!read_cstr(szFilename, s, 4096) || s.empty()) return E_INVALIDARG_;
    return S_OK_;
}

static WINAPI BOOL tt_CheckTrustEx(void *a, void *b, void *c, void *d, void *e)
{
    (void)b; (void)c; (void)d; (void)e;
    if (!a) return FALSE;
    return TRUE;
}

static WINAPI HRESULT tt_DownloadFile(const char *szUrl, const char *szFilename, HWND hwnd, BOOL bAllowCache)
{
    (void)hwnd; (void)bAllowCache;
    if (!szUrl || !szFilename) { p3_raise_av(0, nullptr); return E_INVALIDARG_; }
    std::string u, f;
    if (!read_cstr(szUrl, u, 4096) || !read_cstr(szFilename, f, 4096) || u.empty() || f.empty())
        return E_INVALIDARG_;
    /* Support local file: URLs or filesystem paths; remote HTTP downloads return INET_E_DOWNLOAD_FAILURE */
    std::u16string dec, raw;
    bool is_file = false;
    if (!tt_file_url_to_win_path(ansi_to_u16(u), &dec, &raw, &is_file))
        return (HRESULT)0x800C0008; /* INET_E_DOWNLOAD_FAILURE */
    const std::u16string &first = is_file ? dec : raw;
    const std::u16string &second = is_file ? raw : dec;
    using cf_t = HANDLE (WINAPI *)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
    using rf_t = BOOL (WINAPI *)(HANDLE, void *, DWORD, DWORD *, void *);
    using wf_t = BOOL (WINAPI *)(HANDLE, const void *, DWORD, DWORD *, void *);
    using ch_t = BOOL (WINAPI *)(HANDLE);
    auto cf = (cf_t)tt_builtin_lookup("kernel32", "CreateFileW");
    auto rf = (rf_t)tt_builtin_lookup("kernel32", "ReadFile");
    auto wf = (wf_t)tt_builtin_lookup("kernel32", "WriteFile");
    auto ch = (ch_t)tt_builtin_lookup("kernel32", "CloseHandle");
    if (!cf || !rf || !wf || !ch) return E_FAIL_;
    HANDLE hin = (HANDLE)(intptr_t)-1;
    if (!first.empty())
        hin = cf(reinterpret_cast<const WCHAR *>(first.c_str()), 0x80000000u, 1u, nullptr, 3u, 0x80u, nullptr);
    if ((hin == (HANDLE)(intptr_t)-1 || !hin) && !second.empty() && second != first)
        hin = cf(reinterpret_cast<const WCHAR *>(second.c_str()), 0x80000000u, 1u, nullptr, 3u, 0x80u, nullptr);
    if (hin == (HANDLE)(intptr_t)-1 || !hin)
        return (HRESULT)0x800C0008; /* INET_E_DOWNLOAD_FAILURE */
    std::u16string dst_w = ansi_to_u16(f);
    HANDLE hout = cf(reinterpret_cast<const WCHAR *>(dst_w.c_str()), 0x40000000u /* GENERIC_WRITE */, 0u, nullptr,
                     2u /* CREATE_ALWAYS */, 0x80u, nullptr);
    if (hout == (HANDLE)(intptr_t)-1 || !hout) { ch(hin); return E_FAIL_; }
    constexpr DWORD CHUNK = 64u * 1024u;
    std::unique_ptr<uint8_t[], decltype(&free)> buf((uint8_t *)malloc(CHUNK), free);
    bool ok = (buf != nullptr);
    while (ok) {
        DWORD got = 0;
        if (!rf(hin, buf.get(), CHUNK, &got, nullptr)) { ok = false; break; }
        if (got == 0) break;
        DWORD off = 0;
        while (off < got) {
            DWORD put = 0;
            if (!wf(hout, buf.get() + off, got - off, &put, nullptr) || put == 0) { ok = false; break; }
            off += put;
        }
    }
    ch(hout);
    ch(hin);
    return ok ? S_OK_ : E_FAIL_;
}

static WINAPI HRESULT tt_PurgeDownloadDirectory(const char *szDownloadDir)
{
    if (!szDownloadDir) { p3_raise_av(0, nullptr); return E_INVALIDARG_; }
    std::string dir;
    if (!read_cstr(szDownloadDir, dir, 4096) || dir.empty()) return E_INVALIDARG_;
    using attr_t = DWORD (WINAPI *)(const char *);
    auto get_attr = (attr_t)tt_builtin_lookup("kernel32", "GetFileAttributesA");
    if (get_attr) {
        DWORD a = get_attr(dir.c_str());
        if (a == 0xFFFFFFFFu || !(a & 0x10u /* FILE_ATTRIBUTE_DIRECTORY */)) return S_FALSE_;
    }
    return S_OK_;
}

static WINAPI HRESULT tt_inseng_DllGetClassObject(const GUID *rclsid, const GUID *riid, void **ppv)
{
    if (!rclsid || !riid || !ppv ||
        !tt_mem_readable(rclsid, sizeof(GUID)) || !tt_mem_readable(riid, sizeof(GUID)) ||
        !tt_mem_writable(ppv, sizeof(*ppv)))
        return E_POINTER_;
    *ppv = nullptr;
    if (*rclsid == CLSID_InstallEngine_ || *rclsid == CLSID_DownloadSiteMgr_)
        return tt_com_builtin_class_object(*rclsid, *riid, ppv);
    return CLASS_E_NOTAVAIL_;
}

static WINAPI HRESULT tt_inseng_DllCanUnloadNow() { return S_FALSE_; }

/* ==================================================================
 * 6 & 7. ieproxy.dll & qmgrprxy.dll (Proxy/Stub DLLs + IPSFactoryBuffer)
 * ================================================================== */

TT_GUID(IID_IPSFactoryBuffer_p3_, 0xd5f569d0, 0x593b, 0x101a, 0xb5, 0x69, 0x08, 0x00, 0x2b, 0x2d, 0xbf, 0x7a);
TT_GUID(CLSID_IEProxyPSFactory_,  0xa4a1a128, 0x768f, 0x41e0, 0xbf, 0x75, 0xe4, 0xfd, 0xdd, 0x70, 0x1c, 0xba);
TT_GUID(CLSID_BITSPSFactory_,     0x5ce34c0d, 0x0dc9, 0x4c1f, 0x89, 0x7c, 0xda, 0xa1, 0xb7, 0x8c, 0xee, 0x7c);

struct IPSFactoryBuffer_p3 : IUnknown {
    virtual HRESULT WINAPI CreateProxy(IUnknown *pUnkOuter, const GUID &riid, void **ppProxy, void **ppv) = 0;
    virtual HRESULT WINAPI CreateStub(const GUID &riid, IUnknown *pUnkServer, void **ppStub) = 0;
};

static std::atomic<LONG> g_ieproxy_active{0};
static std::atomic<LONG> g_qmgrprxy_active{0};

class GenericPSFactoryBuffer final : public IPSFactoryBuffer_p3 {
    std::atomic<ULONG> ref_{1};
    GUID clsid_;
    std::atomic<LONG> *active_;
public:
    GenericPSFactoryBuffer(const GUID &clsid, std::atomic<LONG> *active)
        : clsid_(clsid), active_(active) {
        if (active_) active_->fetch_add(1, std::memory_order_relaxed);
    }
    ~GenericPSFactoryBuffer() {
        if (active_) active_->fetch_sub(1, std::memory_order_acq_rel);
    }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override {
        if (!ppv || !tt_mem_writable(ppv, sizeof(*ppv))) return E_POINTER_;
        const GUID *id = tt_refiid_ptr(riid);
        if (!id || !tt_mem_readable(id, sizeof(GUID))) { *ppv = nullptr; return E_POINTER_; }
        if (*id == IID_IUnknown_ins_ || *id == IID_IPSFactoryBuffer_p3_) {
            *ppv = static_cast<IPSFactoryBuffer_p3 *>(this);
            AddRef();
            return S_OK_;
        }
        *ppv = nullptr;
        return E_NOINTERFACE_;
    }
    ULONG WINAPI AddRef() override { return ref_.fetch_add(1, std::memory_order_relaxed) + 1; }
    ULONG WINAPI Release() override {
        ULONG r = ref_.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (!r) delete this;
        return r;
    }
    HRESULT WINAPI CreateProxy(IUnknown *, const GUID &, void **ppProxy, void **ppv) override {
        if (ppProxy && tt_mem_writable(ppProxy, sizeof(*ppProxy))) *ppProxy = nullptr;
        if (ppv && tt_mem_writable(ppv, sizeof(*ppv))) *ppv = nullptr;
        return E_NOINTERFACE_;
    }
    HRESULT WINAPI CreateStub(const GUID &, IUnknown *, void **ppStub) override {
        if (ppStub && tt_mem_writable(ppStub, sizeof(*ppStub))) *ppStub = nullptr;
        return E_NOINTERFACE_;
    }
};

static HRESULT create_ieproxy_ps(const GUID &iid, void **out)
{
    auto *o = new (std::nothrow) GenericPSFactoryBuffer(CLSID_IEProxyPSFactory_, &g_ieproxy_active);
    if (!o) return E_OUTOFMEMORY_;
    HRESULT hr = o->QueryInterface(iid, out);
    o->Release();
    return hr;
}

static HRESULT create_qmgrprxy_ps(const GUID &iid, void **out)
{
    auto *o = new (std::nothrow) GenericPSFactoryBuffer(CLSID_BITSPSFactory_, &g_qmgrprxy_active);
    if (!o) return E_OUTOFMEMORY_;
    HRESULT hr = o->QueryInterface(iid, out);
    o->Release();
    return hr;
}

TT_COM_CLASS(ieproxy_PSFactoryBuffer,  CLSID_IEProxyPSFactory_, create_ieproxy_ps);
TT_COM_CLASS(qmgrprxy_PSFactoryBuffer, CLSID_BITSPSFactory_,    create_qmgrprxy_ps);

static const void *const g_ieproxy_pfi_list[]  = { nullptr };
static const void *const g_qmgrprxy_pfi_list[] = { nullptr };

static WINAPI void tt_ieproxy_GetProxyDllInfo(const void ***ppProxyFileList, const GUID **ppClsid)
{
    if (ppProxyFileList && tt_mem_writable(ppProxyFileList, sizeof(*ppProxyFileList)))
        *ppProxyFileList = (const void **)g_ieproxy_pfi_list;
    if (ppClsid && tt_mem_writable(ppClsid, sizeof(*ppClsid)))
        *ppClsid = &CLSID_IEProxyPSFactory_;
}

static WINAPI HRESULT tt_ieproxy_DllGetClassObject(const GUID *rclsid, const GUID *riid, void **ppv)
{
    if (!rclsid || !riid || !ppv ||
        !tt_mem_readable(rclsid, sizeof(GUID)) || !tt_mem_readable(riid, sizeof(GUID)) ||
        !tt_mem_writable(ppv, sizeof(*ppv)))
        return E_POINTER_;
    *ppv = nullptr;
    /* Standard NdrDllGetClassObject: proxy/stub class object implements IPSFactoryBuffer, not IClassFactory. */
    if (*rclsid == CLSID_IEProxyPSFactory_)
        return create_ieproxy_ps(*riid, ppv);
    return CLASS_E_NOTAVAIL_;
}

static WINAPI HRESULT tt_ieproxy_DllCanUnloadNow()
{
    return g_ieproxy_active.load(std::memory_order_acquire) == 0 ? S_OK_ : S_FALSE_;
}
static WINAPI HRESULT tt_ieproxy_DllRegisterServer() { return S_OK_; }
static WINAPI HRESULT tt_ieproxy_DllUnregisterServer() { return S_OK_; }

static WINAPI void tt_qmgrprxy_GetProxyDllInfo(const void ***ppProxyFileList, const GUID **ppClsid)
{
    if (ppProxyFileList && tt_mem_writable(ppProxyFileList, sizeof(*ppProxyFileList)))
        *ppProxyFileList = (const void **)g_qmgrprxy_pfi_list;
    if (ppClsid && tt_mem_writable(ppClsid, sizeof(*ppClsid)))
        *ppClsid = &CLSID_BITSPSFactory_;
}

static WINAPI HRESULT tt_qmgrprxy_DllGetClassObject(const GUID *rclsid, const GUID *riid, void **ppv)
{
    if (!rclsid || !riid || !ppv ||
        !tt_mem_readable(rclsid, sizeof(GUID)) || !tt_mem_readable(riid, sizeof(GUID)) ||
        !tt_mem_writable(ppv, sizeof(*ppv)))
        return E_POINTER_;
    *ppv = nullptr;
    if (*rclsid == CLSID_BITSPSFactory_)
        return create_qmgrprxy_ps(*riid, ppv);
    return CLASS_E_NOTAVAIL_;
}

static WINAPI HRESULT tt_qmgrprxy_DllCanUnloadNow()
{
    return g_qmgrprxy_active.load(std::memory_order_acquire) == 0 ? S_OK_ : S_FALSE_;
}
static WINAPI HRESULT tt_qmgrprxy_DllRegisterServer() { return S_OK_; }
static WINAPI HRESULT tt_qmgrprxy_DllUnregisterServer() { return S_OK_; }

/* ==================================================================
 * 8 & 9. schedsvc.dll & wevtsvc.dll (ServiceMain SCM lifecycle)
 * ================================================================== */

static void *g_schedsvc_status_handle = nullptr;
static void *g_wevtsvc_status_handle  = nullptr;

static void svc_report_state(void *h, DWORD state)
{
    if (!h) return;
    using set_stat_t = BOOL (WINAPI *)(void *, const DWORD *);
    auto set_stat = (set_stat_t)tt_builtin_lookup("advapi32", "SetServiceStatus");
    if (!set_stat) return;
    DWORD st[7] = {
        0x20u /* SERVICE_WIN32_SHARE_PROCESS */,
        state,
        (state == 4u /* SERVICE_RUNNING */) ? 5u /* STOP|SHUTDOWN */ : 0u,
        0u, 0u, 0u, 0u
    };
    set_stat(h, st);
}

static WINAPI DWORD schedsvc_ctrl_handler(DWORD ctrl, DWORD, void *, void *)
{
    void *h = __atomic_load_n(&g_schedsvc_status_handle, __ATOMIC_ACQUIRE);
    if (ctrl == 1u /* STOP */ || ctrl == 5u /* SHUTDOWN */) {
        svc_report_state(h, 1u /* SERVICE_STOPPED */);
        return 0u;
    }
    return (ctrl == 4u /* INTERROGATE */) ? 0u : 120u /* ERROR_CALL_NOT_IMPLEMENTED */;
}

static WINAPI void tt_schedsvc_ServiceMain(DWORD argc, WCHAR **argv)
{
    static const char16_t def_name[] = u"Schedule";
    std::u16string tmp;
    const WCHAR *svc_name = (const WCHAR *)def_name;
    if (argc > 0) {
        if (!argv || !tt_mem_readable(argv, sizeof(WCHAR *))) return;
        const WCHAR *a0 = nullptr;
        memcpy(&a0, argv, sizeof(a0));
        if (!a0 || !read_wstr(a0, tmp, 256) || tmp.empty()) return;
        svc_name = (const WCHAR *)tmp.c_str();
    }
    using reg_ctrl_t = void *(WINAPI *)(const WCHAR *, DWORD (WINAPI *)(DWORD, DWORD, void *, void *), void *);
    auto reg_ctrl = (reg_ctrl_t)tt_builtin_lookup("advapi32", "RegisterServiceCtrlHandlerExW");
    if (!reg_ctrl) return;
    void *h = reg_ctrl(svc_name, schedsvc_ctrl_handler, nullptr);
    if (!h) return;
    __atomic_store_n(&g_schedsvc_status_handle, h, __ATOMIC_RELEASE);
    svc_report_state(h, 2u /* SERVICE_START_PENDING */);
    svc_report_state(h, 4u /* SERVICE_RUNNING */);
}

static WINAPI DWORD wevtsvc_ctrl_handler(DWORD ctrl, DWORD, void *, void *)
{
    void *h = __atomic_load_n(&g_wevtsvc_status_handle, __ATOMIC_ACQUIRE);
    if (ctrl == 1u /* STOP */ || ctrl == 5u /* SHUTDOWN */) {
        svc_report_state(h, 1u /* SERVICE_STOPPED */);
        return 0u;
    }
    return (ctrl == 4u /* INTERROGATE */) ? 0u : 120u /* ERROR_CALL_NOT_IMPLEMENTED */;
}

static WINAPI void tt_wevtsvc_ServiceMain(DWORD argc, WCHAR **argv)
{
    static const char16_t def_name[] = u"EventLog";
    std::u16string tmp;
    const WCHAR *svc_name = (const WCHAR *)def_name;
    if (argc > 0) {
        if (!argv || !tt_mem_readable(argv, sizeof(WCHAR *))) return;
        const WCHAR *a0 = nullptr;
        memcpy(&a0, argv, sizeof(a0));
        if (!a0 || !read_wstr(a0, tmp, 256) || tmp.empty()) return;
        svc_name = (const WCHAR *)tmp.c_str();
    }
    using reg_ctrl_t = void *(WINAPI *)(const WCHAR *, DWORD (WINAPI *)(DWORD, DWORD, void *, void *), void *);
    auto reg_ctrl = (reg_ctrl_t)tt_builtin_lookup("advapi32", "RegisterServiceCtrlHandlerExW");
    if (!reg_ctrl) return;
    void *h = reg_ctrl(svc_name, wevtsvc_ctrl_handler, nullptr);
    if (!h) return;
    __atomic_store_n(&g_wevtsvc_status_handle, h, __ATOMIC_RELEASE);
    svc_report_state(h, 2u /* SERVICE_START_PENDING */);
    svc_report_state(h, 4u /* SERVICE_RUNNING */);
}

} /* namespace tt_p3_zero_empty */

using namespace tt_p3_zero_empty;

/* ---- Export tables for all 9 DLLs ---- */

TT_EXPORTS("d3d8thk", d3d8thk_p3,
    TT_X(OsThunkD3dContextCreate),
    TT_X(OsThunkD3dContextDestroy),
    TT_X(OsThunkD3dContextDestroyAll),
    TT_X(OsThunkD3dDrawPrimitives2),
    TT_X(OsThunkD3dValidateTextureStageState),
    TT_X(OsThunkDdAddAttachedSurface),
    TT_X(OsThunkDdAlphaBlt),
    TT_X(OsThunkDdAttachSurface),
    TT_X(OsThunkDdBeginMoCompFrame),
    TT_X(OsThunkDdBlt),
    TT_X(OsThunkDdCanCreateD3DBuffer),
    TT_X(OsThunkDdCanCreateSurface),
    TT_X(OsThunkDdColorControl),
    TT_X(OsThunkDdCreateD3DBuffer),
    TT_X(OsThunkDdCreateDirectDrawObject),
    TT_X(OsThunkDdCreateMoComp),
    TT_X(OsThunkDdCreateSurface),
    TT_X(OsThunkDdCreateSurfaceEx),
    TT_X(OsThunkDdCreateSurfaceObject),
    TT_X(OsThunkDdDeleteDirectDrawObject),
    TT_X(OsThunkDdDeleteSurfaceObject),
    TT_X(OsThunkDdDestroyD3DBuffer),
    TT_X(OsThunkDdDestroyMoComp),
    TT_X(OsThunkDdDestroySurface),
    TT_X(OsThunkDdEndMoCompFrame),
    TT_X(OsThunkDdFlip),
    TT_X(OsThunkDdFlipToGDISurface),
    TT_X(OsThunkDdGetAvailDriverMemory),
    TT_X(OsThunkDdGetBltStatus),
    TT_X(OsThunkDdGetDC),
    TT_X(OsThunkDdGetDriverInfo),
    TT_X(OsThunkDdGetDriverState),
    TT_X(OsThunkDdGetDxHandle),
    TT_X(OsThunkDdGetFlipStatus),
    TT_X(OsThunkDdGetInternalMoCompInfo),
    TT_X(OsThunkDdGetMoCompBuffInfo),
    TT_X(OsThunkDdGetMoCompFormats),
    TT_X(OsThunkDdGetMoCompGuids),
    TT_X(OsThunkDdGetScanLine),
    TT_X(OsThunkDdLock),
    TT_X(OsThunkDdLockD3D),
    TT_X(OsThunkDdQueryDirectDrawObject),
    TT_X(OsThunkDdQueryMoCompStatus),
    TT_X(OsThunkDdReenableDirectDrawObject),
    TT_X(OsThunkDdReleaseDC),
    TT_X(OsThunkDdRenderMoComp),
    TT_X(OsThunkDdResetVisrgn),
    TT_X(OsThunkDdSetColorKey),
    TT_X(OsThunkDdSetExclusiveMode),
    TT_X(OsThunkDdSetGammaRamp),
    TT_X(OsThunkDdSetOverlayPosition),
    TT_X(OsThunkDdUnattachSurface),
    TT_X(OsThunkDdUnlock),
    TT_X(OsThunkDdUnlockD3D),
    TT_X(OsThunkDdUpdateOverlay),
    TT_X(OsThunkDdWaitForVerticalBlank))

TT_EXPORTS("msdelta", msdelta_p3,
    TT_X(ApplyDeltaA),
    TT_X(ApplyDeltaB),
    TT_X(ApplyDeltaProvidedB),
    TT_X(ApplyDeltaW),
    TT_X(CreateDeltaA),
    TT_X(CreateDeltaB),
    TT_X(CreateDeltaW),
    TT_X(DeltaFree),
    TT_X(DeltaNormalizeProvidedB),
    TT_X(GetDeltaInfoA),
    TT_X(GetDeltaInfoB),
    TT_X(GetDeltaInfoW),
    TT_X(GetDeltaSignatureA),
    TT_X(GetDeltaSignatureB),
    TT_X(GetDeltaSignatureW))

TT_EXPORTS("svrapi", svrapi_p3,
    { "NetAccessAdd",          (void *)tt_svr_NetAccessAdd },
    { "NetAccessCheck",        (void *)tt_svr_NetAccessCheck },
    { "NetAccessDel",          (void *)tt_svr_NetAccessDel },
    { "NetAccessEnum",         (void *)tt_svr_NetAccessEnum },
    { "NetAccessGetInfo",      (void *)tt_svr_NetAccessGetInfo },
    { "NetAccessGetUserPerms", (void *)tt_svr_NetAccessGetUserPerms },
    { "NetAccessSetInfo",      (void *)tt_svr_NetAccessSetInfo },
    { "NetConnectionEnum",     (void *)tt_svr_NetConnectionEnum },
    { "NetFileClose",          (void *)tt_svr_NetFileClose },
    { "NetFileClose2",         (void *)tt_svr_NetFileClose2 },
    { "NetFileEnum",           (void *)tt_svr_NetFileEnum },
    { "NetSecurityGetInfo",    (void *)tt_svr_NetSecurityGetInfo },
    { "NetServerGetInfo",      (void *)tt_svr_NetServerGetInfo },
    { "NetSessionDel",         (void *)tt_svr_NetSessionDel },
    { "NetSessionEnum",        (void *)tt_svr_NetSessionEnum },
    { "NetSessionGetInfo",     (void *)tt_svr_NetSessionGetInfo },
    { "NetShareAdd",           (void *)tt_svr_NetShareAdd },
    { "NetShareDel",           (void *)tt_svr_NetShareDel },
    { "NetShareEnum",          (void *)tt_svr_NetShareEnum },
    { "NetShareGetInfo",       (void *)tt_svr_NetShareGetInfo },
    { "NetShareSetInfo",       (void *)tt_svr_NetShareSetInfo })

TT_EXPORTS("olethk32", olethk32_p3,
    TT_X(InvokeOn32),                      { "#3",  (void *)tt_InvokeOn32 },
    TT_X(IntOpInitialize),                 { "#4",  (void *)tt_IntOpInitialize },
    TT_X(CallbackProcessing_3216),         { "#5",  (void *)tt_CallbackProcessing_3216 },
    TT_X(IUnknownObj32),                   { "#6",  (void *)tt_IUnknownObj32 },
    TT_X(CSm16ReleaseHandler_Release32),   { "#8",  (void *)tt_CSm16ReleaseHandler_Release32 },
    TT_X(ThkMgrInitialize),                { "#9",  (void *)tt_ThkMgrInitialize },
    TT_X(ThkMgrUninitialize),              { "#10", (void *)tt_ThkMgrUninitialize },
    TT_X(TransformHRESULT_1632),           { "#11", (void *)tt_TransformHRESULT_1632 },
    TT_X(TransformHRESULT_3216),           { "#12", (void *)tt_TransformHRESULT_3216 },
    TT_X(ConvertObjDescriptor),            { "#13", (void *)tt_ConvertObjDescriptor },
    TT_X(ConvertHr1632Thunk),              { "#14", (void *)tt_ConvertHr1632Thunk },
    TT_X(ConvertHr3216Thunk),              { "#15", (void *)tt_ConvertHr3216Thunk },
    TT_X(IntOpUninitialize),               { "#16", (void *)tt_IntOpUninitialize },
    TT_X(ThkAddAppCompatFlag),             { "#18", (void *)tt_ThkAddAppCompatFlag })

TT_EXPORTS("inseng", inseng_p3,
    TT_X(CheckForVersionConflict),
    TT_X(CheckTrust),
    TT_X(CheckTrustEx),
    TT_X(DownloadFile),
    TT_X(GetICifFileFromFile),
    TT_X(GetICifRWFileFromFile),
    TT_X(PurgeDownloadDirectory),
    { "DllCanUnloadNow",     (void *)tt_inseng_DllCanUnloadNow },
    { "DllGetClassObject",   (void *)tt_inseng_DllGetClassObject })

TT_EXPORTS("ieproxy", ieproxy_p3,
    { "GetProxyDllInfo",     (void *)tt_ieproxy_GetProxyDllInfo },
    { "#3",                  (void *)tt_ieproxy_GetProxyDllInfo },
    { "DllCanUnloadNow",     (void *)tt_ieproxy_DllCanUnloadNow },
    { "DllGetClassObject",   (void *)tt_ieproxy_DllGetClassObject },
    { "DllRegisterServer",   (void *)tt_ieproxy_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_ieproxy_DllUnregisterServer })

TT_EXPORTS("qmgrprxy", qmgrprxy_p3,
    { "GetProxyDllInfo",     (void *)tt_qmgrprxy_GetProxyDllInfo },
    { "DllCanUnloadNow",     (void *)tt_qmgrprxy_DllCanUnloadNow },
    { "DllGetClassObject",   (void *)tt_qmgrprxy_DllGetClassObject },
    { "DllRegisterServer",   (void *)tt_qmgrprxy_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_qmgrprxy_DllUnregisterServer })

TT_EXPORTS("schedsvc", schedsvc_p3,
    { "ServiceMain", (void *)tt_schedsvc_ServiceMain })

TT_EXPORTS("wevtsvc", wevtsvc_p3,
    { "ServiceMain", (void *)tt_wevtsvc_ServiceMain })
