/*
 * Regression test for Hunt-14 LT-C2-05 & LT-C2-07 across:
 *   opencl.cpp, d3drm.cpp, mm_drivers.cpp, mmio.cpp, msacm.cpp,
 *   msacm_choose.cpp, msvfw32.cpp, amd_adl.cpp
 *
 * Verifies that readable non-executable (PAGE_READWRITE) callback pointers are
 * rejected by tt_code_callable (no DEP/NX SIGSEGV) while valid executable
 * callbacks continue to work normally.
 */
#define COBJMACROS
#include <windows.h>
#include <mmsystem.h>
#include <mmreg.h>
#include <msacm.h>
#include <vfw.h>
#include <stdint.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static void *alloc_nx_page(void)
{
    void *p = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (p) memset(p, 0xC3, 4096); /* RET bytes in readable, non-executable memory */
    return p;
}

static int want_group(const char *arg, const char *name)
{
    return !arg || strcmp(arg, "all") == 0 || strcmp(arg, name) == 0;
}

/* ================================================================== 1. opencl.cpp */

typedef int32_t cl_int;
typedef uint32_t cl_uint;
typedef void (WINAPI *cl_native_fn_t)(void *);

static void WINAPI valid_cl_native_fn(void *args) { (void)args; }

static void test_opencl(void *nx)
{
    HMODULE h = LoadLibraryA("opencl.dll");
    CHECK(h != NULL, "opencl: LoadLibraryA");
    if (!h) return;

    typedef cl_int (WINAPI *pfn_enq_t)(void *, cl_native_fn_t, void *, size_t,
                                       cl_uint, const void *, const void **,
                                       cl_uint, const void *, void *);
    pfn_enq_t pEnq = (pfn_enq_t)GetProcAddress(h, "clEnqueueNativeKernel");
    CHECK(pEnq != NULL, "opencl: clEnqueueNativeKernel export");
    if (!pEnq) { FreeLibrary(h); return; }

    /* Non-executable readable pointer must fail CL_INVALID_VALUE (-30) before queue check (-36). */
    cl_int r_nx = pEnq(NULL, (cl_native_fn_t)nx, NULL, 0, 0, NULL, NULL, 0, NULL, NULL);
    CHECK(r_nx == -30 /* CL_INVALID_VALUE */, "opencl: NX user_func got %d (want -30)", (int)r_nx);

    /* Valid executable pointer passes callback check and fails CL_INVALID_COMMAND_QUEUE (-36). */
    cl_int r_ok = pEnq(NULL, valid_cl_native_fn, NULL, 0, 0, NULL, NULL, 0, NULL, NULL);
    CHECK(r_ok == -36 /* CL_INVALID_COMMAND_QUEUE */, "opencl: valid user_func got %d (want -36)", (int)r_ok);

    FreeLibrary(h);
}

/* ================================================================== 2. d3drm.cpp */

typedef struct {
    DWORD dwSize, dwFlags, dwFourCC, dwRGBBitCount, dwRBitMask, dwGBitMask, dwBBitMask, dwRGBAlphaBitMask;
} DD_PF_T;

typedef struct {
    DWORD dwSize, dwFlags, dwHeight, dwWidth;
    LONG  lPitch;
    DWORD dwBackBufferCount, dwMipMapCount, dwAlphaBitDepth, dwReserved;
    void *lpSurface;
    DWORD ck[8];
    DD_PF_T ddpfPixelFormat;
    DWORD ddsCaps;
} DD_SD1_T;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Initialize)(void *, void *, GUID *, void *);
    HRESULT (WINAPI *GetCaps)(void *, void *, void *);
    HRESULT (WINAPI *SwapTextureHandles)(void *, void *, void *);
    HRESULT (WINAPI *CreateExecuteBuffer)(void *, void *, void **, void *);
    HRESULT (WINAPI *GetStats)(void *, void *);
    HRESULT (WINAPI *Execute)(void *, void *, void *, DWORD);
    HRESULT (WINAPI *AddViewport)(void *, void *);
    HRESULT (WINAPI *DeleteViewport)(void *, void *);
    HRESULT (WINAPI *NextViewport)(void *, void *, void **, DWORD);
    HRESULT (WINAPI *Pick)(void *, void *, void *, DWORD, void *);
    HRESULT (WINAPI *GetPickRecords)(void *, DWORD *, void *);
    HRESULT (WINAPI *EnumTextureFormats)(void *, void *, void *);
} ID3DDev1_Vtbl;
typedef struct { ID3DDev1_Vtbl *v; } ID3DDev1_T;

static HRESULT WINAPI valid_d3d_tex_cb(DD_SD1_T *sd, void *ctx)
{
    int *cnt = (int *)ctx;
    if (sd && sd->dwSize == sizeof(DD_SD1_T)) (*cnt)++;
    return 1; /* D3DENUMRET_OK */
}

static int g_d3drm_destroy_hits = 0;
static int g_d3drm_move_hits = 0;

static void __cdecl valid_d3drm_destroy_cb(void *obj, void *ctx)
{
    (void)obj;
    if (ctx == (void *)(uintptr_t)0x1234) g_d3drm_destroy_hits++;
}

static void __cdecl valid_d3drm_move_cb(void *frame, void *ctx, float delta)
{
    (void)frame; (void)delta;
    if (ctx == (void *)(uintptr_t)0x5678) g_d3drm_move_hits++;
}

static void test_d3drm(void *nx)
{
    HMODULE hdd = LoadLibraryA("ddraw.dll");
    HMODULE hrm = LoadLibraryA("d3drm.dll");
    CHECK(hdd != NULL && hrm != NULL, "d3drm: LoadLibrary ddraw/d3drm");
    if (!hdd || !hrm) return;

    typedef HRESULT (WINAPI *pfn_ddc_t)(GUID *, void **, IUnknown *);
    typedef HRESULT (WINAPI *pfn_rmc_t)(void **);
    pfn_ddc_t pDDC = (pfn_ddc_t)GetProcAddress(hdd, "DirectDrawCreate");
    pfn_rmc_t pRMC = (pfn_rmc_t)GetProcAddress(hrm, "Direct3DRMCreate");
    CHECK(pDDC != NULL && pRMC != NULL, "d3drm: exports");
    if (!pDDC || !pRMC) return;

    void *dd = NULL, *surf = NULL, *rm = NULL, *rmdev = NULL;
    CHECK(pDDC(NULL, &dd, NULL) == S_OK && dd, "d3drm: DirectDrawCreate");
    if (!dd) return;

    void **dd_vt = *(void ***)dd;
    typedef HRESULT (WINAPI *fn_scl)(void *, HWND, DWORD);
    typedef HRESULT (WINAPI *fn_cs)(void *, DD_SD1_T *, void **, IUnknown *);
    ((fn_scl)dd_vt[20])(dd, NULL, 0x8 /* DDSCL_NORMAL */);

    DD_SD1_T sd;
    memset(&sd, 0, sizeof(sd));
    sd.dwSize = sizeof(sd);
    sd.dwFlags = 1u | 2u | 4u | 0x1000u;
    sd.dwWidth = 64;
    sd.dwHeight = 64;
    sd.ddsCaps = 0x40u | 0x2000u | 0x800u;
    sd.ddpfPixelFormat.dwSize = sizeof(DD_PF_T);
    sd.ddpfPixelFormat.dwFlags = 0x40u;
    sd.ddpfPixelFormat.dwRGBBitCount = 32;
    sd.ddpfPixelFormat.dwRBitMask = 0x00FF0000u;
    sd.ddpfPixelFormat.dwGBitMask = 0x0000FF00u;
    sd.ddpfPixelFormat.dwBBitMask = 0x000000FFu;
    CHECK(((fn_cs)dd_vt[6])(dd, &sd, &surf, NULL) == S_OK && surf, "d3drm: CreateSurface");
    CHECK(pRMC(&rm) == S_OK && rm, "d3drm: Direct3DRMCreate");
    if (surf && rm) {
        typedef HRESULT (WINAPI *fn_cdfs)(void *, GUID *, void *, void *, void **);
        void **rm_vt = *(void ***)rm;
        CHECK(((fn_cdfs)rm_vt[15])(rm, NULL, dd, surf, &rmdev) == S_OK && rmdev, "d3drm: CreateDeviceFromSurface");
        if (rmdev) {
            typedef HRESULT (WINAPI *fn_gd3d)(void *, void **);
            void **dev_vt = *(void ***)rmdev;
            ID3DDev1_T *d1 = NULL;
            CHECK(((fn_gd3d)dev_vt[33])(rmdev, (void **)&d1) == S_OK && d1, "d3drm: GetDirect3DDevice");
            if (d1) {
                int cnt = 0;
                HRESULT hr_nx = d1->v->EnumTextureFormats(d1, nx, &cnt);
                CHECK(hr_nx == E_INVALIDARG && cnt == 0,
                      "d3drm: EnumTextureFormats NX hr=0x%08lx cnt=%d", (unsigned long)hr_nx, cnt);
                HRESULT hr_ok = d1->v->EnumTextureFormats(d1, (void *)valid_d3d_tex_cb, &cnt);
                CHECK(hr_ok == S_OK && cnt >= 4,
                      "d3drm: EnumTextureFormats valid hr=0x%08lx cnt=%d", (unsigned long)hr_ok, cnt);
                d1->v->Release(d1);
            }
            ((IUnknown *)rmdev)->lpVtbl->Release((IUnknown *)rmdev);
        }

        /* Also verify Frame Move/Destroy callbacks skip NX pointers safely while firing valid ones. */
        typedef HRESULT (WINAPI *fn_cf)(void *, void *, void **);
        void *frame = NULL;
        if (((fn_cf)rm_vt[4])(rm, NULL, &frame) == S_OK && frame) {
            void **fr_vt = *(void ***)frame;
            typedef HRESULT (WINAPI *fn_add_cb)(void *, void *, void *);
            typedef HRESULT (WINAPI *fn_move)(void *, float);
            /* IDirect3DRMObject: slot 4 = AddDestroyCallback; IDirect3DRMFrame: slot 13 = AddMoveCallback, slot 37 = Move */
            ((fn_add_cb)fr_vt[4])(frame, nx, NULL);
            ((fn_add_cb)fr_vt[4])(frame, (void *)valid_d3drm_destroy_cb, (void *)(uintptr_t)0x1234);
            ((fn_add_cb)fr_vt[13])(frame, nx, NULL);
            ((fn_add_cb)fr_vt[13])(frame, (void *)valid_d3drm_move_cb, (void *)(uintptr_t)0x5678);
            g_d3drm_move_hits = 0;
            g_d3drm_destroy_hits = 0;
            ((fn_move)fr_vt[37])(frame, 1.0f);
            CHECK(g_d3drm_move_hits == 1, "d3drm: valid move cb hit=%d", g_d3drm_move_hits);
            ((IUnknown *)frame)->lpVtbl->Release((IUnknown *)frame);
            CHECK(g_d3drm_destroy_hits == 1, "d3drm: valid destroy cb hit=%d", g_d3drm_destroy_hits);
        }
    }
    if (rm) ((IUnknown *)rm)->lpVtbl->Release((IUnknown *)rm);
    if (surf) ((IUnknown *)surf)->lpVtbl->Release((IUnknown *)surf);
    ((IUnknown *)dd)->lpVtbl->Release((IUnknown *)dd);
}

/* ================================================================== 3. mm_drivers.cpp (midimap) */

#pragma pack(push, 1)
typedef struct {
    DWORD dwStreamID;
    UINT  wDeviceID;
} MIDIOPENSTRMID_T;

typedef struct {
    HANDLE           hMidi;
    DWORD_PTR        dwCallback;
    DWORD_PTR        dwInstance;
    DWORD_PTR        dnDevNode;
    DWORD            cIds;
    MIDIOPENSTRMID_T rgIds;
} MIDIOPENDESC_T;
#pragma pack(pop)

static int g_midimap_hits = 0;
static void CALLBACK valid_midi_cb(HMIDIOUT hmo, UINT wMsg, DWORD_PTR inst, DWORD_PTR p1, DWORD_PTR p2)
{
    (void)hmo; (void)p1; (void)p2;
    if (wMsg == MOM_OPEN && inst == 0xCAFEu) g_midimap_hits++;
}

static void test_mm_drivers(void *nx)
{
    HMODULE h = LoadLibraryA("midimap.dll");
    CHECK(h != NULL, "mm_drivers: LoadLibraryA(midimap.dll)");
    if (!h) return;

    typedef DWORD (WINAPI *pfn_modmsg_t)(UINT, UINT, DWORD_PTR, DWORD_PTR, DWORD_PTR);
    typedef void  (WINAPI *pfn_modcb_t)(HANDLE, UINT, DWORD_PTR, DWORD_PTR, DWORD_PTR);
    pfn_modmsg_t pModMsg = (pfn_modmsg_t)GetProcAddress(h, "modMessage");
    pfn_modcb_t pModCb = (pfn_modcb_t)GetProcAddress(h, "modmCallback");
    CHECK(pModMsg != NULL && pModCb != NULL, "mm_drivers: midimap exports");
    if (!pModMsg || !pModCb) { FreeLibrary(h); return; }

    /* 1. Open with NX CALLBACK_FUNCTION and invoke modmCallback -> must not crash */
    DWORD_PTR user_nx = 0;
    MIDIOPENDESC_T desc;
    memset(&desc, 0, sizeof(desc));
    desc.hMidi = (HANDLE)(uintptr_t)0x1111;
    desc.dwCallback = (DWORD_PTR)nx;
    desc.dwInstance = 0xBEEFu;
    DWORD r = pModMsg(0, 3 /* MODM_OPEN */, (DWORD_PTR)&user_nx, (DWORD_PTR)&desc, CALLBACK_FUNCTION);
    CHECK(r == MMSYSERR_NOERROR && user_nx != 0, "mm_drivers: MODM_OPEN nx r=%lu user=%Ix", (unsigned long)r, (size_t)user_nx);
    if (r == MMSYSERR_NOERROR && user_nx) {
        pModCb(NULL, MOM_OPEN, user_nx, 0, 0);
        pModMsg(0, 4 /* MODM_CLOSE */, user_nx, 0, 0);
    }

    /* 2. Open with valid CALLBACK_FUNCTION and invoke modmCallback -> must invoke callback */
    DWORD_PTR user_ok = 0;
    memset(&desc, 0, sizeof(desc));
    desc.hMidi = (HANDLE)(uintptr_t)0x2222;
    desc.dwCallback = (DWORD_PTR)valid_midi_cb;
    desc.dwInstance = 0xCAFEu;
    g_midimap_hits = 0;
    r = pModMsg(0, 3 /* MODM_OPEN */, (DWORD_PTR)&user_ok, (DWORD_PTR)&desc, CALLBACK_FUNCTION);
    CHECK(r == MMSYSERR_NOERROR && user_ok != 0, "mm_drivers: MODM_OPEN ok r=%lu", (unsigned long)r);
    if (r == MMSYSERR_NOERROR && user_ok) {
        int before = g_midimap_hits;
        pModCb(NULL, MOM_OPEN, user_ok, 0, 0);
        CHECK(g_midimap_hits == before + 1, "mm_drivers: valid modmCallback hit=%d (before=%d)", g_midimap_hits, before);
        pModMsg(0, 4 /* MODM_CLOSE */, user_ok, 0, 0);
    }

    FreeLibrary(h);
}

/* ================================================================== 4. mmio.cpp */

static int g_mmio_hits = 0;
static LRESULT CALLBACK valid_mmio_proc(LPSTR lpmmioinfo, UINT uMsg, LPARAM lParam1, LPARAM lParam2)
{
    (void)lpmmioinfo; (void)lParam1; (void)lParam2;
    if (uMsg == MMIOM_OPEN) return 0;
    if (uMsg == MMIOM_CLOSE) return 0;
    if (uMsg == MMIOM_USER + 7) { g_mmio_hits++; return 42; }
    return 0;
}

static void test_mmio(void *nx)
{
    HMODULE h = LoadLibraryA("winmm.dll");
    CHECK(h != NULL, "mmio: LoadLibraryA(winmm.dll)");
    if (!h) return;

    typedef void *(WINAPI *pfn_inst16_t)(FOURCC, void *, DWORD);
    pfn_inst16_t pInst16 = (pfn_inst16_t)GetProcAddress(h, "mmioInstallIOProc16");
    CHECK(pInst16 != NULL, "mmio: mmioInstallIOProc16 export");

    FOURCC fcc = mmioFOURCC('H', '1', '4', 'M');
    if (pInst16) {
        /* NX proc must be rejected by mmioInstallIOProc16 */
        void *r_nx = pInst16(fcc, nx, MMIO_INSTALLPROC);
        CHECK(r_nx == NULL, "mmio: mmioInstallIOProc16(NX) returned %p (want NULL)", r_nx);
        if (r_nx) pInst16(fcc, nx, MMIO_REMOVEPROC);

        /* Valid proc succeeds and removes cleanly */
        void *r_ok = pInst16(fcc, (void *)valid_mmio_proc, MMIO_INSTALLPROC);
        CHECK(r_ok == (void *)valid_mmio_proc, "mmio: mmioInstallIOProc16(valid) returned %p", r_ok);
        if (r_ok) {
            void *r_rm = pInst16(fcc, (void *)valid_mmio_proc, MMIO_REMOVEPROC);
            CHECK(r_rm == (void *)valid_mmio_proc, "mmio: mmioInstallIOProc16(REMOVE) returned %p", r_rm);
        }
    }

    /* Direct MMIOINFO.pIOProc with NX pointer must fail cleanly without crashing */
    MMIOINFO mi;
    memset(&mi, 0, sizeof(mi));
    mi.pIOProc = (LPMMIOPROC)nx;
    HMMIO hm_nx = mmioOpenA(NULL, &mi, MMIO_READ);
    CHECK(hm_nx == NULL, "mmio: mmioOpenA(NX pIOProc) returned %p", (void *)hm_nx);

    /* Direct MMIOINFO.pIOProc with valid callback works end-to-end */
    memset(&mi, 0, sizeof(mi));
    mi.pIOProc = valid_mmio_proc;
    HMMIO hm_ok = mmioOpenA(NULL, &mi, MMIO_READ);
    CHECK(hm_ok != NULL, "mmio: mmioOpenA(valid pIOProc)");
    if (hm_ok) {
        g_mmio_hits = 0;
        LRESULT mr = mmioSendMessage(hm_ok, MMIOM_USER + 7, 0, 0);
        CHECK(mr == 42 && g_mmio_hits == 1, "mmio: mmioSendMessage mr=%ld hits=%d", (long)mr, g_mmio_hits);
        CHECK(mmioClose(hm_ok, 0) == 0, "mmio: mmioClose");
    }

    FreeLibrary(h);
}

/* ================================================================== 5. msacm.cpp */

static int g_acm_drv_msgs = 0;
static LRESULT CALLBACK valid_acm_drv_proc(DWORD_PTR id, HDRVR hdrvr, UINT msg, LPARAM lp1, LPARAM lp2)
{
    (void)id; (void)hdrvr; (void)lp2;
    g_acm_drv_msgs++;
    switch (msg) {
    case DRV_LOAD:
    case DRV_ENABLE:
    case DRV_OPEN:
    case DRV_CLOSE:
    case DRV_DISABLE:
    case DRV_FREE:
        return 1;
    case DRV_USER + 1:
        return 77;
    case 0x600A: /* ACMDM_DRIVER_DETAILS */
        if (lp1) {
            ACMDRIVERDETAILSW *dd = (ACMDRIVERDETAILSW *)lp1;
            dd->fccType = ACMDRIVERDETAILS_FCCTYPE_AUDIOCODEC;
            dd->fccComp = ACMDRIVERDETAILS_FCCCOMP_UNDEFINED;
            dd->fdwSupport = ACMDRIVERDETAILS_SUPPORTF_CODEC;
            dd->cFormatTags = 0;
        }
        return MMSYSERR_NOERROR;
    default:
        return MMSYSERR_NOTSUPPORTED;
    }
}

static int g_acm_enum_hits = 0;
static BOOL CALLBACK valid_acm_enum_cb(HACMDRIVERID hadid, DWORD_PTR inst, DWORD support)
{
    (void)hadid; (void)inst; (void)support;
    g_acm_enum_hits++;
    return FALSE; /* stop after first */
}

static void test_msacm(void *nx)
{
    HMODULE h = LoadLibraryA("msacm32.dll");
    CHECK(h != NULL, "msacm: LoadLibraryA(msacm32.dll)");
    if (!h) return;

    typedef MMRESULT (WINAPI *pfn_addw_t)(LPHACMDRIVERID, HINSTANCE, LPARAM, DWORD, DWORD);
    typedef MMRESULT (WINAPI *pfn_adda_t)(LPHACMDRIVERID, HINSTANCE, LPARAM, DWORD, DWORD);
    typedef MMRESULT (WINAPI *pfn_rem_t)(HACMDRIVERID, DWORD);
    typedef MMRESULT (WINAPI *pfn_open_t)(LPHACMDRIVER, HACMDRIVERID, DWORD);
    typedef MMRESULT (WINAPI *pfn_close_t)(HACMDRIVER, DWORD);
    typedef MMRESULT (WINAPI *pfn_enum_t)(ACMDRIVERENUMCB, DWORD_PTR, DWORD);
    typedef LRESULT  (WINAPI *pfn_msg_t)(HACMDRIVER, UINT, LPARAM, LPARAM);
    typedef MMRESULT (WINAPI *pfn_ftenumw_t)(HACMDRIVER, LPACMFORMATTAGDETAILSW, ACMFORMATTAGENUMCBW, DWORD_PTR, DWORD);

    pfn_addw_t  pAddW  = (pfn_addw_t)GetProcAddress(h, "acmDriverAddW");
    pfn_adda_t  pAddA  = (pfn_adda_t)GetProcAddress(h, "acmDriverAddA");
    pfn_rem_t   pRem   = (pfn_rem_t)GetProcAddress(h, "acmDriverRemove");
    pfn_open_t  pOpen  = (pfn_open_t)GetProcAddress(h, "acmDriverOpen");
    pfn_close_t pClose = (pfn_close_t)GetProcAddress(h, "acmDriverClose");
    pfn_enum_t  pEnum  = (pfn_enum_t)GetProcAddress(h, "acmDriverEnum");
    pfn_msg_t   pMsg   = (pfn_msg_t)GetProcAddress(h, "acmDriverMessage");
    pfn_ftenumw_t pFTEnumW = (pfn_ftenumw_t)GetProcAddress(h, "acmFormatTagEnumW");
    CHECK(pAddW && pAddA && pRem && pOpen && pClose && pEnum && pMsg && pFTEnumW, "msacm: exports");
    if (!pAddW || !pAddA || !pRem || !pOpen || !pClose || !pEnum || !pMsg || !pFTEnumW) { FreeLibrary(h); return; }

    HACMDRIVERID hadid = NULL;
    MMRESULT r_w = pAddW(&hadid, GetModuleHandleW(NULL), (LPARAM)nx, 0, ACM_DRIVERADDF_FUNCTION);
    CHECK(r_w == MMSYSERR_INVALPARAM, "msacm: acmDriverAddW(NX) got %u (want %u)", r_w, MMSYSERR_INVALPARAM);
    MMRESULT r_a = pAddA(&hadid, GetModuleHandleA(NULL), (LPARAM)nx, 0, ACM_DRIVERADDF_FUNCTION);
    CHECK(r_a == MMSYSERR_INVALPARAM, "msacm: acmDriverAddA(NX) got %u (want %u)", r_a, MMSYSERR_INVALPARAM);

    /* Non-executable enum callbacks must be rejected instead of crashing */
    MMRESULT r_en = pEnum((ACMDRIVERENUMCB)nx, 0, 0);
    CHECK(r_en == MMSYSERR_INVALPARAM, "msacm: acmDriverEnum(NX) got %u", r_en);
    ACMFORMATTAGDETAILSW aftd;
    memset(&aftd, 0, sizeof(aftd));
    aftd.cbStruct = sizeof(aftd);
    MMRESULT r_ft = pFTEnumW(NULL, &aftd, (ACMFORMATTAGENUMCBW)nx, 0, 0);
    CHECK(r_ft == MMSYSERR_INVALPARAM, "msacm: acmFormatTagEnumW(NX) got %u", r_ft);

    /* Valid executable driver proc and enum callback work */
    g_acm_drv_msgs = 0;
    MMRESULT r_ok = pAddW(&hadid, GetModuleHandleW(NULL), (LPARAM)valid_acm_drv_proc, 0, ACM_DRIVERADDF_FUNCTION);
    CHECK(r_ok == MMSYSERR_NOERROR && hadid != NULL && g_acm_drv_msgs >= 4,
          "msacm: acmDriverAddW(valid) r=%u msgs=%d", r_ok, g_acm_drv_msgs);
    if (r_ok == MMSYSERR_NOERROR && hadid) {
        HACMDRIVER had = NULL;
        CHECK(pOpen(&had, hadid, 0) == MMSYSERR_NOERROR && had != NULL, "msacm: acmDriverOpen");
        if (had) {
            LRESULT mr = pMsg(had, DRV_USER + 1, 0, 0);
            CHECK(mr == 77, "msacm: acmDriverMessage mr=%ld", (long)mr);
            CHECK(pClose(had, 0) == MMSYSERR_NOERROR, "msacm: acmDriverClose");
        }
        CHECK(pRem(hadid, 0) == MMSYSERR_NOERROR, "msacm: acmDriverRemove");
    }

    g_acm_enum_hits = 0;
    CHECK(pEnum(valid_acm_enum_cb, 0, 0) == MMSYSERR_NOERROR && g_acm_enum_hits == 1,
          "msacm: acmDriverEnum(valid) hits=%d", g_acm_enum_hits);

    FreeLibrary(h);
}

/* ================================================================== 6. msacm_choose.cpp */

static UINT CALLBACK valid_acm_hook(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    (void)hwnd; (void)msg; (void)wp; (void)lp;
    return 0;
}

static void test_msacm_choose(void *nx)
{
    HMODULE h = LoadLibraryA("msacm32.dll");
    CHECK(h != NULL, "msacm_choose: LoadLibraryA(msacm32.dll)");
    if (!h) return;

    typedef MMRESULT (WINAPI *pfn_fcw_t)(LPACMFILTERCHOOSEW);
    typedef MMRESULT (WINAPI *pfn_fca_t)(LPACMFILTERCHOOSEA);
    typedef MMRESULT (WINAPI *pfn_fmtw_t)(LPACMFORMATCHOOSEW);
    typedef MMRESULT (WINAPI *pfn_fmta_t)(LPACMFORMATCHOOSEA);

    pfn_fcw_t  pFCW  = (pfn_fcw_t)GetProcAddress(h, "acmFilterChooseW");
    pfn_fca_t  pFCA  = (pfn_fca_t)GetProcAddress(h, "acmFilterChooseA");
    pfn_fmtw_t pFmtW = (pfn_fmtw_t)GetProcAddress(h, "acmFormatChooseW");
    pfn_fmta_t pFmtA = (pfn_fmta_t)GetProcAddress(h, "acmFormatChooseA");
    CHECK(pFCW && pFCA && pFmtW && pFmtA, "msacm_choose: exports");
    if (!pFCW || !pFCA || !pFmtW || !pFmtA) { FreeLibrary(h); return; }

    BYTE wfx_buf[128];
    memset(wfx_buf, 0, sizeof(wfx_buf));

    /* acmFilterChooseW/A with S_HOOK + NX pfnHook must return MMSYSERR_INVALPARAM (not MMSYSERR_NODRIVER) */
    ACMFILTERCHOOSEW fcw;
    memset(&fcw, 0, sizeof(fcw));
    fcw.cbStruct = sizeof(fcw);
    fcw.fdwStyle = ACMFILTERCHOOSE_STYLEF_ENABLEHOOK;
    fcw.pwfltr = (LPWAVEFILTER)wfx_buf;
    fcw.cbwfltr = sizeof(wfx_buf);
    fcw.pfnHook = (ACMFILTERCHOOSEHOOKPROCW)nx;
    MMRESULT rw = pFCW(&fcw);
    CHECK(rw == MMSYSERR_INVALPARAM, "msacm_choose: acmFilterChooseW(NX hook) got %u (want %u)", rw, MMSYSERR_INVALPARAM);

    fcw.pfnHook = (ACMFILTERCHOOSEHOOKPROCW)valid_acm_hook;
    MMRESULT rw_ok = pFCW(&fcw);
    CHECK(rw_ok == MMSYSERR_NODRIVER, "msacm_choose: acmFilterChooseW(valid hook) got %u (want %u)", rw_ok, MMSYSERR_NODRIVER);

    ACMFILTERCHOOSEA fca;
    memset(&fca, 0, sizeof(fca));
    fca.cbStruct = sizeof(fca);
    fca.fdwStyle = ACMFILTERCHOOSE_STYLEF_ENABLEHOOK;
    fca.pwfltr = (LPWAVEFILTER)wfx_buf;
    fca.cbwfltr = sizeof(wfx_buf);
    fca.pfnHook = (ACMFILTERCHOOSEHOOKPROCA)nx;
    MMRESULT ra = pFCA(&fca);
    CHECK(ra == MMSYSERR_INVALPARAM, "msacm_choose: acmFilterChooseA(NX hook) got %u (want %u)", ra, MMSYSERR_INVALPARAM);

    /* acmFormatChooseW/A with S_HOOK|S_TEMPLATEHANDLE + NULL hInstance:
     * NX hook must fail MMSYSERR_INVALPARAM BEFORE hInstance MMSYSERR_INVALHANDLE check. */
    ACMFORMATCHOOSEW fmtw;
    memset(&fmtw, 0, sizeof(fmtw));
    fmtw.cbStruct = sizeof(fmtw);
    fmtw.fdwStyle = ACMFORMATCHOOSE_STYLEF_ENABLEHOOK | ACMFORMATCHOOSE_STYLEF_ENABLETEMPLATEHANDLE;
    fmtw.pwfx = (LPWAVEFORMATEX)wfx_buf;
    fmtw.cbwfx = sizeof(wfx_buf);
    fmtw.hInstance = NULL;
    fmtw.pfnHook = (ACMFORMATCHOOSEHOOKPROCW)nx;
    MMRESULT rfw = pFmtW(&fmtw);
    CHECK(rfw == MMSYSERR_INVALPARAM, "msacm_choose: acmFormatChooseW(NX hook) got %u (want %u)", rfw, MMSYSERR_INVALPARAM);

    fmtw.pfnHook = (ACMFORMATCHOOSEHOOKPROCW)valid_acm_hook;
    MMRESULT rfw_ok = pFmtW(&fmtw);
    CHECK(rfw_ok == MMSYSERR_INVALHANDLE, "msacm_choose: acmFormatChooseW(valid hook) got %u (want %u)", rfw_ok, MMSYSERR_INVALHANDLE);

    ACMFORMATCHOOSEA fmta;
    memset(&fmta, 0, sizeof(fmta));
    fmta.cbStruct = sizeof(fmta);
    fmta.fdwStyle = ACMFORMATCHOOSE_STYLEF_ENABLEHOOK | ACMFORMATCHOOSE_STYLEF_ENABLETEMPLATEHANDLE;
    fmta.pwfx = (LPWAVEFORMATEX)wfx_buf;
    fmta.cbwfx = sizeof(wfx_buf);
    fmta.hInstance = NULL;
    fmta.pfnHook = (ACMFORMATCHOOSEHOOKPROCA)nx;
    MMRESULT rfa = pFmtA(&fmta);
    CHECK(rfa == MMSYSERR_INVALPARAM, "msacm_choose: acmFormatChooseA(NX hook) got %u (want %u)", rfa, MMSYSERR_INVALPARAM);

    FreeLibrary(h);
}

/* ================================================================== 7. msvfw32.cpp */

static jmp_buf g_vfw_jb;
static volatile int g_vfw_catch = 0;
static volatile DWORD g_vfw_exc = 0;
static int g_vfw_close_msgs = 0;

static LONG CALLBACK vfw_unwind_veh(PEXCEPTION_POINTERS ep)
{
    if (g_vfw_catch && ep->ExceptionRecord->ExceptionCode == 0xE0001440u) {
        g_vfw_catch = 0;
        g_vfw_exc = ep->ExceptionRecord->ExceptionCode;
        longjmp(g_vfw_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static LRESULT CALLBACK valid_vfw_proc(DWORD_PTR id, HDRVR hdrvr, UINT msg, LPARAM lp1, LPARAM lp2)
{
    (void)id; (void)hdrvr; (void)lp1; (void)lp2;
    if (msg == DRV_LOAD || msg == DRV_ENABLE || msg == DRV_OPEN)
        return 1;
    if (msg == DRV_CLOSE || msg == DRV_DISABLE || msg == DRV_FREE) {
        g_vfw_close_msgs++;
        return 1;
    }
    if (msg == ICM_USER + 5) return 0x1234;
    if (msg == ICM_USER + 6) RaiseException(0xE0001440u, 0, 0, NULL);
    return ICERR_UNSUPPORTED;
}

static void test_msvfw32(void *nx)
{
    HMODULE h = LoadLibraryA("msvfw32.dll");
    CHECK(h != NULL, "msvfw32: LoadLibraryA");
    if (!h) return;

    typedef HIC     (WINAPI *pfn_openfn_t)(DWORD, DWORD, UINT, FARPROC);
    typedef LRESULT (WINAPI *pfn_send_t)(HIC, UINT, DWORD_PTR, DWORD_PTR);
    typedef LRESULT (WINAPI *pfn_close_t)(HIC);

    pfn_openfn_t pOpenFn = (pfn_openfn_t)GetProcAddress(h, "ICOpenFunction");
    pfn_send_t   pSend   = (pfn_send_t)GetProcAddress(h, "ICSendMessage");
    pfn_close_t  pClose  = (pfn_close_t)GetProcAddress(h, "ICClose");
    CHECK(pOpenFn && pSend && pClose, "msvfw32: exports");
    if (!pOpenFn || !pSend || !pClose) { FreeLibrary(h); return; }

    DWORD fcc = mmioFOURCC('H', '1', '4', 'V');

    /* 1. Direct NX proc rejected by ICOpenFunction */
    HIC h_nx = pOpenFn(ICTYPE_VIDEO, fcc, ICMODE_QUERY, (FARPROC)nx);
    CHECK(h_nx == NULL, "msvfw32: ICOpenFunction(NX) returned %p", (void *)h_nx);

    /* 2. Executable stub that becomes NX after ICOpenFunction: ICSendMessage & ICClose must not crash */
    unsigned char *stub = (unsigned char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    CHECK(stub != NULL, "msvfw32: VirtualAlloc RWX stub");
    if (stub) {
#if defined(_WIN64)
        /* mov eax, 1; ret */
        static const unsigned char code[] = { 0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3 };
#else
        /* __stdcall 5 args (20 bytes): mov eax, 1; ret 0x14 */
        static const unsigned char code[] = { 0xB8, 0x01, 0x00, 0x00, 0x00, 0xC2, 0x14, 0x00 };
#endif
        memcpy(stub, code, sizeof(code));
        FlushInstructionCache(GetCurrentProcess(), stub, sizeof(code));

        HIC h_dyn = pOpenFn(ICTYPE_VIDEO, fcc, ICMODE_QUERY, (FARPROC)stub);
        CHECK(h_dyn != NULL, "msvfw32: ICOpenFunction(RWX stub)");
        if (h_dyn) {
            CHECK(pSend(h_dyn, ICM_USER + 1, 0, 0) == 1, "msvfw32: ICSendMessage while exec");
            DWORD oldp = 0;
            CHECK(VirtualProtect(stub, 4096, PAGE_READWRITE, &oldp), "msvfw32: VirtualProtect RW");
            /* Now stub is readable but NX: ICSendMessage & ICClose must skip calling it cleanly */
            LRESULT sr = pSend(h_dyn, ICM_USER + 1, 0, 0);
            CHECK(sr == ICERR_UNSUPPORTED, "msvfw32: ICSendMessage after NX got %ld (want %ld)", (long)sr, (long)ICERR_UNSUPPORTED);
            LRESULT cr = pClose(h_dyn);
            CHECK(cr == ICERR_OK, "msvfw32: ICClose after NX got %ld", (long)cr);
        }
        VirtualFree(stub, 0, MEM_RELEASE);
    }

    /* 3. Normal valid C DRIVERPROC works end-to-end + SEH unwind out of ICSendMessage does not leak inflight */
    HIC h_ok = pOpenFn(ICTYPE_VIDEO, fcc, ICMODE_QUERY, (FARPROC)valid_vfw_proc);
    CHECK(h_ok != NULL, "msvfw32: ICOpenFunction(valid)");
    if (h_ok) {
        CHECK(pSend(h_ok, ICM_USER + 5, 0, 0) == 0x1234, "msvfw32: ICSendMessage(valid)");
        PVOID veh = AddVectoredExceptionHandler(1, vfw_unwind_veh);
        g_vfw_exc = 0;
        if (!setjmp(g_vfw_jb)) {
            g_vfw_catch = 1;
            pSend(h_ok, ICM_USER + 6, 0, 0);
            g_vfw_catch = 0;
        } else {
            g_vfw_catch = 0;
        }
        if (veh) RemoveVectoredExceptionHandler(veh);
        CHECK(g_vfw_exc == 0xE0001440u, "msvfw32: ICSendMessage SEH unwind caught (%#lx)", (unsigned long)g_vfw_exc);
        g_vfw_close_msgs = 0;
        CHECK(pClose(h_ok) == ICERR_OK, "msvfw32: ICClose(valid) after unwind");
        CHECK(g_vfw_close_msgs == 3, "msvfw32: ICClose delivered CLOSE/DISABLE/FREE after unwind (got %d)", g_vfw_close_msgs);
    }

    FreeLibrary(h);
}

/* ================================================================== 8. amd_adl.cpp */

typedef void *(WINAPI *adl_malloc_fn_t)(int);

static void *WINAPI valid_adl_alloc(int sz)
{
    return sz > 0 ? calloc(1, (size_t)sz) : NULL;
}

static void test_amd_adl(void *nx)
{
    HMODULE h = LoadLibraryA("atiadlxx.dll");
    if (!h) h = LoadLibraryA("atiadlxy.dll");
    if (!h) {
        if (getenv("H14_REQUIRE_ADL"))
            CHECK(0, "amd_adl: LoadLibraryA(atiadlxx/xy) failed");
        else
            printf("skip amd_adl: no AMD GPU/DRI visible in sandbox\n");
        return;
    }

    typedef int (__cdecl *pfn_c1_t)(adl_malloc_fn_t, int);
    typedef int (__cdecl *pfn_d1_t)(void);
    typedef int (__cdecl *pfn_c2_t)(adl_malloc_fn_t, int, void **);
    typedef int (__cdecl *pfn_d2_t)(void *);
    typedef int (__cdecl *pfn_num_t)(void *, int *);
    typedef int (__cdecl *pfn_infox2_t)(void *, void **);

    pfn_c1_t     pC1   = (pfn_c1_t)GetProcAddress(h, "ADL_Main_Control_Create");
    pfn_d1_t     pD1   = (pfn_d1_t)GetProcAddress(h, "ADL_Main_Control_Destroy");
    pfn_c2_t     pC2   = (pfn_c2_t)GetProcAddress(h, "ADL2_Main_Control_Create");
    pfn_d2_t     pD2   = (pfn_d2_t)GetProcAddress(h, "ADL2_Main_Control_Destroy");
    pfn_num_t    pNum  = (pfn_num_t)GetProcAddress(h, "ADL2_Adapter_NumberOfAdapters_Get");
    pfn_infox2_t pInfo = (pfn_infox2_t)GetProcAddress(h, "ADL2_Adapter_AdapterInfoX2_Get");
    CHECK(pC1 && pD1 && pC2 && pD2 && pNum && pInfo, "amd_adl: exports");
    if (!pC1 || !pD1 || !pC2 || !pD2 || !pNum || !pInfo) { FreeLibrary(h); return; }

    /* 1. NX allocator callback must be rejected with ADL_ERR_INVALID_CALLBACK (-11) */
    int r1 = pC1((adl_malloc_fn_t)nx, 1);
    CHECK(r1 == -11 /* ADL_ERR_INVALID_CALLBACK */, "amd_adl: ADL_Main_Control_Create(NX) got %d (want -11)", r1);
    if (r1 == 0) pD1();

    void *ctx = (void *)(uintptr_t)0xdead;
    int r2 = pC2((adl_malloc_fn_t)nx, 1, &ctx);
    CHECK(r2 == -11 /* ADL_ERR_INVALID_CALLBACK */, "amd_adl: ADL2_Main_Control_Create(NX) got %d (want -11)", r2);
    if (r2 == 0 && ctx) pD2(ctx);

    /* 2. Dynamic NX re-protection: create with executable stub, flip to NX, then invoke adl_call_alloc */
    unsigned char *stub = (unsigned char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    CHECK(stub != NULL, "amd_adl: VirtualAlloc RWX stub");
    if (stub) {
#if defined(_WIN64)
        /* WINAPI (ms_abi): xor eax, eax; ret */
        static const unsigned char code[] = { 0x31, 0xC0, 0xC3 };
#else
        /* WINAPI (__stdcall 1 arg = 4 bytes): xor eax, eax; ret 4 */
        static const unsigned char code[] = { 0x31, 0xC0, 0xC2, 0x04, 0x00 };
#endif
        memcpy(stub, code, sizeof(code));
        FlushInstructionCache(GetCurrentProcess(), stub, sizeof(code));

        ctx = NULL;
        int rc = pC2((adl_malloc_fn_t)stub, 1, &ctx);
        CHECK(rc == 0 && ctx != NULL, "amd_adl: ADL2_Main_Control_Create(RWX stub) rc=%d", rc);
        if (rc == 0 && ctx) {
            DWORD oldp = 0;
            CHECK(VirtualProtect(stub, 4096, PAGE_READWRITE, &oldp), "amd_adl: VirtualProtect RW");
            int nadapters = 0;
            pNum(ctx, &nadapters);
            void *buf = (void *)(uintptr_t)0x1234;
            int ri = pInfo(ctx, &buf);
            if (nadapters > 0) {
                CHECK(ri == -1 /* ADL_ERR */ && buf == NULL,
                      "amd_adl: AdapterInfoX2_Get with NX stub got ri=%d buf=%p", ri, buf);
            } else {
                CHECK(ri == 0 && buf == NULL, "amd_adl: AdapterInfoX2_Get 0 adapters ri=%d", ri);
            }
            CHECK(pD2(ctx) == 0, "amd_adl: ADL2_Main_Control_Destroy(stub)");
        }
        VirtualFree(stub, 0, MEM_RELEASE);
    }

    /* 3. Valid C allocator works */
    ctx = NULL;
    CHECK(pC2(valid_adl_alloc, 1, &ctx) == 0 && ctx != NULL, "amd_adl: ADL2_Main_Control_Create(valid)");
    if (ctx) {
        void *buf = NULL;
        int ri = pInfo(ctx, &buf);
        CHECK(ri == 0, "amd_adl: AdapterInfoX2_Get(valid) ri=%d", ri);
        free(buf);
        CHECK(pD2(ctx) == 0, "amd_adl: ADL2_Main_Control_Destroy(valid)");
    }

    FreeLibrary(h);
}

int main(int argc, char **argv)
{
    const char *only = argc > 1 ? argv[1] : "all";
    void *nx = alloc_nx_page();
    CHECK(nx != NULL, "alloc_nx_page");
    if (!nx) return 1;

    if (want_group(only, "opencl"))       test_opencl(nx);
    if (want_group(only, "d3drm"))        test_d3drm(nx);
    if (want_group(only, "mm_drivers"))   test_mm_drivers(nx);
    if (want_group(only, "mmio"))         test_mmio(nx);
    if (want_group(only, "msacm"))        test_msacm(nx);
    if (want_group(only, "msacm_choose")) test_msacm_choose(nx);
    if (want_group(only, "msvfw32"))      test_msvfw32(nx);
    if (want_group(only, "amd_adl"))      test_amd_adl(nx);

    VirtualFree(nx, 0, MEM_RELEASE);
    if (g_fail) {
        fprintf(stderr, "TEST_H14_DPLAYMM_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_H14_DPLAYMM_1440 OK\n");
    return 0;
}
