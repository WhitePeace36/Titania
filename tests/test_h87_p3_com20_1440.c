/* Regression test for Bug Hunt 87 P3 COM20 (H84-AV-12 Part 20 + H87-PRF-06):
 * Fault-safe COM/pointer/scalar/struct out-parameter clears & publishes,
 * multi-out non-clobber, zero COM/HICON refcount leaks, guest input reads,
 * happy-path round-trips, and x64 XMM6-15 preservation across:
 *   1. src/d3drm.cpp
 *   2. src/d2d1_effect.cpp
 *   3. src/shell32_ui.cpp
 */
#define COBJMACROS
#define CINTERFACE
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <initguid.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_fail;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
        g_fail++; \
    } \
} while (0)

#ifdef __x86_64__
typedef struct { uint64_t lo, hi; } xmm128_t;
static const xmm128_t k_xmm_canary[10] = {
    { 0x1111111111111106ULL, 0xaaaaaaa000000006ULL },
    { 0x2222222222222207ULL, 0xbbbbbbb000000007ULL },
    { 0x3333333333333308ULL, 0xccccccc000000008ULL },
    { 0x4444444444444409ULL, 0xddddddd000000009ULL },
    { 0x555555555555550aULL, 0xeeeeeee00000000aULL },
    { 0x666666666666660bULL, 0xfffffff00000000bULL },
    { 0x777777777777770cULL, 0x123456700000000cULL },
    { 0x888888888888880dULL, 0x234567800000000dULL },
    { 0x999999999999990eULL, 0x345678900000000eULL },
    { 0x0a0a0a0a0a0a0a0fULL, 0x456789a00000000fULL },
};
static __attribute__((noinline)) void load_xmm_canary(xmm128_t *saved)
{
    __asm__ __volatile__ (
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(saved), "r"(k_xmm_canary) : "memory"
    );
}
static __attribute__((noinline)) int check_xmm_canary(const xmm128_t *saved)
{
    xmm128_t got[10];
    __asm__ __volatile__ (
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(got), "r"(saved) : "memory"
    );
    return memcmp(got, k_xmm_canary, sizeof(got)) == 0;
}
static __thread xmm128_t g_xs[10];
#define XMM_BEGIN() load_xmm_canary(g_xs)
#define XMM_CHECK(tag) CHECK(check_xmm_canary(g_xs), "XMM6-15 clobbered in %s", tag)
#else
#define XMM_BEGIN() ((void)0)
#define XMM_CHECK(tag) ((void)(tag))
#endif

static uint8_t *g_ro_page;
static uint8_t *g_na_page;
static uint8_t g_ro_ref[4096];

static void check_ro_untouched(const char *tag)
{
    CHECK(memcmp(g_ro_page, g_ro_ref, 4096) == 0, "PAGE_READONLY mutated in %s", tag);
}

static ULONG com_refcount(IUnknown *u)
{
    IUnknown_AddRef(u);
    return IUnknown_Release(u);
}

/* ================================================================== 1. d3drm */

typedef struct { float x, y, z; } T_D3DVEC;
typedef struct { float x, y, z, w; } T_D3DVEC4;
typedef struct { float s; T_D3DVEC v; } T_D3DQUAT;
typedef struct { T_D3DVEC min, max; } T_D3DBOX;
typedef float T_D3DMAT4[4][4];

static const GUID kCLSID_CDirect3DRM       = { 0x4516ec41, 0x8f20, 0x11d0, { 0x9b, 0x6d, 0x00, 0x00, 0xc0, 0x78, 0x1b, 0xc3 } };
static const GUID kIID_IClassFactory       = { 0x00000001, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kIID_IDirect3DRM3        = { 0x4516ec83, 0x8f20, 0x11d0, { 0x9b, 0x6d, 0x00, 0x00, 0xc0, 0x78, 0x1b, 0xc3 } };
static const GUID kCLSID_CDirect3DRMMesh   = { 0x4fa35691, 0x623f, 0x11cf, { 0xac, 0x4a, 0x00, 0x00, 0xc0, 0x38, 0x25, 0xa1 } };
static const GUID kIID_IDirect3DRMMesh     = { 0xa3a80d01, 0x6e12, 0x11cf, { 0xac, 0x4a, 0x00, 0x00, 0xc0, 0x38, 0x25, 0xa1 } };
static const GUID kIID_IUnknown            = { 0x00000000, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kClientGuid              = { 0x77665544, 0x3322, 0x1100, { 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x12, 0x34 } };

#define VCALL(obj, idx, fn_t, ...) (((fn_t *)((*(void ***)(obj))))[(idx)]((obj), ##__VA_ARGS__))

static void test_d3drm(void)
{
    HMODULE hm = LoadLibraryA("d3drm.dll");
    CHECK(hm != NULL, "LoadLibraryA(d3drm.dll) failed");
    if (!hm) return;

    typedef HRESULT (WINAPI *fn_create)(void **);
    typedef HRESULT (WINAPI *fn_gco)(const GUID *, const GUID *, void **);
    typedef T_D3DVEC *(WINAPI *fn_vbin)(T_D3DVEC *, T_D3DVEC *, T_D3DVEC *);
    typedef T_D3DVEC *(WINAPI *fn_vun)(T_D3DVEC *);
    typedef float (WINAPI *fn_vdot)(T_D3DVEC *, T_D3DVEC *);
    typedef float (WINAPI *fn_vmod)(T_D3DVEC *);
    typedef T_D3DQUAT *(WINAPI *fn_qrot)(T_D3DQUAT *, T_D3DVEC *, float);
    typedef T_D3DQUAT *(WINAPI *fn_qmul)(T_D3DQUAT *, T_D3DQUAT *, T_D3DQUAT *);
    typedef T_D3DQUAT *(WINAPI *fn_qslerp)(T_D3DQUAT *, T_D3DQUAT *, T_D3DQUAT *, float);
    typedef T_D3DVEC *(WINAPI *fn_vrot)(T_D3DVEC *, T_D3DVEC *, T_D3DVEC *, float);
    typedef T_D3DVEC *(WINAPI *fn_vscale)(T_D3DVEC *, T_D3DVEC *, float);

    fn_create pCreate = (fn_create)GetProcAddress(hm, "Direct3DRMCreate");
    fn_gco pGCO = (fn_gco)GetProcAddress(hm, "DllGetClassObject");
    fn_vbin pVAdd = (fn_vbin)GetProcAddress(hm, "D3DRMVectorAdd");
    fn_vbin pVSub = (fn_vbin)GetProcAddress(hm, "D3DRMVectorSubtract");
    fn_vbin pVCross = (fn_vbin)GetProcAddress(hm, "D3DRMVectorCrossProduct");
    fn_vdot pVDot = (fn_vdot)GetProcAddress(hm, "D3DRMVectorDotProduct");
    fn_vmod pVMod = (fn_vmod)GetProcAddress(hm, "D3DRMVectorModulus");
    fn_vun pVNorm = (fn_vun)GetProcAddress(hm, "D3DRMVectorNormalize");
    fn_vun pVRand = (fn_vun)GetProcAddress(hm, "D3DRMVectorRandom");
    fn_vbin pVRefl = (fn_vbin)GetProcAddress(hm, "D3DRMVectorReflect");
    fn_qrot pQRot = (fn_qrot)GetProcAddress(hm, "D3DRMQuaternionFromRotation");
    fn_qmul pQMul = (fn_qmul)GetProcAddress(hm, "D3DRMQuaternionMultiply");
    fn_qslerp pQSlerp = (fn_qslerp)GetProcAddress(hm, "D3DRMQuaternionSlerp");
    fn_vrot pVRot = (fn_vrot)GetProcAddress(hm, "D3DRMVectorRotate");
    fn_vscale pVScale = (fn_vscale)GetProcAddress(hm, "D3DRMVectorScale");
    CHECK(pCreate && pGCO && pVAdd && pVSub && pVCross && pVDot && pVMod && pVNorm && pVRand && pVRefl && pQRot && pQMul && pQSlerp && pVRot && pVScale,
          "d3drm exports missing");

    /* Math fault-safety + happy-path + XMM6-15 */
    T_D3DVEC a = { 1.0f, 2.0f, 3.0f }, b = { 4.0f, 5.0f, 6.0f }, outv = { 0 };
    T_D3DQUAT q1 = { 1.0f, { 0, 0, 0 } }, q2 = { 0.0f, { 0, 1.0f, 0 } }, qout = { 0 };
    volatile float rv_dot_na = -1.0f, rv_mod_na = -1.0f;
    XMM_BEGIN();
    T_D3DVEC *rv_add_ro  = pVAdd((T_D3DVEC *)g_ro_page, &a, &b);
    T_D3DVEC *rv_add_na  = pVAdd(&outv, (T_D3DVEC *)g_na_page, &b);
    T_D3DVEC *rv_sub_na  = pVSub((T_D3DVEC *)g_na_page, &a, &b);
    T_D3DVEC *rv_crs_ro  = pVCross((T_D3DVEC *)g_ro_page, &a, &b);
    rv_dot_na            = pVDot((T_D3DVEC *)g_na_page, &b);
    rv_mod_na            = pVMod((T_D3DVEC *)g_na_page);
    T_D3DVEC *rv_scl_ro  = pVScale((T_D3DVEC *)g_ro_page, &a, 2.0f);
    T_D3DVEC *rv_nrm_ro  = pVNorm((T_D3DVEC *)g_ro_page);
    T_D3DVEC *rv_rnd_ro  = pVRand((T_D3DVEC *)g_ro_page);
    T_D3DVEC *rv_rfl_ro  = pVRefl((T_D3DVEC *)g_ro_page, &a, &b);
    T_D3DQUAT *rv_qr_ro  = pQRot((T_D3DQUAT *)g_ro_page, &a, 1.0f);
    T_D3DQUAT *rv_qr_na  = pQRot(&qout, (T_D3DVEC *)g_na_page, 1.0f);
    T_D3DQUAT *rv_qm_ro  = pQMul((T_D3DQUAT *)g_ro_page, &q1, &q2);
    T_D3DQUAT *rv_qs_ro  = pQSlerp((T_D3DQUAT *)g_ro_page, &q1, &q2, 0.5f);
    T_D3DQUAT *rv_qs_na  = pQSlerp(&qout, (T_D3DQUAT *)g_na_page, &q2, 0.5f);
    T_D3DVEC *rv_vr_ro   = pVRot((T_D3DVEC *)g_ro_page, &a, &b, 1.0f);
    T_D3DVEC *rv_add_ok  = pVAdd(&outv, &a, &b);
    T_D3DQUAT *rv_qr_ok  = pQRot(&qout, &a, 0.5f);
    XMM_CHECK("d3drm math");
    CHECK(rv_add_ro == NULL, "VAdd ro out");
    CHECK(rv_add_na == NULL, "VAdd na in");
    CHECK(rv_sub_na == NULL, "VSub na out");
    CHECK(rv_crs_ro == NULL, "VCross ro out");
    CHECK(rv_dot_na == 0.0f, "VDot na");
    CHECK(rv_mod_na == 0.0f, "VMod na");
    CHECK(rv_scl_ro == NULL, "VScale ro");
    CHECK(rv_nrm_ro == NULL, "VNorm ro");
    CHECK(rv_rnd_ro == NULL, "VRand ro");
    CHECK(rv_rfl_ro == NULL, "VRefl ro");
    CHECK(rv_qr_ro == NULL, "QRot ro");
    CHECK(rv_qr_na == NULL, "QRot na axis");
    CHECK(rv_qm_ro == NULL, "QMul ro");
    CHECK(rv_qs_ro == NULL, "QSlerp ro");
    CHECK(rv_qs_na == NULL, "QSlerp na");
    CHECK(rv_vr_ro == NULL, "VRot ro");
    CHECK(rv_add_ok == &outv && fabsf(outv.x - 5.0f) < 1e-4f, "VAdd happy");
    CHECK(rv_qr_ok == &qout && fabsf(qout.s - cosf(0.25f)) < 1e-4f, "QRot happy");
    CHECK(pQSlerp(&qout, &q1, &q2, 0.5f) == &qout && fabsf(qout.s - 0.707106f) < 1e-3f, "QSlerp happy");
    check_ro_untouched("d3drm math");

    /* DllGetClassObject & ClassFactory::CreateInstance bad ptrs */
    CHECK(FAILED(pGCO((const GUID *)g_na_page, &kIID_IClassFactory, (void **)g_ro_page)), "GCO na/ro");
    CHECK(FAILED(pGCO(&kCLSID_CDirect3DRM, (const GUID *)g_na_page, &((void *){NULL}))), "GCO na iid");
    IUnknown *cf = NULL;
    CHECK(pGCO(&kCLSID_CDirect3DRM, &kIID_IClassFactory, (void **)&cf) == S_OK && cf != NULL, "GCO happy");
    if (cf) {
        typedef HRESULT (WINAPI *fn_ci)(void *, IUnknown *, const GUID *, void **);
        CHECK(FAILED(VCALL(cf, 3, fn_ci, NULL, &kIID_IDirect3DRM3, (void **)g_ro_page)), "CF::CreateInstance ro");
        CHECK(FAILED(VCALL(cf, 3, fn_ci, NULL, (const GUID *)g_na_page, (void **)&outv)), "CF::CreateInstance na iid");
        IUnknown_Release(cf);
    }

    /* Direct3DRMCreate + IDirect3DRM3 */
    CHECK(FAILED(pCreate((void **)g_ro_page)), "Direct3DRMCreate ro");
    CHECK(FAILED(pCreate((void **)g_na_page)), "Direct3DRMCreate na");
    IUnknown *rm1 = NULL, *rm3 = NULL;
    CHECK(pCreate((void **)&rm1) == S_OK && rm1 != NULL, "Direct3DRMCreate happy");
    if (!rm1) return;
    CHECK(IUnknown_QueryInterface(rm1, &kIID_IDirect3DRM3, (void **)&rm3) == S_OK && rm3 != NULL, "QI IDirect3DRM3");
    IUnknown_Release(rm1);
    if (!rm3) return;

    /* IDirect3DRM3 vtable indices:
     * 3=CreateObject, 4=CreateFrame, 5=CreateMesh, 6=CreateMeshBuilder, 7=CreateFace,
     * 8=CreateAnimation, 9=CreateAnimationSet, 10=CreateTexture, 11=CreateLight, 12=CreateLightRGB,
     * 13=CreateMaterial, 14=CreateDevice, 15=CreateDeviceFromSurface, 16=CreateDeviceFromD3D,
     * 17=CreateDeviceFromClipper, 18=CreateTextureFromSurface, 19=CreateShadow, 20=CreateViewport,
     * 21=CreateWrap, 22=CreateUserVisual, 23=LoadTexture, 24=LoadTextureFromResource,
     * 25=SetSearchPath, 26=AddSearchPath, 27=GetSearchPath, 28=SetDefaultTextureColors,
     * 29=SetDefaultTextureShades, 30=GetDevices, 31=GetNamedObject, 32=EnumerateObjects,
     * 33=Load, 34=Tick, 35=CreateProgressiveMesh, 36=RegisterClient, 37=UnregisterClient,
     * 38=CreateClippedVisual */
    typedef HRESULT (WINAPI *fn_co)(void *, const GUID *, IUnknown *, const GUID *, void **);
    typedef HRESULT (WINAPI *fn_cframe)(void *, IUnknown *, void **);
    typedef HRESULT (WINAPI *fn_c1)(void *, void **);
    typedef HRESULT (WINAPI *fn_cmat)(void *, float, void **);
    typedef HRESULT (WINAPI *fn_cdev)(void *, DWORD, DWORD, void **);
    typedef HRESULT (WINAPI *fn_cvp)(void *, IUnknown *, IUnknown *, DWORD, DWORD, DWORD, DWORD, void **);
    typedef HRESULT (WINAPI *fn_cshadow)(void *, IUnknown *, IUnknown *, float, float, float, float, float, float, void **);
    typedef HRESULT (WINAPI *fn_regc)(void *, const GUID *, DWORD *);
    typedef HRESULT (WINAPI *fn_unregc)(void *, const GUID *);
    typedef HRESULT (WINAPI *fn_cclip)(void *, IUnknown *, void **);

    /* CreateObject bad clsid/iid/out */
    CHECK(FAILED(VCALL(rm3, 3, fn_co, &kCLSID_CDirect3DRMMesh, NULL, &kIID_IDirect3DRMMesh, (void **)g_ro_page)), "CreateObject ro");
    CHECK(FAILED(VCALL(rm3, 3, fn_co, (const GUID *)g_na_page, NULL, &kIID_IDirect3DRMMesh, (void **)&cf)), "CreateObject na clsid");
    IUnknown *obj_mesh = NULL;
    CHECK(VCALL(rm3, 3, fn_co, &kCLSID_CDirect3DRMMesh, NULL, &kIID_IDirect3DRMMesh, (void **)&obj_mesh) == S_OK && obj_mesh != NULL, "CreateObject happy");
    if (obj_mesh) IUnknown_Release(obj_mesh);

    /* RegisterClient / UnregisterClient */
    DWORD cid = 0;
    CHECK(FAILED(VCALL(rm3, 36, fn_regc, &kClientGuid, (DWORD *)g_ro_page)), "RegisterClient ro");
    CHECK(FAILED(VCALL(rm3, 36, fn_regc, (const GUID *)g_na_page, &cid)), "RegisterClient na guid");
    CHECK(VCALL(rm3, 36, fn_regc, &kClientGuid, &cid) == S_OK && cid != 0, "RegisterClient happy");
    CHECK(FAILED(VCALL(rm3, 37, fn_unregc, (const GUID *)g_na_page)), "UnregisterClient na");
    CHECK(VCALL(rm3, 37, fn_unregc, &kClientGuid) == S_OK, "UnregisterClient happy");

    /* GetDevices ro */
    CHECK(FAILED(VCALL(rm3, 30, fn_c1, (void **)g_ro_page)), "GetDevices ro");

    /* Material: GetSpecular/Emissive/Ambient ro + multi-out partial bad + happy */
    IUnknown *mat = NULL;
    CHECK(VCALL(rm3, 13, fn_cmat, 8.0f, (void **)&mat) == S_OK && mat != NULL, "CreateMaterial happy");
    if (mat) {
        typedef HRESULT (WINAPI *fn_set3)(void *, float, float, float);
        typedef HRESULT (WINAPI *fn_get3)(void *, float *, float *, float *);
        /* ID3DRMMaterial2: 11=SetPower, 12=SetSpecular, 13=SetEmissive, 14=GetPower, 15=GetSpecular, 16=GetEmissive, 17=GetAmbient, 18=SetAmbient */
        CHECK(VCALL(mat, 12, fn_set3, 0.25f, 0.5f, 0.75f) == S_OK, "Mat::SetSpecular");
        float r = -1.0f, g = -1.0f, bl = -1.0f;
        XMM_BEGIN();
        HRESULT hr_sp_ro = VCALL(mat, 15, fn_get3, &r, &g, (float *)g_ro_page);
        XMM_CHECK("d3drm Mat::GetSpecular partial ro");
        CHECK(FAILED(hr_sp_ro), "Mat::GetSpecular partial ro");
        CHECK(r == -1.0f && g == -1.0f, "Mat::GetSpecular partial clobber");
        XMM_BEGIN();
        HRESULT hr_em_na = VCALL(mat, 16, fn_get3, (float *)g_na_page, &g, &bl);
        HRESULT hr_am_ro = VCALL(mat, 17, fn_get3, &r, (float *)g_ro_page, &bl);
        HRESULT hr_sp_ok = VCALL(mat, 15, fn_get3, &r, &g, &bl);
        XMM_CHECK("d3drm material");
        CHECK(FAILED(hr_em_na), "Mat::GetEmissive na");
        CHECK(FAILED(hr_am_ro), "Mat::GetAmbient ro");
        CHECK(hr_sp_ok == S_OK && fabsf(r - 0.25f) < 1e-4f && fabsf(bl - 0.75f) < 1e-4f, "Mat::GetSpecular happy");
        IUnknown_Release(mat);
    }

    /* Frame3: GetChildren/GetParent/GetScene/GetPosition/GetRotation/GetSceneFogParams/SetBox/SetQuaternion/SetMaterialOverride */
    IUnknown *scene = NULL, *child = NULL;
    CHECK(VCALL(rm3, 4, fn_cframe, NULL, (void **)&scene) == S_OK && scene != NULL, "CreateFrame scene");
    CHECK(VCALL(rm3, 4, fn_cframe, scene, (void **)&child) == S_OK && child != NULL, "CreateFrame child");
    if (scene && child) {
        ULONG scene_rc = com_refcount(scene);
        /* ID3DRMFrame3: 19=GetChildren, 23=GetParent, 24=GetPosition, 25=GetRotation, 26=GetScene,
         * 46=GetSceneFogParams, 54=SetSceneFogParams, 60=SetPosition, 61=SetRotation,
         * 73=SetBox, 78=SetQuaternion, 84=GetTraversalOptions, 86=GetSceneFogMethod */
        CHECK(FAILED(VCALL(scene, 19, fn_c1, (void **)g_ro_page)), "Frame::GetChildren ro");
        CHECK(FAILED(VCALL(child, 23, fn_c1, (void **)g_ro_page)), "Frame::GetParent ro");
        CHECK(FAILED(VCALL(child, 26, fn_c1, (void **)g_ro_page)), "Frame::GetScene ro");
        CHECK(com_refcount(scene) == scene_rc, "Frame::GetParent/Scene leaked ref on ro out!");

        typedef HRESULT (WINAPI *fn_setpos)(void *, IUnknown *, float, float, float);
        typedef HRESULT (WINAPI *fn_getpos)(void *, IUnknown *, T_D3DVEC *);
        typedef HRESULT (WINAPI *fn_setrot)(void *, IUnknown *, float, float, float, float);
        typedef HRESULT (WINAPI *fn_getrot)(void *, IUnknown *, T_D3DVEC *, float *);
        typedef HRESULT (WINAPI *fn_setfog)(void *, float, float, float);
        typedef HRESULT (WINAPI *fn_getfog)(void *, float *, float *, float *);
        typedef HRESULT (WINAPI *fn_setbox)(void *, T_D3DBOX *);
        typedef HRESULT (WINAPI *fn_setq)(void *, IUnknown *, T_D3DQUAT *);
        typedef HRESULT (WINAPI *fn_getdw)(void *, DWORD *);

        CHECK(VCALL(child, 60, fn_setpos, NULL, 1.0f, 2.0f, 3.0f) == S_OK, "Frame::SetPosition");
        CHECK(VCALL(child, 61, fn_setrot, NULL, 0.0f, 1.0f, 0.0f, 0.5f) == S_OK, "Frame::SetRotation");
        CHECK(VCALL(child, 54, fn_setfog, 10.0f, 100.0f, 0.25f) == S_OK, "Frame::SetSceneFogParams");
        T_D3DVEC pos = { -1.0f, -1.0f, -1.0f }, ax = { -1.0f, -1.0f, -1.0f };
        float th = -1.0f, fs = -1.0f, fe = -1.0f, fd = -1.0f;
        XMM_BEGIN();
        HRESULT hr_gp_ro  = VCALL(child, 24, fn_getpos, NULL, (T_D3DVEC *)g_ro_page);
        HRESULT hr_gp_ok  = VCALL(child, 24, fn_getpos, NULL, &pos);
        HRESULT hr_gr_ro  = VCALL(child, 25, fn_getrot, NULL, &ax, (float *)g_ro_page);
        XMM_CHECK("d3drm frame pos/rot ro");
        CHECK(FAILED(hr_gp_ro), "Frame::GetPosition ro");
        CHECK(hr_gp_ok == S_OK && fabsf(pos.z - 3.0f) < 1e-4f, "Frame::GetPosition happy");
        CHECK(FAILED(hr_gr_ro), "Frame::GetRotation partial ro");
        CHECK(ax.x == -1.0f, "Frame::GetRotation partial clobber");

        XMM_BEGIN();
        HRESULT hr_gr_ok  = VCALL(child, 25, fn_getrot, NULL, &ax, &th);
        HRESULT hr_gf_ro  = VCALL(child, 46, fn_getfog, &fs, (float *)g_ro_page, &fd);
        XMM_CHECK("d3drm frame rot/fog ro");
        CHECK(hr_gr_ok == S_OK && fabsf(th - 0.5f) < 1e-4f, "Frame::GetRotation happy");
        CHECK(FAILED(hr_gf_ro), "Frame::GetSceneFogParams partial ro");
        CHECK(fs == -1.0f, "Frame::GetSceneFogParams partial clobber");

        XMM_BEGIN();
        HRESULT hr_gf_ok  = VCALL(child, 46, fn_getfog, &fs, &fe, &fd);
        HRESULT hr_sb_na  = VCALL(child, 73, fn_setbox, (T_D3DBOX *)g_na_page);
        HRESULT hr_sq_na  = VCALL(child, 78, fn_setq, NULL, (T_D3DQUAT *)g_na_page);
        HRESULT hr_to_ro  = VCALL(child, 84, fn_getdw, (DWORD *)g_ro_page);
        HRESULT hr_fm_ro  = VCALL(child, 86, fn_getdw, (DWORD *)g_ro_page);
        XMM_CHECK("d3drm frame");
        CHECK(hr_gf_ok == S_OK && fabsf(fe - 100.0f) < 1e-4f, "Frame::GetSceneFogParams happy");
        CHECK(FAILED(hr_sb_na), "Frame::SetBox na");
        CHECK(FAILED(hr_sq_na), "Frame::SetQuaternion na");
        CHECK(FAILED(hr_to_ro), "Frame::GetTraversalOptions ro");
        CHECK(FAILED(hr_fm_ro), "Frame::GetSceneFogMethod ro");
    }

    /* MeshBuilder3: CreateFace, CreateMesh, CreateSubMesh, GetBox, GetVertex, GetVertices, GetNormals, GetSubMeshes, GetEnable */
    IUnknown *mb = NULL;
    CHECK(VCALL(rm3, 6, fn_c1, (void **)&mb) == S_OK && mb != NULL, "CreateMeshBuilder3");
    if (mb) {
        typedef int (WINAPI *fn_addv)(void *, float, float, float);
        typedef HRESULT (WINAPI *fn_gbox)(void *, T_D3DBOX *);
        typedef HRESULT (WINAPI *fn_gv)(void *, DWORD, T_D3DVEC *);
        typedef HRESULT (WINAPI *fn_gvs)(void *, DWORD, DWORD *, T_D3DVEC *);
        typedef HRESULT (WINAPI *fn_getdw)(void *, DWORD *);
        typedef HRESULT (WINAPI *fn_gsub)(void *, DWORD *, void **);
        /* ID3DRMMeshBuilder3: 16=GetBox, 40=AddVertex, 42=CreateFace, 48=CreateMesh, 50=GetVertex, 58=CreateSubMesh, 60=GetSubMeshes, 63=GetEnable, 66=GetVertices */
        CHECK(VCALL(mb, 40, fn_addv, 1.0f, 2.0f, 3.0f) == 0, "MB::AddVertex");
        CHECK(FAILED(VCALL(mb, 42, fn_c1, (void **)g_ro_page)), "MB::CreateFace ro");
        CHECK(FAILED(VCALL(mb, 48, fn_c1, (void **)g_ro_page)), "MB::CreateMesh ro");
        CHECK(FAILED(VCALL(mb, 58, fn_c1, (void **)g_ro_page)), "MB::CreateSubMesh ro");
        CHECK(FAILED(VCALL(mb, 16, fn_gbox, (T_D3DBOX *)g_ro_page)), "MB::GetBox ro");
        CHECK(FAILED(VCALL(mb, 50, fn_gv, 0, (T_D3DVEC *)g_ro_page)), "MB::GetVertex ro");
        CHECK(FAILED(VCALL(mb, 60, fn_gsub, (DWORD *)g_ro_page, NULL)), "MB::GetSubMeshes ro");
        CHECK(FAILED(VCALL(mb, 63, fn_getdw, (DWORD *)g_ro_page)), "MB::GetEnable ro");
        CHECK(FAILED(VCALL(mb, 66, fn_gvs, 0, (DWORD *)g_ro_page, NULL)), "MB::GetVertices ro cnt");
        T_D3DBOX box = { { 0 } };
        DWORD vcnt = 0;
        CHECK(VCALL(mb, 16, fn_gbox, &box) == S_OK && fabsf(box.max.y - 2.0f) < 1e-4f, "MB::GetBox happy");
        CHECK(VCALL(mb, 66, fn_gvs, 0, &vcnt, NULL) == S_OK && vcnt == 1, "MB::GetVertices count happy");
        IUnknown *face = NULL;
        CHECK(VCALL(mb, 42, fn_c1, (void **)&face) == S_OK && face != NULL, "MB::CreateFace happy");
        if (face) {
            typedef HRESULT (WINAPI *fn_faddv)(void *, float, float, float);
            typedef HRESULT (WINAPI *fn_fgvs)(void *, DWORD *, T_D3DVEC *, T_D3DVEC *);
            /* ID3DRMFace2: 11=AddVertex, 20=GetVertices */
            CHECK(VCALL(face, 11, fn_faddv, 1.0f, 2.0f, 3.0f) == S_OK, "Face::AddVertex");
            DWORD fcnt = 1;
            T_D3DVEC fv = { -9.0f, -9.0f, -9.0f };
            CHECK(FAILED(VCALL(face, 20, fn_fgvs, &fcnt, &fv, (T_D3DVEC *)g_ro_page)), "Face::GetVertices partial ro");
            CHECK(fv.x == -9.0f && fcnt == 1, "Face::GetVertices partial clobber");
            T_D3DVEC fn = { 0 };
            CHECK(VCALL(face, 20, fn_fgvs, &fcnt, &fv, &fn) == S_OK && fcnt == 1 && fabsf(fv.z - 3.0f) < 1e-4f, "Face::GetVertices happy");
            IUnknown_Release(face);
        }
        IUnknown *mesh = NULL;
        CHECK(VCALL(mb, 48, fn_c1, (void **)&mesh) == S_OK && mesh != NULL, "MB::CreateMesh happy");
        if (mesh) {
            /* ID3DRMMesh: 13=GetBox */
            CHECK(FAILED(VCALL(mesh, 13, fn_gbox, (T_D3DBOX *)g_ro_page)), "Mesh::GetBox ro");
            CHECK(VCALL(mesh, 13, fn_gbox, &box) == S_OK && fabsf(box.min.x - 1.0f) < 1e-4f, "Mesh::GetBox happy");
            IUnknown_Release(mesh);
        }
        IUnknown_Release(mb);
    }

    /* Device3 + Viewport2 (also tests SysvScopedLock SetViewport / GetDirect3DViewport) */
    IUnknown *dev = NULL, *vp = NULL;
    CHECK(VCALL(rm3, 14, fn_cdev, 64, 64, (void **)&dev) == S_OK && dev != NULL, "CreateDevice");
    if (dev && scene) {
        CHECK(FAILED(VCALL(dev, 23, fn_c1, (void **)g_ro_page)), "Dev::GetViewports ro");
        CHECK(VCALL(rm3, 20, fn_cvp, dev, scene, 0, 0, 64, 64, (void **)&vp) == S_OK && vp != NULL, "CreateViewport2");
        if (vp) {
            typedef HRESULT (WINAPI *fn_xf)(void *, T_D3DVEC4 *, T_D3DVEC *);
            typedef HRESULT (WINAPI *fn_ixf)(void *, T_D3DVEC *, T_D3DVEC4 *);
            typedef HRESULT (WINAPI *fn_gpl)(void *, float *, float *, float *, float *);
            typedef HRESULT (WINAPI *fn_pick)(void *, LONG, LONG, void **);
            /* ID3DRMViewport2: 20=Transform, 21=InverseTransform, 26=GetDevice, 27=GetPlane, 28=Pick, 38=GetDirect3DViewport */
            T_D3DVEC s3 = { 0.0f, 0.0f, 5.0f };
            T_D3DVEC4 d4 = { 0 };
            float lf = -1.0f, rt = -1.0f, bt = -1.0f, tp = -1.0f;
            XMM_BEGIN();
            HRESULT hr_xf_ro  = VCALL(vp, 20, fn_xf, (T_D3DVEC4 *)g_ro_page, &s3);
            HRESULT hr_xf_na  = VCALL(vp, 20, fn_xf, &d4, (T_D3DVEC *)g_na_page);
            HRESULT hr_xf_ok  = VCALL(vp, 20, fn_xf, &d4, &s3);
            HRESULT hr_ixf_ro = VCALL(vp, 21, fn_ixf, (T_D3DVEC *)g_ro_page, &d4);
            HRESULT hr_pl_ro  = VCALL(vp, 27, fn_gpl, &lf, &rt, &bt, (float *)g_ro_page);
            XMM_CHECK("d3drm viewport ro");
            CHECK(FAILED(hr_xf_ro), "VP::Transform ro dst");
            CHECK(FAILED(hr_xf_na), "VP::Transform na src");
            CHECK(hr_xf_ok == S_OK, "VP::Transform happy");
            CHECK(FAILED(hr_ixf_ro), "VP::InverseTransform ro dst");
            CHECK(FAILED(hr_pl_ro), "VP::GetPlane partial ro");
            CHECK(lf == -1.0f, "VP::GetPlane partial clobber");

            XMM_BEGIN();
            HRESULT hr_pl_ok  = VCALL(vp, 27, fn_gpl, &lf, &rt, &bt, &tp);
            HRESULT hr_gd_ro  = VCALL(vp, 26, fn_c1, (void **)g_ro_page);
            HRESULT hr_pk_ro  = VCALL(vp, 28, fn_pick, 10, 10, (void **)g_ro_page);
            HRESULT hr_d3_ro  = VCALL(vp, 38, fn_c1, (void **)g_ro_page);
            XMM_CHECK("d3drm viewport");
            CHECK(hr_pl_ok == S_OK, "VP::GetPlane happy");
            CHECK(FAILED(hr_gd_ro), "VP::GetDevice ro");
            CHECK(FAILED(hr_pk_ro), "VP::Pick ro");
            CHECK(FAILED(hr_d3_ro), "VP::GetDirect3DViewport ro");

            IUnknown *pa = NULL;
            CHECK(VCALL(vp, 28, fn_pick, 10, 10, (void **)&pa) == S_OK && pa != NULL, "VP::Pick happy");
            if (pa) {
                typedef HRESULT (WINAPI *fn_gpick)(void *, DWORD, void **, void **, void *);
                /* ID3DRMPickedArray: 3=GetSize, 4=GetPick */
                void *vis_s = (void *)(uintptr_t)0x1234;
                void *fa_s  = (void *)(uintptr_t)0x5678;
                CHECK(FAILED(VCALL(pa, 4, fn_gpick, 0, &vis_s, (void **)g_ro_page, NULL)), "PickedArray::GetPick partial ro fa");
                CHECK(vis_s == (void *)(uintptr_t)0x1234, "PickedArray::GetPick partial clobber vis (bad fa)");
                CHECK(FAILED(VCALL(pa, 4, fn_gpick, 0, &vis_s, &fa_s, (void *)g_ro_page)), "PickedArray::GetPick partial ro desc");
                CHECK(vis_s == (void *)(uintptr_t)0x1234 && fa_s == (void *)(uintptr_t)0x5678, "PickedArray::GetPick partial clobber (bad desc)");
                IUnknown_Release(pa);
            }

            IUnknown *d3dvp = NULL;
            CHECK(VCALL(vp, 38, fn_c1, (void **)&d3dvp) == S_OK && d3dvp != NULL, "VP::GetDirect3DViewport happy");
            if (d3dvp) {
                /* D3DViewportImpl: 5=SetViewport, 6=TransformVertices, 9=GetBackground, 11=GetBackgroundDepth */
                typedef HRESULT (WINAPI *fn_gbg)(void *, DWORD *, BOOL *);
                typedef HRESULT (WINAPI *fn_gbd)(void *, void **, BOOL *);
                DWORD bgm = 99; BOOL bgv = TRUE;
                CHECK(FAILED(VCALL(d3dvp, 9, fn_gbg, &bgm, (BOOL *)g_ro_page)), "D3DVP::GetBackground partial ro");
                CHECK(bgm == 99, "D3DVP::GetBackground partial clobber");
                CHECK(VCALL(d3dvp, 9, fn_gbg, &bgm, &bgv) == S_OK && bgm == 0 && !bgv, "D3DVP::GetBackground happy");
                CHECK(FAILED(VCALL(d3dvp, 11, fn_gbd, (void **)g_ro_page, &bgv)), "D3DVP::GetBackgroundDepth ro");
                IUnknown_Release(d3dvp);
            }
            IUnknown_Release(vp);
        }
    }

    /* Shadow, ProgressiveMesh, ClippedVisual */
    IUnknown *pm = NULL;
    CHECK(VCALL(rm3, 35, fn_c1, (void **)&pm) == S_OK && pm != NULL, "CreateProgressiveMesh");
    if (pm) {
        typedef HRESULT (WINAPI *fn_rng)(void *, DWORD *, DWORD *);
        DWORD mn = 77, mx = 77;
        /* ID3DRMProgressiveMesh: 19=GetFaceDetailRange, 21=GetDetail, 24=CreateMesh */
        CHECK(FAILED(VCALL(pm, 19, fn_rng, &mn, (DWORD *)g_ro_page)), "PM::GetFaceDetailRange partial ro");
        CHECK(mn == 77, "PM::GetFaceDetailRange partial clobber");
        CHECK(FAILED(VCALL(pm, 24, fn_c1, (void **)g_ro_page)), "PM::CreateMesh ro");
        IUnknown *pmesh = NULL;
        CHECK(VCALL(pm, 24, fn_c1, (void **)&pmesh) == S_OK && pmesh != NULL, "PM::CreateMesh happy");
        if (pmesh) IUnknown_Release(pmesh);

        IUnknown *cv = NULL;
        CHECK(VCALL(rm3, 38, fn_cclip, pm, (void **)&cv) == S_OK && cv != NULL, "CreateClippedVisual");
        if (cv) {
            typedef HRESULT (WINAPI *fn_addp)(void *, IUnknown *, T_D3DVEC *, T_D3DVEC *, DWORD, DWORD *);
            typedef HRESULT (WINAPI *fn_getp)(void *, DWORD, IUnknown *, T_D3DVEC *, T_D3DVEC *, DWORD);
            T_D3DVEC pt = { 1, 2, 3 }, nm = { 0, 1, 0 }, opt = { 0 }, onm = { 0 };
            DWORD pid = 0;
            /* ID3DRMClippedVisual: 12=AddPlane, 15=GetPlane, 16=SetPlane */
            CHECK(VCALL(cv, 12, fn_addp, NULL, &pt, &nm, 0, &pid) == S_OK && pid != 0, "CV::AddPlane");
            CHECK(FAILED(VCALL(cv, 15, fn_getp, pid, NULL, (T_D3DVEC *)g_ro_page, &onm, 0)), "CV::GetPlane ro");
            CHECK(FAILED(VCALL(cv, 16, fn_getp, pid, NULL, (T_D3DVEC *)g_na_page, &nm, 0)), "CV::SetPlane na");
            CHECK(VCALL(cv, 15, fn_getp, pid, NULL, &opt, &onm, 0) == S_OK && fabsf(opt.y - 2.0f) < 1e-4f, "CV::GetPlane happy");
            IUnknown_Release(cv);
        }

        typedef HRESULT (WINAPI *fn_clight)(void *, DWORD, DWORD, void **);
        IUnknown *lt = NULL, *sh = NULL;
        CHECK(VCALL(rm3, 11, fn_clight, 1, 0xFFFFFFFFu, (void **)&lt) == S_OK && lt != NULL, "CreateLight");
        CHECK(lt != NULL && VCALL(rm3, 19, fn_cshadow, pm, lt, 0, 0, 0, 0, 1, 0, (void **)&sh) == S_OK && sh != NULL, "CreateShadow");
        if (sh) {
            typedef HRESULT (WINAPI *fn_shpl)(void *, float *, float *, float *, float *, float *, float *);
            float v[6] = { -1, -1, -1, -1, -1, -1 };
            /* ID3DRMShadow2: 16=GetPlane */
            CHECK(FAILED(VCALL(sh, 16, fn_shpl, &v[0], &v[1], &v[2], &v[3], &v[4], (float *)g_ro_page)), "Shadow::GetPlane partial ro");
            CHECK(v[0] == -1.0f, "Shadow::GetPlane partial clobber");
            CHECK(VCALL(sh, 16, fn_shpl, &v[0], &v[1], &v[2], &v[3], &v[4], &v[5]) == S_OK && fabsf(v[4] - 1.0f) < 1e-4f, "Shadow::GetPlane happy");
            IUnknown_Release(sh);
        }
        if (lt) IUnknown_Release(lt);
        IUnknown_Release(pm);
    }

    if (dev) IUnknown_Release(dev);
    if (child) IUnknown_Release(child);
    if (scene) IUnknown_Release(scene);
    IUnknown_Release(rm3);
    check_ro_untouched("d3drm end");
}

/* ================================================================== 2. d2d1_effect */

static const GUID kIID_ID2D1Factory1       = { 0xbb12d362, 0xdaee, 0x4b9a, { 0xaa, 0x1d, 0x14, 0xba, 0x40, 0x1c, 0xfa, 0x1f } };
static const GUID kCLSID_D2D1GaussianBlur  = { 0x1feb6d69, 0x2fe6, 0x4ac9, { 0x8c, 0x58, 0x1d, 0x7f, 0x93, 0xe7, 0xa6, 0xa5 } };
static const GUID kIID_ID2D1Properties     = { 0x483473d7, 0xcd46, 0x4f9d, { 0x9d, 0x3a, 0x31, 0x12, 0xaa, 0x80, 0x15, 0x9d } };
static const GUID kBogusGuid               = { 0xdeadbeef, 0x1111, 0x2222, { 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa } };

static void test_d2d1_effect(void)
{
    HMODULE hd2d = LoadLibraryA("d2d1.dll");
    CHECK(hd2d != NULL, "LoadLibraryA(d2d1.dll) failed");
    if (!hd2d) return;

    typedef HRESULT (WINAPI *fn_cf)(DWORD, const GUID *, const void *, void **);
    fn_cf pCreateFactory = (fn_cf)GetProcAddress(hd2d, "D2D1CreateFactory");
    CHECK(pCreateFactory != NULL, "D2D1CreateFactory missing");
    if (!pCreateFactory) return;

    IUnknown *fac1 = NULL;
    HRESULT hr = pCreateFactory(0 /* SINGLE_THREADED */, &kIID_ID2D1Factory1, NULL, (void **)&fac1);
    CHECK(hr == S_OK && fac1 != NULL, "D2D1CreateFactory(ID2D1Factory1) hr=%#lx", (unsigned long)hr);
    if (!fac1) return;

    /* ID2D1Factory1:
     * 24 = UnregisterEffect(const GUID *)
     * 25 = GetRegisteredEffects(GUID *, UINT32, UINT32 *, UINT32 *)
     * 26 = GetEffectProperties(const GUID *, ID2D1Properties **) */
    typedef HRESULT (WINAPI *fn_unreg)(void *, const GUID *);
    typedef HRESULT (WINAPI *fn_getreg)(void *, GUID *, UINT32, UINT32 *, UINT32 *);
    typedef HRESULT (WINAPI *fn_getprops)(void *, const GUID *, void **);

    XMM_BEGIN();
    /* UnregisterEffect with bad GUID ptr */
    CHECK(FAILED(VCALL(fac1, 24, fn_unreg, (const GUID *)g_na_page)), "UnregisterEffect na guid");
    CHECK(FAILED(VCALL(fac1, 24, fn_unreg, &kBogusGuid)), "UnregisterEffect unknown");

    /* GetRegisteredEffects bad out ptrs + happy path */
    UINT32 ret_n = 999, reg_n = 999;
    CHECK(FAILED(VCALL(fac1, 25, fn_getreg, NULL, 0, (UINT32 *)g_ro_page, &reg_n)), "GetRegisteredEffects ro returned");
    CHECK(FAILED(VCALL(fac1, 25, fn_getreg, NULL, 0, &ret_n, (UINT32 *)g_ro_page)), "GetRegisteredEffects ro registered");
    CHECK(ret_n == 999 && reg_n == 999, "GetRegisteredEffects partial clobber");
    CHECK(FAILED(VCALL(fac1, 25, fn_getreg, (GUID *)g_ro_page, 2, &ret_n, &reg_n)), "GetRegisteredEffects ro array");
    CHECK(VCALL(fac1, 25, fn_getreg, NULL, 0, &ret_n, &reg_n) == S_OK && reg_n > 0 && ret_n == 0,
          "GetRegisteredEffects count happy (reg=%u)", reg_n);

    /* GetEffectProperties bad out/clsid + happy path + PropsT::GetValue / GetSubProperties */
    CHECK(FAILED(VCALL(fac1, 26, fn_getprops, &kCLSID_D2D1GaussianBlur, (void **)g_ro_page)), "GetEffectProperties ro");
    CHECK(FAILED(VCALL(fac1, 26, fn_getprops, &kCLSID_D2D1GaussianBlur, (void **)g_na_page)), "GetEffectProperties na");
    CHECK(FAILED(VCALL(fac1, 26, fn_getprops, (const GUID *)g_na_page, (void **)&ret_n)), "GetEffectProperties na clsid");

    IUnknown *props = NULL;
    CHECK(VCALL(fac1, 26, fn_getprops, &kCLSID_D2D1GaussianBlur, (void **)&props) == S_OK && props != NULL, "GetEffectProperties happy");
    XMM_CHECK("d2d1_effect factory");
    if (props) {
        /* ID2D1Properties: 11=GetValue(idx, type, BYTE*, n), 13=GetSubProperties(idx, ID2D1Properties**) */
        typedef HRESULT (WINAPI *fn_getval)(void *, UINT32, UINT32, BYTE *, UINT32);
        typedef HRESULT (WINAPI *fn_getsub)(void *, UINT32, void **);
        ULONG prc = com_refcount(props);
        CHECK(IUnknown_QueryInterface(props, &kIID_ID2D1Properties, (void **)g_ro_page) == E_POINTER, "Props::QI ro");
        CHECK(com_refcount(props) == prc, "Props::QI leaked ref on ro");
        CHECK(FAILED(VCALL(props, 11, fn_getval, 0, 0, (BYTE *)g_ro_page, 4)), "Props::GetValue ro");
        CHECK(FAILED(VCALL(props, 13, fn_getsub, 0, (void **)g_ro_page)), "Props::GetSubProperties ro");
        IUnknown *sub = NULL;
        CHECK(VCALL(props, 13, fn_getsub, 0, (void **)&sub) == S_OK && sub != NULL, "Props::GetSubProperties happy");
        if (sub) IUnknown_Release(sub);
        IUnknown_Release(props);
    }

    IUnknown_Release(fac1);
    check_ro_untouched("d2d1_effect end");
}

/* ================================================================== 3. shell32_ui */

static const GUID kIID_IImageList          = { 0x46eb5926, 0x582e, 0x4017, { 0x9f, 0xdf, 0xe8, 0x99, 0x8d, 0xaa, 0x09, 0x50 } };
static const GUID kIID_IImageList2         = { 0x192b9d83, 0x50fc, 0x457b, { 0x90, 0xa0, 0x2b, 0x82, 0xa8, 0xb5, 0xda, 0xe1 } };
static const GUID kIID_IExtractIconW       = { 0x000214fa, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kIID_IExtractIconA       = { 0x000214eb, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kIID_IShellView          = { 0x000214e3, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kIID_IFolderView2        = { 0x1af3a467, 0x214f, 0x4298, { 0x90, 0x8e, 0x06, 0xb0, 0x3e, 0x0b, 0x39, 0xf9 } };
static const GUID kIID_IShellFolderView    = { 0x37a378c0, 0xf82d, 0x11ce, { 0xae, 0x65, 0x08, 0x00, 0x2b, 0x2e, 0x12, 0x62 } };
static const GUID kIID_IPersistFolder      = { 0x000214ea, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kIID_IPersistHistory     = { 0x91a565c1, 0xe38f, 0x11d0, { 0x94, 0xbf, 0x00, 0xa0, 0xc9, 0x05, 0x5c, 0xbf } };
static const GUID kIID_IThumbnailAdorner   = { 0x4b08e357, 0x168b, 0x4566, { 0x80, 0x74, 0x6f, 0x62, 0x05, 0x64, 0x44, 0xc3 } };

typedef struct { UINT cbSize; IUnknown *pshf; void *psvOuter; void *psfvcb; } T_SFV_CREATE;
typedef struct { DWORD cbSize; int cAlloc; int cUsed; int cStandby; } T_IMAGELISTSTATS;
typedef struct { WORD cLength; WORD nVersion; DWORD flags; WORD fMenuEnumFilter; } T_CABINETSTATE;

static void test_shell32_ui(void)
{
    HMODULE sh = LoadLibraryA("shell32.dll");
    CHECK(sh != NULL, "LoadLibraryA(shell32.dll) failed");
    if (!sh) return;

    typedef HRESULT (WINAPI *fn_shgetil)(int, const GUID *, void **);
    typedef HRESULT (WINAPI *fn_shceiw)(const WCHAR *, DWORD, const GUID *, void **);
    typedef HRESULT (WINAPI *fn_shdefw)(const WCHAR *, int, UINT, HANDLE *, HANDLE *, UINT);
    typedef HRESULT (WINAPI *fn_shcsfv)(const T_SFV_CREATE *, void **);
    typedef HRESULT (WINAPI *fn_shgdf)(void **);
    typedef HRESULT (WINAPI *fn_shassoc)(const WCHAR *, int, void **);
    typedef BOOL    (WINAPI *fn_readcab)(T_CABINETSTATE *, int);
    typedef BOOL    (WINAPI *fn_writecab)(const T_CABINETSTATE *);
    typedef void    (WINAPI *fn_shgets)(DWORD *, DWORD);
    typedef HRESULT (WINAPI *fn_shgetta)(void *, DWORD, void **);
    typedef HRESULT (WINAPI *fn_shdefei)(const GUID *, void **);
    typedef BOOL    (WINAPI *fn_shgetils)(void **, void **);

    fn_shgetil pSHGetImageList = (fn_shgetil)GetProcAddress(sh, "SHGetImageList");
    fn_shceiw  pSHCreateFileExtractIconW = (fn_shceiw)GetProcAddress(sh, "SHCreateFileExtractIconW");
    fn_shdefw  pSHDefExtractIconW = (fn_shdefw)GetProcAddress(sh, "SHDefExtractIconW");
    fn_shcsfv  pSHCreateShellFolderView = (fn_shcsfv)GetProcAddress(sh, "SHCreateShellFolderView");
    fn_shgdf   pSHGetDesktopFolder = (fn_shgdf)GetProcAddress(sh, "SHGetDesktopFolder");
    fn_shassoc pSHAssocEnumHandlers = (fn_shassoc)GetProcAddress(sh, "SHAssocEnumHandlers");
    fn_readcab pReadCabinetState = (fn_readcab)GetProcAddress(sh, "ReadCabinetState");
    fn_writecab pWriteCabinetState = (fn_writecab)GetProcAddress(sh, "WriteCabinetState");
    fn_shgets  pSHGetSettings = (fn_shgets)GetProcAddress(sh, "SHGetSettings");
    fn_shgetta pGetThumbAdorner = (fn_shgetta)GetProcAddress(sh, "SHELL32_GetThumbnailAdornerFromFactory");
    fn_shdefei pSHCreateDefaultExtractIcon = (fn_shdefei)GetProcAddress(sh, "SHCreateDefaultExtractIcon");
    fn_shgetils pShell_GetImageLists = (fn_shgetils)GetProcAddress(sh, "Shell_GetImageLists");

    CHECK(pSHGetImageList && pSHCreateFileExtractIconW && pSHDefExtractIconW && pSHCreateShellFolderView &&
          pSHGetDesktopFolder && pSHAssocEnumHandlers && pReadCabinetState && pSHGetSettings && pShell_GetImageLists,
          "shell32_ui exports missing");

    /* 1. SHGetImageList + IImageList / IImageList2 */
    CHECK(pSHGetImageList(0, &kIID_IImageList2, (void **)g_ro_page) == E_POINTER, "SHGetImageList ro");
    void *il_dummy = (void *)(uintptr_t)0x1;
    CHECK(pSHGetImageList(0, (const GUID *)g_na_page, &il_dummy) == E_INVALIDARG && il_dummy == NULL, "SHGetImageList na iid");
    IUnknown *il = NULL;
    CHECK(pSHGetImageList(0, &kIID_IImageList2, (void **)&il) == S_OK && il != NULL, "SHGetImageList happy");
    if (il) {
        typedef HRESULT (WINAPI *fn_gi)(void *, int, UINT, HANDLE *);
        typedef HRESULT (WINAPI *fn_clone)(void *, const GUID *, void **);
        typedef HRESULT (WINAPI *fn_grect)(void *, int, RECT *);
        typedef HRESULT (WINAPI *fn_gsz)(void *, int *, int *);
        typedef HRESULT (WINAPI *fn_gcnt)(void *, int *);
        typedef HRESULT (WINAPI *fn_sbk)(void *, DWORD, DWORD *);
        typedef HRESULT (WINAPI *fn_gbk)(void *, DWORD *);
        typedef HRESULT (WINAPI *fn_gfl)(void *, int, DWORD *);
        typedef HRESULT (WINAPI *fn_gstats)(void *, T_IMAGELISTSTATS *);
        /* IImageList2: 10=GetIcon, 14=Clone, 15=GetImageRect, 16=GetIconSize, 18=GetImageCount, 20=SetBkColor, 21=GetBkColor, 30=GetItemFlags, 31=GetOverlayImage, 40=GetStatistics */
        int cx = -1, cy = -1, cnt = -1;
        DWORD clr = 0;
        RECT rc = { 0 };
        T_IMAGELISTSTATS st = { sizeof(st), 0, 0, 0 };
        XMM_BEGIN();
        CHECK(VCALL(il, 10, fn_gi, 0, 0, (HANDLE *)g_ro_page) == E_POINTER, "IL::GetIcon ro");
        CHECK(VCALL(il, 14, fn_clone, &kIID_IImageList, (void **)g_ro_page) == E_POINTER, "IL::Clone ro");
        CHECK(FAILED(VCALL(il, 14, fn_clone, (const GUID *)g_na_page, (void **)&rc)), "IL::Clone na iid");
        CHECK(VCALL(il, 15, fn_grect, 0, (RECT *)g_ro_page) == E_POINTER, "IL::GetImageRect ro");
        CHECK(FAILED(VCALL(il, 16, fn_gsz, &cx, (int *)g_ro_page)) && cx == -1, "IL::GetIconSize partial ro");
        CHECK(VCALL(il, 16, fn_gsz, &cx, &cy) == S_OK && cx > 0 && cy > 0, "IL::GetIconSize happy");
        CHECK(VCALL(il, 18, fn_gcnt, (int *)g_ro_page) == E_POINTER, "IL::GetImageCount ro");
        CHECK(VCALL(il, 18, fn_gcnt, &cnt) == S_OK && cnt >= 0, "IL::GetImageCount happy");
        CHECK(VCALL(il, 20, fn_sbk, 0x00FF0000u, (DWORD *)g_ro_page) == E_POINTER, "IL::SetBkColor ro");
        CHECK(VCALL(il, 21, fn_gbk, (DWORD *)g_ro_page) == E_POINTER, "IL::GetBkColor ro");
        CHECK(VCALL(il, 21, fn_gbk, &clr) == S_OK, "IL::GetBkColor happy");
        CHECK(VCALL(il, 30, fn_gfl, 0, (DWORD *)g_ro_page) == E_POINTER, "IL::GetItemFlags ro");
        CHECK(VCALL(il, 40, fn_gstats, (T_IMAGELISTSTATS *)g_ro_page) == E_POINTER ||
              VCALL(il, 40, fn_gstats, (T_IMAGELISTSTATS *)g_ro_page) == E_INVALIDARG, "IL::GetStatistics ro");
        CHECK(VCALL(il, 40, fn_gstats, (T_IMAGELISTSTATS *)g_na_page) == E_INVALIDARG, "IL::GetStatistics na");
        CHECK(VCALL(il, 40, fn_gstats, &st) == S_OK && st.cUsed == cnt, "IL::GetStatistics happy");
        XMM_CHECK("shell32_ui IImageList2");
        IUnknown_Release(il);
    }

    /* 2. SHCreateFileExtractIconW / IExtractIconW & IExtractIconA + SHDefExtractIconW */
    CHECK(pSHCreateFileExtractIconW(L"shell32.dll", 0, &kIID_IExtractIconW, (void **)g_ro_page) == E_POINTER, "SHCreateFileExtractIconW ro");
    if (pSHCreateDefaultExtractIcon) {
        CHECK(pSHCreateDefaultExtractIcon(&kIID_IExtractIconW, (void **)g_ro_page) == E_POINTER, "SHCreateDefaultExtractIcon ro");
    }
    IUnknown *eiw = NULL, *eia = NULL;
    CHECK(pSHCreateFileExtractIconW(L"shell32.dll", 0, &kIID_IExtractIconW, (void **)&eiw) == S_OK && eiw != NULL, "SHCreateFileExtractIconW happy");
    if (eiw) {
        typedef HRESULT (WINAPI *fn_gilw)(void *, UINT, WCHAR *, UINT, int *, UINT *);
        typedef HRESULT (WINAPI *fn_gila)(void *, UINT, char *, UINT, int *, UINT *);
        typedef HRESULT (WINAPI *fn_extw)(void *, const WCHAR *, UINT, HANDLE *, HANDLE *, UINT);
        ULONG rc0 = com_refcount(eiw);
        CHECK(IUnknown_QueryInterface(eiw, &kIID_IExtractIconA, (void **)g_ro_page) == E_POINTER, "ExtractIcon::QI A ro");
        CHECK(com_refcount(eiw) == rc0, "ExtractIcon::QI A leaked ref");
        CHECK(IUnknown_QueryInterface(eiw, &kIID_IExtractIconA, (void **)&eia) == S_OK && eia != NULL, "ExtractIcon::QI A happy");

        WCHAR wbuf[64] = { 0x5555 };
        int idx = -1; UINT fl = 99;
        CHECK(VCALL(eiw, 3, fn_gilw, 0, (WCHAR *)g_ro_page, 64, &idx, &fl) == E_INVALIDARG, "ExtractIconW::GetIconLocation ro buf");
        CHECK(VCALL(eiw, 3, fn_gilw, 0, wbuf, 64, (int *)g_ro_page, &fl) == E_POINTER, "ExtractIconW::GetIconLocation ro idx");
        CHECK(wbuf[0] == 0x5555, "ExtractIconW::GetIconLocation clobbered buf on bad idx");
        CHECK(VCALL(eiw, 3, fn_gilw, 0, wbuf, 64, &idx, &fl) == S_OK && wbuf[0] == L's', "ExtractIconW::GetIconLocation happy");
        CHECK(FAILED(VCALL(eiw, 4, fn_extw, L"shell32.dll", 0, (HANDLE *)g_ro_page, NULL, 0)), "ExtractIconW::Extract ro");
        HANDLE hL_s = (HANDLE)(uintptr_t)0x1234;
        CHECK(FAILED(VCALL(eiw, 4, fn_extw, L"shell32.dll", 0, &hL_s, (HANDLE *)g_ro_page, 0)), "ExtractIconW::Extract partial ro small");
        CHECK(hL_s == (HANDLE)(uintptr_t)0x1234, "ExtractIconW::Extract partial clobber large");

        if (eia) {
            char abuf[64];
            memset(abuf, 0x55, sizeof(abuf));
            CHECK(VCALL(eia, 3, fn_gila, 0, abuf, 64, (int *)g_ro_page, &fl) == E_POINTER, "ExtractIconA::GetIconLocation ro idx");
            CHECK(VCALL(eia, 3, fn_gila, 0, abuf, 64, &idx, &fl) == S_OK &&
                  memchr(abuf, '\0', sizeof(abuf)) != NULL && strcmp(abuf, "shell32.dll") == 0,
                  "ExtractIconA::GetIconLocation happy full string");
            IUnknown_Release(eia);
        }
        IUnknown_Release(eiw);
    }
    CHECK(FAILED(pSHDefExtractIconW(L"shell32.dll", 0, 0, (HANDLE *)g_ro_page, NULL, 0)), "SHDefExtractIconW ro");
    {
        HANDLE hL_s = (HANDLE)(uintptr_t)0x5678;
        CHECK(FAILED(pSHDefExtractIconW(L"shell32.dll", 0, 0, &hL_s, (HANDLE *)g_ro_page, 0)), "SHDefExtractIconW partial ro small");
        CHECK(hL_s == (HANDLE)(uintptr_t)0x5678, "SHDefExtractIconW partial clobber large");
    }

    /* 3. SHCreateShellFolderView + IShellView / IFolderView2 / IShellFolderView / IPersistFolder / ViewPersistHistory */
    IUnknown *desk = NULL, *sv = NULL;
    CHECK(pSHGetDesktopFolder((void **)&desk) == S_OK && desk != NULL, "SHGetDesktopFolder");
    if (desk) {
        T_SFV_CREATE sfvc = { sizeof(sfvc), desk, NULL, NULL };
        CHECK(pSHCreateShellFolderView(&sfvc, (void **)g_ro_page) == E_POINTER, "SHCreateShellFolderView ro");
        CHECK(pSHCreateShellFolderView((const T_SFV_CREATE *)g_na_page, (void **)&sv) == E_INVALIDARG, "SHCreateShellFolderView na");
        CHECK(pSHCreateShellFolderView(&sfvc, (void **)&sv) == S_OK && sv != NULL, "SHCreateShellFolderView happy");
        if (sv) {
            ULONG sv_rc = com_refcount(sv);
            XMM_BEGIN();
            CHECK(IUnknown_QueryInterface(sv, &kIID_IFolderView2, (void **)g_ro_page) == E_POINTER, "SFV::QI ro");
            CHECK(com_refcount(sv) == sv_rc, "SFV::QI leaked ref on ro");

            /* IShellView: 3=GetWindow, 11=GetCurrentInfo, 15=GetItemObject */
            typedef HRESULT (WINAPI *fn_gw)(void *, HWND *);
            typedef HRESULT (WINAPI *fn_gci)(void *, void *);
            typedef HRESULT (WINAPI *fn_gio)(void *, UINT, const GUID *, void **);
            DWORD fs_buf[2] = { 0, 0 };
            CHECK(VCALL(sv, 3, fn_gw, (HWND *)g_ro_page) == E_POINTER, "SV::GetWindow ro");
            CHECK(VCALL(sv, 11, fn_gci, (void *)g_ro_page) == E_POINTER, "SV::GetCurrentInfo ro");
            CHECK(VCALL(sv, 11, fn_gci, fs_buf) == S_OK, "SV::GetCurrentInfo happy");
            CHECK(VCALL(sv, 15, fn_gio, 0, &kIID_IPersistHistory, (void **)g_ro_page) == E_POINTER, "SV::GetItemObject(PersistHistory) ro");
            IUnknown *ph = NULL;
            CHECK(VCALL(sv, 15, fn_gio, 0, &kIID_IPersistHistory, (void **)&ph) == S_OK && ph != NULL, "SV::GetItemObject(PersistHistory) happy");
            if (ph) {
                typedef HRESULT (WINAPI *fn_gpc)(void *, DWORD *);
                CHECK(IUnknown_QueryInterface(ph, &kIID_IPersistHistory, (void **)g_ro_page) == E_POINTER, "PH::QI ro");
                CHECK(VCALL(ph, 7, fn_gpc, (DWORD *)g_ro_page) == E_POINTER, "PH::GetPositionCookie ro");
                DWORD ck = 123;
                CHECK(VCALL(ph, 7, fn_gpc, &ck) == S_OK && ck == 0, "PH::GetPositionCookie happy");
                IUnknown_Release(ph);
            }

            /* IPersistFolder::GetClassID (slot 3) */
            IUnknown *pf = NULL;
            CHECK(IUnknown_QueryInterface(sv, &kIID_IPersistFolder, (void **)&pf) == S_OK && pf != NULL, "QI IPersistFolder");
            if (pf) {
                typedef HRESULT (WINAPI *fn_gclsid)(void *, GUID *);
                GUID g = { 0 };
                CHECK(VCALL(pf, 3, fn_gclsid, (GUID *)g_ro_page) == E_POINTER, "PF::GetClassID ro");
                CHECK(VCALL(pf, 3, fn_gclsid, &g) == S_OK && g.Data1 != 0, "PF::GetClassID happy");
                IUnknown_Release(pf);
            }

            /* IFolderView2: 3=GetCurrentViewMode, 5=GetFolder, 7=ItemCount, 12=GetSpacing, 13=GetDefaultSpacing, 25=GetCurrentFolderFlags, 26=GetSortColumnCount, 36=GetViewModeAndIconSize, 38=GetGroupSubsetCount */
            IUnknown *fv2 = NULL;
            CHECK(IUnknown_QueryInterface(sv, &kIID_IFolderView2, (void **)&fv2) == S_OK && fv2 != NULL, "QI IFolderView2");
            if (fv2) {
                typedef HRESULT (WINAPI *fn_gu)(void *, UINT *);
                typedef HRESULT (WINAPI *fn_gi2)(void *, int *, int *);
                typedef HRESULT (WINAPI *fn_gpt)(void *, POINT *);
                typedef HRESULT (WINAPI *fn_gcnt)(void *, UINT, int *);
                int vm = -1, isz = -1, icnt = -1;
                POINT pt = { 0, 0 };
                CHECK(VCALL(fv2, 3, fn_gu, (UINT *)g_ro_page) == E_POINTER, "FV2::GetCurrentViewMode ro");
                CHECK(VCALL(fv2, 7, fn_gcnt, 0, (int *)g_ro_page) == E_POINTER, "FV2::ItemCount ro");
                CHECK(VCALL(fv2, 7, fn_gcnt, 0, &icnt) == S_OK && icnt == 0, "FV2::ItemCount happy");
                CHECK(VCALL(fv2, 12, fn_gpt, (POINT *)g_ro_page) == E_POINTER, "FV2::GetSpacing ro");
                CHECK(VCALL(fv2, 12, fn_gpt, &pt) == S_OK && pt.x == 75 && pt.y == 75, "FV2::GetSpacing happy");
                CHECK(VCALL(fv2, 13, fn_gpt, (POINT *)g_ro_page) == E_POINTER, "FV2::GetDefaultSpacing ro");
                CHECK(VCALL(fv2, 36, fn_gi2, &vm, (int *)g_ro_page) == E_POINTER && vm == -1, "FV2::GetViewModeAndIconSize partial ro");
                CHECK(VCALL(fv2, 36, fn_gi2, &vm, &isz) == S_OK && isz == 48, "FV2::GetViewModeAndIconSize happy");
                IUnknown_Release(fv2);
            }

            /* IShellFolderView: 4=GetArrangeParam, 11=GetObjectCount, 16=GetSelectedCount, 19=GetDragPoint */
            IUnknown *sfv = NULL;
            CHECK(IUnknown_QueryInterface(sv, &kIID_IShellFolderView, (void **)&sfv) == S_OK && sfv != NULL, "QI IShellFolderView");
            if (sfv) {
                typedef HRESULT (WINAPI *fn_glp)(void *, LPARAM *);
                typedef HRESULT (WINAPI *fn_gu)(void *, UINT *);
                typedef HRESULT (WINAPI *fn_gpt)(void *, POINT *);
                LPARAM lp = 0; UINT cnt = 99;
                CHECK(VCALL(sfv, 4, fn_glp, (LPARAM *)g_ro_page) == E_POINTER, "SFV::GetArrangeParam ro");
                CHECK(VCALL(sfv, 4, fn_glp, &lp) == S_OK, "SFV::GetArrangeParam happy");
                CHECK(VCALL(sfv, 11, fn_gu, (UINT *)g_ro_page) == E_POINTER, "SFV::GetObjectCount ro");
                CHECK(VCALL(sfv, 11, fn_gu, &cnt) == S_OK && cnt == 0, "SFV::GetObjectCount happy");
                CHECK(VCALL(sfv, 16, fn_gu, (UINT *)g_ro_page) == E_POINTER, "SFV::GetSelectedCount ro");
                CHECK(VCALL(sfv, 19, fn_gpt, (POINT *)g_ro_page) == E_POINTER, "SFV::GetDragPoint ro");
                IUnknown_Release(sfv);
            }
            XMM_CHECK("shell32_ui ShellFolderViewImpl");
            IUnknown_Release(sv);
        }
        IUnknown_Release(desk);
    }

    /* 4. SHAssocEnumHandlers + IEnumAssocHandlers::Next */
    CHECK(pSHAssocEnumHandlers(L".txt", 0, (void **)g_ro_page) == E_POINTER, "SHAssocEnumHandlers ro");
    IUnknown *en = NULL;
    CHECK(pSHAssocEnumHandlers(L".txt", 0, (void **)&en) == S_OK && en != NULL, "SHAssocEnumHandlers happy");
    if (en) {
        typedef HRESULT (WINAPI *fn_next)(void *, ULONG, void **, ULONG *);
        void *arr[2] = { NULL, NULL };
        ULONG got = 99;
        CHECK(VCALL(en, 3, fn_next, 1, (void **)g_ro_page, &got) == E_POINTER, "EnumAssoc::Next ro rgelt");
        CHECK(VCALL(en, 3, fn_next, 1, arr, (ULONG *)g_ro_page) == E_POINTER, "EnumAssoc::Next ro fetched");
        HRESULT nhr = VCALL(en, 3, fn_next, 1, arr, &got);
        CHECK(nhr == S_OK || nhr == S_FALSE, "EnumAssoc::Next happy hr=%#lx", (unsigned long)nhr);
        if (got > 0 && arr[0]) {
            /* IAssocHandler::CreateInvoker (slot 9) */
            typedef HRESULT (WINAPI *fn_cinv)(void *, IUnknown *, void **);
            CHECK(VCALL(arr[0], 9, fn_cinv, NULL, (void **)g_ro_page) == E_POINTER, "AssocHandler::CreateInvoker ro");
            IUnknown *inv = NULL;
            CHECK(VCALL(arr[0], 9, fn_cinv, NULL, (void **)&inv) == S_OK && inv != NULL, "AssocHandler::CreateInvoker happy");
            if (inv) IUnknown_Release(inv);
            IUnknown_Release((IUnknown *)arr[0]);
        }
        IUnknown_Release(en);
    }

    /* 5. ThumbnailAdorner, Read/WriteCabinetState, SHGetSettings, Shell_GetImageLists */
    if (pGetThumbAdorner) {
        CHECK(pGetThumbAdorner(NULL, 0, (void **)g_ro_page) == E_POINTER, "GetThumbnailAdorner ro");
        IUnknown *ad = NULL;
        CHECK(pGetThumbAdorner(NULL, 0, (void **)&ad) == S_OK && ad != NULL, "GetThumbnailAdorner happy");
        if (ad) {
            typedef HRESULT (WINAPI *fn_cb)(void *, RECT *, RECT *);
            RECT inr = { 1, 2, 30, 40 }, outr = { 0 };
            CHECK(VCALL(ad, 3, fn_cb, &inr, (RECT *)g_ro_page) == E_POINTER, "ThumbAdorner::ComputeBounds ro");
            CHECK(VCALL(ad, 3, fn_cb, (RECT *)g_na_page, &outr) == E_INVALIDARG, "ThumbAdorner::ComputeBounds na");
            CHECK(VCALL(ad, 3, fn_cb, &inr, &outr) == S_OK && outr.right == 30 && outr.bottom == 40, "ThumbAdorner::ComputeBounds happy");
            IUnknown_Release(ad);
        }
    }
    T_CABINETSTATE cab = { 0 };
    CHECK(!pReadCabinetState((T_CABINETSTATE *)g_ro_page, sizeof(cab)), "ReadCabinetState ro");
    CHECK(pReadCabinetState(&cab, sizeof(cab)) && cab.cLength == sizeof(cab), "ReadCabinetState happy");
    if (pWriteCabinetState) CHECK(!pWriteCabinetState((const T_CABINETSTATE *)g_na_page), "WriteCabinetState na");
    pSHGetSettings((DWORD *)g_ro_page, 0x2002u);
    DWORD sfs = 0;
    pSHGetSettings(&sfs, 0x2002u);
    CHECK((sfs & (1u << 1)) != 0 || (sfs & (1u << 11)) != 0, "SHGetSettings happy");
    void *il_l = NULL, *il_s = NULL;
    CHECK(!pShell_GetImageLists((void **)g_ro_page, &il_s), "Shell_GetImageLists ro");
    CHECK(pShell_GetImageLists(&il_l, &il_s) && il_l && il_s, "Shell_GetImageLists happy");

    /* 5b. ExtractAssociatedIconExA & SHGetNewLinkInfoA full NUL-terminated ANSI output */
    {
        typedef HICON (WINAPI *fn_eaeia)(HINSTANCE, char *, WORD *, WORD *);
        typedef BOOL  (WINAPI *fn_gnlia)(const char *, const char *, char *, BOOL *, UINT);
        fn_eaeia pExtractAssocExA = (fn_eaeia)GetProcAddress(sh, "ExtractAssociatedIconExA");
        fn_gnlia pSHGetNewLinkInfoA = (fn_gnlia)GetProcAddress(sh, "SHGetNewLinkInfoA");
        CHECK(pExtractAssocExA != NULL && pSHGetNewLinkInfoA != NULL, "ExtractAssociatedIconExA / SHGetNewLinkInfoA missing");
        if (pExtractAssocExA) {
            char ipath[260];
            memset(ipath, 0x55, sizeof(ipath));
            strcpy(ipath, "nonexistent_h87_com20.xyz");
            WORD iidx = 0;
            HICON hi = pExtractAssocExA(NULL, ipath, &iidx, NULL);
            CHECK(hi != NULL, "ExtractAssociatedIconExA happy");
            if (hi) {
                CHECK(memchr(ipath, '\0', sizeof(ipath)) != NULL && strlen(ipath) > 10 && strstr(ipath, "imageres.dll") != NULL,
                      "ExtractAssociatedIconExA full ANSI string (got '%s')", ipath);
                DestroyIcon(hi);
            }
        }
        if (pSHGetNewLinkInfoA) {
            char self_path[260] = { 0 };
            char link_out[260];
            memset(link_out, 0x55, sizeof(link_out));
            BOOL mc = TRUE;
            DWORD n = GetModuleFileNameA(NULL, self_path, sizeof(self_path));
            CHECK(n > 0 && pSHGetNewLinkInfoA(self_path, "C:\\Windows", link_out, &mc, 0x4 /* SHGNLI_NOUNIQUE */),
                  "SHGetNewLinkInfoA happy");
            CHECK(memchr(link_out, '\0', sizeof(link_out)) != NULL &&
                  strlen(link_out) > 10 && strstr(link_out, ".lnk") != NULL,
                  "SHGetNewLinkInfoA full ANSI string");
        }
    }

    check_ro_untouched("shell32_ui end");
}

int main(void)
{
    g_ro_page = (uint8_t *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    g_na_page = (uint8_t *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    if (!g_ro_page || !g_na_page) {
        fprintf(stderr, "VirtualAlloc failed\n");
        return 1;
    }
    memset(g_ro_page, 0xA5, 4096);
    memcpy(g_ro_ref, g_ro_page, 4096);
    DWORD old_prot = 0;
    if (!VirtualProtect(g_ro_page, 4096, PAGE_READONLY, &old_prot)) {
        fprintf(stderr, "VirtualProtect failed\n");
        return 1;
    }

    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    test_d3drm();
    test_d2d1_effect();
    test_shell32_ui();

    CoUninitialize();
    VirtualFree(g_ro_page, 0, MEM_RELEASE);
    VirtualFree(g_na_page, 0, MEM_RELEASE);

    if (g_fail) {
        fprintf(stderr, "TEST_H87_P3_COM20_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H87_P3_COM20_1440 OK\n");
    return 0;
}
