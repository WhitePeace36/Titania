/* d3drm.dll: all 20 D3DRM math exports + Direct3DRMCreate / DllGetClassObject / DllCanUnloadNow / COM scene graph */
#define COBJMACROS
#include <windows.h>
#include <d3drm.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { printf("FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); fails++; } \
} while (0)
#undef NEAR
#define NEAR(a, b, eps) (fabsf((float)(a) - (float)(b)) <= (eps))

static const GUID kCLSID_CDirect3DRM = { 0x4516ec41, 0x8f20, 0x11d0, { 0x9b, 0x6d, 0x00, 0x00, 0xc0, 0x78, 0x1b, 0xc3 } };
static const GUID kIID_IDirect3DRM   = { 0x2bc49361, 0x8327, 0x11cf, { 0xac, 0x4a, 0x00, 0x00, 0xc0, 0x38, 0x25, 0xa1 } };
static const GUID kIID_IDirect3DRM2  = { 0x4516ecc8, 0x8f20, 0x11d0, { 0x9b, 0x6d, 0x00, 0x00, 0xc0, 0x78, 0x1b, 0xc3 } };
static const GUID kIID_IDirect3DRM3  = { 0x4516ec83, 0x8f20, 0x11d0, { 0x9b, 0x6d, 0x00, 0x00, 0xc0, 0x78, 0x1b, 0xc3 } };
static const GUID kIID_IDirect3DRMFrame  = { 0xeb16cb03, 0xd271, 0x11ce, { 0xac, 0x48, 0x00, 0x00, 0xc0, 0x38, 0x25, 0xa1 } };
static const GUID kIID_IDirect3DRMFrame3 = { 0xff6b7f70, 0xa40e, 0x11d1, { 0x91, 0xf9, 0x00, 0x00, 0xf8, 0x75, 0x8e, 0x66 } };
static const GUID kCLSID_CDirect3DRMFrame = { 0x4fa35690, 0x623f, 0x11cf, { 0xac, 0x4a, 0x00, 0x00, 0xc0, 0x38, 0x25, 0xa1 } };
static const GUID kCLSID_CDirect3DRMLight = { 0x4fa35694, 0x623f, 0x11cf, { 0xac, 0x4a, 0x00, 0x00, 0xc0, 0x38, 0x25, 0xa1 } };
static const GUID kIID_IDirect3DRMLight   = { 0xeb16cb08, 0xd271, 0x11ce, { 0xac, 0x48, 0x00, 0x00, 0xc0, 0x38, 0x25, 0xa1 } };

typedef D3DVALUE (WINAPI *fn_get_c)(D3DCOLOR);
typedef D3DCOLOR (WINAPI *fn_rgb)(D3DVALUE, D3DVALUE, D3DVALUE);
typedef D3DCOLOR (WINAPI *fn_rgba)(D3DVALUE, D3DVALUE, D3DVALUE, D3DVALUE);
typedef void (WINAPI *fn_mat_from_q)(D3DRMMATRIX4D, D3DRMQUATERNION *);
typedef D3DRMQUATERNION *(WINAPI *fn_q_rot)(D3DRMQUATERNION *, D3DVECTOR *, D3DVALUE);
typedef D3DRMQUATERNION *(WINAPI *fn_q_mul)(D3DRMQUATERNION *, D3DRMQUATERNION *, D3DRMQUATERNION *);
typedef D3DRMQUATERNION *(WINAPI *fn_q_slerp)(D3DRMQUATERNION *, D3DRMQUATERNION *, D3DRMQUATERNION *, D3DVALUE);
typedef D3DVECTOR *(WINAPI *fn_v_bin)(D3DVECTOR *, D3DVECTOR *, D3DVECTOR *);
typedef D3DVALUE (WINAPI *fn_v_dot)(D3DVECTOR *, D3DVECTOR *);
typedef D3DVALUE (WINAPI *fn_v_mod)(D3DVECTOR *);
typedef D3DVECTOR *(WINAPI *fn_v_un)(D3DVECTOR *);
typedef D3DVECTOR *(WINAPI *fn_v_rot)(D3DVECTOR *, D3DVECTOR *, D3DVECTOR *, D3DVALUE);
typedef D3DVECTOR *(WINAPI *fn_v_scale)(D3DVECTOR *, D3DVECTOR *, D3DVALUE);
typedef HRESULT (WINAPI *fn_create)(IDirect3DRM **);
typedef HRESULT (WINAPI *fn_can_unload)(void);
typedef HRESULT (WINAPI *fn_get_co)(REFCLSID, REFIID, void **);

static int g_destroy_called;
static void *g_destroy_ctx;
static void __cdecl on_destroy(IDirect3DRMObject *obj, void *ctx)
{
    (void)obj;
    g_destroy_called++;
    g_destroy_ctx = ctx;
}

static int g_move_called;
static float g_move_delta;
static void __cdecl on_move(IDirect3DRMFrame *f, void *ctx, D3DVALUE delta)
{
    (void)f; (void)ctx;
    g_move_called++;
    g_move_delta = delta;
}

static int __cdecl on_user_vis(IDirect3DRMUserVisual *v, void *ctx, D3DRMUSERVISUALREASON r, IDirect3DRMDevice *d, IDirect3DRMViewport *vp)
{
    (void)v; (void)ctx; (void)r; (void)d; (void)vp;
    return 1;
}

static void test_math(HMODULE h)
{
    fn_get_c pAlpha = (fn_get_c)GetProcAddress(h, "D3DRMColorGetAlpha");
    fn_get_c pRed   = (fn_get_c)GetProcAddress(h, "D3DRMColorGetRed");
    fn_get_c pGreen = (fn_get_c)GetProcAddress(h, "D3DRMColorGetGreen");
    fn_get_c pBlue  = (fn_get_c)GetProcAddress(h, "D3DRMColorGetBlue");
    fn_rgb   pRGB   = (fn_rgb)GetProcAddress(h, "D3DRMCreateColorRGB");
    fn_rgba  pRGBA  = (fn_rgba)GetProcAddress(h, "D3DRMCreateColorRGBA");
    fn_mat_from_q pMatQ = (fn_mat_from_q)GetProcAddress(h, "D3DRMMatrixFromQuaternion");
    fn_q_rot pQRot  = (fn_q_rot)GetProcAddress(h, "D3DRMQuaternionFromRotation");
    fn_q_mul pQMul  = (fn_q_mul)GetProcAddress(h, "D3DRMQuaternionMultiply");
    fn_q_slerp pQSlerp = (fn_q_slerp)GetProcAddress(h, "D3DRMQuaternionSlerp");
    fn_v_bin pVAdd  = (fn_v_bin)GetProcAddress(h, "D3DRMVectorAdd");
    fn_v_bin pVSub  = (fn_v_bin)GetProcAddress(h, "D3DRMVectorSubtract");
    fn_v_bin pVCross = (fn_v_bin)GetProcAddress(h, "D3DRMVectorCrossProduct");
    fn_v_dot pVDot  = (fn_v_dot)GetProcAddress(h, "D3DRMVectorDotProduct");
    fn_v_mod pVMod  = (fn_v_mod)GetProcAddress(h, "D3DRMVectorModulus");
    fn_v_un  pVNorm = (fn_v_un)GetProcAddress(h, "D3DRMVectorNormalize");
    fn_v_un  pVRand = (fn_v_un)GetProcAddress(h, "D3DRMVectorRandom");
    fn_v_bin pVRefl = (fn_v_bin)GetProcAddress(h, "D3DRMVectorReflect");
    fn_v_rot pVRot  = (fn_v_rot)GetProcAddress(h, "D3DRMVectorRotate");
    fn_v_scale pVScale = (fn_v_scale)GetProcAddress(h, "D3DRMVectorScale");

    CHECK(pAlpha && pRed && pGreen && pBlue && pRGB && pRGBA && pMatQ && pQRot && pQMul && pQSlerp &&
          pVAdd && pVSub && pVCross && pVDot && pVMod && pVNorm && pVRand && pVRefl && pVRot && pVScale,
          "all 20 D3DRM math exports present");
    if (!pAlpha || !pVScale) return;

    /* Colors (exact Windows floor(c*255) & clamping) */
    CHECK(pRGB(0.8f, 0.3f, 0.55f) == 0xffcc4c8cu, "CreateColorRGB got %#lx", (unsigned long)pRGB(0.8f, 0.3f, 0.55f));
    CHECK(pRGBA(0.1f, 0.4f, 0.7f, 0.58f) == 0x931966b2u, "CreateColorRGBA got %#lx", (unsigned long)pRGBA(0.1f, 0.4f, 0.7f, 0.58f));
    CHECK(pRGBA(-0.88f, 0.4f, 0.6f, 0.41f) == 0x68006699u, "CreateColorRGBA clamp<0");
    CHECK(pRGBA(2.37f, 0.4f, 0.6f, 0.41f) == 0x68ff6699u, "CreateColorRGBA clamp>1");
    CHECK(NEAR(pAlpha(0x0e4921bfu), 14.0f / 255.0f, 1e-5f), "ColorGetAlpha");
    CHECK(NEAR(pRed(0xb62d7a1cu), 0x2d / 255.0f, 1e-5f), "ColorGetRed");
    CHECK(NEAR(pGreen(0xad971203u), 0x12 / 255.0f, 1e-5f), "ColorGetGreen");
    CHECK(NEAR(pBlue(0xc82a1455u), 0x55 / 255.0f, 1e-5f), "ColorGetBlue");

    /* Vectors + aliasing */
    D3DVECTOR u = { 2.0f, 2.0f, 1.0f }, v = { 4.0f, 4.0f, 0.0f }, r, self;
    CHECK(pVAdd(&r, &u, &v) == &r && NEAR(r.x, 6.0f, 1e-5f) && NEAR(r.y, 6.0f, 1e-5f) && NEAR(r.z, 1.0f, 1e-5f), "VectorAdd");
    self = (D3DVECTOR){ 9.0f, 18.0f, 27.0f };
    pVAdd(&self, &self, &u);
    CHECK(NEAR(self.x, 11.0f, 1e-5f) && NEAR(self.y, 20.0f, 1e-5f) && NEAR(self.z, 28.0f, 1e-5f), "VectorAdd alias");

    pVSub(&r, &u, &v);
    CHECK(NEAR(r.x, -2.0f, 1e-5f) && NEAR(r.y, -2.0f, 1e-5f) && NEAR(r.z, 1.0f, 1e-5f), "VectorSubtract");
    self = (D3DVECTOR){ 9.0f, 18.0f, 27.0f };
    pVCross(&self, &self, &u);
    CHECK(NEAR(self.x, -36.0f, 1e-4f) && NEAR(self.y, 45.0f, 1e-4f) && NEAR(self.z, -18.0f, 1e-4f), "VectorCrossProduct alias");

    CHECK(NEAR(pVDot(&u, &v), 16.0f, 1e-5f), "VectorDotProduct");
    CHECK(NEAR(pVMod(&u), 3.0f, 1e-5f), "VectorModulus");

    D3DVECTOR n = u;
    CHECK(pVNorm(&n) == &n && NEAR(n.x, 2.0f / 3.0f, 1e-5f) && NEAR(n.y, 2.0f / 3.0f, 1e-5f) && NEAR(n.z, 1.0f / 3.0f, 1e-5f), "VectorNormalize");
    D3DVECTOR z = { 0.0f, 0.0f, 0.0f };
    pVNorm(&z);
    CHECK(NEAR(z.x, 1.0f, 1e-5f) && NEAR(z.y, 0.0f, 1e-5f) && NEAR(z.z, 0.0f, 1e-5f), "VectorNormalize zero -> (1,0,0)");

    D3DVECTOR rv = { 0 };
    CHECK(pVRand(&rv) == &rv && NEAR(pVMod(&rv), 1.0f, 1e-4f), "VectorRandom unit modulus");

    D3DVECTOR ray = { 3.0f, -4.0f, 5.0f }, norm = { 1.0f, -2.0f, 6.0f };
    pVRefl(&r, &ray, &norm);
    CHECK(NEAR(r.x, 79.0f, 1e-4f) && NEAR(r.y, -160.0f, 1e-4f) && NEAR(r.z, 487.0f, 1e-4f), "VectorReflect");

    D3DVECTOR w = { 3.0f, 4.0f, 0.0f }, ax = { 0.0f, 0.0f, 1.0f };
    float pi = 4.0f * atanf(1.0f);
    pVRot(&r, &w, &ax, 2.0f * pi / 3.0f);
    CHECK(NEAR(r.x, -0.3f - 0.4f * sqrtf(3.0f), 1e-4f) && NEAR(r.y, 0.3f * sqrtf(3.0f) - 0.4f, 1e-4f) && NEAR(r.z, 0.0f, 1e-4f), "VectorRotate");

    self = v;
    pVScale(&self, &self, 2.5f);
    CHECK(NEAR(self.x, 10.0f, 1e-5f) && NEAR(self.y, 10.0f, 1e-5f) && NEAR(self.z, 0.0f, 1e-5f), "VectorScale alias");

    /* Matrix & Quaternions */
    D3DRMQUATERNION q = { 1.0f, { 2.0f, 3.0f, 4.0f } };
    D3DRMMATRIX4D m;
    pMatQ(m, &q);
    CHECK(NEAR(m[0][0], -49.0f, 1e-4f) && NEAR(m[0][1], 4.0f, 1e-4f) && NEAR(m[0][2], 22.0f, 1e-4f) && NEAR(m[3][3], 1.0f, 1e-4f), "MatrixFromQuaternion");

    D3DVECTOR raxis = { 1.0f, 1.0f, 1.0f };
    D3DRMQUATERNION qr;
    pQRot(&qr, &raxis, 2.0f * pi / 3.0f);
    CHECK(NEAR(qr.s, 0.5f, 1e-5f) && NEAR(qr.v.x, 0.5f, 1e-5f) && NEAR(qr.v.y, 0.5f, 1e-5f) && NEAR(qr.v.z, 0.5f, 1e-5f), "QuaternionFromRotation");

    D3DRMQUATERNION qa = { 0.1f, { 0.2f, 0.3f, 0.4f } }, qb = { 0.5f, { 0.6f, 0.7f, 0.8f } }, qs;
    pQSlerp(&qs, &qa, &qb, 0.31f);
    CHECK(NEAR(qs.s, 0.243943f, 1e-4f) && NEAR(qs.v.x, 0.351172f, 1e-4f) && NEAR(qs.v.y, 0.458401f, 1e-4f) && NEAR(qs.v.z, 0.565629f, 1e-4f), "QuaternionSlerp");
    pQMul(&qa, &qa, &qb); /* aliasing ret == x */
    CHECK(NEAR(qa.s, 0.05f - (0.12f + 0.21f + 0.32f), 1e-4f), "QuaternionMultiply alias");

    /* NULL / invalid pointer probing safety */
    CHECK(pVAdd(NULL, &u, &v) == NULL, "VectorAdd NULL");
    CHECK(pVSub(&r, NULL, &v) == NULL, "VectorSubtract NULL");
    CHECK(pVCross(&r, &u, NULL) == NULL, "VectorCrossProduct NULL");
    CHECK(pVDot(NULL, &v) == 0.0f, "VectorDotProduct NULL");
    CHECK(pVMod(NULL) == 0.0f, "VectorModulus NULL");
    CHECK(pVNorm(NULL) == NULL, "VectorNormalize NULL");
    CHECK(pVRand(NULL) == NULL, "VectorRandom NULL");
    CHECK(pVRefl(NULL, &ray, &norm) == NULL, "VectorReflect NULL");
    CHECK(pVRot(NULL, &w, &ax, 1.0f) == NULL, "VectorRotate NULL");
    CHECK(pVScale(NULL, &v, 2.0f) == NULL, "VectorScale NULL");
    CHECK(pQRot(NULL, &raxis, 1.0f) == NULL, "QuaternionFromRotation NULL");
    CHECK(pQMul(NULL, &qa, &qb) == NULL, "QuaternionMultiply NULL");
    CHECK(pQSlerp(NULL, &qa, &qb, 0.5f) == NULL, "QuaternionSlerp NULL");
    pMatQ(NULL, &q);
    pMatQ(m, NULL);
}

static void test_com(HMODULE h)
{
    fn_create pCreate = (fn_create)GetProcAddress(h, "Direct3DRMCreate");
    fn_can_unload pUnload = (fn_can_unload)GetProcAddress(h, "DllCanUnloadNow");
    fn_get_co pGetCO = (fn_get_co)GetProcAddress(h, "DllGetClassObject");
    CHECK(pCreate && pUnload && pGetCO, "COM exports present");
    if (!pCreate || !pUnload || !pGetCO) return;

    CHECK(pUnload() == S_OK, "DllCanUnloadNow S_OK before create");
    CHECK(pCreate(NULL) == E_INVALIDARG, "Direct3DRMCreate(NULL)");

    /* Class factory */
    IClassFactory *cf = NULL;
    CHECK(pGetCO(&kCLSID_CDirect3DRM, &IID_IClassFactory, (void **)&cf) == S_OK && cf, "DllGetClassObject");
    IDirect3DRM3 *rm3_cf = NULL;
    CHECK(IClassFactory_CreateInstance(cf, NULL, &kIID_IDirect3DRM3, (void **)&rm3_cf) == S_OK && rm3_cf, "CF CreateInstance RM3");
    CHECK(pUnload() == S_FALSE, "DllCanUnloadNow S_FALSE while live");
    IDirect3DRM3_Release(rm3_cf);
    IClassFactory_Release(cf);
    CHECK(pUnload() == S_OK, "DllCanUnloadNow S_OK after CF release");

    /* Direct3DRMCreate -> QI RM2 & RM3 */
    IDirect3DRM *rm1 = NULL;
    CHECK(pCreate(&rm1) == S_OK && rm1, "Direct3DRMCreate");
    IDirect3DRM2 *rm2 = NULL;
    IDirect3DRM3 *rm3 = NULL;
    CHECK(IDirect3DRM_QueryInterface(rm1, &kIID_IDirect3DRM2, (void **)&rm2) == S_OK && rm2, "QI RM2");
    CHECK(IDirect3DRM_QueryInterface(rm1, &kIID_IDirect3DRM3, (void **)&rm3) == S_OK && rm3, "QI RM3");

    /* Search path + Options + RegisterClient */
    CHECK(IDirect3DRM3_SetSearchPath(rm3, "C:\\tex") == D3DRM_OK, "SetSearchPath");
    CHECK(IDirect3DRM3_AddSearchPath(rm3, "D:\\more") == D3DRM_OK, "AddSearchPath");
    DWORD sp_sz = 0;
    CHECK(IDirect3DRM3_GetSearchPath(rm3, &sp_sz, NULL) == D3DRM_OK && sp_sz == strlen("C:\\tex;D:\\more") + 1, "GetSearchPath size");
    char sp_buf[64] = { 0 };
    CHECK(IDirect3DRM3_GetSearchPath(rm3, &sp_sz, sp_buf) == D3DRM_OK && strcmp(sp_buf, "C:\\tex;D:\\more") == 0, "GetSearchPath val");

    DWORD opts = 0;
    CHECK(IDirect3DRM3_SetOptions(rm3, D3DRMOPTIONS_RIGHTHANDED) == D3DRM_OK, "SetOptions");
    CHECK(IDirect3DRM3_GetOptions(rm3, &opts) == D3DRM_OK && opts == D3DRMOPTIONS_RIGHTHANDED, "GetOptions");

    DWORD cid = 0;
    CHECK(IDirect3DRM3_RegisterClient(rm3, &kIID_IDirect3DRM3, &cid) == D3DRM_OK && cid != 0, "RegisterClient");
    CHECK(IDirect3DRM3_UnregisterClient(rm3, &kIID_IDirect3DRM3) == D3DRM_OK, "UnregisterClient");
    CHECK(IDirect3DRM3_UnregisterClient(rm3, &kIID_IDirect3DRM3) == D3DRMERR_CLIENTNOTREGISTERED, "UnregisterClient twice");

    /* Frame hierarchy, transforms, callbacks, visuals, lights */
    IDirect3DRMFrame *scene = NULL, *child = NULL;
    CHECK(IDirect3DRM_CreateFrame(rm1, NULL, &scene) == D3DRM_OK && scene, "CreateFrame scene");
    CHECK(IDirect3DRM_CreateFrame(rm1, scene, &child) == D3DRM_OK && child, "CreateFrame child");
    CHECK(IDirect3DRMFrame_AddChild(child, scene) == D3DRMERR_BADVALUE, "AddChild cycle rejected");

    CHECK(IDirect3DRMFrame_SetName(child, "hero") == D3DRM_OK, "Frame SetName");
    DWORD nsz = 0; char nbuf[32] = { 0 };
    CHECK(IDirect3DRMFrame_GetName(child, &nsz, NULL) == D3DRM_OK && nsz == 5, "Frame GetName size");
    CHECK(IDirect3DRMFrame_GetName(child, &nsz, nbuf) == D3DRM_OK && strcmp(nbuf, "hero") == 0, "Frame GetName");
    nsz = sizeof(nbuf);
    CHECK(IDirect3DRMFrame_GetClassName(child, &nsz, nbuf) == D3DRM_OK && strcmp(nbuf, "Frame") == 0, "Frame GetClassName");
    CHECK(IDirect3DRMFrame_SetAppData(child, 0x12345678u) == D3DRM_OK && IDirect3DRMFrame_GetAppData(child) == 0x12345678u, "Frame AppData");

    IDirect3DRMFrame_AddTranslation(child, D3DRMCOMBINE_REPLACE, 10.0f, 20.0f, 30.0f);
    D3DVECTOR p_in = { 1.0f, 2.0f, 3.0f }, p_out = { 0 }, p_back = { 0 };
    CHECK(IDirect3DRMFrame_Transform(child, &p_out, &p_in) == D3DRM_OK &&
          NEAR(p_out.x, 11.0f, 1e-4f) && NEAR(p_out.y, 22.0f, 1e-4f) && NEAR(p_out.z, 33.0f, 1e-4f), "Frame Transform");
    CHECK(IDirect3DRMFrame_InverseTransform(child, &p_back, &p_out) == D3DRM_OK &&
          NEAR(p_back.x, 1.0f, 1e-4f) && NEAR(p_back.y, 2.0f, 1e-4f) && NEAR(p_back.z, 3.0f, 1e-4f), "Frame InverseTransform");

    g_move_called = 0; g_move_delta = 0.0f;
    CHECK(IDirect3DRMFrame_AddMoveCallback(child, on_move, (void *)0x42) == D3DRM_OK, "AddMoveCallback");
    CHECK(IDirect3DRMFrame_Move(scene, 0.25f) == D3DRM_OK && g_move_called == 1 && NEAR(g_move_delta, 0.25f, 1e-5f), "Move invokes callback");

    IDirect3DRMFrameArray *kids = NULL;
    CHECK(IDirect3DRMFrame_GetChildren(scene, &kids) == D3DRM_OK && kids && IDirect3DRMFrameArray_GetSize(kids) == 1, "GetChildren");
    if (kids) IDirect3DRMFrameArray_Release(kids);

    /* Light, Material, MeshBuilder, Mesh, Face, Wrap, UserVisual, Device, Viewport, Animation */
    IDirect3DRMLight *lt = NULL;
    CHECK(IDirect3DRM_CreateLightRGB(rm1, D3DRMLIGHT_POINT, 1.0f, 0.5f, 0.0f, &lt) == D3DRM_OK && lt, "CreateLightRGB");
    CHECK(IDirect3DRMLight_GetType(lt) == D3DRMLIGHT_POINT, "Light GetType");
    CHECK(IDirect3DRMFrame_AddLight(scene, lt) == D3DRM_OK, "Frame AddLight");

    IDirect3DRMMaterial2 *mat = NULL;
    CHECK(IDirect3DRM3_CreateMaterial(rm3, 16.0f, &mat) == D3DRM_OK && mat, "CreateMaterial");
    CHECK(NEAR(IDirect3DRMMaterial2_GetPower(mat), 16.0f, 1e-5f), "Material GetPower");
    CHECK(IDirect3DRMMaterial2_SetAmbient(mat, 0.2f, 0.3f, 0.4f) == D3DRM_OK, "Material SetAmbient");
    float ar = 0, ag = 0, ab = 0;
    CHECK(IDirect3DRMMaterial2_GetAmbient(mat, &ar, &ag, &ab) == D3DRM_OK && NEAR(ar, 0.2f, 1e-5f) && NEAR(ag, 0.3f, 1e-5f) && NEAR(ab, 0.4f, 1e-5f), "Material GetAmbient");

    IDirect3DRMMeshBuilder3 *mb = NULL;
    CHECK(IDirect3DRM3_CreateMeshBuilder(rm3, &mb) == D3DRM_OK && mb, "CreateMeshBuilder");
    CHECK(IDirect3DRMMeshBuilder3_AddVertex(mb, 0.0f, 0.0f, 0.0f) == 0, "MB AddVertex 0");
    CHECK(IDirect3DRMMeshBuilder3_AddVertex(mb, 2.0f, 0.0f, 0.0f) == 1, "MB AddVertex 1");
    CHECK(IDirect3DRMMeshBuilder3_AddVertex(mb, 0.0f, 4.0f, 0.0f) == 2, "MB AddVertex 2");
    CHECK(IDirect3DRMMeshBuilder3_GetVertexCount(mb) == 3, "MB GetVertexCount");
    D3DRMBOX box = { { 0 } };
    CHECK(IDirect3DRMMeshBuilder3_GetBox(mb, &box) == D3DRM_OK && NEAR(box.max.x, 2.0f, 1e-5f) && NEAR(box.max.y, 4.0f, 1e-5f), "MB GetBox");
    IDirect3DRMMesh *mesh = NULL;
    CHECK(IDirect3DRMMeshBuilder3_CreateMesh(mb, &mesh) == D3DRM_OK && mesh && IDirect3DRMMesh_GetGroupCount(mesh) == 1, "MB CreateMesh");
    CHECK(IDirect3DRMFrame_AddVisual(child, (IDirect3DRMVisual *)mesh) == D3DRM_OK, "Frame AddVisual");

    IDirect3DRMDevice3 *dev = NULL;
    CHECK(IDirect3DRM3_CreateDevice(rm3, 640, 480, &dev) == D3DRM_OK && dev, "CreateDevice");
    CHECK(IDirect3DRMDevice3_GetWidth(dev) == 640 && IDirect3DRMDevice3_GetHeight(dev) == 480, "Device size");
    IDirect3DRMFrame3 *scene3 = NULL;
    CHECK(IDirect3DRMFrame_QueryInterface(scene, &kIID_IDirect3DRMFrame3, (void **)&scene3) == S_OK && scene3, "QI Frame3");
    IDirect3DRMViewport2 *vp = NULL;
    CHECK(IDirect3DRM3_CreateViewport(rm3, dev, scene3, 0, 0, 640, 480, &vp) == D3DRM_OK && vp, "CreateViewport2");
    CHECK(IDirect3DRMViewport2_GetWidth(vp) == 640 && IDirect3DRMViewport2_GetHeight(vp) == 480, "Viewport2 size");
    CHECK(IDirect3DRMViewport2_Clear(vp, 0) == D3DRM_OK, "Viewport2 Clear");
    /* L2: Device::GetViewports lists attached viewports without leaking cycles */
    IDirect3DRMViewportArray *vparr = NULL;
    CHECK(IDirect3DRMDevice3_GetViewports(dev, &vparr) == D3DRM_OK && vparr && IDirect3DRMViewportArray_GetSize(vparr) == 1, "Device GetViewports == 1");
    if (vparr) IDirect3DRMViewportArray_Release(vparr);
    /* L3: NaN rejected by SetFront/SetBack/SetField */
    float nanf_v = 0.0f / 0.0f;
    CHECK(IDirect3DRMViewport2_SetFront(vp, nanf_v) == D3DRMERR_BADVALUE, "Viewport SetFront(NaN) rejected");
    CHECK(IDirect3DRMViewport2_SetBack(vp, nanf_v) == D3DRMERR_BADVALUE, "Viewport SetBack(NaN) rejected");
    CHECK(IDirect3DRMViewport2_SetField(vp, nanf_v) == D3DRMERR_BADVALUE, "Viewport SetField(NaN) rejected");
    /* H2: TransformVectors overflow count rejected cleanly */
    D3DVECTOR dummy_v = { 1.0f, 2.0f, 3.0f };
    CHECK(IDirect3DRMFrame3_TransformVectors(scene3, NULL, 0x40000001u, &dummy_v, &dummy_v) == E_INVALIDARG, "Frame3 TransformVectors overflow rejected");
    /* M5: Frame3 SetMaterialOverride/GetMaterialOverride refcounts lpD3DRMTex */
    {
        IDirect3DRMTexture3 *tex = NULL;
        D3DRMIMAGE img;
        unsigned char pix[4] = { 255, 0, 0, 255 };
        memset(&img, 0, sizeof img);
        img.width = 1; img.height = 1; img.aspectx = 1; img.aspecty = 1; img.depth = 32;
        img.rgb = 1; img.bytes_per_line = 4; img.buffer1 = pix;
        img.red_mask = 0xff0000u; img.green_mask = 0x00ff00u; img.blue_mask = 0x0000ffu;
        CHECK(IDirect3DRM3_CreateTexture(rm3, &img, &tex) == D3DRM_OK && tex, "CreateTexture3");
        if (tex) {
            D3DRMMATERIALOVERRIDE mo;
            memset(&mo, 0, sizeof mo);
            mo.dwSize = sizeof mo;
            mo.dwFlags = D3DRMMATERIALOVERRIDE_TEXTURE;
            mo.lpD3DRMTex = (IUnknown *)tex;
            CHECK(IDirect3DRMFrame3_SetMaterialOverride(scene3, &mo) == D3DRM_OK, "SetMaterialOverride with tex");
            D3DRMMATERIALOVERRIDE got;
            memset(&got, 0, sizeof got);
            CHECK(IDirect3DRMFrame3_GetMaterialOverride(scene3, &got) == D3DRM_OK && got.lpD3DRMTex == (IUnknown *)tex, "GetMaterialOverride returns tex");
            if (got.lpD3DRMTex) IUnknown_Release(got.lpD3DRMTex);
            mo.lpD3DRMTex = NULL;
            CHECK(IDirect3DRMFrame3_SetMaterialOverride(scene3, &mo) == D3DRM_OK, "Clear SetMaterialOverride tex");
            CHECK(IDirect3DRMTexture3_Release(tex) == 0, "Texture refcount returned to 0 after clear");
        }
        /* H1 regression: SetMaterialOverride without D3DRMMATERIALOVERRIDE_TEXTURE must ignore garbage lpD3DRMTex */
        {
            D3DRMMATERIALOVERRIDE mo;
            memset(&mo, 0, sizeof mo);
            mo.dwSize = sizeof mo;
            mo.dwFlags = D3DRMMATERIALOVERRIDE_DIFFUSE;
            mo.lpD3DRMTex = (IUnknown *)(ULONG_PTR)0xDEAD;
            CHECK(IDirect3DRMFrame3_SetMaterialOverride(scene3, &mo) == D3DRM_OK, "SetMaterialOverride without TEXTURE flag ignores lpD3DRMTex");
            D3DRMMATERIALOVERRIDE got;
            memset(&got, 0, sizeof got);
            CHECK(IDirect3DRMFrame3_GetMaterialOverride(scene3, &got) == D3DRM_OK && got.lpD3DRMTex == NULL, "GetMaterialOverride lpD3DRMTex cleared when TEXTURE flag unset");
        }
    }
    /* L1 regression: Mesh::AddGroup with 0 vertices does not UB */
    {
        D3DRMGROUPINDEX gid0 = -1;
        CHECK(IDirect3DRMMesh_AddGroup(mesh, 0, 0, 0, NULL, &gid0) == D3DRM_OK && gid0 >= 0, "Mesh AddGroup(vc=0)");
    }

    IDirect3DRMWrap *wrap = NULL;
    CHECK(IDirect3DRM_CreateWrap(rm1, D3DRMWRAP_FLAT, NULL, 0, 0, 0, 0, 0, 1, 0, 1, 0, 0, 0, 1, 1, &wrap) == D3DRM_OK && wrap, "CreateWrap");
    IDirect3DRMUserVisual *uv = NULL;
    CHECK(IDirect3DRM_CreateUserVisual(rm1, on_user_vis, NULL, &uv) == D3DRM_OK && uv, "CreateUserVisual");

    IDirect3DRMAnimation2 *anim = NULL;
    CHECK(IDirect3DRM3_CreateAnimation(rm3, &anim) == D3DRM_OK && anim, "CreateAnimation");
    CHECK(IDirect3DRMAnimation2_AddPositionKey(anim, 1.0f, 5.0f, 6.0f, 7.0f) == D3DRM_OK, "AddPositionKey");
    DWORD kcnt = 0;
    CHECK(IDirect3DRMAnimation2_GetKeys(anim, 0.0f, 2.0f, &kcnt, NULL) == D3DRM_OK && kcnt == 1, "GetKeys");

    /* CreateObject by CLSID */
    IDirect3DRMLight *lt2 = NULL;
    CHECK(IDirect3DRM_CreateObject(rm1, &kCLSID_CDirect3DRMLight, NULL, &kIID_IDirect3DRMLight, (void **)&lt2) == D3DRM_OK && lt2, "CreateObject Light");

    /* Destroy callback fires on final release */
    g_destroy_called = 0; g_destroy_ctx = NULL;
    CHECK(IDirect3DRMLight_AddDestroyCallback(lt2, on_destroy, (void *)0xBEEF) == D3DRM_OK, "AddDestroyCallback");
    IDirect3DRMLight_Release(lt2);
    CHECK(g_destroy_called == 1 && g_destroy_ctx == (void *)0xBEEF, "DestroyCallback fired");

    /* L4: Unpaired LockServer(FALSE) does not underflow DllCanUnloadNow */
    {
        IClassFactory *cf2 = NULL;
        CHECK(pGetCO(&kCLSID_CDirect3DRM, &IID_IClassFactory, (void **)&cf2) == S_OK && cf2, "DllGetClassObject for LockServer");
        if (cf2) {
            CHECK(IClassFactory_LockServer(cf2, FALSE) == S_OK, "unpaired LockServer(FALSE)");
            CHECK(IClassFactory_LockServer(cf2, TRUE) == S_OK, "LockServer(TRUE)");
            CHECK(pUnload() == S_FALSE, "DllCanUnloadNow S_FALSE while server locked");
            CHECK(IClassFactory_LockServer(cf2, FALSE) == S_OK, "LockServer(FALSE) balanced");
            IClassFactory_Release(cf2);
        }
    }

    IDirect3DRMAnimation2_Release(anim);
    IDirect3DRMUserVisual_Release(uv);
    IDirect3DRMWrap_Release(wrap);
    IDirect3DRMViewport2_Release(vp);
    /* After viewport release, Device::GetViewports drops back to 0 */
    vparr = NULL;
    CHECK(IDirect3DRMDevice3_GetViewports(dev, &vparr) == D3DRM_OK && vparr && IDirect3DRMViewportArray_GetSize(vparr) == 0, "Device GetViewports == 0 after release");
    if (vparr) IDirect3DRMViewportArray_Release(vparr);
    IDirect3DRMFrame3_Release(scene3);
    /* M1 regression: Direct3DRM::devices_ is weak — GetDevices()==1 before Release, destroy cb fires on Release(), GetDevices()==0 immediately after */
    {
        IDirect3DRMDeviceArray *darr = NULL;
        CHECK(IDirect3DRM3_GetDevices(rm3, &darr) == D3DRM_OK && darr && IDirect3DRMDeviceArray_GetSize(darr) == 1, "GetDevices == 1 while device live");
        if (darr) IDirect3DRMDeviceArray_Release(darr);
        g_destroy_called = 0; g_destroy_ctx = NULL;
        CHECK(IDirect3DRMDevice3_AddDestroyCallback(dev, on_destroy, (void *)0xCAFE) == D3DRM_OK, "Device AddDestroyCallback");
        CHECK(IDirect3DRMDevice3_Release(dev) == 0, "Device final Release returns 0");
        CHECK(g_destroy_called == 1 && g_destroy_ctx == (void *)0xCAFE, "Device DestroyCallback fired on caller Release");
        darr = NULL;
        CHECK(IDirect3DRM3_GetDevices(rm3, &darr) == D3DRM_OK && darr && IDirect3DRMDeviceArray_GetSize(darr) == 0, "GetDevices == 0 immediately after Device Release");
        if (darr) IDirect3DRMDeviceArray_Release(darr);
    }
    IDirect3DRMMesh_Release(mesh);
    IDirect3DRMMeshBuilder3_Release(mb);
    IDirect3DRMMaterial2_Release(mat);
    IDirect3DRMLight_Release(lt);
    IDirect3DRMFrame_Release(child);
    IDirect3DRMFrame_Release(scene);
    IDirect3DRM3_Release(rm3);
    IDirect3DRM2_Release(rm2);
    IDirect3DRM_Release(rm1);
    CHECK(pUnload() == S_OK, "DllCanUnloadNow S_OK after full cleanup");

    /* M6: CoCreateInstance(CLSID_CDirect3DRM) works via com_runtime system_class_server */
    {
        HMODULE hole = LoadLibraryA("ole32.dll");
        if (hole) {
            HRESULT (WINAPI *pCoInit)(void *, DWORD) = (HRESULT (WINAPI *)(void *, DWORD))GetProcAddress(hole, "CoInitializeEx");
            HRESULT (WINAPI *pCoCreate)(REFCLSID, IUnknown *, DWORD, REFIID, void **) =
                (HRESULT (WINAPI *)(REFCLSID, IUnknown *, DWORD, REFIID, void **))GetProcAddress(hole, "CoCreateInstance");
            void (WINAPI *pCoUninit)(void) = (void (WINAPI *)(void))GetProcAddress(hole, "CoUninitialize");
            if (pCoInit && pCoCreate && pCoUninit) {
                pCoInit(NULL, 0);
                IDirect3DRM3 *co_rm3 = NULL;
                HRESULT chr = pCoCreate(&kCLSID_CDirect3DRM, NULL, CLSCTX_INPROC_SERVER, &kIID_IDirect3DRM3, (void **)&co_rm3);
                CHECK(chr == S_OK && co_rm3 != NULL, "CoCreateInstance(CLSID_CDirect3DRM, IDirect3DRM3) hr=0x%lx", (unsigned long)chr);
                if (co_rm3) IDirect3DRM3_Release(co_rm3);
                pCoUninit();
            }
            FreeLibrary(hole);
        }
        CHECK(pUnload() == S_OK, "DllCanUnloadNow S_OK after CoCreateInstance");
    }
}

int main(void)
{
    HMODULE h = LoadLibraryA("d3drm.dll");
    CHECK(h != NULL, "LoadLibraryA(d3drm.dll)");
    if (h) {
        test_math(h);
        test_com(h);
        FreeLibrary(h);
    }
    if (!fails) printf("D3DRM OK\n");
    return fails != 0;
}
