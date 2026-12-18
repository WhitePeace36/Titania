/*
 * wave_1185_dcomp_effects_100.c — DirectComposition 100% COM closure regression test:
 *   - All 14 DirectComposition filter effect interfaces (IDCompositionFilterEffect +
 *     GaussianBlur, Brightness, ColorMatrix, Shadow, HueRotation, Saturation, Turbulence,
 *     LinearTransfer, TableTransfer, Composite, Blend, ArithmeticComposite, AffineTransform2D)
 *   - All IDCompositionDevice3::Create*Effect factory methods, QI inheritance chain,
 *     animation & float overloads, property validation, cycle detection, cross-device checks,
 *     and Visual::SetEffect integration
 *   - DCompositionCreateSurfaceHandle validation + DuplicateHandle/CloseHandle round-trip +
 *     IDCompositionDevice/IDCompositionDesktopDevice::CreateSurfaceFromHandle + Visual::SetContent
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

typedef struct { float x, y; } T_Vec2F;
typedef struct { float x, y, z, w; } T_Vec4F;
typedef struct { float m11, m12, m21, m22, dx, dy; } T_M3x2;
typedef struct { float m[5][4]; } T_M5x4;

static const GUID IID_IUnknown_              = { 0x00000000, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID IID_IDCompDevice           = { 0xc37ea93a, 0xe7aa, 0x450d, { 0xb1,0x6f,0x97,0x46,0xcb,0x04,0x07,0xf3 } };
static const GUID IID_IDCompDevice2          = { 0x75f6468d, 0x1b8e, 0x447c, { 0x9b,0xc6,0x75,0xfe,0xa8,0x0b,0x5b,0x25 } };
static const GUID IID_IDCompDesktopDevice    = { 0x5f4633fe, 0x1e08, 0x4cb8, { 0x8c,0x75,0xce,0x24,0x33,0x3f,0x56,0x02 } };
static const GUID IID_IDCompDevice3          = { 0x0987cb06, 0xf916, 0x48bf, { 0x8d,0x35,0xce,0x76,0x41,0x78,0x1b,0xd9 } };
static const GUID IID_IDCompEffect           = { 0xec81b08f, 0xbfcb, 0x4e8d, { 0xb1,0x93,0xa9,0x15,0x58,0x79,0x99,0xe8 } };
static const GUID IID_IDCompFilterEffect     = { 0x30c421d5, 0x8cb2, 0x4e9f, { 0xb1,0x33,0x37,0xbe,0x27,0x0d,0x4a,0xc2 } };
static const GUID IID_IDCompGaussianBlur     = { 0x45d4d0b7, 0x1bd4, 0x454e, { 0x88,0x94,0x2b,0xfa,0x68,0x44,0x30,0x33 } };
static const GUID IID_IDCompBrightness       = { 0x6027496e, 0xcb3a, 0x49ab, { 0x93,0x4f,0xd7,0x98,0xda,0x4f,0x7d,0xa6 } };
static const GUID IID_IDCompColorMatrix      = { 0xc1170a22, 0x3ce2, 0x4966, { 0x90,0xd4,0x55,0x40,0x8b,0xfc,0x84,0xc4 } };
static const GUID IID_IDCompShadow           = { 0x4ad18ac0, 0xcfd2, 0x4c2f, { 0xbb,0x62,0x96,0xe5,0x4f,0xdb,0x68,0x79 } };
static const GUID IID_IDCompHueRotation      = { 0x6db9f920, 0x0770, 0x4781, { 0xb0,0xc6,0x38,0x19,0x12,0xf9,0xd1,0x67 } };
static const GUID IID_IDCompSaturation       = { 0xa08debda, 0x3258, 0x4fa4, { 0x9f,0x16,0x91,0x74,0xd3,0xfe,0x93,0xb1 } };
static const GUID IID_IDCompTurbulence       = { 0xa6a55bda, 0xc09c, 0x49f3, { 0x91,0x93,0xa4,0x19,0x22,0xc8,0x97,0x15 } };
static const GUID IID_IDCompLinearTransfer   = { 0x4305ee5b, 0xc4a0, 0x4c88, { 0x93,0x85,0x67,0x12,0x4e,0x01,0x76,0x83 } };
static const GUID IID_IDCompTableTransfer    = { 0x9b7e82e2, 0x69c5, 0x4eb4, { 0xa5,0xf5,0xa7,0x03,0x3f,0x51,0x32,0xcd } };
static const GUID IID_IDCompComposite        = { 0x576616c0, 0xa231, 0x494d, { 0xa3,0x8d,0x00,0xfd,0x5e,0xc4,0xdb,0x46 } };
static const GUID IID_IDCompBlend            = { 0x33ecdc0a, 0x578a, 0x4a11, { 0x9c,0x14,0x0c,0xb9,0x05,0x17,0xf9,0xc5 } };
static const GUID IID_IDCompArithComposite   = { 0x3b67dfa8, 0xe3dd, 0x4e61, { 0xb6,0x40,0x46,0xc2,0xf3,0xd7,0x39,0xdc } };
static const GUID IID_IDCompAffineTransform  = { 0x0b74b9e8, 0xcdd6, 0x492f, { 0xbb,0xbc,0x5e,0xd3,0x21,0x57,0x02,0x6d } };

typedef struct { const void **vtbl; } T_Obj;
#define VT(o, idx, ty) ((ty)(((T_Obj *)(o))->vtbl[(idx)]))

typedef HRESULT (STDMETHODCALLTYPE *FnQI)(void *, const GUID *, void **);
typedef ULONG   (STDMETHODCALLTYPE *FnAddRef)(void *);
typedef ULONG   (STDMETHODCALLTYPE *FnRelease)(void *);
typedef HRESULT (STDMETHODCALLTYPE *FnVoid)(void *);
typedef HRESULT (STDMETHODCALLTYPE *FnOut)(void *, void **);
typedef HRESULT (STDMETHODCALLTYPE *FnSetPtr)(void *, void *);
typedef HRESULT (STDMETHODCALLTYPE *FnSetFloat)(void *, float);
typedef HRESULT (STDMETHODCALLTYPE *FnSetUInt)(void *, UINT);
typedef HRESULT (STDMETHODCALLTYPE *FnSetBool)(void *, BOOL);
typedef HRESULT (STDMETHODCALLTYPE *FnSetVec2)(void *, const T_Vec2F *);
typedef HRESULT (STDMETHODCALLTYPE *FnSetVec4)(void *, const T_Vec4F *);
typedef HRESULT (STDMETHODCALLTYPE *FnSetM3x2)(void *, const T_M3x2 *);
typedef HRESULT (STDMETHODCALLTYPE *FnSetM5x4)(void *, const T_M5x4 *);
typedef HRESULT (STDMETHODCALLTYPE *FnSetMatElemA)(void *, int, int, void *);
typedef HRESULT (STDMETHODCALLTYPE *FnSetMatElemF)(void *, int, int, float);
typedef HRESULT (STDMETHODCALLTYPE *FnSetInput)(void *, UINT, void *, UINT);
typedef HRESULT (STDMETHODCALLTYPE *FnSetTable)(void *, const float *, UINT);
typedef HRESULT (STDMETHODCALLTYPE *FnSetTableValA)(void *, UINT, void *);
typedef HRESULT (STDMETHODCALLTYPE *FnSetTableValF)(void *, UINT, float);
typedef HRESULT (STDMETHODCALLTYPE *FnAnimCubic)(void *, double, float, float, float, float);
typedef HRESULT (STDMETHODCALLTYPE *FnAnimEnd)(void *, double, float);
typedef HRESULT (STDMETHODCALLTYPE *FnSurfFromHandle)(void *, HANDLE, void **);

static HRESULT com_qi(void *o, const GUID *iid, void **out) { return VT(o, 0, FnQI)(o, iid, out); }
static ULONG   com_addref(void *o) { return VT(o, 1, FnAddRef)(o); }
static ULONG   com_rel(void *o) { return VT(o, 2, FnRelease)(o); }
static HRESULT fx_set_input(void *o, UINT idx, void *in, UINT fl) { return VT(o, 3, FnSetInput)(o, idx, in, fl); }

/* IDCompositionDevice2/3 slots:
 * 3:Commit, 6:CreateVisual, 21:CreateEffectGroup, 23:CreateAnimation
 * IDCompositionDesktopDevice: 25:CreateSurfaceFromHandle
 * IDCompositionDevice3: 24..36 Create*Effect
 * IDCompositionDevice (v1): 10:CreateSurfaceFromHandle
 * IDCompositionVisual: 10:SetEffect, 15:SetContent
 * IDCompositionEffectGroup: 5:SetTransform3D
 * IDCompositionAnimation: 5:AddCubic, 8:End
 */
enum {
    DEV_COMMIT = 3,
    DEV_CREATE_VISUAL = 6,
    DEV_CREATE_EFFECT_GROUP = 21,
    DEV_CREATE_ANIMATION = 23,
    DEV1_CREATE_SURFACE_FROM_HANDLE = 10,
    DEVDESK_CREATE_SURFACE_FROM_HANDLE = 25,
    DEV3_GAUSSIAN_BLUR = 24,
    DEV3_BRIGHTNESS = 25,
    DEV3_COLOR_MATRIX = 26,
    DEV3_SHADOW = 27,
    DEV3_HUE_ROTATION = 28,
    DEV3_SATURATION = 29,
    DEV3_TURBULENCE = 30,
    DEV3_LINEAR_TRANSFER = 31,
    DEV3_TABLE_TRANSFER = 32,
    DEV3_COMPOSITE = 33,
    DEV3_BLEND = 34,
    DEV3_ARITH_COMPOSITE = 35,
    DEV3_AFFINE_2D = 36,
    VIS_SET_EFFECT = 10,
    VIS_SET_CONTENT = 15,
    EG_SET_TRANSFORM3D = 5,
    ANIM_ADD_CUBIC = 5,
    ANIM_END = 8
};

static void *make_anim(void *dev3, int populate)
{
    void *a = NULL;
    HRESULT hr = VT(dev3, DEV_CREATE_ANIMATION, FnOut)(dev3, &a);
    CHECK(hr == S_OK && a != NULL, "CreateAnimation hr=0x%08lx", (unsigned long)hr);
    if (a && populate) {
        CHECK(VT(a, ANIM_ADD_CUBIC, FnAnimCubic)(a, 0.0, 0.25f, 0.5f, 0.0f, 0.0f) == S_OK, "AddCubic");
        CHECK(VT(a, ANIM_END, FnAnimEnd)(a, 1.0, 0.75f) == S_OK, "Anim End");
    }
    return a;
}

static void check_effect_common(const char *name, void *fx, const GUID *own_iid, const GUID *other_iid,
                                void *vis, void *vis_other, void *eg)
{
    void *q = NULL;
    CHECK(com_qi(fx, own_iid, NULL) == E_POINTER, "%s QI(NULL) -> E_POINTER", name);
    CHECK(com_qi(fx, &IID_IUnknown_, &q) == S_OK && q == fx, "%s QI(IUnknown)", name);
    if (q) com_rel(q);
    q = NULL;
    CHECK(com_qi(fx, &IID_IDCompEffect, &q) == S_OK && q == fx, "%s QI(IDCompositionEffect)", name);
    if (q) com_rel(q);
    q = NULL;
    CHECK(com_qi(fx, &IID_IDCompFilterEffect, &q) == S_OK && q == fx, "%s QI(IDCompositionFilterEffect)", name);
    if (q) com_rel(q);
    q = NULL;
    CHECK(com_qi(fx, own_iid, &q) == S_OK && q == fx, "%s QI(own)", name);
    if (q) com_rel(q);
    q = (void *)(uintptr_t)0xdead;
    CHECK(com_qi(fx, other_iid, &q) == E_NOINTERFACE && q == NULL, "%s QI(other) -> E_NOINTERFACE", name);

    ULONG r1 = com_addref(fx);
    ULONG r2 = com_rel(fx);
    CHECK(r1 == 2 && r2 == 1, "%s AddRef/Release %lu/%lu", name, (unsigned long)r1, (unsigned long)r2);

    /* Visual::SetEffect accepts same-device filter effect, rejects cross-device */
    CHECK(VT(vis, VIS_SET_EFFECT, FnSetPtr)(vis, fx) == S_OK, "%s Visual::SetEffect", name);
    CHECK(VT(vis_other, VIS_SET_EFFECT, FnSetPtr)(vis_other, fx) == E_INVALIDARG, "%s Visual::SetEffect cross-device", name);
    CHECK(VT(vis, VIS_SET_EFFECT, FnSetPtr)(vis, NULL) == S_OK, "%s Visual::SetEffect(NULL)", name);

    /* EffectGroup::SetTransform3D rejects filter effects */
    CHECK(VT(eg, EG_SET_TRANSFORM3D, FnSetPtr)(eg, fx) == E_INVALIDARG, "%s EffectGroup::SetTransform3D rejected", name);
}

static void check_prop_pair(const char *name, void *fx, int slot_a, int slot_f,
                            float good, float bad_val, int test_bad, void *anim_ok, void *anim_empty, void *anim_other)
{
    float nanf_v = strtof("NAN", NULL);
    float inff_v = strtof("INF", NULL);
    CHECK(VT(fx, slot_f, FnSetFloat)(fx, good) == S_OK, "%s float(%.2f)", name, good);
    CHECK(VT(fx, slot_f, FnSetFloat)(fx, nanf_v) == E_INVALIDARG, "%s float(NaN)", name);
    CHECK(VT(fx, slot_f, FnSetFloat)(fx, inff_v) == E_INVALIDARG, "%s float(+Inf)", name);
    CHECK(VT(fx, slot_f, FnSetFloat)(fx, -inff_v) == E_INVALIDARG, "%s float(-Inf)", name);
    if (test_bad)
        CHECK(VT(fx, slot_f, FnSetFloat)(fx, bad_val) == E_INVALIDARG, "%s float(bad=%.2f)", name, bad_val);
    CHECK(VT(fx, slot_a, FnSetPtr)(fx, anim_ok) == S_OK, "%s anim(ok)", name);
    CHECK(VT(fx, slot_a, FnSetPtr)(fx, NULL) == E_INVALIDARG, "%s anim(NULL)", name);
    CHECK(VT(fx, slot_a, FnSetPtr)(fx, anim_empty) == E_INVALIDARG, "%s anim(empty)", name);
    CHECK(VT(fx, slot_a, FnSetPtr)(fx, anim_other) == E_INVALIDARG, "%s anim(other-dev)", name);
}

int main(void)
{
    HMODULE hDcomp = LoadLibraryA("dcomp.dll");
    CHECK(hDcomp != NULL, "LoadLibrary(dcomp.dll)");
    if (!hDcomp) return 1;

    HRESULT (WINAPI *pCreateDev)(void *, const GUID *, void **) = NULL;
    HRESULT (WINAPI *pCreateSurfHandle)(DWORD, SECURITY_ATTRIBUTES *, HANDLE *) = NULL;
    FARPROC fp;
    fp = GetProcAddress(hDcomp, "DCompositionCreateDevice");
    memcpy(&pCreateDev, &fp, sizeof(fp));
    fp = GetProcAddress(hDcomp, "DCompositionCreateSurfaceHandle");
    memcpy(&pCreateSurfHandle, &fp, sizeof(fp));
    CHECK(pCreateDev != NULL && pCreateSurfHandle != NULL, "dcomp exports");
    if (!pCreateDev || !pCreateSurfHandle) return 1;

    void *dev1 = NULL, *dev2 = NULL, *desk = NULL, *dev3 = NULL;
    void *dev1_b = NULL, *dev3_b = NULL;
    CHECK(pCreateDev(NULL, &IID_IDCompDevice, &dev1) == S_OK && dev1, "CreateDevice A");
    CHECK(com_qi(dev1, &IID_IDCompDevice2, &dev2) == S_OK && dev2, "QI Device2 A");
    if (dev2) com_rel(dev2);
    CHECK(com_qi(dev1, &IID_IDCompDesktopDevice, &desk) == S_OK && desk, "QI DesktopDevice A");
    CHECK(com_qi(dev1, &IID_IDCompDevice3, &dev3) == S_OK && dev3, "QI Device3 A");
    CHECK(pCreateDev(NULL, &IID_IDCompDevice, &dev1_b) == S_OK && dev1_b, "CreateDevice B");
    CHECK(com_qi(dev1_b, &IID_IDCompDevice3, &dev3_b) == S_OK && dev3_b, "QI Device3 B");
    if (!dev3 || !dev3_b || !desk) return 1;

    void *vis = NULL, *vis_b = NULL, *eg = NULL;
    CHECK(VT(dev3, DEV_CREATE_VISUAL, FnOut)(dev3, &vis) == S_OK && vis, "CreateVisual A");
    CHECK(VT(dev3_b, DEV_CREATE_VISUAL, FnOut)(dev3_b, &vis_b) == S_OK && vis_b, "CreateVisual B");
    CHECK(VT(dev3, DEV_CREATE_EFFECT_GROUP, FnOut)(dev3, &eg) == S_OK && eg, "CreateEffectGroup A");

    void *anim_ok = make_anim(dev3, 1);
    void *anim_empty = make_anim(dev3, 0);
    void *anim_other = make_anim(dev3_b, 1);

    float nanf_v = strtof("NAN", NULL);
    float inff_v = strtof("INF", NULL);

    /* NULL out-param check on ALL 13 Create*Effect factories */
    for (int slot = DEV3_GAUSSIAN_BLUR; slot <= DEV3_AFFINE_2D; slot++)
        CHECK(VT(dev3, slot, FnOut)(dev3, NULL) == E_INVALIDARG, "CreateEffect slot %d NULL out", slot);

    /* 1. GaussianBlurEffect */
    void *blur = NULL, *blur_b = NULL;
    CHECK(VT(dev3, DEV3_GAUSSIAN_BLUR, FnOut)(dev3, &blur) == S_OK && blur, "CreateGaussianBlurEffect");
    CHECK(VT(dev3_b, DEV3_GAUSSIAN_BLUR, FnOut)(dev3_b, &blur_b) == S_OK && blur_b, "CreateGaussianBlurEffect B");
    check_effect_common("GaussianBlur", blur, &IID_IDCompGaussianBlur, &IID_IDCompShadow, vis, vis_b, eg);
    /* Win11 26100 (sweep101 fuzz.s101_shell_net_com.022/.091): GaussianBlur setters accept negative finite floats and any border mode */
    check_prop_pair("Blur.StdDev", blur, 4, 5, 6.5f, 0.0f, 0, anim_ok, anim_empty, anim_other);
    CHECK(VT(blur, 5, FnSetFloat)(blur, -1.0f) == S_OK, "Blur.SetStandardDeviation(-1.0)");
    CHECK(VT(blur, 6, FnSetUInt)(blur, 0) == S_OK, "Blur.SetBorderMode(SOFT)");
    CHECK(VT(blur, 6, FnSetUInt)(blur, 1) == S_OK, "Blur.SetBorderMode(HARD)");
    CHECK(VT(blur, 6, FnSetUInt)(blur, 99) == S_OK, "Blur.SetBorderMode(99)");

    /* 2. BrightnessEffect */
    void *bright = NULL;
    CHECK(VT(dev3, DEV3_BRIGHTNESS, FnOut)(dev3, &bright) == S_OK && bright, "CreateBrightnessEffect");
    check_effect_common("Brightness", bright, &IID_IDCompBrightness, &IID_IDCompGaussianBlur, vis, vis_b, eg);
    T_Vec2F wp = { 0.9f, 0.8f }, bp = { 0.1f, 0.2f }, bad_pt1 = { -0.1f, 0.5f }, bad_pt2 = { 0.5f, 1.1f }, nan_pt = { nanf_v, 0.5f };
    CHECK(VT(bright, 4, FnSetVec2)(bright, &wp) == S_OK, "Brightness.SetWhitePoint");
    CHECK(VT(bright, 4, FnSetVec2)(bright, NULL) == E_INVALIDARG, "Brightness.SetWhitePoint(NULL)");
    CHECK(VT(bright, 4, FnSetVec2)(bright, &bad_pt1) == E_INVALIDARG, "Brightness.SetWhitePoint(<0)");
    CHECK(VT(bright, 4, FnSetVec2)(bright, &bad_pt2) == E_INVALIDARG, "Brightness.SetWhitePoint(>1)");
    CHECK(VT(bright, 4, FnSetVec2)(bright, &nan_pt) == E_INVALIDARG, "Brightness.SetWhitePoint(NaN)");
    CHECK(VT(bright, 5, FnSetVec2)(bright, &bp) == S_OK, "Brightness.SetBlackPoint");
    CHECK(VT(bright, 5, FnSetVec2)(bright, &bad_pt2) == E_INVALIDARG, "Brightness.SetBlackPoint(>1)");
    check_prop_pair("Brightness.WhiteX", bright, 6, 7, 0.8f, 1.5f, 1, anim_ok, anim_empty, anim_other);
    check_prop_pair("Brightness.WhiteY", bright, 8, 9, 0.7f, -0.5f, 1, anim_ok, anim_empty, anim_other);
    check_prop_pair("Brightness.BlackX", bright, 10, 11, 0.2f, 2.0f, 1, anim_ok, anim_empty, anim_other);
    check_prop_pair("Brightness.BlackY", bright, 12, 13, 0.3f, -1.0f, 1, anim_ok, anim_empty, anim_other);

    /* 3. ColorMatrixEffect */
    void *cm = NULL;
    CHECK(VT(dev3, DEV3_COLOR_MATRIX, FnOut)(dev3, &cm) == S_OK && cm, "CreateColorMatrixEffect");
    check_effect_common("ColorMatrix", cm, &IID_IDCompColorMatrix, &IID_IDCompBrightness, vis, vis_b, eg);
    T_M5x4 m54;
    memset(&m54, 0, sizeof(m54));
    m54.m[0][0] = m54.m[1][1] = m54.m[2][2] = m54.m[3][3] = 1.0f;
    CHECK(VT(cm, 4, FnSetM5x4)(cm, &m54) == S_OK, "ColorMatrix.SetMatrix");
    CHECK(VT(cm, 4, FnSetM5x4)(cm, NULL) == E_INVALIDARG, "ColorMatrix.SetMatrix(NULL)");
    m54.m[4][3] = nanf_v;
    CHECK(VT(cm, 4, FnSetM5x4)(cm, &m54) == E_INVALIDARG, "ColorMatrix.SetMatrix(NaN)");
    CHECK(VT(cm, 6, FnSetMatElemF)(cm, 4, 3, 0.5f) == S_OK, "ColorMatrix.SetMatrixElement(4,3)");
    CHECK(VT(cm, 6, FnSetMatElemF)(cm, 5, 0, 0.5f) == E_INVALIDARG, "ColorMatrix.SetMatrixElement(5,0)");
    CHECK(VT(cm, 6, FnSetMatElemF)(cm, 0, 4, 0.5f) == E_INVALIDARG, "ColorMatrix.SetMatrixElement(0,4)");
    CHECK(VT(cm, 6, FnSetMatElemF)(cm, -1, 0, 0.5f) == E_INVALIDARG, "ColorMatrix.SetMatrixElement(-1,0)");
    CHECK(VT(cm, 6, FnSetMatElemF)(cm, 0, 0, inff_v) == E_INVALIDARG, "ColorMatrix.SetMatrixElement(Inf)");
    CHECK(VT(cm, 5, FnSetMatElemA)(cm, 2, 1, anim_ok) == S_OK, "ColorMatrix.SetMatrixElementA");
    CHECK(VT(cm, 5, FnSetMatElemA)(cm, 5, 0, anim_ok) == E_INVALIDARG, "ColorMatrix.SetMatrixElementA oob");
    CHECK(VT(cm, 5, FnSetMatElemA)(cm, 0, 0, anim_other) == E_INVALIDARG, "ColorMatrix.SetMatrixElementA other");
    CHECK(VT(cm, 7, FnSetUInt)(cm, 0) == E_INVALIDARG, "ColorMatrix.SetAlphaMode(0)");
    CHECK(VT(cm, 7, FnSetUInt)(cm, 1) == S_OK, "ColorMatrix.SetAlphaMode(PREMULTIPLIED)");
    CHECK(VT(cm, 7, FnSetUInt)(cm, 2) == S_OK, "ColorMatrix.SetAlphaMode(STRAIGHT)");
    CHECK(VT(cm, 7, FnSetUInt)(cm, 3) == E_INVALIDARG, "ColorMatrix.SetAlphaMode(3)");
    CHECK(VT(cm, 8, FnSetBool)(cm, TRUE) == S_OK && VT(cm, 8, FnSetBool)(cm, FALSE) == S_OK, "ColorMatrix.SetClampOutput");

    /* 4. ShadowEffect */
    void *sh = NULL;
    CHECK(VT(dev3, DEV3_SHADOW, FnOut)(dev3, &sh) == S_OK && sh, "CreateShadowEffect");
    check_effect_common("Shadow", sh, &IID_IDCompShadow, &IID_IDCompColorMatrix, vis, vis_b, eg);
    check_prop_pair("Shadow.StdDev", sh, 4, 5, 4.0f, -1.0f, 1, anim_ok, anim_empty, anim_other);
    T_Vec4F col = { 0.1f, 0.2f, 0.3f, 0.8f }, col_bad = { 0.1f, nanf_v, 0.3f, 0.8f };
    CHECK(VT(sh, 6, FnSetVec4)(sh, &col) == S_OK, "Shadow.SetColor");
    CHECK(VT(sh, 6, FnSetVec4)(sh, NULL) == E_INVALIDARG, "Shadow.SetColor(NULL)");
    CHECK(VT(sh, 6, FnSetVec4)(sh, &col_bad) == E_INVALIDARG, "Shadow.SetColor(NaN)");
    check_prop_pair("Shadow.Red", sh, 7, 8, 0.5f, 0.0f, 0, anim_ok, anim_empty, anim_other);
    check_prop_pair("Shadow.Green", sh, 9, 10, 0.4f, 0.0f, 0, anim_ok, anim_empty, anim_other);
    check_prop_pair("Shadow.Blue", sh, 11, 12, 0.3f, 0.0f, 0, anim_ok, anim_empty, anim_other);
    check_prop_pair("Shadow.Alpha", sh, 13, 14, 0.9f, 0.0f, 0, anim_ok, anim_empty, anim_other);

    /* 5. HueRotationEffect */
    void *hue = NULL;
    CHECK(VT(dev3, DEV3_HUE_ROTATION, FnOut)(dev3, &hue) == S_OK && hue, "CreateHueRotationEffect");
    check_effect_common("HueRotation", hue, &IID_IDCompHueRotation, &IID_IDCompSaturation, vis, vis_b, eg);
    check_prop_pair("Hue.Angle", hue, 4, 5, 180.0f, 0.0f, 0, anim_ok, anim_empty, anim_other);

    /* 6. SaturationEffect */
    void *sat = NULL;
    CHECK(VT(dev3, DEV3_SATURATION, FnOut)(dev3, &sat) == S_OK && sat, "CreateSaturationEffect");
    check_effect_common("Saturation", sat, &IID_IDCompSaturation, &IID_IDCompHueRotation, vis, vis_b, eg);
    check_prop_pair("Sat.Saturation", sat, 4, 5, 0.75f, -0.25f, 1, anim_ok, anim_empty, anim_other);

    /* 7. TurbulenceEffect */
    void *turb = NULL;
    CHECK(VT(dev3, DEV3_TURBULENCE, FnOut)(dev3, &turb) == S_OK && turb, "CreateTurbulenceEffect");
    check_effect_common("Turbulence", turb, &IID_IDCompTurbulence, &IID_IDCompLinearTransfer, vis, vis_b, eg);
    CHECK(fx_set_input(turb, 0, NULL, 0) == E_INVALIDARG, "Turbulence takes 0 inputs");
    T_Vec2F off = { -10.0f, 20.0f }, freq = { 0.02f, 0.05f }, sz = { 256.0f, 256.0f }, neg2 = { -1.0f, 1.0f };
    CHECK(VT(turb, 4, FnSetVec2)(turb, &off) == S_OK && VT(turb, 4, FnSetVec2)(turb, NULL) == E_INVALIDARG, "Turbulence.SetOffset");
    CHECK(VT(turb, 5, FnSetVec2)(turb, &freq) == S_OK && VT(turb, 5, FnSetVec2)(turb, &neg2) == E_INVALIDARG, "Turbulence.SetBaseFrequency");
    CHECK(VT(turb, 6, FnSetVec2)(turb, &sz) == S_OK && VT(turb, 6, FnSetVec2)(turb, &neg2) == E_INVALIDARG, "Turbulence.SetSize");
    CHECK(VT(turb, 7, FnSetUInt)(turb, 0) == E_INVALIDARG && VT(turb, 7, FnSetUInt)(turb, 1) == S_OK &&
          VT(turb, 7, FnSetUInt)(turb, 15) == S_OK && VT(turb, 7, FnSetUInt)(turb, 16) == E_INVALIDARG, "Turbulence.SetNumOctaves");
    CHECK(VT(turb, 8, FnSetUInt)(turb, 42) == S_OK, "Turbulence.SetSeed");
    CHECK(VT(turb, 9, FnSetUInt)(turb, 0) == S_OK && VT(turb, 9, FnSetUInt)(turb, 1) == S_OK &&
          VT(turb, 9, FnSetUInt)(turb, 2) == E_INVALIDARG, "Turbulence.SetNoise");
    CHECK(VT(turb, 10, FnSetBool)(turb, TRUE) == S_OK, "Turbulence.SetStitchable");

    /* 8. LinearTransferEffect (21 methods) */
    void *lt = NULL;
    CHECK(VT(dev3, DEV3_LINEAR_TRANSFER, FnOut)(dev3, &lt) == S_OK && lt, "CreateLinearTransferEffect");
    check_effect_common("LinearTransfer", lt, &IID_IDCompLinearTransfer, &IID_IDCompTableTransfer, vis, vis_b, eg);
    for (int ch = 0; ch < 4; ch++) {
        int base = 4 + ch * 5;
        check_prop_pair("LinearTransfer.YInt", lt, base, base + 1, 0.1f, 0.0f, 0, anim_ok, anim_empty, anim_other);
        check_prop_pair("LinearTransfer.Slope", lt, base + 2, base + 3, 1.2f, 0.0f, 0, anim_ok, anim_empty, anim_other);
        CHECK(VT(lt, base + 4, FnSetBool)(lt, TRUE) == S_OK && VT(lt, base + 4, FnSetBool)(lt, FALSE) == S_OK,
              "LinearTransfer.Disable ch %d", ch);
    }
    CHECK(VT(lt, 24, FnSetBool)(lt, TRUE) == S_OK, "LinearTransfer.SetClampOutput");

    /* 9. TableTransferEffect (17 methods) */
    void *tt = NULL;
    CHECK(VT(dev3, DEV3_TABLE_TRANSFER, FnOut)(dev3, &tt) == S_OK && tt, "CreateTableTransferEffect");
    check_effect_common("TableTransfer", tt, &IID_IDCompTableTransfer, &IID_IDCompLinearTransfer, vis, vis_b, eg);
    const float tbl_ok[4] = { 0.0f, 0.25f, 0.75f, 1.0f };
    const float tbl_bad[2] = { 0.0f, nanf_v };
    /* default 2-entry table: idx 1 valid, idx 2 invalid */
    CHECK(VT(tt, 14, FnSetTableValF)(tt, 1, 0.9f) == S_OK, "TableTransfer default idx 1");
    CHECK(VT(tt, 14, FnSetTableValF)(tt, 2, 0.9f) == E_INVALIDARG, "TableTransfer default idx 2 oob");
    for (int ch = 0; ch < 4; ch++) {
        CHECK(VT(tt, 4 + ch, FnSetTable)(tt, NULL, 4) == E_INVALIDARG, "TableTransfer.SetTable(NULL) ch %d", ch);
        CHECK(VT(tt, 4 + ch, FnSetTable)(tt, tbl_ok, 0) == E_INVALIDARG, "TableTransfer.SetTable(0) ch %d", ch);
        CHECK(VT(tt, 4 + ch, FnSetTable)(tt, tbl_bad, 2) == E_INVALIDARG, "TableTransfer.SetTable(NaN) ch %d", ch);
        CHECK(VT(tt, 4 + ch, FnSetTable)(tt, tbl_ok, 4) == S_OK, "TableTransfer.SetTable(ok) ch %d", ch);
        CHECK(VT(tt, 8 + ch, FnSetBool)(tt, TRUE) == S_OK, "TableTransfer.SetDisable ch %d", ch);
        int vbase = 13 + ch * 2;
        CHECK(VT(tt, vbase + 1, FnSetTableValF)(tt, 3, 0.8f) == S_OK, "TableTransfer.SetVal(3) ch %d", ch);
        CHECK(VT(tt, vbase + 1, FnSetTableValF)(tt, 4, 0.8f) == E_INVALIDARG, "TableTransfer.SetVal(4 oob) ch %d", ch);
        CHECK(VT(tt, vbase + 1, FnSetTableValF)(tt, 0, nanf_v) == E_INVALIDARG, "TableTransfer.SetVal(NaN) ch %d", ch);
        CHECK(VT(tt, vbase, FnSetTableValA)(tt, 2, anim_ok) == S_OK, "TableTransfer.SetValA(2) ch %d", ch);
        CHECK(VT(tt, vbase, FnSetTableValA)(tt, 4, anim_ok) == E_INVALIDARG, "TableTransfer.SetValA(4 oob) ch %d", ch);
        CHECK(VT(tt, vbase, FnSetTableValA)(tt, 0, anim_other) == E_INVALIDARG, "TableTransfer.SetValA(other) ch %d", ch);
    }
    CHECK(VT(tt, 12, FnSetBool)(tt, TRUE) == S_OK, "TableTransfer.SetClampOutput");

    /* 10. CompositeEffect */
    void *comp = NULL;
    CHECK(VT(dev3, DEV3_COMPOSITE, FnOut)(dev3, &comp) == S_OK && comp, "CreateCompositeEffect");
    check_effect_common("Composite", comp, &IID_IDCompComposite, &IID_IDCompBlend, vis, vis_b, eg);
    CHECK(VT(comp, 4, FnSetUInt)(comp, 0) == S_OK && VT(comp, 4, FnSetUInt)(comp, 12) == S_OK &&
          VT(comp, 4, FnSetUInt)(comp, 13) == E_INVALIDARG, "Composite.SetMode");
    CHECK(fx_set_input(comp, 0, blur, 0) == S_OK && fx_set_input(comp, 3, sat, 0) == S_OK &&
          fx_set_input(comp, 99, NULL, 0) == E_INVALIDARG &&
          fx_set_input(comp, 256, NULL, 0) == E_INVALIDARG, "Composite multi-input");

    /* 11. BlendEffect */
    void *blend = NULL;
    CHECK(VT(dev3, DEV3_BLEND, FnOut)(dev3, &blend) == S_OK && blend, "CreateBlendEffect");
    check_effect_common("Blend", blend, &IID_IDCompBlend, &IID_IDCompComposite, vis, vis_b, eg);
    CHECK(VT(blend, 4, FnSetUInt)(blend, 0) == S_OK && VT(blend, 4, FnSetUInt)(blend, 25) == S_OK &&
          VT(blend, 4, FnSetUInt)(blend, 26) == E_INVALIDARG, "Blend.SetMode");
    CHECK(fx_set_input(blend, 0, blur, 0) == S_OK && fx_set_input(blend, 1, hue, 0) == S_OK &&
          fx_set_input(blend, 2, NULL, 0) == E_INVALIDARG, "Blend 2-input bounds");

    /* 12. ArithmeticCompositeEffect (10 methods) */
    void *arith = NULL;
    CHECK(VT(dev3, DEV3_ARITH_COMPOSITE, FnOut)(dev3, &arith) == S_OK && arith, "CreateArithmeticCompositeEffect");
    check_effect_common("ArithmeticComposite", arith, &IID_IDCompArithComposite, &IID_IDCompAffineTransform, vis, vis_b, eg);
    T_Vec4F coeffs = { 0.5f, 0.25f, 0.25f, 0.0f };
    CHECK(VT(arith, 4, FnSetVec4)(arith, &coeffs) == S_OK && VT(arith, 4, FnSetVec4)(arith, NULL) == E_INVALIDARG, "Arith.SetCoefficients");
    CHECK(VT(arith, 5, FnSetBool)(arith, TRUE) == S_OK, "Arith.SetClampOutput");
    check_prop_pair("Arith.C1", arith, 6, 7, 1.0f, 0.0f, 0, anim_ok, anim_empty, anim_other);
    check_prop_pair("Arith.C2", arith, 8, 9, 0.5f, 0.0f, 0, anim_ok, anim_empty, anim_other);
    check_prop_pair("Arith.C3", arith, 10, 11, 0.25f, 0.0f, 0, anim_ok, anim_empty, anim_other);
    check_prop_pair("Arith.C4", arith, 12, 13, 0.1f, 0.0f, 0, anim_ok, anim_empty, anim_other);
    CHECK(fx_set_input(arith, 0, NULL, 0) == S_OK && fx_set_input(arith, 1, sat, 0) == S_OK &&
          fx_set_input(arith, 2, NULL, 0) == E_INVALIDARG, "Arith 2-input bounds");

    /* 13. AffineTransform2DEffect (7 methods) */
    void *aff = NULL;
    CHECK(VT(dev3, DEV3_AFFINE_2D, FnOut)(dev3, &aff) == S_OK && aff, "CreateAffineTransform2DEffect");
    check_effect_common("AffineTransform2D", aff, &IID_IDCompAffineTransform, &IID_IDCompArithComposite, vis, vis_b, eg);
    CHECK(VT(aff, 4, FnSetUInt)(aff, 0) == S_OK && VT(aff, 4, FnSetUInt)(aff, 5) == S_OK &&
          VT(aff, 4, FnSetUInt)(aff, 6) == E_INVALIDARG, "Affine.SetInterpolationMode");
    CHECK(VT(aff, 5, FnSetUInt)(aff, 0) == S_OK && VT(aff, 5, FnSetUInt)(aff, 1) == S_OK &&
          VT(aff, 5, FnSetUInt)(aff, 2) == E_INVALIDARG, "Affine.SetBorderMode");
    T_M3x2 m32 = { 1.0f, 0.0f, 0.0f, 1.0f, 10.0f, 20.0f };
    CHECK(VT(aff, 6, FnSetM3x2)(aff, &m32) == S_OK && VT(aff, 6, FnSetM3x2)(aff, NULL) == E_INVALIDARG, "Affine.SetTransformMatrix");
    m32.dx = nanf_v;
    CHECK(VT(aff, 6, FnSetM3x2)(aff, &m32) == E_INVALIDARG, "Affine.SetTransformMatrix(NaN)");
    CHECK(VT(aff, 8, FnSetMatElemF)(aff, 2, 1, 5.0f) == S_OK, "Affine.SetMatrixElement(2,1)");
    CHECK(VT(aff, 8, FnSetMatElemF)(aff, 3, 0, 5.0f) == E_INVALIDARG, "Affine.SetMatrixElement(3,0)");
    CHECK(VT(aff, 8, FnSetMatElemF)(aff, 0, 2, 5.0f) == E_INVALIDARG, "Affine.SetMatrixElement(0,2)");
    CHECK(VT(aff, 7, FnSetMatElemA)(aff, 1, 1, anim_ok) == S_OK, "Affine.SetMatrixElementA(1,1)");
    CHECK(VT(aff, 7, FnSetMatElemA)(aff, 3, 0, anim_ok) == E_INVALIDARG, "Affine.SetMatrixElementA oob");
    check_prop_pair("Affine.Sharpness", aff, 9, 10, 0.5f, 1.5f, 1, anim_ok, anim_empty, anim_other);
    CHECK(VT(aff, 10, FnSetFloat)(aff, -0.1f) == E_INVALIDARG, "Affine.Sharpness(<0)");

    /* 14. IDCompositionFilterEffect::SetInput graph, cycle handling, invalid args */
    CHECK(fx_set_input(blur, 0, NULL, 1) == E_INVALIDARG, "SetInput nonzero flags");
    CHECK(fx_set_input(blur, 1, NULL, 0) == E_INVALIDARG, "SetInput 1-input oob");
    /* Win11 26100 (sweep101 fuzz.s101_shell_net_com.003/.022): SetInput accepts cyclic filter inputs (S_OK) */
    CHECK(fx_set_input(blur, 0, blur, 0) == S_OK, "SetInput self-cycle");
    CHECK(fx_set_input(blur, 0, blur_b, 0) == E_INVALIDARG, "SetInput cross-device");
    CHECK(fx_set_input(blur, 0, vis, 0) == E_INVALIDARG, "SetInput non-effect Visual");
    CHECK(fx_set_input(blur, 0, bright, 0) == S_OK, "SetInput blur <- bright");
    CHECK(fx_set_input(bright, 0, blur, 0) == S_OK, "SetInput 2-hop cycle");
    CHECK(fx_set_input(cm, 0, blur, 0) == S_OK, "SetInput cm <- blur <- bright");
    CHECK(fx_set_input(bright, 0, cm, 0) == S_OK, "SetInput 3-hop cycle");
    CHECK(fx_set_input(blur, 0, NULL, 0) == S_OK, "SetInput clear blur");
    CHECK(fx_set_input(cm, 0, NULL, 0) == S_OK, "SetInput clear cm");

    /* Commit visual with chained filter effect */
    CHECK(fx_set_input(blur, 0, sat, 0) == S_OK, "Chain blur <- sat");
    CHECK(VT(vis, VIS_SET_EFFECT, FnSetPtr)(vis, blur) == S_OK, "Visual::SetEffect(chained blur)");
    CHECK(VT(dev3, DEV_COMMIT, FnVoid)(dev3) == S_OK, "Commit with filter effect");

    /* 15. DCompositionCreateSurfaceHandle + DuplicateHandle/CloseHandle + CreateSurfaceFromHandle */
    HANDLE sh_h = NULL, sh_dup = NULL;
    CHECK(pCreateSurfHandle(3, NULL, NULL) == E_INVALIDARG, "CreateSurfaceHandle(NULL out)");
    CHECK(pCreateSurfHandle(0, NULL, &sh_h) == E_INVALIDARG && sh_h == NULL, "CreateSurfaceHandle(0)");
    CHECK(pCreateSurfHandle(0x100u, NULL, &sh_h) == E_INVALIDARG && sh_h == NULL, "CreateSurfaceHandle(0x100)");
    CHECK(pCreateSurfHandle(0x01000000u, NULL, &sh_h) == (HRESULT)0xD0000061u && sh_h == NULL, "CreateSurfaceHandle(ACCESS_SYSTEM_SECURITY)");
    SECURITY_ATTRIBUTES bad_sa = { 4, NULL, FALSE };
    CHECK(pCreateSurfHandle(3, &bad_sa, &sh_h) == E_INVALIDARG && sh_h == NULL, "CreateSurfaceHandle(bad SA)");

    SECURITY_ATTRIBUTES good_sa = { sizeof(SECURITY_ATTRIBUTES), NULL, TRUE };
    CHECK(pCreateSurfHandle(1 /* READ */, NULL, &sh_h) == S_OK && sh_h != NULL, "CreateSurfaceHandle(READ)");
    if (sh_h) { CHECK(CloseHandle(sh_h), "CloseHandle(READ)"); sh_h = NULL; }
    CHECK(pCreateSurfHandle(2 /* WRITE */, NULL, &sh_h) == S_OK && sh_h != NULL, "CreateSurfaceHandle(WRITE)");
    if (sh_h) { CHECK(CloseHandle(sh_h), "CloseHandle(WRITE)"); sh_h = NULL; }
    CHECK(pCreateSurfHandle(3 /* ALL_ACCESS */, &good_sa, &sh_h) == S_OK && sh_h != NULL, "CreateSurfaceHandle(ALL_ACCESS)");

    CHECK(DuplicateHandle(GetCurrentProcess(), sh_h, GetCurrentProcess(), &sh_dup, 0, FALSE, DUPLICATE_SAME_ACCESS) && sh_dup != NULL,
          "DuplicateHandle on surface handle");
    CHECK(CloseHandle(sh_h), "CloseHandle(orig surface handle)");

    /* Invalid handle error paths on CreateSurfaceFromHandle */
    void *surf_desk = NULL, *surf_v1 = NULL;
    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    CHECK(VT(desk, DEVDESK_CREATE_SURFACE_FROM_HANDLE, FnSurfFromHandle)(desk, sh_dup, NULL) == E_POINTER, "CreateSurfaceFromHandle(NULL out)");
    CHECK(VT(desk, DEVDESK_CREATE_SURFACE_FROM_HANDLE, FnSurfFromHandle)(desk, NULL, &surf_desk) == E_HANDLE, "CreateSurfaceFromHandle(NULL h)");
    CHECK(VT(desk, DEVDESK_CREATE_SURFACE_FROM_HANDLE, FnSurfFromHandle)(desk, INVALID_HANDLE_VALUE, &surf_desk) == E_HANDLE, "CreateSurfaceFromHandle(INVALID_HANDLE)");
    CHECK(VT(desk, DEVDESK_CREATE_SURFACE_FROM_HANDLE, FnSurfFromHandle)(desk, ev, &surf_desk) == E_HANDLE, "CreateSurfaceFromHandle(event handle)");
    if (ev) CloseHandle(ev);

    /* Valid round-trip via both IDCompositionDesktopDevice and IDCompositionDevice (v1) */
    CHECK(VT(desk, DEVDESK_CREATE_SURFACE_FROM_HANDLE, FnSurfFromHandle)(desk, sh_dup, &surf_desk) == S_OK && surf_desk != NULL,
          "DesktopDevice::CreateSurfaceFromHandle(dup)");
    CHECK(VT(dev1, DEV1_CREATE_SURFACE_FROM_HANDLE, FnSurfFromHandle)(dev1, sh_dup, &surf_v1) == S_OK && surf_v1 != NULL,
          "Device1::CreateSurfaceFromHandle(dup)");
    CHECK(CloseHandle(sh_dup), "CloseHandle(dup surface handle)");
    /* Closed handle now fails with E_HANDLE */
    void *surf_closed = NULL;
    CHECK(VT(desk, DEVDESK_CREATE_SURFACE_FROM_HANDLE, FnSurfFromHandle)(desk, sh_dup, &surf_closed) == E_HANDLE,
          "CreateSurfaceFromHandle(closed)");

    /* SurfaceHandleContent still alive after handles closed: works on Visual::SetContent and FilterEffect::SetInput */
    CHECK(VT(vis, VIS_SET_CONTENT, FnSetPtr)(vis, surf_desk) == S_OK, "Visual::SetContent(surface handle)");
    CHECK(VT(vis_b, VIS_SET_CONTENT, FnSetPtr)(vis_b, surf_desk) == E_INVALIDARG, "Visual::SetContent cross-device rejected");
    CHECK(fx_set_input(aff, 0, surf_desk, 0) == S_OK, "FilterEffect::SetInput(surface handle)");
    CHECK(fx_set_input(blur_b, 0, surf_desk, 0) == E_INVALIDARG, "FilterEffect::SetInput cross-device surface handle");
    CHECK(VT(dev3, DEV_COMMIT, FnVoid)(dev3) == S_OK, "Commit with surface handle content + effect");
    CHECK(VT(vis, VIS_SET_CONTENT, FnSetPtr)(vis, NULL) == S_OK, "Visual::SetContent(NULL)");
    CHECK(VT(vis, VIS_SET_EFFECT, FnSetPtr)(vis, NULL) == S_OK, "Visual::SetEffect(NULL)");

    /* Release everything cleanly */
    com_rel(surf_desk); com_rel(surf_v1);
    com_rel(blur); com_rel(blur_b); com_rel(bright); com_rel(cm); com_rel(sh);
    com_rel(hue); com_rel(sat); com_rel(turb); com_rel(lt); com_rel(tt);
    com_rel(comp); com_rel(blend); com_rel(arith); com_rel(aff);
    com_rel(anim_ok); com_rel(anim_empty); com_rel(anim_other);
    com_rel(vis); com_rel(vis_b); com_rel(eg);
    com_rel(desk); com_rel(dev3); com_rel(dev1);
    com_rel(dev3_b); com_rel(dev1_b);

    if (g_fails) {
        printf("WAVE_1185 FAIL (%d failures)\n", g_fails);
        return 1;
    }
    printf("WAVE_1185 OK\n");
    return 0;
}
