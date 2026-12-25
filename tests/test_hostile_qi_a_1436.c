/*
 * test_hostile_qi_a_1436.c — Regression test for hostile QueryInterface / raw-vtable
 * downcast type confusion and non-AddRef premature-Release UAFs across:
 *   1. DirectComposition (Visual::SetClip, SetContent, SetOffsetX, SetTransform, SetEffect,
 *      AddVisual, RemoveVisual, CreateTransformGroup, EffectGroup::SetTransform3D,
 *      FilterEffect::SetInput) — hostile QI returning fake struct (including spoofed vptr),
 *      hostile QI returning real live object without AddRef, and real-subclass confusion.
 *   2. DirectWrite (FontFile, FontFace, Font, FontFallback, FontFaceReference, FontSet,
 *      NumberSubstitution) — hostile QI returning fake struct with spoofed vptr, and
 *      hostile QI returning real live object without AddRef.
 *   3. D3D10 Effects (D3D10CreateEffectFromMemory with bogus/hostile ID3D10EffectPool).
 *   4. D3DCompiler Linker (ID3D11Linker::Link, ID3D11FunctionLinkingGraph::CallFunction
 *      and PassValue/PassValueWithSwizzle).
 */
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <initguid.h>
#include <windows.h>
#include <dwrite_3.h>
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

typedef struct { const void **vtbl; } T_Obj;
#define VT(o, idx, ty) ((ty)(((T_Obj *)(o))->vtbl[(idx)]))

typedef HRESULT (STDMETHODCALLTYPE *FnQI)(void *, const GUID *, void **);
typedef ULONG   (STDMETHODCALLTYPE *FnAddRef)(void *);
typedef ULONG   (STDMETHODCALLTYPE *FnRelease)(void *);

static HRESULT com_qi(void *o, const GUID *iid, void **out) { return VT(o, 0, FnQI)(o, iid, out); }
static ULONG   com_addref(void *o) { return VT(o, 1, FnAddRef)(o); }
static ULONG   com_rel(void *o) { return VT(o, 2, FnRelease)(o); }

/* Read current COM refcount without changing it */
static ULONG com_refcount(void *o)
{
    com_addref(o);
    return com_rel(o);
}

/* ================================================================== Hostile COM test doubles */

typedef struct {
    const void *vtbl;
    uint8_t poison[512];
} FakeGuestStruct;

static FakeGuestStruct g_fake_struct;

typedef struct {
    const void **vtbl;
    LONG refs;
    void *qi_target;       /* returned from QueryInterface WITHOUT calling AddRef! */
    LONG qi_calls;
    LONG slot3_calls;      /* e.g. ID3D10EffectPool::AsEffect / IDWriteFontFile::GetReferenceKey */
    LONG other_calls;
} HostileObj;

static HRESULT STDMETHODCALLTYPE hostile_qi(void *self, const GUID *riid, void **out)
{
    HostileObj *h = (HostileObj *)self;
    (void)riid;
    InterlockedIncrement(&h->qi_calls);
    if (!out) return E_POINTER;
    /* Intentionally DO NOT call AddRef on qi_target! */
    *out = h->qi_target;
    return S_OK;
}
static ULONG STDMETHODCALLTYPE hostile_addref(void *self)
{
    HostileObj *h = (HostileObj *)self;
    return (ULONG)InterlockedIncrement(&h->refs);
}
static ULONG STDMETHODCALLTYPE hostile_release(void *self)
{
    HostileObj *h = (HostileObj *)self;
    return (ULONG)InterlockedDecrement(&h->refs);
}
/* Slot 3: used by ID3D10EffectPool::AsEffect() -> returns qi_target; also safe if called as HRESULT */
static void *STDMETHODCALLTYPE hostile_slot3_ptr(void *self)
{
    HostileObj *h = (HostileObj *)self;
    InterlockedIncrement(&h->slot3_calls);
    return h->qi_target;
}
/* Safe generic failing methods for DWrite public COM fallbacks (GetReferenceKey, GetFontFaceIndex, etc.) */
static HRESULT STDMETHODCALLTYPE hostile_fail_hr(void *self)
{
    HostileObj *h = (HostileObj *)self;
    InterlockedIncrement(&h->other_calls);
    return E_FAIL;
}
static UINT32 STDMETHODCALLTYPE hostile_u32_bogus(void *self)
{
    HostileObj *h = (HostileObj *)self;
    InterlockedIncrement(&h->other_calls);
    return 999999u;
}
static HRESULT STDMETHODCALLTYPE hostile_get_ref_key(void *self, const void **key, UINT32 *size)
{
    HostileObj *h = (HostileObj *)self;
    InterlockedIncrement(&h->other_calls);
    if (key) *key = NULL;
    if (size) *size = 0;
    return E_FAIL;
}
static HRESULT STDMETHODCALLTYPE hostile_get_loader(void *self, void **loader)
{
    HostileObj *h = (HostileObj *)self;
    InterlockedIncrement(&h->other_calls);
    if (loader) *loader = NULL;
    return E_FAIL;
}
static HRESULT STDMETHODCALLTYPE hostile_get_font_file(void *self, void **ff)
{
    HostileObj *h = (HostileObj *)self;
    InterlockedIncrement(&h->other_calls);
    if (ff) *ff = NULL;
    return E_FAIL;
}

static const void *g_hostile_vtbl_generic[32] = {
    (const void *)hostile_qi,
    (const void *)hostile_addref,
    (const void *)hostile_release,
    (const void *)hostile_slot3_ptr,
    (const void *)hostile_fail_hr,
    (const void *)hostile_fail_hr,
    (const void *)hostile_fail_hr,
    (const void *)hostile_fail_hr,
    (const void *)hostile_fail_hr,
    (const void *)hostile_fail_hr,
    (const void *)hostile_fail_hr,
    (const void *)hostile_fail_hr,
    (const void *)hostile_fail_hr,
    (const void *)hostile_fail_hr,
    (const void *)hostile_fail_hr,
    (const void *)hostile_fail_hr,
    (const void *)hostile_fail_hr,
    (const void *)hostile_fail_hr,
    (const void *)hostile_fail_hr,
    (const void *)hostile_fail_hr,
    (const void *)hostile_fail_hr,
    (const void *)hostile_fail_hr,
    (const void *)hostile_fail_hr,
    (const void *)hostile_fail_hr,
    (const void *)hostile_fail_hr,
    (const void *)hostile_fail_hr,
    (const void *)hostile_fail_hr,
    (const void *)hostile_fail_hr,
    (const void *)hostile_fail_hr,
    (const void *)hostile_fail_hr,
    (const void *)hostile_fail_hr,
    (const void *)hostile_fail_hr,
};

/* IDWriteFontFile vtable: 0=QI,1=AddRef,2=Release,3=GetReferenceKey,4=GetLoader,5=Analyze */
static const void *g_hostile_vtbl_fontfile[8] = {
    (const void *)hostile_qi,
    (const void *)hostile_addref,
    (const void *)hostile_release,
    (const void *)hostile_get_ref_key,
    (const void *)hostile_get_loader,
    (const void *)hostile_fail_hr,
};

/* IDWriteFontFaceReference vtable: 0=QI,1=AddRef,2=Release,3=CreateFF,4=CreateFFSim,5=Equals,6=GetIndex,7=GetSims,8=GetFontFile */
static const void *g_hostile_vtbl_ffref[16] = {
    (const void *)hostile_qi,
    (const void *)hostile_addref,
    (const void *)hostile_release,
    (const void *)hostile_fail_hr,
    (const void *)hostile_fail_hr,
    (const void *)hostile_fail_hr,
    (const void *)hostile_u32_bogus,
    (const void *)hostile_u32_bogus,
    (const void *)hostile_get_font_file,
};

/* IDWriteFontSet vtable: 0=QI,1=AddRef,2=Release,3=GetFontCount (returns 0 safely) */
static UINT32 STDMETHODCALLTYPE hostile_u32_zero(void *self)
{
    HostileObj *h = (HostileObj *)self;
    InterlockedIncrement(&h->other_calls);
    return 0;
}
static const void *g_hostile_vtbl_fontset[16] = {
    (const void *)hostile_qi,
    (const void *)hostile_addref,
    (const void *)hostile_release,
    (const void *)hostile_u32_zero,
};

static void hostile_init(HostileObj *h, const void **vtbl, void *target)
{
    memset(h, 0, sizeof(*h));
    h->vtbl = vtbl;
    h->refs = 10;
    h->qi_target = target;
}

static void fake_init_spoofing(void *real_obj)
{
    memset(&g_fake_struct, 0x41, sizeof(g_fake_struct));
    if (real_obj) g_fake_struct.vtbl = *(const void *const *)real_obj;
}

/* ================================================================== 1. DirectComposition */

static const GUID IID_IDCompDesktopDevice_ = { 0x5f4633fe, 0x1e08, 0x4cb8, { 0x8c,0x75,0xce,0x24,0x33,0x3f,0x56,0x02 } };
static const GUID IID_IDCompDevice3_       = { 0x0987cb06, 0xf916, 0x48bf, { 0x8d,0x35,0xce,0x76,0x41,0x78,0x1b,0xd9 } };
static const GUID IID_IDCompVisual3_       = { 0x2775f462, 0xb6c1, 0x4015, { 0xb0,0xbe,0xb3,0xe7,0xd6,0xa4,0x97,0x6d } };
static const GUID IID_IDCompClip_          = { 0x64ac3703, 0x9d3f, 0x45ec, { 0xa1,0x09,0x7c,0xac,0x0e,0x7a,0x13,0xa7 } };
static const GUID IID_IDCompTransform3D_   = { 0x71185722, 0x246b, 0x41f2, { 0xaa,0xd1,0x04,0x43,0xf7,0xf4,0xbf,0xc2 } };
static const GUID IID_IDCompFilterEffect_  = { 0x30c421d5, 0x8cb2, 0x4e9f, { 0xb1,0x33,0x37,0xbe,0x27,0x0d,0x4a,0xc2 } };

typedef HRESULT (WINAPI *FnDCompCreate2)(void *, const GUID *, void **);
typedef HRESULT (WINAPI *FnDCompCreateSurfHandle)(DWORD, void *, HANDLE *);
typedef HRESULT (STDMETHODCALLTYPE *FnOut)(void *, void **);
typedef HRESULT (STDMETHODCALLTYPE *FnSetPtr)(void *, void *);
typedef HRESULT (STDMETHODCALLTYPE *FnAddVis)(void *, void *, BOOL, void *);
typedef HRESULT (STDMETHODCALLTYPE *FnSurfFromHandle)(void *, HANDLE, void **);
typedef HRESULT (STDMETHODCALLTYPE *FnCreateXformGroup)(void *, void **, UINT, void **);
typedef HRESULT (STDMETHODCALLTYPE *FnAnimCubic)(void *, double, float, float, float, float);
typedef HRESULT (STDMETHODCALLTYPE *FnAnimEnd)(void *, double, float);
typedef HRESULT (STDMETHODCALLTYPE *FnSetInput)(void *, UINT, void *, UINT);

static void test_dcomp(void)
{
    HMODULE hm = LoadLibraryA("dcomp.dll");
    CHECK(hm != NULL, "LoadLibrary(dcomp.dll)");
    if (!hm) return;

    FnDCompCreate2 pCreate2 = (FnDCompCreate2)(void *)GetProcAddress(hm, "DCompositionCreateDevice2");
    FnDCompCreateSurfHandle pSurfHandle = (FnDCompCreateSurfHandle)(void *)GetProcAddress(hm, "DCompositionCreateSurfaceHandle");
    CHECK(pCreate2 != NULL && pSurfHandle != NULL, "dcomp exports");
    if (!pCreate2 || !pSurfHandle) return;

    void *dev = NULL, *dev3 = NULL;
    HRESULT hr = pCreate2(NULL, &IID_IDCompDesktopDevice_, &dev);
    CHECK(hr == S_OK && dev != NULL, "DCompositionCreateDevice2(NULL, Desktop) hr=%#lx", (unsigned long)hr);
    if (!dev) return;

    hr = com_qi(dev, &IID_IDCompDevice3_, &dev3);
    CHECK(hr == S_OK && dev3 != NULL, "QI IDCompositionDevice3 hr=%#lx", (unsigned long)hr);

    void *vis = NULL, *vis2 = NULL, *clip = NULL, *anim = NULL, *xf2 = NULL, *xf3 = NULL;
    void *eg = NULL, *blur = NULL, *sh = NULL;
    HANDLE hsurf = NULL;

    CHECK(VT(dev, 6, FnOut)(dev, &vis) == S_OK && vis, "CreateVisual 1");
    CHECK(VT(dev, 6, FnOut)(dev, &vis2) == S_OK && vis2, "CreateVisual 2");
    CHECK(VT(dev, 22, FnOut)(dev, &clip) == S_OK && clip, "CreateRectangleClip");
    CHECK(VT(dev, 23, FnOut)(dev, &anim) == S_OK && anim, "CreateAnimation");
    CHECK(VT(dev, 10, FnOut)(dev, &xf2) == S_OK && xf2, "CreateTranslateTransform");
    CHECK(VT(dev, 16, FnOut)(dev, &xf3) == S_OK && xf3, "CreateTranslateTransform3D");
    CHECK(VT(dev, 21, FnOut)(dev, &eg) == S_OK && eg, "CreateEffectGroup");
    if (dev3) CHECK(VT(dev3, 24, FnOut)(dev3, &blur) == S_OK && blur, "CreateGaussianBlurEffect");
    CHECK(pSurfHandle(3, NULL, &hsurf) == S_OK && hsurf, "DCompositionCreateSurfaceHandle");
    if (hsurf) {
        CHECK(VT(dev, 25, FnSurfFromHandle)(dev, hsurf, &sh) == S_OK && sh, "CreateSurfaceFromHandle");
        CloseHandle(hsurf);
    }
    if (anim) {
        CHECK(VT(anim, 5, FnAnimCubic)(anim, 0.0, 0.0f, 1.0f, 0.0f, 0.0f) == S_OK, "Anim::AddCubic");
        CHECK(VT(anim, 8, FnAnimEnd)(anim, 1.0, 1.0f) == S_OK, "Anim::End");
    }

    /* Positive sanity checks */
    CHECK(VT(vis, 13, FnSetPtr)(vis, clip) == S_OK, "SetClipO(real clip)");
    CHECK(VT(vis, 13, FnSetPtr)(vis, NULL) == S_OK, "SetClipO(NULL)");
    CHECK(VT(vis, 15, FnSetPtr)(vis, sh) == S_OK, "SetContent(real SurfaceHandle)");
    CHECK(VT(vis, 15, FnSetPtr)(vis, NULL) == S_OK, "SetContent(NULL)");
    CHECK(VT(vis, 3, FnSetPtr)(vis, anim) == S_OK, "SetOffsetXA(real anim)");
    CHECK(VT(vis, 7, FnSetPtr)(vis, xf2) == S_OK, "SetTransformO(real xf2)");
    CHECK(VT(vis, 7, FnSetPtr)(vis, NULL) == S_OK, "SetTransformO(NULL)");
    CHECK(VT(vis, 10, FnSetPtr)(vis, eg) == S_OK, "SetEffect(real eg)");
    if (blur) CHECK(VT(vis, 10, FnSetPtr)(vis, blur) == S_OK, "SetEffect(real blur)");
    CHECK(VT(vis, 10, FnSetPtr)(vis, NULL) == S_OK, "SetEffect(NULL)");
    CHECK(VT(vis, 16, FnAddVis)(vis, vis2, TRUE, NULL) == S_OK, "AddVisual(real vis2)");
    CHECK(VT(vis, 17, FnSetPtr)(vis, vis2) == S_OK, "RemoveVisual(real vis2)");
    CHECK(VT(eg, 5, FnSetPtr)(eg, xf3) == S_OK, "EffectGroup::SetTransform3D(real xf3)");
    CHECK(VT(eg, 5, FnSetPtr)(eg, NULL) == S_OK, "EffectGroup::SetTransform3D(NULL)");
    if (blur) {
        CHECK(VT(blur, 3, FnSetInput)(blur, 0, sh, 0) == S_OK, "Blur::SetInput(real sh)");
        CHECK(VT(blur, 3, FnSetInput)(blur, 0, NULL, 0) == S_OK, "Blur::SetInput(NULL)");
    }
    void *tg = NULL;
    void *xarr[1] = { xf2 };
    CHECK(VT(dev, 15, FnCreateXformGroup)(dev, xarr, 1, &tg) == S_OK && tg, "CreateTransformGroup(real xf2)");
    if (tg) com_rel(tg);

    /* Secondary-QI positive checks: QI'd base/derived interfaces work in setters and groups */
    {
        void *vis2_v3 = NULL, *clip_base = NULL, *xf3_base = NULL, *blur_fe = NULL, *blur2 = NULL;
        CHECK(com_qi(vis2, &IID_IDCompVisual3_, &vis2_v3) == S_OK && vis2_v3, "QI IDCompositionVisual3");
        CHECK(com_qi(clip, &IID_IDCompClip_, &clip_base) == S_OK && clip_base, "QI IDCompositionClip");
        CHECK(com_qi(xf3, &IID_IDCompTransform3D_, &xf3_base) == S_OK && xf3_base, "QI IDCompositionTransform3D");
        if (vis2_v3) {
            CHECK(VT(vis, 16, FnAddVis)(vis, vis2_v3, TRUE, NULL) == S_OK, "AddVisual(QI Visual3)");
            CHECK(VT(vis, 17, FnSetPtr)(vis, vis2_v3) == S_OK, "RemoveVisual(QI Visual3)");
            com_rel(vis2_v3);
        }
        if (clip_base) {
            CHECK(VT(vis, 13, FnSetPtr)(vis, clip_base) == S_OK, "SetClipO(QI Clip)");
            CHECK(VT(vis, 13, FnSetPtr)(vis, NULL) == S_OK, "SetClipO(NULL) after QI Clip");
            com_rel(clip_base);
        }
        if (xf3_base) {
            void *tg3 = NULL;
            void *x3arr[1] = { xf3_base };
            CHECK(VT(eg, 5, FnSetPtr)(eg, xf3_base) == S_OK, "EffectGroup::SetTransform3D(QI Transform3D)");
            CHECK(VT(eg, 5, FnSetPtr)(eg, NULL) == S_OK, "EffectGroup::SetTransform3D(NULL)");
            CHECK(VT(dev, 20, FnCreateXformGroup)(dev, x3arr, 1, &tg3) == S_OK && tg3, "CreateTransform3DGroup(QI Transform3D)");
            if (tg3) com_rel(tg3);
            com_rel(xf3_base);
        }
        if (blur && dev3) {
            CHECK(com_qi(blur, &IID_IDCompFilterEffect_, &blur_fe) == S_OK && blur_fe, "QI IDCompositionFilterEffect");
            CHECK(VT(dev3, 24, FnOut)(dev3, &blur2) == S_OK && blur2, "CreateGaussianBlurEffect 2");
            if (blur_fe) {
                CHECK(VT(vis, 10, FnSetPtr)(vis, blur_fe) == S_OK, "SetEffect(QI FilterEffect)");
                CHECK(VT(vis, 10, FnSetPtr)(vis, NULL) == S_OK, "SetEffect(NULL)");
                if (blur2) {
                    CHECK(VT(blur2, 3, FnSetInput)(blur2, 0, blur_fe, 0) == S_OK, "Blur2::SetInput(QI FilterEffect)");
                    CHECK(VT(blur2, 3, FnSetInput)(blur2, 0, NULL, 0) == S_OK, "Blur2::SetInput(NULL)");
                }
                com_rel(blur_fe);
            }
            if (blur2) com_rel(blur2);
        }
    }

    /* Real-subclass confusion checks */
    CHECK(VT(vis, 13, FnSetPtr)(vis, vis2) == E_INVALIDARG, "SetClipO(Visual) rejected");
    CHECK(VT(vis, 13, FnSetPtr)(vis, sh) == E_INVALIDARG, "SetClipO(SurfaceHandle) rejected");
    CHECK(VT(vis, 13, FnSetPtr)(vis, eg) == E_INVALIDARG, "SetClipO(EffectGroup) rejected");
    CHECK(VT(vis, 15, FnSetPtr)(vis, clip) == E_INVALIDARG, "SetContent(RectClip) rejected");
    CHECK(VT(vis, 15, FnSetPtr)(vis, vis2) == E_INVALIDARG, "SetContent(Visual) rejected");
    CHECK(VT(vis, 15, FnSetPtr)(vis, anim) == E_INVALIDARG, "SetContent(Animation) rejected");
    CHECK(VT(vis, 10, FnSetPtr)(vis, clip) == E_INVALIDARG, "SetEffect(RectClip) rejected");
    CHECK(VT(vis, 7, FnSetPtr)(vis, clip) == E_INVALIDARG, "SetTransformO(RectClip) rejected");
    CHECK(VT(vis, 3, FnSetPtr)(vis, clip) == E_INVALIDARG, "SetOffsetXA(RectClip) rejected");
    CHECK(VT(vis, 16, FnAddVis)(vis, clip, TRUE, NULL) == E_INVALIDARG, "AddVisual(RectClip) rejected");
    CHECK(VT(vis, 17, FnSetPtr)(vis, clip) == E_INVALIDARG, "RemoveVisual(RectClip) rejected");
    CHECK(VT(eg, 5, FnSetPtr)(eg, clip) == E_INVALIDARG, "EffectGroup::SetTransform3D(RectClip) rejected");
    if (blur) {
        CHECK(VT(blur, 3, FnSetInput)(blur, 0, clip, 0) == E_INVALIDARG, "Blur::SetInput(RectClip) rejected");
        CHECK(VT(blur, 3, FnSetInput)(blur, 0, vis2, 0) == E_INVALIDARG, "Blur::SetInput(Visual) rejected");
    }

    /* Bogus unmapped pointer */
    void *bogus = (void *)(uintptr_t)0xdeadbeef;
    CHECK(VT(vis, 13, FnSetPtr)(vis, bogus) == E_INVALIDARG, "SetClipO(bogus)");
    CHECK(VT(vis, 15, FnSetPtr)(vis, bogus) == E_INVALIDARG, "SetContent(bogus)");
    CHECK(VT(vis, 10, FnSetPtr)(vis, bogus) == E_INVALIDARG, "SetEffect(bogus)");

    /* HostileFakeObj (spoofing real vtable!) and HostileNoAddRefObj (returning real live object without AddRef!) */
    HostileObj hfake, hreal;

    /* 1a. RectClip */
    fake_init_spoofing(clip);
    hostile_init(&hfake, g_hostile_vtbl_generic, &g_fake_struct);
    hostile_init(&hreal, g_hostile_vtbl_generic, clip);
    ULONG rc_before = com_refcount(clip);
    CHECK(VT(vis, 13, FnSetPtr)(vis, &hfake) == E_INVALIDARG && hfake.qi_calls == 0, "SetClipO(hostile fake)");
    CHECK(VT(vis, 13, FnSetPtr)(vis, &hreal) == E_INVALIDARG && hreal.qi_calls == 0, "SetClipO(hostile no-AddRef)");
    CHECK(com_refcount(clip) == rc_before, "clip refcount unchanged (%lu vs %lu)", (unsigned long)com_refcount(clip), (unsigned long)rc_before);

    /* 1b. SurfaceHandleContent via Visual::SetContent and FilterEffect::SetInput */
    fake_init_spoofing(sh);
    hostile_init(&hfake, g_hostile_vtbl_generic, &g_fake_struct);
    hostile_init(&hreal, g_hostile_vtbl_generic, sh);
    rc_before = com_refcount(sh);
    CHECK(VT(vis, 15, FnSetPtr)(vis, &hfake) == E_INVALIDARG && hfake.qi_calls == 0, "SetContent(hostile fake)");
    CHECK(VT(vis, 15, FnSetPtr)(vis, &hreal) == E_INVALIDARG && hreal.qi_calls == 0, "SetContent(hostile no-AddRef)");
    if (blur) {
        CHECK(VT(blur, 3, FnSetInput)(blur, 0, &hfake, 0) == E_INVALIDARG && hfake.qi_calls == 0, "SetInput(hostile fake)");
        CHECK(VT(blur, 3, FnSetInput)(blur, 0, &hreal, 0) == E_INVALIDARG && hreal.qi_calls == 0, "SetInput(hostile no-AddRef)");
    }
    CHECK(com_refcount(sh) == rc_before, "sh refcount unchanged");

    /* 1c. Animation */
    fake_init_spoofing(anim);
    hostile_init(&hfake, g_hostile_vtbl_generic, &g_fake_struct);
    hostile_init(&hreal, g_hostile_vtbl_generic, anim);
    rc_before = com_refcount(anim);
    CHECK(VT(vis, 3, FnSetPtr)(vis, &hfake) == E_INVALIDARG && hfake.qi_calls == 0, "SetOffsetXA(hostile fake)");
    CHECK(VT(vis, 3, FnSetPtr)(vis, &hreal) == E_INVALIDARG && hreal.qi_calls == 0, "SetOffsetXA(hostile no-AddRef)");
    CHECK(com_refcount(anim) == rc_before, "anim refcount unchanged");

    /* 1d. Xform */
    fake_init_spoofing(xf2);
    hostile_init(&hfake, g_hostile_vtbl_generic, &g_fake_struct);
    hostile_init(&hreal, g_hostile_vtbl_generic, xf2);
    rc_before = com_refcount(xf2);
    CHECK(VT(vis, 7, FnSetPtr)(vis, &hfake) == E_INVALIDARG && hfake.qi_calls == 0, "SetTransformO(hostile fake)");
    CHECK(VT(vis, 7, FnSetPtr)(vis, &hreal) == E_INVALIDARG && hreal.qi_calls == 0, "SetTransformO(hostile no-AddRef)");
    void *harr[1] = { &hreal };
    tg = NULL;
    CHECK(VT(dev, 15, FnCreateXformGroup)(dev, harr, 1, &tg) == E_INVALIDARG && !tg && hreal.qi_calls == 0, "CreateTransformGroup(hostile)");
    CHECK(com_refcount(xf2) == rc_before, "xf2 refcount unchanged");

    /* 1e. EffectGroup & FilterEffect */
    fake_init_spoofing(eg);
    hostile_init(&hfake, g_hostile_vtbl_generic, &g_fake_struct);
    hostile_init(&hreal, g_hostile_vtbl_generic, eg);
    rc_before = com_refcount(eg);
    CHECK(VT(vis, 10, FnSetPtr)(vis, &hfake) == E_INVALIDARG && hfake.qi_calls == 0, "SetEffect(hostile fake eg)");
    CHECK(VT(vis, 10, FnSetPtr)(vis, &hreal) == E_INVALIDARG && hreal.qi_calls == 0, "SetEffect(hostile no-AddRef eg)");
    CHECK(com_refcount(eg) == rc_before, "eg refcount unchanged");

    if (blur) {
        fake_init_spoofing(blur);
        hostile_init(&hfake, g_hostile_vtbl_generic, &g_fake_struct);
        hostile_init(&hreal, g_hostile_vtbl_generic, blur);
        rc_before = com_refcount(blur);
        CHECK(VT(vis, 10, FnSetPtr)(vis, &hfake) == E_INVALIDARG && hfake.qi_calls == 0, "SetEffect(hostile fake blur)");
        CHECK(VT(vis, 10, FnSetPtr)(vis, &hreal) == E_INVALIDARG && hreal.qi_calls == 0, "SetEffect(hostile no-AddRef blur)");
        CHECK(VT(blur, 3, FnSetInput)(blur, 0, &hreal, 0) == E_INVALIDARG && hreal.qi_calls == 0, "SetInput(hostile no-AddRef blur)");
        CHECK(com_refcount(blur) == rc_before, "blur refcount unchanged");
    }

    /* 1f. Visual */
    fake_init_spoofing(vis2);
    hostile_init(&hfake, g_hostile_vtbl_generic, &g_fake_struct);
    hostile_init(&hreal, g_hostile_vtbl_generic, vis2);
    rc_before = com_refcount(vis2);
    CHECK(VT(vis, 16, FnAddVis)(vis, &hfake, TRUE, NULL) == E_INVALIDARG && hfake.qi_calls == 0, "AddVisual(hostile fake)");
    CHECK(VT(vis, 16, FnAddVis)(vis, &hreal, TRUE, NULL) == E_INVALIDARG && hreal.qi_calls == 0, "AddVisual(hostile no-AddRef)");
    CHECK(VT(vis, 17, FnSetPtr)(vis, &hreal) == E_INVALIDARG && hreal.qi_calls == 0, "RemoveVisual(hostile no-AddRef)");
    CHECK(com_refcount(vis2) == rc_before, "vis2 refcount unchanged");

    if (sh) com_rel(sh);
    if (blur) com_rel(blur);
    if (eg) com_rel(eg);
    if (xf3) com_rel(xf3);
    if (xf2) com_rel(xf2);
    if (anim) com_rel(anim);
    if (clip) com_rel(clip);
    if (vis2) com_rel(vis2);
    if (vis) com_rel(vis);
    if (dev3) com_rel(dev3);
    com_rel(dev);
}

/* ================================================================== 2. DirectWrite */

typedef HRESULT (WINAPI *FnDWriteCreateFactory)(int, const GUID *, void **);

static void test_dwrite(void)
{
    HMODULE hm = LoadLibraryA("dwrite.dll");
    CHECK(hm != NULL, "LoadLibrary(dwrite.dll)");
    if (!hm) return;
    FnDWriteCreateFactory pCreate = (FnDWriteCreateFactory)(void *)GetProcAddress(hm, "DWriteCreateFactory");
    CHECK(pCreate != NULL, "DWriteCreateFactory export");
    if (!pCreate) return;

    IDWriteFactory3 *fac = NULL;
    HRESULT hr = pCreate(DWRITE_FACTORY_TYPE_SHARED, &IID_IDWriteFactory3, (void **)&fac);
    CHECK(hr == S_OK && fac != NULL, "DWriteCreateFactory(IDWriteFactory3) hr=%#lx", (unsigned long)hr);
    if (!fac) return;

    /* Obtain real live Font, FontFace, FontFile, FontFaceReference, FontSet, FontFallback, NumberSubstitution */
    IDWriteFontCollection *coll = NULL;
    IDWriteFontFamily *fam = NULL;
    IDWriteFont *font = NULL;
    IDWriteFont3 *font3 = NULL;
    IDWriteFontFace *face = NULL;
    IDWriteFontFace5 *face5 = NULL;
    IDWriteFontFile *ffile = NULL;
    IDWriteFontFaceReference *ffref = NULL;
    IDWriteFontSet *fset = NULL;
    IDWriteFontFallback *fb = NULL;
    IDWriteNumberSubstitution *ns = NULL;
    IDWriteTextAnalyzer *ta = NULL;

    CHECK(IDWriteFactory_GetSystemFontCollection((IDWriteFactory *)fac, &coll, FALSE) == S_OK && coll, "GetSystemFontCollection");
    if (coll && IDWriteFontCollection_GetFontFamilyCount(coll) > 0) {
        CHECK(IDWriteFontCollection_GetFontFamily(coll, 0, &fam) == S_OK && fam, "GetFontFamily(0)");
    }
    if (fam && IDWriteFontFamily_GetFontCount(fam) > 0) {
        CHECK(IDWriteFontFamily_GetFont(fam, 0, &font) == S_OK && font, "GetFont(0)");
    }
    if (font) {
        CHECK(IDWriteFont_QueryInterface(font, &IID_IDWriteFont3, (void **)&font3) == S_OK && font3, "QI IDWriteFont3");
        CHECK(IDWriteFont_CreateFontFace(font, &face) == S_OK && face, "CreateFontFace");
    }
    if (face) {
        CHECK(IDWriteFontFace_QueryInterface(face, &IID_IDWriteFontFace5, (void **)&face5) == S_OK && face5, "QI IDWriteFontFace5");
        UINT32 nfiles = 1;
        CHECK(IDWriteFontFace_GetFiles(face, &nfiles, &ffile) == S_OK && ffile, "FontFace::GetFiles");
    }
    if (font3) {
        CHECK(IDWriteFont3_GetFontFaceReference(font3, &ffref) == S_OK && ffref, "Font3::GetFontFaceReference");
    }
    CHECK(IDWriteFactory3_GetSystemFontSet(fac, &fset) == S_OK && fset, "GetSystemFontSet");
    CHECK(IDWriteFactory3_GetSystemFontFallback(fac, &fb) == S_OK && fb, "GetSystemFontFallback");
    CHECK(IDWriteFactory3_CreateNumberSubstitution(fac, DWRITE_NUMBER_SUBSTITUTION_METHOD_CONTEXTUAL, L"ar-SA", FALSE, &ns) == S_OK && ns, "CreateNumberSubstitution");
    CHECK(IDWriteFactory3_CreateTextAnalyzer(fac, &ta) == S_OK && ta, "CreateTextAnalyzer");

    HostileObj hfake, hreal;

    /* 2a. FontFallback via FontFallbackBuilder::AddMappings */
    if (fb) {
        IDWriteFontFallbackBuilder *fbb = NULL;
        CHECK(IDWriteFactory3_CreateFontFallbackBuilder(fac, &fbb) == S_OK && fbb, "CreateFontFallbackBuilder");
        if (fbb) {
            CHECK(IDWriteFontFallbackBuilder_AddMappings(fbb, fb) == S_OK, "AddMappings(real fb)");
            fake_init_spoofing(fb);
            hostile_init(&hfake, g_hostile_vtbl_generic, &g_fake_struct);
            hostile_init(&hreal, g_hostile_vtbl_generic, fb);
            ULONG rc = com_refcount(fb);
            CHECK(IDWriteFontFallbackBuilder_AddMappings(fbb, (IDWriteFontFallback *)&hfake) == E_INVALIDARG && hfake.qi_calls == 0, "AddMappings(hostile fake)");
            CHECK(IDWriteFontFallbackBuilder_AddMappings(fbb, (IDWriteFontFallback *)&hreal) == E_INVALIDARG && hreal.qi_calls == 0, "AddMappings(hostile no-AddRef)");
            CHECK(com_refcount(fb) == rc, "fb refcount unchanged (%lu vs %lu)", (unsigned long)com_refcount(fb), (unsigned long)rc);
            IDWriteFontFallbackBuilder_Release(fbb);
        }
    }

    /* 2b. Font via IDWriteFont3::Equals */
    if (font3 && font) {
        CHECK(IDWriteFont3_Equals(font3, font) == TRUE, "Font3::Equals(self)");
        fake_init_spoofing(font);
        hostile_init(&hfake, g_hostile_vtbl_generic, &g_fake_struct);
        hostile_init(&hreal, g_hostile_vtbl_generic, font);
        ULONG rc = com_refcount(font);
        CHECK(IDWriteFont3_Equals(font3, (IDWriteFont *)&hfake) == FALSE && hfake.qi_calls == 0, "Font3::Equals(hostile fake)");
        CHECK(IDWriteFont3_Equals(font3, (IDWriteFont *)&hreal) == FALSE && hreal.qi_calls == 0, "Font3::Equals(hostile no-AddRef)");
        CHECK(com_refcount(font) == rc, "font refcount unchanged");
    }

    /* 2c. FontFace via IDWriteFontFace5::Equals */
    if (face5 && face) {
        CHECK(IDWriteFontFace5_Equals(face5, face) == TRUE, "FontFace5::Equals(self)");
        fake_init_spoofing(face);
        hostile_init(&hfake, g_hostile_vtbl_generic, &g_fake_struct);
        hostile_init(&hreal, g_hostile_vtbl_generic, face);
        ULONG rc = com_refcount(face);
        CHECK(IDWriteFontFace5_Equals(face5, (IDWriteFontFace *)&hfake) == FALSE && hfake.qi_calls == 0, "FontFace5::Equals(hostile fake)");
        CHECK(IDWriteFontFace5_Equals(face5, (IDWriteFontFace *)&hreal) == FALSE && hreal.qi_calls == 0, "FontFace5::Equals(hostile no-AddRef)");
        CHECK(com_refcount(face) == rc, "face refcount unchanged");
    }

    /* 2d. FontFile via IDWriteFactory::CreateFontFace */
    if (ffile) {
        fake_init_spoofing(ffile);
        hostile_init(&hfake, g_hostile_vtbl_fontfile, &g_fake_struct);
        hostile_init(&hreal, g_hostile_vtbl_fontfile, ffile);
        ULONG rc = com_refcount(ffile);
        IDWriteFontFace *outf = NULL;
        IDWriteFontFile *arr_fake[1] = { (IDWriteFontFile *)&hfake };
        IDWriteFontFile *arr_real[1] = { (IDWriteFontFile *)&hreal };
        hr = IDWriteFactory3_CreateFontFace(fac, DWRITE_FONT_FACE_TYPE_TRUETYPE, 1, arr_fake, 0, DWRITE_FONT_SIMULATIONS_NONE, &outf);
        CHECK(FAILED(hr) && !outf && hfake.qi_calls == 0, "CreateFontFace(hostile fake file) hr=%#lx qi=%ld", (unsigned long)hr, (long)hfake.qi_calls);
        hr = IDWriteFactory3_CreateFontFace(fac, DWRITE_FONT_FACE_TYPE_TRUETYPE, 1, arr_real, 0, DWRITE_FONT_SIMULATIONS_NONE, &outf);
        CHECK(FAILED(hr) && !outf && hreal.qi_calls == 0, "CreateFontFace(hostile no-AddRef file) hr=%#lx qi=%ld", (unsigned long)hr, (long)hreal.qi_calls);
        CHECK(com_refcount(ffile) == rc, "ffile refcount unchanged");
    }

    /* 2e. FontFaceReference via IDWriteFontFaceReference::Equals */
    if (ffref) {
        CHECK(IDWriteFontFaceReference_Equals(ffref, ffref) == TRUE, "FontFaceReference::Equals(self)");
        fake_init_spoofing(ffref);
        hostile_init(&hfake, g_hostile_vtbl_ffref, &g_fake_struct);
        hostile_init(&hreal, g_hostile_vtbl_ffref, ffref);
        ULONG rc = com_refcount(ffref);
        CHECK(IDWriteFontFaceReference_Equals(ffref, (IDWriteFontFaceReference *)&hfake) == FALSE, "FontFaceRef::Equals(hostile fake)");
        CHECK(IDWriteFontFaceReference_Equals(ffref, (IDWriteFontFaceReference *)&hreal) == FALSE, "FontFaceRef::Equals(hostile no-AddRef)");
        CHECK(com_refcount(ffref) == rc, "ffref refcount unchanged (%lu vs %lu)", (unsigned long)com_refcount(ffref), (unsigned long)rc);
    }

    /* 2f. FontSet via IDWriteFontSetBuilder::AddFontSet */
    if (fset) {
        IDWriteFontSetBuilder *fsb = NULL;
        CHECK(IDWriteFactory3_CreateFontSetBuilder(fac, &fsb) == S_OK && fsb, "CreateFontSetBuilder");
        if (fsb) {
            CHECK(IDWriteFontSetBuilder_AddFontSet(fsb, fset) == S_OK, "AddFontSet(real fset)");
            fake_init_spoofing(fset);
            hostile_init(&hfake, g_hostile_vtbl_fontset, &g_fake_struct);
            hostile_init(&hreal, g_hostile_vtbl_fontset, fset);
            ULONG rc = com_refcount(fset);
            IDWriteFontSetBuilder_AddFontSet(fsb, (IDWriteFontSet *)&hfake);
            IDWriteFontSetBuilder_AddFontSet(fsb, (IDWriteFontSet *)&hreal);
            CHECK(hfake.qi_calls == 0 && hreal.qi_calls == 0, "AddFontSet never called hostile QI");
            CHECK(com_refcount(fset) == rc, "fset refcount unchanged");
            IDWriteFontSetBuilder_Release(fsb);
        }
    }

    /* 2g. NumberSubstitution via IDWriteTextAnalyzer::GetGlyphs */
    if (ta && face && ns) {
        static const WCHAR txt[] = L"123";
        DWRITE_SCRIPT_ANALYSIS sa = { 0, DWRITE_SCRIPT_SHAPES_DEFAULT };
        UINT16 clust[8], glyphs[8];
        DWRITE_SHAPING_TEXT_PROPERTIES tprops[8];
        DWRITE_SHAPING_GLYPH_PROPERTIES gprops[8];
        UINT32 actual = 0;

        fake_init_spoofing(ns);
        hostile_init(&hfake, g_hostile_vtbl_generic, &g_fake_struct);
        hostile_init(&hreal, g_hostile_vtbl_generic, ns);
        ULONG rc = com_refcount(ns);
        hr = IDWriteTextAnalyzer_GetGlyphs(ta, txt, 3, face, FALSE, FALSE, &sa, L"ar-SA",
            (IDWriteNumberSubstitution *)&hfake, NULL, NULL, 0, 8, clust, tprops, glyphs, gprops, &actual);
        CHECK(hr == S_OK && hfake.qi_calls == 0, "GetGlyphs(hostile fake ns) hr=%#lx qi=%ld", (unsigned long)hr, (long)hfake.qi_calls);
        hr = IDWriteTextAnalyzer_GetGlyphs(ta, txt, 3, face, FALSE, FALSE, &sa, L"ar-SA",
            (IDWriteNumberSubstitution *)&hreal, NULL, NULL, 0, 8, clust, tprops, glyphs, gprops, &actual);
        CHECK(hr == S_OK && hreal.qi_calls == 0, "GetGlyphs(hostile no-AddRef ns) hr=%#lx qi=%ld", (unsigned long)hr, (long)hreal.qi_calls);
        CHECK(com_refcount(ns) == rc, "ns refcount unchanged");
    }

    if (ta) IDWriteTextAnalyzer_Release(ta);
    if (ns) IDWriteNumberSubstitution_Release(ns);
    if (fb) IDWriteFontFallback_Release(fb);
    if (fset) IDWriteFontSet_Release(fset);
    if (ffref) IDWriteFontFaceReference_Release(ffref);
    if (ffile) IDWriteFontFile_Release(ffile);
    if (face5) IDWriteFontFace5_Release(face5);
    if (face) IDWriteFontFace_Release(face);
    if (font3) IDWriteFont3_Release(font3);
    if (font) IDWriteFont_Release(font);
    if (fam) IDWriteFontFamily_Release(fam);
    if (coll) IDWriteFontCollection_Release(coll);
    IDWriteFactory3_Release(fac);
}

/* ================================================================== 3. D3D10 Effects */

typedef HRESULT (WINAPI *FnD3D10CreateEffect)(void *, SIZE_T, UINT, void *, void *, void **);

static void test_d3d10(void)
{
    HMODULE hm = LoadLibraryA("d3d10.dll");
    CHECK(hm != NULL, "LoadLibrary(d3d10.dll)");
    if (!hm) return;
    FnD3D10CreateEffect pCreateFx = (FnD3D10CreateEffect)(void *)GetProcAddress(hm, "D3D10CreateEffectFromMemory");
    CHECK(pCreateFx != NULL, "D3D10CreateEffectFromMemory export");
    if (!pCreateFx) return;

    HostileObj dummy_dev, hfake_pool, hreal_pool;
    hostile_init(&dummy_dev, g_hostile_vtbl_generic, &g_fake_struct);
    fake_init_spoofing(&dummy_dev);
    hostile_init(&hfake_pool, g_hostile_vtbl_generic, &g_fake_struct);
    hostile_init(&hreal_pool, g_hostile_vtbl_generic, &dummy_dev);

    BYTE dummy_blob[64];
    memset(dummy_blob, 0, sizeof(dummy_blob));
    void *fx = (void *)(uintptr_t)0x1234;

    /* Bogus unmapped pool pointer */
    HRESULT hr = pCreateFx(dummy_blob, sizeof(dummy_blob), 1 /* CHILD_EFFECT */, &dummy_dev, (void *)(uintptr_t)0xdeadbeef, &fx);
    CHECK(hr == E_INVALIDARG && fx == NULL, "D3D10CreateEffect(unmapped pool) hr=%#lx", (unsigned long)hr);

    /* Hostile pool whose AsEffect() returns fake struct */
    fx = (void *)(uintptr_t)0x1234;
    hr = pCreateFx(dummy_blob, sizeof(dummy_blob), 1, &dummy_dev, &hfake_pool, &fx);
    CHECK(hr == E_INVALIDARG && fx == NULL && hfake_pool.slot3_calls == 0 && hfake_pool.qi_calls == 0,
          "D3D10CreateEffect(hostile fake pool) hr=%#lx as_effect=%ld", (unsigned long)hr, (long)hfake_pool.slot3_calls);

    /* Hostile pool whose AsEffect() returns dummy_dev without AddRef */
    ULONG dev_rc = com_refcount(&dummy_dev);
    fx = (void *)(uintptr_t)0x1234;
    hr = pCreateFx(dummy_blob, sizeof(dummy_blob), 1, &dummy_dev, &hreal_pool, &fx);
    CHECK(hr == E_INVALIDARG && fx == NULL && hreal_pool.slot3_calls == 0 && hreal_pool.qi_calls == 0,
          "D3D10CreateEffect(hostile no-AddRef pool) hr=%#lx as_effect=%ld", (unsigned long)hr, (long)hreal_pool.slot3_calls);
    CHECK(com_refcount(&dummy_dev) == dev_rc, "dummy_dev refcount unchanged");
}

/* ================================================================== 4. D3DCompiler Linker */

typedef struct {
    const char *Name;
    const char *SemanticName;
    UINT Type, Class, Rows, Columns, InterpolationMode, Flags;
    UINT FirstInReg, FirstInComp, FirstOutReg, FirstOutComp;
} T_D3D11_PARAM_DESC;

typedef HRESULT (WINAPI *FnD3DCompile)(const void *, SIZE_T, const char *, const void *, void *, const char *, const char *, UINT, UINT, void **, void **);
typedef HRESULT (WINAPI *FnD3DLoadModule)(const void *, SIZE_T, void **);
typedef HRESULT (WINAPI *FnD3DCreateLinker)(void **);
typedef HRESULT (WINAPI *FnD3DCreateFLG)(UINT, void **);

typedef void *  (STDMETHODCALLTYPE *FnBlobPtr)(void *);
typedef SIZE_T  (STDMETHODCALLTYPE *FnBlobSize)(void *);
typedef HRESULT (STDMETHODCALLTYPE *FnModCreateInst)(void *, const char *, void **);
typedef HRESULT (STDMETHODCALLTYPE *FnLinkerLink)(void *, void *, const char *, const char *, UINT, void **, void **);
typedef HRESULT (STDMETHODCALLTYPE *FnFlgSetSig)(void *, const T_D3D11_PARAM_DESC *, UINT, void **);
typedef HRESULT (STDMETHODCALLTYPE *FnFlgCallFn)(void *, const char *, void *, const char *, void **);
typedef HRESULT (STDMETHODCALLTYPE *FnFlgPassVal)(void *, void *, INT, void *, INT);

static void test_d3dcompiler(void)
{
    HMODULE hm = LoadLibraryA("d3dcompiler_47.dll");
    CHECK(hm != NULL, "LoadLibrary(d3dcompiler_47.dll)");
    if (!hm) return;

    FnD3DCompile pCompile = (FnD3DCompile)(void *)GetProcAddress(hm, "D3DCompile");
    FnD3DLoadModule pLoadMod = (FnD3DLoadModule)(void *)GetProcAddress(hm, "D3DLoadModule");
    FnD3DCreateLinker pCreateLinker = (FnD3DCreateLinker)(void *)GetProcAddress(hm, "D3DCreateLinker");
    FnD3DCreateFLG pCreateFLG = (FnD3DCreateFLG)(void *)GetProcAddress(hm, "D3DCreateFunctionLinkingGraph");
    CHECK(pCompile && pLoadMod && pCreateLinker && pCreateFLG, "d3dcompiler exports");
    if (!pCompile || !pLoadMod || !pCreateLinker || !pCreateFLG) return;

    void *linker = NULL, *flg = NULL;
    CHECK(pCreateLinker(&linker) == S_OK && linker, "D3DCreateLinker");
    CHECK(pCreateFLG(0, &flg) == S_OK && flg, "D3DCreateFunctionLinkingGraph");
    if (!linker || !flg) return;

    /* Create real Module + ModuleInstance if shader compilation works, plus real FLG LinkingNodes */
    void *code_blob = NULL, *err_blob = NULL, *mod = NULL, *inst = NULL;
    static const char hlsl[] = "float4 main(float4 p : POSITION) : SV_Target { return p; }";
    if (pCompile(hlsl, sizeof(hlsl) - 1, "t.hlsl", NULL, NULL, "main", "ps_5_0", 0, 0, &code_blob, &err_blob) == S_OK && code_blob) {
        void *bp = VT(code_blob, 3, FnBlobPtr)(code_blob);
        SIZE_T bs = VT(code_blob, 4, FnBlobSize)(code_blob);
        CHECK(pLoadMod(bp, bs, &mod) == S_OK && mod, "D3DLoadModule");
        if (mod) CHECK(VT(mod, 3, FnModCreateInst)(mod, "", &inst) == S_OK && inst, "Module::CreateInstance");
    }
    if (err_blob) com_rel(err_blob);

    T_D3D11_PARAM_DESC in_desc = { "p", "POSITION", 3 /* FLOAT */, 1 /* VECTOR */, 1, 4, 2 /* LINEAR */, 1 /* IN */, 0, 0, 0, 0 };
    T_D3D11_PARAM_DESC out_desc = { "o", "SV_Target", 3, 1, 1, 4, 2, 2 /* OUT */, 0, 0, 0, 0 };
    void *in_node = NULL, *out_node = NULL;
    /* ID3D11FunctionLinkingGraph slots: 3=CreateModuleInstance, 4=SetInputSignature, 5=SetOutputSignature, 6=CallFunction, 7=PassValue */
    CHECK(VT(flg, 4, FnFlgSetSig)(flg, &in_desc, 1, &in_node) == S_OK && in_node, "FLG::SetInputSignature");
    CHECK(VT(flg, 5, FnFlgSetSig)(flg, &out_desc, 1, &out_node) == S_OK && out_node, "FLG::SetOutputSignature");
    CHECK(VT(flg, 7, FnFlgPassVal)(flg, in_node, 0, out_node, 0) == S_OK, "FLG::PassValue(real nodes)");

    /* Always have a real ModuleInstance (from FLG::CreateModuleInstance even if D3DCompile didn't run) */
    if (!inst) {
        typedef HRESULT (STDMETHODCALLTYPE *FnFlgCreateInst)(void *, void **, void **);
        void *emsg = NULL;
        CHECK(VT(flg, 3, FnFlgCreateInst)(flg, &inst, &emsg) == S_OK && inst, "FLG::CreateModuleInstance");
        if (emsg) com_rel(emsg);
    }

    HostileObj hfake, hreal;

    /* 4a. Linker::Link (slot 3) */
    void *linked = NULL, *lmsg = NULL;
    fake_init_spoofing(inst);
    hostile_init(&hfake, g_hostile_vtbl_generic, &g_fake_struct);
    hostile_init(&hreal, g_hostile_vtbl_generic, inst);
    ULONG rc = com_refcount(inst);
    HRESULT hr = VT(linker, 3, FnLinkerLink)(linker, &hfake, "main", "ps_5_0", 0, &linked, &lmsg);
    CHECK(hr == E_INVALIDARG && !linked && hfake.qi_calls == 0, "Linker::Link(hostile fake) hr=%#lx qi=%ld", (unsigned long)hr, (long)hfake.qi_calls);
    if (lmsg) { com_rel(lmsg); lmsg = NULL; }
    hr = VT(linker, 3, FnLinkerLink)(linker, &hreal, "main", "ps_5_0", 0, &linked, &lmsg);
    CHECK(hr == E_INVALIDARG && !linked && hreal.qi_calls == 0, "Linker::Link(hostile no-AddRef) hr=%#lx qi=%ld", (unsigned long)hr, (long)hreal.qi_calls);
    if (lmsg) { com_rel(lmsg); lmsg = NULL; }
    CHECK(com_refcount(inst) == rc, "ModuleInstance refcount unchanged (%lu vs %lu)", (unsigned long)com_refcount(inst), (unsigned long)rc);

    /* 4b. FLG::CallFunction (slot 6) */
    void *call_node = NULL;
    fake_init_spoofing(mod ? mod : inst);
    hostile_init(&hfake, g_hostile_vtbl_generic, &g_fake_struct);
    hr = VT(flg, 6, FnFlgCallFn)(flg, NULL, &hfake, "foo", &call_node);
    CHECK(hfake.qi_calls == 0, "FLG::CallFunction(hostile fake) never called QI (qi=%ld)", (long)hfake.qi_calls);
    if (call_node) { com_rel(call_node); call_node = NULL; }
    if (mod) {
        hostile_init(&hreal, g_hostile_vtbl_generic, mod);
        rc = com_refcount(mod);
        hr = VT(flg, 6, FnFlgCallFn)(flg, NULL, &hreal, "foo", &call_node);
        CHECK(hreal.qi_calls == 0, "FLG::CallFunction(hostile no-AddRef) never called QI");
        CHECK(com_refcount(mod) == rc, "Module refcount unchanged");
        if (call_node) { com_rel(call_node); call_node = NULL; }
    }

    /* 4c. FLG::PassValue (slot 7 -> PassValueWithSwizzle) */
    fake_init_spoofing(in_node);
    hostile_init(&hfake, g_hostile_vtbl_generic, &g_fake_struct);
    hostile_init(&hreal, g_hostile_vtbl_generic, in_node);
    rc = com_refcount(in_node);
    hr = VT(flg, 7, FnFlgPassVal)(flg, &hfake, 0, out_node, 0);
    CHECK(hr == E_INVALIDARG && hfake.qi_calls == 0, "PassValue(hostile fake src) hr=%#lx qi=%ld", (unsigned long)hr, (long)hfake.qi_calls);
    hr = VT(flg, 7, FnFlgPassVal)(flg, &hreal, 0, out_node, 0);
    CHECK(hr == E_INVALIDARG && hreal.qi_calls == 0, "PassValue(hostile no-AddRef src) hr=%#lx qi=%ld", (unsigned long)hr, (long)hreal.qi_calls);
    CHECK(com_refcount(in_node) == rc, "in_node refcount unchanged");

    fake_init_spoofing(out_node);
    hostile_init(&hfake, g_hostile_vtbl_generic, &g_fake_struct);
    hostile_init(&hreal, g_hostile_vtbl_generic, out_node);
    rc = com_refcount(out_node);
    hr = VT(flg, 7, FnFlgPassVal)(flg, in_node, 0, &hfake, 0);
    CHECK(hr == E_INVALIDARG && hfake.qi_calls == 0, "PassValue(hostile fake dst)");
    hr = VT(flg, 7, FnFlgPassVal)(flg, in_node, 0, &hreal, 0);
    CHECK(hr == E_INVALIDARG && hreal.qi_calls == 0, "PassValue(hostile no-AddRef dst)");
    CHECK(com_refcount(out_node) == rc, "out_node refcount unchanged");

    if (out_node) com_rel(out_node);
    if (in_node) com_rel(in_node);
    if (inst) com_rel(inst);
    if (mod) com_rel(mod);
    if (code_blob) com_rel(code_blob);
    com_rel(flg);
    com_rel(linker);
}

/* ================================================================== 5. Concurrent lifecycle stress */

typedef struct {
    void *dcomp_dev;
    IDWriteFactory3 *dw_fac;
    IDWriteFont *dw_font;
    IDWriteFontFace5 *dw_face5;
    IDWriteFontSet *dw_fset;
    FnD3DCreateFLG pCreateFLG;
    volatile LONG stop;
    void *volatile shared_clip;
    void *volatile shared_face;
    void *volatile shared_node;
} StressCtx;

static DWORD WINAPI stress_churn_thread(LPVOID arg)
{
    StressCtx *ctx = (StressCtx *)arg;
    T_D3D11_PARAM_DESC in_desc = { "p", "POSITION", 3, 1, 1, 4, 2, 1, 0, 0, 0, 0 };
    for (int i = 0; i < 200; i++) {
        /* DComp: create/publish/release RectClip while reader races SetClipO */
        void *c = NULL;
        if (VT(ctx->dcomp_dev, 22, FnOut)(ctx->dcomp_dev, &c) == S_OK && c) {
            InterlockedExchangePointer(&ctx->shared_clip, c);
            Sleep(0);
            InterlockedExchangePointer(&ctx->shared_clip, NULL);
            com_rel(c);
        }
        /* DWrite: create/release FontFace & FontSet concurrently (cache + live_set) */
        if (ctx->dw_font) {
            IDWriteFontFace *ff = NULL;
            if (IDWriteFont_CreateFontFace(ctx->dw_font, &ff) == S_OK && ff) {
                InterlockedExchangePointer(&ctx->shared_face, ff);
                Sleep(0);
                InterlockedExchangePointer(&ctx->shared_face, NULL);
                IDWriteFontFace_Release(ff);
            }
        }
        /* D3DCompiler: create/release FLG LinkingNode while reader races PassValue */
        void *flg = NULL, *nd = NULL;
        if (ctx->pCreateFLG && ctx->pCreateFLG(0, &flg) == S_OK && flg) {
            if (VT(flg, 4, FnFlgSetSig)(flg, &in_desc, 1, &nd) == S_OK && nd) {
                InterlockedExchangePointer(&ctx->shared_node, nd);
                Sleep(0);
                InterlockedExchangePointer(&ctx->shared_node, NULL);
                com_rel(nd);
            }
            com_rel(flg);
        }
    }
    InterlockedExchange(&ctx->stop, 1);
    return 0;
}

static DWORD WINAPI stress_lookup_thread(LPVOID arg)
{
    StressCtx *ctx = (StressCtx *)arg;
    void *vis = NULL, *flg = NULL, *out_nd = NULL;
    T_D3D11_PARAM_DESC out_desc = { "o", "SV_Target", 3, 1, 1, 4, 2, 2, 0, 0, 0, 0 };
    VT(ctx->dcomp_dev, 6, FnOut)(ctx->dcomp_dev, &vis);
    if (ctx->pCreateFLG && ctx->pCreateFLG(0, &flg) == S_OK && flg)
        VT(flg, 5, FnFlgSetSig)(flg, &out_desc, 1, &out_nd);

    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        void *c = InterlockedCompareExchangePointer(&ctx->shared_clip, NULL, NULL);
        if (vis && c) {
            HRESULT hr = VT(vis, 13, FnSetPtr)(vis, c);
            if (hr == S_OK) VT(vis, 13, FnSetPtr)(vis, NULL);
        }
        void *ff = InterlockedCompareExchangePointer(&ctx->shared_face, NULL, NULL);
        if (ctx->dw_face5 && ff) {
            (void)IDWriteFontFace5_Equals(ctx->dw_face5, (IDWriteFontFace *)ff);
        }
        void *nd = InterlockedCompareExchangePointer(&ctx->shared_node, NULL, NULL);
        if (flg && out_nd && nd) {
            /* Foreign-graph or freed node: must return E_INVALIDARG cleanly without crash */
            (void)VT(flg, 7, FnFlgPassVal)(flg, nd, 0, out_nd, 0);
        }
    }
    if (vis) com_rel(vis);
    if (out_nd) com_rel(out_nd);
    if (flg) com_rel(flg);
    return 0;
}

static void test_concurrent_lifecycle(void)
{
    HMODULE hdcomp = LoadLibraryA("dcomp.dll");
    CHECK(hdcomp != NULL, "LoadLibraryA(dcomp.dll) gle=%lu", (unsigned long)GetLastError());
    HMODULE hdw = LoadLibraryA("dwrite.dll");
    CHECK(hdw != NULL, "LoadLibraryA(dwrite.dll) gle=%lu", (unsigned long)GetLastError());
    HMODULE hd3dc = LoadLibraryA("d3dcompiler_47.dll");
    CHECK(hd3dc != NULL, "LoadLibraryA(d3dcompiler_47.dll) gle=%lu", (unsigned long)GetLastError());
    if (!hdcomp || !hdw || !hd3dc) return;

    FnDCompCreate2 pDComp2 = (FnDCompCreate2)(void *)GetProcAddress(hdcomp, "DCompositionCreateDevice2");
    FnDWriteCreateFactory pDW = (FnDWriteCreateFactory)(void *)GetProcAddress(hdw, "DWriteCreateFactory");
    FnD3DCreateFLG pFLG = (FnD3DCreateFLG)(void *)GetProcAddress(hd3dc, "D3DCreateFunctionLinkingGraph");
    CHECK(pDComp2 != NULL && pDW != NULL && pFLG != NULL, "dcomp/dwrite/d3dcompiler_47 exports");
    if (!pDComp2 || !pDW || !pFLG) return;

    StressCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.pCreateFLG = pFLG;
    if (pDComp2(NULL, &IID_IDCompDesktopDevice_, &ctx.dcomp_dev) != S_OK || !ctx.dcomp_dev) return;

    IDWriteFontCollection *coll = NULL;
    IDWriteFontFamily *fam = NULL;
    IDWriteFontFace *face = NULL;
    if (pDW(DWRITE_FACTORY_TYPE_SHARED, &IID_IDWriteFactory3, (void **)&ctx.dw_fac) == S_OK && ctx.dw_fac) {
        if (IDWriteFactory_GetSystemFontCollection((IDWriteFactory *)ctx.dw_fac, &coll, FALSE) == S_OK && coll &&
            IDWriteFontCollection_GetFontFamilyCount(coll) > 0 &&
            IDWriteFontCollection_GetFontFamily(coll, 0, &fam) == S_OK && fam &&
            IDWriteFontFamily_GetFontCount(fam) > 0 &&
            IDWriteFontFamily_GetFont(fam, 0, &ctx.dw_font) == S_OK && ctx.dw_font) {
            if (IDWriteFont_CreateFontFace(ctx.dw_font, &face) == S_OK && face)
                IDWriteFontFace_QueryInterface(face, &IID_IDWriteFontFace5, (void **)&ctx.dw_face5);
        }
    }

    HANDLE th[2];
    th[0] = CreateThread(NULL, 0, stress_churn_thread, &ctx, 0, NULL);
    th[1] = CreateThread(NULL, 0, stress_lookup_thread, &ctx, 0, NULL);
    CHECK(th[0] != NULL && th[1] != NULL, "CreateThread stress workers");
    if (th[0] && th[1]) {
        DWORD wr = WaitForMultipleObjects(2, th, TRUE, 30000);
        CHECK(wr == WAIT_OBJECT_0, "concurrent stress finished cleanly wr=%lu", (unsigned long)wr);
    }
    if (th[0]) CloseHandle(th[0]);
    if (th[1]) CloseHandle(th[1]);

    if (ctx.dw_face5) IDWriteFontFace5_Release(ctx.dw_face5);
    if (face) IDWriteFontFace_Release(face);
    if (ctx.dw_font) IDWriteFont_Release(ctx.dw_font);
    if (fam) IDWriteFontFamily_Release(fam);
    if (coll) IDWriteFontCollection_Release(coll);
    if (ctx.dw_fac) IDWriteFactory3_Release(ctx.dw_fac);
    com_rel(ctx.dcomp_dev);
}

int main(void)
{
    test_dcomp();
    test_dwrite();
    test_d3d10();
    test_d3dcompiler();
    test_concurrent_lifecycle();

    if (g_fails) {
        fprintf(stderr, "HOSTILE_QI_A_1436 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("HOSTILE_QI_A_1436 OK\n");
    return 0;
}
