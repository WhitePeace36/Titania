/*
 * Wave 642 Wine conformance crash & behavioral regression suite:
 *   1. dsdmo (src/dsound_fx.cpp): COM aggregation on standard DSFX DMOs
 *   2. d3drm (src/d3drm.cpp): 0x0 viewport creation, weak device ref, SetCamera/Frame BADOBJECT,
 *      MeshBuilder "Builder" class name, CreateObject error codes
 *   3. oleacc (src/shell_ext.cpp): GetRoleTextA/W(0 & cch=2), GetStateTextW(multi-bit),
 *      StdAccessible get_accFocus (child VT_DISPATCH), IEnumVARIANT, get_accChildCount,
 *      get_accName/get_accKeyboardShortcut (&-mnemonic), LresultFromObject/ObjectFromLresult
 *   4. vulkan-1 (src/vulkan.cpp): vkAllocateMemory clears *pMemory to VK_NULL_HANDLE on failure
 *      so follow-up vkFreeMemory does not double-free or crash
 *   5. msvcirt (src/msvcirt.cpp): stdiobuf::underflow after overflow initializes get area &
 *      advances gptr; stdiobuf::overflow returns 1 when buffered
 *   6. dmime (src/dmusic.cpp): SMF MThd/MTrk parsing (Band/Chord/Tempo/Seq tracks) and
 *      PlaySegment dispatch through performance graph tools (DIRTY/PATCH/NOTE/MIDI)
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* ------------------------------------------------------------------ 1. dsdmo aggregation */

static const GUID CLSID_DSFX_CHORUS = { 0xEFE6629C, 0x81F7, 0x4281, { 0xBD, 0x91, 0xC9, 0xD6, 0x04, 0xA9, 0x5A, 0xF6 } };
static const GUID CLSID_DSFX_I3DL2  = { 0xEF985E71, 0xD5C7, 0x42D4, { 0xBA, 0x4D, 0x2D, 0x07, 0x3E, 0x2E, 0x96, 0xF4 } };
static const GUID IID_IMediaObject_ = { 0xD8AD0F58, 0x5494, 0x4102, { 0x97, 0xC5, 0xEC, 0x79, 0x8E, 0x59, 0xBC, 0xF4 } };
static const GUID IID_TEST_OUTER    = { 0x33333333, 0x0000, 0x0000, { 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 } };

static LONG g_outer_ref = 1;

static HRESULT WINAPI agg_outer_qi(IUnknown *self, REFIID riid, void **out)
{
    (void)self;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IMediaObject_) || IsEqualGUID(riid, &IID_TEST_OUTER)) {
        *out = (void *)(uintptr_t)0xdeadbeef;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI agg_outer_addref(IUnknown *self) { (void)self; return (ULONG)InterlockedIncrement(&g_outer_ref); }
static ULONG WINAPI agg_outer_release(IUnknown *self) { (void)self; return (ULONG)InterlockedDecrement(&g_outer_ref); }
static IUnknownVtbl g_outer_vtbl = { agg_outer_qi, agg_outer_addref, agg_outer_release };
static IUnknown g_outer_unk = { &g_outer_vtbl };

static void test_dsdmo_one(const GUID *clsid, const char *name)
{
    IUnknown *unk = NULL, *unk2 = NULL, *dmo = (IUnknown *)(uintptr_t)0xdeadbeef;
    g_outer_ref = 1;

    HRESULT hr = CoCreateInstance(clsid, &g_outer_unk, CLSCTX_INPROC_SERVER, &IID_IMediaObject_, (void **)&dmo);
    CHECK(hr == E_NOINTERFACE && dmo == NULL, "%s: agg non-IUnknown hr=%#lx dmo=%p", name, (unsigned long)hr, (void *)dmo);

    hr = CoCreateInstance(clsid, &g_outer_unk, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&unk);
    CHECK(hr == S_OK && unk != NULL && unk != &g_outer_unk, "%s: agg IUnknown hr=%#lx unk=%p", name, (unsigned long)hr, (void *)unk);
    CHECK(g_outer_ref == 1, "%s: outer_ref=%ld", name, (long)g_outer_ref);
    if (!unk) return;

    hr = IUnknown_QueryInterface(unk, &IID_IUnknown, (void **)&unk2);
    CHECK(hr == S_OK && unk2 == unk, "%s: inner QI IUnknown hr=%#lx", name, (unsigned long)hr);
    if (unk2) IUnknown_Release(unk2);

    hr = IUnknown_QueryInterface(unk, &IID_IMediaObject_, (void **)&dmo);
    CHECK(hr == S_OK && dmo != NULL && g_outer_ref == 2, "%s: inner QI IMediaObject hr=%#lx outer_ref=%ld", name, (unsigned long)hr, (long)g_outer_ref);

    if (dmo) {
        unk2 = NULL;
        hr = IUnknown_QueryInterface(dmo, &IID_TEST_OUTER, (void **)&unk2);
        CHECK(hr == S_OK && unk2 == (void *)(uintptr_t)0xdeadbeef, "%s: delegate QI hr=%#lx out=%p", name, (unsigned long)hr, (void *)unk2);
        IUnknown_Release(dmo);
        CHECK(g_outer_ref == 1, "%s: outer_ref after dmo release=%ld", name, (long)g_outer_ref);
    }

    ULONG r = IUnknown_Release(unk);
    CHECK(r == 0 && g_outer_ref == 1, "%s: inner final release=%lu outer_ref=%ld", name, (unsigned long)r, (long)g_outer_ref);
}

static void test_dsdmo_aggregation(void)
{
    test_dsdmo_one(&CLSID_DSFX_CHORUS, "DSFX_Chorus");
    test_dsdmo_one(&CLSID_DSFX_I3DL2, "DSFX_I3DL2Reverb");
}

/* ------------------------------------------------------------------ 2. d3drm */

#define D3DRM_OK_          ((HRESULT)0)
#define D3DRMERR_BADOBJECT ((HRESULT)0x8876030D)
#define D3DRMERR_BADVALUE  ((HRESULT)0x88760316)

static const GUID CLSID_UNKNOWN_642 = { 0xD7B70EE0, 0x4340, 0x11CF, { 0xB0, 0x63, 0x00, 0x20, 0xAF, 0xC2, 0xCD, 0x35 } };

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *CreateObject)(void *, REFCLSID, IUnknown *, REFIID, void **);
    HRESULT (WINAPI *CreateFrame)(void *, void *, void **);
    HRESULT (WINAPI *CreateMesh)(void *, void **);
    HRESULT (WINAPI *CreateMeshBuilder)(void *, void **);
    HRESULT (WINAPI *CreateFace)(void *, void **);
    HRESULT (WINAPI *CreateAnimation)(void *, void **);
    HRESULT (WINAPI *CreateAnimationSet)(void *, void **);
    HRESULT (WINAPI *CreateTexture)(void *, void *, void **);
    HRESULT (WINAPI *CreateLight)(void *, DWORD, DWORD, void **);
    HRESULT (WINAPI *CreateLightRGB)(void *, DWORD, float, float, float, void **);
    HRESULT (WINAPI *CreateMaterial)(void *, float, void **);
    HRESULT (WINAPI *CreateDevice)(void *, DWORD, DWORD, void **);
    HRESULT (WINAPI *CreateDeviceFromSurface)(void *, GUID *, void *, void *, void **);
    HRESULT (WINAPI *CreateDeviceFromD3D)(void *, void *, void *, void **);
    HRESULT (WINAPI *CreateDeviceFromClipper)(void *, void *, GUID *, int, int, void **);
    HRESULT (WINAPI *CreateTextureFromSurface)(void *, void *, void **);
    HRESULT (WINAPI *CreateShadow)(void *, void *, void *, float, float, float, float, float, float, void **);
    HRESULT (WINAPI *CreateViewport)(void *, void *, void *, DWORD, DWORD, DWORD, DWORD, void **);
} ID3DRM1_Vtbl;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Clone)(void *, IUnknown *, REFIID, void **);
    HRESULT (WINAPI *AddDestroyCallback)(void *, void *, void *);
    HRESULT (WINAPI *DeleteDestroyCallback)(void *, void *, void *);
    HRESULT (WINAPI *SetAppData)(void *, DWORD);
    DWORD   (WINAPI *GetAppData)(void *);
    HRESULT (WINAPI *SetName)(void *, const char *);
    HRESULT (WINAPI *GetName)(void *, DWORD *, char *);
    HRESULT (WINAPI *GetClassName)(void *, DWORD *, char *);
} ID3DRMObj_Vtbl;

typedef struct {
    ID3DRMObj_Vtbl obj;
    HRESULT (WINAPI *AddChild)(void *, void *);
    HRESULT (WINAPI *AddLight)(void *, void *);
    HRESULT (WINAPI *AddMoveCallback)(void *, void *, void *);
    HRESULT (WINAPI *AddTransform)(void *, DWORD, void *);
    HRESULT (WINAPI *AddTranslation)(void *, DWORD, float, float, float);
    HRESULT (WINAPI *AddScale)(void *, DWORD, float, float, float);
    HRESULT (WINAPI *AddRotation)(void *, DWORD, float, float, float, float);
    HRESULT (WINAPI *AddVisual)(void *, void *);
    HRESULT (WINAPI *GetChildren)(void *, void **);
    DWORD   (WINAPI *GetColor)(void *);
    HRESULT (WINAPI *GetLights)(void *, void **);
    int     (WINAPI *GetMaterialMode)(void *);
    HRESULT (WINAPI *GetParent)(void *, void **);
    HRESULT (WINAPI *GetPosition)(void *, void *, void *);
    HRESULT (WINAPI *GetRotation)(void *, void *, void *, float *);
    HRESULT (WINAPI *GetScene)(void *, void **);
    int     (WINAPI *GetSortMode)(void *);
    HRESULT (WINAPI *GetTexture)(void *, void **);
    HRESULT (WINAPI *GetTransform)(void *, void *);
    HRESULT (WINAPI *GetVelocity)(void *, void *, void *, BOOL);
    HRESULT (WINAPI *GetOrientation)(void *, void *, void *, void *);
    HRESULT (WINAPI *GetVisuals)(void *, void **);
    HRESULT (WINAPI *GetTextureTopology)(void *, BOOL *, BOOL *);
    HRESULT (WINAPI *InverseTransform)(void *, void *, void *);
    HRESULT (WINAPI *Load)(void *, void *, void *, DWORD, void *, void *);
    HRESULT (WINAPI *LookAt)(void *, void *, void *, DWORD);
    HRESULT (WINAPI *Move)(void *, float);
    HRESULT (WINAPI *DeleteChild)(void *, void *);
    HRESULT (WINAPI *DeleteLight)(void *, void *);
    HRESULT (WINAPI *DeleteMoveCallback)(void *, void *, void *);
    HRESULT (WINAPI *DeleteVisual)(void *, void *);
} ID3DRMFrame_Vtbl;

typedef struct {
    ID3DRMObj_Vtbl obj;
    HRESULT (WINAPI *Init)(void *, void *, void *, DWORD, DWORD, DWORD, DWORD);
    HRESULT (WINAPI *Clear)(void *);
    HRESULT (WINAPI *Render)(void *, void *);
    HRESULT (WINAPI *SetFront)(void *, float);
    HRESULT (WINAPI *SetBack)(void *, float);
    HRESULT (WINAPI *SetField)(void *, float);
    HRESULT (WINAPI *SetUniformScaling)(void *, BOOL);
    HRESULT (WINAPI *SetCamera)(void *, void *);
    HRESULT (WINAPI *SetProjection)(void *, DWORD);
    HRESULT (WINAPI *Transform)(void *, void *, void *);
    HRESULT (WINAPI *InverseTransform)(void *, void *, void *);
    HRESULT (WINAPI *Configure)(void *, LONG, LONG, DWORD, DWORD);
    HRESULT (WINAPI *ForceUpdate)(void *, DWORD, DWORD, DWORD, DWORD);
    HRESULT (WINAPI *SetPlane)(void *, float, float, float, float);
    HRESULT (WINAPI *GetCamera)(void *, void **);
    HRESULT (WINAPI *GetDevice)(void *, void **);
} ID3DRMVP_Vtbl;

static ULONG get_ref(void *obj)
{
    IUnknown *u = (IUnknown *)obj;
    IUnknown_AddRef(u);
    return IUnknown_Release(u);
}

static void test_d3drm(void)
{
    HMODULE mod = LoadLibraryA("d3drm.dll");
    CHECK(mod != NULL, "LoadLibrary(d3drm.dll) failed");
    if (!mod) return;
    typedef HRESULT (WINAPI *create_fn)(void **);
    create_fn pCreate = (create_fn)(void *)GetProcAddress(mod, "Direct3DRMCreate");
    CHECK(pCreate != NULL, "Direct3DRMCreate missing");
    if (!pCreate) return;

    void *drm = NULL, *dev = NULL, *frame = NULL, *mb = NULL, *vp = NULL;
    HRESULT hr = pCreate(&drm);
    CHECK(hr == D3DRM_OK_ && drm != NULL, "Direct3DRMCreate hr=%#lx", (unsigned long)hr);
    if (!drm) return;
    ID3DRM1_Vtbl *dv = *(ID3DRM1_Vtbl **)drm;

    /* CreateObject error codes */
    void *tmp = (void *)(uintptr_t)0xdeadbeef;
    hr = dv->CreateObject(drm, &CLSID_UNKNOWN_642, NULL, &IID_IUnknown, &tmp);
    CHECK(hr == CLASS_E_NOAGGREGATION && tmp == NULL, "CreateObject unknown hr=%#lx tmp=%p", (unsigned long)hr, tmp);
    tmp = (void *)(uintptr_t)0xdeadbeef;
    hr = dv->CreateObject(drm, NULL, NULL, &IID_IUnknown, &tmp);
    CHECK(hr == D3DRMERR_BADVALUE && tmp == NULL, "CreateObject NULL clsid hr=%#lx", (unsigned long)hr);

    /* MeshBuilder class name == "Builder" */
    hr = dv->CreateMeshBuilder(drm, &mb);
    CHECK(hr == D3DRM_OK_ && mb != NULL, "CreateMeshBuilder hr=%#lx", (unsigned long)hr);
    if (mb) {
        ID3DRMObj_Vtbl *ov = *(ID3DRMObj_Vtbl **)mb;
        char cname[32] = { 0 };
        DWORD sz = sizeof(cname);
        hr = ov->GetClassName(mb, &sz, cname);
        CHECK(hr == D3DRM_OK_ && sz == 8 && strcmp(cname, "Builder") == 0,
              "MeshBuilder GetClassName hr=%#lx sz=%lu cname='%s'", (unsigned long)hr, (unsigned long)sz, cname);
        ov->Release(mb);
    }

    /* Frame NULL error codes */
    hr = dv->CreateFrame(drm, NULL, &frame);
    CHECK(hr == D3DRM_OK_ && frame != NULL, "CreateFrame hr=%#lx", (unsigned long)hr);
    if (frame) {
        ID3DRMFrame_Vtbl *fv = *(ID3DRMFrame_Vtbl **)frame;
        CHECK(fv->GetParent(frame, NULL) == D3DRMERR_BADVALUE, "GetParent(NULL) mismatch");
        CHECK(fv->GetScene(frame, NULL) == D3DRMERR_BADVALUE, "GetScene(NULL) mismatch");
        CHECK(fv->AddChild(frame, NULL) == D3DRMERR_BADOBJECT, "AddChild(NULL) mismatch");
        CHECK(fv->DeleteChild(frame, NULL) == D3DRMERR_BADOBJECT, "DeleteChild(NULL) mismatch");
        CHECK(fv->AddVisual(frame, NULL) == D3DRMERR_BADOBJECT, "AddVisual(NULL) mismatch");
        CHECK(fv->DeleteVisual(frame, NULL) == D3DRMERR_BADOBJECT, "DeleteVisual(NULL) mismatch");
        CHECK(fv->AddLight(frame, NULL) == D3DRMERR_BADOBJECT, "AddLight(NULL) mismatch");
        CHECK(fv->DeleteLight(frame, NULL) == D3DRMERR_BADOBJECT, "DeleteLight(NULL) mismatch");
    }

    /* CreateViewport with 0x0 dimensions + weak device ref + SetCamera(NULL) */
    hr = dv->CreateDevice(drm, 64, 64, &dev);
    CHECK(hr == D3DRM_OK_ && dev != NULL, "CreateDevice hr=%#lx", (unsigned long)hr);
    if (dev && frame) {
        ULONG dev_ref = get_ref(dev);
        ULONG frm_ref = get_ref(frame);
        hr = dv->CreateViewport(drm, dev, frame, 0, 0, 0, 0, &vp);
        CHECK(hr == D3DRM_OK_ && vp != NULL, "CreateViewport(0,0,0,0) hr=%#lx", (unsigned long)hr);
        if (vp) {
            CHECK(get_ref(dev) == dev_ref, "Viewport bumped device ref: %lu vs %lu", (unsigned long)get_ref(dev), (unsigned long)dev_ref);
            CHECK(get_ref(frame) > frm_ref, "Viewport did not ref camera frame");
            ID3DRMVP_Vtbl *vv = *(ID3DRMVP_Vtbl **)vp;
            void *got_dev = NULL, *got_cam = NULL;
            hr = vv->GetDevice(vp, &got_dev);
            CHECK(hr == D3DRM_OK_ && got_dev == dev, "GetDevice hr=%#lx got=%p exp=%p", (unsigned long)hr, got_dev, dev);
            if (got_dev) IUnknown_Release((IUnknown *)got_dev);
            CHECK(vv->SetCamera(vp, NULL) == D3DRMERR_BADOBJECT, "SetCamera(NULL) mismatch");
            hr = vv->GetCamera(vp, &got_cam);
            CHECK(hr == D3DRM_OK_ && got_cam == frame, "GetCamera hr=%#lx got=%p exp=%p", (unsigned long)hr, got_cam, frame);
            if (got_cam) IUnknown_Release((IUnknown *)got_cam);
            vv->obj.Release(vp);
        }
        IUnknown_Release((IUnknown *)dev);
    }
    if (frame) IUnknown_Release((IUnknown *)frame);
    dv->Release(drm);
}

/* ------------------------------------------------------------------ 3. oleacc */

static const GUID IID_IAccessible_642 = { 0x618736E0, 0x3C3D, 0x11CF, { 0x81, 0x0C, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71 } };
static const GUID IID_IOleWindow_642  = { 0x00000114, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetTypeInfoCount)(void *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(void *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(void *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(void *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_accParent)(void *, IDispatch **);
    HRESULT (WINAPI *get_accChildCount)(void *, LONG *);
    HRESULT (WINAPI *get_accChild)(void *, VARIANT, IDispatch **);
    HRESULT (WINAPI *get_accName)(void *, VARIANT, BSTR *);
    HRESULT (WINAPI *get_accValue)(void *, VARIANT, BSTR *);
    HRESULT (WINAPI *get_accDescription)(void *, VARIANT, BSTR *);
    HRESULT (WINAPI *get_accRole)(void *, VARIANT, VARIANT *);
    HRESULT (WINAPI *get_accState)(void *, VARIANT, VARIANT *);
    HRESULT (WINAPI *get_accHelp)(void *, VARIANT, BSTR *);
    HRESULT (WINAPI *get_accHelpTopic)(void *, BSTR *, VARIANT, LONG *);
    HRESULT (WINAPI *get_accKeyboardShortcut)(void *, VARIANT, BSTR *);
    HRESULT (WINAPI *get_accFocus)(void *, VARIANT *);
    HRESULT (WINAPI *get_accSelection)(void *, VARIANT *);
    HRESULT (WINAPI *get_accDefaultAction)(void *, VARIANT, BSTR *);
    HRESULT (WINAPI *accSelect)(void *, LONG, VARIANT);
    HRESULT (WINAPI *accLocation)(void *, LONG *, LONG *, LONG *, LONG *, VARIANT);
    HRESULT (WINAPI *accNavigate)(void *, LONG, VARIANT, VARIANT *);
    HRESULT (WINAPI *accHitTest)(void *, LONG, LONG, VARIANT *);
    HRESULT (WINAPI *accDoDefaultAction)(void *, VARIANT);
} IAcc_Vtbl;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetWindow)(void *, HWND *);
    HRESULT (WINAPI *ContextSensitiveHelp)(void *, BOOL);
} IOleWin_Vtbl;

static LONG g_lres_obj_ref = 1;
static HRESULT WINAPI lres_obj_qi(IUnknown *s, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown)) { *out = s; IUnknown_AddRef(s); return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI lres_obj_addref(IUnknown *s) { (void)s; return (ULONG)InterlockedIncrement(&g_lres_obj_ref); }
static ULONG WINAPI lres_obj_release(IUnknown *s) { (void)s; return (ULONG)InterlockedDecrement(&g_lres_obj_ref); }
static IUnknownVtbl g_lres_vtbl = { lres_obj_qi, lres_obj_addref, lres_obj_release };
static IUnknown g_lres_obj = { &g_lres_vtbl };

static void test_oleacc(void)
{
    HMODULE mod = LoadLibraryA("oleacc.dll");
    CHECK(mod != NULL, "LoadLibrary(oleacc.dll) failed");
    if (!mod) return;

    typedef UINT (WINAPI *grta_fn)(DWORD, LPSTR, UINT);
    typedef UINT (WINAPI *gstw_fn)(DWORD, LPWSTR, UINT);
    typedef HRESULT (WINAPI *csao_fn)(HWND, LONG, REFIID, void **);
    typedef LRESULT (WINAPI *lfo_fn)(REFIID, WPARAM, IUnknown *);
    typedef HRESULT (WINAPI *ofl_fn)(LRESULT, REFIID, WPARAM, void **);

    grta_fn pGrta = (grta_fn)(void *)GetProcAddress(mod, "GetRoleTextA");
    gstw_fn pGstw = (gstw_fn)(void *)GetProcAddress(mod, "GetStateTextW");
    csao_fn pCsao = (csao_fn)(void *)GetProcAddress(mod, "CreateStdAccessibleObject");
    lfo_fn  pLfo  = (lfo_fn)(void *)GetProcAddress(mod, "LresultFromObject");
    ofl_fn  pOfl  = (ofl_fn)(void *)GetProcAddress(mod, "ObjectFromLresult");
    CHECK(pGrta && pGstw && pCsao && pLfo && pOfl, "oleacc exports missing");
    if (!pGrta || !pGstw || !pCsao || !pLfo || !pOfl) return;

    /* Role 0 present + cch=2 short buffer returns 0 with empty string */
    CHECK(pGrta(0, NULL, 0) > 0, "GetRoleTextA(0) should be > 0");
    char rbuf[4] = { '*', '*', '*', 0 };
    UINT rn = pGrta(1, rbuf, 2);
    CHECK(rn == 0 && rbuf[0] == '\0', "GetRoleTextA(1, buf, 2) rn=%u c=%c", rn, rbuf[0]);

    /* Multi-bit state text matches highest set bit */
    WCHAR s2[64] = { 0 }, s3[64] = { 0 };
    UINT n2 = pGstw(2, s2, 64), n3 = pGstw(3, s3, 64);
    CHECK(n2 > 0 && n2 == n3 && wcscmp(s2, s3) == 0, "GetStateTextW(3) vs (2) mismatch: %u vs %u", n3, n2);

    /* LresultFromObject + ObjectFromLresult same-process round-trip */
    g_lres_obj_ref = 1;
    LRESULT lr = pLfo(&IID_IUnknown, 0, &g_lres_obj);
    CHECK(lr > 0 && g_lres_obj_ref > 1, "LresultFromObject lr=%lld ref=%ld", (long long)lr, (long)g_lres_obj_ref);
    IUnknown *got_u = NULL;
    HRESULT hr = pOfl(lr, &IID_IUnknown, 0, (void **)&got_u);
    CHECK(hr == S_OK && got_u == &g_lres_obj, "ObjectFromLresult hr=%#lx got=%p", (unsigned long)hr, (void *)got_u);
    if (got_u) IUnknown_Release(got_u);
    CHECK(g_lres_obj_ref == 1, "ObjectFromLresult ref leak: %ld", (long)g_lres_obj_ref);

    /* StdAccessible: child count, mnemonic stripping, get_accFocus, IEnumVARIANT */
    HWND parent = CreateWindowA("static", "wnd &t &junk", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, NULL, NULL);
    HWND st = CreateWindowA("static", "static &t &junk", WS_CHILD | WS_VISIBLE, 0, 0, 40, 40, parent, NULL, NULL, NULL);
    HWND btn = CreateWindowA("button", "btn &t &junk", WS_CHILD | WS_VISIBLE, 40, 0, 40, 40, parent, NULL, NULL, NULL);
    CHECK(parent && st && btn, "CreateWindowA failed");
    if (parent && st && btn) {
        void *acc_st = NULL, *acc_p = NULL;
        VARIANT self_id;
        VariantInit(&self_id);
        V_VT(&self_id) = VT_I4;
        V_I4(&self_id) = 0;

        hr = pCsao(st, (LONG)0xFFFFFFFC, &IID_IAccessible_642, &acc_st);
        CHECK(hr == S_OK && acc_st != NULL, "CreateStdAccessibleObject(static) hr=%#lx", (unsigned long)hr);
        if (acc_st) {
            IAcc_Vtbl *av = *(IAcc_Vtbl **)acc_st;
            BSTR bname = NULL, bkey = NULL;
            hr = av->get_accName(acc_st, self_id, &bname);
            CHECK(hr == S_OK && bname && wcscmp(bname, L"static t &junk") == 0, "static accName mismatch");
            if (bname) SysFreeString(bname);
            hr = av->get_accKeyboardShortcut(acc_st, self_id, &bkey);
            CHECK(hr == S_OK && bkey && wcscmp(bkey, L"Alt+t") == 0, "static shortcut mismatch");
            if (bkey) SysFreeString(bkey);
            /* a static has no default action: S_FALSE, as Windows (oracle p14.ctrl.acc.default_action) */
            hr = av->accDoDefaultAction(acc_st, self_id);
            CHECK(hr == S_FALSE, "static accDoDefaultAction hr=%#lx", (unsigned long)hr);
            av->Release(acc_st);
        }
        /* an id that names no standard object: E_FAIL, nothing out (oracle p14.ctrl.acc.std_bad_objid) */
        void *acc_bad = (void *)1;
        hr = pCsao(st, 0x1414, &IID_IAccessible_642, &acc_bad);
        CHECK(hr == E_FAIL && acc_bad == NULL, "CreateStdAccessibleObject(bad id) hr=%#lx", (unsigned long)hr);

        hr = pCsao(parent, (LONG)0xFFFFFFFC, &IID_IAccessible_642, &acc_p);
        CHECK(hr == S_OK && acc_p != NULL, "CreateStdAccessibleObject(parent) hr=%#lx", (unsigned long)hr);
        if (acc_p) {
            IAcc_Vtbl *av = *(IAcc_Vtbl **)acc_p;
            LONG cnt = -1;
            hr = av->get_accChildCount(acc_p, &cnt);
            CHECK(hr == S_OK && cnt == 2, "get_accChildCount hr=%#lx cnt=%ld", (unsigned long)hr, (long)cnt);

            IDispatch *cd = (IDispatch *)(uintptr_t)0xdeadbeef;
            hr = av->get_accChild(acc_p, self_id, &cd);
            CHECK(hr == E_INVALIDARG && cd == NULL, "get_accChild(SELF) hr=%#lx cd=%p", (unsigned long)hr, (void *)cd);

            VARIANT foc;
            VariantInit(&foc);
            hr = av->get_accFocus(acc_p, &foc);
            CHECK(hr == S_OK && V_VT(&foc) == VT_EMPTY, "unfocused get_accFocus hr=%#lx vt=%u", (unsigned long)hr, V_VT(&foc));

            ShowWindow(parent, SW_SHOW);
            SetForegroundWindow(parent);
            SetFocus(btn);
            if (GetFocus() == btn) {
                VariantInit(&foc);
                hr = av->get_accFocus(acc_p, &foc);
                CHECK(hr == S_OK && V_VT(&foc) == VT_DISPATCH && V_DISPATCH(&foc) != NULL,
                      "child focused get_accFocus hr=%#lx vt=%u disp=%p", (unsigned long)hr, V_VT(&foc), (void *)V_DISPATCH(&foc));
                if (V_VT(&foc) == VT_DISPATCH && V_DISPATCH(&foc)) {
                    void *ow = NULL;
                    if (IUnknown_QueryInterface((IUnknown *)V_DISPATCH(&foc), &IID_IOleWindow_642, &ow) == S_OK && ow) {
                        HWND wh = NULL;
                        (*(IOleWin_Vtbl **)ow)->GetWindow(ow, &wh);
                        CHECK(wh == btn, "focused child acc hwnd=%p exp=%p", (void *)wh, (void *)btn);
                        IUnknown_Release((IUnknown *)ow);
                    }
                    IDispatch_Release(V_DISPATCH(&foc));
                }
            }

            IEnumVARIANT *ev = NULL;
            hr = av->QI(acc_p, &IID_IEnumVARIANT, (void **)&ev);
            CHECK(hr == S_OK && ev != NULL, "QI IEnumVARIANT hr=%#lx", (unsigned long)hr);
            if (ev) {
                CHECK(IEnumVARIANT_Skip(ev, 100) == S_FALSE, "Skip(100) != S_FALSE");
                VARIANT item;
                VariantInit(&item);
                V_VT(&item) = VT_I4;
                ULONG fetched = 99;
                hr = IEnumVARIANT_Next(ev, 1, &item, &fetched);
                CHECK(hr == S_FALSE && fetched == 0 && V_VT(&item) == VT_I4, "Next at end hr=%#lx fetched=%lu vt=%u",
                      (unsigned long)hr, (unsigned long)fetched, V_VT(&item));
                CHECK(IEnumVARIANT_Reset(ev) == S_OK, "Reset != S_OK");
                hr = IEnumVARIANT_Next(ev, 1, &item, &fetched);
                CHECK(hr == S_OK && fetched == 1 && V_VT(&item) == VT_DISPATCH && V_DISPATCH(&item) != NULL,
                      "Next after Reset hr=%#lx fetched=%lu vt=%u", (unsigned long)hr, (unsigned long)fetched, V_VT(&item));
                if (V_VT(&item) == VT_DISPATCH && V_DISPATCH(&item)) IDispatch_Release(V_DISPATCH(&item));
                IEnumVARIANT_Release(ev);
            }
            av->Release(acc_p);
        }
        DestroyWindow(parent);
    }
}

/* ------------------------------------------------------------------ 4. vulkan-1 */

static void test_vulkan_alloc_zero_on_fail(void)
{
    HMODULE mod = LoadLibraryA("vulkan-1.dll");
    CHECK(mod != NULL, "LoadLibraryA(vulkan-1.dll) gle=%lu", (unsigned long)GetLastError());
    if (!mod) return;

    typedef struct { uint32_t sType; const void *pNext; uint32_t flags; const void *pApp; uint32_t lCnt; const char *const *lNam; uint32_t eCnt; const char *const *eNam; } VkInstCI;
    typedef struct { uint32_t sType; const void *pNext; uint32_t flags; uint32_t qfi; uint32_t qCnt; const float *prio; } VkDevQCI;
    typedef struct { uint32_t sType; const void *pNext; uint32_t flags; uint32_t qCnt; const VkDevQCI *qci; uint32_t lCnt; const char *const *lNam; uint32_t eCnt; const char *const *eNam; const void *feat; } VkDevCI;
    typedef struct { uint32_t sType; const void *pNext; uint64_t allocationSize; uint32_t memoryTypeIndex; } VkMemAI;
    typedef struct { uint32_t sType; const void *pNext; uint32_t handleType; HANDLE handle; LPCWSTR name; } VkImpW32;

    typedef int32_t (WINAPI *ci_fn)(const VkInstCI *, const void *, void **);
    typedef void    (WINAPI *di_fn)(void *, const void *);
    typedef int32_t (WINAPI *epd_fn)(void *, uint32_t *, void **);
    typedef int32_t (WINAPI *cd_fn)(void *, const VkDevCI *, const void *, void **);
    typedef void    (WINAPI *dd_fn)(void *, const void *);
    typedef int32_t (WINAPI *am_fn)(void *, const VkMemAI *, const void *, uint64_t *);
    typedef void    (WINAPI *fm_fn)(void *, uint64_t, const void *);

    ci_fn pCi = (ci_fn)(void *)GetProcAddress(mod, "vkCreateInstance");
    di_fn pDi = (di_fn)(void *)GetProcAddress(mod, "vkDestroyInstance");
    epd_fn pEpd = (epd_fn)(void *)GetProcAddress(mod, "vkEnumeratePhysicalDevices");
    cd_fn pCd = (cd_fn)(void *)GetProcAddress(mod, "vkCreateDevice");
    dd_fn pDd = (dd_fn)(void *)GetProcAddress(mod, "vkDestroyDevice");
    am_fn pAm = (am_fn)(void *)GetProcAddress(mod, "vkAllocateMemory");
    fm_fn pFm = (fm_fn)(void *)GetProcAddress(mod, "vkFreeMemory");
    CHECK(pCi && pDi && pEpd && pCd && pDd && pAm && pFm, "vulkan-1.dll core exports");
    if (!pCi || !pDi || !pEpd || !pCd || !pDd || !pAm || !pFm) { FreeLibrary(mod); return; }

    VkInstCI ici = { 1 /* VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO */, NULL, 0, NULL, 0, NULL, 0, NULL };
    void *inst = NULL;
    if (pCi(&ici, NULL, &inst) != 0 || !inst) return;

    uint32_t cnt = 1;
    void *pd = NULL;
    int32_t vr = pEpd(inst, &cnt, &pd);
    if ((vr == 0 || vr == 5) && cnt >= 1 && pd) {
        float prio = 1.0f;
        VkDevQCI qci = { 2, NULL, 0, 0, 1, &prio };
        VkDevCI dci = { 3, NULL, 0, 1, &qci, 0, NULL, 0, NULL, NULL };
        void *dev = NULL;
        if (pCd(pd, &dci, NULL, &dev) == 0 && dev) {
            VkImpW32 imp = { 1000073000u /* VK_STRUCTURE_TYPE_IMPORT_MEMORY_WIN32_HANDLE_INFO_KHR */,
                             NULL, 0x2u /* OPAQUE_WIN32_BIT */, (HANDLE)(uintptr_t)0x1234, NULL };
            VkMemAI ai = { 5 /* VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO */, &imp, 4096, 0 };
            uint64_t mem = 0xdeadbeefULL;
            vr = pAm(dev, &ai, NULL, &mem);
            CHECK(vr == -1000072003 /* VK_ERROR_INVALID_EXTERNAL_HANDLE */, "vkAllocateMemory bad handle vr=%d", vr);
            CHECK(mem == 0, "vkAllocateMemory must zero *pMemory on failure (got %#llx)", (unsigned long long)mem);
            /* Must be a safe no-op, not double-free or SEGV */
            pFm(dev, mem, NULL);
            pDd(dev, NULL);
        }
    }
    pDi(inst, NULL);
}

/* ------------------------------------------------------------------ 5. msvcirt stdiobuf */

typedef struct {
    void *vtable;
    int allocated;
    int unbuffered;
    int stored_char;
    char *base;
    char *ebuf;
    char *pbase;
    char *pptr;
    char *epptr;
    char *eback;
    char *gptr;
    char *egptr;
    int do_lock;
    CRITICAL_SECTION lock;
} test_streambuf;

typedef struct {
    test_streambuf base;
    FILE *file;
} test_stdiobuf;

#ifdef _WIN64
#define IRT_CALL __cdecl
#define SYM_STDIO_CTOR  "??0stdiobuf@@QEAA@PEAU_iobuf@@@Z"
#define SYM_STDIO_DTOR  "??1stdiobuf@@UEAA@XZ"
#define SYM_STDIO_OVF   "?overflow@stdiobuf@@UEAAHH@Z"
#define SYM_STDIO_UNDF  "?underflow@stdiobuf@@UEAAHXZ"
#else
#define IRT_CALL __thiscall
#define SYM_STDIO_CTOR  "??0stdiobuf@@QAE@PAU_iobuf@@@Z"
#define SYM_STDIO_DTOR  "??1stdiobuf@@UAE@XZ"
#define SYM_STDIO_OVF   "?overflow@stdiobuf@@UAEHH@Z"
#define SYM_STDIO_UNDF  "?underflow@stdiobuf@@UAEHXZ"
#endif

static void test_msvcirt_stdiobuf(void)
{
    HMODULE mod = LoadLibraryA("msvcirt.dll");
    CHECK(mod != NULL, "LoadLibrary(msvcirt.dll) failed");
    if (!mod) return;

    typedef test_stdiobuf *(IRT_CALL *ctor_fn)(test_stdiobuf *, FILE *);
    typedef void (IRT_CALL *dtor_fn)(test_stdiobuf *);
    typedef int (IRT_CALL *ovf_fn)(test_stdiobuf *, int);
    typedef int (IRT_CALL *undf_fn)(test_stdiobuf *);

    ctor_fn pCtor = (ctor_fn)(void *)GetProcAddress(mod, SYM_STDIO_CTOR);
    dtor_fn pDtor = (dtor_fn)(void *)GetProcAddress(mod, SYM_STDIO_DTOR);
    ovf_fn  pOvf  = (ovf_fn)(void *)GetProcAddress(mod, SYM_STDIO_OVF);
    undf_fn pUndf = (undf_fn)(void *)GetProcAddress(mod, SYM_STDIO_UNDF);
    CHECK(pCtor && pDtor && pOvf && pUndf, "msvcirt stdiobuf exports missing");
    if (!pCtor || !pDtor || !pOvf || !pUndf) return;

    char tmp_dir[MAX_PATH], path[MAX_PATH];
    GetTempPathA(MAX_PATH, tmp_dir);
    GetTempFileNameA(tmp_dir, "irt", 0, path);
    FILE *f = fopen(path, "wb");
    if (f) { fwrite("HelloWorld", 1, 10, f); fclose(f); }
    f = fopen(path, "rb");
    CHECK(f != NULL, "fopen(%s) failed", path);
    if (!f) return;

    test_stdiobuf sb;
    memset(&sb, 0xab, sizeof(sb));
    pCtor(&sb, f);
    sb.base.unbuffered = 0;

    int rc = pOvf(&sb, 'a');
    CHECK(rc == 1, "stdiobuf::overflow('a') expected 1 got %d", rc);
    CHECK(sb.base.epptr != NULL && sb.base.egptr == NULL, "overflow put area setup mismatch");

    /* Previously skipped get area setup when epptr != NULL, leaving gptr == NULL -> SEGV */
    rc = pUndf(&sb);
    CHECK(rc == 'H', "stdiobuf::underflow expected 'H' got %d", rc);
    CHECK(sb.base.gptr != NULL && *sb.base.gptr == 'e', "stdiobuf::underflow gptr=%p", (void *)sb.base.gptr);
    rc = pUndf(&sb);
    CHECK(rc == 'e', "second stdiobuf::underflow expected 'e' got %d", rc);

    sb.base.pptr = sb.base.pbase;
    pDtor(&sb);
    fclose(f);
    DeleteFileA(path);
}

/* ------------------------------------------------------------------ 6. dmime SMF + graph dispatch */

static const GUID CLSID_DMSeg_642   = { 0xD2AC2882, 0xB39B, 0x11D1, { 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xB1, 0xBD } };
static const GUID CLSID_DMPerf_642  = { 0xD2AC2881, 0xB39B, 0x11D1, { 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xB1, 0xBD } };
static const GUID CLSID_DMGraph_642 = { 0xD2AC2884, 0xB39B, 0x11D1, { 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xB1, 0xBD } };
static const GUID CLSID_DMBandTrk   = { 0xD2AC2894, 0xB39B, 0x11D1, { 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xB1, 0xBD } };
static const GUID CLSID_DMTempoTrk  = { 0xD2AC2885, 0xB39B, 0x11D1, { 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xB1, 0xBD } };
static const GUID CLSID_DMSeqTrk    = { 0xD2AC2886, 0xB39B, 0x11D1, { 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xB1, 0xBD } };
static const GUID IID_IDMSeg_642    = { 0xF96029A2, 0x4282, 0x11D2, { 0x87, 0x17, 0x00, 0x60, 0x08, 0x93, 0xB1, 0xBD } };
static const GUID IID_IDMPerf_642   = { 0x07D43D03, 0x6523, 0x11D2, { 0x87, 0x1D, 0x00, 0x60, 0x08, 0x93, 0xB1, 0xBD } };
static const GUID IID_IDMGraph_642  = { 0x2BEFC277, 0x5497, 0x11D2, { 0xBC, 0xCB, 0x00, 0xA0, 0xC9, 0x22, 0xE6, 0xEB } };
static const GUID IID_IDMTool_642   = { 0xD2AC28BA, 0xB39B, 0x11D1, { 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xB1, 0xBD } };
static const GUID GUID_TempoParam_  = { 0xD2AC28A5, 0xB39B, 0x11D1, { 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xB1, 0xBD } };

typedef struct {
    DWORD dwSize;
    int64_t rtTime;
    LONG mtTime;
    DWORD dwFlags;
    DWORD dwPChannel;
    DWORD dwVirtualTrackID;
    void *pTool;
    void *pGraph;
    DWORD dwType;
    DWORD dwVoiceID;
    DWORD dwGroupID;
    IUnknown *punkUser;
} DmPMsg;

typedef struct {
    DmPMsg hdr;
    LONG mtDuration;
    WORD wMusicValue, wMeasure;
    short nOffset;
    BYTE bBeat, bGrid, bVelocity, bFlags, bTimeRange, bDurRange, bVelRange, bPlayModeFlags, bSubChordLevel, bMidiValue;
    char cTranspose;
} DmNotePMsg;

typedef struct {
    DmPMsg hdr;
    BYTE bStatus, bByte1, bByte2, bPad;
} DmMidiPMsg;

typedef struct {
    DmPMsg hdr;
    BYTE byInstrument, byMSB, byLSB, byPad;
} DmPatchPMsg;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *StampPMsg)(void *, DmPMsg *);
    HRESULT (WINAPI *InsertTool)(void *, void *, DWORD *, DWORD, LONG);
    HRESULT (WINAPI *GetTool)(void *, DWORD, void **);
    HRESULT (WINAPI *RemoveTool)(void *, void *);
} IDMGraph_Vtbl;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Init)(void *, void **, void *, HWND);
    HRESULT (WINAPI *PlaySegment)(void *, void *, DWORD, int64_t, void **);
    HRESULT (WINAPI *Stop)(void *, void *, void *, LONG, DWORD);
    HRESULT (WINAPI *GetSegmentState)(void *, void **, LONG);
    HRESULT (WINAPI *SetPrepareTime)(void *, DWORD);
    HRESULT (WINAPI *GetPrepareTime)(void *, DWORD *);
    HRESULT (WINAPI *SetBumperLength)(void *, DWORD);
    HRESULT (WINAPI *GetBumperLength)(void *, DWORD *);
    HRESULT (WINAPI *SendPMsg)(void *, DmPMsg *);
    HRESULT (WINAPI *MusicToReferenceTime)(void *, LONG, int64_t *);
    HRESULT (WINAPI *ReferenceToMusicTime)(void *, int64_t, LONG *);
    HRESULT (WINAPI *IsPlaying)(void *, void *, void *);
    HRESULT (WINAPI *GetTime)(void *, int64_t *, LONG *);
    HRESULT (WINAPI *AllocPMsg)(void *, ULONG, DmPMsg **);
    HRESULT (WINAPI *FreePMsg)(void *, DmPMsg *);
    HRESULT (WINAPI *GetGraph)(void *, void **);
    HRESULT (WINAPI *SetGraph)(void *, void *);
} IDMPerf_Vtbl;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetLength)(void *, LONG *);
    HRESULT (WINAPI *SetLength)(void *, LONG);
    HRESULT (WINAPI *GetRepeats)(void *, DWORD *);
    HRESULT (WINAPI *SetRepeats)(void *, DWORD);
    HRESULT (WINAPI *GetDefaultResolution)(void *, DWORD *);
    HRESULT (WINAPI *SetDefaultResolution)(void *, DWORD);
    HRESULT (WINAPI *GetTrack)(void *, REFGUID, DWORD, DWORD, void **);
    HRESULT (WINAPI *GetTrackGroup)(void *, void *, DWORD *);
    HRESULT (WINAPI *InsertTrack)(void *, void *, DWORD);
    HRESULT (WINAPI *RemoveTrack)(void *, void *);
    HRESULT (WINAPI *InitPlay)(void *, void **, void *, DWORD);
    HRESULT (WINAPI *GetGraph)(void *, void **);
    HRESULT (WINAPI *SetGraph)(void *, void *);
    HRESULT (WINAPI *AddNotificationType)(void *, REFGUID);
    HRESULT (WINAPI *RemoveNotificationType)(void *, REFGUID);
    HRESULT (WINAPI *GetParam)(void *, REFGUID, DWORD, DWORD, LONG, LONG *, void *);
} IDMSeg_Vtbl;

typedef struct {
    void *vtbl;
    LONG ref;
    DWORD types[16];
    LONG mt[16];
    LONG dur[16];
    BYTE b1[16];
    BYTE b2[16];
    DWORD count;
} TestTool642;

static HRESULT WINAPI tool642_qi(void *s, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IDMTool_642)) {
        *out = s;
        InterlockedIncrement(&((TestTool642 *)s)->ref);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI tool642_addref(void *s) { return (ULONG)InterlockedIncrement(&((TestTool642 *)s)->ref); }
static ULONG WINAPI tool642_release(void *s) { return (ULONG)InterlockedDecrement(&((TestTool642 *)s)->ref); }
static HRESULT WINAPI tool642_init(void *s, void *g) { (void)s; (void)g; return S_OK; }
static HRESULT WINAPI tool642_deliv(void *s, DWORD *t) { (void)s; *t = 4; return S_OK; }
static HRESULT WINAPI tool642_mtcnt(void *s, DWORD *n) { (void)s; *n = 0; return S_OK; }
static HRESULT WINAPI tool642_mtypes(void *s, DWORD **a, DWORD n) { (void)s; (void)a; (void)n; return S_OK; }
static HRESULT WINAPI tool642_process(void *s, void *perf, DmPMsg *msg)
{
    (void)perf;
    TestTool642 *t = (TestTool642 *)s;
    if (t->count < 16) {
        DWORD i = t->count++;
        t->types[i] = msg->dwType;
        t->mt[i] = msg->mtTime;
        if (msg->dwType == 0x07) { t->b1[i] = ((DmPatchPMsg *)msg)->byInstrument; }
        else if (msg->dwType == 0x01) {
            DmNotePMsg *n = (DmNotePMsg *)msg;
            t->dur[i] = n->mtDuration; t->b1[i] = n->bMidiValue; t->b2[i] = n->bVelocity;
        } else if (msg->dwType == 0x00) {
            DmMidiPMsg *m = (DmMidiPMsg *)msg;
            t->b1[i] = m->bStatus; t->b2[i] = m->bByte1;
        }
    }
    HRESULT hr = (*(IDMGraph_Vtbl **)msg->pGraph)->StampPMsg(msg->pGraph, msg);
    CHECK(hr == S_OK, "tool StampPMsg hr=%#lx", (unsigned long)hr);
    return (HRESULT)0x08781200; /* DMUS_S_REQUEUE */
}
static HRESULT WINAPI tool642_flush(void *s, void *p, DmPMsg *m, int64_t rt) { (void)s; (void)p; (void)m; (void)rt; return S_OK; }

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Init)(void *, void *);
    HRESULT (WINAPI *GetMsgDeliveryType)(void *, DWORD *);
    HRESULT (WINAPI *GetMediaTypeArraySize)(void *, DWORD *);
    HRESULT (WINAPI *GetMediaTypes)(void *, DWORD **, DWORD);
    HRESULT (WINAPI *ProcessPMsg)(void *, void *, DmPMsg *);
    HRESULT (WINAPI *Flush)(void *, void *, DmPMsg *, int64_t);
} Tool642Vtbl;

static Tool642Vtbl g_tool642_vtbl = {
    tool642_qi, tool642_addref, tool642_release, tool642_init,
    tool642_deliv, tool642_mtcnt, tool642_mtypes, tool642_process, tool642_flush
};

static void test_dmime(void)
{
    void *seg = NULL, *perf = NULL, *graph = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_DMSeg_642, NULL, CLSCTX_INPROC_SERVER, &IID_IDMSeg_642, &seg);
#ifdef _WIN64
    /* Win11 26100 (sweep101 d4_dll:3 / dm_seg): dmime.dll is 32-bit WOW64-only */
    CHECK(hr == REGDB_E_CLASSNOTREG && seg == NULL, "DirectMusicSegment x64 absent hr=%#lx", (unsigned long)hr);
    (void)perf; (void)graph;
    return;
#else
    CHECK(hr == S_OK && seg != NULL, "Create DirectMusicSegment hr=%#lx", (unsigned long)hr);
    if (!seg) return;
#endif

    /* Minimal SMF: ppqn=123, 1 track with SetTempo(300bpm @ t=4), ProgCh(0x30 @ t=4), NoteOn(t=8), NoteOff(t=16), CC(t=20) */
    static const uint8_t smf[] = {
        'M','T','h','d', 0,0,0,6, 0,1, 0,1, 0,123,
        'M','T','r','k', 0,0,0,22,
        0x04, 0xFF, 0x51, 0x03, 0x03, 0x0D, 0x40, /* delta=4 -> mt=24, 300 bpm */
        0x00, 0xC1, 0x30,                          /* delta=0 -> mt=23 patch 0x30 */
        0x04, 0x91, 0x3C, 0x40,                    /* delta=4 -> mt=49 note on */
        0x08, 0x81, 0x3C, 0x00,                    /* delta=8 -> mt=99 note off (dur=50) */
        0x04, 0xB1, 0x07, 0x40                     /* delta=4 -> mt=124 CC 0x07=0x40 */
    };

    IPersistStream *ps = NULL;
    IStream *stm = NULL;
    hr = IUnknown_QueryInterface((IUnknown *)seg, &IID_IPersistStream, (void **)&ps);
    CHECK(hr == S_OK && ps != NULL, "Segment QI IPersistStream hr=%#lx", (unsigned long)hr);
    hr = CreateStreamOnHGlobal(NULL, TRUE, &stm);
    if (ps && stm) {
        ULONG wr = 0;
        IStream_Write(stm, smf, sizeof(smf), &wr);
        LARGE_INTEGER z = { { 0, 0 } };
        IStream_Seek(stm, z, STREAM_SEEK_SET, NULL);
        hr = IPersistStream_Load(ps, stm);
        CHECK(hr == S_OK, "Segment IPersistStream::Load(SMF) hr=%#lx", (unsigned long)hr);
    }
    if (stm) IStream_Release(stm);
    if (ps) IPersistStream_Release(ps);

    IDMSeg_Vtbl *sv = *(IDMSeg_Vtbl **)seg;
    void *trk = NULL;
    CHECK(sv->GetTrack(seg, &CLSID_DMBandTrk, 0xFFFFFFFFu, 0, &trk) == S_OK && trk, "SMF BandTrack missing");
    if (trk) { IUnknown_Release((IUnknown *)trk); trk = NULL; }
    CHECK(sv->GetTrack(seg, &CLSID_DMTempoTrk, 0xFFFFFFFFu, 0, &trk) == S_OK && trk, "SMF TempoTrack missing");
    if (trk) { IUnknown_Release((IUnknown *)trk); trk = NULL; }
    CHECK(sv->GetTrack(seg, &CLSID_DMSeqTrk, 0xFFFFFFFFu, 0, &trk) == S_OK && trk, "SMF SeqTrack missing");
    if (trk) { IUnknown_Release((IUnknown *)trk); trk = NULL; }

    struct { LONG mtTime; double dblTempo; } tp = { 0, 0.0 };
    LONG next_t = -1;
    hr = sv->GetParam(seg, &GUID_TempoParam_, 0xFFFFFFFFu, 0, 0, &next_t, &tp);
    CHECK(hr == S_OK && tp.mtTime == 24 && next_t == 24 && tp.dblTempo > 299.5 && tp.dblTempo < 300.5,
          "Tempo GetParam hr=%#lx mt=%ld next=%ld bpm=%.1f", (unsigned long)hr, (long)tp.mtTime, (long)next_t, tp.dblTempo);

    hr = CoCreateInstance(&CLSID_DMPerf_642, NULL, CLSCTX_INPROC_SERVER, &IID_IDMPerf_642, &perf);
    hr |= CoCreateInstance(&CLSID_DMGraph_642, NULL, CLSCTX_INPROC_SERVER, &IID_IDMGraph_642, &graph);
    CHECK(hr == S_OK && perf && graph, "Create Perf/Graph hr=%#lx", (unsigned long)hr);
    if (perf && graph) {
        TestTool642 tool;
        memset(&tool, 0, sizeof(tool));
        tool.vtbl = &g_tool642_vtbl;
        tool.ref = 1;

        IDMGraph_Vtbl *gv = *(IDMGraph_Vtbl **)graph;
        IDMPerf_Vtbl  *pv = *(IDMPerf_Vtbl **)perf;
        CHECK(gv->InsertTool(graph, &tool, NULL, 0, -1) == S_OK, "InsertTool failed");
        CHECK(pv->SetGraph(perf, graph) == S_OK, "SetGraph failed");
        CHECK(pv->Init(perf, NULL, NULL, NULL) == S_OK, "Performance::Init failed");
        CHECK(pv->PlaySegment(perf, seg, 0, 1000, NULL) == S_OK, "PlaySegment failed");

        /* start DIRTY, PATCH, NOTE, MIDI, then the segment-end DIRTY (Wine dmime.c test_sequence_track and
           test_wave_pmsg: a DIRTY follows the last event; 02426c52) */
        CHECK(tool.count == 5, "expected 5 dispatched msgs, got %lu", (unsigned long)tool.count);
        if (tool.count >= 5)
            CHECK(tool.types[4] == 0x0B && tool.mt[4] > 1124, "msg4 expected end DIRTY got %#lx@%ld",
                  (unsigned long)tool.types[4], (long)tool.mt[4]);
        if (tool.count >= 4) {
            CHECK(tool.types[0] == 0x0B && tool.mt[0] == 1000, "msg0 expected DIRTY@1000 got %#lx@%ld", (unsigned long)tool.types[0], (long)tool.mt[0]);
            CHECK(tool.types[1] == 0x07 && tool.mt[1] == 1023 && tool.b1[1] == 0x30,
                  "msg1 expected PATCH 0x30@1023 got %#lx %#x@%ld", (unsigned long)tool.types[1], tool.b1[1], (long)tool.mt[1]);
            CHECK(tool.types[2] == 0x01 && tool.mt[2] == 1049 && tool.dur[2] == 50 && tool.b1[2] == 0x3C && tool.b2[2] == 0x40,
                  "msg2 expected NOTE@1049 dur=50 got %#lx@%ld dur=%ld", (unsigned long)tool.types[2], (long)tool.mt[2], (long)tool.dur[2]);
            CHECK(tool.types[3] == 0x00 && tool.mt[3] == 1124 && tool.b1[3] == 0xB0 && tool.b2[3] == 0x07,
                  "msg3 expected MIDI 0xB0/0x07@1124 got %#lx %#x/%#x@%ld", (unsigned long)tool.types[3], tool.b1[3], tool.b2[3], (long)tool.mt[3]);
        }
        pv->Release(perf);
        gv->Release(graph);
    }
    sv->Release(seg);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    test_dsdmo_aggregation();
    test_d3drm();
    test_oleacc();
    test_vulkan_alloc_zero_on_fail();
    test_msvcirt_stdiobuf();
    test_dmime();
    CoUninitialize();

    if (g_fail) {
        fprintf(stderr, "CRASH_SWEEP_642 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("CRASH_SWEEP_642 OK\n");
    return 0;
}
