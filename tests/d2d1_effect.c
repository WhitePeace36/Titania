/* Direct2D's built-in effects (src/d2d1_effect.cpp, src/d2d1_effect_render.cpp): the registry and the properties, then
 * every effect drawn on DXVK's D3D11 and its pixels compared with the documented formula, computed here.
 * "d2d1_effect.exe nogpu" runs only the parts without a D3D11 device. */
#define COBJMACROS
#define CINTERFACE
#include <stdio.h>
#include <math.h>
#include <float.h>
#include <windows.h>
#include <initguid.h>
#include <d3d11.h>
#include <dxgi.h>
#include <d2d1.h>
#include <d2d1_1.h>
#include <d2d1effects.h>
typedef struct ID2D1Image ID2D1Image;

static int failures, checks;
#define ok(c, ...) do { checks++; if (!(c)) { failures++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)
#define REL(o) IUnknown_Release((IUnknown *)(o))
#define ADDREF(o) IUnknown_AddRef((IUnknown *)(o))
#define QI(o, iid, p) IUnknown_QueryInterface((IUnknown *)(o), iid, (void **)(p))
#define AS_RT(dc) ((ID2D1RenderTarget *)(dc))
#define COUNT(a) ((int)(sizeof(a) / sizeof *(a)))

/* not in every version of mingw's headers */
static const GUID FX_Opacity = { 0x811d79a4, 0xde28, 0x4454, { 0x80, 0x94, 0xc6, 0x46, 0x85, 0xf8, 0xbd, 0x4c } };
static const GUID FX_AlphaMask = { 0xc80ecff0, 0x3fd5, 0x4f05, { 0x83, 0x28, 0xc5, 0xd1, 0x72, 0x4b, 0x4f, 0x0a } };
static const GUID FX_Tint = { 0x36312b17, 0xf7dd, 0x4014, { 0x91, 0x5d, 0xff, 0xca, 0x76, 0x8c, 0xf2, 0x11 } };
static const GUID UNKNOWN_FX = { 0x12345678, 1, 2, { 3, 4, 5, 6, 7, 8, 9, 10 } };
/* nor are these */
enum { D2D1_3DPERSPECTIVETRANSFORM_PROP_DEPTH = 2, D2D1_3DPERSPECTIVETRANSFORM_PROP_PERSPECTIVE_ORIGIN = 3,
    D2D1_3DPERSPECTIVETRANSFORM_PROP_ROTATION = 7, D2D1_3DPERSPECTIVETRANSFORM_PROP_ROTATION_ORIGIN = 6, D2D1_3DTRANSFORM_PROP_TRANSFORM_MATRIX = 2,
    D2D1_BRIGHTNESS_PROP_BLACK_POINT = 1, D2D1_BRIGHTNESS_PROP_WHITE_POINT = 0, D2D1_COLORMANAGEMENT_PROP_DESTINATION_COLOR_CONTEXT = 2,
    D2D1_COLORMANAGEMENT_PROP_SOURCE_COLOR_CONTEXT = 0, D2D1_SCALE_INTERPOLATION_MODE_NEAREST_NEIGHBOR = 0,
    D2D1_SCALE_PROP_BORDER_MODE = 3, D2D1_SCALE_PROP_CENTER_POINT = 1, D2D1_SCALE_PROP_INTERPOLATION_MODE = 2,
    D2D1_SCALE_PROP_SCALE = 0 };
#define NOT_REGISTERED ((HRESULT)0x88990028)
#define INVALID_PROPERTY ((HRESULT)0x88990029)
#define NO_SUBPROPERTIES ((HRESULT)0x8899002A)
#define INVALID_GRAPH ((HRESULT)0x8899001E)
#define CYCLIC_GRAPH ((HRESULT)0x88990020)
#define WRONG_DOMAIN ((HRESULT)0x88990015)
#define SMALL_BUFFER ((HRESULT)0x8007007A)
#define NOT_FOUND ((HRESULT)0x80070490)
enum { T_UNKNOWN, T_STRING, T_BOOL, T_UINT32, T_INT32, T_FLOAT, T_VECTOR2, T_VECTOR3, T_VECTOR4, T_BLOB, T_IUNKNOWN, T_ENUM, T_ARRAY, T_CLSID,
       T_MATRIX_3X2, T_MATRIX_4X3, T_MATRIX_4X4, T_MATRIX_5X4, T_COLOR_CONTEXT };

/* mingw has no C declaration of these two */
typedef struct Fx Fx;
struct Fx {
    struct {
        HRESULT (WINAPI *QueryInterface)(Fx *, const GUID *, void **);
        ULONG (WINAPI *AddRef)(Fx *);
        ULONG (WINAPI *Release)(Fx *);
        UINT32 (WINAPI *GetPropertyCount)(Fx *);
        HRESULT (WINAPI *GetPropertyName)(Fx *, UINT32, WCHAR *, UINT32);
        UINT32 (WINAPI *GetPropertyNameLength)(Fx *, UINT32);
        UINT32 (WINAPI *GetType)(Fx *, UINT32);
        UINT32 (WINAPI *GetPropertyIndex)(Fx *, const WCHAR *);
        HRESULT (WINAPI *SetValueByName)(Fx *, const WCHAR *, UINT32, const BYTE *, UINT32);
        HRESULT (WINAPI *SetValue)(Fx *, UINT32, UINT32, const BYTE *, UINT32);
        HRESULT (WINAPI *GetValueByName)(Fx *, const WCHAR *, UINT32, BYTE *, UINT32);
        HRESULT (WINAPI *GetValue)(Fx *, UINT32, UINT32, BYTE *, UINT32);
        UINT32 (WINAPI *GetValueSize)(Fx *, UINT32);
        HRESULT (WINAPI *GetSubProperties)(Fx *, UINT32, Fx **);
        void (WINAPI *SetInput)(Fx *, UINT32, ID2D1Image *, BOOL);
        HRESULT (WINAPI *SetInputCount)(Fx *, UINT32);
        void (WINAPI *GetInput)(Fx *, UINT32, ID2D1Image **);
        UINT32 (WINAPI *GetInputCount)(Fx *);
        void (WINAPI *GetOutput)(Fx *, ID2D1Image **);
    } *v;
};
static HRESULT set(Fx *e, UINT32 i, const void *v, UINT32 n) { return e->v->SetValue(e, i, T_UNKNOWN, v, n); }
static void setf(Fx *e, UINT32 i, float v) { HRESULT hr = set(e, i, &v, 4); ok(hr == S_OK, "SetValue(%u, %g): %#lx", i, v, hr); }
static void setu(Fx *e, UINT32 i, UINT32 v) { HRESULT hr = set(e, i, &v, 4); ok(hr == S_OK, "SetValue(%u, %u): %#lx", i, v, hr); }
static void setv(Fx *e, UINT32 i, float a, float b, float c, float d, int n)
{ float v[4] = { a, b, c, d }; HRESULT hr = set(e, i, v, n * 4); ok(hr == S_OK, "SetValue(%u, vector%d): %#lx", i, n, hr); }
static UINT32 getu(Fx *e, UINT32 i) { UINT32 v = 0xdeadbeef; HRESULT hr = e->v->GetValue(e, i, T_UNKNOWN, (BYTE *)&v, 4); ok(hr == S_OK, "GetValue(%#x): %#lx", i, hr); return v; }
static int name_is(Fx *e, UINT32 i, const WCHAR *want)
{
    WCHAR n[64] = L"";
    return e->v->GetPropertyName(e, i, n, 64) == S_OK && !lstrcmpW(n, want) && e->v->GetPropertyNameLength(e, i) == (UINT32)lstrlenW(want) && e->v->GetPropertyIndex(e, want) == i;
}
static int string_is(Fx *e, UINT32 i, const WCHAR *want)
{
    WCHAR n[64] = L"";
    return e->v->GetType(e, i) == T_STRING && e->v->GetValueSize(e, i) == (UINT32)(lstrlenW(want) + 1) * 2 && e->v->GetValue(e, i, T_STRING, (BYTE *)n, sizeof n) == S_OK && !lstrcmpW(n, want);
}

static ID2D1Factory1 *factory;

/* ---- without a device ---- */
/* the effects and their properties in order: name, type, default */
typedef struct { const WCHAR *name; UINT32 type; float def[4]; } P;
typedef struct { const GUID *id; UINT32 inputs, min, max; P p[17]; } E;
#define XFER(c) { c L"YIntercept", T_FLOAT, { 0 } }, { c L"Slope", T_FLOAT, { 1 } }, { c L"Disable", T_BOOL, { 0 } }
#define GAMMA(c) { c L"Amplitude", T_FLOAT, { 1 } }, { c L"Exponent", T_FLOAT, { 1 } }, { c L"Offset", T_FLOAT, { 0 } }, { c L"Disable", T_BOOL, { 0 } }
static const E table[] = {
    { &CLSID_D2D12DAffineTransform, 1, 1, 1, { { L"InterpolationMode", T_ENUM, { 1 } }, { L"BorderMode", T_ENUM, { 0 } }, { L"TransformMatrix", T_MATRIX_3X2, { 1, 0, 0, 1 } }, { L"Sharpness", T_FLOAT, { 0 } } } },
    { &CLSID_D2D13DPerspectiveTransform, 1, 1, 1, { { L"InterpolationMode", T_ENUM, { 1 } }, { L"BorderMode", T_ENUM, { 0 } }, { L"Depth", T_FLOAT, { 1000 } }, { L"PerspectiveOrigin", T_VECTOR2, { 0 } },
        { L"LocalOffset", T_VECTOR3, { 0 } }, { L"GlobalOffset", T_VECTOR3, { 0 } }, { L"RotationOrigin", T_VECTOR3, { 0 } }, { L"Rotation", T_VECTOR3, { 0 } } } },
    { &CLSID_D2D13DTransform, 1, 1, 1, { { L"InterpolationMode", T_ENUM, { 1 } }, { L"BorderMode", T_ENUM, { 0 } }, { L"TransformMatrix", T_MATRIX_4X4, { 1, 0, 0, 0 } } } },
    { &FX_AlphaMask, 2, 2, 2, { { 0 } } },
    { &CLSID_D2D1ArithmeticComposite, 2, 2, 2, { { L"Coefficients", T_VECTOR4, { 1, 0, 0, 0 } }, { L"ClampOutput", T_BOOL, { 0 } } } },
    { &CLSID_D2D1Blend, 2, 2, 2, { { L"Mode", T_ENUM, { 0 } } } },
    { &CLSID_D2D1Border, 1, 1, 1, { { L"EdgeModeX", T_ENUM, { 0 } }, { L"EdgeModeY", T_ENUM, { 0 } } } },
    { &CLSID_D2D1Brightness, 1, 1, 1, { { L"WhitePoint", T_VECTOR2, { 1, 1 } }, { L"BlackPoint", T_VECTOR2, { 0, 0 } } } },
    { &CLSID_D2D1ColorManagement, 1, 1, 1, { { L"SourceColorContext", T_COLOR_CONTEXT, { 0 } }, { L"SourceRenderingIntent", T_ENUM, { 0 } }, { L"DestinationColorContext", T_COLOR_CONTEXT, { 0 } },
        { L"DestinationRenderingIntent", T_ENUM, { 0 } }, { L"AlphaMode", T_ENUM, { 1 } }, { L"Quality", T_ENUM, { 1 } } } },
    { &CLSID_D2D1ColorMatrix, 1, 1, 1, { { L"ColorMatrix", T_MATRIX_5X4, { 1, 0, 0, 0 } }, { L"AlphaMode", T_ENUM, { 1 } }, { L"ClampOutput", T_BOOL, { 0 } } } },
    { &CLSID_D2D1Composite, 2, 1, 0xffffffff, { { L"Mode", T_ENUM, { 0 } } } },
    { &CLSID_D2D1Crop, 1, 1, 1, { { L"Rect", T_VECTOR4, { -INFINITY, -INFINITY, INFINITY, INFINITY } }, { L"BorderMode", T_ENUM, { 0 } } } },
    { &CLSID_D2D1DirectionalBlur, 1, 1, 1, { { L"StandardDeviation", T_FLOAT, { 3 } }, { L"Angle", T_FLOAT, { 0 } }, { L"Optimization", T_ENUM, { 1 } }, { L"BorderMode", T_ENUM, { 0 } } } },
    { &CLSID_D2D1Flood, 0, 0, 0, { { L"Color", T_VECTOR4, { 0, 0, 0, 1 } } } },
    { &CLSID_D2D1GammaTransfer, 1, 1, 1, { GAMMA(L"Red"), GAMMA(L"Green"), GAMMA(L"Blue"), GAMMA(L"Alpha"), { L"ClampOutput", T_BOOL, { 0 } } } },
    { &CLSID_D2D1GaussianBlur, 1, 1, 1, { { L"StandardDeviation", T_FLOAT, { 3 } }, { L"Optimization", T_ENUM, { 1 } }, { L"BorderMode", T_ENUM, { 0 } } } },
    { &CLSID_D2D1HueRotation, 1, 1, 1, { { L"Angle", T_FLOAT, { 0 } } } },
    { &CLSID_D2D1LinearTransfer, 1, 1, 1, { XFER(L"Red"), XFER(L"Green"), XFER(L"Blue"), XFER(L"Alpha"), { L"ClampOutput", T_BOOL, { 0 } } } },
    { &CLSID_D2D1LuminanceToAlpha, 1, 1, 1, { { 0 } } },
    { &CLSID_D2D1Morphology, 1, 1, 1, { { L"Mode", T_ENUM, { 0 } }, { L"Width", T_UINT32, { 1 } }, { L"Height", T_UINT32, { 1 } } } },
    { &FX_Opacity, 1, 1, 1, { { L"Opacity", T_FLOAT, { 1 } } } },
    { &CLSID_D2D1Premultiply, 1, 1, 1, { { 0 } } },
    { &CLSID_D2D1Saturation, 1, 1, 1, { { L"Saturation", T_FLOAT, { 0.5f } } } },
    { &CLSID_D2D1Scale, 1, 1, 1, { { L"Scale", T_VECTOR2, { 1, 1 } }, { L"CenterPoint", T_VECTOR2, { 0 } }, { L"InterpolationMode", T_ENUM, { 1 } }, { L"BorderMode", T_ENUM, { 0 } }, { L"Sharpness", T_FLOAT, { 0 } } } },
    { &CLSID_D2D1Shadow, 1, 1, 1, { { L"BlurStandardDeviation", T_FLOAT, { 3 } }, { L"Color", T_VECTOR4, { 0, 0, 0, 1 } }, { L"Optimization", T_ENUM, { 1 } } } },
    { &CLSID_D2D1Tile, 1, 1, 1, { { L"Rect", T_VECTOR4, { 0, 0, 100, 100 } } } },
    { &FX_Tint, 1, 1, 1, { { L"Color", T_VECTOR4, { 1, 1, 1, 1 } }, { L"ClampOutput", T_BOOL, { 0 } } } },
    { &CLSID_D2D1UnPremultiply, 1, 1, 1, { { 0 } } },
};
static UINT32 prop_count(const E *e) { UINT32 n = 0; while (n < 17 && e->p[n].name) n++; return n; }
static UINT32 type_size(UINT32 t)
{
    switch (t) {
    case T_VECTOR2: return 8; case T_VECTOR3: return 12; case T_VECTOR4: case T_CLSID: return 16; case T_MATRIX_3X2: return 24;
    case T_MATRIX_4X4: return 64; case T_MATRIX_5X4: return 80; case T_IUNKNOWN: case T_COLOR_CONTEXT: return sizeof(void *); default: return 4;
    }
}
static int value_is(const BYTE *b, const P *p)
{
    const float *f = (const float *)b;
    UINT32 n = type_size(p->type) / 4;
    if (p->type == T_IUNKNOWN || p->type == T_COLOR_CONTEXT) return !*(void **)b;
    if (p->type == T_ENUM || p->type == T_UINT32 || p->type == T_BOOL) return *(UINT32 *)b == (UINT32)p->def[0];
    if (p->type == T_MATRIX_3X2 || p->type == T_MATRIX_4X4 || p->type == T_MATRIX_5X4) {
        UINT32 cols = p->type == T_MATRIX_3X2 ? 2 : 4;
        for (UINT32 i = 0; i < n; i++) if (f[i] != (i / cols == i % cols ? 1.f : 0.f)) return 0;
        return 1;
    }
    for (UINT32 i = 0; i < n; i++) if (f[i] != p->def[i]) return 0;
    return 1;
}
/* names, types, sizes and sub-properties, which effects and GetEffectProperties' objects have in common */
static void check_description(Fx *p, const E *e)
{
    BYTE b[96];
    UINT32 n = prop_count(e);
    ok(p->v->GetPropertyCount(p) == n, "property count %u, want %u", p->v->GetPropertyCount(p), n);
    for (UINT32 i = 0; i < n; i++) {
        ok(name_is(p, i, e->p[i].name), "property %u is not %ls", i, e->p[i].name);
        ok(p->v->GetType(p, i) == e->p[i].type && p->v->GetValueSize(p, i) == type_size(e->p[i].type), "%ls: type %u, size %u", e->p[i].name, p->v->GetType(p, i), p->v->GetValueSize(p, i));
        Fx *s = NULL;
        HRESULT hr = p->v->GetSubProperties(p, i, &s);
        ok(hr == S_OK && s, "%ls: GetSubProperties %#lx", e->p[i].name, hr);
        if (!s) continue;
        ok(s->v->GetPropertyCount(s) == 0, "%ls: %u sub-properties of its own", e->p[i].name, s->v->GetPropertyCount(s));
        ok(name_is(s, D2D1_SUBPROPERTY_DISPLAYNAME, L"DisplayName") && string_is(s, D2D1_SUBPROPERTY_DISPLAYNAME, e->p[i].name), "%ls: display name", e->p[i].name);
        ok(name_is(s, D2D1_SUBPROPERTY_ISREADONLY, L"IsReadOnly") && getu(s, D2D1_SUBPROPERTY_ISREADONLY) == FALSE, "%ls: read-only", e->p[i].name);
        hr = s->v->GetValue(s, D2D1_SUBPROPERTY_DEFAULT, e->p[i].type, b, type_size(e->p[i].type));
        ok(hr == S_OK && value_is(b, &e->p[i]), "%ls: default %#lx", e->p[i].name, hr);
        ok((s->v->GetType(s, D2D1_SUBPROPERTY_FIELDS) == T_ARRAY) == (e->p[i].type == T_ENUM), "%ls: fields", e->p[i].name);
        ok(set(s, D2D1_SUBPROPERTY_DEFAULT, b, type_size(e->p[i].type)) == E_INVALIDARG, "%ls: sub-properties are read-only", e->p[i].name);
        REL(s);
    }
    static const struct { UINT32 i; const WCHAR *name; UINT32 type; } sys[] = {
        { D2D1_PROPERTY_CLSID, L"CLSID", T_CLSID }, { D2D1_PROPERTY_DISPLAYNAME, L"DisplayName", T_STRING }, { D2D1_PROPERTY_AUTHOR, L"Author", T_STRING },
        { D2D1_PROPERTY_CATEGORY, L"Category", T_STRING }, { D2D1_PROPERTY_DESCRIPTION, L"Description", T_STRING }, { D2D1_PROPERTY_INPUTS, L"Inputs", T_ARRAY },
        { D2D1_PROPERTY_CACHED, L"Cached", T_BOOL }, { D2D1_PROPERTY_PRECISION, L"Precision", T_ENUM }, { D2D1_PROPERTY_MIN_INPUTS, L"MinInputs", T_UINT32 }, { D2D1_PROPERTY_MAX_INPUTS, L"MaxInputs", T_UINT32 } };
    for (int i = 0; i < COUNT(sys); i++)
        ok(name_is(p, sys[i].i, sys[i].name) && p->v->GetType(p, sys[i].i) == sys[i].type, "property %ls: type %u", sys[i].name, p->v->GetType(p, sys[i].i));
    GUID id;
    ok(p->v->GetValue(p, D2D1_PROPERTY_CLSID, T_CLSID, (BYTE *)&id, 16) == S_OK && !memcmp(&id, e->id, 16), "CLSID property");
    ok(getu(p, D2D1_PROPERTY_INPUTS) == e->inputs && getu(p, D2D1_PROPERTY_MIN_INPUTS) == e->min && getu(p, D2D1_PROPERTY_MAX_INPUTS) == e->max, "inputs of effect %08lx", e->id->Data1);
    ok(p->v->GetValueSize(p, D2D1_PROPERTY_AUTHOR) > 2, "author");
}
static void test_registry(void)
{
    UINT32 ret = 99, reg = 99;
    GUID ids[128];
    HRESULT hr = ID2D1Factory1_GetRegisteredEffects(factory, NULL, 0, &ret, &reg);
    ok(hr == S_OK && ret == 0 && reg >= COUNT(table), "GetRegisteredEffects without a buffer: %#lx %u %u", hr, ret, reg);
    UINT32 all = reg;
    ret = reg = 99;
    hr = ID2D1Factory1_GetRegisteredEffects(factory, ids, 3, &ret, &reg);
    ok(hr == SMALL_BUFFER && ret == 3 && reg == all, "a small buffer: %#lx %u %u", hr, ret, reg);
    hr = ID2D1Factory1_GetRegisteredEffects(factory, ids, 128, &ret, &reg);
    ok(hr == S_OK && ret == all && reg == all, "all: %#lx %u %u", hr, ret, reg);
    ok(ID2D1Factory1_GetRegisteredEffects(factory, ids, 128, NULL, NULL) == S_OK, "without the counts");
    for (int k = 0; k < COUNT(table); k++) {
        int found = 0;
        for (UINT32 i = 0; i < all; i++) found += !memcmp(&ids[i], table[k].id, 16);
        ok(found == 1, "effect %08lx registered %d times", table[k].id->Data1, found);
        Fx *p = NULL, *p2 = NULL;
        hr = factory->lpVtbl->GetEffectProperties(factory, table[k].id, (ID2D1Properties **)&p);
        ok(hr == S_OK && p, "GetEffectProperties %08lx: %#lx", table[k].id->Data1, hr);
        if (!p) continue;
        hr = factory->lpVtbl->GetEffectProperties(factory, table[k].id, (ID2D1Properties **)&p2);
        ok(hr == S_OK && p == p2, "the same object again");
        REL(p2);
        check_description(p, &table[k]);
        BYTE v[96], zero[96] = { 0 };
        for (UINT32 i = 0; i < prop_count(&table[k]); i++) {
            UINT32 n = type_size(table[k].p[i].type);
            memset(v, 1, sizeof v);
            ok(p->v->GetValue(p, i, table[k].p[i].type, v, n) == S_OK && !memcmp(v, zero, n), "values without an effect are 0");
            ok(set(p, i, zero, n) == E_INVALIDARG, "and cannot be set");
        }
        ok(set(p, 99, zero, 4) == INVALID_PROPERTY, "unknown index");
        REL(p);
    }
    Fx *p = (void *)1;
    hr = factory->lpVtbl->GetEffectProperties(factory, &UNKNOWN_FX, (ID2D1Properties **)&p);
    ok(hr == NOT_FOUND && !p, "properties of an unknown effect: %#lx", hr);
    hr = ID2D1Factory1_UnregisterEffect(factory, &UNKNOWN_FX);
    ok(hr == NOT_REGISTERED, "UnregisterEffect, unknown: %#lx", hr);
    hr = ID2D1Factory1_UnregisterEffect(factory, &CLSID_D2D1Flood);
    ok(hr == NOT_REGISTERED, "UnregisterEffect, built-in: %#lx", hr);
    /* effects of the application are not there yet, and say so */
    hr = factory->lpVtbl->RegisterEffectFromString(factory, &UNKNOWN_FX, L"<Effect/>", NULL, 0, NULL);
    ok(FAILED(hr), "RegisterEffectFromString: %#lx", hr);
}
static void test_fields(void)
{
    Fx *p = NULL, *s = NULL, *f = NULL, *one = NULL;
    factory->lpVtbl->GetEffectProperties(factory, &CLSID_D2D1ColorMatrix, (ID2D1Properties **)&p);
    if (!p) return;
    ok(p->v->GetSubProperties(p, D2D1_COLORMATRIX_PROP_ALPHA_MODE, &s) == S_OK && s, "sub-properties of AlphaMode");
    ok(getu(s, D2D1_SUBPROPERTY_FIELDS) == 2, "AlphaMode has 2 fields");
    ok(s->v->GetSubProperties(s, D2D1_SUBPROPERTY_FIELDS, &f) == S_OK && f, "sub-properties of the fields");
    ok(f->v->GetPropertyCount(f) == 2 && name_is(f, 0, L"0") && name_is(f, 1, L"1") && string_is(f, 1, L"Straight"), "the fields");
    ok(f->v->GetSubProperties(f, 1, &one) == S_OK && one, "sub-properties of a field");
    ok(one->v->GetPropertyCount(one) == 1 && name_is(one, 0, L"Index") && one->v->GetType(one, 0) == T_UINT32 && getu(one, 0) == D2D1_COLORMATRIX_ALPHA_MODE_STRAIGHT, "a field's value");
    Fx *none = (void *)1;
    HRESULT hr = one->v->GetSubProperties(one, 0, &none);
    ok(hr == NO_SUBPROPERTIES && !none, "and nothing below that: %#lx", hr);
    REL(one); REL(f); REL(s);
    ok(p->v->GetSubProperties(p, D2D1_PROPERTY_INPUTS, &s) == S_OK && s->v->GetPropertyCount(s) == 1 && string_is(s, 0, L"Source") && getu(s, D2D1_SUBPROPERTY_ISREADONLY) == TRUE, "the inputs' names");
    REL(s);
    ok(p->v->GetSubProperties(p, D2D1_PROPERTY_INPUTS, NULL) == S_OK, "only asking");
    ok(p->v->GetSubProperties(p, D2D1_PROPERTY_AUTHOR, NULL) == NO_SUBPROPERTIES, "the author has none");
    ok(p->v->GetSubProperties(p, 77, &s) == INVALID_PROPERTY, "unknown index");
    REL(p);
    /* the documented range */
    factory->lpVtbl->GetEffectProperties(factory, &CLSID_D2D1GaussianBlur, (ID2D1Properties **)&p);
    float lo = 1, hi = 1;
    ok(p->v->GetSubProperties(p, 0, &s) == S_OK && s->v->GetValue(s, D2D1_SUBPROPERTY_MIN, T_FLOAT, (BYTE *)&lo, 4) == S_OK && s->v->GetValue(s, D2D1_SUBPROPERTY_MAX, T_FLOAT, (BYTE *)&hi, 4) == S_OK && lo == 0 && hi == 250, "range %g to %g", lo, hi);
    REL(s); REL(p);
}

/* ---- drawing ---- */
static ID3D11Device *dev;
static ID3D11DeviceContext *ctx;
static ID2D1Device *d2d;
static ID2D1DeviceContext *dc;
static ID2D1Bitmap1 *target;
#define W 64
static ID3D11Texture2D *tex, *staging;
static DWORD pix[W * W];
typedef struct { double r, g, b, a; } C;   /* premultiplied unless said otherwise */

static Fx *fx(const GUID *id)
{
    Fx *e = NULL;
    HRESULT hr = ID2D1DeviceContext_CreateEffect(dc, id, (ID2D1Effect **)&e);
    ok(hr == S_OK && e, "CreateEffect %08lx: %#lx", id->Data1, hr);
    if (!e) { printf("D2D1 EFFECT FAIL\n"); ExitProcess(1); }
    return e;
}
static Fx *fx_on(const GUID *id, void *image) { Fx *e = fx(id); e->v->SetInput(e, 0, image, TRUE); return e; }
/* the output; the effect keeps it alive */
static ID2D1Image *out(Fx *e) { ID2D1Image *i = NULL; e->v->GetOutput(e, &i); ok(i != NULL, "GetOutput"); REL(i); return i; }
static ID2D1Bitmap1 *bitmap_of(const DWORD *px, int w, int h, float dpi, UINT32 alpha)
{
    D2D1_BITMAP_PROPERTIES1 p = { { DXGI_FORMAT_B8G8R8A8_UNORM, alpha }, dpi, dpi, D2D1_BITMAP_OPTIONS_NONE, NULL };
    D2D1_SIZE_U s = { w, h };
    ID2D1Bitmap1 *b = NULL;
    HRESULT hr = dc->lpVtbl->CreateBitmap(dc, s, px, w * 4, &p, &b);
    ok(hr == S_OK && b, "CreateBitmap: %#lx", hr);
    return b;
}
static ID2D1Bitmap1 *plain(DWORD c, int w, int h)
{
    static DWORD px[W * W];
    for (int i = 0; i < w * h; i++) px[i] = c;
    return bitmap_of(px, w, h, 96, D2D1_ALPHA_MODE_PREMULTIPLIED);
}
static int ch(double v) { return (int)floor(fmin(fmax(v, 0), 1) * 255 + 0.5); }
static DWORD dword(C c) { return (DWORD)ch(c.a) << 24 | ch(c.r) << 16 | ch(c.g) << 8 | ch(c.b); }
static C color(DWORD d) { C c = { (d >> 16 & 255) / 255., (d >> 8 & 255) / 255., (d & 255) / 255., (d >> 24) / 255. }; return c; }
static C straight(C c) { C r = { 0, 0, 0, c.a }; if (c.a > 0) { r.r = c.r / c.a; r.g = c.g / c.a; r.b = c.b / c.a; } return r; }
static C premul(C c) { C r = { c.r * c.a, c.g * c.a, c.b * c.a, c.a }; return r; }
static int near_px(DWORD a, DWORD b, int tol)
{
    for (int s = 0; s < 32; s += 8) if (abs((int)(a >> s & 255) - (int)(b >> s & 255)) > tol) return 0;
    return 1;
}
static DWORD at(int x, int y) { return pix[y * W + x]; }
#define ok_px(x, y, want, tol, ...) do { DWORD g_ = at(x, y), w_ = (want); int good_ = near_px(g_, w_, tol); \
    ok(good_, "pixel (%d,%d) = %08lx, want %08lx", x, y, (unsigned long)g_, (unsigned long)w_); if (!good_) { printf("    " __VA_ARGS__); printf("\n"); } } while (0)
static void readback(void)
{
    ID3D11DeviceContext_CopyResource(ctx, (ID3D11Resource *)staging, (ID3D11Resource *)tex);
    D3D11_MAPPED_SUBRESOURCE m;
    memset(pix, 0xcc, sizeof pix);
    if (SUCCEEDED(ID3D11DeviceContext_Map(ctx, (ID3D11Resource *)staging, 0, D3D11_MAP_READ, 0, &m))) {
        for (int y = 0; y < W; y++) memcpy(pix + y * W, (BYTE *)m.pData + y * m.RowPitch, W * 4);
        ID3D11DeviceContext_Unmap(ctx, (ID3D11Resource *)staging, 0);
    }
}
static const D2D1_MATRIX_3X2_F identity = { { { 1, 0, 0, 1, 0, 0 } } };
static HRESULT draw_with(ID2D1Image *img, float x, float y, const D2D1_RECT_F *r, UINT32 interp, UINT32 mode, const D2D1_MATRIX_3X2_F *m, DWORD bg)
{
    C c = straight(color(bg));
    D2D1_COLOR_F back = { c.r, c.g, c.b, c.a };
    D2D1_POINT_2F o = { x, y };
    ID2D1RenderTarget_BeginDraw(AS_RT(dc));
    ID2D1RenderTarget_SetTransform(AS_RT(dc), m ? m : &identity);
    ID2D1RenderTarget_Clear(AS_RT(dc), &back);
    ID2D1DeviceContext_DrawImage(dc, img, &o, r, interp, mode);
    HRESULT hr = ID2D1RenderTarget_EndDraw(AS_RT(dc), NULL, NULL);
    ID2D1RenderTarget_SetTransform(AS_RT(dc), &identity);
    readback();
    return hr;
}
static void draw_at(Fx *e, float x, float y)
{
    HRESULT hr = draw_with(out(e), x, y, NULL, D2D1_INTERPOLATION_MODE_LINEAR, D2D1_COMPOSITE_MODE_SOURCE_OVER, NULL, 0);
    ok(hr == S_OK, "EndDraw: %#lx", hr);
}
static D2D1_RECT_F bounds(void *img)
{
    D2D1_RECT_F r = { 77, 77, 77, 77 };
    HRESULT hr = ID2D1DeviceContext_GetImageLocalBounds(dc, (ID2D1Image *)img, &r);
    ok(hr == S_OK, "GetImageLocalBounds: %#lx", hr);
    return r;
}
static int rect_is(D2D1_RECT_F r, double a, double b, double c, double d)
{ return fabs(r.left - a) < 1e-3 && fabs(r.top - b) < 1e-3 && fabs(r.right - c) < 1e-3 && fabs(r.bottom - d) < 1e-3; }
#define ok_bounds(e, a, b, c, d) do { D2D1_RECT_F r_ = bounds(out(e)); ok(rect_is(r_, a, b, c, d), "bounds %g %g %g %g, want %g %g %g %g", r_.left, r_.top, r_.right, r_.bottom, (double)(a), (double)(b), (double)(c), (double)(d)); } while (0)

static void setup(void)
{
    IDXGIDevice *xd = NULL;
    IDXGISurface *surf = NULL;
    ID3D11Device_QueryInterface(dev, &IID_IDXGIDevice, (void **)&xd);
    HRESULT hr = ID2D1Factory1_CreateDevice(factory, xd, &d2d);
    ok(hr == S_OK, "CreateDevice: %#lx", hr);
    hr = ID2D1Device_CreateDeviceContext(d2d, D2D1_DEVICE_CONTEXT_OPTIONS_NONE, &dc);
    ok(hr == S_OK, "CreateDeviceContext: %#lx", hr);
    D3D11_TEXTURE2D_DESC d = { W, W, 1, 1, DXGI_FORMAT_B8G8R8A8_UNORM, { 1, 0 }, D3D11_USAGE_DEFAULT, D3D11_BIND_RENDER_TARGET | D3D11_BIND_SHADER_RESOURCE, 0, 0 };
    ID3D11Device_CreateTexture2D(dev, &d, NULL, &tex);
    d.Usage = D3D11_USAGE_STAGING; d.BindFlags = 0; d.CPUAccessFlags = D3D11_CPU_ACCESS_READ;
    ID3D11Device_CreateTexture2D(dev, &d, NULL, &staging);
    ID3D11Texture2D_QueryInterface(tex, &IID_IDXGISurface, (void **)&surf);
    D2D1_BITMAP_PROPERTIES1 bp = { { DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_PREMULTIPLIED }, 96, 96, D2D1_BITMAP_OPTIONS_TARGET | D2D1_BITMAP_OPTIONS_CANNOT_DRAW, NULL };
    hr = ID2D1DeviceContext_CreateBitmapFromDxgiSurface(dc, surf, &bp, &target);
    ok(hr == S_OK, "CreateBitmapFromDxgiSurface: %#lx", hr);
    ID2D1DeviceContext_SetTarget(dc, (ID2D1Image *)target);
    IDXGISurface_Release(surf); IDXGIDevice_Release(xd);
}

/* ---- the object ---- */
static void test_object(void)
{
    Fx *e = (void *)1;
    HRESULT hr = ID2D1DeviceContext_CreateEffect(dc, &UNKNOWN_FX, (ID2D1Effect **)&e);
    ok(hr == HRESULT_FROM_WIN32(ERROR_NOT_FOUND) && !e, "an unknown effect: %#lx %p", hr, (void *)e);
    for (int k = 0; k < COUNT(table); k++) {
        BYTE b[96];
        e = fx(table[k].id);
        check_description(e, &table[k]);
        ok(e->v->GetInputCount(e) == table[k].inputs, "%u inputs", e->v->GetInputCount(e));
        ok(getu(e, D2D1_PROPERTY_CACHED) == FALSE && getu(e, D2D1_PROPERTY_PRECISION) == 0, "cached and precision");
        for (UINT32 i = 0; i < prop_count(&table[k]); i++) {
            const P *p = &table[k].p[i];
            hr = e->v->GetValue(e, i, p->type, b, type_size(p->type));
            ok(hr == S_OK && value_is(b, p), "effect %08lx, %ls: not its default, %#lx", table[k].id->Data1, p->name, hr);
            ok(set(e, i, b, type_size(p->type)) == S_OK, "%ls: setting the default", p->name);
            ok(set(e, i, b, type_size(p->type) - 1) == E_INVALIDARG && set(e, i, b, type_size(p->type) + 4) == E_INVALIDARG, "%ls: wrong sizes", p->name);
            ok(e->v->SetValue(e, i, T_BLOB, b, type_size(p->type)) == E_INVALIDARG, "%ls: wrong type", p->name);
            ok(set(e, i, NULL, type_size(p->type)) == E_INVALIDARG, "%ls: no value", p->name);
            if (p->type == T_FLOAT || p->type == T_VECTOR2 || p->type == T_VECTOR4 || p->type == T_MATRIX_5X4) {
                float nan[20];
                for (int j = 0; j < 20; j++) nan[j] = NAN;
                ok(set(e, i, nan, type_size(p->type)) == E_INVALIDARG, "%ls: not a number", p->name);
            }
            if (p->type == T_ENUM) { UINT32 bad = 1000; ok(set(e, i, &bad, 4) == E_INVALIDARG, "%ls: no such field", p->name); }
            ok(e->v->GetValue(e, i, p->type, b, type_size(p->type)) == S_OK && value_is(b, p), "%ls: unchanged after the failures", p->name);
        }
        REL(e);
    }
    e = fx(&CLSID_D2D1GaussianBlur);
    float f = 0;
    ok(e->v->SetValueByName(e, L"StandardDeviation", T_FLOAT, (BYTE *)&(float){ 7 }, 4) == S_OK, "SetValueByName");
    ok(e->v->GetValueByName(e, L"StandardDeviation", T_UNKNOWN, (BYTE *)&f, 4) == S_OK && f == 7, "GetValueByName: %g", f);
    ok(e->v->SetValueByName(e, L"standarddeviation", T_FLOAT, (BYTE *)&f, 4) == INVALID_PROPERTY, "names have a case");
    ok(e->v->SetValueByName(e, NULL, T_FLOAT, (BYTE *)&f, 4) == INVALID_PROPERTY, "no name");
    ok(e->v->GetPropertyIndex(e, L"Nothing") == 0xffffffff, "unknown name");
    UINT32 u = 5;
    ok(e->v->GetValue(e, 0, T_UINT32, (BYTE *)&u, 4) == E_INVALIDARG && u == 0, "wrong type clears the buffer: %u", u);
    ok(e->v->GetValue(e, 99, T_FLOAT, (BYTE *)&f, 4) == INVALID_PROPERTY && e->v->GetType(e, 99) == T_UNKNOWN && e->v->GetValueSize(e, 99) == 0 && e->v->GetPropertyNameLength(e, 99) == 0, "unknown index");
    WCHAR name[8];
    ok(e->v->GetPropertyName(e, 99, name, 8) == INVALID_PROPERTY && e->v->GetPropertyName(e, 0, name, 8) == SMALL_BUFFER, "name errors");
    ok(e->v->GetValue(e, D2D1_PROPERTY_DISPLAYNAME, T_STRING, (BYTE *)name, 16) == SMALL_BUFFER, "a string too long");
    ok(string_is(e, D2D1_PROPERTY_DISPLAYNAME, L"Gaussian Blur"), "display name");
    f = 251; ok(set(e, 0, &f, 4) == E_INVALIDARG, "deviation 251");
    f = -1; ok(set(e, 0, &f, 4) == E_INVALIDARG, "deviation -1");
    GUID id = UNKNOWN_FX;
    ok(set(e, D2D1_PROPERTY_CLSID, &id, 16) == E_INVALIDARG && set(e, D2D1_PROPERTY_MIN_INPUTS, &u, 4) == E_INVALIDARG && set(e, D2D1_PROPERTY_INPUTS, &u, 4) == E_INVALIDARG, "read-only properties");
    setu(e, D2D1_PROPERTY_CACHED, TRUE);
    setu(e, D2D1_PROPERTY_PRECISION, D2D1_BUFFER_PRECISION_16BPC_FLOAT);
    ok(getu(e, D2D1_PROPERTY_CACHED) == TRUE && getu(e, D2D1_PROPERTY_PRECISION) == D2D1_BUFFER_PRECISION_16BPC_FLOAT, "cached and precision can be set");
    u = 6; ok(set(e, D2D1_PROPERTY_PRECISION, &u, 4) == E_INVALIDARG, "no such precision");

    /* interfaces */
    ID2D1Image *i1 = NULL, *i2 = NULL;
    Fx *e2 = NULL;
    IUnknown *unk = NULL;
    e->v->GetOutput(e, &i1);
    ok(e->v->QueryInterface(e, &IID_ID2D1Image, (void **)&i2) == S_OK && i1 == i2, "the output is the effect's ID2D1Image");
    ok(QI(i1, &IID_ID2D1Effect, &e2) == S_OK && e2 == e, "and back");
    ok(QI(i1, &IID_IUnknown, &unk) == S_OK && (void *)unk == (void *)e, "one identity");
    REL(unk); REL(e2); REL(i2);
    ok(QI(i1, &IID_ID2D1Properties, &e2) == S_OK, "ID2D1Properties"); REL(e2);
    e2 = (void *)1;
    ok(e->v->QueryInterface(e, &IID_ID2D1Bitmap, (void **)&e2) == E_NOINTERFACE && !e2, "no bitmap");
    ID2D1Factory *f0 = NULL;
    i1->lpVtbl->Base.GetFactory((ID2D1Resource *)i1, &f0);
    ok((void *)f0 == (void *)factory, "the output's factory"); REL(f0);
    /* the output keeps the effect */
    REL(e);
    ok(ADDREF(i1) == 2, "only the output's reference is left");
    REL(i1);
    ok(REL(i1) == 0, "gone");

    /* inputs */
    ID2D1Bitmap1 *b = plain(0xffffffff, 4, 4);
    e = fx(&CLSID_D2D1Composite);
    ok(e->v->SetInputCount(e, 0) == E_INVALIDARG, "no inputs");
    ok(e->v->SetInputCount(e, 4) == S_OK && e->v->GetInputCount(e) == 4 && getu(e, D2D1_PROPERTY_INPUTS) == 4, "4 inputs");
    ADDREF(b);
    ULONG refs = REL(b);
    e->v->SetInput(e, 3, (ID2D1Image *)b, FALSE);
    e->v->SetInput(e, 4, (ID2D1Image *)b, FALSE);   /* ignored */
    e->v->GetInput(e, 3, &i1);
    ok((void *)i1 == (void *)b, "GetInput"); REL(i1);
    i1 = (void *)1; e->v->GetInput(e, 4, &i1); ok(!i1, "no fifth input");
    i1 = (void *)1; e->v->GetInput(e, 0, &i1); ok(!i1, "an empty input");
    e->v->SetInput(e, 2, (ID2D1Image *)dc, FALSE);   /* no image */
    e->v->GetInput(e, 2, &i1); ok(!i1, "something that is no image");
    ok(e->v->SetInputCount(e, 2) == S_OK, "2 inputs again");
    ADDREF(b);
    ok(REL(b) == refs, "the dropped input is released");
    e->v->SetInput(e, 0, (ID2D1Image *)b, TRUE); e->v->SetInput(e, 0, NULL, TRUE);
    ADDREF(b);
    ok(REL(b) == refs, "so is a replaced one");
    REL(e);
    e = fx(&CLSID_D2D1Blend);
    ok(e->v->SetInputCount(e, 1) == E_INVALIDARG && e->v->SetInputCount(e, 3) == E_INVALIDARG && e->v->SetInputCount(e, 2) == S_OK, "blend has 2 inputs");
    REL(e); REL(b);
}

/* ---- one colour in, one colour out ---- */
static const DWORD colors[] = { 0xffffffff, 0xff000000, 0xff4080c0, 0xffe01020, 0x80402010, 0x80800040, 0x00000000 };
typedef C (*formula)(C straight_in, const float *p);
static void check_color(Fx *e, formula f, const float *p, const char *what)
{
    for (int i = 0; i < COUNT(colors); i++) {
        ID2D1Bitmap1 *b = plain(colors[i], 8, 8);
        e->v->SetInput(e, 0, (ID2D1Image *)b, TRUE);
        draw_at(e, 10, 10);
        C w = f(straight(color(colors[i])), p);
        ok_px(13, 13, dword(w), 2, "%s of %08lx", what, colors[i]);
        ok_px(10, 17, dword(w), 2, "%s of %08lx, edge", what, colors[i]);
        ok_px(18, 13, 0, 0, "%s: outside", what);
        ok_px(9, 13, 0, 0, "%s: outside", what);
        REL(b);
    }
    ok_bounds(e, 0, 0, 8, 8);
    REL(e);
}
static double sat1(double v) { return fmin(fmax(v, 0), 1); }
static C clamped(C c) { C r = { sat1(c.r), sat1(c.g), sat1(c.b), sat1(c.a) }; return r; }
static C f_matrix(C c, const float *m)
{
    double v[4];
    for (int i = 0; i < 4; i++) v[i] = c.r * m[i] + c.g * m[4 + i] + c.b * m[8 + i] + c.a * m[12 + i] + m[16 + i];
    C r = { v[0], v[1], v[2], v[3] };
    return premul(clamped(r));
}
static C f_matrix_straight(C c, const float *m)   /* the values as they are: no alpha involved */
{
    c = premul(c);
    double v[4];
    for (int i = 0; i < 4; i++) v[i] = c.r * m[i] + c.g * m[4 + i] + c.b * m[8 + i] + c.a * m[12 + i] + m[16 + i];
    C r = { v[0], v[1], v[2], v[3] };
    return r;
}
static C f_saturation(C c, const float *p)
{
    double s = p[0], g = 0.213 * c.r + 0.715 * c.g + 0.072 * c.b;
    C r = { g + s * (c.r - g), g + s * (c.g - g), g + s * (c.b - g), c.a };
    return premul(clamped(r));
}
static C f_hue(C c, const float *p)
{
    double a = p[0] * 3.14159265358979 / 180, k = cos(a), s = sin(a);
    C r = { (0.213 + k * 0.787 - s * 0.213) * c.r + (0.715 - k * 0.715 - s * 0.715) * c.g + (0.072 - k * 0.072 + s * 0.928) * c.b,
            (0.213 - k * 0.213 + s * 0.143) * c.r + (0.715 + k * 0.285 + s * 0.140) * c.g + (0.072 - k * 0.072 - s * 0.283) * c.b,
            (0.213 - k * 0.213 - s * 0.787) * c.r + (0.715 - k * 0.715 + s * 0.715) * c.g + (0.072 + k * 0.928 + s * 0.072) * c.b, c.a };
    return premul(clamped(r));
}
static double curve(double x, const float *p)   /* p: white point, black point */
{
    if (x < p[2]) return x * p[3] / p[2];
    if (x < p[0]) return p[3] + (x - p[2]) * (p[1] - p[3]) / (p[0] - p[2]);
    return p[0] < 1 ? p[1] + (x - p[0]) * (1 - p[1]) / (1 - p[0]) : p[1];
}
static C f_brightness(C c, const float *p) { C r = { curve(c.r, p), curve(c.g, p), curve(c.b, p), c.a }; return premul(r); }
static C f_tint(C c, const float *p) { C r = { c.r * c.a * p[0] * p[3], c.g * c.a * p[1] * p[3], c.b * c.a * p[2] * p[3], c.a * p[3] }; return r; }
static C f_opacity(C c, const float *p) { c.a *= p[0]; return premul(c); }
static C f_premultiply(C c, const float *p) { (void)p; return premul(premul(c)); }
static C f_unpremultiply(C c, const float *p) { (void)p; return c; }
static C f_luminance(C c, const float *p) { (void)p; C r = { 0, 0, 0, 0.2125 * c.r + 0.7154 * c.g + 0.0721 * c.b }; return r; }
static C f_linear(C c, const float *p)   /* intercept, slope of each channel */
{ C r = { p[0] + p[1] * c.r, p[2] + p[3] * c.g, p[4] + p[5] * c.b, p[6] + p[7] * c.a }; return premul(clamped(r)); }
static C f_gamma(C c, const float *p)    /* amplitude, exponent, offset */
{
    C r = { p[0] * pow(c.r, p[1]) + p[2], p[3] * pow(c.g, p[4]) + p[5], p[6] * pow(c.b, p[7]) + p[8], p[9] * pow(c.a, p[10]) + p[11] };
    return premul(clamped(r));
}
static C f_copy(C c, const float *p) { (void)p; return premul(c); }
static double lin(double v) { return v <= 0.04045 ? v / 12.92 : pow((v + 0.055) / 1.055, 2.4); }
static double srgb(double v) { return v <= 0.0031308 ? v * 12.92 : 1.055 * pow(v, 1 / 2.4) - 0.055; }
static C f_to_linear(C c, const float *p) { (void)p; C r = { lin(c.r), lin(c.g), lin(c.b), c.a }; return premul(r); }
static C f_to_srgb(C c, const float *p) { (void)p; C r = { srgb(c.r), srgb(c.g), srgb(c.b), c.a }; return premul(r); }

static void test_colors(void)
{
    Fx *e = fx(&CLSID_D2D1ColorMatrix);
    float id[20] = { 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1 };
    check_color(e, f_matrix, id, "the identity matrix");
    float m[20] = { 0.2f, 0.9f, 0, 0, 0.5f, 0.1f, 0.3f, 0, 0, 0.2f, 0.6f, 0.1f, 0, 0, 0, 0.8f, 0.1f, -0.1f, 0.05f, 0 };
    e = fx(&CLSID_D2D1ColorMatrix);
    ok(set(e, D2D1_COLORMATRIX_PROP_COLOR_MATRIX, m, 80) == S_OK, "ColorMatrix");
    setu(e, D2D1_COLORMATRIX_PROP_CLAMP_OUTPUT, TRUE);
    check_color(e, f_matrix, m, "a matrix");
    e = fx(&CLSID_D2D1ColorMatrix);
    set(e, D2D1_COLORMATRIX_PROP_COLOR_MATRIX, m, 80);
    setu(e, D2D1_COLORMATRIX_PROP_ALPHA_MODE, D2D1_COLORMATRIX_ALPHA_MODE_STRAIGHT);
    check_color(e, f_matrix_straight, m, "a matrix, straight");
    for (int i = 0; i < 4; i++) {
        static const float s[] = { 0, 0.5f, 1, 2 };
        e = fx(&CLSID_D2D1Saturation);
        setf(e, 0, s[i]);
        check_color(e, f_saturation, &s[i], "saturation");
    }
    for (int i = 0; i < 4; i++) {
        static const float a[] = { 0, 90, 200, 360 };
        e = fx(&CLSID_D2D1HueRotation);
        setf(e, 0, a[i]);
        check_color(e, f_hue, &a[i], "hue rotation");
    }
    static const float points[][4] = { { 1, 1, 0, 0 }, { 1, 0.8f, 0, 0.2f }, { 0.7f, 1, 0.2f, 0 }, { 0.6f, 0.9f, 0.3f, 0.1f } };
    for (int i = 0; i < COUNT(points); i++) {
        e = fx(&CLSID_D2D1Brightness);
        setv(e, D2D1_BRIGHTNESS_PROP_WHITE_POINT, points[i][0], points[i][1], 0, 0, 2);
        setv(e, D2D1_BRIGHTNESS_PROP_BLACK_POINT, points[i][2], points[i][3], 0, 0, 2);
        check_color(e, f_brightness, points[i], "brightness");
    }
    static const float t[4] = { 0.5f, 0.25f, 1, 0.6f };
    e = fx(&FX_Tint); setv(e, 0, t[0], t[1], t[2], t[3], 4); check_color(e, f_tint, t, "tint");
    static const float o[3] = { 0, 0.3f, 1 };
    for (int i = 0; i < 3; i++) { e = fx(&FX_Opacity); setf(e, 0, o[i]); check_color(e, f_opacity, &o[i], "opacity"); }
    check_color(fx(&CLSID_D2D1Premultiply), f_premultiply, NULL, "premultiply");
    check_color(fx(&CLSID_D2D1UnPremultiply), f_unpremultiply, NULL, "unpremultiply");
    check_color(fx(&CLSID_D2D1LuminanceToAlpha), f_luminance, NULL, "luminance to alpha");
    static const float l[8] = { 0.1f, 0.5f, 0, 2, 1, -1, 0, 0.5f };
    e = fx(&CLSID_D2D1LinearTransfer);
    for (int i = 0; i < 4; i++) { setf(e, i * 3, l[i * 2]); setf(e, i * 3 + 1, l[i * 2 + 1]); }
    setu(e, D2D1_LINEARTRANSFER_PROP_CLAMP_OUTPUT, TRUE);
    check_color(e, f_linear, l, "linear transfer");
    static const float g[12] = { 1, 2, 0, 0.8f, 0.5f, 0.1f, 1, 1, 0, 1, 1, 0 };
    e = fx(&CLSID_D2D1GammaTransfer);
    for (int i = 0; i < 4; i++) for (int k = 0; k < 3; k++) setf(e, i * 4 + k, g[i * 3 + k]);
    check_color(e, f_gamma, g, "gamma transfer");
    e = fx(&CLSID_D2D1GammaTransfer);
    for (int i = 0; i < 4; i++) { for (int k = 0; k < 3; k++) setf(e, i * 4 + k, 0.3f); setu(e, i * 4 + 3, TRUE); }
    check_color(e, f_copy, NULL, "gamma transfer, disabled");
    /* colour management */
    ID2D1ColorContext *s = NULL, *sc = NULL, *got = NULL;
    ok(ID2D1DeviceContext_CreateColorContext(dc, D2D1_COLOR_SPACE_SRGB, NULL, 0, &s) == S_OK && ID2D1DeviceContext_CreateColorContext(dc, D2D1_COLOR_SPACE_SCRGB, NULL, 0, &sc) == S_OK, "colour contexts");
    check_color(fx(&CLSID_D2D1ColorManagement), f_copy, NULL, "colour management without contexts");
    e = fx(&CLSID_D2D1ColorManagement);
    ok(e->v->SetValue(e, D2D1_COLORMANAGEMENT_PROP_SOURCE_COLOR_CONTEXT, T_COLOR_CONTEXT, (BYTE *)&s, sizeof s) == S_OK && set(e, D2D1_COLORMANAGEMENT_PROP_DESTINATION_COLOR_CONTEXT, &sc, sizeof sc) == S_OK, "setting contexts");
    ok(e->v->GetValue(e, D2D1_COLORMANAGEMENT_PROP_DESTINATION_COLOR_CONTEXT, T_COLOR_CONTEXT, (BYTE *)&got, sizeof got) == S_OK && got == sc, "getting one"); REL(got);
    ok(set(e, D2D1_COLORMANAGEMENT_PROP_SOURCE_COLOR_CONTEXT, &dc, sizeof dc) == E_INVALIDARG, "no colour context");
    check_color(e, f_to_linear, NULL, "sRGB to scRGB");
    e = fx(&CLSID_D2D1ColorManagement);
    set(e, D2D1_COLORMANAGEMENT_PROP_SOURCE_COLOR_CONTEXT, &sc, sizeof sc); set(e, D2D1_COLORMANAGEMENT_PROP_DESTINATION_COLOR_CONTEXT, &s, sizeof s);
    check_color(e, f_to_srgb, NULL, "scRGB to sRGB");
    ok(REL(s) == 0 && REL(sc) == 0, "the effects released the contexts");
}

/* ---- two inputs ---- */
static double b_burn(double s, double d) { return d >= 1 ? 1 : s <= 0 ? 0 : 1 - fmin(1, (1 - d) / s); }
static double b_dodge(double s, double d) { return d <= 0 ? 0 : s >= 1 ? 1 : fmin(1, d / (1 - s)); }
static double b_hard(double s, double d) { return s <= 0.5 ? 2 * s * d : 1 - 2 * (1 - s) * (1 - d); }
static double b_soft(double s, double d)
{
    if (s <= 0.5) return d - (1 - 2 * s) * d * (1 - d);
    return d + (2 * s - 1) * ((d <= 0.25 ? ((16 * d - 12) * d + 4) * d : sqrt(d)) - d);
}
static double blend1(int m, double s, double d)
{
    switch (m) {
    case D2D1_BLEND_MODE_MULTIPLY: return s * d;
    case D2D1_BLEND_MODE_SCREEN: return s + d - s * d;
    case D2D1_BLEND_MODE_DARKEN: return fmin(s, d);
    case D2D1_BLEND_MODE_LIGHTEN: return fmax(s, d);
    case D2D1_BLEND_MODE_COLOR_BURN: return b_burn(s, d);
    case D2D1_BLEND_MODE_LINEAR_BURN: return fmax(s + d - 1, 0);
    case D2D1_BLEND_MODE_COLOR_DODGE: return b_dodge(s, d);
    case D2D1_BLEND_MODE_LINEAR_DODGE: return fmin(s + d, 1);
    case D2D1_BLEND_MODE_OVERLAY: return b_hard(d, s);
    case D2D1_BLEND_MODE_SOFT_LIGHT: return b_soft(s, d);
    case D2D1_BLEND_MODE_HARD_LIGHT: return b_hard(s, d);
    case D2D1_BLEND_MODE_VIVID_LIGHT: return s <= 0.5 ? b_burn(2 * s, d) : b_dodge(2 * s - 1, d);
    case D2D1_BLEND_MODE_LINEAR_LIGHT: return sat1(d + 2 * s - 1);
    case D2D1_BLEND_MODE_PIN_LIGHT: return s <= 0.5 ? fmin(d, 2 * s) : fmax(d, 2 * s - 1);
    case D2D1_BLEND_MODE_HARD_MIX: return s + d > 1 ? 1 : 0;
    case D2D1_BLEND_MODE_DIFFERENCE: return fabs(s - d);
    case D2D1_BLEND_MODE_EXCLUSION: return s + d - 2 * s * d;
    case D2D1_BLEND_MODE_SUBTRACT: return fmax(d - s, 0);
    default: return d <= 0 ? 0 : s <= 0 ? 1 : fmin(d / s, 1);
    }
}
static double lum(C c) { return 0.3 * c.r + 0.59 * c.g + 0.11 * c.b; }
static double max3(C c) { return fmax(c.r, fmax(c.g, c.b)); }
static double min3(C c) { return fmin(c.r, fmin(c.g, c.b)); }
static C set_lum(C c, double l)
{
    double d = l - lum(c);
    c.r += d; c.g += d; c.b += d;
    double n = min3(c), x = max3(c);
    if (n < 0) { double k = l / (l - n); c.r = l + (c.r - l) * k; c.g = l + (c.g - l) * k; c.b = l + (c.b - l) * k; }
    if (x > 1) { double k = (1 - l) / (x - l); c.r = l + (c.r - l) * k; c.g = l + (c.g - l) * k; c.b = l + (c.b - l) * k; }
    return c;
}
static C set_sat(C c, double s)
{
    double n = min3(c), w = max3(c) - n;
    C r = { 0, 0, 0, c.a };
    if (w > 0) { r.r = (c.r - n) * s / w; r.g = (c.g - n) * s / w; r.b = (c.b - n) * s / w; }
    return r;
}
static C blend(int m, C s, C d)   /* premultiplied */
{
    C a = straight(s), b = straight(d), f;
    switch (m) {
    case D2D1_BLEND_MODE_DARKER_COLOR: f = lum(a) <= lum(b) ? a : b; break;
    case D2D1_BLEND_MODE_LIGHTER_COLOR: f = lum(a) > lum(b) ? a : b; break;
    case D2D1_BLEND_MODE_HUE: f = set_lum(set_sat(a, max3(b) - min3(b)), lum(b)); break;
    case D2D1_BLEND_MODE_SATURATION: f = set_lum(set_sat(b, max3(a) - min3(a)), lum(b)); break;
    case D2D1_BLEND_MODE_COLOR: f = set_lum(a, lum(b)); break;
    case D2D1_BLEND_MODE_LUMINOSITY: f = set_lum(b, lum(a)); break;
    default: f.r = blend1(m, a.r, b.r); f.g = blend1(m, a.g, b.g); f.b = blend1(m, a.b, b.b); f.a = 0;
    }
    double k = s.a * d.a;
    C r = { s.r * (1 - d.a) + d.r * (1 - s.a) + f.r * k, s.g * (1 - d.a) + d.g * (1 - s.a) + f.g * k, s.b * (1 - d.a) + d.b * (1 - s.a) + f.b * k, s.a + d.a * (1 - s.a) };
    return r;
}
/* destination (0,0)-(8,8) and source (4,4)-(12,12), drawn at (10, 10): pixels of each alone and of both */
static Fx *moved(void *img, float x, float y)
{
    Fx *e = fx_on(&CLSID_D2D12DAffineTransform, img);
    D2D1_MATRIX_3X2_F m = { { { 1, 0, 0, 1, x, y } } };
    ok(set(e, D2D1_2DAFFINETRANSFORM_PROP_TRANSFORM_MATRIX, &m, sizeof m) == S_OK, "TransformMatrix");
    return e;
}
static void test_two_inputs(void)
{
    static const struct { DWORD d, s; } pairs[] = { { 0xff4080c0, 0xffe0a030 }, { 0xffc06020, 0xff2060a0 }, { 0x80402010, 0xff30c090 }, { 0xff4080c0, 0x80601040 }, { 0x80307020, 0x60204050 } };
    for (int k = 0; k < COUNT(pairs); k++) {
        ID2D1Bitmap1 *db = plain(pairs[k].d, 8, 8), *sb = plain(pairs[k].s, 8, 8);
        C d = color(pairs[k].d), s = color(pairs[k].s), none = { 0, 0, 0, 0 };
        Fx *mv = moved(sb, 4, 4), *e = fx_on(&CLSID_D2D1Blend, db);
        e->v->SetInput(e, 1, out(mv), TRUE);
        for (int m = 0; m <= D2D1_BLEND_MODE_DIVISION; m++) {
            setu(e, 0, m);
            draw_at(e, 10, 10);
            if (m == D2D1_BLEND_MODE_DISSOLVE) {   /* each pixel is one of the two */
                int src = 0, dst = 0;
                for (int y = 14; y < 18; y++) for (int x = 14; x < 18; x++) {
                    if (near_px(at(x, y), dword(d), 1)) dst++;
                    C full = straight(s); full.a = 1;
                    if (near_px(at(x, y), dword(full), 1)) src++;
                }
                ok(src + dst == 16 && (s.a < 1 ? src > 0 && dst > 0 : src == 16), "dissolve: %d source, %d destination", src, dst);
                continue;
            }
            ok_px(15, 15, dword(blend(m, s, d)), 2, "blend mode %d, pair %d", m, k);
            ok_px(11, 11, pairs[k].d, 1, "blend mode %d, pair %d, destination alone", m, k);
            ok_px(20, 20, pairs[k].s, 1, "blend mode %d, pair %d, source alone", m, k);
        }
        ok_bounds(e, 0, 0, 12, 12);
        REL(e);

        e = fx_on(&CLSID_D2D1Composite, db);
        e->v->SetInput(e, 1, out(mv), TRUE);
        for (int m = 0; m <= D2D1_COMPOSITE_MODE_MASK_INVERT; m++) {
            /* Porter and Duff: the factors of source and destination at a pixel */
            const C in[3][2] = { { none, d }, { s, d }, { s, none } };
            const int px[3] = { 11, 15, 20 };
            setu(e, 0, m);
            draw_at(e, 10, 10);
            for (int i = 0; i < 3; i++) {
                C a = in[i][0], b = in[i][1];
                double fs = 1, fd = 0;
                switch (m) {
                case D2D1_COMPOSITE_MODE_SOURCE_OVER: fd = 1 - a.a; break;
                case D2D1_COMPOSITE_MODE_DESTINATION_OVER: fs = 1 - b.a; fd = 1; break;
                case D2D1_COMPOSITE_MODE_SOURCE_IN: fs = b.a; break;
                case D2D1_COMPOSITE_MODE_DESTINATION_IN: fs = 0; fd = a.a; break;
                case D2D1_COMPOSITE_MODE_SOURCE_OUT: fs = 1 - b.a; break;
                case D2D1_COMPOSITE_MODE_DESTINATION_OUT: fs = 0; fd = 1 - a.a; break;
                case D2D1_COMPOSITE_MODE_SOURCE_ATOP: fs = b.a; fd = 1 - a.a; break;
                case D2D1_COMPOSITE_MODE_DESTINATION_ATOP: fs = 1 - b.a; fd = a.a; break;
                case D2D1_COMPOSITE_MODE_XOR: fs = 1 - b.a; fd = 1 - a.a; break;
                case D2D1_COMPOSITE_MODE_PLUS: fd = 1; break;
                case D2D1_COMPOSITE_MODE_BOUNDED_SOURCE_COPY: if (!i) { fs = 0; fd = 1; } break;
                }
                C w = { a.r * fs + b.r * fd, a.g * fs + b.g * fd, a.b * fs + b.b * fd, a.a * fs + b.a * fd };
                if (m == D2D1_COMPOSITE_MODE_MASK_INVERT) {   /* (1 - D) S + (1 - Sa) D, the alpha stays */
                    C v = { (1 - b.r) * a.r + (1 - a.a) * b.r, (1 - b.g) * a.g + (1 - a.a) * b.g, (1 - b.b) * a.b + (1 - a.a) * b.b, b.a };
                    w = v;
                }
                if (i == 2 && m == D2D1_COMPOSITE_MODE_MASK_INVERT) continue;   /* colour without alpha: depends on the target */
                ok_px(px[i], px[i], dword(w), 2, "composite mode %d, pair %d, place %d", m, k, i);
            }
            static const float want[13][4] = { { 0, 0, 12, 12 }, { 0, 0, 12, 12 }, { 4, 4, 8, 8 }, { 4, 4, 8, 8 }, { 4, 4, 12, 12 }, { 0, 0, 8, 8 }, { 0, 0, 8, 8 },
                { 4, 4, 12, 12 }, { 0, 0, 12, 12 }, { 0, 0, 12, 12 }, { 4, 4, 12, 12 }, { 0, 0, 12, 12 }, { 0, 0, 12, 12 } };
            ok_bounds(e, want[m][0], want[m][1], want[m][2], want[m][3]);
        }
        REL(e);

        e = fx_on(&FX_AlphaMask, db);
        e->v->SetInput(e, 1, out(mv), TRUE);
        draw_at(e, 10, 10);
        C w = { d.r * s.a, d.g * s.a, d.b * s.a, d.a * s.a };
        ok_px(15, 15, dword(w), 2, "alpha mask");
        ok_px(11, 11, 0, 0, "outside the mask"); ok_px(20, 20, 0, 0, "outside the image");
        ok_bounds(e, 4, 4, 8, 8);
        REL(e);

        e = fx_on(&CLSID_D2D1ArithmeticComposite, db);
        e->v->SetInput(e, 1, out(mv), TRUE);
        setv(e, 0, 0.5f, 0.25f, 0.5f, 0, 4);
        draw_at(e, 10, 10);
        C ar = { 0.5 * s.r * d.r + 0.25 * d.r + 0.5 * s.r, 0.5 * s.g * d.g + 0.25 * d.g + 0.5 * s.g, 0.5 * s.b * d.b + 0.25 * d.b + 0.5 * s.b, 0.5 * s.a * d.a + 0.25 * d.a + 0.5 * s.a };
        ok_px(15, 15, dword(ar), 2, "arithmetic composite");
        ok_bounds(e, 0, 0, 12, 12);
        setv(e, 0, 1, 0, 0, 0, 4);
        ok_bounds(e, 4, 4, 8, 8);
        REL(e); REL(mv); REL(db); REL(sb);
    }
    /* more than two inputs: one after the other onto the first */
    ID2D1Bitmap1 *b[3] = { plain(0xffff0000, 4, 4), plain(0x80008000, 4, 4), plain(0x80000080, 4, 4) };
    Fx *e = fx(&CLSID_D2D1Composite);
    ok(e->v->SetInputCount(e, 3) == S_OK, "3 inputs");
    for (int i = 0; i < 3; i++) e->v->SetInput(e, i, (ID2D1Image *)b[i], TRUE);
    draw_at(e, 0, 0);
    ok_px(1, 1, 0xff3f3f80, 2, "three layers");
    ok(e->v->SetInputCount(e, 1) == S_OK, "1 input");
    draw_at(e, 0, 0);
    ok_px(1, 1, 0xffff0000, 0, "a composite of one image");
    REL(e);
    for (int i = 0; i < 3; i++) REL(b[i]);
}

/* ---- places ---- */
static ID2D1Bitmap1 *gradient(int w, int h, float dpi)   /* pixel (x, y): red 16 x, green 16 y, opaque */
{
    static DWORD px[W * W];
    for (int y = 0; y < h; y++) for (int x = 0; x < w; x++) px[y * w + x] = 0xff000000 | x * 16 << 16 | y * 16 << 8;
    return bitmap_of(px, w, h, dpi, D2D1_ALPHA_MODE_PREMULTIPLIED);
}
static DWORD gp(int x, int y) { return 0xff000000 | x * 16 << 16 | y * 16 << 8; }
static void set_dpi(float d) { ID2D1RenderTarget_SetDpi(AS_RT(dc), d, d); }
static void test_geometry(void)
{
    ID2D1Bitmap1 *b = gradient(16, 16, 96);
    /* crop */
    Fx *e = fx_on(&CLSID_D2D1Crop, b);
    static const float crops[][8] = { { 0, 0, 8, 8, 0, 0, 8, 8 }, { 4, 4, 8, 8, 4, 4, 8, 8 }, { 10, 10, 20, 20, 10, 10, 16, 16 }, { -10, 10, 20, 12, 0, 10, 16, 12 },
        { 3, -2, 5, 1, 3, 0, 5, 1 }, { -1, -1, 20, 20, 0, 0, 16, 16 }, { -5, -5, -1, -1, 0, 0, 0, 0 } };
    ok_bounds(e, 0, 0, 16, 16);
    for (int i = 0; i < COUNT(crops); i++) {
        const float *c = crops[i];
        setv(e, 0, c[0], c[1], c[2], c[3], 4);
        ok_bounds(e, c[4], c[5], c[6], c[7]);
        draw_at(e, 8, 8);
        int bad = 0;
        for (int y = 0; y < 32; y++) for (int x = 0; x < 32; x++) {
            int ix = x - 8, iy = y - 8, in = ix >= c[4] && ix < c[6] && iy >= c[5] && iy < c[7];
            bad += !near_px(at(x, y), in ? gp(ix, iy) : 0, 1);
        }
        ok(!bad, "crop %d: %d wrong pixels", i, bad);
    }
    setv(e, 0, 2.5f, 3.25f, 8, 8, 4);
    draw_at(e, 0, 0);
    ok_px(2, 5, 0x80100028, 60, "soft edge"); ok((at(2, 5) >> 24) == 0x80 || (at(2, 5) >> 24) == 0x7f, "half of the pixel: %02lx", at(2, 5) >> 24);
    ok(abs((int)(at(5, 3) >> 24) - 191) <= 1, "three quarters: %lu", at(5, 3) >> 24);
    setu(e, D2D1_CROP_PROP_BORDER_MODE, D2D1_BORDER_MODE_HARD);
    ok_bounds(e, 2, 3, 8, 8);
    draw_at(e, 0, 0);
    ok_px(2, 5, gp(2, 5), 1, "hard edge"); ok_px(5, 3, gp(5, 3), 1, "hard edge"); ok_px(1, 5, 0, 0, "outside");
    REL(e);

    /* affine: an offset moves pixels without changing them */
    e = moved(b, 5, 7);
    ok_bounds(e, 5, 7, 21, 23);
    draw_at(e, 0, 0);
    int bad = 0;
    for (int y = 0; y < 32; y++) for (int x = 0; x < 32; x++) bad += !near_px(at(x, y), x >= 5 && x < 21 && y >= 7 && y < 23 ? gp(x - 5, y - 7) : 0, 0);
    ok(!bad, "offset: %d wrong pixels", bad);
    /* nearest neighbour, twice as big, a quarter turn */
    D2D1_MATRIX_3X2_F m = { { { 0, 2, -2, 0, 32, 0 } } };
    set(e, D2D1_2DAFFINETRANSFORM_PROP_TRANSFORM_MATRIX, &m, sizeof m);
    setu(e, D2D1_2DAFFINETRANSFORM_PROP_INTERPOLATION_MODE, D2D1_2DAFFINETRANSFORM_INTERPOLATION_MODE_NEAREST_NEIGHBOR);
    setu(e, D2D1_2DAFFINETRANSFORM_PROP_BORDER_MODE, D2D1_BORDER_MODE_HARD);
    ok_bounds(e, 0, 0, 32, 32);
    draw_at(e, 4, 4);
    bad = 0;
    for (int y = 0; y < 40; y++) for (int x = 0; x < 40; x++) {
        int in = x >= 4 && x < 36 && y >= 4 && y < 36;
        bad += !near_px(at(x, y), in ? gp((y - 4) / 2, (35 - x) / 2) : 0, 0);
    }
    ok(!bad, "turned: %d wrong pixels", bad);
    /* the filters on a place inside: a gradient stays one */
    D2D1_MATRIX_3X2_F three = { { { 3, 0, 0, 3, 0, 0 } } };
    set(e, D2D1_2DAFFINETRANSFORM_PROP_TRANSFORM_MATRIX, &three, sizeof three);
    for (int i = 1; i <= 5; i++) {
        setu(e, D2D1_2DAFFINETRANSFORM_PROP_INTERPOLATION_MODE, i);
        draw_at(e, 0, 0);
        double u = 25.5 / 3 - 0.5, v = 20.5 / 3 - 0.5;
        DWORD want = 0xff000000 | (int)(u * 16 + 0.5) << 16 | (int)(v * 16 + 0.5) << 8;
        ok_px(25, 20, want, 2, "filter %d", i);
        ok_px(0, 0, gp(0, 0), i == 2 || i == 5 ? 3 : 0, "filter %d, hard edge", i);
        ok_px(47, 47, gp(15, 15), i == 2 || i == 5 ? 3 : 0, "filter %d, hard edge", i);
    }
    /* smaller: the better ones do not skip pixels */
    static DWORD stripes[64 * 64];
    for (int i = 0; i < 64 * 64; i++) stripes[i] = i % 8 == 3 ? 0xffffffff : 0xff000000;
    ID2D1Bitmap1 *st = bitmap_of(stripes, 64, 64, 96, D2D1_ALPHA_MODE_PREMULTIPLIED);
    D2D1_MATRIX_3X2_F eighth = { { { 0.125f, 0, 0, 0.125f, 0, 0 } } };
    set(e, D2D1_2DAFFINETRANSFORM_PROP_TRANSFORM_MATRIX, &eighth, sizeof eighth);
    e->v->SetInput(e, 0, (ID2D1Image *)st, TRUE);
    setu(e, 0, D2D1_2DAFFINETRANSFORM_INTERPOLATION_MODE_ANISOTROPIC);
    draw_at(e, 0, 0);
    ok_px(4, 4, 0xff202020, 2, "an eighth of the pixels is white");
    REL(st);
    /* a singular matrix: nothing */
    D2D1_MATRIX_3X2_F flat = { { { 1, 0, 0, 0, 0, 0 } } };
    set(e, D2D1_2DAFFINETRANSFORM_PROP_TRANSFORM_MATRIX, &flat, sizeof flat);
    ok_bounds(e, 0, 0, 0, 0);
    draw_at(e, 0, 0);
    ok_px(1, 0, 0, 0, "nothing");
    REL(e);
    /* bounds Windows has for a soft edge (half a pixel around the input, then whole pixels) */
    ID2D1Bitmap1 *four = plain(0xffffffff, 4, 4);
    e = moved(four, 0, 0);
    ok_bounds(e, 0, 0, 4, 4);
    const float q = sqrtf(0.5f);
    const D2D1_MATRIX_3X2_F win_m[3] = { { { { q, q, -q, q, -2, -2 } } }, { { { 0.75f, 0, 0, 2.5f, -2, -2 } } }, { { { 1, 1, -1, 1, -2, -2 } } } };
    static const float win_b[2][3][4] = { { { -6, -3, 2, 4 }, { -2, -3, 1, 9 }, { -7, -3, 3, 7 } }, { { -14, -3, 10, 21 }, { -2, -3, 10, 39 }, { -19, -3, 15, 31 } } };
    for (int i = 0; i < 6; i++) {
        const float *w = win_b[i / 3][i % 3];
        e->v->SetInput(e, 0, (ID2D1Image *)(i < 3 ? four : b), TRUE);
        set(e, D2D1_2DAFFINETRANSFORM_PROP_TRANSFORM_MATRIX, &win_m[i % 3], sizeof *win_m);
        ok_bounds(e, w[0], w[1], w[2], w[3]);
    }
    REL(e);

    e = fx_on(&CLSID_D2D1Scale, b);
    setv(e, D2D1_SCALE_PROP_SCALE, 2, 2, 0, 0, 2);
    setv(e, D2D1_SCALE_PROP_CENTER_POINT, 8, 8, 0, 0, 2);
    setu(e, D2D1_SCALE_PROP_INTERPOLATION_MODE, D2D1_SCALE_INTERPOLATION_MODE_NEAREST_NEIGHBOR);
    setu(e, D2D1_SCALE_PROP_BORDER_MODE, D2D1_BORDER_MODE_HARD);
    ok_bounds(e, -8, -8, 24, 24);
    draw_at(e, 8, 8);
    bad = 0;
    for (int y = 0; y < 40; y++) for (int x = 0; x < 40; x++) bad += !near_px(at(x, y), x < 32 && y < 32 ? gp(x / 2, y / 2) : 0, 0);
    ok(!bad, "scale: %d wrong pixels", bad);
    REL(e);

    /* border and tile go on for ever */
    ID2D1Bitmap1 *small = gradient(4, 3, 96);
    e = fx_on(&CLSID_D2D1Border, small);
    for (int mode = 0; mode < 3; mode++) {
        setu(e, 0, mode); setu(e, 1, mode);
        D2D1_RECT_F r = bounds(out(e));
        ok(r.left <= -2147483648.f && r.right >= 2147483648.f && r.top <= -2147483648.f && r.bottom >= 2147483648.f, "border: bounds %g %g %g %g", r.left, r.top, r.right, r.bottom);
        draw_at(e, 20, 20);
        bad = 0;
        for (int y = 0; y < W; y++) for (int x = 0; x < W; x++) {
            int i[2] = { x - 20, y - 20 }, n[2] = { 4, 3 };
            for (int a = 0; a < 2; a++) {
                if (mode == 0) i[a] = i[a] < 0 ? 0 : i[a] >= n[a] ? n[a] - 1 : i[a];
                else {
                    int per = mode == 1 ? n[a] : 2 * n[a];
                    i[a] = ((i[a] % per) + per) % per;
                    if (i[a] >= n[a]) i[a] = per - 1 - i[a];
                }
            }
            bad += !near_px(at(x, y), gp(i[0], i[1]), 1);
        }
        ok(!bad, "border mode %d: %d wrong pixels", mode, bad);
    }
    REL(e);
    e = fx_on(&CLSID_D2D1Tile, b);
    setv(e, 0, 2, 3, 7, 10, 4);
    draw_at(e, 0, 0);
    bad = 0;
    for (int y = 0; y < W; y++) for (int x = 0; x < W; x++) bad += !near_px(at(x, y), gp(2 + (x - 2 + 5) % 5, 3 + (y - 3 + 7) % 7), 1);
    ok(!bad, "tile: %d wrong pixels", bad);
    setv(e, 0, 5, 5, 5, 9, 4);
    ok_bounds(e, 0, 0, 0, 0);
    REL(e);

    e = fx(&CLSID_D2D1Flood);
    setv(e, 0, 1, 0.5f, 0, 0.5f, 4);
    D2D1_RECT_F r = bounds(out(e));
    ok(r.left <= -2147483648.f && r.bottom >= 2147483648.f, "flood: bounds %g %g %g %g", r.left, r.top, r.right, r.bottom);
    draw_at(e, 0, 0);
    ok_px(0, 0, 0x80804000, 1, "flood"); ok_px(63, 63, 0x80804000, 1, "flood");
    Fx *c = fx_on(&CLSID_D2D1Crop, out(e));
    setv(c, 0, 10, 10, 20, 20, 4);
    ok_bounds(c, 10, 10, 20, 20);
    draw_at(c, 0, 0);
    ok_px(10, 10, 0x80804000, 1, "cut flood"); ok_px(9, 10, 0, 0, "cut flood, outside"); ok_px(20, 19, 0, 0, "cut flood, outside");
    REL(c);
    /* seen from far away: a part of millions of pixels is drawn coarser */
    c = fx_on(&CLSID_D2D1GaussianBlur, out(e));
    for (float k = 0.1f; k > 1e-8f; k /= 10) {
        D2D1_MATRIX_3X2_F far_m = { { { k, 0, 0, k, 32, 32 } } };
        HRESULT hr = draw_with(out(c), 0, 0, NULL, 1, 0, &far_m, 0);
        ok(hr == S_OK, "a blurred flood at scale %g: %#lx", k, hr);
        ok_px(5, 40, 0x80804000, 1, "a blurred flood at scale %g", k);
    }
    REL(c);
    /* eight transforms of 1e-38 by 1e38 and one of 0.03 below a blurred flood: sizes no float or texture has,
     * which must neither loop for ever nor draw garbage */
    c = fx_on(&CLSID_D2D1GaussianBlur, out(e));
    void *below = out(c);
    Fx *tr[9];
    for (int i = 0; i < 9; i++) {
        D2D1_MATRIX_3X2_F m9 = { { { i < 8 ? 1e-38f : 0.03f, 0, 0, i < 8 ? 1e38f : 1, 0, 0 } } };
        tr[i] = fx_on(&CLSID_D2D12DAffineTransform, below);
        set(tr[i], D2D1_2DAFFINETRANSFORM_PROP_TRANSFORM_MATRIX, &m9, sizeof m9);
        below = out(tr[i]);
    }
    DWORD t0 = GetTickCount();
    HRESULT hr9 = draw_with(below, 0, 0, NULL, 1, 0, NULL, 0);
    ok(GetTickCount() - t0 < 20000, "nine transforms took %lu ms: %#lx", GetTickCount() - t0, hr9);
    ok(hr9 == S_OK || hr9 == E_OUTOFMEMORY || hr9 == (HRESULT)0x88990008, "nine transforms: %#lx", hr9);
    for (int i = 0; i < 9; i++) REL(tr[i]);
    REL(c); REL(e);

    /* 3D: an affine matrix does what the 2D effect does; a perspective as computed here */
    e = fx_on(&CLSID_D2D13DTransform, b);
    D2D1_MATRIX_4X4_F m4 = { { { 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 6, 9, 0, 1 } } };
    ok(set(e, D2D1_3DTRANSFORM_PROP_TRANSFORM_MATRIX, &m4, sizeof m4) == S_OK, "4x4 matrix");
    ok_bounds(e, 6, 9, 22, 25);
    draw_at(e, 0, 0);
    ok_px(10, 13, gp(4, 4), 0, "moved in space");
    REL(e);
    ID2D1Bitmap1 *big = plain(0xffffffff, 40, 40);
    e = fx_on(&CLSID_D2D13DPerspectiveTransform, big);
    setf(e, D2D1_3DPERSPECTIVETRANSFORM_PROP_DEPTH, 100);
    setv(e, D2D1_3DPERSPECTIVETRANSFORM_PROP_PERSPECTIVE_ORIGIN, 20, 20, 0, 0, 2);
    setv(e, D2D1_3DPERSPECTIVETRANSFORM_PROP_ROTATION_ORIGIN, 20, 20, 0, 0, 3);
    setv(e, D2D1_3DPERSPECTIVETRANSFORM_PROP_ROTATION, 0, 60, 0, 0, 3);
    /* the left edge: x = 20 - 20 cos 60 / w, z = +-20 sin 60, w = 1 - z / 100 */
    double z = 20 * sin(3.14159265358979 / 3), near_w = 1 - z / 100, far_w = 1 + z / 100;
    D2D1_RECT_F pr = bounds(out(e));
    ok(fabs(pr.top - (20 - 20 / near_w)) < 1.1 && fabs(pr.bottom - (20 + 20 / near_w)) < 1.1 && fabs((pr.right - pr.left) - (10 / near_w + 10 / far_w)) < 2, "perspective: bounds %g %g %g %g", pr.left, pr.top, pr.right, pr.bottom);
    draw_at(e, 10, 10);
    ok_px(30, 30, 0xffffffff, 0, "the middle");
    int left = 0, right = 0, x0 = (int)ceil(10 + pr.left + 1), x1 = (int)floor(10 + pr.right - 2);
    for (int y = 0; y < W; y++) { left += at(x0, y) >> 24 > 127; right += at(x1, y) >> 24 > 127; }
    ok(abs(left - right) >= 8 && abs(abs(left - right) - (int)(40 / near_w - 40 / far_w)) <= 4, "one side is bigger: %d and %d", left, right);
    REL(e); REL(big); REL(four); REL(small); REL(b);
}

/* ---- blur ---- */
static double phi(double x) { return 0.5 * erfc(-x / sqrt(2)); }
static void test_blur(void)
{
    /* a white square, its alpha after the blur: the product of two integrals over the Gaussian */
    ID2D1Bitmap1 *b = plain(0xffffffff, 20, 20);
    static const float dev_[] = { 1, 3, 5, 12 };
    for (int k = 0; k < COUNT(dev_); k++)
        for (int opt = 0; opt < 3; opt++) {
            double s = dev_[k], worst = 0;
            Fx *e = fx_on(&CLSID_D2D1GaussianBlur, b);
            setf(e, 0, (float)s);
            setu(e, D2D1_GAUSSIANBLUR_PROP_OPTIMIZATION, opt);
            double g = ceil(3 * s);
            ok_bounds(e, -g, -g, 20 + g, 20 + g);
            draw_at(e, 22, 22);
            for (int y = 0; y < W; y++) for (int x = 0; x < W; x++) {
                double cx = x - 22 + 0.5, cy = y - 22 + 0.5;
                if (fabs(cx - 10) > 10 + 2.6 * s || fabs(cy - 10) > 10 + 2.6 * s) continue;   /* the kernel ends at 3 */
                double want = (phi((20 - cx) / s) - phi(-cx / s)) * (phi((20 - cy) / s) - phi(-cy / s));
                worst = fmax(worst, fabs((at(x, y) >> 24) / 255. - want));
                if ((at(x, y) & 255) != at(x, y) >> 24) worst = 1;
            }
            ok(worst < (s < 2 ? 0.03 : 0.015), "blur %g, optimization %d: off by %.4f", s, opt, worst);
            if (22 + 20 + g < W) ok_px(22 + 20 + (int)g, 32, 0, 0, "nothing behind three deviations");
            /* hard: the edges go on, one colour stays one colour */
            setu(e, D2D1_GAUSSIANBLUR_PROP_BORDER_MODE, D2D1_BORDER_MODE_HARD);
            ok_bounds(e, 0, 0, 20, 20);
            draw_at(e, 22, 22);
            int bad = 0;
            for (int y = 0; y < W; y++) for (int x = 0; x < W; x++) bad += !near_px(at(x, y), x >= 22 && x < 42 && y >= 22 && y < 42 ? 0xffffffff : 0, 1);
            ok(!bad, "hard blur %g, optimization %d: %d wrong pixels", s, opt, bad);
            REL(e);
        }
    Fx *e = fx_on(&CLSID_D2D1GaussianBlur, b);
    setf(e, 0, 0);
    ok_bounds(e, 0, 0, 20, 20);
    draw_at(e, 0, 0);
    ok_px(19, 19, 0xffffffff, 0, "no blur"); ok_px(20, 19, 0, 0, "no blur");
    /* hardly any */
    Fx *line = fx_on(&CLSID_D2D1DirectionalBlur, b);
    for (int i = 0; i < 4; i++) {
        static const float tiny[] = { 1e-6f, 0.01f, 0.03f, 0.1f };
        setf(e, 0, tiny[i]); setf(line, 0, tiny[i]);
        draw_at(e, 5, 5);
        ok_px(5, 5, 0xffffffff, 1, "deviation %g", tiny[i]); ok_px(4, 5, 0, 1, "deviation %g", tiny[i]);
        draw_at(line, 5, 5);
        ok_px(5, 5, 0xffffffff, 1, "directional, deviation %g", tiny[i]); ok_px(4, 5, 0, 1, "directional, deviation %g", tiny[i]);
    }
    REL(line);
    /* the widest one: no error, hardly anything left */
    setf(e, 0, 250);
    ok_bounds(e, -750, -750, 770, 770);
    draw_at(e, 22, 22);
    ok(at(32, 32) >> 24 <= 1, "deviation 250: %08lx", at(32, 32));
    REL(e);

    /* the shadow: the colour times the blurred alpha */
    e = fx_on(&CLSID_D2D1Shadow, b);
    setv(e, D2D1_SHADOW_PROP_COLOR, 1, 0.5f, 0.25f, 0.5f, 4);
    static const float sd[] = { 0, 2, 10 };
    for (int k = 0; k < 3; k++) {
        double s = sd[k];
        setf(e, 0, (float)s);
        double g = ceil(3 * s);
        ok_bounds(e, -g, -g, 20 + g, 20 + g);
        draw_at(e, 22, 22);
        double a = s ? (phi((20 - 5.5) / s) - phi(-5.5 / s)) * (phi(9.5 / s) - phi(-10.5 / s)) : 1;
        C w = { 0.5 * a, 0.25 * a, 0.125 * a, 0.5 * a };
        ok_px(27, 32, dword(w), 3, "shadow %g", s);
    }
    REL(e);

    /* along one direction */
    ID2D1Bitmap1 *bar = plain(0xffffffff, 20, 20);
    for (int k = 0; k < 2; k++) {
        double s = k ? 10 : 2;
        e = fx_on(&CLSID_D2D1DirectionalBlur, bar);
        setf(e, 0, (float)s);
        ok_bounds(e, -3 * s, 0, 20 + 3 * s, 20);
        draw_at(e, 22, 22);
        for (int x = 2; x < 60; x += 5) {
            double cx = x - 22 + 0.5, a = phi((20 - cx) / s) - phi(-cx / s);
            if (fabs(cx - 10) > 10 + 2.6 * s) continue;
            ok(fabs((at(x, 25) >> 24) / 255. - a) < 0.03, "directional blur %g at %d: %lu, want %.1f", s, x, at(x, 25) >> 24, a * 255);
        }
        ok_px(32, 21, 0, 0, "not upwards");
        setf(e, D2D1_DIRECTIONALBLUR_PROP_ANGLE, 90);
        ok_bounds(e, 0, -3 * s, 20, 20 + 3 * s);
        draw_at(e, 22, 22);
        ok(fabs((at(25, 24) >> 24) / 255. - (phi(17.5 / s) - phi(-2.5 / s))) < 0.03, "upwards: %08lx", at(25, 24));
        REL(e);
    }
    /* morphology: a square grows and shrinks */
    e = fx_on(&CLSID_D2D1Morphology, bar);
    setu(e, D2D1_MORPHOLOGY_PROP_MODE, D2D1_MORPHOLOGY_MODE_DILATE);
    setu(e, D2D1_MORPHOLOGY_PROP_WIDTH, 5); setu(e, D2D1_MORPHOLOGY_PROP_HEIGHT, 3);
    ok_bounds(e, -2, -1, 22, 21);
    draw_at(e, 22, 22);
    int bad = 0;
    for (int y = 0; y < W; y++) for (int x = 0; x < W; x++) bad += !near_px(at(x, y), x >= 20 && x < 44 && y >= 21 && y < 43 ? 0xffffffff : 0, 0);
    ok(!bad, "dilate: %d wrong pixels", bad);
    setu(e, D2D1_MORPHOLOGY_PROP_MODE, D2D1_MORPHOLOGY_MODE_ERODE);
    draw_at(e, 22, 22);
    bad = 0;
    for (int y = 0; y < W; y++) for (int x = 0; x < W; x++) bad += !near_px(at(x, y), x >= 24 && x < 40 && y >= 23 && y < 41 ? 0xffffffff : 0, 0);
    ok(!bad, "erode: %d wrong pixels", bad);
    UINT32 u = 0; ok(set(e, D2D1_MORPHOLOGY_PROP_WIDTH, &u, 4) == E_INVALIDARG, "width 0");
    u = 101; ok(set(e, D2D1_MORPHOLOGY_PROP_WIDTH, &u, 4) == E_INVALIDARG, "width 101");
    REL(e); REL(bar);

    /* constants the shaders must survive (their loops have a fixed bound): colours that are no numbers in a
     * texture, an infinite one, the longest kernels the properties allow */
    Fx *fl = fx(&CLSID_D2D1Flood);
    float inf_c[4] = { 1, 0, INFINITY, 1 }, huge_c[4] = { 3e38f, -3e38f, 2147483648.f, 1 };
    HRESULT hr = set(fl, 0, inf_c, 16);
    ok(hr == S_OK || hr == E_INVALIDARG, "an infinite colour: %#lx", hr);
    if (hr != S_OK) setv(fl, 0, huge_c[0], huge_c[1], huge_c[2], huge_c[3], 4);
    Fx *after[4] = { fx_on(&CLSID_D2D1GaussianBlur, out(fl)), fx_on(&CLSID_D2D1Shadow, out(fl)), fx_on(&CLSID_D2D1DirectionalBlur, out(fl)), fx_on(&CLSID_D2D1Morphology, out(fl)) };
    setv(after[1], D2D1_SHADOW_PROP_COLOR, 1, 1, 3e38f, 1, 4);
    for (int i = 0; i < 4; i++) {
        hr = draw_with(out(after[i]), 0, 0, NULL, 1, 0, NULL, 0);
        ok(hr == S_OK, "after an infinite flood, effect %d: %#lx", i, hr);
        REL(after[i]);
    }
    REL(fl);
    ID2D1RenderTarget_SetDpi(AS_RT(dc), 9600, 9600);
    e = fx_on(&CLSID_D2D1Morphology, b);
    setu(e, D2D1_MORPHOLOGY_PROP_WIDTH, 100); setu(e, D2D1_MORPHOLOGY_PROP_HEIGHT, 100);
    setu(e, D2D1_MORPHOLOGY_PROP_MODE, D2D1_MORPHOLOGY_MODE_DILATE);
    hr = draw_with(out(e), -0.2f, -0.2f, NULL, 1, 0, NULL, 0);
    ok(hr == S_OK && at(10, 10) == 0xffffffff, "a morphology of 10000 pixels: %#lx %08lx", hr, at(10, 10));
    REL(e);
    e = fx_on(&CLSID_D2D1DirectionalBlur, b);
    setf(e, 0, 250); setf(e, 1, 45);
    hr = draw_with(out(e), 0, 0, NULL, 1, 0, NULL, 0);
    ok(hr == S_OK, "a directional blur of 25000 pixels: %#lx", hr);
    set_dpi(96);
    REL(e); REL(b);
}

/* ---- graphs, DrawImage, other DPI values ---- */
static void test_draw_image(void)
{
    ID2D1Bitmap1 *b = gradient(16, 16, 96);
    Fx *e = fx_on(&FX_Opacity, b);
    D2D1_RECT_F r = { 4, 5, 10, 12 };
    HRESULT hr = draw_with(out(e), 20, 20, &r, D2D1_INTERPOLATION_MODE_LINEAR, D2D1_COMPOSITE_MODE_SOURCE_OVER, NULL, 0);
    ok(hr == S_OK, "with a rectangle: %#lx", hr);
    int bad = 0;
    for (int y = 0; y < W; y++) for (int x = 0; x < W; x++) bad += !near_px(at(x, y), x >= 20 && x < 26 && y >= 20 && y < 27 ? gp(x - 16, y - 15) : 0, 0);
    ok(!bad, "the rectangle: %d wrong pixels", bad);
    D2D1_MATRIX_3X2_F two = { { { 2, 0, 0, 2, 1, 1 } } };
    hr = draw_with(out(e), 2, 2, NULL, D2D1_INTERPOLATION_MODE_NEAREST_NEIGHBOR, D2D1_COMPOSITE_MODE_SOURCE_OVER, &two, 0);
    bad = 0;
    for (int y = 0; y < W; y++) for (int x = 0; x < W; x++) bad += !near_px(at(x, y), x >= 5 && x < 37 && y >= 5 && y < 37 ? gp((x - 5) / 2, (y - 5) / 2) : 0, 0);
    ok(hr == S_OK && !bad, "under a transform: %#lx, %d wrong pixels", hr, bad);
    D2D1_RECT_F wr;
    ID2D1RenderTarget_SetTransform(AS_RT(dc), &two);
    hr = ID2D1DeviceContext_GetImageWorldBounds(dc, out(e), &wr);
    ok(hr == S_OK && rect_is(wr, 1, 1, 33, 33), "world bounds %#lx: %g %g %g %g", hr, wr.left, wr.top, wr.right, wr.bottom);
    ID2D1RenderTarget_SetTransform(AS_RT(dc), &identity);
    /* composite modes like a bitmap */
    hr = draw_with(out(e), 10, 10, NULL, 1, D2D1_COMPOSITE_MODE_DESTINATION_OUT, NULL, 0xff00ff00);
    ok(hr == S_OK, "DESTINATION_OUT: %#lx", hr);
    ok_px(12, 12, 0, 0, "cut out"); ok_px(5, 5, 0xff00ff00, 0, "outside");
    hr = draw_with(out(e), 10, 10, NULL, 1, D2D1_COMPOSITE_MODE_SOURCE_COPY, NULL, 0xff00ff00);
    ok(hr == S_OK, "SOURCE_COPY: %#lx", hr);
    ok_px(12, 12, gp(2, 2), 0, "copied"); ok_px(5, 5, 0, 0, "and cleared around it");
    hr = draw_with(out(e), 10, 10, NULL, 1, D2D1_COMPOSITE_MODE_BOUNDED_SOURCE_COPY, NULL, 0xff00ff00);
    ok(hr == S_OK, "BOUNDED_SOURCE_COPY: %#lx", hr);
    ok_px(12, 12, gp(2, 2), 0, "copied"); ok_px(5, 5, 0xff00ff00, 0, "not outside"); ok_px(26, 12, 0xff00ff00, 0, "not outside");
    /* off the target, and the effect itself instead of its output */
    hr = draw_with(out(e), 500, 500, NULL, 1, 0, NULL, 0xff00ff00);
    ok(hr == S_OK, "off the target: %#lx", hr);
    ok_px(5, 5, 0xff00ff00, 0, "nothing changed");
    hr = draw_with(out(e), 1e30f, 0, NULL, 1, 0, NULL, 0);
    ok(hr == S_OK, "far away: %#lx", hr);
    D2D1_RECT_F nan = { NAN, NAN, NAN, NAN };
    hr = draw_with(out(e), 0, 0, &nan, 1, 0, NULL, 0);
    ok(hr == S_OK || FAILED(hr), "a rectangle that is none does not hang");
    REL(e);

    /* a bitmap without alpha */
    static DWORD px[16];
    for (int i = 0; i < 16; i++) px[i] = 0x00336699;
    ID2D1Bitmap1 *x = bitmap_of(px, 4, 4, 96, D2D1_ALPHA_MODE_IGNORE);
    e = fx_on(&FX_Opacity, x);
    setf(e, 0, 0.5f);
    draw_at(e, 3, 3);
    /* Win11 26100: effects sample ALPHA_MODE_IGNORE bitmaps with their raw alpha byte untouched
     * (verified by d2d1.c test_effect_2d_affine_transform & test_effect_grayscale); Opacity scales RGB by 0.5 */
    ok_px(4, 4, 0x001a334d, 1, "alpha ignored"); ok_px(2, 4, 0, 0, "outside"); ok_px(7, 4, 0, 0, "outside");
    REL(e); REL(x);

    /* 192 DPI: twice as many pixels; bitmaps have their own */
    set_dpi(192);
    e = fx_on(&CLSID_D2D1Crop, b);
    setv(e, 0, 0, 0, 8, 8, 4);
    ok_bounds(e, 0, 0, 8, 8);
    draw_at(e, 1, 1);
    bad = 0;
    for (int y = 0; y < W; y++) for (int x2 = 0; x2 < W; x2++) bad += (at(x2, y) >> 24 > 127) != (x2 >= 2 && x2 < 18 && y >= 2 && y < 18);
    ok(!bad, "crop at 192 DPI: %d wrong pixels", bad);
    ok_px(10, 10, 0xff000000 | 60 << 16 | 60 << 8, 5, "and the picture is twice as big");
    REL(e);
    ID2D1Bitmap1 *hi = gradient(16, 16, 192);
    e = fx_on(&FX_Opacity, hi);
    ok_bounds(e, 0, 0, 8, 8);
    draw_at(e, 0, 0);
    bad = 0;
    for (int y = 0; y < 20; y++) for (int x2 = 0; x2 < 20; x2++) bad += !near_px(at(x2, y), x2 < 16 && y < 16 ? gp(x2, y) : 0, 0);
    ok(!bad, "a bitmap with the same DPI: %d wrong pixels", bad);
    REL(e); REL(hi);
    e = moved(b, 3, 2.5f);
    draw_at(e, 0, 0);
    ok(at(6, 8) >> 24 > 127 && at(5, 8) >> 24 < 200 && at(4, 8) == 0 && at(10, 3) == 0, "an offset is in DIPs: %08lx %08lx", at(6, 8), at(4, 8));
    REL(e);
    ID2D1Bitmap1 *sq = plain(0xffffffff, 10, 10);
    e = fx_on(&CLSID_D2D1GaussianBlur, sq);
    setf(e, 0, 2);
    ok_bounds(e, -6, -6, 16, 16);
    draw_at(e, 8, 8);   /* 20 pixels from 16, deviation 4 */
    double worst = 0;
    for (int i = 10; i < 44; i++) worst = fmax(worst, fabs((at(i, 26) >> 24) / 255. - (phi((36 - i - 0.5) / 4) - phi((16 - i - 0.5) / 4)) * (phi(9.5 / 4) - phi(-10.5 / 4))));
    ok(worst < 0.03, "blur at 192 DPI: off by %.4f", worst);
    /* a DPI value far from the other: drawn, and not for ever */
    ID2D1RenderTarget_SetDpi(AS_RT(dc), 9600, 96);
    setf(e, 0, 250);
    DWORD t0 = GetTickCount();
    draw_at(e, 0, 0);
    ok(GetTickCount() - t0 < 5000, "a blur of 25000 by 250 pixels took %lu ms", GetTickCount() - t0);
    setf(e, 0, 2);
    set_dpi(192);
    /* pixels as units: no DPI at all */
    ID2D1DeviceContext_SetUnitMode(dc, D2D1_UNIT_MODE_PIXELS);
    ok_bounds(e, -6, -6, 16, 16);
    draw_at(e, 20, 20);
    ok(fabs((at(25, 20) >> 24) / 255. - (phi(9.5 / 2) - phi(-0.5 / 2)) * (phi(4.5 / 2) - phi(-5.5 / 2))) < 0.03, "blur with pixel units: %08lx", at(25, 20));
    ID2D1DeviceContext_SetUnitMode(dc, D2D1_UNIT_MODE_DIPS);
    REL(e); REL(sq);
    set_dpi(96);
    REL(b);
}
static HRESULT draw_hr(Fx *e) { return draw_with(out(e), 0, 0, NULL, 1, 0, NULL, 0); }
static void test_graph(void)
{
    ID2D1Bitmap1 *b = plain(0xff4080c0, 8, 8);
    D2D1_RECT_F r;
    /* a missing input */
    Fx *e = fx(&FX_Opacity);
    HRESULT hr = draw_hr(e);
    ok(hr == INVALID_GRAPH, "drawing without an input: %#lx", hr);
    hr = ID2D1DeviceContext_GetImageLocalBounds(dc, out(e), &r);
    ok(hr == INVALID_GRAPH, "bounds without an input: %#lx", hr);
    /* circles */
    e->v->SetInput(e, 0, out(e), TRUE);
    hr = draw_hr(e);
    ok(hr == CYCLIC_GRAPH, "an effect as its own input: %#lx", hr);
    hr = ID2D1DeviceContext_GetImageLocalBounds(dc, out(e), &r);
    ok(hr == CYCLIC_GRAPH, "its bounds: %#lx", hr);
    Fx *e2 = fx_on(&FX_Opacity, out(e));
    e->v->SetInput(e, 0, out(e2), TRUE);
    hr = draw_hr(e2);
    ok(hr == CYCLIC_GRAPH, "a circle of two: %#lx", hr);
    e->v->SetInput(e, 0, (ID2D1Image *)b, TRUE);
    hr = draw_hr(e2);
    ok(hr == S_OK, "opened again: %#lx", hr);
    ok_px(3, 3, 0xff4080c0, 0, "and drawn");
    /* the same image twice, a graph that is no tree */
    Fx *bl = fx_on(&CLSID_D2D1Blend, out(e2));
    bl->v->SetInput(bl, 1, out(e), TRUE);
    for (int i = 0; i < 40; i++) {   /* as a tree it would have 2^40 nodes */
        Fx *n = fx_on(&CLSID_D2D1Blend, out(bl));
        n->v->SetInput(n, 1, out(bl), TRUE);
        setu(n, 0, D2D1_BLEND_MODE_DARKEN);
        REL(bl);
        bl = n;
    }
    hr = draw_hr(bl);
    ok(hr == S_OK, "shared inputs: %#lx", hr);
    C c = color(0xff4080c0);
    ok_px(3, 3, dword(blend(D2D1_BLEND_MODE_MULTIPLY, c, c)), 2, "shared inputs");
    REL(bl); REL(e2); REL(e);
    /* a long chain is freed without a deep stack, and a shorter one is drawn */
    Fx *chain = fx_on(&FX_Opacity, b);
    for (int i = 0; i < 100000; i++) {
        Fx *n = fx_on(&FX_Opacity, out(chain));
        REL(chain);
        chain = n;
        if (i == 300) { hr = draw_hr(chain); ok(hr == S_OK, "300 effects: %#lx", hr); ok_px(3, 3, 0xff4080c0, 0, "300 effects"); }
    }
    r = bounds(out(chain));
    ok(rect_is(r, 0, 0, 8, 8), "bounds of 100000 effects");
    ok(REL(chain) == 0, "a chain of 100000");
    ADDREF(b);
    ok(REL(b) == 1, "and its bitmap is free");
    /* more GPU work than one draw may take: an error, soon */
    Fx *many = fx(&CLSID_D2D1Composite);
    ok(many->v->SetInputCount(many, 9000) == S_OK, "9000 inputs");
    for (int i = 0; i < 9000; i++) many->v->SetInput(many, i, (ID2D1Image *)b, FALSE);
    DWORD t0 = GetTickCount();
    hr = draw_hr(many);
    ok(hr == E_OUTOFMEMORY && GetTickCount() - t0 < 20000, "9000 passes: %#lx in %lu ms", hr, GetTickCount() - t0);
    ok(many->v->SetInputCount(many, 8000) == S_OK && draw_hr(many) == S_OK, "8000 are drawn");
    ok_px(3, 3, 0xff4080c0, 0, "8000 layers of one colour");
    REL(many);
    /* another device */
    ID2D1DeviceContext *old = dc;
    ID3D11Device *dev2 = NULL;
    ID3D11DeviceContext *ctx2 = NULL;
    PFN_D3D11_CREATE_DEVICE create = (PFN_D3D11_CREATE_DEVICE)(void *)GetProcAddress(GetModuleHandleA("d3d11.dll"), "D3D11CreateDevice");
    D3D_FEATURE_LEVEL fl;
    if (SUCCEEDED(create(NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, D3D11_CREATE_DEVICE_BGRA_SUPPORT, NULL, 0, D3D11_SDK_VERSION, &dev2, &fl, &ctx2))) {
        IDXGIDevice *xd = NULL;
        ID2D1Device *d2 = NULL;
        ID2D1DeviceContext *dc2 = NULL;
        ID3D11Device_QueryInterface(dev2, &IID_IDXGIDevice, (void **)&xd);
        ID2D1Factory1_CreateDevice(factory, xd, &d2);
        ID2D1Device_CreateDeviceContext(d2, 0, &dc2);
        dc = dc2;
        Fx *other = fx_on(&FX_Opacity, b);   /* a bitmap of the first device */
        hr = ID2D1DeviceContext_GetImageLocalBounds(dc, out(other), &r);
        ok(hr == WRONG_DOMAIN, "a bitmap of another device: %#lx", hr);
        dc = old;
        hr = draw_hr(other);
        ok(hr == WRONG_DOMAIN, "an effect of another device: %#lx", hr);
        REL(other); REL(dc2); REL(d2); IDXGIDevice_Release(xd); ID3D11DeviceContext_Release(ctx2); ID3D11Device_Release(dev2);
    }
    /* another factory on the same D3D11 device: its objects are under another lock */
    ID2D1Factory1 *f2 = NULL;
    hr = D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, &IID_ID2D1Factory1, NULL, (void **)&f2);
    if (SUCCEEDED(hr)) {
        IDXGIDevice *xd = NULL;
        ID2D1Device *d3 = NULL;
        ID2D1DeviceContext *dc3 = NULL;
        ID3D11Device_QueryInterface(dev, &IID_IDXGIDevice, (void **)&xd);
        ID2D1Factory1_CreateDevice(f2, xd, &d3);
        ID2D1Device_CreateDeviceContext(d3, 0, &dc3);
        dc = dc3;
        Fx *foreign = fx_on(&FX_Opacity, b);
        dc = old;
        Fx *mine = fx_on(&FX_Opacity, out(foreign));
        hr = draw_hr(mine);
        ok(hr == (HRESULT)0x88990012, "an effect of another factory as an input: %#lx", hr);
        hr = draw_hr(foreign);
        ok(hr == (HRESULT)0x88990012, "an effect of another factory: %#lx", hr);
        hr = ID2D1DeviceContext_GetImageLocalBounds(dc, out(mine), &r);
        ok(hr == (HRESULT)0x88990012, "its bounds: %#lx", hr);
        REL(mine); REL(foreign); REL(dc3); REL(d3); IDXGIDevice_Release(xd); REL(f2);
    }
    /* the bitmap drawn into is no input */
    Fx *self = fx_on(&FX_Opacity, target);
    hr = draw_hr(self);
    ok(hr == (HRESULT)0x88990025, "the target as an input: %#lx", hr);
    REL(self);
    REL(b);
}

/* ---- command lists and brushes ---- */
static ID2D1Image *list_begin(void)
{
    ID2D1Image *l = NULL;
    ok(ID2D1DeviceContext_CreateCommandList(dc, (ID2D1CommandList **)&l) == S_OK, "CreateCommandList");
    ID2D1DeviceContext_SetTarget(dc, l);
    ID2D1RenderTarget_BeginDraw(AS_RT(dc));
    return l;
}
static void list_end(ID2D1Image *l)
{
    HRESULT hr = ID2D1RenderTarget_EndDraw(AS_RT(dc), NULL, NULL);
    ok(hr == S_OK, "EndDraw of a recording: %#lx", hr);
    ID2D1DeviceContext_SetTarget(dc, (ID2D1Image *)target);
    typedef HRESULT (WINAPI *close_fn)(void *);
    hr = ((close_fn **)l)[0][5]((void *)l);   /* IUnknown, GetFactory, Stream, Close */
    ok(hr == S_OK, "Close: %#lx", hr);
}
static ID2D1Image *square_list(D2D1_RECT_F r, float red, float green)
{
    ID2D1Image *l = list_begin();
    D2D1_COLOR_F c = { red, green, 0, 1 };
    ID2D1SolidColorBrush *br = NULL;
    ID2D1RenderTarget_CreateSolidColorBrush(AS_RT(dc), &c, NULL, &br);
    ID2D1RenderTarget_FillRectangle(AS_RT(dc), &r, (ID2D1Brush *)br);
    REL(br);
    list_end(l);
    return l;
}
static void test_lists(void)
{
    ID2D1Bitmap1 *b = gradient(16, 16, 96);
    /* a list below an effect */
    D2D1_RECT_F sq = { 4, 6, 14, 12 };
    ID2D1Image *l = square_list(sq, 1, 0);
    Fx *e = fx_on(&FX_Opacity, l);
    setf(e, 0, 0.5f);
    ok_bounds(e, 4, 6, 14, 12);
    draw_at(e, 10, 10);
    int bad = 0;
    for (int y = 0; y < W; y++) for (int x = 0; x < W; x++) bad += !near_px(at(x, y), x >= 14 && x < 24 && y >= 16 && y < 22 ? 0x80800000 : 0, 1);
    ok(!bad, "a list as the input: %d wrong pixels", bad);
    set_dpi(192);
    ok_bounds(e, 4, 6, 14, 12);
    draw_at(e, 1, 1);
    bad = 0;
    for (int y = 0; y < W; y++) for (int x = 0; x < W; x++) bad += !near_px(at(x, y), x >= 10 && x < 30 && y >= 14 && y < 26 ? 0x80800000 : 0, 1);
    ok(!bad, "at 192 DPI: %d wrong pixels", bad);
    set_dpi(96);
    /* a list that cannot be used yet */
    ID2D1Image *open = NULL;
    ID2D1DeviceContext_CreateCommandList(dc, (ID2D1CommandList **)&open);
    e->v->SetInput(e, 0, open, TRUE);
    HRESULT hr = draw_hr(e);
    ok(hr == D2DERR_WRONG_STATE, "an open list: %#lx", hr);
    REL(open);

    /* an effect in a list: as it was when it was recorded */
    e->v->SetInput(e, 0, (ID2D1Image *)b, TRUE);
    setf(e, 0, 1);
    ID2D1Image *rec = list_begin();
    D2D1_POINT_2F o = { 3, 4 };
    ID2D1DeviceContext_DrawImage(dc, out(e), &o, NULL, 1, 0);
    list_end(rec);
    setf(e, 0, 0);
    ID2D1Bitmap1 *no = plain(0, 4, 4);
    e->v->SetInput(e, 0, (ID2D1Image *)no, TRUE);
    REL(no);
    D2D1_RECT_F lb = bounds(rec);
    ok(rect_is(lb, 3, 4, 19, 20), "bounds of the list: %g %g %g %g", lb.left, lb.top, lb.right, lb.bottom);
    hr = draw_with(rec, 10, 10, NULL, 1, 0, NULL, 0);
    bad = 0;
    for (int y = 0; y < W; y++) for (int x = 0; x < W; x++) bad += !near_px(at(x, y), x >= 13 && x < 29 && y >= 14 && y < 30 ? gp(x - 13, y - 14) : 0, 0);
    ok(hr == S_OK && !bad, "an effect in a list: %#lx, %d wrong pixels", hr, bad);
    /* ... below an effect, in a list, ... */
    for (int i = 0; i < 60; i++) {
        Fx *f = fx_on(&FX_Opacity, rec);
        ID2D1Image *n = list_begin();
        ID2D1DeviceContext_DrawImage(dc, out(f), NULL, NULL, 1, 0);
        list_end(n);
        REL(f); REL(rec);
        rec = n;
    }
    hr = draw_with(rec, 10, 10, NULL, 1, 0, NULL, 0);
    ok(hr == S_OK, "nested: %#lx", hr);
    ok_px(20, 20, gp(7, 6), 0, "nested");
    /* deep effect-in-list nesting works without artificial depth caps (H57-LIM-02) */
    HRESULT deep = S_OK;
    for (int i = 0; i < 10 && deep == S_OK; i++) {
        Fx *f = fx_on(&FX_Opacity, rec);
        ID2D1Image *n = list_begin();
        ID2D1DeviceContext_DrawImage(dc, out(f), NULL, NULL, 1, 0);
        deep = ID2D1RenderTarget_EndDraw(AS_RT(dc), NULL, NULL);
        ID2D1DeviceContext_SetTarget(dc, (ID2D1Image *)target);
        if (deep == S_OK) ((HRESULT (WINAPI **)(void *))*(void **)n)[5](n);
        REL(f); REL(rec);
        rec = n;
    }
    ok(deep == S_OK, "70 levels: %#lx", deep);
    hr = draw_with(rec, 10, 10, NULL, 1, 0, NULL, 0);
    ok(hr == S_OK, "draw 70 levels: %#lx", hr);
    ok_px(20, 20, gp(7, 6), 0, "70 levels");
    /* errors are the recording's */
    Fx *empty = fx(&FX_Opacity);
    ID2D1Image *bad_list = list_begin();
    ID2D1DeviceContext_DrawImage(dc, out(empty), NULL, NULL, 1, 0);
    hr = ID2D1RenderTarget_EndDraw(AS_RT(dc), NULL, NULL);
    ok(hr == INVALID_GRAPH, "recording an effect without an input: %#lx", hr);
    ID2D1DeviceContext_SetTarget(dc, (ID2D1Image *)target);
    REL(bad_list); REL(empty); REL(rec);

    /* as the image of a brush, live and recorded */
    e->v->SetInput(e, 0, (ID2D1Image *)b, TRUE);
    setf(e, 0, 1);
    D2D1_IMAGE_BRUSH_PROPERTIES ip = { { 0, 0, 16, 16 }, D2D1_EXTEND_MODE_WRAP, D2D1_EXTEND_MODE_WRAP, D2D1_INTERPOLATION_MODE_NEAREST_NEIGHBOR };
    ID2D1ImageBrush *br = NULL;
    hr = ID2D1DeviceContext_CreateImageBrush(dc, out(e), &ip, NULL, &br);
    ok(hr == S_OK && br, "CreateImageBrush: %#lx", hr);
    D2D1_RECT_F all = { 0, 0, 40, 40 };
    for (int recorded = 0; recorded < 2; recorded++) {
        ID2D1Image *bl = recorded ? list_begin() : NULL;
        if (!recorded) { ID2D1RenderTarget_BeginDraw(AS_RT(dc)); ID2D1RenderTarget_Clear(AS_RT(dc), NULL); }
        ID2D1RenderTarget_FillRectangle(AS_RT(dc), &all, (ID2D1Brush *)br);
        if (recorded) {
            list_end(bl);
            setf(e, 0, 0);
            hr = draw_with(bl, 0, 0, NULL, 1, 0, NULL, 0);
            REL(bl);
        } else { hr = ID2D1RenderTarget_EndDraw(AS_RT(dc), NULL, NULL); readback(); }
        bad = 0;
        for (int y = 0; y < W; y++) for (int x = 0; x < W; x++) bad += !near_px(at(x, y), x < 40 && y < 40 ? gp(x % 16, y % 16) : 0, 0);
        ok(hr == S_OK && !bad, "an effect as a brush (recorded: %d): %#lx, %d wrong pixels", recorded, hr, bad);
    }
    REL(br); REL(e); REL(l); REL(b);

    /* lists of effects of lists, each drawing the one below twice: the work doubles with every level */
    D2D1_RECT_F one = { 0, 0, 2, 2 };
    ID2D1Image *level = square_list(one, 0, 1);
    for (int i = 0; i < 16; i++) {
        Fx *f = fx_on(&FX_Opacity, level);
        ID2D1Image *n = list_begin();
        D2D1_POINT_2F at2 = { 1, 0 };
        ID2D1DeviceContext_DrawImage(dc, out(f), NULL, NULL, 1, 0);
        ID2D1DeviceContext_DrawImage(dc, out(f), &at2, NULL, 1, 0);
        list_end(n);
        REL(f); REL(level);
        level = n;
    }
    Fx *top = fx_on(&FX_Opacity, level);
    DWORD t0 = GetTickCount();
    hr = draw_with(out(top), 0, 0, NULL, 1, 0, NULL, 0);
    ok(hr == E_OUTOFMEMORY && GetTickCount() - t0 < 30000, "2^16 effects below one: %#lx in %lu ms", hr, GetTickCount() - t0);
    REL(top); REL(level);

    /* the bitmap drawn into, reached through a list or a brush, is no input either */
    ID2D1Image *self_list = list_begin();
    ID2D1RenderTarget_DrawBitmap(AS_RT(dc), (ID2D1Bitmap *)target, NULL, 1, D2D1_BITMAP_INTERPOLATION_MODE_LINEAR, NULL);
    list_end(self_list);
    Fx *through = fx_on(&FX_Opacity, self_list);
    hr = draw_with(out(through), 0, 0, NULL, 1, 0, NULL, 0);
    ok(hr == (HRESULT)0x88990025, "the target in a list below an effect: %#lx", hr);
    D2D1_IMAGE_BRUSH_PROPERTIES tp = { { 0, 0, 8, 8 }, D2D1_EXTEND_MODE_WRAP, D2D1_EXTEND_MODE_WRAP, D2D1_INTERPOLATION_MODE_LINEAR };
    D2D1_RECT_F fill = { 0, 0, 16, 16 };
    for (int k = 0; k < 2; k++) {
        Fx *self = k ? fx_on(&FX_Opacity, target) : NULL;
        ID2D1ImageBrush *tb = NULL;
        ok(ID2D1DeviceContext_CreateImageBrush(dc, k ? out(self) : self_list, &tp, NULL, &tb) == S_OK, "an image brush");
        ID2D1RenderTarget_BeginDraw(AS_RT(dc));
        ID2D1RenderTarget_FillRectangle(AS_RT(dc), &fill, (ID2D1Brush *)tb);
        hr = ID2D1RenderTarget_EndDraw(AS_RT(dc), NULL, NULL);
        ok(hr == (HRESULT)0x88990025, "the target in %s of a brush: %#lx", k ? "an effect" : "a list", hr);
        REL(tb);
        if (self) REL(self);
    }
    REL(through); REL(self_list);
}

/* "d2d1_effect.exe worst": how long the most work one pass may have takes (bands of 2^27 texel reads) */
static void test_worst(void)
{
    ID2D1Bitmap1 *b = plain(0xffffffff, 64, 64);
    Fx *e = fx_on(&CLSID_D2D1Morphology, b);
    setu(e, D2D1_MORPHOLOGY_PROP_WIDTH, 100); setu(e, D2D1_MORPHOLOGY_PROP_HEIGHT, 100);
    ID2D1RenderTarget_SetDpi(AS_RT(dc), 9600, 9600);   /* kernels of 10000 pixels: 250 samples */
    D2D1_MATRIX_3X2_F far_m = { { { 0.0005f, 0, 0, 0.0005f, 0, 0 } } };   /* an intermediate texture of 2^24 texels */
    draw_with(out(e), 0, 0, NULL, 1, 0, &far_m, 0);   /* the shaders compiled */
    for (int i = 0; i < 2; i++) {
        LARGE_INTEGER f, a, z;
        QueryPerformanceFrequency(&f);
        QueryPerformanceCounter(&a);
        HRESULT hr = draw_with(out(e), 0, 0, NULL, 1, 0, &far_m, 0);   /* the readback waits for the GPU */
        QueryPerformanceCounter(&z);
        double ms = (z.QuadPart - a.QuadPart) * 1000.0 / f.QuadPart;
        printf("worst: morphology 2 passes x 2^24 texels x 252 reads (64 bands): %#lx, %.0f ms, %.1f ms per band\n", hr, ms, ms / 64);
    }
    set_dpi(96);
    REL(e); REL(b);
}

/* ---- what changed, what is needed ---- */
static void test_rectangles(void)
{
    ID2D1Bitmap1 *b = plain(0xffffffff, 40, 40);
    Fx *blur = fx_on(&CLSID_D2D1GaussianBlur, b), *crop = fx_on(&CLSID_D2D1Crop, out(blur));
    setf(blur, 0, 2);
    setv(crop, 0, 0, 0, 30, 30, 4);
    UINT32 n = 99;
    D2D1_RECT_F r[4], in = { 10, 10, 12, 13 };
    HRESULT hr = dc->lpVtbl->GetEffectInvalidRectangleCount(dc, (ID2D1Effect *)crop, &n);
    ok(hr == S_OK && n == 1, "a new effect: %#lx %u", hr, n);
    hr = dc->lpVtbl->GetEffectInvalidRectangles(dc, (ID2D1Effect *)crop, r, 1);
    ok(hr == S_OK && rect_is(r[0], 0, 0, 30, 30), "all of it: %#lx %g %g %g %g", hr, r[0].left, r[0].top, r[0].right, r[0].bottom);
    draw_at(crop, 0, 0);
    hr = dc->lpVtbl->GetEffectInvalidRectangleCount(dc, (ID2D1Effect *)crop, &n);
    ok(hr == S_OK && n == 0, "drawn: %#lx %u", hr, n);
    hr = dc->lpVtbl->InvalidateEffectInputRectangle(dc, (ID2D1Effect *)blur, 0, &in);
    ok(hr == S_OK, "InvalidateEffectInputRectangle: %#lx", hr);
    hr = dc->lpVtbl->GetEffectInvalidRectangleCount(dc, (ID2D1Effect *)crop, &n);
    ok(hr == S_OK && n == 1, "one rectangle: %#lx %u", hr, n);
    hr = dc->lpVtbl->GetEffectInvalidRectangles(dc, (ID2D1Effect *)crop, r, 0);
    ok(hr == SMALL_BUFFER, "no room: %#lx", hr);
    hr = dc->lpVtbl->GetEffectInvalidRectangles(dc, (ID2D1Effect *)crop, r, 1);
    ok(hr == S_OK && rect_is(r[0], 4, 4, 18, 19), "as far as the blur reaches: %g %g %g %g", r[0].left, r[0].top, r[0].right, r[0].bottom);
    ok(dc->lpVtbl->InvalidateEffectInputRectangle(dc, (ID2D1Effect *)blur, 1, &in) == E_INVALIDARG, "no such input");
    ok(dc->lpVtbl->InvalidateEffectInputRectangle(dc, NULL, 0, &in) == E_INVALIDARG && dc->lpVtbl->GetEffectInvalidRectangleCount(dc, NULL, &n) == E_INVALIDARG, "no effect");
    for (int i = 0; i < 1000; i++) dc->lpVtbl->InvalidateEffectInputRectangle(dc, (ID2D1Effect *)blur, 0, &in);
    hr = dc->lpVtbl->GetEffectInvalidRectangleCount(dc, (ID2D1Effect *)crop, &n);
    ok(hr == S_OK && n >= 1 && n <= 100, "a thousand are put together: %u", n);

    D2D1_EFFECT_INPUT_DESCRIPTION d = { (ID2D1Effect *)blur, 0, { 0, 0, 40, 40 } };
    D2D1_RECT_F part = { 10, 10, 20, 20 };
    hr = dc->lpVtbl->GetEffectRequiredInputRectangles(dc, (ID2D1Effect *)crop, &part, &d, r, 1);
    ok(hr == S_OK && rect_is(r[0], 4, 4, 26, 26), "required: %#lx %g %g %g %g", hr, r[0].left, r[0].top, r[0].right, r[0].bottom);
    hr = dc->lpVtbl->GetEffectRequiredInputRectangles(dc, (ID2D1Effect *)crop, NULL, &d, r, 1);
    ok(hr == S_OK && rect_is(r[0], 0, 0, 36, 36), "for everything: %#lx %g %g %g %g", hr, r[0].left, r[0].top, r[0].right, r[0].bottom);
    /* infinite is +-2^31, also at another DPI */
    Fx *flood = fx(&CLSID_D2D1Flood), *fb = fx_on(&CLSID_D2D1GaussianBlur, out(flood));
    D2D1_EFFECT_INPUT_DESCRIPTION fd = { (ID2D1Effect *)fb, 0, { -2147483648.f, -2147483648.f, 2147483648.f, 2147483648.f } };
    for (int k = 0; k < 2; k++) {
        set_dpi(k ? 192 : 96);
        hr = dc->lpVtbl->GetEffectRequiredInputRectangles(dc, (ID2D1Effect *)fb, NULL, &fd, r, 1);
        ok(hr == S_OK && r[0].left == -2147483648.f && r[0].top == -2147483648.f && r[0].right == 2147483648.f && r[0].bottom == 2147483648.f,
           "everything of a flood at %d DPI: %#lx %g %g %g %g", k ? 192 : 96, hr, r[0].left, r[0].top, r[0].right, r[0].bottom);
    }
    set_dpi(96);
    REL(fb); REL(flood);
    Fx *other = fx_on(&CLSID_D2D1Crop, b);
    d.effect = (ID2D1Effect *)other;
    hr = dc->lpVtbl->GetEffectRequiredInputRectangles(dc, (ID2D1Effect *)crop, &part, &d, r, 1);
    ok(hr == E_INVALIDARG, "an effect that is not in the graph: %#lx", hr);
    REL(other); REL(crop); REL(blur); REL(b);
}

/* ---- linear light ---- */
static float half_to_float(UINT16 h)
{
    int e = h >> 10 & 31;
    float f = e ? ldexpf(1 + (h & 1023) / 1024.f, e - 15) : ldexpf((h & 1023) / 1024.f, -14);
    return h & 0x8000 ? -f : f;
}
static float half_to_float(UINT16 h);
static UINT16 float_to_half(float f)   /* for normal numbers in range */
{
    UINT32 u;
    memcpy(&u, &f, 4);
    if (!(u & 0x7fffffff)) return 0;
    int e = (int)(u >> 23 & 255) - 127 + 15;
    return (UINT16)((u >> 16 & 0x8000) | e << 10 | ((u >> 13) & 1023)) + ((u >> 12) & 1);
}
static void test_linear_target(void)
{
    D3D11_TEXTURE2D_DESC d = { 16, 16, 1, 1, DXGI_FORMAT_R16G16B16A16_FLOAT, { 1, 0 }, D3D11_USAGE_DEFAULT, D3D11_BIND_RENDER_TARGET | D3D11_BIND_SHADER_RESOURCE, 0, 0 };
    ID3D11Texture2D *t = NULL, *s = NULL;
    IDXGISurface *surf = NULL;
    ID2D1Bitmap1 *tb = NULL, *b = plain(0xff8040c0, 8, 8);
    ID3D11Device_CreateTexture2D(dev, &d, NULL, &t);
    d.Usage = D3D11_USAGE_STAGING; d.BindFlags = 0; d.CPUAccessFlags = D3D11_CPU_ACCESS_READ;
    ID3D11Device_CreateTexture2D(dev, &d, NULL, &s);
    ID3D11Texture2D_QueryInterface(t, &IID_IDXGISurface, (void **)&surf);
    D2D1_BITMAP_PROPERTIES1 bp = { { DXGI_FORMAT_R16G16B16A16_FLOAT, D2D1_ALPHA_MODE_PREMULTIPLIED }, 96, 96, D2D1_BITMAP_OPTIONS_TARGET | D2D1_BITMAP_OPTIONS_CANNOT_DRAW, NULL };
    HRESULT hr = ID2D1DeviceContext_CreateBitmapFromDxgiSurface(dc, surf, &bp, &tb);
    ok(hr == S_OK, "a float target: %#lx", hr);
    ID2D1DeviceContext_SetTarget(dc, (ID2D1Image *)tb);
    Fx *e = fx_on(&FX_Opacity, b), *flood = fx(&CLSID_D2D1Flood), *cm = fx_on(&CLSID_D2D1ColorManagement, b);
    setv(flood, 0, 4, 2, 0.5f, 1, 4);   /* brighter than white */
    ID2D1ColorContext *srgb_cc = NULL, *scrgb_cc = NULL;
    ID2D1DeviceContext_CreateColorContext(dc, D2D1_COLOR_SPACE_SRGB, NULL, 0, &srgb_cc);
    ID2D1DeviceContext_CreateColorContext(dc, D2D1_COLOR_SPACE_SCRGB, NULL, 0, &scrgb_cc);
    set(cm, D2D1_COLORMANAGEMENT_PROP_SOURCE_COLOR_CONTEXT, &srgb_cc, sizeof srgb_cc);
    set(cm, D2D1_COLORMANAGEMENT_PROP_DESTINATION_COLOR_CONTEXT, &scrgb_cc, sizeof scrgb_cc);
    /* the same bitmap with and without colour management: (3, 3) is the one without, converted for the target */
    Fx *both = fx_on(&CLSID_D2D1Composite, b), *right = moved(out(cm), 8, 0);
    both->v->SetInput(both, 1, out(right), TRUE);
    for (int k = 0; k < 4; k++) {
        ID2D1RenderTarget_BeginDraw(AS_RT(dc));
        ID2D1RenderTarget_Clear(AS_RT(dc), NULL);
        ID2D1DeviceContext_DrawImage(dc, out(k == 3 ? both : k == 2 ? cm : k ? flood : e), NULL, NULL, 1, 0);
        hr = ID2D1RenderTarget_EndDraw(AS_RT(dc), NULL, NULL);
        ok(hr == S_OK, "EndDraw: %#lx", hr);
        ID3D11DeviceContext_CopyResource(ctx, (ID3D11Resource *)s, (ID3D11Resource *)t);
        D3D11_MAPPED_SUBRESOURCE m;
        float v[4] = { 0 };
        if (SUCCEEDED(ID3D11DeviceContext_Map(ctx, (ID3D11Resource *)s, 0, D3D11_MAP_READ, 0, &m))) {
            const UINT16 *p = (const UINT16 *)((BYTE *)m.pData + 3 * m.RowPitch) + 3 * 4;
            for (int i = 0; i < 4; i++) v[i] = half_to_float(p[i]);
            ID3D11DeviceContext_Unmap(ctx, (ID3D11Resource *)s, 0);
        }
        /* colour management converts once: not the bitmap for the target first */
        double w[4][4] = { { lin(0x80 / 255.), lin(0x40 / 255.), lin(0xc0 / 255.), 1 }, { 4, 2, 0.5, 1 }, { lin(0x80 / 255.), lin(0x40 / 255.), lin(0xc0 / 255.), 1 },
                           { lin(0x80 / 255.), lin(0x40 / 255.), lin(0xc0 / 255.), 1 } };
        static const char *what[4] = { "a bitmap", "flood", "sRGB to scRGB", "a bitmap also below colour management" };
        for (int i = 0; i < 4; i++) ok(fabs(v[i] - w[k][i]) < 0.005, "%s on a linear target, channel %d: %g, want %g", what[k], i, v[i], w[k][i]);
    }
    REL(e); REL(flood); REL(cm); REL(both); REL(right);
    ID2D1DeviceContext_SetTarget(dc, (ID2D1Image *)target);
    /* on an 8-bit target: a 16-bit bitmap through colour management, and brighter than white through opacity */
    static UINT16 half[4 * 4 * 4];
    for (int i = 0; i < 16; i++) { half[i * 4] = half[i * 4 + 1] = half[i * 4 + 2] = float_to_half((float)lin(0x80 / 255.)); half[i * 4 + 3] = float_to_half(1); }
    D2D1_BITMAP_PROPERTIES1 hp = { { DXGI_FORMAT_R16G16B16A16_FLOAT, D2D1_ALPHA_MODE_PREMULTIPLIED }, 96, 96, D2D1_BITMAP_OPTIONS_NONE, NULL };
    D2D1_SIZE_U four = { 4, 4 };
    ID2D1Bitmap1 *hb = NULL;
    hr = dc->lpVtbl->CreateBitmap(dc, four, half, 32, &hp, &hb);
    ok(hr == S_OK, "a 16-bit bitmap: %#lx", hr);
    cm = fx_on(&CLSID_D2D1ColorManagement, hb);
    set(cm, D2D1_COLORMANAGEMENT_PROP_SOURCE_COLOR_CONTEXT, &scrgb_cc, sizeof scrgb_cc);
    set(cm, D2D1_COLORMANAGEMENT_PROP_DESTINATION_COLOR_CONTEXT, &srgb_cc, sizeof srgb_cc);
    draw_at(cm, 0, 0);
    ok_px(1, 1, 0xff808080, 1, "scRGB to sRGB on an 8-bit target");
    REL(cm); REL(hb);
    /* 16 bits stay 16 below an effect: 3.3 of 255 times 16 is 53, not 3 times 16 */
    UINT16 dark = float_to_half((float)(3.3 / 255 / 12.92));
    for (int i = 0; i < 16; i++) { half[i * 4] = half[i * 4 + 1] = half[i * 4 + 2] = dark; half[i * 4 + 3] = float_to_half(1); }
    hr = dc->lpVtbl->CreateBitmap(dc, four, half, 32, &hp, &hb);
    e = fx_on(&CLSID_D2D1LinearTransfer, hb);
    for (int i = 0; i < 3; i++) setf(e, i * 3 + 1, 16);
    draw_at(e, 0, 0);
    double v16 = srgb(half_to_float(dark)) * 16;
    C bright = { v16, v16, v16, 1 };
    ok_px(1, 1, dword(bright), 1, "a dark 16-bit bitmap made 16 times as bright");
    REL(e); REL(hb); REL(srgb_cc); REL(scrgb_cc);
    REL(tb); REL(b); IDXGISurface_Release(surf); ID3D11Texture2D_Release(s); ID3D11Texture2D_Release(t);
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    HRESULT hr = D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, &IID_ID2D1Factory1, NULL, (void **)&factory);
    ok(hr == S_OK && factory, "D2D1CreateFactory: %#lx", hr);
    if (!factory) { printf("D2D1 EFFECT FAIL (no factory)\n"); return 1; }
    test_registry();
    test_fields();
    if (argc < 2 || strcmp(argv[1], "nogpu")) {
        int worst = argc > 1 && !strcmp(argv[1], "worst");
        D3D_FEATURE_LEVEL fl;
        /* not linked: "nogpu" has to run without a d3d11.dll */
        PFN_D3D11_CREATE_DEVICE create = (PFN_D3D11_CREATE_DEVICE)(void *)GetProcAddress(LoadLibraryA("d3d11.dll"), "D3D11CreateDevice");
        hr = !create ? E_FAIL : create(NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, D3D11_CREATE_DEVICE_BGRA_SUPPORT, NULL, 0, D3D11_SDK_VERSION, &dev, &fl, &ctx);
        ok(hr == S_OK, "D3D11CreateDevice: %#lx", hr);
        if (SUCCEEDED(hr)) {
            setup();
            if (worst) { test_worst(); ExitProcess(0); }
            test_object();
            test_colors();
            test_two_inputs();
            test_geometry();
            test_blur();
            test_draw_image();
            test_graph();
            test_lists();
            test_rectangles();
            test_linear_target();
            REL(target);
            ok(REL(dc) == 0, "nothing keeps the context");
            ok(REL(d2d) == 0, "nothing keeps the device");
            ID3D11Texture2D_Release(tex); ID3D11Texture2D_Release(staging);
            ID3D11DeviceContext_Release(ctx); ID3D11Device_Release(dev);
        }
    }
    ok(ID2D1Factory1_Release(factory) == 0, "nothing keeps the factory");
    printf("%d checks, %d failures\n%s\n", checks, failures, failures ? "D2D1 EFFECT FAIL" : "D2D1 EFFECT OK");
    return failures ? 1 : 0;
}
