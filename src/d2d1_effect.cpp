/* Direct2D's built-in effects (d2d1.dll): which ones there are, their properties (ID2D1Properties) and the effect
 * object. src/d2d1_effect_render.cpp draws them. An effect is in the table only when it is really drawn: every
 * other CLSID is D2DERR_EFFECT_IS_NOT_REGISTERED.
 * Not here: effects of the application (ID2D1EffectImpl); Factory::RegisterEffectFromStream and -String fail. */
#include "d2d1_effect.h"

namespace d2d {
/* ---- the table ---- */
#define BORDER_MODE { "BorderMode", T_ENUM, { 0 }, 0, 0, "Soft|Hard", 0 }
#define OPTIMIZATION { "Optimization", T_ENUM, { 1 }, 0, 0, "Speed|Balanced|Quality", 0 }
#define INTERPOLATION(more) { "InterpolationMode", T_ENUM, { 1 }, 0, 0, "NearestNeighbor|Linear|Cubic|MultiSampleLinear|Anisotropic" more, 0 }
#define ALPHA_MODE { "AlphaMode", T_ENUM, { 1 }, 0, 0, "Premultiplied|Straight", 1 }
#define CLAMP_OUTPUT { "ClampOutput", T_BOOL, { 0 }, 0, 0, nullptr, 0 }
#define NUMBER(n, v) { n, T_FLOAT, { v }, 0, 0, nullptr, 0 }
#define RANGE(n, v, lo, hi) { n, T_FLOAT, { v }, lo, hi, nullptr, 0 }
#define SWITCH(n) { n, T_BOOL, { 0 }, 0, 0, nullptr, 0 }
#define OF_TYPE(n, t, ...) { n, t, { __VA_ARGS__ }, 0, 0, nullptr, 0 }
static const Prop affine_props[] = { INTERPOLATION("|HighQualityCubic"), BORDER_MODE, OF_TYPE("TransformMatrix", T_MATRIX_3X2, 0), RANGE("Sharpness", 0, 0, 1) };
static const Prop perspective_props[] = { INTERPOLATION(""), BORDER_MODE, NUMBER("Depth", 1000), OF_TYPE("PerspectiveOrigin", T_VECTOR2, 0),
    OF_TYPE("LocalOffset", T_VECTOR3, 0), OF_TYPE("GlobalOffset", T_VECTOR3, 0), OF_TYPE("RotationOrigin", T_VECTOR3, 0), OF_TYPE("Rotation", T_VECTOR3, 0) };
static const Prop transform3d_props[] = { INTERPOLATION(""), BORDER_MODE, OF_TYPE("TransformMatrix", T_MATRIX_4X4, 0) };
static const Prop arithmetic_props[] = { OF_TYPE("Coefficients", T_VECTOR4, 1), CLAMP_OUTPUT };
static const Prop blend_props[] = { { "Mode", T_ENUM, { 0 }, 0, 0,
    "Multiply|Screen|Darken|Lighten|Dissolve|ColorBurn|LinearBurn|DarkerColor|LighterColor|ColorDodge|LinearDodge|Overlay|SoftLight|HardLight|"
    "VividLight|LinearLight|PinLight|HardMix|Difference|Exclusion|Hue|Saturation|Color|Luminosity|Subtract|Division", 0 } };
static const Prop border_props[] = { { "EdgeModeX", T_ENUM, { 0 }, 0, 0, "Clamp|Wrap|Mirror", 0 }, { "EdgeModeY", T_ENUM, { 0 }, 0, 0, "Clamp|Wrap|Mirror", 0 } };
static const Prop brightness_props[] = { { "WhitePoint", T_VECTOR2, { 1, 1 }, 0, 1, nullptr, 0 }, { "BlackPoint", T_VECTOR2, { 0, 0 }, 0, 1, nullptr, 0 } };
#define INTENT(n) { n, T_ENUM, { 0 }, 0, 0, "Perceptual|RelativeColorimetric|Saturation|AbsoluteColorimetric", 0 }
static const Prop management_props[] = { OF_TYPE("SourceColorContext", T_IUNKNOWN, 0), INTENT("SourceRenderingIntent"),
    OF_TYPE("DestinationColorContext", T_IUNKNOWN, 0), INTENT("DestinationRenderingIntent"), ALPHA_MODE, { "Quality", T_ENUM, { 1 }, 0, 0, "Proof|Normal|Best", 0 } };
static const Prop matrix_props[] = { OF_TYPE("ColorMatrix", T_MATRIX_5X4, 0), ALPHA_MODE, CLAMP_OUTPUT };
static const Prop composite_props[] = { { "Mode", T_ENUM, { 0 }, 0, 0, "SourceOver|DestinationOver|SourceIn|DestinationIn|SourceOut|DestinationOut|"
    "SourceAtop|DestinationAtop|Xor|Plus|SourceCopy|BoundedSourceCopy|MaskInvert", 0 } };
static const Prop crop_props[] = { OF_TYPE("Rect", T_VECTOR4, -INFINITY, -INFINITY, INFINITY, INFINITY), BORDER_MODE };
static const Prop directional_props[] = { RANGE("StandardDeviation", 3, 0, 250), NUMBER("Angle", 0), OPTIMIZATION, BORDER_MODE };
static const Prop flood_props[] = { OF_TYPE("Color", T_VECTOR4, 0, 0, 0, 1) };
#define GAMMA(c) NUMBER(c "Amplitude", 1), NUMBER(c "Exponent", 1), NUMBER(c "Offset", 0), SWITCH(c "Disable")
static const Prop gamma_props[] = { GAMMA("Red"), GAMMA("Green"), GAMMA("Blue"), GAMMA("Alpha"), CLAMP_OUTPUT };
static const Prop blur_props[] = { RANGE("StandardDeviation", 3, 0, 250), OPTIMIZATION, BORDER_MODE };
static const Prop hue_props[] = { RANGE("Angle", 0, 0, 360) };
#define LINEAR(c) NUMBER(c "YIntercept", 0), NUMBER(c "Slope", 1), SWITCH(c "Disable")
static const Prop linear_props[] = { LINEAR("Red"), LINEAR("Green"), LINEAR("Blue"), LINEAR("Alpha"), CLAMP_OUTPUT };
static const Prop morphology_props[] = { { "Mode", T_ENUM, { 0 }, 0, 0, "Erode|Dilate", 0 }, { "Width", T_UINT32, { 1 }, 1, 100, nullptr, 0 }, { "Height", T_UINT32, { 1 }, 1, 100, nullptr, 0 } };
static const Prop opacity_props[] = { RANGE("Opacity", 1, 0, 1) };
static const Prop saturation_props[] = { RANGE("Saturation", 0.5f, 0, 2) };
static const Prop scale_props[] = { OF_TYPE("Scale", T_VECTOR2, 1, 1), OF_TYPE("CenterPoint", T_VECTOR2, 0), INTERPOLATION("|HighQualityCubic"), BORDER_MODE, RANGE("Sharpness", 0, 0, 1) };
static const Prop shadow_props[] = { RANGE("BlurStandardDeviation", 3, 0, 250), OF_TYPE("Color", T_VECTOR4, 0, 0, 0, 1), OPTIMIZATION };
static const Prop tile_props[] = { OF_TYPE("Rect", T_VECTOR4, 0, 0, 100, 100) };
static const Prop tint_props[] = { OF_TYPE("Color", T_VECTOR4, 1, 1, 1, 1), CLAMP_OUTPUT };

#define PROPS(p) p, (UINT32)(sizeof p / sizeof *p)
#define ONE 1, 1, 1, "Source"
#define TWO(names) 2, 2, 2, names
/* names as Windows shows them, CLSIDs as in d2d1effects.h and d2d1effects_2.h */
static const EffectDesc effects[] = {
    { { 0x6aa97485, 0x6354, 0x4cfc, { 0x90, 0x8c, 0xe4, 0xa7, 0x4f, 0x62, 0xc9, 0x6c } }, FX_AFFINE, "2D Affine Transform", "Transform", "Applies a 2D affine transform.", ONE, PROPS(affine_props) },
    { { 0xc2844d0b, 0x3d86, 0x46e7, { 0x85, 0xba, 0x52, 0x6c, 0x92, 0x40, 0xf3, 0xfb } }, FX_PERSPECTIVE, "3D Perspective Transform", "Transform", "Rotates and moves an image in space.", ONE, PROPS(perspective_props) },
    { { 0xe8467b04, 0xec61, 0x4b8a, { 0xb5, 0xde, 0xd4, 0xd7, 0x3d, 0xeb, 0xea, 0x5a } }, FX_3D, "3D Transform", "Transform", "Applies a 4x4 matrix.", ONE, PROPS(transform3d_props) },
    { { 0xc80ecff0, 0x3fd5, 0x4f05, { 0x83, 0x28, 0xc5, 0xd1, 0x72, 0x4b, 0x4f, 0x0a } }, FX_ALPHA_MASK, "Alpha Mask", "Composition", "Multiplies an image by the alpha of another one.", TWO("Source|Mask"), nullptr, 0 },
    { { 0xfc151437, 0x049a, 0x4784, { 0xa2, 0x4a, 0xf1, 0xc4, 0xda, 0xf2, 0x09, 0x87 } }, FX_ARITHMETIC, "Arithmetic Composite", "Composition", "Combines two images by weights.", TWO("Source1|Source2"), PROPS(arithmetic_props) },
    { { 0x81c5b77b, 0x13f8, 0x4cdd, { 0xad, 0x20, 0xc8, 0x90, 0x54, 0x7a, 0xc6, 0x5d } }, FX_BLEND, "Blend", "Composition", "Blends two images.", TWO("Destination|Source"), PROPS(blend_props) },
    { { 0x2a2d49c0, 0x4acf, 0x43c7, { 0x8c, 0x6a, 0x7c, 0x4a, 0x27, 0x87, 0x4d, 0x27 } }, FX_BORDER, "Border", "Transform", "Extends an image beyond its edges.", ONE, PROPS(border_props) },
    { { 0x8cea8d1e, 0x77b0, 0x4986, { 0xb3, 0xb9, 0x2f, 0x0c, 0x0e, 0xae, 0x78, 0x87 } }, FX_BRIGHTNESS, "Brightness", "Photo", "Changes the brightness by a black and a white point.", ONE, PROPS(brightness_props) },
    { { 0x1a28524c, 0xfdd6, 0x4aa4, { 0xae, 0x8f, 0x83, 0x7e, 0xb8, 0x26, 0x7b, 0x37 } }, FX_COLOR_MANAGEMENT, "Color Management", "Color", "Converts between colour spaces.", ONE, PROPS(management_props) },
    { { 0x921f03d6, 0x641c, 0x47df, { 0x85, 0x2d, 0xb4, 0xbb, 0x61, 0x53, 0xae, 0x11 } }, FX_COLOR_MATRIX, "Color Matrix", "Color", "Multiplies colours by a 5x4 matrix.", ONE, PROPS(matrix_props) },
    { { 0x48fc9f51, 0xf6ac, 0x48f1, { 0x8b, 0x58, 0x3b, 0x28, 0xac, 0x46, 0xf7, 0x6d } }, FX_COMPOSITE, "Composite", "Composition", "Composites images onto each other.", 2, 1, 0xffffffff, "Destination|Source", PROPS(composite_props) },
    { { 0xe23f7110, 0x0e9a, 0x4324, { 0xaf, 0x47, 0x6a, 0x2c, 0x0c, 0x46, 0xf3, 0x5b } }, FX_CROP, "Crop", "Transform", "Cuts an image to a rectangle.", ONE, PROPS(crop_props) },
    { { 0x174319a6, 0x58e9, 0x49b2, { 0xbb, 0x63, 0xca, 0xf2, 0xc8, 0x11, 0xa3, 0xdb } }, FX_DIRECTIONAL_BLUR, "Directional Blur", "Filter", "Blurs an image along a direction.", ONE, PROPS(directional_props) },
    { { 0x61c23c20, 0xae69, 0x4d8e, { 0x94, 0xcf, 0x50, 0x07, 0x8d, 0xf6, 0x38, 0xf2 } }, FX_FLOOD, "Flood", "Source", "One colour everywhere.", 0, 0, 0, "", PROPS(flood_props) },
    { { 0x409444c4, 0xc419, 0x41a0, { 0xb0, 0xc1, 0x8c, 0xd0, 0xc0, 0xa1, 0x8e, 0x42 } }, FX_GAMMA_TRANSFER, "Gamma Transfer", "Color", "Maps each channel with a power function.", ONE, PROPS(gamma_props) },
    { { 0x1feb6d69, 0x2fe6, 0x4ac9, { 0x8c, 0x58, 0x1d, 0x7f, 0x93, 0xe7, 0xa6, 0xa5 } }, FX_BLUR, "Gaussian Blur", "Filter", "Blurs an image.", ONE, PROPS(blur_props) },
    { { 0x0f4458ec, 0x4b32, 0x491b, { 0x9e, 0x85, 0xbd, 0x73, 0xf4, 0x4d, 0x3e, 0xb6 } }, FX_HUE, "Hue Rotation", "Color", "Rotates the hue.", ONE, PROPS(hue_props) },
    { { 0xad47c8fd, 0x63ef, 0x4acc, { 0x9b, 0x51, 0x67, 0x97, 0x9c, 0x03, 0x6c, 0x06 } }, FX_LINEAR_TRANSFER, "Linear Transfer", "Color", "Maps each channel with a linear function.", ONE, PROPS(linear_props) },
    { { 0x41251ab7, 0x0beb, 0x46f8, { 0x9d, 0xa7, 0x59, 0xe9, 0x3f, 0xcc, 0xe5, 0xde } }, FX_LUMINANCE, "Luminance To Alpha", "Color", "Makes the luminance the alpha.", ONE, nullptr, 0 },
    { { 0xeae6c40d, 0x626a, 0x4c2d, { 0xbf, 0xcb, 0x39, 0x10, 0x01, 0xab, 0xe2, 0x02 } }, FX_MORPHOLOGY, "Morphology", "Filter", "Thins or thickens an image.", ONE, PROPS(morphology_props) },
    { { 0x811d79a4, 0xde28, 0x4454, { 0x80, 0x94, 0xc6, 0x46, 0x85, 0xf8, 0xbd, 0x4c } }, FX_OPACITY, "Opacity", "Composition", "Makes an image more transparent.", ONE, PROPS(opacity_props) },
    { { 0x06eab419, 0xdeed, 0x4018, { 0x80, 0xd2, 0x3e, 0x1d, 0x47, 0x1a, 0xde, 0xb2 } }, FX_PREMULTIPLY, "Premultiply", "Color", "Multiplies the colour by the alpha.", ONE, nullptr, 0 },
    { { 0x5cb2d9cf, 0x327d, 0x459f, { 0xa0, 0xce, 0x40, 0xc0, 0xb2, 0x08, 0x6b, 0xf7 } }, FX_SATURATION, "Saturation", "Color", "Changes the saturation.", ONE, PROPS(saturation_props) },
    { { 0x9daf9369, 0x3846, 0x4d0e, { 0xa4, 0x4e, 0x0c, 0x60, 0x79, 0x34, 0xa5, 0xd7 } }, FX_SCALE, "Scale", "Transform", "Scales an image about a point.", ONE, PROPS(scale_props) },
    { { 0xc67ea361, 0x1863, 0x4e69, { 0x89, 0xdb, 0x69, 0x5d, 0x3e, 0x9a, 0x5b, 0x6b } }, FX_SHADOW, "Shadow", "Filter", "Makes the shadow of an image.", ONE, PROPS(shadow_props) },
    { { 0xb0784138, 0x3b76, 0x4bc5, { 0xb1, 0x3b, 0x0f, 0xa2, 0xad, 0x02, 0x65, 0x9f } }, FX_TILE, "Tile", "Transform", "Repeats a part of an image.", ONE, PROPS(tile_props) },
    { { 0x36312b17, 0xf7dd, 0x4014, { 0x91, 0x5d, 0xff, 0xca, 0x76, 0x8c, 0xf2, 0x11 } }, FX_TINT, "Tint", "Color", "Multiplies an image by a colour.", ONE, PROPS(tint_props) },
    { { 0xfb9ac489, 0xad8d, 0x41ed, { 0x99, 0x99, 0xbb, 0x63, 0x47, 0xd1, 0x10, 0xf7 } }, FX_UNPREMULTIPLY, "Unpremultiply", "Color", "Divides the colour by the alpha.", ONE, nullptr, 0 },
};
enum : UINT32 { EFFECTS = sizeof effects / sizeof *effects };
static const EffectDesc *desc_of(const GUID &clsid)
{
    for (const EffectDesc &d : effects) if (d.clsid == clsid) return &d;
    return nullptr;
}

/* ---- entries ---- */
static std::vector<std::string> split(const std::string &s)
{
    std::vector<std::string> r;
    for (size_t a = 0; a < s.size();) {
        size_t b = std::min(s.find('|', a), s.size());
        r.push_back(s.substr(a, b - a));
        a = b + 1;
    }
    return r;
}
static UINT32 size_of(UINT32 type)
{
    switch (type) {
    case T_VECTOR2: return 8;
    case T_VECTOR3: return 12;
    case T_VECTOR4: case T_CLSID: return 16;
    case T_MATRIX_3X2: return 24;
    case T_MATRIX_4X4: return 64;
    case T_MATRIX_5X4: return 80;
    case T_IUNKNOWN: return sizeof(void *);
    default: return 4;   /* numbers; an ARRAY's value is its length */
    }
}
static bool is_number(UINT32 type) { return type == T_UINT32 || type == T_BOOL || type == T_ENUM; }
static Entry entry(UINT32 index, const char *name, UINT32 type, UINT32 value = 0)
{
    Entry e;
    e.index = index; e.name = name; e.type = type; e.size = size_of(type); e.u[0] = value;
    return e;
}
static Entry string_entry(UINT32 index, const std::string &name, const std::string &value)
{
    Entry e = entry(index, name.c_str(), T_STRING);
    e.str = value;
    return e;
}
/* def: which of the three values the table has: the default, the smallest, the largest */
static void set_value(Entry &e, const Prop &p, int which)
{
    for (int i = 0; i < 4; i++) {
        float v = which == 1 ? p.lo : which == 2 ? p.hi : p.def[i];
        if (is_number(p.type)) { if (!i) e.u[0] = (UINT32)v; }
        else if (p.type != T_IUNKNOWN) e.f[i] = v;
    }
    if (p.type == T_MATRIX_3X2 || p.type == T_MATRIX_4X4 || p.type == T_MATRIX_5X4) {
        int cols = p.type == T_MATRIX_3X2 ? 2 : 4;
        memset(e.b, 0, sizeof e.b);
        for (int i = 0; i < cols; i++) e.f[i * cols + i] = 1;
    }
}
static std::string input_names(const EffectDesc &d, UINT32 n)
{
    std::string s;
    std::vector<std::string> names = split(d.input_names);
    for (UINT32 i = 0; i < n; i++) s += (i ? "|" : "") + (i < names.size() ? names[i] : "Source" + std::to_string(i));
    return s;
}
/* the properties of a new effect, at their defaults */
static std::vector<Entry> effect_entries(const EffectDesc &d)
{
    std::vector<Entry> v;
    v.reserve(d.count + 10);
    for (UINT32 i = 0; i < d.count; i++) {
        const Prop &p = d.props[i];
        v.push_back(entry(i, p.name, p.type));
        v.back().prop = &p;
        v.back().ro = false;
        set_value(v.back(), p, 0);
    }
    v.push_back(entry(P_CLSID, "CLSID", T_CLSID));
    v.back().id = d.clsid;
    v.push_back(string_entry(P_DISPLAYNAME, "DisplayName", d.name));
    v.push_back(string_entry(P_AUTHOR, "Author", "Microsoft Corporation"));
    v.push_back(string_entry(P_CATEGORY, "Category", d.category));
    v.push_back(string_entry(P_DESCRIPTION, "Description", d.description));
    v.push_back(entry(P_INPUTS, "Inputs", T_ARRAY, d.inputs));
    v.back().list = input_names(d, d.inputs);
    v.push_back(entry(P_CACHED, "Cached", T_BOOL));
    v.back().ro = false;
    v.push_back(entry(P_PRECISION, "Precision", T_ENUM));
    v.back().ro = false;
    v.push_back(entry(P_MIN_INPUTS, "MinInputs", T_UINT32, d.min));
    v.push_back(entry(P_MAX_INPUTS, "MaxInputs", T_UINT32, d.max));
    return v;
}

/* ---- ID2D1Properties ---- */
template <class I> Entry *PropsT<I>::find(UINT32 i)
{
    /* the object's own properties are at their index, the fixed ones behind them */
    if (i < own) return &entries[i];
    for (size_t k = own; k < entries.size(); k++) if (entries[k].index == i) return &entries[k];
    return nullptr;
}
static HRESULT put_string(const std::string &s, WCHAR *out, size_t n)
{
    if (!out || n <= s.size()) return D2DERR_INSUFFICIENT_BUFFER;
    for (size_t i = 0; i <= s.size(); i++) { WCHAR c = i < s.size() ? (unsigned char)s[i] : 0; memcpy((BYTE *)out + i * 2, &c, 2); }
    return S_OK;
}
template <class I> HRESULT PropsT<I>::GetPropertyName(UINT32 i, WCHAR *name, UINT32 n)
{
    Entry *e = find(i);
    return e ? put_string(e->name, name, n) : D2DERR_INVALID_PROPERTY;
}
template <class I> UINT32 PropsT<I>::GetPropertyNameLength(UINT32 i) { Entry *e = find(i); return e ? (UINT32)e->name.size() : 0; }
template <class I> UINT32 PropsT<I>::GetType(UINT32 i) { Entry *e = find(i); return e ? e->type : (UINT32)T_UNKNOWN; }
template <class I> UINT32 PropsT<I>::GetPropertyIndex(const WCHAR *name)
{
    if (name)
        for (const Entry &e : entries) {
            size_t k = 0;
            while (k < e.name.size() && name[k] == (unsigned char)e.name[k]) k++;
            if (k == e.name.size() && !name[k]) return e.index;
        }
    return 0xffffffff;   /* D2D1_INVALID_PROPERTY_INDEX */
}
template <class I> HRESULT PropsT<I>::SetValue(UINT32 i, UINT32, const BYTE *, UINT32) { return find(i) ? E_INVALIDARG : D2DERR_INVALID_PROPERTY; }
template <class I> UINT32 PropsT<I>::GetValueSize(UINT32 i)
{
    Entry *e = find(i);
    return !e ? 0 : e->type == T_STRING ? (UINT32)(e->str.size() + 1) * 2 : e->size;
}
template <class I> HRESULT PropsT<I>::GetValue(UINT32 i, UINT32 type, BYTE *v, UINT32 n)
{
    Entry *e = find(i);
    if (!e) return D2DERR_INVALID_PROPERTY;
    if (!v) return E_INVALIDARG;
    if (e->type == T_STRING && (type == T_STRING || type == T_UNKNOWN)) return put_string(e->str, (WCHAR *)v, n / 2);
    if ((type != T_UNKNOWN && type != e->type) || n != e->size) { memset(v, 0, n); return E_INVALIDARG; }
    memcpy(v, e->b, n);
    if (e->type == T_IUNKNOWN && e->color) e->color->AddRef();
    return S_OK;
}

/* read-only properties of their own: sub-properties, and what GetEffectProperties returns */
struct Bag final : tt::Com<Bag, PropsT<ID2D1Properties>> {
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_ID2D1Properties }); }
};
/* the sub-properties of an effect's property */
static void describe(Bag *b, const Entry &e)
{
    const Prop &p = *e.prop;
    b->entries.push_back(string_entry(SP_DISPLAYNAME, "DisplayName", p.name));
    b->entries.push_back(entry(SP_ISREADONLY, "IsReadOnly", T_BOOL, e.ro));
    auto value = [&](UINT32 index, const char *name, int which) {
        b->entries.push_back(entry(index, name, p.type));
        set_value(b->entries.back(), p, which);
    };
    if (p.hi > p.lo) { value(SP_MIN, "Min", 1); value(SP_MAX, "Max", 2); }
    value(SP_DEFAULT, "Default", 0);
    if (p.fields) {
        b->entries.push_back(entry(SP_FIELDS, "Fields", T_ARRAY, (UINT32)split(p.fields).size()));
        b->entries.back().list = p.fields;
        b->entries.back().prop = &p;
    }
}
template <class I> HRESULT PropsT<I>::GetSubProperties(UINT32 i, ID2D1Properties **out)
{
    if (out) *out = nullptr;
    Entry *e = find(i);
    if (!e) return D2DERR_INVALID_PROPERTY;
    if (!e->prop && e->list.empty() && e->type != T_ARRAY) return D2DERR_NO_SUBPROPERTIES;
    if (!out) return S_OK;   /* documented: only asks whether there are any */
    auto *b = new Bag();
    if (e->type == T_ARRAY) {
        /* the inputs' names, or the fields of an enumeration, which have their value as a property */
        for (const std::string &s : split(e->list)) {
            b->entries.push_back(string_entry(b->own, std::to_string(b->own), s));
            b->entries.back().prop = e->prop;
            b->own++;
        }
        b->entries.push_back(entry(SP_ISREADONLY, "IsReadOnly", T_BOOL, TRUE));
    } else if (e->type == T_STRING) {   /* one field */
        b->entries.push_back(entry(0, "Index", T_UINT32, e->prop->first + e->index));
        b->own = 1;
    } else describe(b, *e);
    *out = b;
    return S_OK;
}

/* ---- the effect ---- */
Effect *effect_of(tt::IUnknown *o)
{
    Effect *e = nullptr;
    if (!safe_com_vtable(o) || FAILED(o->QueryInterface(IID_TT_D2D1Effect, (void **)&e))) return nullptr;
    e->Release();   /* the caller's reference keeps it */
    return e;
}
Effect::Effect(Device *d, const EffectDesc &k) : dev(d), desc(k), inputs(k.inputs)
{
    output.e = this;
    entries = effect_entries(k);
    own = k.count;
    dev->AddRef();
}
Effect::Effect(const Effect &o) : PropsT<ID2D1Effect>(o), dev(o.dev), desc(o.desc), inputs(o.inputs.size())
{
    output.e = this;
    for (Entry &e : entries) if (e.type == T_IUNKNOWN && e.color) e.color->AddRef();
    dev->AddRef();
}
Effect::~Effect()
{
    for (Entry &e : entries) if (e.type == T_IUNKNOWN && e.color) e.color->Release();
    for (ID2D1Image *i : inputs) if (i) i->Release();
    dev->Release();
}
ULONG Effect::Release()
{
    ULONG r = (ULONG)__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL);
    if (r) return r;
    /* an effect holds its inputs: a long chain is freed here one by one, not one inside the other */
    static thread_local std::vector<Effect *> *dying;
    if (dying) { dying->push_back(this); return 0; }
    std::vector<Effect *> l = { this };
    dying = &l;
    while (!l.empty()) { Effect *e = l.back(); l.pop_back(); delete e; }
    dying = nullptr;
    return 0;
}
HRESULT Effect::QueryInterface(const GUID &iid, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    *out = nullptr;
    const GUID *piid = tt_refiid_ptr(iid);
    if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_POINTER;
    if (*piid == IID_IUnknown || *piid == IID_ID2D1Effect || *piid == IID_ID2D1Properties) *out = static_cast<ID2D1Effect *>(this);
    else if (*piid == IID_ID2D1Image || *piid == IID_ID2D1Resource_) *out = &output;
    else if (*piid == IID_TT_D2D1Effect) *out = this;
    else return E_NOINTERFACE;
    AddRef();
    return S_OK;
}
/* a value of the program: only numbers, fields that exist, and the documented range */
static bool value_ok(const Entry &e, const BYTE *v)
{
    if (e.index == P_PRECISION) { UINT32 u; memcpy(&u, v, 4); return u <= 5; }   /* D2D1_BUFFER_PRECISION */
    const Prop *p = e.prop;
    if (!p || p->type == T_BOOL || p->type == T_IUNKNOWN) return true;
    if (is_number(p->type)) {
        UINT32 u;
        memcpy(&u, v, 4);
        if (p->fields) return u >= p->first && u - p->first < split(p->fields).size();
        return u >= p->lo && u <= p->hi;
    }
    for (UINT32 i = 0; i < e.size / 4; i++) {
        float f;
        memcpy(&f, v + i * 4, 4);
        if (f != f || (p->hi > p->lo && !(f >= p->lo && f <= p->hi))) return false;
    }
    return true;
}
HRESULT Effect::SetValue(UINT32 i, UINT32 type, const BYTE *v, UINT32 n)
{
    FLock l(dev->factory);
    Entry *e = find(i);
    if (!e) return D2DERR_INVALID_PROPERTY;
    if (frozen) return D2DERR_WRONG_STATE;
    if (e->ro || !v || (type != T_UNKNOWN && type != e->type) || n != e->size || !value_ok(*e, v)) return E_INVALIDARG;
    if (e->type == T_IUNKNOWN) {
        tt::IUnknown *o;
        ColorContext *c = nullptr;
        memcpy(&o, v, sizeof o);
        if (o && (!safe_com_vtable(o) || FAILED(o->QueryInterface(IID_TT_D2D1ColorContext, (void **)&c)))) return E_INVALIDARG;
        if (c && c->factory != dev->factory) { c->Release(); return D2DERR_WRONG_FACTORY; }
        if (e->color) e->color->Release();
        e->color = c;
    } else memcpy(e->b, v, n);
    if (i != P_CACHED) { dirty_all = true; dirty.clear(); }
    return S_OK;
}
void Effect::SetInput(UINT32 i, ID2D1Image *img, BOOL invalidate)
{
    ID2D1Image *old;
    {
        FLock l(dev->factory);
        if (frozen || i >= inputs.size() || (img && !is_image(img))) return;
        if (img) img->AddRef();
        old = inputs[i];
        inputs[i] = img;
        if (invalidate) { dirty_all = true; dirty.clear(); }
    }
    if (old) old->Release();
}
HRESULT Effect::SetInputCount(UINT32 n)
{
    std::vector<ID2D1Image *> gone;
    {
        FLock l(dev->factory);
        if (n < desc.min || n > desc.max) return E_INVALIDARG;
        if (frozen) return D2DERR_WRONG_STATE;
        if (n > 65536) return E_OUTOFMEMORY;   /* every input is drawn: nobody means that */
        for (size_t i = n; i < inputs.size(); i++) if (inputs[i]) gone.push_back(inputs[i]);
        if (n != inputs.size()) { dirty_all = true; dirty.clear(); }
        inputs.resize(n);
        Entry *e = find(P_INPUTS);
        e->u[0] = n;
        e->list = input_names(desc, n);
    }
    for (ID2D1Image *i : gone) i->Release();
    return S_OK;
}
void Effect::GetInput(UINT32 i, ID2D1Image **img)
{
    FLock l(dev->factory);
    if (!img) return;
    *img = i < inputs.size() ? inputs[i] : nullptr;
    if (*img) (*img)->AddRef();
}
HRESULT effect_create(Device *d, const GUID &clsid, tt::IUnknown **out)
{
    if (!out) return E_POINTER;
    *out = nullptr;
    const EffectDesc *k = desc_of(clsid);
    if (!k) { TT_FIXME("d2d1: effect %08x-... is not implemented\n", (unsigned)clsid.d1); return D2DERR_EFFECT_IS_NOT_REGISTERED; }
    *out = new Effect(d, *k);
    return S_OK;
}

/* ---- ID2D1Factory1 ---- */
HRESULT Factory::GetRegisteredEffects(GUID *out, UINT32 n, UINT32 *returned, UINT32 *registered)
{
    UINT32 k = out ? std::min(n, (UINT32)EFFECTS) : 0;
    for (UINT32 i = 0; i < k; i++) memcpy((void *)(out + i), &effects[i].clsid, sizeof(GUID));
    if (returned) *returned = k;
    if (registered) *registered = EFFECTS;
    return out && k < EFFECTS ? D2DERR_INSUFFICIENT_BUFFER : S_OK;
}
/* Windows' object has the types and sub-properties of an effect, but no values, and is one per effect */
HRESULT Factory::GetEffectProperties(const GUID &clsid, tt::IUnknown **out)
{
    if (!out) return E_POINTER;
    *out = nullptr;
    const EffectDesc *d = desc_of(clsid);
    if (!d) return (HRESULT)0x80070490;   /* HRESULT_FROM_WIN32(ERROR_NOT_FOUND) */
    FLock l(this);
    effect_props.resize(EFFECTS);
    tt::IUnknown *&p = effect_props[d - effects];
    if (!p) {
        auto *b = new Bag();
        b->entries = effect_entries(*d);
        b->own = d->count;
        for (UINT32 i = 0; i < b->own; i++) memset(b->entries[i].b, 0, sizeof b->entries[i].b);
        p = b;
    }
    p->AddRef();
    *out = p;
    return S_OK;
}
} // namespace d2d
