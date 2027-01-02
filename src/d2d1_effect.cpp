/* Direct2D's built-in effects (d2d1.dll): which ones there are, their properties (ID2D1Properties) and the effect
 * object. src/d2d1_effect_render.cpp draws them. An effect is in the table only when it is really drawn: every
 * other CLSID is D2DERR_EFFECT_IS_NOT_REGISTERED.
 * Not here: effects of the application (ID2D1EffectImpl); Factory::RegisterEffectFromStream and -String fail. */
#include "d2d1_effect.h"
#include "util/call_refs.h"
#include "util/fiber_tls.h"
#include "util/code_ptr.h"
#include "util/com_box.h"
#include "util/com_publish.h"
#include "util/com_slots.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/guid.h"
#include "util/stack_room.h"
#include "util/str_conv.h"
#include "util/try_alloc.h"
#include "util/try_shared.h"
#include "util/unwind_undo.h"
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <mutex>

#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif

namespace d2d {
extern bool lut3d_check_and_addref(tt::IUnknown *u, Factory *f, tt::IUnknown **out);
class CustomEffect;
static CustomEffect *custom_effect_pin(tt::IUnknown *o);
static Factory *custom_effect_factory(CustomEffect *ce);

static constexpr GUID IID_IWICBitmapSource_ = { 0x00000120, 0xa8f2, 0x4877, { 0xba, 0x0a, 0xfd, 0x2b, 0x66, 0x45, 0xfb, 0x94 } };

struct WicSrcHold {
    tt::IUnknown *src = nullptr;
    explicit WicSrcHold(tt::IUnknown *u) : src(u) {}
    ~WicSrcHold()
    {
        if (!src) return;
        tt::IUnknown *u = src;
        src = nullptr;
        if (Factory *f = t_flock_factory.get(); f && f->mt && f->flock_depth) {
            if (tt::try_vec_grow(f->dropped_faces, f->dropped_faces.size() + 1)) {
                f->dropped_faces.push_back(u);
                return;
            }
            FUnlock unl(f);
            if (tt_probe_com_iface(u, 3, true)) { tt::AppCall ac; u->Release(); }
            return;
        }
        if (tt_probe_com_iface(u, 3, true)) { tt::AppCall ac; u->Release(); }
    }
    WicSrcHold(const WicSrcHold &) = delete;
    WicSrcHold &operator=(const WicSrcHold &) = delete;
};
struct BitmapSourceSlot {
    std::shared_ptr<WicSrcHold> wic;
    Bitmap *bmp = nullptr;
};
static pthread_mutex_t g_bmpsrc_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<const void *, BitmapSourceSlot> g_bmpsrc_map;

Bitmap *ext_bitmap_source_pin(const Effect &e)
{
    tt::SysvScopedLock l(g_bmpsrc_lock);
    auto it = g_bmpsrc_map.find(static_cast<const void *>(&e));
    if (it == g_bmpsrc_map.end() || !it->second.bmp || !it->second.bmp->try_addref()) return nullptr;
    return it->second.bmp;
}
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
static const Prop management_props[] = { OF_TYPE("SourceColorContext", T_COLOR_CONTEXT, 0), INTENT("SourceRenderingIntent"),
    OF_TYPE("DestinationColorContext", T_COLOR_CONTEXT, 0), INTENT("DestinationRenderingIntent"), ALPHA_MODE, { "Quality", T_ENUM, { 1 }, 0, 0, "Proof|Normal|Best", 0 } };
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
static const Prop point_specular_props[] = {
    OF_TYPE("LightPosition", T_VECTOR3, 0, 0, 0),
    RANGE("SpecularExponent", 1, 1, 128),
    RANGE("SpecularConstant", 1, 0, 10000),
    RANGE("SurfaceScale", 1, -10000, 10000),
    OF_TYPE("Color", T_VECTOR3, 1, 1, 1),
    OF_TYPE("KernelUnitLength", T_VECTOR2, 1, 1),
    { "ScaleMode", T_ENUM, { 1 }, 0, 0, "NearestNeighbor|Linear|Cubic|MultiSampleLinear|Anisotropic|HighQualityCubic", 0 }
};
static const Prop saturation_props[] = { RANGE("Saturation", 0.5f, 0, 2) };
static const Prop scale_props[] = { OF_TYPE("Scale", T_VECTOR2, 1, 1), OF_TYPE("CenterPoint", T_VECTOR2, 0), INTERPOLATION("|HighQualityCubic"), BORDER_MODE, RANGE("Sharpness", 0, 0, 1) };
static const Prop shadow_props[] = { RANGE("BlurStandardDeviation", 3, 0, 250), OF_TYPE("Color", T_VECTOR4, 0, 0, 0, 1), OPTIMIZATION };
static const Prop tile_props[] = { OF_TYPE("Rect", T_VECTOR4, 0, 0, 100, 100) };
static const Prop tint_props[] = { OF_TYPE("Color", T_VECTOR4, 1, 1, 1, 1), CLAMP_OUTPUT };
/* Additional 21 built-in Win10/11 effects (indices 30..50) */
static const Prop bitmap_source_props[] = {
    OF_TYPE("WicBitmapSource", T_IUNKNOWN, 0),
    OF_TYPE("Scale", T_VECTOR2, 1, 1),
    { "InterpolationMode", T_ENUM, { 1 }, 0, 0, "NearestNeighbor|Linear|Cubic|Fant|MipmapLinear", 0 },
    SWITCH("EnableDpiCorrection"),
    { "AlphaMode", T_ENUM, { 1 }, 0, 0, "Premultiplied|Straight", 1 },
    { "Orientation", T_ENUM, { 1 }, 0, 0, "Default|FlipHorizontal|RotateClockwise180|RotateClockwise180FlipHorizontal|RotateClockwise270FlipHorizontal|RotateClockwise90|RotateClockwise90FlipHorizontal|RotateClockwise270", 1 },
};
static const Prop dpi_comp_props[] = {
    INTERPOLATION("|HighQualityCubic"),
    BORDER_MODE,
    OF_TYPE("InputDpi", T_VECTOR2, 96, 96),
};
#define TABLE_XFER(c) OF_TYPE(c "Table", T_BLOB, 0), SWITCH(c "Disable")
static const Prop table_transfer_props[] = { TABLE_XFER("Red"), TABLE_XFER("Green"), TABLE_XFER("Blue"), TABLE_XFER("Alpha"), CLAMP_OUTPUT };
static const Prop convolve_props[] = {
    OF_TYPE("KernelUnitLength", T_VECTOR2, 1, 1),
    { "ScaleMode", T_ENUM, { 1 }, 0, 0, "NearestNeighbor|Linear|Cubic|MultiSampleLinear|Anisotropic|HighQualityCubic", 0 },
    { "KernelSizeX", T_UINT32, { 3 }, 1, 100, nullptr, 0 },
    { "KernelSizeY", T_UINT32, { 3 }, 1, 100, nullptr, 0 },
    OF_TYPE("KernelMatrix", T_BLOB, 0),
    NUMBER("Divisor", 1),
    NUMBER("Bias", 0),
    OF_TYPE("KernelOffset", T_VECTOR2, 0, 0),
    SWITCH("PreserveAlpha"),
    BORDER_MODE,
    CLAMP_OUTPUT,
};
#define CH_SELECT(n) { n, T_ENUM, { 1 }, 0, 0, "R|G|B|A", 0 }
static const Prop displacement_props[] = { NUMBER("Scale", 0), CH_SELECT("XChannelSelect"), CH_SELECT("YChannelSelect") };
static const Prop turbulence_props[] = {
    OF_TYPE("Offset", T_VECTOR2, 0, 0),
    OF_TYPE("Size", T_VECTOR2, 0, 0),
    OF_TYPE("BaseFrequency", T_VECTOR2, 0.01f, 0.01f),
    { "NumOctaves", T_UINT32, { 1 }, 1, 15, nullptr, 0 },
    { "Seed", T_INT32, { 0 }, -10000, 10000, nullptr, 0 },
    { "Noise", T_ENUM, { 0 }, 0, 0, "FractalSum|Turbulence", 0 },
    SWITCH("Stitchable"),
};
static const Prop contrast_props[] = { RANGE("Contrast", 0, -1, 1), SWITCH("ClampInput") };
static const Prop sepia_props[] = { RANGE("Intensity", 0.5f, 0, 1), ALPHA_MODE };
static const Prop sharpen_props[] = { RANGE("Sharpness", 0, 0, 10), RANGE("Threshold", 0, 0, 1) };
static const Prop exposure_props[] = { RANGE("ExposureValue", 0, -2, 2) };
static const Prop temp_tint_props[] = { RANGE("Temperature", 0, -1, 1), RANGE("Tint", 0, -1, 1) };
static const Prop chroma_key_props[] = { OF_TYPE("Color", T_VECTOR3, 0, 0, 0), RANGE("Tolerance", 0.1f, 0, 1), SWITCH("InvertAlpha"), SWITCH("Feather") };
static const Prop lut3d_props[] = { OF_TYPE("Lut", T_IUNKNOWN, 0), ALPHA_MODE };
static const Prop white_level_props[] = { NUMBER("InputWhiteLevel", 80), NUMBER("OutputWhiteLevel", 80) };
static const Prop hdr_tonemap_props[] = { NUMBER("InputMaxLuminance", 1000), NUMBER("OutputMaxLuminance", 300), { "DisplayMode", T_ENUM, { 0 }, 0, 0, "SDR|HDR", 0 } };
static const Prop cross_fade_props[] = { RANGE("Weight", 0.5f, 0, 1) };
static const Prop edge_detect_props[] = {
    RANGE("Strength", 0.5f, 0.01f, 1),
    RANGE("BlurRadius", 0, 0, 10),
    { "Mode", T_ENUM, { 0 }, 0, 0, "Sobel|Prewitt", 0 },
    SWITCH("OverlayEdges"),
    ALPHA_MODE,
};
static const Prop emboss_props[] = { RANGE("Height", 1, 0, 10), RANGE("Direction", 0, 0, 360) };
static const Prop posterize_props[] = {
    { "RedValueCount", T_UINT32, { 4 }, 2, 16, nullptr, 0 },
    { "GreenValueCount", T_UINT32, { 4 }, 2, 16, nullptr, 0 },
    { "BlueValueCount", T_UINT32, { 4 }, 2, 16, nullptr, 0 },
};
static const Prop vignette_props[] = { OF_TYPE("Color", T_VECTOR4, 0, 0, 0, 1), RANGE("TransitionSize", 0.1f, 0, 1), RANGE("Strength", 0.5f, 0, 1) };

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
    { { 0x36dde0eb, 0x3725, 0x42e0, { 0x83, 0x6d, 0x52, 0xfb, 0x20, 0xae, 0xe6, 0x44 } }, FX_GRAYSCALE, "Grayscale", "Color", "Converts an image to monochromatic gray.", ONE, nullptr, 0 },
    { { 0x0f4458ec, 0x4b32, 0x491b, { 0x9e, 0x85, 0xbd, 0x73, 0xf4, 0x4d, 0x3e, 0xb6 } }, FX_HUE, "Hue Rotation", "Color", "Rotates the hue.", ONE, PROPS(hue_props) },
    { { 0xad47c8fd, 0x63ef, 0x4acc, { 0x9b, 0x51, 0x67, 0x97, 0x9c, 0x03, 0x6c, 0x06 } }, FX_LINEAR_TRANSFER, "Linear Transfer", "Color", "Maps each channel with a linear function.", ONE, PROPS(linear_props) },
    { { 0x41251ab7, 0x0beb, 0x46f8, { 0x9d, 0xa7, 0x59, 0xe9, 0x3f, 0xcc, 0xe5, 0xde } }, FX_LUMINANCE, "Luminance To Alpha", "Color", "Makes the luminance the alpha.", ONE, nullptr, 0 },
    { { 0xeae6c40d, 0x626a, 0x4c2d, { 0xbf, 0xcb, 0x39, 0x10, 0x01, 0xab, 0xe2, 0x02 } }, FX_MORPHOLOGY, "Morphology", "Filter", "Thins or thickens an image.", ONE, PROPS(morphology_props) },
    { { 0x811d79a4, 0xde28, 0x4454, { 0x80, 0x94, 0xc6, 0x46, 0x85, 0xf8, 0xbd, 0x4c } }, FX_OPACITY, "Opacity", "Composition", "Makes an image more transparent.", ONE, PROPS(opacity_props) },
    { { 0x09c3ca26, 0x3ae2, 0x4f09, { 0x9e, 0xbc, 0xed, 0x38, 0x65, 0xd5, 0x3f, 0x22 } }, FX_POINT_SPECULAR, "Point-Specular Lighting", "Stylize", "Creates a specular lighting image using a point light source.", ONE, PROPS(point_specular_props) },
    { { 0x06eab419, 0xdeed, 0x4018, { 0x80, 0xd2, 0x3e, 0x1d, 0x47, 0x1a, 0xde, 0xb2 } }, FX_PREMULTIPLY, "Premultiply", "Color", "Multiplies the colour by the alpha.", ONE, nullptr, 0 },
    { { 0x5cb2d9cf, 0x327d, 0x459f, { 0xa0, 0xce, 0x40, 0xc0, 0xb2, 0x08, 0x6b, 0xf7 } }, FX_SATURATION, "Saturation", "Color", "Changes the saturation.", ONE, PROPS(saturation_props) },
    { { 0x9daf9369, 0x3846, 0x4d0e, { 0xa4, 0x4e, 0x0c, 0x60, 0x79, 0x34, 0xa5, 0xd7 } }, FX_SCALE, "Scale", "Transform", "Scales an image about a point.", ONE, PROPS(scale_props) },
    { { 0xc67ea361, 0x1863, 0x4e69, { 0x89, 0xdb, 0x69, 0x5d, 0x3e, 0x9a, 0x5b, 0x6b } }, FX_SHADOW, "Shadow", "Filter", "Makes the shadow of an image.", ONE, PROPS(shadow_props) },
    { { 0xb0784138, 0x3b76, 0x4bc5, { 0xb1, 0x3b, 0x0f, 0xa2, 0xad, 0x02, 0x65, 0x9f } }, FX_TILE, "Tile", "Transform", "Repeats a part of an image.", ONE, PROPS(tile_props) },
    { { 0x36312b17, 0xf7dd, 0x4014, { 0x91, 0x5d, 0xff, 0xca, 0x76, 0x8c, 0xf2, 0x11 } }, FX_TINT, "Tint", "Color", "Multiplies an image by a colour.", ONE, PROPS(tint_props) },
    { { 0xfb9ac489, 0xad8d, 0x41ed, { 0x99, 0x99, 0xbb, 0x63, 0x47, 0xd1, 0x10, 0xf7 } }, FX_UNPREMULTIPLY, "Unpremultiply", "Color", "Divides the colour by the alpha.", ONE, nullptr, 0 },
    /* Indices 30..50: additional Win10/11 built-in effects (identified in d2d1_effect_render.cpp via ext_effect_kind) */
    { { 0x5fb6c24d, 0xc6dd, 0x4231, { 0x94, 0x04, 0x50, 0xf4, 0xd5, 0xc3, 0x25, 0x2d } }, FX_POINT_SPECULAR, "Bitmap Source", "Source", "Produces a bitmap from a WIC source.", 0, 0, 0, "", PROPS(bitmap_source_props) },
    { { 0x6c26c5c7, 0x34e0, 0x46fc, { 0x9c, 0xfd, 0xe5, 0x82, 0x37, 0x06, 0xe2, 0x28 } }, FX_POINT_SPECULAR, "DPI Compensation", "Transform", "Scales an image for DPI differences.", ONE, PROPS(dpi_comp_props) },
    { { 0x5bf818c3, 0x5e43, 0x48cb, { 0xb6, 0x31, 0x86, 0x83, 0x96, 0xd6, 0xa1, 0xd4 } }, FX_POINT_SPECULAR, "Table Transfer", "Color", "Maps channels with lookup tables.", ONE, PROPS(table_transfer_props) },
    { { 0x90866fcd, 0x488e, 0x454b, { 0xaf, 0x06, 0xe5, 0x04, 0x1b, 0x66, 0xc3, 0x6c } }, FX_POINT_SPECULAR, "Discrete Transfer", "Color", "Maps channels with discrete tables.", ONE, PROPS(table_transfer_props) },
    { { 0x407f8c08, 0x5533, 0x4331, { 0xa3, 0x41, 0x23, 0xcc, 0x38, 0x77, 0x84, 0x3e } }, FX_POINT_SPECULAR, "Convolve Matrix", "Filter", "Applies a 2D convolution kernel.", ONE, PROPS(convolve_props) },
    { { 0xedc48364, 0x0417, 0x4111, { 0x94, 0x50, 0x43, 0x84, 0x5f, 0xa9, 0xf8, 0x90 } }, FX_POINT_SPECULAR, "Displacement Map", "Stylize", "Displaces pixels using a second image.", TWO("Source|Displacement"), PROPS(displacement_props) },
    { { 0xcf2bb6ae, 0x889a, 0x4ad7, { 0xba, 0x29, 0xa2, 0xfd, 0x73, 0x2c, 0x9f, 0xc9 } }, FX_POINT_SPECULAR, "Turbulence", "Source", "Generates Perlin noise turbulence.", 0, 0, 0, "", PROPS(turbulence_props) },
    { { 0xb648a78a, 0x0ed5, 0x4f80, { 0xa9, 0x4a, 0x8e, 0x82, 0x5a, 0xca, 0x6b, 0x77 } }, FX_POINT_SPECULAR, "Contrast", "Photo", "Adjusts image contrast.", ONE, PROPS(contrast_props) },
    { { 0x3a1af410, 0x5f1d, 0x4dbe, { 0x84, 0xdf, 0x91, 0x5d, 0xa7, 0x9b, 0x71, 0x53 } }, FX_POINT_SPECULAR, "Sepia", "Photo", "Applies a sepia tone.", ONE, PROPS(sepia_props) },
    { { 0xc9b887cb, 0xc5ff, 0x4dc5, { 0x97, 0x79, 0x27, 0x3d, 0xcf, 0x41, 0x7c, 0x7d } }, FX_POINT_SPECULAR, "Sharpen", "Photo", "Sharpens image details.", ONE, PROPS(sharpen_props) },
    { { 0xb56c8cfa, 0xf634, 0x41ee, { 0xbe, 0xe0, 0xff, 0xa6, 0x17, 0x10, 0x60, 0x04 } }, FX_POINT_SPECULAR, "Exposure", "Photo", "Adjusts exposure in stops.", ONE, PROPS(exposure_props) },
    { { 0x89176087, 0x8af9, 0x4a08, { 0xae, 0xb1, 0x89, 0x5f, 0x38, 0xdb, 0x17, 0x66 } }, FX_POINT_SPECULAR, "Temperature and Tint", "Photo", "Adjusts color temperature and tint.", ONE, PROPS(temp_tint_props) },
    { { 0x74c01f5b, 0x2a0d, 0x408c, { 0x88, 0xe2, 0xc7, 0xa3, 0xc7, 0x19, 0x77, 0x42 } }, FX_POINT_SPECULAR, "Chroma Key", "Color", "Replaces a key color with transparency.", ONE, PROPS(chroma_key_props) },
    { { 0x349e0eda, 0x0088, 0x4a79, { 0x9c, 0xa3, 0xc7, 0xe3, 0x00, 0x20, 0x20, 0x20 } }, FX_POINT_SPECULAR, "Lookup Table 3D", "Color", "Transforms colors using a 3D LUT.", ONE, PROPS(lut3d_props) },
    { { 0x44a1cadb, 0x6cdd, 0x4818, { 0x8f, 0xf4, 0x26, 0xc1, 0xcf, 0xe9, 0x5b, 0xdb } }, FX_POINT_SPECULAR, "White Level Adjustment", "Color", "Adjusts HDR/SDR white level.", ONE, PROPS(white_level_props) },
    { { 0x7b0b748d, 0x4610, 0x4486, { 0xa9, 0x0c, 0x99, 0x9d, 0x9a, 0x2e, 0x2b, 0x11 } }, FX_POINT_SPECULAR, "HDR Tone Map", "Color", "Tone-maps HDR content to target luminance.", ONE, PROPS(hdr_tonemap_props) },
    { { 0x12f575e8, 0x4db1, 0x485f, { 0x9a, 0x84, 0x03, 0xa0, 0x7d, 0xd3, 0x82, 0x9f } }, FX_POINT_SPECULAR, "Cross Fade", "Composition", "Cross-fades two images.", TWO("Destination|Source"), PROPS(cross_fade_props) },
    { { 0xeff583ca, 0xcb07, 0x4aa9, { 0xac, 0x5d, 0x2c, 0xc4, 0x4c, 0x76, 0x46, 0x0f } }, FX_POINT_SPECULAR, "Edge Detection", "Stylize", "Detects edges with Sobel or Prewitt.", ONE, PROPS(edge_detect_props) },
    { { 0xb1c5eb2b, 0x0348, 0x43f0, { 0x81, 0x07, 0x49, 0x57, 0xca, 0xcb, 0xa2, 0xae } }, FX_POINT_SPECULAR, "Emboss", "Stylize", "Applies directional emboss relief.", ONE, PROPS(emboss_props) },
    { { 0x2188945e, 0x33a3, 0x4366, { 0xb7, 0xbc, 0x08, 0x6b, 0xd0, 0x2d, 0x08, 0x84 } }, FX_POINT_SPECULAR, "Posterize", "Stylize", "Reduces color levels per channel.", ONE, PROPS(posterize_props) },
    { { 0xc00c40be, 0x5e67, 0x4ca3, { 0x95, 0xb4, 0xf4, 0xb0, 0x2c, 0x11, 0x51, 0x35 } }, FX_POINT_SPECULAR, "Vignette", "Photo", "Fades edges toward a vignette color.", ONE, PROPS(vignette_props) },
};
enum : UINT32 { EFFECTS = sizeof effects / sizeof *effects };
int ext_effect_kind(const Effect &e)
{
    ptrdiff_t idx = &e.desc - effects;
    return (idx >= 30 && idx < (ptrdiff_t)EFFECTS) ? (int)idx : -1;
}
static const EffectDesc *desc_of(const GUID &clsid)
{
    for (const EffectDesc &d : effects) if (d.clsid == clsid) return &d;
    return nullptr;
}

/* ---- entries ---- */
static bool try_assign_str(std::string &dst, const char *src, size_t len)
{
    if (!tt::try_str_reserve(dst, len)) return false;
    dst.assign(src, len);
    return true;
}
static bool try_assign_str(std::string &dst, const std::string &src)
{
    return try_assign_str(dst, src.data(), src.size());
}
static bool try_split(const std::string &s, std::vector<std::string> &out)
{
    out.clear();
    for (size_t a = 0; a < s.size();) {
        size_t b = std::min(s.find('|', a), s.size());
        std::string part;
        if (!try_assign_str(part, s.data() + a, b - a) || !tt::try_vec_grow(out, out.size() + 1u)) return false;
        out.push_back(std::move(part));
        a = b + 1;
    }
    return true;
}
static UINT32 size_of(UINT32 type)
{
    switch (type) {
    case T_VECTOR2: return 8;
    case T_VECTOR3: return 12;
    case T_VECTOR4: case T_CLSID: return 16;
    case T_MATRIX_3X2: return 24;
    case T_MATRIX_4X3: return 48;
    case T_MATRIX_4X4: return 64;
    case T_MATRIX_5X4: return 80;
    case T_BLOB: return 0;
    case T_IUNKNOWN: case T_COLOR_CONTEXT: return sizeof(void *);
    default: return 4;   /* numbers; an ARRAY's value is its length */
    }
}
static bool is_iface_prop(UINT32 type) { return type == T_IUNKNOWN || type == T_COLOR_CONTEXT; }
static bool is_number(UINT32 type) { return type == T_UINT32 || type == T_BOOL || type == T_ENUM; }
static bool try_make_entry(Entry &e, UINT32 index, const char *name, UINT32 type, UINT32 value = 0)
{
    e = Entry{};
    e.index = index; e.type = type; e.size = size_of(type); e.u[0] = value;
    return try_assign_str(e.name, name, strlen(name));
}
static bool try_make_string_entry(Entry &e, UINT32 index, const char *name, const char *value, size_t vlen)
{
    return try_make_entry(e, index, name, T_STRING) && try_assign_str(e.str, value, vlen);
}
static bool try_make_string_entry(Entry &e, UINT32 index, const char *name, const char *value)
{
    return try_make_string_entry(e, index, name, value, strlen(value));
}
static bool try_make_string_entry(Entry &e, UINT32 index, const char *name, const std::string &value)
{
    return try_make_string_entry(e, index, name, value.data(), value.size());
}
/* def: which of the three values the table has: the default, the smallest, the largest */
static bool try_set_value(Entry &e, const Prop &p, int which)
{
    if (p.type == T_BLOB) {
        if (!strcmp(p.name, "KernelMatrix")) {
            static const float id3[9] = { 0, 0, 0, 0, 1, 0, 0, 0, 0 };
            if (!try_assign_str(e.str, (const char *)id3, sizeof id3)) return false;
            e.size = sizeof id3;
        } else {
            static const float ramp2[2] = { 0.0f, 1.0f };
            if (!try_assign_str(e.str, (const char *)ramp2, sizeof ramp2)) return false;
            e.size = sizeof ramp2;
        }
        return true;
    }
    for (int i = 0; i < 4; i++) {
        float v = which == 1 ? p.lo : which == 2 ? p.hi : p.def[i];
        if (is_number(p.type)) { if (!i) e.u[0] = (UINT32)v; }
        else if (p.type == T_INT32) { if (!i) { int32_t iv = (int32_t)v; memcpy(e.b, &iv, 4); } }
        else if (!is_iface_prop(p.type)) e.f[i] = v;
    }
    if (p.type == T_MATRIX_3X2 || p.type == T_MATRIX_4X4 || p.type == T_MATRIX_5X4) {
        int cols = p.type == T_MATRIX_3X2 ? 2 : 4;
        memset(e.b, 0, sizeof e.b);
        for (int i = 0; i < cols; i++) e.f[i * cols + i] = 1;
    }
    return true;
}
static bool try_build_input_names(const std::vector<std::string> &names, UINT32 n, std::string &out, size_t extra_probe = 0)
{
    size_t len = 0;
    if (n > 1) len = (size_t)n - 1;   /* '|' separators */
    UINT32 named = (UINT32)std::min<size_t>(n, names.size());
    for (UINT32 i = 0; i < named; i++) {
        if (!tt::checked_add(len, names[i].size(), &len)) return false;
    }
    if (n > named) {
        size_t rem = (size_t)(n - named), src_bytes = 0;
        if (!tt::checked_mul(rem, (size_t)6 /* "Source" */, &src_bytes) || !tt::checked_add(len, src_bytes, &len)) return false;
        uint64_t lo = 0, hi = 10;
        for (size_t digs = 1; lo < (uint64_t)n; digs++) {
            if (hi > (uint64_t)named) {
                uint64_t a = lo > (uint64_t)named ? lo : (uint64_t)named;
                uint64_t b = hi < (uint64_t)n ? hi : (uint64_t)n;
                if (b > a) {
                    size_t dbytes = 0;
                    if (b - a > SIZE_MAX || !tt::checked_mul((size_t)(b - a), digs, &dbytes) || !tt::checked_add(len, dbytes, &len))
                        return false;
                }
            }
            if (hi > (uint64_t)UINT32_MAX) break;
            lo = hi;
            hi *= 10;
        }
    }
    size_t need = 0, probe_sz = 0;
    if (len > out.max_size() || !tt::checked_add(len, (size_t)64, &need) || !tt::checked_add(need, extra_probe, &probe_sz)) return false;
    if (!tt::can_alloc_hw(probe_sz)) return false;
    if (!tt::try_alloc_probe(probe_sz)) return false;
    std::string tmp;
    tmp.reserve(len);
    for (UINT32 i = 0; i < n; i++) {
        if (i) tmp.push_back('|');
        if (i < names.size()) {
            tmp += names[i];
        } else {
            char buf[24];
            int k = snprintf(buf, sizeof buf, "Source%u", i);
            if (k > 0) tmp.append(buf, (size_t)k);
        }
    }
    out.swap(tmp);
    return true;
}
static bool try_input_names(const EffectDesc &d, UINT32 n, std::string &out)
{
    std::vector<std::string> parts;
    return try_split(d.input_names, parts) && try_build_input_names(parts, n, out);
}
/* the properties of a new effect, at their defaults */
static bool try_effect_entries(const EffectDesc &d, std::vector<Entry> &out)
{
    std::vector<Entry> v;
    if (!tt::try_vec_grow(v, (size_t)d.count + 10u)) return false;
    Entry e;
    for (UINT32 i = 0; i < d.count; i++) {
        const Prop &p = d.props[i];
        if (!try_make_entry(e, i, p.name, p.type) || !try_set_value(e, p, 0)) return false;
        e.prop = &p;
        e.ro = false;
        v.push_back(std::move(e));
    }
    if (!try_make_entry(e, P_CLSID, "CLSID", T_CLSID)) return false;
    e.id = d.clsid;
    v.push_back(std::move(e));
    if (!try_make_string_entry(e, P_DISPLAYNAME, "DisplayName", d.name)) return false;
    v.push_back(std::move(e));
    if (!try_make_string_entry(e, P_AUTHOR, "Author", "Microsoft Corporation")) return false;
    v.push_back(std::move(e));
    if (!try_make_string_entry(e, P_CATEGORY, "Category", d.category)) return false;
    v.push_back(std::move(e));
    if (!try_make_string_entry(e, P_DESCRIPTION, "Description", d.description)) return false;
    v.push_back(std::move(e));
    if (!try_make_entry(e, P_INPUTS, "Inputs", T_ARRAY, d.inputs) || !try_input_names(d, d.inputs, e.list)) return false;
    v.push_back(std::move(e));
    if (!try_make_entry(e, P_CACHED, "Cached", T_BOOL)) return false;
    e.ro = false;
    v.push_back(std::move(e));
    if (!try_make_entry(e, P_PRECISION, "Precision", T_ENUM)) return false;
    e.ro = false;
    v.push_back(std::move(e));
    if (!try_make_entry(e, P_MIN_INPUTS, "MinInputs", T_UINT32, d.min)) return false;
    v.push_back(std::move(e));
    if (!try_make_entry(e, P_MAX_INPUTS, "MaxInputs", T_UINT32, d.max)) return false;
    v.push_back(std::move(e));
    out.swap(v);
    return true;
}

/* ---- ID2D1Properties ---- */
template <class I> Entry *PropsT<I>::find(UINT32 i)
{
    /* the object's own properties are at their index, the fixed ones behind them */
    const size_t n = entries.size();
    Entry *d = entries.data();
    if (i < own && i < n) return d + i;
    for (size_t k = own; k < n; k++) if (d[k].index == i) return d + k;
    return nullptr;
}
static HRESULT put_string(const std::string &s, WCHAR *out, size_t n)
{
    std::u16string u16;
    if (!tt_utf8_to_u16(s, u16)) return E_OUTOFMEMORY;
    if (!out || n <= u16.size()) return D2DERR_INSUFFICIENT_BUFFER;
    if (!tt_probe_poke_copy(out, u16.c_str(), (u16.size() + 1) * sizeof(WCHAR))) return E_INVALIDARG;
    return S_OK;
}
template <class I> HRESULT PropsT<I>::GetPropertyName(UINT32 i, WCHAR *name, UINT32 n)
{
    Entry *e = find(i);
    return e ? put_string(e->name, name, n) : D2DERR_INVALID_PROPERTY;
}
template <class I> UINT32 PropsT<I>::GetPropertyNameLength(UINT32 i)
{
    Entry *e = find(i);
    return e ? (UINT32)tt_utf8_to_u16(e->name).size() : 0;
}
template <class I> UINT32 PropsT<I>::GetType(UINT32 i) { Entry *e = find(i); return e ? e->type : (UINT32)T_UNKNOWN; }
template <class I> UINT32 PropsT<I>::GetPropertyIndex(const WCHAR *name)
{
    std::u16string tmp;
    if (name && tt_read_guest_wstr(name, tmp, SIZE_MAX)) {
        std::string u8 = tt_u16_to_utf8(tmp);
        for (const Entry &e : entries)
            if (e.name == u8) return e.index;
    }
    return 0xffffffff;   /* D2D1_INVALID_PROPERTY_INDEX */
}
template <class I> HRESULT PropsT<I>::SetValue(UINT32 i, UINT32, const BYTE *, UINT32) { return find(i) ? E_INVALIDARG : D2DERR_INVALID_PROPERTY; }
static WINAPI __attribute__((noinline)) UINT32 str_value_size_ms(const std::string *s)
{
    return (UINT32)(tt_utf8_to_u16(*s).size() + 1) * 2;
}
template <class I> UINT32 TT_NOSP PropsT<I>::GetValueSize(UINT32 i)
{
    Entry *e = find(i);
    if (!e) return 0;
    if (e->type == T_STRING) return str_value_size_ms(&e->str);
    if (e->type == T_BLOB) return (UINT32)e->str.size();
    return e->size;
}
template <class I> HRESULT PropsT<I>::GetValue(UINT32 i, UINT32 type, BYTE *v, UINT32 n)
{
    Entry *e = find(i);
    if (!e) return D2DERR_INVALID_PROPERTY;
    if (!v || (n && !tt_mem_writable(v, n))) return E_INVALIDARG;
    if (e->type == T_STRING && (type == T_STRING || type == T_UNKNOWN)) return put_string(e->str, (WCHAR *)v, n / 2);
    if (e->type == T_BLOB && (type == T_BLOB || type == T_UNKNOWN)) {
        if (n != e->str.size()) { if (n) (void)tt_poke_zero(v, n); return E_INVALIDARG; }
        if (n && !tt_probe_poke_copy(v, e->str.data(), n)) return E_INVALIDARG;
        return S_OK;
    }
    if ((type != T_UNKNOWN && type != e->type) || n != e->size) { if (n) (void)tt_poke_zero(v, n); return E_INVALIDARG; }
    if (is_iface_prop(e->type) && e->color) {
        BYTE val[sizeof(e->b)];
        if (n) memcpy(val, e->b, n);
        bool is_wic = (e->name == "WicBitmapSource");
        tt::IUnknown *added = nullptr;
        if (is_wic) {
            auto *hbox = new (std::nothrow) std::shared_ptr<WicSrcHold>();
            if (!hbox) return E_OUTOFMEMORY;
            {
                tt::SysvScopedLock l(g_bmpsrc_lock);
                auto it = g_bmpsrc_map.find(static_cast<const void *>(this));
                if (it != g_bmpsrc_map.end()) *hbox = it->second.wic;
            }
            /* Drop FLock strictly before constructing UnwindUndo and relock after its dtor. */
            FUnlock unl(t_flock_factory.get(), /*defer_drain=*/true);
            tt::UnwindUndo hu(hbox, [](void *p) {
                if (!p || tt_unwind_ending) return;
                auto *b = static_cast<std::shared_ptr<WicSrcHold> *>(p);
                std::shared_ptr<WicSrcHold> hold = std::move(*b);
                delete b;
                if (hold) { FUnlock u(t_flock_factory.get()); hold.reset(); }
            });
            unl.drain();
            if (*hbox && (*hbox)->src) {
                tt::IUnknown *src = (*hbox)->src;
                if (tt_probe_com_iface(src, 3, true)) { tt::AppCall ac; src->AddRef(); added = src; }
            }
            hu.end();
            {
                std::shared_ptr<WicSrcHold> hold = std::move(*hbox);
                delete hbox;
                if (hold && !tt_unwind_ending) hold.reset();
            }
        } else {
            added = reinterpret_cast<tt::IUnknown *>(e->color);
            added->AddRef();
        }
        if (n && !tt_probe_poke_copy(v, val, n)) {
            if (added) {
                if (is_wic) { FUnlock unl(t_flock_factory.get()); tt_com_release_safe_ms(added); }
                else added->Release();
            }
            return E_INVALIDARG;
        }
        return S_OK;
    }
    if (n && !tt_probe_poke_copy(v, e->b, n)) return E_INVALIDARG;
    return S_OK;
}

/* read-only properties of their own: sub-properties, and what GetEffectProperties returns */
struct Bag final : tt::Com<Bag, PropsT<ID2D1Properties>> {
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_ID2D1Properties }); }
};
/* the sub-properties of an effect's property */
static bool describe(Bag *b, const Entry &e)
{
    const Prop &p = *e.prop;
    if (!tt::try_vec_grow(b->entries, b->entries.size() + 6u)) return false;
    Entry en;
    if (!try_make_string_entry(en, SP_DISPLAYNAME, "DisplayName", p.name)) return false;
    b->entries.push_back(std::move(en));
    if (!try_make_entry(en, SP_ISREADONLY, "IsReadOnly", T_BOOL, e.ro)) return false;
    b->entries.push_back(std::move(en));
    auto value = [&](UINT32 index, const char *name, int which) -> bool {
        if (!try_make_entry(en, index, name, p.type) || !try_set_value(en, p, which)) return false;
        b->entries.push_back(std::move(en));
        return true;
    };
    if (p.hi > p.lo && (!value(SP_MIN, "Min", 1) || !value(SP_MAX, "Max", 2))) return false;
    if (!value(SP_DEFAULT, "Default", 0)) return false;
    if (p.fields) {
        std::vector<std::string> fields;
        if (!try_split(p.fields, fields)) return false;
        if (!try_make_entry(en, SP_FIELDS, "Fields", T_ARRAY, (UINT32)fields.size()) ||
            !try_assign_str(en.list, p.fields, strlen(p.fields)))
            return false;
        en.prop = &p;
        b->entries.push_back(std::move(en));
    }
    return true;
}
template <class I> HRESULT PropsT<I>::GetSubProperties(UINT32 i, ID2D1Properties **out)
{
    if (out && !tt::com_clear(out)) return E_POINTER;
    Entry *e = find(i);
    if (!e) return D2DERR_INVALID_PROPERTY;
    if (!e->prop && e->list.empty() && e->type != T_ARRAY) return D2DERR_NO_SUBPROPERTIES;
    if (!out) return S_OK;   /* documented: only asks whether there are any */
    auto *b = new (std::nothrow) Bag();
    if (!b) return E_OUTOFMEMORY;
    bool ok = true;
    if (e->type == T_ARRAY) {
        /* the inputs' names, or the fields of an enumeration, which have their value as a property */
        std::vector<std::string> items;
        ok = try_split(e->list, items) && tt::try_vec_grow(b->entries, items.size() + 1u);
        for (const std::string &s : items) {
            if (!ok) break;
            char idx_buf[16];
            snprintf(idx_buf, sizeof idx_buf, "%u", b->own);
            Entry en;
            if (!try_make_string_entry(en, b->own, idx_buf, s)) { ok = false; break; }
            en.prop = e->prop;
            b->entries.push_back(std::move(en));
            b->own++;
        }
        if (ok) {
            Entry en;
            ok = try_make_entry(en, SP_ISREADONLY, "IsReadOnly", T_BOOL, TRUE);
            if (ok) b->entries.push_back(std::move(en));
        }
    } else if (e->type == T_STRING) {   /* one field */
        Entry en;
        ok = tt::try_vec_grow(b->entries, 1u) && try_make_entry(en, 0, "Index", T_UINT32, e->prop->first + e->index);
        if (ok) { b->entries.push_back(std::move(en)); b->own = 1; }
    } else ok = describe(b, *e);
    if (!ok) { b->Release(); return E_OUTOFMEMORY; }
    return tt::com_publish_owned(out, static_cast<ID2D1Properties *>(b), b);
}

/* ---- the effect ---- */
Effect::Effect(Device *d, const EffectDesc &k) : dev(d), desc(k)
{
    output.e = this;
    if (tt::try_vec_grow(inputs, k.inputs)) {
        inputs.resize(k.inputs, nullptr);
        if (try_effect_entries(k, entries)) own = k.count;
    }
    dev->AddRef();
}
Effect::Effect(const Effect &o) : PropsT<ID2D1Effect>(o), dev(o.dev), desc(o.desc), inputs(o.inputs.size())
{
    output.e = this;
    if (ext_effect_kind(o) == 30) {
        Bitmap *bm = ext_bitmap_source_pin(o);
        if (bm) {
            bool inserted = false;
            BitmapSourceSlot old_slot;
            {
                tt::SysvScopedLock l(g_bmpsrc_lock);
                auto it = g_bmpsrc_map.find(static_cast<const void *>(this));
                if (it != g_bmpsrc_map.end()) {
                    old_slot = std::move(it->second);
                    it->second = { nullptr, bm };
                    inserted = true;
                } else if (tt::try_hash_insert_probe(g_bmpsrc_map)) {
                    g_bmpsrc_map.emplace(static_cast<const void *>(this), BitmapSourceSlot{ nullptr, bm });
                    inserted = true;
                }
            }
            if (old_slot.bmp) old_slot.bmp->Release();
            if (!inserted) bm->Release();
        }
        if (!entries.empty()) entries[0].color = nullptr;
    }
    for (Entry &e : entries)
        if (is_iface_prop(e.type) && e.color && e.name != "WicBitmapSource")
            reinterpret_cast<tt::IUnknown *>(e.color)->AddRef();
    dev->AddRef();
}
void Effect::publish()
{
    live_reg_obj(static_cast<ID2D1Effect *>(this), this, this, ObjKind::Effect);
    live_reg_obj(static_cast<ID2D1Image *>(&output), this, this, ObjKind::Effect);
}
void Effect::unpublish()
{
    live_unreg(static_cast<ID2D1Effect *>(this));
    live_unreg(static_cast<ID2D1Image *>(&output));
}
[[gnu::noinline, gnu::cold]] void Effect::destroy(void *p)
{
    auto *self = static_cast<Effect *>(p);
    if (!self || tt_unwind_ending) return;
    self->unpublish();
    tt::UnwindUndo retry(self, destroy, false, true);
    for (;;) {
        Bitmap *b = nullptr;
        std::shared_ptr<WicSrcHold> wic;
        {
            tt::SysvScopedLock l(g_bmpsrc_lock);
            auto it = g_bmpsrc_map.find(static_cast<const void *>(self));
            if (it == g_bmpsrc_map.end()) break;
            if (it->second.bmp) {
                b = it->second.bmp;
                it->second.bmp = nullptr;
            } else {
                wic = std::move(it->second.wic);
                g_bmpsrc_map.erase(it);
            }
        }
        if (b) { __atomic_signal_fence(__ATOMIC_SEQ_CST); b->Release(); continue; }
        if (wic) { __atomic_signal_fence(__ATOMIC_SEQ_CST); wic.reset(); }
        break;
    }
    for (Entry &e : self->entries) {
        if (is_iface_prop(e.type) && e.color && e.name != "WicBitmapSource") {
            auto *u = reinterpret_cast<tt::IUnknown *>(e.color);
            e.color = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            u->Release();
        }
    }
    for (ID2D1Image *&i : self->inputs) {
        if (ID2D1Image *u = i) {
            i = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            u->Release();
        }
    }
    if (Device *d = self->dev) {
        self->dev = nullptr;
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        d->Release();
    }
    retry.end();
    delete self;
}
Effect::~Effect()
{
    unpublish();
}
static tt::FiberVal<std::vector<Effect *> *> t_effect_dying;
static void effect_dying_unwind(void *p)
{
    auto *q = static_cast<std::vector<Effect *> *>(p);
    if (!q) return;
    if (t_effect_dying.get() == q) t_effect_dying.set(nullptr);
    if (!tt_unwind_ending) {
        tt::UnwindUndo again(q, effect_dying_unwind);
        t_effect_dying.set(q);
        while (!q->empty()) {
            Effect *e = q->back();
            q->pop_back();
            Effect::destroy(e);
        }
        t_effect_dying.set(nullptr);
        again.end();
    }
    delete q;
}
static WINAPI __attribute__((noinline, cold)) void effect_release_last_cold(Effect *self)
{
    self->unpublish();
    /* an effect holds its inputs: a long chain is freed here one by one, not one inside the other */
    if (auto *cur = t_effect_dying.get()) {
        if (tt::try_vec_grow(*cur, cur->size() + 1)) {
            cur->push_back(self);
            return;
        }
        Effect::destroy(self);
        return;
    }
    auto *q = new (std::nothrow) std::vector<Effect *>();
    if (!q || !tt::try_vec_grow(*q, 1)) {
        delete q;
        Effect::destroy(self);
        return;
    }
    q->push_back(self);
    tt::UnwindUndo dying_u(q, effect_dying_unwind);
    t_effect_dying.set(q);
    while (!q->empty()) {
        Effect *e = q->back();
        q->pop_back();
        Effect::destroy(e);
    }
    t_effect_dying.set(nullptr);
    dying_u.end();
    delete q;
}
ULONG TT_NOSP Effect::Release()
{
    if (__builtin_expect(t_qi_top.get() != nullptr, 0)) qi_note_release(&output);
    ULONG r = (ULONG)__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL);
    if (__builtin_expect(!r, 0)) { effect_release_last_cold(this); return 0; }
    return r;
}
HRESULT TT_NOSP Effect::QueryInterface(const GUID &iid, void **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    GUID g{};
    if (!tt_probe_read_guid(tt_refiid_ptr(iid), &g)) return E_POINTER;
    void *iface = nullptr;
    if (g == IID_IUnknown || g == IID_ID2D1Effect || g == IID_ID2D1Properties) iface = static_cast<ID2D1Effect *>(this);
    else if (g == IID_ID2D1Image || g == IID_ID2D1Resource_) iface = &output;
    else return E_NOINTERFACE;
    HRESULT hr = tt::com_publish(out, iface, this);
    if (SUCCEEDED(hr)) {
        if (QiScope *qs = t_qi_top.get(); g == IID_ID2D1Image && qs) { qs->token = &output; qs->net_refs = 1; }
    }
    return hr;
}
/* a value of the program: only numbers, fields that exist, and the documented range */
static bool value_ok(const Entry &e, const BYTE *v)
{
    if (e.index == P_PRECISION) { UINT32 u; memcpy(&u, v, 4); return u <= 5; }   /* D2D1_BUFFER_PRECISION */
    const Prop *p = e.prop;
    if (!p || p->type == T_BOOL || is_iface_prop(p->type) || p->type == T_BLOB) return true;
    if (p->type == T_INT32) {
        int32_t iv;
        memcpy(&iv, v, 4);
        return !(p->hi > p->lo) || ((float)iv >= p->lo && (float)iv <= p->hi);
    }
    if (is_number(p->type)) {
        UINT32 u;
        memcpy(&u, v, 4);
        if (p->fields) {
            size_t n = 0, len = strlen(p->fields);
            for (size_t a = 0; a < len; ) {
                const char *q = strchr(p->fields + a, '|');
                a = (q ? (size_t)(q - p->fields) : len) + 1;
                n++;
            }
            return u >= p->first && u - p->first < n;
        }
        return u >= p->lo && u <= p->hi;
    }
    for (UINT32 i = 0; i < e.size / 4; i++) {
        float f;
        memcpy(&f, v + i * 4, 4);
        if (f != f || (p->hi > p->lo && !(f >= p->lo && f <= p->hi))) return false;
    }
    return true;
}
struct AdoptPin {
    tt::IUnknown *u;
    tt::UnwindUndo undo;
    __attribute__((always_inline)) explicit AdoptPin(tt::IUnknown *x)
        : u(x), undo(x, [](void *p) { if (p) ((tt::IUnknown *)p)->Release(); })
    {}
    void detach() { undo.end(); u = nullptr; }
    __attribute__((always_inline)) ~AdoptPin() { undo.end(); if (u) u->Release(); }
    AdoptPin(const AdoptPin &) = delete;
    AdoptPin &operator=(const AdoptPin &) = delete;
};
static void safe_guest_release(void *p)
{
    if (p && tt_probe_com_iface(p, 3, true)) { tt::AppCall ac; ((tt::IUnknown *)p)->Release(); }
}
struct GuestPin {
    tt::IUnknown *u;
    tt::UnwindUndo undo;
    __attribute__((always_inline)) explicit GuestPin(tt::IUnknown *x)
        : u(x), undo(x, safe_guest_release)
    {}
    void detach() { undo.end(); u = nullptr; }
    void reset()
    {
        undo.end();
        tt::IUnknown *p = u;
        u = nullptr;
        if (p) safe_guest_release(p);
    }
    __attribute__((always_inline)) ~GuestPin() { reset(); }
    GuestPin(const GuestPin &) = delete;
    GuestPin &operator=(const GuestPin &) = delete;
};
static HRESULT qi_guest_local(tt::IUnknown *u, const GUID &iid, void **out)
{
    *out = nullptr;
    struct QiStage { GUID iid; void *out; };
    auto *st = (QiStage *)tt_heap_alloc(sizeof(QiStage), true);
    if (!st) return E_OUTOFMEMORY;
    st->iid = iid;
    st->out = nullptr;
    tt::UnwindUndo undo(st, tt_heap_free);
    HRESULT hr;
    { tt::AppCall ac; hr = u->QueryInterface(st->iid, &st->out); }
    void *res = st->out;
    undo.end();
    tt_heap_free(st);
    *out = res;
    return hr;
}
HRESULT Effect::SetValue(UINT32 i, UINT32 type, const BYTE *v, UINT32 n)
{
    if (!v) return E_INVALIDARG;
    tt::SelfPin<tt::IUnknown> self_pin(static_cast<ID2D1Effect *>(this));
    BYTE sbuf[64];
    tt::TryBuf vcopy;
    const BYTE *vdata = sbuf;
    if (n) {
        if (n <= sizeof(sbuf)) {
            if (!tt_peek_copy(sbuf, v, n)) return E_INVALIDARG;
        } else {
            if (!tt_mem_readable(v, n)) return E_INVALIDARG;
            if (!vcopy.resize(n)) return E_OUTOFMEMORY;
            if (!tt_peek_copy(vcopy.data(), v, n)) return E_INVALIDARG;
            vdata = reinterpret_cast<const BYTE *>(vcopy.data());
        }
    }
    tt::IUnknown *unk_in = nullptr;
    {
        FLock l(dev->factory);
        Entry *e = find(i);
        if (!e) return D2DERR_INVALID_PROPERTY;
        if (frozen) return D2DERR_WRONG_STATE;
        if (e->ro || (type != T_UNKNOWN && type != e->type)) return E_INVALIDARG;
        if (e->type == T_BLOB) {
            if (!tt::try_str_reserve(e->str, n)) return E_OUTOFMEMORY;
            e->str.assign(reinterpret_cast<const char *>(vdata), n);
            e->size = n;
            if (i != P_CACHED) { dirty_all = true; dirty.clear(); }
            return S_OK;
        }
        if (n != e->size || !value_ok(*e, vdata)) return E_INVALIDARG;
        if (is_iface_prop(e->type)) {
            memcpy(&unk_in, vdata, sizeof unk_in);
        } else {
            memcpy(e->b, vdata, n);
            if (i != P_CACHED) { dirty_all = true; dirty.clear(); }
            return S_OK;
        }
    }
    int ext_k = ext_effect_kind(*this);
    tt::IUnknown *new_unk = nullptr;
    std::shared_ptr<WicSrcHold> new_wic;
    Bitmap *new_bmp = nullptr;
    if (unk_in) {
        if (ext_k == 43 /* LookupTable3D */) {
            if (!lut3d_check_and_addref(unk_in, dev->factory, &new_unk)) return E_INVALIDARG;
        } else if (ext_k == 30 /* BitmapSource */) {
            if (!tt_probe_com_iface(unk_in, 3, true)) return E_INVALIDARG;
            void *qout = nullptr;
            HRESULT qhr = qi_guest_local(unk_in, IID_IWICBitmapSource_, &qout);
            if (FAILED(qhr) || !qout || !tt_probe_com_iface(qout, 8, true)) {
                if (qout) safe_guest_release(qout);
                return E_INVALIDARG;
            }
            auto *holder = new (std::nothrow) WicSrcHold(reinterpret_cast<tt::IUnknown *>(qout));
            if (!holder) { safe_guest_release(qout); return E_OUTOFMEMORY; }
            new_wic.reset(holder);
            (void)bitmap_from_wic(dev, reinterpret_cast<IWICBitmapSource_ *>(qout), nullptr, 96.f, 96.f, 0, &new_bmp);
        } else {
            auto cpin = live_pin<ColorContext>(unk_in, ObjKind::ColorContext);
            if (!cpin) return E_INVALIDARG;
            if (cpin->factory != dev->factory) return D2DERR_WRONG_FACTORY;
            new_unk = cpin.detach();
        }
    }
    tt::IUnknown *old_unk = nullptr;
    BitmapSourceSlot old_slot;
    HRESULT hr = S_OK;
    {
        FLock l(dev->factory);
        Entry *e = find(i);
        if (!e) hr = D2DERR_INVALID_PROPERTY;
        else if (frozen) hr = D2DERR_WRONG_STATE;
        else if (ext_k == 30 && e->name == "WicBitmapSource") {
            tt::IUnknown *new_wic_src = new_wic ? new_wic->src : nullptr;
            bool oom = false;
            {
                tt::SysvScopedLock bl(g_bmpsrc_lock);
                auto it = g_bmpsrc_map.find(static_cast<const void *>(this));
                if (it != g_bmpsrc_map.end()) {
                    old_slot = std::move(it->second);
                    if (!new_wic && !new_bmp) g_bmpsrc_map.erase(it);
                    else it->second = { std::move(new_wic), new_bmp };
                } else if (new_wic || new_bmp) {
                    if (!tt::try_hash_insert_probe(g_bmpsrc_map)) {
                        oom = true;
                    } else {
                        g_bmpsrc_map.emplace(static_cast<const void *>(this), BitmapSourceSlot{ std::move(new_wic), new_bmp });
                    }
                }
            }
            if (oom) {
                hr = E_OUTOFMEMORY;
            } else {
                e->color = reinterpret_cast<ColorContext *>(new_wic_src);
                new_bmp = nullptr;
                if (i != P_CACHED) { dirty_all = true; dirty.clear(); }
            }
        } else {
            old_unk = reinterpret_cast<tt::IUnknown *>(e->color);
            e->color = reinterpret_cast<ColorContext *>(new_unk);
            new_unk = nullptr;
            if (i != P_CACHED) { dirty_all = true; dirty.clear(); }
        }
    }
    if (new_bmp) new_bmp->Release();
    if (old_slot.bmp) old_slot.bmp->Release();
    new_wic.reset();
    old_slot.wic.reset();
    if (new_unk) new_unk->Release();
    if (old_unk) old_unk->Release();
    return hr;
}
static WINAPI __attribute__((noinline)) void effect_release_old_ms(tt::IUnknown *self_ref, ID2D1Image *old)
{
    tt::UnwindUndo self_u(self_ref, [](void *p) { if (p && !tt_unwind_ending) static_cast<tt::IUnknown *>(p)->Release(); });
    old->Release();
    self_u.end();
    self_ref->Release();
}
void Effect::SetInput(UINT32 i, ID2D1Image *img, BOOL invalidate)
{
    /* Validate/unwrap and AddRef off FLock so delegating COM wrappers never deadlock or fail on t_flock_factory. */
    ID2D1Image *next = img ? image_retain_or_qi_pinned(static_cast<ID2D1Effect *>(this), img) : nullptr;
    if (img && !next) return;
    ID2D1Image *old = nullptr;
    {
        FLock l(dev->factory);
        if (frozen || i >= inputs.size()) {
            old = next;
        } else {
            old = inputs[i];
            inputs[i] = next;
            if (invalidate) { dirty_all = true; dirty.clear(); }
        }
        if (old) __atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL);
    }
    if (old) effect_release_old_ms(static_cast<ID2D1Effect *>(this), old);
}
static void release_image_vec_unwind(void *p)
{
    auto *v = static_cast<std::vector<ID2D1Image *> *>(p);
    if (!v) return;
    if (!tt_unwind_ending) {
        tt::UnwindUndo again(v, release_image_vec_unwind);
        while (!v->empty()) {
            ID2D1Image *img = v->back();
            v->pop_back();
            if (img) img->Release();
        }
        again.end();
    }
    delete v;
}
HRESULT Effect::SetInputCount(UINT32 n)
{
    if (n < desc.min || n > desc.max) return E_INVALIDARG;
    size_t need_in = 0;
    if (!tt::checked_mul((size_t)n, sizeof(ID2D1Image *), &need_in)) return E_OUTOFMEMORY;
    tt::SelfPin<tt::IUnknown> self_pin(static_cast<ID2D1Effect *>(this));
    std::vector<ID2D1Image *> *gone = nullptr;
    {
        std::string in_list;
        std::vector<std::string> base_names;
        if (!try_split(desc.input_names, base_names) || !try_build_input_names(base_names, n, in_list, need_in)) return E_OUTOFMEMORY;
        FLock l(dev->factory);
        if (frozen) return D2DERR_WRONG_STATE;
        if (n > inputs.capacity()) {
            if (!tt::try_alloc_probe(need_in)) return E_OUTOFMEMORY;
            inputs.reserve(n);
        }
        if (n < inputs.size()) {
            size_t drop = 0;
            for (size_t i = n; i < inputs.size(); i++) if (inputs[i]) drop++;
            if (drop) {
                gone = new (std::nothrow) std::vector<ID2D1Image *>();
                if (!gone || !tt::try_vec_grow(*gone, drop)) {
                    delete gone;
                    return E_OUTOFMEMORY;
                }
                for (size_t i = n; i < inputs.size(); i++) if (inputs[i]) gone->push_back(inputs[i]);
            }
        }
        if (n != inputs.size()) { dirty_all = true; dirty.clear(); }
        inputs.resize(n);
        Entry *e = find(P_INPUTS);
        e->u[0] = n;
        e->list = std::move(in_list);
    }
    if (gone) {
        tt::UnwindUndo gone_u(gone, release_image_vec_unwind);
        while (!gone->empty()) {
            ID2D1Image *img = gone->back();
            gone->pop_back();
            img->Release();
        }
        gone_u.end();
        delete gone;
    }
    return S_OK;
}
void Effect::GetInput(UINT32 i, ID2D1Image **img)
{
    if (!tt::com_clear(img)) return;
    ID2D1Image *res = nullptr;
    {
        FLock l(dev->factory);
        res = i < inputs.size() ? inputs[i] : nullptr;
        if (res) res->AddRef();
    }
    if (res) (void)tt::com_publish_owned(img, res);
}
/* ---- custom effects (ID2D1Factory1::RegisterEffectFromString / ID2D1EffectImpl) ---- */
TT_GUID(IID_ID2D1EffectImpl_,      0xa248fd3f, 0x3e6c, 0x4e63, 0x9f, 0x03, 0x7f, 0x68, 0xec, 0xc9, 0x1d, 0xb9);
TT_GUID(IID_ID2D1EffectContext_,   0x3d9f916b, 0x27dc, 0x4ad7, 0xb4, 0xf1, 0x64, 0x94, 0x53, 0x40, 0xf5, 0x63);
TT_GUID(IID_ID2D1TransformGraph_,  0x13d29038, 0xc3e6, 0x4034, 0x90, 0x81, 0x13, 0xb5, 0x3a, 0x41, 0x79, 0x92);
TT_GUID(IID_ID2D1TransformNode_,   0xb2efe1e7, 0x729f, 0x4102, 0x94, 0x9f, 0x50, 0x5f, 0xa2, 0x1b, 0xf6, 0x66);
TT_GUID(IID_ID2D1ConcreteTransform_, 0x1a799d8a, 0x69f7, 0x4e4c, 0x9f, 0xed, 0x43, 0x7c, 0xcc, 0x66, 0x84, 0xcc);
TT_GUID(IID_ID2D1BlendTransform_,  0x63ac0b32, 0xba44, 0x450f, 0x88, 0x06, 0x7f, 0x4c, 0xa1, 0xff, 0x2f, 0x1b);
TT_GUID(IID_ID2D1BorderTransform_, 0x4998735c, 0x3a19, 0x473c, 0x97, 0x81, 0x65, 0x68, 0x47, 0xe3, 0xa3, 0x47);
TT_GUID(IID_ID2D1OffsetTransform_, 0x3fe6adea, 0x7643, 0x4f53, 0xbd, 0x14, 0xa0, 0xce, 0x63, 0xf2, 0x40, 0x42);
TT_GUID(IID_ID2D1BoundsAdjustmentTransform_, 0x90f732e2, 0x5092, 0x4606, 0xa8, 0x19, 0x86, 0x51, 0x97, 0x0b, 0xac, 0xcd);
TT_GUID(IID_ID2D1VertexBuffer_,    0x9b8b1336, 0x00a5, 0x4668, 0x92, 0xb7, 0xce, 0xd5, 0xd8, 0xbf, 0x9b, 0x7b);
TT_GUID(IID_ID2D1ResourceTexture,  0x688d15c3, 0x02b0, 0x438d, 0xb1, 0x3a, 0xd1, 0xb4, 0x4c, 0x32, 0xc3, 0x9a);
TT_GUID(IID_ID2D1RenderInfo,       0x519ae1bd, 0xd19a, 0x420d, 0xb8, 0x49, 0x36, 0x4f, 0x59, 0x47, 0x76, 0xb7);
TT_GUID(IID_ID2D1DrawInfo,         0x693ce632, 0x7f2f, 0x45de, 0x93, 0xfe, 0x18, 0xd8, 0x8b, 0x37, 0xaa, 0x21);
TT_GUID(IID_ID2D1ComputeInfo,      0x5598b14b, 0x9fd7, 0x48b7, 0x9b, 0xdb, 0x8f, 0x09, 0x64, 0xeb, 0x38, 0xbc);
TT_GUID(IID_ID2D1Transform,        0xef1a287d, 0x342a, 0x4f76, 0x8f, 0xdb, 0xda, 0x0d, 0x6e, 0xa9, 0xf9, 0x2b);
TT_GUID(IID_ID2D1DrawTransform,    0x36bfdcb6, 0x9739, 0x435d, 0xa3, 0x0d, 0xa6, 0x53, 0xbe, 0xff, 0x6a, 0x6f);
TT_GUID(IID_ID2D1ComputeTransform, 0x0d85573c, 0x01e3, 0x4f7d, 0xbf, 0xd9, 0x0d, 0x60, 0x60, 0x8b, 0xf3, 0xc3);
TT_GUID(IID_ID2D1SourceTransform,  0xdb1800dd, 0x0c34, 0x4cf9, 0xbe, 0x90, 0x31, 0xcc, 0x0a, 0x56, 0x53, 0xe1);
TT_GUID(IID_ID2D1AnalysisTransform, 0x0359dc30, 0x95e6, 0x4568, 0x90, 0x55, 0x27, 0x72, 0x0d, 0x13, 0x0e, 0x93);
/* CustomEffect pinned via d2d::live_pin(..., ObjKind::CustomEffect) */

typedef HRESULT (WINAPI *effect_factory_fn)(tt::IUnknown **effect_impl);
typedef HRESULT (WINAPI *prop_set_fn)(tt::IUnknown *effect, const BYTE *data, UINT32 size);
typedef HRESULT (WINAPI *prop_get_fn)(const tt::IUnknown *effect, BYTE *data, UINT32 size, UINT32 *actual);
struct PropertyBinding_ {
    const WCHAR *propertyName;
    prop_set_fn setFunction;
    prop_get_fn getFunction;
};
struct D2D1_POINT_2L_ { int32_t x, y; };
struct D2D1_RECT_L_ { int32_t left, top, right, bottom; };
struct D2D1_INPUT_DESCRIPTION_ { UINT32 filter; UINT32 levelOfDetailCount; };
struct D2D1_VERTEX_RANGE_ { UINT32 startVertex; UINT32 vertexCount; };
struct D2D1_RESOURCE_TEXTURE_PROPERTIES_ {
    const UINT32 *extents;
    UINT32 dimensions;
    UINT32 bufferPrecision;
    UINT32 channelDepth;
    UINT32 filter;
    const UINT32 *extendModes;
};
struct D2D1_BLEND_DESC_ {
    UINT32 src, dst, op, src_a, dst_a, op_a;
    float factor[4];
};
struct ID2D1ResourceTexture : tt::IUnknown {
    virtual HRESULT WINAPI Update(const UINT32 *min_extents, const UINT32 *max_extents, const UINT32 *strides,
                                  UINT32 dimensions, const BYTE *data, UINT32 data_count) = 0;
};
struct ID2D1RenderInfo : tt::IUnknown {
    virtual HRESULT WINAPI SetInputDescription(UINT32 index, D2D1_INPUT_DESCRIPTION_ description) = 0;
    virtual HRESULT WINAPI SetOutputBuffer(UINT32 precision, UINT32 depth) = 0;
    virtual void WINAPI SetCached(BOOL is_cached) = 0;
    virtual void WINAPI SetInstructionCountHint(UINT32 count) = 0;
};
struct ID2D1VertexBuffer_ : tt::IUnknown {
    virtual HRESULT WINAPI Map(BYTE **data, UINT32 size) = 0;
    virtual HRESULT WINAPI Unmap() = 0;
};
struct ID2D1DrawInfo : ID2D1RenderInfo {
    virtual HRESULT WINAPI SetPixelShaderConstantBuffer(const BYTE *buffer, UINT32 size) = 0;
    virtual HRESULT WINAPI SetResourceTexture(UINT32 index, ID2D1ResourceTexture *texture) = 0;
    virtual HRESULT WINAPI SetVertexShaderConstantBuffer(const BYTE *buffer, UINT32 size) = 0;
    virtual HRESULT WINAPI SetPixelShader(const GUID &id, UINT32 options) = 0;
    virtual HRESULT WINAPI SetVertexProcessing(ID2D1VertexBuffer_ *buffer, UINT32 options, const D2D1_BLEND_DESC_ *desc,
                                               const D2D1_VERTEX_RANGE_ *range, const GUID *shader) = 0;
};
struct ID2D1ComputeInfo : ID2D1RenderInfo {
    virtual HRESULT WINAPI SetComputeShaderConstantBuffer(const BYTE *buffer, UINT32 size) = 0;
    virtual HRESULT WINAPI SetComputeShader(const GUID &id) = 0;
    virtual HRESULT WINAPI SetResourceTexture(UINT32 index, ID2D1ResourceTexture *texture) = 0;
};
struct ID2D1TransformNode_ : tt::IUnknown {
    virtual UINT32 WINAPI GetInputCount() = 0;
};
struct ID2D1Transform : ID2D1TransformNode_ {
    virtual HRESULT WINAPI MapOutputRectToInputRects(const D2D1_RECT_L_ *output_rect, D2D1_RECT_L_ *input_rects, UINT32 input_rects_count) = 0;
    virtual HRESULT WINAPI MapInputRectsToOutputRect(const D2D1_RECT_L_ *input_rects, const D2D1_RECT_L_ *input_opaque_rects,
                                                     UINT32 input_rect_count, D2D1_RECT_L_ *output_rect, D2D1_RECT_L_ *output_opaque_rect) = 0;
    virtual HRESULT WINAPI MapInvalidRect(UINT32 index, D2D1_RECT_L_ input_rect, D2D1_RECT_L_ *output_rect) = 0;
};
struct ID2D1DrawTransform : ID2D1Transform {
    virtual HRESULT WINAPI SetDrawInfo(ID2D1DrawInfo *info) = 0;
};
struct ID2D1ComputeTransform : ID2D1Transform {
    virtual HRESULT WINAPI SetComputeInfo(ID2D1ComputeInfo *info) = 0;
    virtual HRESULT WINAPI CalculateThreadgroups(const D2D1_RECT_L_ *output_rect, UINT32 *dim_x, UINT32 *dim_y, UINT32 *dim_z) = 0;
};
struct ID2D1SourceTransform : ID2D1Transform {
    virtual HRESULT WINAPI SetRenderInfo(ID2D1RenderInfo *info) = 0;
    virtual HRESULT WINAPI Draw(ID2D1Bitmap1 *target, const D2D1_RECT_L_ *draw_rect, D2D1_POINT_2U target_origin) = 0;
};
struct ID2D1AnalysisTransform : tt::IUnknown {
    virtual HRESULT WINAPI ProcessAnalysisResults(const BYTE *data, UINT32 size) = 0;
};
struct ID2D1ConcreteTransform_ : ID2D1TransformNode_ {
    virtual HRESULT WINAPI SetOutputBuffer(UINT32 precision, UINT32 depth) = 0;
    virtual void WINAPI SetCached(BOOL cached) = 0;
};
struct ID2D1BlendTransform_ : ID2D1ConcreteTransform_ {
    virtual void WINAPI SetDescription(const D2D1_BLEND_DESC_ *desc) = 0;
    virtual void WINAPI GetDescription(D2D1_BLEND_DESC_ *desc) = 0;
};
struct ID2D1BorderTransform_ : ID2D1ConcreteTransform_ {
    virtual void WINAPI SetExtendModeX(UINT32 mode) = 0;
    virtual void WINAPI SetExtendModeY(UINT32 mode) = 0;
    virtual UINT32 WINAPI GetExtendModeX() = 0;
    virtual UINT32 WINAPI GetExtendModeY() = 0;
};
struct ID2D1OffsetTransform_ : ID2D1TransformNode_ {
    virtual void WINAPI SetOffset(D2D1_POINT_2L_ offset) = 0;
    virtual D2D1_POINT_2L_ *WINAPI GetOffset(D2D1_POINT_2L_ *ret) = 0;
};
struct ID2D1BoundsAdjustmentTransform_ : ID2D1TransformNode_ {
    virtual void WINAPI SetOutputBounds(const D2D1_RECT_L_ *bounds) = 0;
    virtual void WINAPI GetOutputBounds(D2D1_RECT_L_ *bounds) = 0;
};
struct D2D1_VERTEX_BUFFER_PROPS_ {
    UINT32 inputCount;
    UINT32 usage;
    const BYTE *data;
    UINT32 byteWidth;
};
struct ID2D1TransformGraph_ : tt::IUnknown {
    virtual UINT32 WINAPI GetInputCount() = 0;
    virtual HRESULT WINAPI SetSingleTransformNode(tt::IUnknown *node) = 0;
    virtual HRESULT WINAPI AddNode(tt::IUnknown *node) = 0;
    virtual HRESULT WINAPI RemoveNode(tt::IUnknown *node) = 0;
    virtual HRESULT WINAPI SetOutputNode(tt::IUnknown *node) = 0;
    virtual HRESULT WINAPI ConnectNode(tt::IUnknown *from_node, tt::IUnknown *to_node, UINT32 index) = 0;
    virtual HRESULT WINAPI ConnectToEffectInput(UINT32 input_index, tt::IUnknown *node, UINT32 node_index) = 0;
    virtual void WINAPI Clear() = 0;
    virtual HRESULT WINAPI SetPassthroughGraph(UINT32 index) = 0;
};
struct ID2D1EffectContext_ : tt::IUnknown {
    virtual void WINAPI GetDpi(float *dpi_x, float *dpi_y) = 0;
    virtual HRESULT WINAPI CreateEffect(const GUID &clsid, tt::IUnknown **effect) = 0;
    virtual HRESULT WINAPI GetMaximumSupportedFeatureLevel(const UINT32 *levels, UINT32 level_count, UINT32 *max_level) = 0;
    virtual HRESULT WINAPI CreateTransformNodeFromEffect(tt::IUnknown *effect, tt::IUnknown **node) = 0;
    virtual HRESULT WINAPI CreateBlendTransform(UINT32 num_inputs, const void *desc, tt::IUnknown **transform) = 0;
    virtual HRESULT WINAPI CreateBorderTransform(UINT32 mx, UINT32 my, tt::IUnknown **transform) = 0;
    virtual HRESULT WINAPI CreateOffsetTransform(D2D1_POINT_2L_ offset, tt::IUnknown **transform) = 0;
    virtual HRESULT WINAPI CreateBoundsAdjustmentTransform(const void *rc, tt::IUnknown **transform) = 0;
    virtual HRESULT WINAPI LoadPixelShader(const GUID &id, const BYTE *buf, UINT32 size) = 0;
    virtual HRESULT WINAPI LoadVertexShader(const GUID &id, const BYTE *buf, UINT32 size) = 0;
    virtual HRESULT WINAPI LoadComputeShader(const GUID &id, const BYTE *buf, UINT32 size) = 0;
    virtual BOOL WINAPI IsShaderLoaded(const GUID &id) = 0;
    virtual HRESULT WINAPI CreateResourceTexture(const GUID *id, const void *props, const BYTE *data, const UINT32 *strides, UINT32 size, tt::IUnknown **tex) = 0;
    virtual HRESULT WINAPI FindResourceTexture(const GUID *id, tt::IUnknown **tex) = 0;
    virtual HRESULT WINAPI CreateVertexBuffer(const void *props, const GUID *id, const void *custom_props, tt::IUnknown **buf) = 0;
    virtual HRESULT WINAPI FindVertexBuffer(const GUID *id, tt::IUnknown **buf) = 0;
    virtual HRESULT WINAPI CreateColorContext(UINT32 space, const BYTE *profile, UINT32 size, tt::IUnknown **cc) = 0;
    virtual HRESULT WINAPI CreateColorContextFromFilename(const WCHAR *filename, tt::IUnknown **cc) = 0;
    virtual HRESULT WINAPI CreateColorContextFromWicColorContext(tt::IUnknown *wic_cc, tt::IUnknown **cc) = 0;
    virtual HRESULT WINAPI CheckFeatureSupport(UINT32 feature, void *data, UINT32 size) = 0;
    virtual BOOL WINAPI IsBufferPrecisionSupported(UINT32 precision) = 0;
};
struct ID2D1EffectImpl_ : tt::IUnknown {
    virtual HRESULT WINAPI Initialize(ID2D1EffectContext_ *context, ID2D1TransformGraph_ *graph) = 0;
    virtual HRESULT WINAPI PrepareForRender(UINT32 change_type) = 0;
    virtual HRESULT WINAPI SetGraph(ID2D1TransformGraph_ *graph) = 0;
};

struct CustomSubProp {
    UINT32 index = 0, type = 0;
    std::string name, str;
    BYTE b[80] = {};
    UINT32 size = 0;
};
struct CustomProp {
    std::string name;
    UINT32 type = T_UNKNOWN, size = 0;
    BYTE init[80] = {};
    std::string str;
    prop_set_fn set_fn = nullptr;
    prop_get_fn get_fn = nullptr;
    bool has_binding = false;
    std::vector<CustomSubProp> subs;
};
struct CustomEffectDesc {
    GUID clsid{};
    std::string display_name, author, category, description;
    std::vector<std::string> input_names_vec;
    UINT32 min_inputs = 0, max_inputs = 0;
    std::vector<CustomProp> props;
    effect_factory_fn factory = nullptr;
    UINT32 reg_refs = 1;
};
struct CustomRegistry {
    std::vector<std::shared_ptr<CustomEffectDesc>> list;
};

static UINT32 prop_type_from_str(const std::string &t)
{
    if (t == "string") return T_STRING;
    if (t == "bool") return T_BOOL;
    if (t == "uint32") return T_UINT32;
    if (t == "int32") return T_INT32;
    if (t == "float") return T_FLOAT;
    if (t == "vector2") return T_VECTOR2;
    if (t == "vector3") return T_VECTOR3;
    if (t == "vector4") return T_VECTOR4;
    if (t == "blob") return T_BLOB;
    if (t == "iunknown") return T_IUNKNOWN;
    if (t == "enum") return T_ENUM;
    if (t == "array") return T_ARRAY;
    if (t == "clsid") return T_CLSID;
    if (t == "matrix3x2") return T_MATRIX_3X2;
    if (t == "matrix4x3") return T_MATRIX_4X3;
    if (t == "matrix4x4") return T_MATRIX_4X4;
    if (t == "matrix5x4") return T_MATRIX_5X4;
    if (t == "colorcontext") return T_COLOR_CONTEXT;
    return T_UNKNOWN;
}
static bool parse_prop_val(UINT32 type, const std::string &val, BYTE out[80], std::string &str_out)
{
    memset(out, 0, 80);
    if (type == T_STRING) return try_assign_str(str_out, val);
    if (val.empty()) return true;
    if (type == T_BOOL) {
        UINT32 b = (val == "true" || val == "1" || val == "TRUE") ? 1u : 0u;
        memcpy(out, &b, 4);
    } else if (type == T_INT32 || type == T_UINT32 || type == T_ENUM) {
        const char *p = val.c_str();
        while (*p == ' ' || *p == '\t') p++;
        bool neg = (*p == '-');
        unsigned long long v = strtoull(neg ? p + 1 : p, nullptr, 0);
        UINT32 u = neg ? (UINT32)(0u - (UINT32)v) : (UINT32)v;
        memcpy(out, &u, 4);
    } else if (type == T_FLOAT) {
        float f = strtof(val.c_str(), nullptr);
        memcpy(out, &f, 4);
    } else if (type == T_VECTOR2 || type == T_VECTOR3 || type == T_VECTOR4 ||
               type == T_MATRIX_3X2 || type == T_MATRIX_4X3 || type == T_MATRIX_4X4 || type == T_MATRIX_5X4) {
        UINT32 nfloats = size_of(type) / 4;
        const char *p = val.c_str();
        for (UINT32 k = 0; k < nfloats && *p; k++) {
            while (*p && (*p == ' ' || *p == '\t' || *p == '(' || *p == ',' || *p == '\r' || *p == '\n')) p++;
            if (!*p || *p == ')') break;
            char *end = nullptr;
            float f = strtof(p, &end);
            if (end == p) break;
            memcpy(out + k * 4, &f, 4);
            p = end;
        }
    }
    return true;
}
struct XmlTag {
    std::string name;
    std::vector<std::pair<std::string, std::string>> attrs;
    bool closing = false, self_closing = false;
    bool has(const char *k) const { for (const auto &a : attrs) if (a.first == k) return true; return false; }
    const std::string &get(const char *k, const std::string &def) const
    {
        for (const auto &a : attrs) if (a.first == k) return a.second;
        return def;
    }
};
static bool next_xml_tag(const std::string &s, size_t &pos, XmlTag &t, bool &oom)
{
    t.name.clear();
    t.attrs.clear();
    t.closing = false;
    t.self_closing = false;
    while (true) {
        size_t lt = s.find('<', pos);
        if (lt == std::string::npos) { pos = s.size(); return false; }
        if (s.compare(lt, 4, "<!--") == 0) {
            size_t ce = s.find("-->", lt + 4);
            if (ce == std::string::npos) { pos = s.size(); return false; }
            pos = ce + 3;
            continue;
        }
        size_t i = lt + 1;
        if (i < s.size() && s[i] == '/') { t.closing = true; i++; }
        while (i < s.size() && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r' || s[i] == '\n')) i++;
        size_t ns = i;
        while (i < s.size() && s[i] != ' ' && s[i] != '\t' && s[i] != '\r' && s[i] != '\n' && s[i] != '/' && s[i] != '>') i++;
        if (i == ns) { pos = s.size(); return false; }
        if (!try_assign_str(t.name, s.data() + ns, i - ns)) { oom = true; pos = s.size(); return false; }
        bool closed = false;
        while (i < s.size()) {
            while (i < s.size() && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r' || s[i] == '\n')) i++;
            if (i >= s.size()) break;
            if (s[i] == '>') { i++; closed = true; break; }
            if (s[i] == '/' && i + 1 < s.size() && s[i + 1] == '>') { t.self_closing = true; i += 2; closed = true; break; }
            size_t ks = i;
            while (i < s.size() && s[i] != '=' && s[i] != ' ' && s[i] != '\t' && s[i] != '>' && s[i] != '/') i++;
            size_t klen = i - ks;
            while (i < s.size() && (s[i] == ' ' || s[i] == '\t')) i++;
            size_t vs = 0, vlen = 0;
            if (i < s.size() && s[i] == '=') {
                i++;
                while (i < s.size() && (s[i] == ' ' || s[i] == '\t')) i++;
                if (i >= s.size() || (s[i] != '\'' && s[i] != '"')) { pos = s.size(); return false; }
                char q = s[i++];
                vs = i;
                while (i < s.size() && s[i] != q) i++;
                if (i >= s.size()) { pos = s.size(); return false; }
                vlen = i - vs;
                i++;
            }
            if (!klen) { pos = s.size(); return false; }
            std::string key, val;
            if (!try_assign_str(key, s.data() + ks, klen) ||
                (vlen && !try_assign_str(val, s.data() + vs, vlen)) ||
                !tt::try_vec_grow(t.attrs, t.attrs.size() + 1u)) {
                oom = true;
                pos = s.size();
                return false;
            }
            t.attrs.push_back({ std::move(key), std::move(val) });
        }
        pos = i;
        return closed;
    }
}
static HRESULT parse_effect_xml(const std::string &xml, CustomEffectDesc &d)
{
    size_t pos = 0;
    while (pos < xml.size() && (xml[pos] == ' ' || xml[pos] == '\t' || xml[pos] == '\r' || xml[pos] == '\n')) pos++;
    if (xml.compare(pos, 5, "<?xml") != 0) return (HRESULT)0x80070490; /* HRESULT_FROM_WIN32(ERROR_NOT_FOUND) */
    size_t pi_end = xml.find("?>", pos + 5);
    if (pi_end == std::string::npos) return E_INVALIDARG;
    pos = pi_end + 2;

    bool oom = false;
    XmlTag root;
    if (!next_xml_tag(xml, pos, root, oom)) return oom ? E_OUTOFMEMORY : E_INVALIDARG;
    if (root.closing || root.name != "Effect") return E_INVALIDARG;
    bool have_name = false, have_author = false, have_cat = false, have_desc = false, have_inputs = false;
    bool have_min = false, have_max = false;
    int depth = 1;
    bool in_inputs = false;
    int open_prop_idx = -1;
    const std::string empty;
    XmlTag t;
    while (depth > 0 && next_xml_tag(xml, pos, t, oom)) {
        if (t.closing) {
            if (depth == 2 && t.name == "Inputs") in_inputs = false;
            if (depth == 2 && t.name == "Property") open_prop_idx = -1;
            depth--;
            continue;
        }
        if (depth == 1) {
            if (t.name == "Inputs") {
                have_inputs = true;
                if (t.has("minimum")) { d.min_inputs = (UINT32)strtoul(t.get("minimum", empty).c_str(), nullptr, 0); have_min = true; }
                if (t.has("maximum")) { d.max_inputs = (UINT32)strtoul(t.get("maximum", empty).c_str(), nullptr, 0); have_max = true; }
                if (!t.self_closing) { in_inputs = true; depth++; }
            } else if (t.name == "Property") {
                if (!t.has("name") || !t.has("type")) return E_INVALIDARG;
                const std::string &pn = t.get("name", empty), &pt = t.get("type", empty), &pv = t.get("value", empty);
                UINT32 ty = prop_type_from_str(pt);
                if (ty == T_UNKNOWN) return E_INVALIDARG;
                if (pn == "DisplayName") { have_name = true; if (!try_assign_str(d.display_name, pv)) return E_OUTOFMEMORY; }
                else if (pn == "Author") { have_author = true; if (!try_assign_str(d.author, pv)) return E_OUTOFMEMORY; }
                else if (pn == "Category") { have_cat = true; if (!try_assign_str(d.category, pv)) return E_OUTOFMEMORY; }
                else if (pn == "Description") { have_desc = true; if (!try_assign_str(d.description, pv)) return E_OUTOFMEMORY; }
                else {
                    CustomProp cp;
                    if (!try_assign_str(cp.name, pn)) return E_OUTOFMEMORY;
                    cp.type = ty; cp.size = size_of(ty);
                    if (!parse_prop_val(ty, pv, cp.init, cp.str) || !tt::try_vec_grow(d.props, d.props.size() + 1u))
                        return E_OUTOFMEMORY;
                    d.props.push_back(std::move(cp));
                    if (!t.self_closing) open_prop_idx = (int)d.props.size() - 1;
                }
                if (!t.self_closing) depth++;
            } else if (!t.self_closing) {
                depth++;
            }
        } else if (depth == 2) {
            if (in_inputs && t.name == "Input") {
                std::string in_name;
                if (!try_assign_str(in_name, t.get("name", empty)) ||
                    !tt::try_vec_grow(d.input_names_vec, d.input_names_vec.size() + 1u))
                    return E_OUTOFMEMORY;
                d.input_names_vec.push_back(std::move(in_name));
            } else if (open_prop_idx >= 0 && t.name == "Property" && t.has("name") && t.has("type")) {
                const std::string &sn = t.get("name", empty), &st = t.get("type", empty), &sv = t.get("value", empty);
                UINT32 sty = prop_type_from_str(st);
                if (sty != T_UNKNOWN) {
                    CustomSubProp sp;
                    if (!try_assign_str(sp.name, sn)) return E_OUTOFMEMORY;
                    sp.type = sty; sp.size = size_of(sty);
                    if (sn == "DisplayName") sp.index = SP_DISPLAYNAME;
                    else if (sn == "IsReadOnly") sp.index = SP_ISREADONLY;
                    else if (sn == "Min") sp.index = SP_MIN;
                    else if (sn == "Max") sp.index = SP_MAX;
                    else if (sn == "Default") sp.index = SP_DEFAULT;
                    else if (sn == "Fields") sp.index = SP_FIELDS;
                    else sp.index = (UINT32)d.props[open_prop_idx].subs.size();
                    if (!parse_prop_val(sty, sv, sp.b, sp.str) ||
                        !tt::try_vec_grow(d.props[open_prop_idx].subs, d.props[open_prop_idx].subs.size() + 1u))
                        return E_OUTOFMEMORY;
                    d.props[open_prop_idx].subs.push_back(std::move(sp));
                }
            }
            if (!t.self_closing) depth++;
        } else if (!t.self_closing) {
            depth++;
        }
    }
    if (oom) return E_OUTOFMEMORY;
    if (depth != 0 || !have_name || !have_author || !have_cat || !have_desc || !have_inputs) return E_INVALIDARG;
    UINT32 nin = (UINT32)d.input_names_vec.size();
    if (!have_min) d.min_inputs = nin;
    if (!have_max) d.max_inputs = nin;
    if (d.min_inputs > d.max_inputs) return E_INVALIDARG;
    return S_OK;
}
static bool dxbc_is_stage(const BYTE *buf, UINT32 size, UINT16 expected_type)
{
    if (!buf || size < 32 || memcmp(buf, "DXBC", 4) != 0) return false;
    UINT32 nchunks = 0;
    memcpy(&nchunks, buf + 28, 4);
    if (nchunks > (size - 32u) / 4u) return false;
    for (UINT32 i = 0; i < nchunks; i++) {
        UINT32 off = 0;
        memcpy(&off, buf + 32 + i * 4, 4);
        if (off > size || size - off < 12) continue;
        if (memcmp(buf + off, "SHDR", 4) == 0 || memcmp(buf + off, "SHEX", 4) == 0) {
            UINT32 ver = 0;
            memcpy(&ver, buf + off + 8, 4);
            return (UINT16)(ver >> 16) == expected_type;
        }
    }
    return false;
}

class BlendTransformImpl final : public tt::Com<BlendTransformImpl, ID2D1BlendTransform_> {
public:
    UINT32 num_inputs_;
    D2D1_BLEND_DESC_ desc_;
    UINT32 precision_ = 0, depth_ = 0;
    BOOL cached_ = FALSE;
    BlendTransformImpl(UINT32 n, const D2D1_BLEND_DESC_ &d) : num_inputs_(n), desc_(d) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_ID2D1BlendTransform_, &IID_ID2D1ConcreteTransform_, &IID_ID2D1TransformNode_ });
    }
    UINT32 WINAPI GetInputCount() override { return num_inputs_; }
    HRESULT WINAPI SetOutputBuffer(UINT32 p, UINT32 d) override
    {
        if (p > 5u || (d != 0u && d != 1u && d != 4u)) return E_INVALIDARG;
        precision_ = p; depth_ = d; return S_OK;
    }
    void WINAPI SetCached(BOOL c) override { cached_ = c ? TRUE : FALSE; }
    void WINAPI TT_NOSP SetDescription(const D2D1_BLEND_DESC_ *d) override
    {
        D2D1_BLEND_DESC_ tmp;
        if (d && tt_peek_copy(&tmp, d, sizeof tmp)) desc_ = tmp;
    }
    void WINAPI GetDescription(D2D1_BLEND_DESC_ *d) override
    {
        if (d) tt_poke_copy(d, &desc_, sizeof desc_);
    }
};

class BorderTransformImpl final : public tt::Com<BorderTransformImpl, ID2D1BorderTransform_> {
public:
    UINT32 mx_, my_, precision_ = 0, depth_ = 0;
    BOOL cached_ = FALSE;
    BorderTransformImpl(UINT32 mx, UINT32 my) : mx_(mx), my_(my) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_ID2D1BorderTransform_, &IID_ID2D1ConcreteTransform_, &IID_ID2D1TransformNode_ });
    }
    UINT32 WINAPI GetInputCount() override { return 1; }
    HRESULT WINAPI SetOutputBuffer(UINT32 p, UINT32 d) override
    {
        if (p > 5u || (d != 0u && d != 1u && d != 4u)) return E_INVALIDARG;
        precision_ = p; depth_ = d; return S_OK;
    }
    void WINAPI SetCached(BOOL c) override { cached_ = c ? TRUE : FALSE; }
    void WINAPI SetExtendModeX(UINT32 m) override { if (m <= 2u) mx_ = m; }
    void WINAPI SetExtendModeY(UINT32 m) override { if (m <= 2u) my_ = m; }
    UINT32 WINAPI GetExtendModeX() override { return mx_; }
    UINT32 WINAPI GetExtendModeY() override { return my_; }
};

class OffsetTransformImpl final : public tt::Com<OffsetTransformImpl, ID2D1OffsetTransform_> {
public:
    D2D1_POINT_2L_ offset_;
    explicit OffsetTransformImpl(D2D1_POINT_2L_ o) : offset_(o) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_ID2D1OffsetTransform_, &IID_ID2D1TransformNode_ });
    }
    UINT32 WINAPI GetInputCount() override { return 1; }
    void WINAPI SetOffset(D2D1_POINT_2L_ o) override { offset_ = o; }
    D2D1_POINT_2L_ *WINAPI GetOffset(D2D1_POINT_2L_ *ret) override
    {
        if (ret) tt_poke_copy(ret, &offset_, sizeof offset_);
        return ret;
    }
};

class BoundsAdjustmentTransformImpl final : public tt::Com<BoundsAdjustmentTransformImpl, ID2D1BoundsAdjustmentTransform_> {
public:
    D2D1_RECT_L_ bounds_;
    explicit BoundsAdjustmentTransformImpl(const D2D1_RECT_L_ &r) : bounds_(r) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_ID2D1BoundsAdjustmentTransform_, &IID_ID2D1TransformNode_ });
    }
    UINT32 WINAPI GetInputCount() override { return 1; }
    void WINAPI TT_NOSP SetOutputBounds(const D2D1_RECT_L_ *r) override
    {
        D2D1_RECT_L_ tmp;
        if (r && tt_peek_copy(&tmp, r, sizeof tmp)) bounds_ = tmp;
    }
    void WINAPI GetOutputBounds(D2D1_RECT_L_ *r) override
    {
        if (r) tt_poke_copy(r, &bounds_, sizeof bounds_);
    }
};

class ResourceTextureImpl final : public tt::Com<ResourceTextureImpl, ID2D1ResourceTexture> {
public:
    UINT32 dims_ = 1, extents_[3] = { 1, 1, 1 }, bpp_ = 4, precision_ = 0, depth_ = 0, filter_ = 0, extend_[3] = {};
    FallibleVec<BYTE> data_;
    ResourceTextureImpl(UINT32 dims, const UINT32 ext[3], UINT32 bpp, UINT32 prec, UINT32 depth, UINT32 filter, const UINT32 em[3], FallibleVec<BYTE> &&buf)
        : dims_(dims), bpp_(bpp), precision_(prec), depth_(depth), filter_(filter), data_(std::move(buf))
    {
        for (int i = 0; i < 3; i++) { extents_[i] = ext[i]; extend_[i] = em[i]; }
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_ID2D1ResourceTexture }); }
    HRESULT WINAPI Update(const UINT32 *min_ext, const UINT32 *max_ext, const UINT32 *strides, UINT32 dimensions,
                          const BYTE *data, UINT32 data_count) override
    {
        if (dimensions != dims_ || !data || !data_count || !tt_mem_readable(data, data_count)) return E_INVALIDARG;
        if ((min_ext != nullptr) != (max_ext != nullptr)) return E_INVALIDARG;
        UINT32 lo[3] = { 0, 0, 0 }, hi[3] = { extents_[0], extents_[1], extents_[2] };
        if (min_ext) {
            if (!tt_peek_copy(lo, min_ext, dimensions * sizeof(UINT32)) ||
                !tt_peek_copy(hi, max_ext, dimensions * sizeof(UINT32)))
                return E_INVALIDARG;
            for (UINT32 i = 0; i < dimensions; i++) {
                if (lo[i] >= hi[i] || hi[i] > extents_[i]) return E_INVALIDARG;
            }
        }
        UINT32 w = hi[0] - lo[0], h = dims_ >= 2 ? hi[1] - lo[1] : 1u, dep = dims_ >= 3 ? hi[2] - lo[2] : 1u;
        uint64_t row_bytes = 0, src_slice_stride = 0;
        if (!tt::checked_mul((uint64_t)w, (uint64_t)bpp_, &row_bytes)) return E_INVALIDARG;
        uint64_t src_row_stride = row_bytes;
        if (dims_ == 3 && !strides && !tt::checked_mul(row_bytes, (uint64_t)h, &src_slice_stride)) return E_INVALIDARG;
        if (dims_ >= 2) {
            if (strides) {
                UINT32 st[2] = {};
                if (!tt_peek_copy(st, strides, (dims_ - 1) * sizeof(UINT32))) return E_INVALIDARG;
                src_row_stride = st[0];
                if (h > 1 && src_row_stride < row_bytes) return E_INVALIDARG;
                if (dims_ == 3) {
                    src_slice_stride = st[1];
                    uint64_t min_slice = 0;
                    if (dep > 1 && (!tt::checked_mul((uint64_t)(h - 1), src_row_stride, &min_slice) ||
                                    !tt::checked_add(min_slice, row_bytes, &min_slice) ||
                                    src_slice_stride < min_slice))
                        return E_INVALIDARG;
                }
            }
        }
        uint64_t need_z = 0, need_y = 0, need = 0;
        if (!tt::checked_mul((uint64_t)(dep - 1), src_slice_stride, &need_z) ||
            !tt::checked_mul((uint64_t)(h - 1), src_row_stride, &need_y) ||
            !tt::checked_add(need_z, need_y, &need) ||
            !tt::checked_add(need, row_bytes, &need) ||
            need > data_count)
            return E_INVALIDARG;
        size_t dst_row_stride = (size_t)extents_[0] * bpp_;
        size_t dst_slice_stride = dst_row_stride * extents_[1];
        for (UINT32 z = 0; z < dep; z++) {
            for (UINT32 y = 0; y < h; y++) {
                const BYTE *sp = data + (size_t)((uint64_t)z * src_slice_stride + (uint64_t)y * src_row_stride);
                BYTE *dp = data_.data() + (size_t)(lo[2] + z) * dst_slice_stride + (size_t)(lo[1] + y) * dst_row_stride + (size_t)lo[0] * bpp_;
                if (!tt_peek_copy(dp, sp, (size_t)row_bytes)) return E_INVALIDARG;
            }
        }
        return S_OK;
    }
};

template <class D, class I> class RenderInfoBase : public I {
    LONG refs_ = 1;
public:
    Device *dev_;
    UINT32 input_count_;
    std::vector<D2D1_INPUT_DESCRIPTION_> input_descs_;
    UINT32 precision_ = 0, depth_ = 0, hint_ = 0;
    BOOL cached_ = FALSE;
    RenderInfoBase(Device *d, UINT32 n) : dev_(d), input_count_(n), input_descs_(n, D2D1_INPUT_DESCRIPTION_{ 0, 0 }) { d->AddRef(); }
    ~RenderInfoBase() { if (dev_) dev_->Release(); }
    static void destroy(void *p) { delete static_cast<D *>(p); }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI TT_NOSP Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(D::destroy(static_cast<D *>(this)));
        return (ULONG)r;
    }
protected:
    HRESULT qi(const GUID &iid, void **out, std::initializer_list<const GUID *> iids)
    {
        const GUID *piid = tt_refiid_ptr(iid);
        HRESULT hr = iids.size() <= 1
            ? tt_com_qi_check1(piid, out, iids.size() ? *iids.begin() : nullptr, true)
            : tt_com_qi_check(piid, out, iids.begin(), iids.size(), true);
        if (hr != S_OK) return hr;
        AddRef();
        return tt_com_qi_publish_ref(out, static_cast<I *>(this), static_cast<I *>(this));
    }
public:
    bool shader_loaded_locked(const GUID &id) const
    {
        for (const auto &s : dev_->loaded_shaders) if (s.id == id) return true;
        return false;
    }
    HRESULT WINAPI SetInputDescription(UINT32 idx, D2D1_INPUT_DESCRIPTION_ desc) override
    {
        if (idx >= input_count_) return E_INVALIDARG;
        FLock l(dev_->factory);
        if (idx >= input_descs_.size()) return E_INVALIDARG;
        input_descs_[idx] = desc;
        return S_OK;
    }
    HRESULT WINAPI SetOutputBuffer(UINT32 p, UINT32 d) override
    {
        if (p > 5u || (d != 0u && d != 1u && d != 4u)) return E_INVALIDARG;
        FLock l(dev_->factory);
        precision_ = p; depth_ = d;
        return S_OK;
    }
    void WINAPI SetCached(BOOL c) override { FLock l(dev_->factory); cached_ = c ? TRUE : FALSE; }
    void WINAPI SetInstructionCountHint(UINT32 c) override { FLock l(dev_->factory); hint_ = c; }
};

class RenderInfoImpl final : public RenderInfoBase<RenderInfoImpl, ID2D1RenderInfo> {
public:
    using RenderInfoBase::RenderInfoBase;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_ID2D1RenderInfo }); }
};

/* Non-COMDAT vtable probe (routes through out-of-line tt_probe_peek_copy). */
static inline bool probe_com_vtable(const void *obj)
{
    void *vptr = nullptr, *qi_fn = nullptr;
    return obj && tt_probe_peek_copy(&vptr, obj, sizeof(vptr)) && vptr &&
           tt_probe_peek_copy(&qi_fn, vptr, sizeof(qi_fn)) && tt_code_callable(qi_fn);
}

template <class T>
static bool probe_qi_iface(T *p, size_t min_slots)
{
    if (tt_probe_com_iface(p, min_slots, true)) return true;
    if (tt_probe_com_iface(p, 3, true)) { tt::AppCall ac; p->Release(); }
    return false;
}

[[gnu::noinline]] static HRESULT set_shader_cb_impl(Device *dev, std::vector<BYTE> &dst, const BYTE *buf, UINT32 sz)
{
    if (!sz) {
        FLock l(dev->factory);
        dst.clear();
        return S_OK;
    }
    if (sz <= 256u) {
        BYTE fast[256];
        if (!tt_probe_peek_copy(fast, buf, sz)) return E_INVALIDARG;
        FLock l(dev->factory);
        if (sz > dst.capacity() && !tt::try_vec_grow(dst, sz)) return E_OUTOFMEMORY;
        dst.resize(sz);
        memcpy(dst.data(), fast, sz);
        return S_OK;
    }
    std::vector<BYTE> tmp;
    if (!tt::try_vec_grow(tmp, sz)) return E_OUTOFMEMORY;
    tmp.resize(sz);
    if (!tt_probe_peek_copy(tmp.data(), buf, sz)) return E_INVALIDARG;
    {
        FLock l(dev->factory);
        dst.swap(tmp);
    }
    return S_OK;
}

class DrawInfoImpl final : public RenderInfoBase<DrawInfoImpl, ID2D1DrawInfo> {
public:
    std::vector<BYTE> ps_cb_, vs_cb_;
    ID2D1ResourceTexture *textures_[16] = {};
    GUID ps_id_ = {}, vs_id_ = {};
    bool has_ps_ = false, has_vs_ = false;
    UINT32 pixel_opts_ = 0, vertex_opts_ = 0;
    ID2D1VertexBuffer_ *vbuf_ = nullptr;
    D2D1_BLEND_DESC_ blend_ = {};
    D2D1_VERTEX_RANGE_ vrange_ = {};
    using RenderInfoBase::RenderInfoBase;
    static void destroy(void *p)
    {
        auto *self = static_cast<DrawInfoImpl *>(p);
        if (!self || tt_unwind_ending) return;
        {
            tt::UnwindUndo rearm(self, destroy);
            for (auto &t : self->textures_) {
                ID2D1ResourceTexture *cur = t;
                t = nullptr;
                if (cur) tt::com_release_safe(cur);
            }
            if (ID2D1VertexBuffer_ *vb = self->vbuf_) {
                self->vbuf_ = nullptr;
                tt::com_release_safe(vb);
            }
            if (Device *d = self->dev_) {
                self->dev_ = nullptr;
                d->Release();
            }
            rearm.end();
        }
        delete self;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_ID2D1RenderInfo, &IID_ID2D1DrawInfo }); }
    HRESULT WINAPI SetPixelShaderConstantBuffer(const BYTE *buf, UINT32 sz) override
    {
        if (sz > 65536u || (sz && !buf)) return E_INVALIDARG;
        return set_shader_cb_impl(dev_, ps_cb_, buf, sz);
    }
    HRESULT WINAPI SetResourceTexture(UINT32 idx, ID2D1ResourceTexture *tex) override
    {
        if (idx >= 16u) return E_INVALIDARG;
        tt::SelfPin<tt::IUnknown> self_pin(static_cast<ID2D1DrawInfo *>(this));
        ID2D1ResourceTexture *nt = nullptr;
        if (tex) {
            if (!probe_com_vtable(tex)) return E_INVALIDARG;
            HRESULT hr = qi_guest_local(tex, IID_ID2D1ResourceTexture, (void **)&nt);
            if (FAILED(hr) || !nt || !probe_qi_iface(nt, 4)) return E_INVALIDARG;
        }
        ID2D1ResourceTexture *old = nullptr;
        {
            FLock l(dev_->factory);
            old = textures_[idx];
            textures_[idx] = nt;
        }
        if (old) { tt::AppCall ac; old->Release(); }
        return S_OK;
    }
    HRESULT WINAPI SetVertexShaderConstantBuffer(const BYTE *buf, UINT32 sz) override
    {
        if (sz > 65536u || (sz && !buf)) return E_INVALIDARG;
        return set_shader_cb_impl(dev_, vs_cb_, buf, sz);
    }
    HRESULT WINAPI TT_NOSP SetPixelShader(const GUID &id, UINT32 opts) override
    {
        GUID g{};
        if (opts > 1u || !tt_probe_read_guid(tt_refiid_ptr(id), &g)) return E_INVALIDARG;
        FLock l(dev_->factory);
        if (!shader_loaded_locked(g)) return (HRESULT)0x80070490u;
        ps_id_ = g; has_ps_ = true; pixel_opts_ = opts;
        return S_OK;
    }
    HRESULT WINAPI SetVertexProcessing(ID2D1VertexBuffer_ *buf, UINT32 opts, const D2D1_BLEND_DESC_ *blend,
                                       const D2D1_VERTEX_RANGE_ *range, const GUID *shader) override
    {
        if (opts > 7u) return E_INVALIDARG;
        tt::SelfPin<tt::IUnknown> self_pin(static_cast<ID2D1DrawInfo *>(this));
        D2D1_BLEND_DESC_ b_local{};
        D2D1_VERTEX_RANGE_ r_local{};
        GUID s_local{};
        if (blend && !tt_probe_peek_copy(&b_local, blend, sizeof(b_local))) return E_INVALIDARG;
        if (range && !tt_probe_peek_copy(&r_local, range, sizeof(r_local))) return E_INVALIDARG;
        if (shader && !tt_probe_peek_copy(&s_local, shader, sizeof(s_local))) return E_INVALIDARG;
        ID2D1VertexBuffer_ *nb = nullptr;
        if (buf) {
            if (!probe_com_vtable(buf)) return E_INVALIDARG;
            HRESULT hr = qi_guest_local(buf, IID_ID2D1VertexBuffer_, (void **)&nb);
            if (FAILED(hr) || !nb || !probe_qi_iface(nb, 5)) return E_INVALIDARG;
        }
        ID2D1VertexBuffer_ *old = nullptr;
        bool missing_shader = false;
        {
            FLock l(dev_->factory);
            if (shader && !shader_loaded_locked(s_local)) {
                missing_shader = true;
            } else {
                old = vbuf_;
                vbuf_ = nb;
                vertex_opts_ = opts;
                if (blend) blend_ = b_local;
                if (range) vrange_ = r_local;
                if (shader) { vs_id_ = s_local; has_vs_ = true; } else has_vs_ = false;
            }
        }
        if (missing_shader) {
            if (nb) { tt::AppCall ac; nb->Release(); }
            return (HRESULT)0x80070490u;
        }
        if (old) { tt::AppCall ac; old->Release(); }
        return S_OK;
    }
};

class ComputeInfoImpl final : public RenderInfoBase<ComputeInfoImpl, ID2D1ComputeInfo> {
public:
    std::vector<BYTE> cs_cb_;
    ID2D1ResourceTexture *textures_[16] = {};
    GUID cs_id_ = {};
    bool has_cs_ = false;
    using RenderInfoBase::RenderInfoBase;
    static void destroy(void *p)
    {
        auto *self = static_cast<ComputeInfoImpl *>(p);
        if (!self || tt_unwind_ending) return;
        {
            tt::UnwindUndo rearm(self, destroy);
            for (auto &t : self->textures_) {
                ID2D1ResourceTexture *cur = t;
                t = nullptr;
                if (cur) tt::com_release_safe(cur);
            }
            if (Device *d = self->dev_) {
                self->dev_ = nullptr;
                d->Release();
            }
            rearm.end();
        }
        delete self;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_ID2D1RenderInfo, &IID_ID2D1ComputeInfo }); }
    HRESULT WINAPI SetComputeShaderConstantBuffer(const BYTE *buf, UINT32 sz) override
    {
        if (sz > 65536u || (sz && !buf)) return E_INVALIDARG;
        return set_shader_cb_impl(dev_, cs_cb_, buf, sz);
    }
    HRESULT WINAPI TT_NOSP SetComputeShader(const GUID &id) override
    {
        GUID g{};
        if (!tt_probe_read_guid(tt_refiid_ptr(id), &g)) return E_INVALIDARG;
        FLock l(dev_->factory);
        if (!shader_loaded_locked(g)) return (HRESULT)0x80070490u;
        cs_id_ = g; has_cs_ = true;
        return S_OK;
    }
    HRESULT WINAPI SetResourceTexture(UINT32 idx, ID2D1ResourceTexture *tex) override
    {
        if (idx >= 16u) return E_INVALIDARG;
        tt::SelfPin<tt::IUnknown> self_pin(static_cast<ID2D1ComputeInfo *>(this));
        ID2D1ResourceTexture *nt = nullptr;
        if (tex) {
            if (!probe_com_vtable(tex)) return E_INVALIDARG;
            HRESULT hr = qi_guest_local(tex, IID_ID2D1ResourceTexture, (void **)&nt);
            if (FAILED(hr) || !nt || !probe_qi_iface(nt, 4)) return E_INVALIDARG;
        }
        ID2D1ResourceTexture *old = nullptr;
        {
            FLock l(dev_->factory);
            old = textures_[idx];
            textures_[idx] = nt;
        }
        if (old) { tt::AppCall ac; old->Release(); }
        return S_OK;
    }
};

class TransformGraphImpl final : public tt::Com<TransformGraphImpl, ID2D1TransformGraph_> {
public:
    struct NodeRef {
        LONG refs = 1;
        ID2D1TransformNode_ *node = nullptr;
        tt::IUnknown *info = nullptr;
        DrawInfoImpl *draw_info = nullptr;
        NodeRef(ID2D1TransformNode_ *n, tt::IUnknown *i, DrawInfoImpl *di = nullptr) : node(n), info(i), draw_info(di) {}
        void addref() { __atomic_add_fetch(&refs, 1, __ATOMIC_RELAXED); }
        [[gnu::noinline, gnu::cold]] static void destroy(void *p)
        {
            auto *self = static_cast<NodeRef *>(p);
            if (!self || tt_unwind_ending) return;
            if (self->info || self->node) {
                tt::UnwindUndo retry(self, destroy, false, true);
                if (tt::IUnknown *i = self->info) {
                    self->info = nullptr;
                    __atomic_signal_fence(__ATOMIC_SEQ_CST);
                    i->Release();
                }
                if (ID2D1TransformNode_ *n = self->node) {
                    self->node = nullptr;
                    __atomic_signal_fence(__ATOMIC_SEQ_CST);
                    safe_guest_release(n);
                }
                retry.end();
            }
            delete self;
        }
        void release()
        {
            if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL) == 0) destroy(this);
        }
        ~NodeRef() = default;
    };
    struct NodePin {
        NodeRef *p;
        tt::UnwindUndo undo;
        __attribute__((always_inline)) explicit NodePin(NodeRef *x)
            : p(x), undo(x, [](void *q) { if (q) ((NodeRef *)q)->release(); }) {}
        void reset()
        {
            undo.end();
            auto *q = p;
            p = nullptr;
            if (q) q->release();
        }
        __attribute__((always_inline)) ~NodePin() { reset(); }
        NodePin(const NodePin &) = delete;
        NodePin &operator=(const NodePin &) = delete;
    };
    struct DeadNodes {
        std::vector<NodeRef *> v;
        NodeRef *out = nullptr;
        static void unwind(void *p)
        {
            auto *d = static_cast<DeadNodes *>(p);
            if (!d) return;
            if (!tt_unwind_ending) {
                tt::UnwindUndo again(d, unwind);
                if (NodeRef *o = d->out) { d->out = nullptr; o->release(); }
                while (!d->v.empty()) {
                    NodeRef *n = d->v.back();
                    d->v.pop_back();
                    if (n) n->release();
                }
                again.end();
            }
            delete d;
        }
    };
    static void drop_nodes_boxed(DeadNodes *d)
    {
        if (!d) return;
        tt::UnwindUndo u(d, DeadNodes::unwind);
        if (NodeRef *o = d->out) { d->out = nullptr; o->release(); }
        while (!d->v.empty()) {
            NodeRef *n = d->v.back();
            d->v.pop_back();
            if (n) n->release();
        }
        u.end();
        delete d;
    }
    mutable pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    Device *dev_; /* non-owning; cleared by CustomEffect::detach() before Device is released */
    UINT32 input_count_;
    std::vector<NodeRef *> nodes_;
    NodeRef *output_ = nullptr;
    bool single_ = false;
    UINT32 passthrough_idx_ = 0;
    bool passthrough_ = false;
    TransformGraphImpl(Device *d, UINT32 n) : dev_(d), input_count_(n) {}
    ~TransformGraphImpl() { clear_nodes(); pthread_mutex_destroy(&mu_); }
    void detach_or_clear(bool clear_dev)
    {
        auto *dead = new (std::nothrow) DeadNodes();
        if (dead) {
            {
                tt::SysvScopedLock l(mu_);
                dead->v = std::move(nodes_);
                nodes_.clear();
                dead->out = output_;
                output_ = nullptr;
                single_ = false;
                passthrough_ = false;
                if (clear_dev) dev_ = nullptr;
            }
            drop_nodes_boxed(dead);
            return;
        }
        for (;;) {
            NodeRef *n = nullptr;
            {
                tt::SysvScopedLock l(mu_);
                if (clear_dev) dev_ = nullptr;
                single_ = false;
                passthrough_ = false;
                if (output_) { n = output_; output_ = nullptr; }
                else if (!nodes_.empty()) { n = nodes_.back(); nodes_.pop_back(); }
                else break;
            }
            NodePin pin(n);
        }
    }
    void detach() { detach_or_clear(true); }
    void snapshot(bool *pt, UINT32 *pt_idx, NodeRef **out) const
    {
        tt::SysvScopedLock l(mu_);
        if (pt) *pt = passthrough_;
        if (pt_idx) *pt_idx = passthrough_idx_;
        if (out) {
            *out = output_;
            if (output_) output_->addref();
        }
    }
    void clear_nodes() { detach_or_clear(false); }
    static inline void retain_dev(Device *d) { d->AddRef(); }
    HRESULT bind_node_info(ID2D1TransformNode_ *tn, tt::IUnknown **out_info, DrawInfoImpl **out_di = nullptr)
    {
        *out_info = nullptr;
        if (out_di) *out_di = nullptr;
        Device *dev = nullptr;
        {
            tt::SysvScopedLock l(mu_);
            dev = dev_;
            if (dev) retain_dev(dev);
        }
        if (!dev) return (HRESULT)0x8000ffffu; /* E_UNEXPECTED */
        AdoptPin dev_pin(static_cast<ID2D1Device1 *>(dev));
        UINT32 n_in = 0;
        { tt::AppCall ac; n_in = tn->GetInputCount(); }
        ID2D1DrawTransform *dt = nullptr;
        HRESULT qi_hr = qi_guest_local(tn, IID_ID2D1DrawTransform, (void **)&dt);
        if (SUCCEEDED(qi_hr) && dt) {
            if (!probe_qi_iface(dt, 8)) return E_INVALIDARG;
            GuestPin dt_pin(dt);
            auto *di = new (std::nothrow) DrawInfoImpl(dev, n_in);
            if (!di) return E_OUTOFMEMORY;
            AdoptPin di_pin(static_cast<ID2D1DrawInfo *>(di));
            HRESULT hr;
            { tt::AppCall ac; hr = dt->SetDrawInfo(di); }
            dt_pin.reset();
            if (FAILED(hr)) return hr;
            di_pin.detach();
            *out_info = di;
            if (out_di) *out_di = di;
            return S_OK;
        }
        ID2D1ComputeTransform *ct = nullptr;
        qi_hr = qi_guest_local(tn, IID_ID2D1ComputeTransform, (void **)&ct);
        if (SUCCEEDED(qi_hr) && ct) {
            if (!probe_qi_iface(ct, 9)) return E_INVALIDARG;
            GuestPin ct_pin(ct);
            auto *ci = new (std::nothrow) ComputeInfoImpl(dev, n_in);
            if (!ci) return E_OUTOFMEMORY;
            AdoptPin ci_pin(static_cast<ID2D1ComputeInfo *>(ci));
            HRESULT hr;
            { tt::AppCall ac; hr = ct->SetComputeInfo(ci); }
            ct_pin.reset();
            if (FAILED(hr)) return hr;
            ci_pin.detach();
            *out_info = ci;
            return S_OK;
        }
        ID2D1SourceTransform *st = nullptr;
        qi_hr = qi_guest_local(tn, IID_ID2D1SourceTransform, (void **)&st);
        if (SUCCEEDED(qi_hr) && st) {
            if (!probe_qi_iface(st, 9)) return E_INVALIDARG;
            GuestPin st_pin(st);
            auto *ri = new (std::nothrow) RenderInfoImpl(dev, n_in);
            if (!ri) return E_OUTOFMEMORY;
            AdoptPin ri_pin(static_cast<ID2D1RenderInfo *>(ri));
            HRESULT hr;
            { tt::AppCall ac; hr = st->SetRenderInfo(ri); }
            st_pin.reset();
            if (FAILED(hr)) return hr;
            ri_pin.detach();
            *out_info = ri;
            return S_OK;
        }
        return S_OK;
    }
    bool has_node(tt::IUnknown *u, ID2D1TransformNode_ **out_tn = nullptr)
    {
        if (!probe_com_vtable(u)) return false;
        ID2D1TransformNode_ *tn = nullptr;
        HRESULT hr = qi_guest_local(u, IID_ID2D1TransformNode_, (void **)&tn);
        if (FAILED(hr) || !tn || !probe_qi_iface(tn, 4)) return false;
        bool found = false;
        {
            tt::SysvScopedLock l(mu_);
            for (auto &e : nodes_) if (e->node == tn) { found = true; break; }
        }
        if (found && out_tn) *out_tn = tn;
        else { tt::AppCall ac; tn->Release(); }
        return found;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_ID2D1TransformGraph_ }); }
    UINT32 WINAPI GetInputCount() override { return input_count_; }
    HRESULT WINAPI SetSingleTransformNode(tt::IUnknown *u) override
    {
        if (!probe_com_vtable(u)) return E_INVALIDARG;
        tt::SelfPin<tt::IUnknown> self_pin(static_cast<ID2D1TransformGraph_ *>(this));
        ID2D1TransformNode_ *tn = nullptr;
        UINT32 n_in = 0;
        HRESULT hr = qi_guest_local(u, IID_ID2D1TransformNode_, (void **)&tn);
        if (FAILED(hr) || !tn || !probe_qi_iface(tn, 4)) return E_INVALIDARG;
        GuestPin tn_pin(tn);
        { tt::AppCall ac; n_in = tn->GetInputCount(); }
        if (n_in != input_count_) return E_INVALIDARG;
        tt::IUnknown *info = nullptr;
        DrawInfoImpl *di = nullptr;
        hr = bind_node_info(tn, &info, &di);
        if (FAILED(hr)) return hr;
        AdoptPin info_pin(info);
        auto *dead = new (std::nothrow) DeadNodes();
        std::vector<NodeRef *> next_nodes;
        if (!dead || !tt::try_vec_grow(next_nodes, 1)) { delete dead; return E_OUTOFMEMORY; }
        auto *nr = new (std::nothrow) NodeRef(tn, info, di);
        if (!nr) { delete dead; return E_OUTOFMEMORY; }
        info_pin.detach();
        tn_pin.detach();
        {
            tt::SysvScopedLock l(mu_);
            dead->v = std::move(nodes_);
            nodes_ = std::move(next_nodes);
            dead->out = output_;
            nodes_.push_back(nr);
            nr->addref();
            output_ = nr;
            single_ = true;
            passthrough_ = false;
        }
        drop_nodes_boxed(dead);
        return S_OK;
    }
    HRESULT WINAPI AddNode(tt::IUnknown *u) override
    {
        if (!probe_com_vtable(u)) return E_INVALIDARG;
        tt::SelfPin<tt::IUnknown> self_pin(static_cast<ID2D1TransformGraph_ *>(this));
        {
            tt::SysvScopedLock l(mu_);
            if (single_) return E_INVALIDARG;
        }
        ID2D1TransformNode_ *tn = nullptr;
        HRESULT hr = qi_guest_local(u, IID_ID2D1TransformNode_, (void **)&tn);
        if (FAILED(hr) || !tn || !probe_qi_iface(tn, 4)) return E_INVALIDARG;
        GuestPin tn_pin(tn);
        bool dup = false;
        {
            tt::SysvScopedLock l(mu_);
            if (single_) dup = true;
            else for (auto &e : nodes_) if (e->node == tn) { dup = true; break; }
        }
        if (dup) return E_INVALIDARG;
        tt::IUnknown *info = nullptr;
        DrawInfoImpl *di = nullptr;
        hr = bind_node_info(tn, &info, &di);
        if (FAILED(hr)) return hr;
        AdoptPin info_pin(info);
        auto *nr = new (std::nothrow) NodeRef(tn, info, di);
        if (!nr) return E_OUTOFMEMORY;
        info_pin.detach();
        tn_pin.detach();
        bool conflict = false, oom = false;
        {
            tt::SysvScopedLock l(mu_);
            if (single_) conflict = true;
            else {
                for (auto *e : nodes_) if (e->node == tn) { conflict = true; break; }
                if (!conflict) {
                    if (tt::try_vec_grow(nodes_, nodes_.size() + 1u)) nodes_.push_back(nr);
                    else oom = true;
                }
            }
        }
        if (conflict) { nr->release(); return E_INVALIDARG; }
        if (oom) { nr->release(); return E_OUTOFMEMORY; }
        return S_OK;
    }
    HRESULT WINAPI RemoveNode(tt::IUnknown *u) override
    {
        if (!u) return E_INVALIDARG;
        if (!probe_com_vtable(u)) return E_INVALIDARG;
        tt::SelfPin<tt::IUnknown> self_pin(static_cast<ID2D1TransformGraph_ *>(this));
        ID2D1TransformNode_ *tn = nullptr;
        HRESULT hr = qi_guest_local(u, IID_ID2D1TransformNode_, (void **)&tn);
        if (FAILED(hr) || !tn || !probe_qi_iface(tn, 4)) return (HRESULT)0x80070490u; /* ERROR_NOT_FOUND */
        NodeRef *dead_node = nullptr, *dead_out = nullptr;
        bool found = false;
        {
            tt::SysvScopedLock l(mu_);
            for (size_t i = 0; i < nodes_.size(); i++) {
                if (nodes_[i]->node == tn) {
                    if (output_ && output_->node == tn) { dead_out = output_; output_ = nullptr; }
                    dead_node = nodes_[i];
                    nodes_.erase(nodes_.begin() + (long)i);
                    if (nodes_.empty()) single_ = false;
                    found = true;
                    break;
                }
            }
        }
        NodePin dead_node_pin(dead_node);
        NodePin dead_out_pin(dead_out);
        safe_guest_release(tn);
        return found ? S_OK : (HRESULT)0x80070490u;
    }
    HRESULT WINAPI SetOutputNode(tt::IUnknown *u) override
    {
        if (!probe_com_vtable(u)) return (HRESULT)0x80070490u;
        tt::SelfPin<tt::IUnknown> self_pin(static_cast<ID2D1TransformGraph_ *>(this));
        ID2D1TransformNode_ *tn = nullptr;
        HRESULT hr = qi_guest_local(u, IID_ID2D1TransformNode_, (void **)&tn);
        if (FAILED(hr) || !tn || !probe_qi_iface(tn, 4)) return (HRESULT)0x80070490u;
        NodeRef *old_out = nullptr;
        bool found = false;
        {
            tt::SysvScopedLock l(mu_);
            for (auto *e : nodes_) {
                if (e->node == tn) {
                    old_out = output_;
                    e->addref();
                    output_ = e;
                    found = true;
                    break;
                }
            }
        }
        NodePin old_out_pin(old_out);
        safe_guest_release(tn);
        return found ? S_OK : (HRESULT)0x80070490u;
    }
    HRESULT WINAPI ConnectNode(tt::IUnknown *from, tt::IUnknown *to, UINT32 idx) override
    {
        tt::SelfPin<tt::IUnknown> self_pin(static_cast<ID2D1TransformGraph_ *>(this));
        ID2D1TransformNode_ *fn = nullptr, *tn = nullptr;
        if (!has_node(from, &fn)) return (HRESULT)0x80070490u;
        GuestPin fn_pin(fn);
        if (!has_node(to, &tn)) return (HRESULT)0x80070490u;
        GuestPin tn_pin(tn);
        UINT32 cnt = 0;
        { tt::AppCall ac; cnt = tn->GetInputCount(); }
        return idx < cnt ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI ConnectToEffectInput(UINT32 eff_idx, tt::IUnknown *u, UINT32 node_idx) override
    {
        tt::SelfPin<tt::IUnknown> self_pin(static_cast<ID2D1TransformGraph_ *>(this));
        ID2D1TransformNode_ *tn = nullptr;
        if (!has_node(u, &tn)) return (HRESULT)0x80070490u;
        GuestPin tn_pin(tn);
        UINT32 cnt = 0;
        { tt::AppCall ac; cnt = tn->GetInputCount(); }
        if (eff_idx >= input_count_ || node_idx >= cnt) return E_INVALIDARG;
        return S_OK;
    }
    void WINAPI Clear() override { tt::SelfPin<tt::IUnknown> self_pin(static_cast<ID2D1TransformGraph_ *>(this)); clear_nodes(); }
    HRESULT WINAPI SetPassthroughGraph(UINT32 idx) override
    {
        if (idx >= input_count_) return E_INVALIDARG;
        tt::SelfPin<tt::IUnknown> self_pin(static_cast<ID2D1TransformGraph_ *>(this));
        auto *dead = new (std::nothrow) DeadNodes();
        if (!dead) return E_OUTOFMEMORY;
        {
            tt::SysvScopedLock l(mu_);
            dead->v = std::move(nodes_);
            nodes_.clear();
            dead->out = output_;
            output_ = nullptr;
            single_ = false;
            passthrough_ = true;
            passthrough_idx_ = idx;
        }
        drop_nodes_boxed(dead);
        return S_OK;
    }
};

using NodePin = TransformGraphImpl::NodePin;

class VertexBufferImpl final : public tt::Com<VertexBufferImpl, ID2D1VertexBuffer_> {
public:
    BYTE *data_ = nullptr;
    UINT32 size_ = 0;
    VertexBufferImpl(BYTE *d, UINT32 sz) : data_(d), size_(sz) {}
    ~VertexBufferImpl() { if (data_) tt_heap_free(data_); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_ID2D1VertexBuffer_ }); }
    HRESULT WINAPI Map(BYTE **out, UINT32 size) override
    {
        if (!out || size > size_) return E_INVALIDARG;
        return tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), data_) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI Unmap() override { return S_OK; }
};

/* Wrapper for ID2D1EffectContext::CreateTransformNodeFromEffect */
class EffectTransformNodeImpl final : public tt::Com<EffectTransformNodeImpl, ID2D1TransformNode_> {
public:
    ID2D1Effect *eff_;
    explicit EffectTransformNodeImpl(ID2D1Effect *e) : eff_(e) { eff_->AddRef(); }
    ~EffectTransformNodeImpl() { eff_->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_ID2D1TransformNode_ }); }
    UINT32 WINAPI GetInputCount() override { return eff_->GetInputCount(); }
};

class EffectContextImpl final : public tt::Com<EffectContextImpl, ID2D1EffectContext_> {
public:
    Device *dev_;
    std::shared_ptr<VertexBufferCache> vb_cache_;
    float dpix_ = 96.0f, dpiy_ = 96.0f;
    EffectContextImpl(Device *d, std::shared_ptr<VertexBufferCache> vbc, float dx = 96.0f, float dy = 96.0f)
        : dev_(d), vb_cache_(std::move(vbc)), dpix_(dx), dpiy_(dy) { dev_->AddRef(); }
    ~EffectContextImpl() { dev_->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_ID2D1EffectContext_ }); }
    void WINAPI GetDpi(float *dx, float *dy) override;
    HRESULT WINAPI CreateEffect(const GUID &clsid, tt::IUnknown **effect) override
    {
        return effect_create(dev_, clsid, effect, vb_cache_);
    }
    HRESULT WINAPI GetMaximumSupportedFeatureLevel(const UINT32 *levels, UINT32 count, UINT32 *max_level) override;
    HRESULT WINAPI CreateTransformNodeFromEffect(tt::IUnknown *effect, tt::IUnknown **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        if (!effect) return E_INVALIDARG;
        ID2D1Effect *ef = nullptr;
        if (auto e = effect_of(effect)) {
            if (e->dev->factory != dev_->factory) return D2DERR_WRONG_FACTORY;
            ef = e.get();
            auto *tn = new (std::nothrow) EffectTransformNodeImpl(ef);
            return tt::com_publish_owned(out, static_cast<tt::IUnknown *>(tn), tn);
        }
        if (CustomEffect *ce = custom_effect_pin(effect)) {
            ID2D1Effect *cef = reinterpret_cast<ID2D1Effect *>(ce);
            if (custom_effect_factory(ce) != dev_->factory) {
                cef->Release();
                return D2DERR_WRONG_FACTORY;
            }
            auto *tn = new (std::nothrow) EffectTransformNodeImpl(cef);
            cef->Release();
            return tt::com_publish_owned(out, static_cast<tt::IUnknown *>(tn), tn);
        }
        return E_INVALIDARG;
    }
    HRESULT WINAPI CreateBlendTransform(UINT32 num_inputs, const void *desc, tt::IUnknown **out) override
    {
        if (!tt::com_clear(out)) return E_INVALIDARG;
        if (!num_inputs || !desc) return E_INVALIDARG;
        D2D1_BLEND_DESC_ bd{};
        if (!tt_probe_peek_copy(&bd, desc, sizeof(bd))) return E_INVALIDARG;
        auto *t = new (std::nothrow) BlendTransformImpl(num_inputs, bd);
        if (!t) return E_OUTOFMEMORY;
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), static_cast<tt::IUnknown *>(t))) { t->Release(); return E_INVALIDARG; }
        return S_OK;
    }
    HRESULT WINAPI CreateBorderTransform(UINT32 mx, UINT32 my, tt::IUnknown **out) override
    {
        if (!tt::com_clear(out)) return E_INVALIDARG;
        auto *t = new (std::nothrow) BorderTransformImpl(mx, my);
        if (!t) return E_OUTOFMEMORY;
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), static_cast<tt::IUnknown *>(t))) { t->Release(); return E_INVALIDARG; }
        return S_OK;
    }
    HRESULT WINAPI CreateOffsetTransform(D2D1_POINT_2L_ offset, tt::IUnknown **out) override
    {
        if (!tt::com_clear(out)) return E_INVALIDARG;
        auto *t = new (std::nothrow) OffsetTransformImpl(offset);
        if (!t) return E_OUTOFMEMORY;
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), static_cast<tt::IUnknown *>(t))) { t->Release(); return E_INVALIDARG; }
        return S_OK;
    }
    HRESULT WINAPI CreateBoundsAdjustmentTransform(const void *rc, tt::IUnknown **out) override
    {
        if (!tt::com_clear(out)) return E_INVALIDARG;
        if (!rc) return E_INVALIDARG;
        D2D1_RECT_L_ r{};
        if (!tt_probe_peek_copy(&r, rc, sizeof(r))) return E_INVALIDARG;
        auto *t = new (std::nothrow) BoundsAdjustmentTransformImpl(r);
        if (!t) return E_OUTOFMEMORY;
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), static_cast<tt::IUnknown *>(t))) { t->Release(); return E_INVALIDARG; }
        return S_OK;
    }
    HRESULT load_shader_common(const GUID &id, const BYTE *buf, UINT32 size, UINT16 stage)
    {
        GUID g{};
        if (!tt_probe_read_guid(tt_refiid_ptr(id), &g)) return E_INVALIDARG;
        if (!buf || !size || !tt_mem_readable(buf, size)) return E_INVALIDARG;
        Device *d = dev_;
        d->AddRef();
        tt::UnwindUndo dev_u(static_cast<ID2D1Device7 *>(d), [](void *p) { static_cast<ID2D1Device7 *>(p)->Release(); });
        HRESULT hr = S_OK;
        bool found = false;
        {
            FLock l(d->factory);
            for (const auto &s : d->loaded_shaders) if (s.id == g) { found = true; break; }
        }
        if (found) { dev_u.end(); d->Release(); return S_OK; }
        tt::BoxVec<BYTE> copy;
        if (!copy.v || !tt::try_vec_grow(*copy.v, size)) { dev_u.end(); d->Release(); return E_OUTOFMEMORY; }
        copy.v->resize(size);
        if (!tt_probe_peek_copy(copy.v->data(), buf, size)) { dev_u.end(); d->Release(); return E_INVALIDARG; }
        if (!dxbc_is_stage(copy.v->data(), size, stage)) { dev_u.end(); d->Release(); return E_INVALIDARG; }
        void *ps = nullptr;
        if (stage == 0 && d->dev) {
            if (FAILED(d3d::create_ps(d->dev, copy.v->data(), size, &ps))) ps = nullptr;
        }
        tt::UnwindUndo ps_u(ps, d3d::rel_unwind);
        bool dup = false;
        {
            FLock l(d->factory);
            for (const auto &s : d->loaded_shaders) {
                if (s.id == g) { dup = true; break; }
            }
            if (!dup) {
                if (tt::try_vec_grow(d->loaded_shaders, d->loaded_shaders.size() + 1))
                    d->loaded_shaders.push_back({ g, stage, ps });
                else
                    hr = E_OUTOFMEMORY;
            }
        }
        ps_u.end();
        if ((dup || FAILED(hr)) && ps) d3d::release(ps);
        dev_u.end();
        d->Release();
        return hr;
    }
    HRESULT WINAPI LoadPixelShader(const GUID &id, const BYTE *buf, UINT32 size) override { return load_shader_common(id, buf, size, 0); }
    HRESULT WINAPI LoadVertexShader(const GUID &id, const BYTE *buf, UINT32 size) override { return load_shader_common(id, buf, size, 1); }
    HRESULT WINAPI LoadComputeShader(const GUID &id, const BYTE *buf, UINT32 size) override { return load_shader_common(id, buf, size, 5); }
    BOOL WINAPI TT_NOSP IsShaderLoaded(const GUID &id) override
    {
        GUID g{};
        if (!tt_probe_read_guid(tt_refiid_ptr(id), &g)) return FALSE;
        FLock l(dev_->factory);
        for (const auto &s : dev_->loaded_shaders) if (s.id == g) return TRUE;
        return FALSE;
    }
    HRESULT WINAPI CreateResourceTexture(const GUID *resource_id, const void *props_raw, const BYTE *data, const UINT32 *strides,
                                         UINT32 data_size, tt::IUnknown **out) override
    {
        if (!tt_probe_out_ptr((void **)out)) return E_POINTER;
        if (!props_raw) return E_INVALIDARG;
        D2D1_RESOURCE_TEXTURE_PROPERTIES_ p{};
        if (!tt_probe_peek_copy(&p, props_raw, sizeof(p))) return E_INVALIDARG;
        if (p.dimensions < 1u || p.dimensions > 3u || p.bufferPrecision > 5u ||
            (p.channelDepth != 0u && p.channelDepth != 1u && p.channelDepth != 4u))
            return E_INVALIDARG;
        UINT32 ext[3] = { 1, 1, 1 }, em[3] = { 0, 0, 0 };
        if (!p.extents || !tt_probe_peek_copy(ext, p.extents, p.dimensions * sizeof(UINT32))) return E_INVALIDARG;
        if (!p.extendModes || !tt_probe_peek_copy(em, p.extendModes, p.dimensions * sizeof(UINT32))) return E_INVALIDARG;
        for (UINT32 i = 0; i < p.dimensions; i++) {
            if (!ext[i] || ext[i] > 16384u || em[i] > 2u) return E_INVALIDARG;
        }
        GUID id{};
        bool has_id = false;
        if (resource_id) {
            if (!tt_probe_peek_copy(&id, resource_id, sizeof(GUID))) return E_INVALIDARG;
            has_id = true;
            tt::IUnknown *found = nullptr;
            {
                FLock l(dev_->factory);
                auto it = dev_->resource_textures.find(id);
                if (it != dev_->resource_textures.end()) { found = it->second; found->AddRef(); }
            }
            if (found) {
                if (!tt_probe_poke_copy(out, &found, sizeof(found))) { found->Release(); return E_POINTER; }
                return S_OK;
            }
        }
        UINT32 bpc = p.bufferPrecision >= 5u ? 4u : p.bufferPrecision >= 3u ? 2u : 1u;
        UINT32 ch = p.channelDepth == 1u ? 1u : 4u;
        UINT32 bpp = bpc * ch;
        uint64_t total = (uint64_t)ext[0] * ext[1] * ext[2] * bpp;
        if (!total) return E_INVALIDARG;
        if (total > SIZE_MAX) return E_OUTOFMEMORY;
        FallibleVec<BYTE> buf;
        if (!buf.resize_zero((size_t)total)) return E_OUTOFMEMORY;
        auto *rt = new (std::nothrow) ResourceTextureImpl(p.dimensions, ext, bpp, p.bufferPrecision, p.channelDepth, p.filter, em, std::move(buf));
        if (!rt) return E_OUTOFMEMORY;
        if (data) {
            HRESULT hr = rt->Update(nullptr, nullptr, strides, p.dimensions, data, data_size);
            if (FAILED(hr)) { rt->Release(); return hr; }
        }
        bool inserted_id = false;
        if (has_id) {
            tt::IUnknown *existing = nullptr;
            bool oom = false;
            {
                FLock l(dev_->factory);
                auto it = dev_->resource_textures.find(id);
                if (it != dev_->resource_textures.end()) {
                    existing = it->second;
                    existing->AddRef();
                } else if (tt::try_hash_insert_probe(dev_->resource_textures)) {
                    dev_->resource_textures.emplace(id, rt);
                    rt->AddRef();
                    inserted_id = true;
                } else {
                    oom = true;
                }
            }
            if (oom) { rt->Release(); return E_OUTOFMEMORY; }
            if (existing) {
                rt->Release();
                if (!tt_probe_poke_copy(out, &existing, sizeof(existing))) { existing->Release(); return E_POINTER; }
                return S_OK;
            }
        }
        tt::IUnknown *rt_out = static_cast<tt::IUnknown *>(rt);
        if (!tt_probe_poke_copy(out, &rt_out, sizeof(rt_out))) {
            bool erased = false;
            if (inserted_id) {
                FLock l(dev_->factory);
                auto it = dev_->resource_textures.find(id);
                if (it != dev_->resource_textures.end() && it->second == rt) {
                    dev_->resource_textures.erase(it);
                    erased = true;
                }
            }
            if (erased) rt->Release();
            rt->Release();
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI FindResourceTexture(const GUID *resource_id, tt::IUnknown **out) override
    {
        if (!tt_probe_out_ptr((void **)out)) return E_POINTER;
        GUID id{};
        if (!resource_id || !tt_probe_peek_copy(&id, resource_id, sizeof(GUID))) return E_INVALIDARG;
        tt::IUnknown *found = nullptr;
        {
            FLock l(dev_->factory);
            auto it = dev_->resource_textures.find(id);
            if (it != dev_->resource_textures.end()) { found = it->second; found->AddRef(); }
        }
        if (found) {
            if (!tt_probe_poke_copy(out, &found, sizeof(found))) { found->Release(); return E_POINTER; }
            return S_OK;
        }
        return (HRESULT)0x80070490u;
    }
    HRESULT WINAPI CreateVertexBuffer(const void *props_raw, const GUID *resource_id, const void *custom_props, tt::IUnknown **out) override
    {
        (void)custom_props;
        if (!tt_probe_out_ptr((void **)out)) return E_INVALIDARG;
        if (!props_raw) return E_INVALIDARG;
        D2D1_VERTEX_BUFFER_PROPS_ props{};
        if (!tt_probe_peek_copy(&props, props_raw, sizeof(props))) return E_INVALIDARG;
        if (!props.byteWidth) return E_INVALIDARG;
        GUID id{};
        bool has_id = false;
        auto &vb_list = vb_cache_ ? vb_cache_->buffers : dev_->vertex_buffers;
        if (resource_id) {
            if (!tt_probe_peek_copy(&id, resource_id, sizeof(GUID))) return E_INVALIDARG;
            has_id = true;
            tt::IUnknown *found = nullptr;
            {
                FLock l(dev_->factory);
                auto it = vb_list.find(id);
                if (it != vb_list.end()) { found = it->second; found->AddRef(); }
            }
            if (found) {
                if (!tt_probe_poke_copy(out, &found, sizeof found)) { found->Release(); return E_INVALIDARG; }
                return S_OK;
            }
        }
        if (props.data && !tt_mem_readable(props.data, props.byteWidth)) return E_INVALIDARG;
        BYTE *buf = static_cast<BYTE *>(tt_heap_alloc(props.byteWidth, props.data == nullptr));
        if (!buf) return E_OUTOFMEMORY;
        if (props.data && !tt_probe_peek_copy(buf, props.data, props.byteWidth)) {
            tt_heap_free(buf);
            return E_INVALIDARG;
        }
        auto *vb = new (std::nothrow) VertexBufferImpl(buf, props.byteWidth);
        if (!vb) { tt_heap_free(buf); return E_OUTOFMEMORY; }
        bool inserted_id = false;
        if (has_id) {
            tt::IUnknown *existing = nullptr;
            bool oom = false;
            {
                FLock l(dev_->factory);
                auto it = vb_list.find(id);
                if (it != vb_list.end()) {
                    existing = it->second;
                    existing->AddRef();
                } else if (tt::try_hash_insert_probe(vb_list)) {
                    vb_list.emplace(id, vb);
                    vb->AddRef();
                    inserted_id = true;
                } else {
                    oom = true;
                }
            }
            if (oom) {
                vb->Release();
                return E_OUTOFMEMORY;
            }
            if (existing) {
                vb->Release();
                if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), existing)) { existing->Release(); return E_INVALIDARG; }
                return S_OK;
            }
        }
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), static_cast<tt::IUnknown *>(vb))) {
            bool erased = false;
            if (inserted_id) {
                FLock l(dev_->factory);
                auto it = vb_list.find(id);
                if (it != vb_list.end() && it->second == vb) {
                    vb_list.erase(it);
                    erased = true;
                }
            }
            if (erased) vb->Release();
            vb->Release();
            return E_INVALIDARG;
        }
        return S_OK;
    }
    HRESULT WINAPI FindVertexBuffer(const GUID *resource_id, tt::IUnknown **out) override
    {
        if (!tt::com_clear(out)) return E_INVALIDARG;
        GUID id{};
        if (!resource_id || !tt_probe_peek_copy(&id, resource_id, sizeof(GUID))) return E_INVALIDARG;
        tt::IUnknown *found = nullptr;
        auto &vb_list = vb_cache_ ? vb_cache_->buffers : dev_->vertex_buffers;
        {
            FLock l(dev_->factory);
            auto it = vb_list.find(id);
            if (it != vb_list.end()) { found = it->second; found->AddRef(); }
        }
        if (found) {
            if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), found)) { found->Release(); return E_INVALIDARG; }
            return S_OK;
        }
        return (HRESULT)0x80070490u; /* HRESULT_FROM_WIN32(ERROR_NOT_FOUND) */
    }
    HRESULT WINAPI CreateColorContext(UINT32 space, const BYTE *profile, UINT32 size, tt::IUnknown **out) override
    { return color_context_create(dev_->factory, space, profile, size, (ID2D1ColorContext **)out); }
    HRESULT WINAPI CreateColorContextFromFilename(const WCHAR *filename, tt::IUnknown **out) override
    { return color_context_from_file(dev_->factory, filename, (ID2D1ColorContext **)out); }
    HRESULT WINAPI CreateColorContextFromWicColorContext(tt::IUnknown *wic_cc, tt::IUnknown **out) override
    { return color_context_from_wic(dev_->factory, (IWICColorContext_ *)wic_cc, (ID2D1ColorContext **)out); }
    HRESULT WINAPI TT_NOSP CheckFeatureSupport(UINT32 feature, void *data, UINT32 size) override
    {
        if (!data || !tt_mem_writable(data, size)) return E_INVALIDARG;
        if (feature == 0u /* D2D1_FEATURE_DOUBLES */ || feature == 1u /* D2D1_FEATURE_D3D10_X_HARDWARE_OPTIONS */) {
            if (size != sizeof(BOOL)) return E_INVALIDARG;
            BOOL v = feature == 1u ? TRUE : FALSE;
            return tt_poke_copy(data, &v, sizeof(v)) ? S_OK : E_INVALIDARG;
        }
        return E_INVALIDARG;
    }
    BOOL WINAPI IsBufferPrecisionSupported(UINT32 p) override { return p <= 5; }
};
void WINAPI EffectContextImpl::GetDpi(float *dx, float *dy)
{
    uint32_t bx, by;
    { FLock l(dev_->factory); memcpy(&bx, &dpix_, sizeof bx); memcpy(&by, &dpiy_, sizeof by); }
    if (dx) tt_poke(reinterpret_cast<uint32_t *>(dx), bx);
    if (dy) tt_poke(reinterpret_cast<uint32_t *>(dy), by);
}
HRESULT WINAPI EffectContextImpl::GetMaximumSupportedFeatureLevel(const UINT32 *levels, UINT32 count, UINT32 *max_level)
{
    if (!max_level || !tt_mem_writable(max_level, sizeof(*max_level))) return E_INVALIDARG;
    if (count && (!levels || !tt_probe_read_array(levels, count, sizeof(*levels)))) return E_INVALIDARG;
    UINT32 best = 0;
    for (UINT32 i = 0; i < count; i++) {
        UINT32 lv = 0;
        if (!tt_peek_u32(levels + i, &lv)) return E_INVALIDARG;
        if (lv <= 0xb000u && lv > best) best = lv;
    }
    if (!tt_poke(max_level, best)) return E_INVALIDARG;
    return best ? S_OK : (HRESULT)0x88990026; /* D2DERR_INSUFFICIENT_DEVICE_CAPABILITIES */
}

class CustomEffect final : public PropsT<ID2D1Effect> {
public:
    struct Output final : ID2D1Image {
        CustomEffect *e;
        HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override { return e->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return e->AddRef(); }
        ULONG WINAPI TT_NOSP Release() override { return e->Release(); }
        void WINAPI GetFactory(ID2D1Factory **f) override
        {
            if (!f) return;
            ID2D1Factory *fac = e->dev->factory;
            (void)tt::com_publish(f, fac);
        }
    } output;
    LONG refs = 1;
    Device *dev;
    std::shared_ptr<CustomEffectDesc> desc;
    ID2D1EffectImpl_ *impl = nullptr;
    EffectContextImpl *ectx = nullptr;
    TransformGraphImpl *graph = nullptr;
    struct ImgRef {
        LONG refs = 1;
        ID2D1Image *img = nullptr;
        explicit ImgRef(ID2D1Image *p) : img(p) {}
        void addref() { __atomic_add_fetch(&refs, 1, __ATOMIC_RELAXED); }
        void release()
        {
            if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL) == 0) {
                ID2D1Image *p = img;
                img = nullptr;
                delete this;
                if (p && !tt_unwind_ending) tt::com_release_safe(p);
            }
        }
        static void unwind_release(void *p) { if (p && !tt_unwind_ending) static_cast<ImgRef *>(p)->release(); }
    };
    struct ImgPin {
        ImgRef *p = nullptr;
        tt::UnwindUndo undo;
        __attribute__((always_inline)) explicit ImgPin(ImgRef *x = nullptr) : p(x), undo(x, ImgRef::unwind_release) {}
        void adopt(ImgRef *x) { p = x; undo.held(x); }
        ImgRef *detach() { undo.end(); ImgRef *r = p; p = nullptr; return r; }
        void reset() { undo.end(); ImgRef *r = p; p = nullptr; if (r) r->release(); }
        __attribute__((always_inline)) ~ImgPin() { reset(); }
        ImgPin(const ImgPin &) = delete;
        ImgPin &operator=(const ImgPin &) = delete;
    };
    struct InputArray {
        std::unique_ptr<ImgRef *[]> p;
        size_t n = 0;
        size_t size() const { return n; }
        bool empty() const { return n == 0; }
        void clear() { p.reset(); n = 0; }
        ImgRef *&operator[](size_t i) { return p.get()[i]; }
        ImgRef *operator[](size_t i) const { return p.get()[i]; }
    };
    InputArray inputs;
    std::vector<D2D1_RECT_F> dirty;
    bool dirty_all = true;
    UINT32 pending_change = 1u /* D2D1_CHANGE_TYPE_PROPERTIES */;

    CustomEffect(Device *d, std::shared_ptr<CustomEffectDesc> cd, ID2D1EffectImpl_ *im, EffectContextImpl *ec, TransformGraphImpl *gr)
        : dev(d), desc(std::move(cd)), impl(im), ectx(ec), graph(gr)
    {
        output.e = this;
        dev->AddRef();
    }
    bool init()
    {
        if (!desc->input_names_vec.empty()) {
            inputs.p = tt::try_make_unique<ImgRef *[]>(desc->input_names_vec.size());
            if (!inputs.p) return false;
            inputs.n = desc->input_names_vec.size();
        }
        UINT32 prop_n = (UINT32)desc->props.size();
        if (!tt::try_vec_grow(entries, (size_t)prop_n + 10u)) return false;
        Entry e;
        for (UINT32 i = 0; i < prop_n; i++) {
            const CustomProp &cp = desc->props[i];
            if (!try_make_entry(e, i, cp.name.c_str(), cp.type) || !try_assign_str(e.str, cp.str)) return false;
            e.ro = false;
            e.size = cp.size;
            memcpy(e.b, cp.init, sizeof e.b);
            entries.push_back(std::move(e));
        }
        own = prop_n;
        if (!try_make_entry(e, P_CLSID, "CLSID", T_CLSID)) return false;
        e.id = desc->clsid;
        entries.push_back(std::move(e));
        if (!try_make_string_entry(e, P_DISPLAYNAME, "DisplayName", desc->display_name)) return false;
        entries.push_back(std::move(e));
        if (!try_make_string_entry(e, P_AUTHOR, "Author", desc->author)) return false;
        entries.push_back(std::move(e));
        if (!try_make_string_entry(e, P_CATEGORY, "Category", desc->category)) return false;
        entries.push_back(std::move(e));
        if (!try_make_string_entry(e, P_DESCRIPTION, "Description", desc->description)) return false;
        entries.push_back(std::move(e));
        if (!try_make_entry(e, P_INPUTS, "Inputs", T_ARRAY, (UINT32)desc->input_names_vec.size()) ||
            !try_build_input_names(desc->input_names_vec, (UINT32)desc->input_names_vec.size(), e.list))
            return false;
        entries.push_back(std::move(e));
        if (!try_make_entry(e, P_CACHED, "Cached", T_BOOL)) return false;
        e.ro = false;
        entries.push_back(std::move(e));
        if (!try_make_entry(e, P_PRECISION, "Precision", T_ENUM)) return false;
        e.ro = false;
        entries.push_back(std::move(e));
        if (!try_make_entry(e, P_MIN_INPUTS, "MinInputs", T_UINT32, desc->min_inputs)) return false;
        entries.push_back(std::move(e));
        if (!try_make_entry(e, P_MAX_INPUTS, "MaxInputs", T_UINT32, desc->max_inputs)) return false;
        entries.push_back(std::move(e));
        return true;
    }
    void publish()
    {
        live_reg_obj(static_cast<ID2D1Effect *>(this), this, this, ObjKind::CustomEffect);
        live_reg_obj(static_cast<ID2D1Image *>(&output), this, this, ObjKind::CustomEffect);
    }
    void unpublish()
    {
        live_unreg(static_cast<ID2D1Effect *>(this));
        live_unreg(static_cast<ID2D1Image *>(&output));
    }
    ~CustomEffect()
    {
        unpublish();
        if (dev) dev->Release();
    }
    static void destroy(void *p)
    {
        auto *self = static_cast<CustomEffect *>(p);
        if (!self) return;
        self->unpublish();
        if (tt_unwind_ending) return;
        {
            tt::UnwindUndo rearm(self, destroy);
            for (Entry &e : self->entries) {
                if (is_iface_prop(e.type)) {
                    tt::IUnknown *u = nullptr;
                    memcpy(&u, e.b, sizeof u);
                    if (u) {
                        memset(e.b, 0, sizeof u);
                        tt::com_release_safe(u);
                    }
                }
            }
            if (ID2D1EffectImpl_ *im = self->impl) {
                self->impl = nullptr;
                tt::com_release_safe(im);
            }
            if (TransformGraphImpl *gr = self->graph) {
                self->graph = nullptr;
                detach_and_release_graph(gr);
            }
            if (EffectContextImpl *ec = self->ectx) {
                self->ectx = nullptr;
                ec->Release();
            }
            while (self->inputs.n) {
                if (ImgRef *item = self->inputs.p[--self->inputs.n]) {
                    self->inputs.p[self->inputs.n] = nullptr;
                    item->release();
                }
            }
            self->inputs.p.reset();
            if (Device *d = self->dev) {
                self->dev = nullptr;
                d->Release();
            }
            rearm.end();
        }
        delete self;
    }
    bool try_addref()
    {
        LONG r = __atomic_load_n(&refs, __ATOMIC_ACQUIRE);
        while (r > 0) {
            if (__atomic_compare_exchange_n(&refs, &r, r + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return true;
        }
        return false;
    }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        GUID g{};
        if (!tt_probe_read_guid(tt_refiid_ptr(iid), &g)) return E_POINTER;
        void *iface = nullptr;
        if (g == IID_IUnknown || g == IID_ID2D1Effect || g == IID_ID2D1Properties) iface = static_cast<ID2D1Effect *>(this);
        else if (g == IID_ID2D1Image || g == IID_ID2D1Resource_) iface = &output;
        else return E_NOINTERFACE;
        HRESULT hr = tt::com_publish(out, iface, this);
        if (SUCCEEDED(hr)) {
            if (QiScope *qs = t_qi_top.get(); g == IID_ID2D1Image && qs) { qs->token = &output; qs->net_refs = 1; }
        }
        return hr;
    }
    ULONG WINAPI AddRef() override
    {
        if (__builtin_expect(t_qi_top.get() != nullptr, 0)) qi_note_addref(&output);
        return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL);
    }
    ULONG WINAPI TT_NOSP Release() override
    {
        if (__builtin_expect(t_qi_top.get() != nullptr, 0)) qi_note_release(&output);
        ULONG r = (ULONG)__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this));
        return r;
    }
    UINT32 WINAPI GetValueSize(UINT32 i) override
    {
        tt::SelfPin<tt::IUnknown> self_pin(static_cast<ID2D1Effect *>(this));
        if (i < own) {
            const CustomProp &cp = desc->props[i];
            if ((cp.type == T_BLOB || cp.type == T_STRING) && cp.get_fn) {
                UINT32 actual = 0;
                HRESULT hr;
                { tt::AppCall ac; hr = cp.get_fn(impl, nullptr, 0, &actual); }
                if (SUCCEEDED(hr)) return actual;
            }
            FLock l(dev->factory);
            if (cp.type == T_BLOB) return 0;
            return PropsT<ID2D1Effect>::GetValueSize(i);
        }
        FLock l(dev->factory);
        return PropsT<ID2D1Effect>::GetValueSize(i);
    }
    HRESULT WINAPI SetValue(UINT32 i, UINT32 type, const BYTE *v, UINT32 n) override
    {
        if (!v || (n && !tt_mem_readable(v, n))) return E_INVALIDARG;
        tt::SelfPin<tt::IUnknown> self_pin(static_cast<ID2D1Effect *>(this));
        if (i < own) {
            const CustomProp &cp = desc->props[i];
            if (type != T_UNKNOWN && type != cp.type) return E_INVALIDARG;
            if (cp.set_fn) {
                HRESULT hr;
                { tt::AppCall ac; hr = cp.set_fn(impl, v, n); }
                if (SUCCEEDED(hr)) {
                    FLock l(dev->factory);
                    pending_change |= 1u /* D2D1_CHANGE_TYPE_PROPERTIES */;
                    dirty_all = true;
                    dirty.clear();
                }
                return hr;
            }
            return E_INVALIDARG;
        }
        bool need_unk = false;
        tt::IUnknown *nu_pre = nullptr;
        {
            BYTE sbuf[64];
            tt::TryBuf vcopy;
            const BYTE *vdata = sbuf;
            if (n) {
                if (n <= sizeof(sbuf)) {
                    if (!tt_probe_peek_copy(sbuf, v, n)) return E_INVALIDARG;
                } else {
                    if (!tt_mem_readable(v, n)) return E_INVALIDARG;
                    if (!vcopy.resize(n)) return E_OUTOFMEMORY;
                    if (!tt_probe_peek_copy(vcopy.data(), v, n)) return E_INVALIDARG;
                    vdata = reinterpret_cast<const BYTE *>(vcopy.data());
                }
            }
            bool need_str = false;
            {
                FLock l(dev->factory);
                Entry *e = find(i);
                if (!e) return D2DERR_INVALID_PROPERTY;
                if (e->ro || (type != T_UNKNOWN && type != e->type)) return E_INVALIDARG;
                if (e->type == T_STRING) {
                    if (n < 2 || (n & 1u)) return E_INVALIDARG;
                    need_str = true;
                } else {
                    if (n != e->size) return E_INVALIDARG;
                    if (is_iface_prop(e->type)) {
                        memcpy(&nu_pre, vdata, sizeof nu_pre);
                        need_unk = true;
                    } else {
                        if (i == P_PRECISION) { UINT32 u; memcpy(&u, vdata, 4); if (u > 5) return E_INVALIDARG; }
                        memcpy(e->b, vdata, n);
                        if (i != P_CACHED) { pending_change |= 1u; dirty_all = true; dirty.clear(); }
                        return S_OK;
                    }
                }
            }
            if (need_str) {
                UINT32 chars = n / 2;
                size_t u16_len = 0;
                while (u16_len < chars) {
                    WCHAR c = 0;
                    memcpy(&c, vdata + u16_len * 2, 2);
                    if (!c) break;
                    u16_len++;
                }
                std::string utf8;
                if (u16_len) {
                    tt::TryBuf u8buf;
                    constexpr size_t CHUNK = 256;
                    WCHAR wbuf[CHUNK + 1];
                    char cbuf[(CHUNK + 1) * 3];
                    for (size_t off = 0; off < u16_len; ) {
                        size_t take = std::min(CHUNK, u16_len - off);
                        memcpy(wbuf, vdata + off * 2, take * 2);
                        if (take == CHUNK && off + take < u16_len && (wbuf[take - 1] & 0xFC00u) == 0xD800u) {
                            memcpy(wbuf + take, vdata + (off + take) * 2, 2);
                            take++;
                        }
                        int got = tt_utf16_to_utf8(wbuf, (int)take, cbuf, (int)sizeof cbuf);
                        if (got > 0 && !u8buf.append(cbuf, (size_t)got)) return E_OUTOFMEMORY;
                        off += take;
                    }
                    if (!tt::can_alloc_hw(u8buf.size()) || !tt_probe_try_resize_str(utf8, u8buf.size()))
                        return E_OUTOFMEMORY;
                    if (u8buf.size()) memcpy(&utf8[0], u8buf.data(), u8buf.size());
                }
                FLock l(dev->factory);
                Entry *e = find(i);
                if (!e || e->ro || e->type != T_STRING) return E_INVALIDARG;
                e->str.swap(utf8);
                if (i != P_CACHED) { pending_change |= 1u; dirty_all = true; dirty.clear(); }
                return S_OK;
            }
        }
        if (need_unk && nu_pre) {
            if (!tt_probe_com_iface(nu_pre, 3, true)) return E_INVALIDARG;
            { tt::AppCall ac; nu_pre->AddRef(); }
        }
        tt::IUnknown *old_unk = nullptr;
        {
            FLock l(dev->factory);
            Entry *e = find(i);
            if (!e || e->ro || !is_iface_prop(e->type) || n != e->size) {
                old_unk = nu_pre;
            } else {
                memcpy(&old_unk, e->b, sizeof old_unk);
                memcpy(e->b, &nu_pre, sizeof nu_pre);
                nu_pre = nullptr;
                if (i != P_CACHED) { pending_change |= 1u; dirty_all = true; dirty.clear(); }
            }
        }
        if (old_unk) tt_com_release_safe_ms(old_unk);
        return nu_pre ? E_INVALIDARG : S_OK;
    }
    HRESULT WINAPI GetValue(UINT32 i, UINT32 type, BYTE *v, UINT32 n) override
    {
        if (!v || (n && !tt_mem_writable(v, n))) return E_INVALIDARG;
        tt::SelfPin<tt::IUnknown> self_pin(static_cast<ID2D1Effect *>(this));
        if (i < own) {
            const CustomProp &cp = desc->props[i];
            if (type != T_UNKNOWN && type != cp.type) { if (n) (void)tt_poke_zero(v, n); return E_INVALIDARG; }
            if (cp.get_fn) {
                if (cp.type != T_BLOB && cp.type != T_STRING && n != cp.size) { if (n) (void)tt_poke_zero(v, n); return E_INVALIDARG; }
                UINT32 actual = 0;
                HRESULT hr;
                { tt::AppCall ac; hr = cp.get_fn(impl, v, n, &actual); }
                return hr;
            }
            if (cp.has_binding) { if (n) (void)tt_poke_zero(v, n); return E_INVALIDARG; }
            if (cp.type == T_BLOB) {
                if (n && !tt_poke_zero(v, n)) return E_INVALIDARG;
                return S_OK;
            }
        }
        auto tmp = n ? tt::try_make_unique<BYTE[]>(n) : nullptr;
        if (n && !tmp) return E_OUTOFMEMORY;
        BYTE dummy = 0;
        BYTE *dst = n ? tmp.get() : &dummy;
        HRESULT hr;
        bool is_iface = false;
        {
            FLock l(dev->factory);
            if (Entry *e = find(i)) is_iface = is_iface_prop(e->type);
            hr = PropsT<ID2D1Effect>::GetValue(i, type, dst, n);
        }
        if (n && (SUCCEEDED(hr) || hr == E_INVALIDARG) && !tt_poke_copy(v, tmp.get(), n)) {
            if (SUCCEEDED(hr) && is_iface && n >= sizeof(tt::IUnknown *)) {
                tt::IUnknown *leaked = nullptr;
                memcpy(&leaked, tmp.get(), sizeof(leaked));
                if (leaked) safe_guest_release(leaked);
            }
            return E_INVALIDARG;
        }
        return hr;
    }
    HRESULT WINAPI GetSubProperties(UINT32 i, ID2D1Properties **out) override
    {
        if (out && !tt_poke_zero(out, sizeof(*out))) return E_POINTER;
        ID2D1Properties *res = nullptr;
        HRESULT hr = S_OK;
        {
            FLock l(dev->factory);
            Entry *e = find(i);
            if (!e) return D2DERR_INVALID_PROPERTY;
            if (i < own) {
                const CustomProp &cp = desc->props[i];
                if (cp.subs.empty()) return D2DERR_NO_SUBPROPERTIES;
                if (!out) return S_OK;
                auto *b = new (std::nothrow) Bag();
                if (!b) return E_OUTOFMEMORY;
                if (!tt::try_vec_grow(b->entries, cp.subs.size())) { b->Release(); return E_OUTOFMEMORY; }
                for (const CustomSubProp &sp : cp.subs) {
                    Entry se;
                    if (!try_make_entry(se, sp.index, sp.name.c_str(), sp.type) || !try_assign_str(se.str, sp.str)) {
                        b->Release();
                        return E_OUTOFMEMORY;
                    }
                    se.size = sp.size;
                    memcpy(se.b, sp.b, sizeof se.b);
                    b->entries.push_back(std::move(se));
                }
                res = b;
            } else {
                hr = PropsT<ID2D1Effect>::GetSubProperties(i, out ? &res : nullptr);
            }
        }
        if (out && SUCCEEDED(hr)) {
            if (!tt_probe_poke_copy(out, &res, sizeof(res))) {
                if (res) res->Release();
                return E_POINTER;
            }
        }
        return hr;
    }
    static void detach_and_release_graph(void *p)
    {
        if (!p || tt_unwind_ending) return;
        auto *g = static_cast<TransformGraphImpl *>(p);
        AdoptPin gp(static_cast<ID2D1TransformGraph_ *>(g));
        g->detach();
    }
    static void input_array_unwind(void *p)
    {
        auto *g = static_cast<InputArray *>(p);
        if (!g || tt_unwind_ending) return;
        if (g->n) {
            tt::UnwindUndo again(g, input_array_unwind);
            while (g->n) {
                if (ImgRef *item = g->p[--g->n]) {
                    g->p[g->n] = nullptr;
                    item->release();
                }
            }
            again.end();
        }
        delete g;
    }
    [[gnu::noinline]] static WINAPI void release_old_input_ms(tt::IUnknown *self_ref, ImgRef *old)
    {
        tt::UnwindUndo self_u(self_ref, [](void *p) { if (p && !tt_unwind_ending) static_cast<tt::IUnknown *>(p)->Release(); });
        old->release();
        self_u.end();
        self_ref->Release();
    }
    [[gnu::noinline]] static WINAPI void set_input_img_ms(CustomEffect *self, UINT32 i, ID2D1Image *img, BOOL invalidate)
    {
        tt::SelfPin<tt::IUnknown> self_pin(static_cast<ID2D1Effect *>(self));
        if (!tt_probe_com_iface(img, 3, true)) return;
        ImgRef *next = new (std::nothrow) ImgRef(nullptr);
        if (!next) return;
        ImgPin next_pin(next);
        { tt::AppCall ac; img->AddRef(); }
        next->img = img;
        ImgRef *old = nullptr;
        {
            FLock l(self->dev->factory);
            if (i < self->inputs.size()) {
                old = self->inputs[i];
                self->inputs[i] = next_pin.detach();
                self->pending_change |= 2u /* D2D1_CHANGE_TYPE_CONTEXT */;
                if (invalidate) { self->dirty_all = true; self->dirty.clear(); }
            }
        }
        next_pin.reset();
        if (old) old->release();
    }
    void WINAPI SetInput(UINT32 i, ID2D1Image *img, BOOL invalidate) override
    {
        if (img) {
            set_input_img_ms(this, i, img, invalidate);
            return;
        }
        ImgRef *old = nullptr;
        {
            FLock l(dev->factory);
            if (i < inputs.size()) {
                old = inputs[i];
                inputs[i] = nullptr;
                pending_change |= 2u /* D2D1_CHANGE_TYPE_CONTEXT */;
                if (invalidate) { dirty_all = true; dirty.clear(); }
                if (old) __atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL);
            }
        }
        if (old) release_old_input_ms(static_cast<ID2D1Effect *>(this), old);
    }
    HRESULT WINAPI SetInputCount(UINT32 n) override
    {
        if (n < desc->min_inputs || n > desc->max_inputs) return E_INVALIDARG;
        size_t need_in = 0;
        if (!tt::checked_mul((size_t)n, sizeof(ImgRef *), &need_in)) return E_OUTOFMEMORY;
        tt::SelfPin<tt::IUnknown> self_pin(static_cast<ID2D1Effect *>(this));
        auto *gone = new (std::nothrow) InputArray();
        if (!gone) return E_OUTOFMEMORY;
        TransformGraphImpl *ng = nullptr;
        TransformGraphImpl *old_g = nullptr;
        {
            std::string in_list;
            if (!try_build_input_names(desc->input_names_vec, n, in_list, need_in)) { delete gone; return E_OUTOFMEMORY; }
            InputArray next_in;
            if (n) {
                next_in.p = tt::try_make_unique<ImgRef *[]>(n);
                if (!next_in.p) { delete gone; return E_OUTOFMEMORY; }
                next_in.n = n;
            }
            ng = new (std::nothrow) TransformGraphImpl(dev, n);
            if (!ng) { delete gone; return E_OUTOFMEMORY; }
            FLock l(dev->factory);
            size_t keep = std::min<size_t>(n, inputs.size());
            for (size_t i = 0; i < keep; i++) { next_in[i] = inputs[i]; inputs[i] = nullptr; }
            *gone = std::move(inputs);
            inputs = std::move(next_in);
            if (Entry *e = find(P_INPUTS)) {
                e->u[0] = n;
                e->list = std::move(in_list);
            }
            dirty_all = true;
            dirty.clear();
            pending_change |= 4u /* D2D1_CHANGE_TYPE_GRAPH */;
            old_g = graph;
            graph = ng;
            ng->AddRef();
        }
        tt::UnwindUndo ng_undo(ng, [](void *p) { if (p && !tt_unwind_ending) ((TransformGraphImpl *)p)->Release(); });
        tt::UnwindUndo old_g_undo(old_g, detach_and_release_graph);
        tt::UnwindUndo gone_undo(gone, input_array_unwind);
        while (gone->n) {
            if (ImgRef *item = gone->p[--gone->n]) {
                gone->p[gone->n] = nullptr;
                item->release();
            }
        }
        gone_undo.end();
        delete gone;
        HRESULT hr = S_OK;
        if (impl) { tt::AppCall ac; hr = impl->SetGraph(ng); }
        ng_undo.end();
        ng->Release();
        old_g_undo.end();
        detach_and_release_graph(old_g);
        return hr;
    }
    void WINAPI GetInput(UINT32 i, ID2D1Image **img) override
    {
        if (!img || !tt_mem_writable(img, sizeof(*img))) return;
        tt::SelfPin<tt::IUnknown> self_pin(static_cast<ID2D1Effect *>(this));
        ImgPin ref_pin;
        {
            FLock l(dev->factory);
            if (i < inputs.size() && inputs[i]) {
                inputs[i]->addref();
                ref_pin.adopt(inputs[i]);
            }
        }
        ID2D1Image *res = (ref_pin.p && ref_pin.p->img) ? ref_pin.p->img : nullptr;
        if (res) {
            { tt::AppCall ac; res->AddRef(); }
            (void)tt::com_publish_guest_owned(img, res);
        } else {
            (void)tt::com_clear(img);
        }
    }
    UINT32 WINAPI GetInputCount() override { FLock l(dev->factory); return (UINT32)inputs.size(); }
    void WINAPI GetOutput(ID2D1Image **img) override
    {
        if (!img) return;
        (void)tt::com_publish(img, static_cast<ID2D1Image *>(&output), this);
    }
};

void custom_effects_destroy(void *p) { delete static_cast<CustomRegistry *>(p); }

HRESULT WINAPI Factory::RegisterEffectFromString(const GUID &clsid, const WCHAR *xml, const void *b, UINT32 n, void *factory_fn)
{
    const GUID *pclsid = tt_refiid_ptr(clsid);
    GUID g;
    if (!pclsid || !tt_peek_copy(&g, pclsid, sizeof(g))) return E_INVALIDARG;
    if (!xml || !factory_fn || !tt_code_callable(factory_fn) || (n && !b)) return E_INVALIDARG;
    if (n && (n > SIZE_MAX / sizeof(PropertyBinding_) || !tt_mem_readable(b, (size_t)n * sizeof(PropertyBinding_)))) return E_INVALIDARG;
    std::u16string xml_u16;
    if (!tt_read_guest_wstr(xml, xml_u16, SIZE_MAX)) return E_INVALIDARG;
    if (desc_of(g)) return E_INVALIDARG;
    auto cd = tt::try_make_shared<CustomEffectDesc>();
    if (!cd) return E_OUTOFMEMORY;
    cd->clsid = g;
    cd->factory = (effect_factory_fn)factory_fn;
    HRESULT hr = parse_effect_xml(tt_u16_to_utf8(xml_u16), *cd);
    if (FAILED(hr)) return hr;
    for (UINT32 i = 0; i < n; i++) {
        PropertyBinding_ bind;
        if (!tt_peek_copy(&bind, (const BYTE *)b + (size_t)i * sizeof(bind), sizeof(bind))) return E_INVALIDARG;
        if (!bind.propertyName) return D2DERR_INVALID_PROPERTY;
        std::u16string bname_u16;
        if (!tt_read_guest_wstr(bind.propertyName, bname_u16, SIZE_MAX)) return E_INVALIDARG;
        if (bind.setFunction && !tt_code_callable((const void *)bind.setFunction)) return E_INVALIDARG;
        if (bind.getFunction && !tt_code_callable((const void *)bind.getFunction)) return E_INVALIDARG;
        std::string bn = tt_u16_to_utf8(bname_u16);
        CustomProp *found = nullptr;
        for (CustomProp &cp : cd->props) if (cp.name == bn) { found = &cp; break; }
        if (!found) return D2DERR_INVALID_PROPERTY;
        found->set_fn = bind.setFunction;
        found->get_fn = bind.getFunction;
        found->has_binding = true;
    }
    FLock l(this);
    if (!custom_effects) {
        custom_effects = new (std::nothrow) CustomRegistry();
        if (!custom_effects) return E_OUTOFMEMORY;
    }
    auto *reg = static_cast<CustomRegistry *>(custom_effects);
    for (auto &existing : reg->list) {
        if (existing->clsid == g) {
            existing->reg_refs++;
            return S_OK;
        }
    }
    if (!tt::try_vec_grow(reg->list, reg->list.size() + 1u)) return E_OUTOFMEMORY;
    reg->list.push_back(std::move(cd));
    return S_OK;
}
HRESULT WINAPI Factory::RegisterEffectFromStream(const GUID &clsid, tt::IUnknown *stream, const void *b, UINT32 n, void *factory_fn)
{
    const GUID *pclsid = tt_refiid_ptr(clsid);
    GUID clsid_v;
    if (!pclsid || !tt_peek_copy(&clsid_v, pclsid, sizeof clsid_v)) return E_INVALIDARG;
    void *read_raw = nullptr;
    if (!stream || !tt_peek_com_slot(stream, 3, &read_raw) || !factory_fn || !tt_code_callable(factory_fn) || (n && !b))
        return E_INVALIDARG;
    tt::SelfPin<tt::IUnknown> self_pin(static_cast<ID2D1Factory1 *>(this));
    auto *buf = new (std::nothrow) tt::TryBuf();
    if (!buf) return E_OUTOFMEMORY;
    tt::UnwindUndo bu(buf, [](void *p) { delete (tt::TryBuf *)p; });
    struct ReadStage { ULONG got; BYTE chunk[4096]; };
    auto *st = (ReadStage *)tt_heap_alloc(sizeof(ReadStage), true);
    if (!st) { bu.end(); delete buf; return E_OUTOFMEMORY; }
    tt::UnwindUndo gu(st, tt_heap_free);
    typedef HRESULT (WINAPI *read_fn)(tt::IUnknown *, void *, ULONG, ULONG *);
    auto fn_read = (read_fn)read_raw;
    HRESULT hr = S_OK;
    for (;;) {
        st->got = 0;
        { tt::AppCall ac; hr = fn_read(stream, st->chunk, 4096, &st->got); }
        if (FAILED(hr)) break;
        ULONG got = st->got;
        if (got > 4096) got = 4096;
        if (got && !buf->append(st->chunk, got)) { hr = E_OUTOFMEMORY; break; }
        if (!got || hr == S_FALSE) { hr = S_OK; break; }
    }
    gu.end();
    tt_heap_free(st);
    if (FAILED(hr)) { bu.end(); delete buf; return hr; }
    const BYTE *d = (const BYTE *)buf->data();
    size_t sz = buf->size();
    std::u16string u16;
    if (sz >= 2 && d[0] == 0xFF && d[1] == 0xFE) {
        size_t chars = (sz - 2) / 2;
        if (!tt::try_str_reserve(u16, chars)) { bu.end(); delete buf; return E_OUTOFMEMORY; }
        for (size_t i = 0; i < chars; i++)
            u16.push_back((char16_t)(d[2 + i * 2] | ((uint16_t)d[2 + i * 2 + 1] << 8)));
    } else if (sz >= 2 && d[0] == 0xFE && d[1] == 0xFF) {
        size_t chars = (sz - 2) / 2;
        if (!tt::try_str_reserve(u16, chars)) { bu.end(); delete buf; return E_OUTOFMEMORY; }
        for (size_t i = 0; i < chars; i++)
            u16.push_back((char16_t)(((uint16_t)d[2 + i * 2] << 8) | d[2 + i * 2 + 1]));
    } else {
        if (sz >= 3 && d[0] == 0xEF && d[1] == 0xBB && d[2] == 0xBF) { d += 3; sz -= 3; }
        if (sz >= 4 && d[1] == 0 && d[3] == 0 && (sz & 1u) == 0) {
            size_t chars = sz / 2;
            if (!tt::try_str_reserve(u16, chars)) { bu.end(); delete buf; return E_OUTOFMEMORY; }
            for (size_t i = 0; i < chars; i++)
                u16.push_back((char16_t)(d[i * 2] | ((uint16_t)d[i * 2 + 1] << 8)));
        } else {
            if (!tt::try_str_reserve(u16, sz)) { bu.end(); delete buf; return E_OUTOFMEMORY; }
            for (size_t i = 0; i < sz; ) {
                uint32_t cp = d[i];
                if (cp < 0x80u) { u16.push_back((char16_t)cp); i++; }
                else if ((cp & 0xE0u) == 0xC0u && i + 1 < sz && (d[i + 1] & 0xC0u) == 0x80u) {
                    cp = ((cp & 0x1Fu) << 6) | (d[i + 1] & 0x3Fu);
                    u16.push_back((char16_t)cp); i += 2;
                } else if ((cp & 0xF0u) == 0xE0u && i + 2 < sz && (d[i + 1] & 0xC0u) == 0x80u && (d[i + 2] & 0xC0u) == 0x80u) {
                    cp = ((cp & 0x0Fu) << 12) | ((d[i + 1] & 0x3Fu) << 6) | (d[i + 2] & 0x3Fu);
                    u16.push_back((char16_t)cp); i += 3;
                } else if ((cp & 0xF8u) == 0xF0u && i + 3 < sz && (d[i + 1] & 0xC0u) == 0x80u && (d[i + 2] & 0xC0u) == 0x80u && (d[i + 3] & 0xC0u) == 0x80u) {
                    cp = ((cp & 0x07u) << 18) | ((d[i + 1] & 0x3Fu) << 12) | ((d[i + 2] & 0x3Fu) << 6) | (d[i + 3] & 0x3Fu);
                    if (cp >= 0x10000u && cp <= 0x10FFFFu) {
                        cp -= 0x10000u;
                        u16.push_back((char16_t)(0xD800u + (cp >> 10)));
                        u16.push_back((char16_t)(0xDC00u + (cp & 0x3FFu)));
                    } else u16.push_back((char16_t)0xFFFDu);
                    i += 4;
                } else { u16.push_back((char16_t)0xFFFDu); i++; }
            }
        }
    }
    bu.end();
    delete buf;
    return this->RegisterEffectFromString(clsid_v, (const WCHAR *)u16.c_str(), b, n, factory_fn);
}
HRESULT WINAPI Factory::UnregisterEffect(const GUID &clsid)
{
    GUID g{};
    if (!tt_probe_read_guid(tt_refiid_ptr(clsid), &g)) return E_INVALIDARG;
    FLock l(this);
    auto *reg = static_cast<CustomRegistry *>(custom_effects);
    if (!reg) return D2DERR_EFFECT_IS_NOT_REGISTERED;
    for (auto it = reg->list.begin(); it != reg->list.end(); ++it) {
        if ((*it)->clsid == g) {
            if (--(*it)->reg_refs == 0) reg->list.erase(it);
            return S_OK;
        }
    }
    return D2DERR_EFFECT_IS_NOT_REGISTERED;
}

HRESULT effect_create(Device *d, const GUID &clsid, tt::IUnknown **out, std::shared_ptr<VertexBufferCache> vb_cache)
{
    if (!tt::com_clear(out)) return E_POINTER;
    GUID g{};
    if (!tt_probe_read_guid(tt_refiid_ptr(clsid), &g)) return E_INVALIDARG;
    if (const EffectDesc *k = desc_of(g)) {
        auto *e = new (std::nothrow) Effect(d, *k);
        if (!e) return E_OUTOFMEMORY;
        if (e->entries.size() < (size_t)k->count + 10u || e->inputs.size() != k->inputs) {
            e->Release();
            return E_OUTOFMEMORY;
        }
        e->publish();
        return tt::com_publish_owned(out, static_cast<tt::IUnknown *>(static_cast<ID2D1Effect *>(e)), e);
    }
    struct CreateState {
        std::shared_ptr<CustomEffectDesc> cd;
        std::shared_ptr<VertexBufferCache> vb;
    };
    tt::Box<CreateState> st;
    if (!st) return E_OUTOFMEMORY;
    st->vb = std::move(vb_cache);
    {
        FLock l(d->factory);
        if (auto *reg = static_cast<CustomRegistry *>(d->factory->custom_effects))
            for (const auto &it : reg->list) if (it->clsid == g) { st->cd = it; break; }
    }
    if (!st->cd) {
        TT_FIXME("d2d1: effect %s is not implemented\n", tt_guid_format_a(g, false, false).c_str());
        return (HRESULT)0x80070490u; /* HRESULT_FROM_WIN32(ERROR_NOT_FOUND) */
    }
    tt::SelfPin<tt::IUnknown> d_pin(static_cast<ID2D1Device1 *>(d));
    tt::IUnknown *unk = nullptr;
    HRESULT hr;
    { tt::AppCall ac; hr = st->cd->factory(&unk); }
    if (FAILED(hr) || !unk) return FAILED(hr) ? hr : E_FAIL;
    if (!tt_probe_com_iface(unk, 3, true)) return E_NOINTERFACE;
    GuestPin unk_pin(unk);
    ID2D1EffectImpl_ *impl = nullptr;
    hr = qi_guest_local(unk, IID_ID2D1EffectImpl_, (void **)&impl);
    if (FAILED(hr) || !impl) return FAILED(hr) ? hr : E_NOINTERFACE;
    if (!probe_qi_iface(impl, 6)) return E_INVALIDARG;
    GuestPin impl_pin(impl);
    unk_pin.reset();
    auto *ectx = new (std::nothrow) EffectContextImpl(d, std::move(st->vb), 96.0f, 96.0f);
    auto *graph = new (std::nothrow) TransformGraphImpl(d, (UINT32)st->cd->input_names_vec.size());
    if (!ectx || !graph) {
        if (ectx) ectx->Release();
        if (graph) graph->Release();
        return E_OUTOFMEMORY;
    }
    auto *ce = new (std::nothrow) CustomEffect(d, std::move(st->cd), impl, ectx, graph);
    if (!ce) {
        graph->Release();
        ectx->Release();
        return E_OUTOFMEMORY;
    }
    impl_pin.detach();
    AdoptPin ce_pin(static_cast<ID2D1Effect *>(ce));
    if (!ce->init()) return E_OUTOFMEMORY;
    { tt::AppCall ac; hr = impl->Initialize(ectx, graph); }
    if (FAILED(hr)) return hr;
    ce->publish();
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), static_cast<tt::IUnknown *>(static_cast<ID2D1Effect *>(ce)))) return E_POINTER;
    ce_pin.detach();
    return S_OK;
}

/* ---- ID2D1Factory1 ---- */
HRESULT Factory::GetRegisteredEffects(GUID *out, UINT32 n, UINT32 *returned, UINT32 *registered)
{
    if (returned && !tt_mem_writable(returned, sizeof *returned)) return E_INVALIDARG;
    if (registered && !tt_mem_writable(registered, sizeof *registered)) return E_INVALIDARG;
    std::vector<GUID> list;
    UINT32 total = 0;
    {
        FLock l(this);
        auto *reg = static_cast<CustomRegistry *>(custom_effects);
        UINT32 custom_n = reg ? (UINT32)reg->list.size() : 0;
        total = EFFECTS + custom_n;
        UINT32 k = out ? std::min(n, total) : 0;
        if (k) {
            if (!tt::try_vec_grow(list, k)) return E_OUTOFMEMORY;
            for (UINT32 i = 0; i < k; i++)
                list.push_back(i < EFFECTS ? effects[i].clsid : reg->list[i - EFFECTS]->clsid);
        }
    }
    if (!list.empty() && !tt_probe_poke_copy(out, list.data(), list.size() * sizeof(GUID))) return E_INVALIDARG;
    UINT32 ret_n = (UINT32)list.size();
    if (returned && !tt::com_poke_u32_ms(returned, ret_n)) return E_INVALIDARG;
    if (registered && !tt::com_poke_u32_ms(registered, total)) return E_INVALIDARG;
    return out && list.size() < total ? D2DERR_INSUFFICIENT_BUFFER : S_OK;
}
/* Windows' object has the types and sub-properties of an effect, but no values, and is one per effect */
HRESULT Factory::GetEffectProperties(const GUID &clsid, tt::IUnknown **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    GUID g{};
    if (!tt_probe_read_guid(tt_refiid_ptr(clsid), &g)) return E_INVALIDARG;
    const EffectDesc *d = desc_of(g);
    if (d) {
        tt::IUnknown *res = nullptr;
        {
            FLock l(this);
            if (effect_props.size() < EFFECTS) {
                if (!tt::try_vec_grow(effect_props, EFFECTS)) return E_OUTOFMEMORY;
                effect_props.resize(EFFECTS, nullptr);
            }
            tt::IUnknown *&p = effect_props[d - effects];
            if (!p) {
                auto *b = new (std::nothrow) Bag();
                if (!b) return E_OUTOFMEMORY;
                if (!try_effect_entries(*d, b->entries)) { b->Release(); return E_OUTOFMEMORY; }
                b->own = d->count;
                for (UINT32 i = 0; i < b->own; i++) memset(b->entries[i].b, 0, sizeof b->entries[i].b);
                p = b;
            }
            p->AddRef();
            res = p;
        }
        return tt::com_publish_owned(out, res);
    }
    std::shared_ptr<CustomEffectDesc> cd;
    {
        FLock l(this);
        if (auto *reg = static_cast<CustomRegistry *>(custom_effects))
            for (const auto &it : reg->list) if (it->clsid == g) { cd = it; break; }
    }
    if (!cd) return (HRESULT)0x80070490;   /* HRESULT_FROM_WIN32(ERROR_NOT_FOUND) */
    auto *b = new (std::nothrow) Bag();
    if (!b) return E_OUTOFMEMORY;
    b->own = (UINT32)cd->props.size();
    if (!tt::try_vec_grow(b->entries, (size_t)b->own + 10u)) { b->Release(); return E_OUTOFMEMORY; }
    Entry e;
    for (UINT32 i = 0; i < b->own; i++) {
        if (!try_make_entry(e, i, cd->props[i].name.c_str(), cd->props[i].type)) { b->Release(); return E_OUTOFMEMORY; }
        e.size = cd->props[i].size;
        b->entries.push_back(std::move(e));
    }
    if (!try_make_entry(e, P_CLSID, "CLSID", T_CLSID)) { b->Release(); return E_OUTOFMEMORY; }
    e.id = cd->clsid;
    b->entries.push_back(std::move(e));
    if (!try_make_string_entry(e, P_DISPLAYNAME, "DisplayName", cd->display_name)) { b->Release(); return E_OUTOFMEMORY; }
    b->entries.push_back(std::move(e));
    if (!try_make_string_entry(e, P_AUTHOR, "Author", cd->author)) { b->Release(); return E_OUTOFMEMORY; }
    b->entries.push_back(std::move(e));
    if (!try_make_string_entry(e, P_CATEGORY, "Category", cd->category)) { b->Release(); return E_OUTOFMEMORY; }
    b->entries.push_back(std::move(e));
    if (!try_make_string_entry(e, P_DESCRIPTION, "Description", cd->description)) { b->Release(); return E_OUTOFMEMORY; }
    b->entries.push_back(std::move(e));
    if (!try_make_entry(e, P_INPUTS, "Inputs", T_ARRAY, (UINT32)cd->input_names_vec.size()) ||
        !try_build_input_names(cd->input_names_vec, (UINT32)cd->input_names_vec.size(), e.list)) {
        b->Release();
        return E_OUTOFMEMORY;
    }
    b->entries.push_back(std::move(e));
    if (!try_make_entry(e, P_CACHED, "Cached", T_BOOL)) { b->Release(); return E_OUTOFMEMORY; }
    b->entries.push_back(std::move(e));
    if (!try_make_entry(e, P_PRECISION, "Precision", T_ENUM)) { b->Release(); return E_OUTOFMEMORY; }
    b->entries.push_back(std::move(e));
    if (!try_make_entry(e, P_MIN_INPUTS, "MinInputs", T_UINT32, cd->min_inputs)) { b->Release(); return E_OUTOFMEMORY; }
    b->entries.push_back(std::move(e));
    if (!try_make_entry(e, P_MAX_INPUTS, "MaxInputs", T_UINT32, cd->max_inputs)) { b->Release(); return E_OUTOFMEMORY; }
    b->entries.push_back(std::move(e));
    return tt::com_publish_owned(out, static_cast<tt::IUnknown *>(b), b);
}

static CustomEffect *custom_effect_pin(tt::IUnknown *o)
{
    return live_pin<CustomEffect>(o, ObjKind::CustomEffect).detach();
}
static Factory *custom_effect_factory(CustomEffect *ce)
{
    return ce->dev->factory;
}
bool is_custom_effect(tt::IUnknown *o)
{
    tt::ComPtr<CustomEffect> ce(custom_effect_pin(o));
    return ce.get() != nullptr;
}

/* the custom effects being bounded / drawn on this fiber. A fault unwinding past guards cuts the stack back through
 * their tt_unwind_entry, whose obj is the depth before the push (no stack address); nests deeper than the entry array
 * are cut by an outer guard's entry */
static tt::FiberObj<std::vector<const CustomEffect *>> tl_ce_bounds, tl_ce_draw;
static void ce_bounds_cut(void *k) { if (auto *v = tl_ce_bounds.peek(); v && v->size() > (size_t)(uintptr_t)k) v->resize((size_t)(uintptr_t)k); }
static void ce_draw_cut(void *k) { if (auto *v = tl_ce_draw.peek(); v && v->size() > (size_t)(uintptr_t)k) v->resize((size_t)(uintptr_t)k); }
struct EffectCycleGuard {
    tt::FiberObj<std::vector<const CustomEffect *>> *slot;
    size_t depth;
    bool ok;
    tt_unwind_entry on_unwind;
    static void *prep(tt::FiberObj<std::vector<const CustomEffect *>> &sl, const CustomEffect *p, size_t *out_depth, bool *out_ok)
    {
        auto *v = sl.get();
        if (!v) { *out_depth = 0; *out_ok = false; return (void *)(uintptr_t)SIZE_MAX; }
        size_t d = v->size();
        *out_depth = d;
        *out_ok = !tt_stack_ends(65536) && std::find(v->begin(), v->end(), p) == v->end() && tt::try_vec_grow(*v, d + 1u);
        if (*out_ok) { v->push_back(p); return (void *)(uintptr_t)d; }
        return (void *)(uintptr_t)SIZE_MAX;
    }
    __attribute__((always_inline)) EffectCycleGuard(tt::FiberObj<std::vector<const CustomEffect *>> &slot_, void (*cut)(void *), const CustomEffect *p)
        : slot(&slot_), depth(0), ok(false), on_unwind(prep(slot_, p, &depth, &ok), cut) {}
    __attribute__((always_inline)) ~EffectCycleGuard()
    {
        if (ok) {
            if (auto *v = slot->peek(); v && v->size() > depth) v->resize(depth);
        }
    }
};

static D2D1_RECT_L_ rectf_to_rectl(const D2D1_RECT_F &r)
{
    auto clamp_i = [](float v) -> int32_t {
        if (!isfinite(v)) return v < 0 ? INT32_MIN : INT32_MAX;
        if (v < (float)INT32_MIN) return INT32_MIN;
        if (v > (float)INT32_MAX) return INT32_MAX;
        return (int32_t)v;
    };
    return { clamp_i(floorf(r.left)), clamp_i(floorf(r.top)), clamp_i(ceilf(r.right)), clamp_i(ceilf(r.bottom)) };
}
static HRESULT custom_input_rectl(const EffectHost &h, ID2D1Image *img, D2D1_RECT_L_ *out)
{
    *out = { 0, 0, 0, 0 };
    if (!img) return S_OK;
    if (auto b = bitmap_of(img, h.dev->factory)) {
        if (b->dev->factory != h.dev->factory) return D2DERR_WRONG_FACTORY;
        if (b->dev->dev != h.dev->dev) return D2DERR_WRONG_RESOURCE_DOMAIN;
        *out = { 0, 0, (int32_t)b->w, (int32_t)b->h };
        return S_OK;
    }
    D2D1_RECT_F r = {};
    HRESULT hr = E_INVALIDARG;
    if (auto e = effect_of(img)) {
        tt::CallRefs refs;
        Effect *ep = e.get();
        refs.hold(e.ref_obj, pin_release_v);
        e.detach();
        FLock l(h.dev->factory);
        hr = effect_bounds(h, ep, &r);
    } else if (is_custom_effect(img)) {
        hr = custom_effect_bounds(h, img, &r);
    } else if (auto cl = list_of(img)) {
        tt::CallRefs refs;
        CommandList *clp = cl.get();
        refs.hold(cl.ref_obj, pin_release_v);
        cl.detach();
        if (clp->dev->factory != h.dev->factory) return D2DERR_WRONG_FACTORY;
        if (clp->dev->dev != h.dev->dev) return D2DERR_WRONG_RESOURCE_DOMAIN;
        FLock l(h.dev->factory);
        hr = list_bounds(clp, IDENTITY, h.dpix, h.dpiy, &r);
    }
    if (FAILED(hr)) return hr;
    *out = rectf_to_rectl(r);
    return S_OK;
}

HRESULT custom_effect_bounds(const EffectHost &h, tt::IUnknown *o, D2D1_RECT_F *out)
{
    CustomEffect *ce = custom_effect_pin(o);
    if (!ce) return E_INVALIDARG;
    AdoptPin ce_pin(static_cast<ID2D1Effect *>(ce));
    if (!out) return E_INVALIDARG;
    if (ce->dev->factory != h.dev->factory) return D2DERR_WRONG_FACTORY;
    EffectCycleGuard cg(tl_ce_bounds, ce_bounds_cut, ce);
    if (!cg.ok) return D2DERR_CYCLIC_GRAPH;
    UINT32 pending = 0;
    float live_dx = h.pixels ? 96.0f : h.dpix;
    float live_dy = h.pixels ? 96.0f : h.dpiy;
    {
        FLock l(ce->dev->factory);
        if (ce->ectx && (ce->ectx->dpix_ != live_dx || ce->ectx->dpiy_ != live_dy)) {
            ce->ectx->dpix_ = live_dx;
            ce->ectx->dpiy_ = live_dy;
            ce->pending_change |= 2u /* D2D1_CHANGE_TYPE_CONTEXT */;
        }
        pending = ce->pending_change;
        ce->pending_change = 0;
    }
    if (ce->impl) {
        HRESULT hr;
        { tt::AppCall ac; hr = ce->impl->PrepareForRender(pending); }
        if (FAILED(hr)) return hr;
    }
    bool passthrough = false;
    UINT32 passthrough_idx = 0;
    TransformGraphImpl::NodeRef *nr_raw = nullptr;
    CustomEffect::ImgPin pt_pin;
    {
        FLock l(ce->dev->factory);
        if (ce->graph) ce->graph->snapshot(&passthrough, &passthrough_idx, &nr_raw);
        if (passthrough && passthrough_idx < ce->inputs.size() && ce->inputs[passthrough_idx]) {
            ce->inputs[passthrough_idx]->addref();
            pt_pin.adopt(ce->inputs[passthrough_idx]);
        }
    }
    NodePin nr_pin(nr_raw);
    if (passthrough && pt_pin.p) {
        D2D1_RECT_L_ ir{};
        HRESULT hr = custom_input_rectl(h, pt_pin.p->img, &ir);
        pt_pin.reset();
        if (FAILED(hr)) return hr;
        D2D1_RECT_F r = { (float)ir.left / (float)h.sx(), (float)ir.top / (float)h.sy(), (float)ir.right / (float)h.sx(), (float)ir.bottom / (float)h.sy() };
        if (!tt_probe_poke_copy(out, &r, sizeof(r))) return E_POINTER;
        return S_OK;
    }
    pt_pin.reset();
    ID2D1Transform *tr = nullptr;
    HRESULT qi_hr = E_NOINTERFACE;
    if (nr_pin.p && nr_pin.p->node) {
        qi_hr = qi_guest_local(nr_pin.p->node, IID_ID2D1Transform, (void **)&tr);
    }
    if (SUCCEEDED(qi_hr) && tr) {
        if (!probe_qi_iface(tr, 7)) return E_INVALIDARG;
        GuestPin tr_pin(tr);
        nr_pin.reset();
        UINT32 n = 0;
        { tt::AppCall ac; n = tr->GetInputCount(); }
        size_t rect_bytes = 0;
        if (n && !tt::checked_mul((size_t)n, sizeof(D2D1_RECT_L_), &rect_bytes)) return E_OUTOFMEMORY;
        auto *in_rects = n ? (D2D1_RECT_L_ *)tt_heap_alloc(rect_bytes, true) : nullptr;
        if (n && !in_rects) return E_OUTOFMEMORY;
        tt::UnwindUndo r_undo(in_rects, [](void *x) { if (x) tt_heap_free(x); });
        auto *in_opaque = n ? (D2D1_RECT_L_ *)tt_heap_alloc(rect_bytes, true) : nullptr;
        if (n && !in_opaque) { r_undo.end(); tt_heap_free(in_rects); return E_OUTOFMEMORY; }
        tt::UnwindUndo o_undo(in_opaque, [](void *x) { if (x) tt_heap_free(x); });
        if (n) {
            auto *inputs_box = new (std::nothrow) CustomEffect::InputArray();
            if (!inputs_box) { o_undo.end(); tt_heap_free(in_opaque); r_undo.end(); tt_heap_free(in_rects); return E_OUTOFMEMORY; }
            tt::UnwindUndo in_undo(inputs_box, CustomEffect::input_array_unwind);
            UINT32 copy_n = 0;
            {
                FLock l(ce->dev->factory);
                copy_n = (UINT32)std::min<size_t>(n, ce->inputs.size());
                if (copy_n) {
                    inputs_box->p = tt::try_make_unique<CustomEffect::ImgRef *[]>(copy_n);
                    if (!inputs_box->p) { in_undo.end(); CustomEffect::input_array_unwind(inputs_box); o_undo.end(); tt_heap_free(in_opaque); r_undo.end(); tt_heap_free(in_rects); return E_OUTOFMEMORY; }
                    inputs_box->n = copy_n;
                    for (UINT32 i = 0; i < copy_n; i++) {
                        if (CustomEffect::ImgRef *ir = ce->inputs[i]) { ir->addref(); inputs_box->p[i] = ir; }
                    }
                }
            }
            for (UINT32 i = 0; i < copy_n; i++) {
                ID2D1Image *in_img = (*inputs_box)[i] ? (*inputs_box)[i]->img : nullptr;
                HRESULT hr = custom_input_rectl(h, in_img, &in_rects[i]);
                if (FAILED(hr)) { in_undo.end(); CustomEffect::input_array_unwind(inputs_box); o_undo.end(); tt_heap_free(in_opaque); r_undo.end(); tt_heap_free(in_rects); return hr; }
            }
            in_undo.end();
            CustomEffect::input_array_unwind(inputs_box);
        }
        D2D1_RECT_L_ out_r{}, out_op{};
        HRESULT hr;
        {
            tt::AppCall ac;
            hr = tr->MapInputRectsToOutputRect(in_rects, in_opaque, n, &out_r, &out_op);
        }
        o_undo.end();
        if (in_opaque) tt_heap_free(in_opaque);
        r_undo.end();
        if (in_rects) tt_heap_free(in_rects);
        tr_pin.reset();
        if (FAILED(hr)) return hr;
        D2D1_RECT_F r = { (float)out_r.left / (float)h.sx(), (float)out_r.top / (float)h.sy(), (float)out_r.right / (float)h.sx(), (float)out_r.bottom / (float)h.sy() };
        if (!tt_probe_poke_copy(out, &r, sizeof(r))) return E_POINTER;
        return S_OK;
    }
    D2D1_RECT_F zero = { 0, 0, 0, 0 };
    if (!tt_probe_poke_copy(out, &zero, sizeof(zero))) return E_POINTER;
    return S_OK;
}

HRESULT custom_effect_draw(ID2D1DeviceContext *dc, const EffectHost &h, tt::IUnknown *o, D2D1_POINT_2F offset,
                           const D2D1_RECT_F *rect, UINT32 interp, UINT32 composite)
{
    CustomEffect *ce = custom_effect_pin(o);
    if (!ce) return E_INVALIDARG;
    AdoptPin ce_pin(static_cast<ID2D1Effect *>(ce));
    if (ce->dev->factory != h.dev->factory) return D2DERR_WRONG_FACTORY;
    if (ce->dev->dev != h.dev->dev) return D2DERR_WRONG_RESOURCE_DOMAIN;
    EffectCycleGuard cg(tl_ce_draw, ce_draw_cut, ce);
    if (!cg.ok) return D2DERR_CYCLIC_GRAPH;
    UINT32 pending = 0;
    float live_dx = h.pixels ? 96.0f : h.dpix;
    float live_dy = h.pixels ? 96.0f : h.dpiy;
    {
        FLock l(ce->dev->factory);
        if (ce->ectx && (ce->ectx->dpix_ != live_dx || ce->ectx->dpiy_ != live_dy)) {
            ce->ectx->dpix_ = live_dx;
            ce->ectx->dpiy_ = live_dy;
            ce->pending_change |= 2u /* D2D1_CHANGE_TYPE_CONTEXT */;
        }
        pending = ce->pending_change;
        ce->pending_change = 0;
        ce->dirty.clear();
        ce->dirty_all = false;
    }
    if (ce->impl) {
        HRESULT hr;
        { tt::AppCall ac; hr = ce->impl->PrepareForRender(pending); }
        if (FAILED(hr)) return hr;
    }
    bool passthrough = false;
    UINT32 passthrough_idx = 0;
    TransformGraphImpl::NodeRef *nr0 = nullptr;
    CustomEffect::ImgPin pt_pin;
    {
        FLock l(ce->dev->factory);
        if (ce->graph) ce->graph->snapshot(&passthrough, &passthrough_idx, &nr0);
        if (passthrough && passthrough_idx < ce->inputs.size() && ce->inputs[passthrough_idx]) {
            ce->inputs[passthrough_idx]->addref();
            pt_pin.adopt(ce->inputs[passthrough_idx]);
        }
    }
    bool has_out = nr0 && nr0->node;
    if (nr0) nr0->release();
    if (passthrough) {
        if (pt_pin.p && pt_pin.p->img) dc->DrawImage(pt_pin.p->img, &offset, rect, interp, composite);
        pt_pin.reset();
        return S_OK;
    }
    pt_pin.reset();
    if (!has_out) return S_OK;
    D2D1_RECT_F bounds = {};
    HRESULT hr = custom_effect_bounds(h, o, &bounds);
    if (FAILED(hr)) return hr;
    /* Re-snapshot output node after bounds/PrepareForRender in case graph changed. */
    TransformGraphImpl::NodeRef *nr_raw = nullptr;
    {
        FLock l(ce->dev->factory);
        if (ce->graph) ce->graph->snapshot(nullptr, nullptr, &nr_raw);
    }
    NodePin nr_pin(nr_raw);
    if (!nr_pin.p || !nr_pin.p->node) return S_OK;
    D2D1_RECT_L_ out_r = rectf_to_rectl(rect ? *rect : bounds);
    ID2D1Transform *tr = nullptr;
    HRESULT qi_hr = qi_guest_local(nr_pin.p->node, IID_ID2D1Transform, (void **)&tr);
    if (SUCCEEDED(qi_hr) && tr) {
        if (!probe_qi_iface(tr, 7)) return E_INVALIDARG;
        GuestPin tr_pin(tr);
        UINT32 n = 0;
        { tt::AppCall ac; n = tr->GetInputCount(); }
        size_t req_bytes = 0;
        if (n && !tt::checked_mul((size_t)n, sizeof(D2D1_RECT_L_), &req_bytes)) return E_OUTOFMEMORY;
        auto *req = n ? (D2D1_RECT_L_ *)tt_heap_alloc(req_bytes, true) : nullptr;
        if (n && !req) return E_OUTOFMEMORY;
        tt::UnwindUndo g_undo(req, [](void *x) { if (x) tt_heap_free(x); });
        {
            tt::AppCall ac;
            hr = tr->MapOutputRectToInputRects(&out_r, req, n);
        }
        g_undo.end();
        if (req) tt_heap_free(req);
        tr_pin.reset();
        if (FAILED(hr)) return hr;
    }
    ID2D1SourceTransform *st = nullptr;
    qi_hr = qi_guest_local(nr_pin.p->node, IID_ID2D1SourceTransform, (void **)&st);
    if (SUCCEEDED(qi_hr) && st) {
        if (!probe_qi_iface(st, 9)) return E_INVALIDARG;
        GuestPin st_pin(st);
        int64_t w = (int64_t)out_r.right - (int64_t)out_r.left;
        int64_t ht = (int64_t)out_r.bottom - (int64_t)out_r.top;
        if (w > 0 && ht > 0) {
            int64_t bw64 = std::min<int64_t>(w, MAX_BITMAP), bh64 = std::min<int64_t>(ht, MAX_BITMAP);
            UINT32 bw = (UINT32)bw64, bh = (UINT32)bh64;
            Bitmap *tmp = nullptr;
            D2D1_PIXEL_FORMAT pf = { DXGI_FORMAT_B8G8R8A8_UNORM_, D2D1_ALPHA_MODE_PREMULTIPLIED };
            hr = bitmap_create(ce->dev, { bw, bh }, nullptr, 0, pf, h.dpix, h.dpiy, 0, &tmp);
            if (SUCCEEDED(hr)) {
                AdoptPin tmp_pin(static_cast<ID2D1Bitmap1 *>(tmp));
                D2D1_RECT_L_ dr = { out_r.left, out_r.top, (int32_t)((int64_t)out_r.left + bw64), (int32_t)((int64_t)out_r.top + bh64) };
                { tt::AppCall ac; hr = st->Draw(tmp, &dr, { 0, 0 }); }
                if (SUCCEEDED(hr)) dc->DrawImage(tmp, &offset, nullptr, interp, composite);
            }
        }
        return hr;
    }
    if (nr_pin.p->draw_info) {
        void *custom_ps = nullptr;
        Bitmap *in0 = nullptr;
        {
            FLock l(ce->dev->factory);
            if (nr_pin.p->draw_info->has_ps_) {
                for (const auto &s : ce->dev->loaded_shaders)
                    if (s.id == nr_pin.p->draw_info->ps_id_) { custom_ps = s.ps; break; }
            }
            if (!ce->inputs.empty() && ce->inputs[0] && ce->inputs[0]->img) {
                in0 = bitmap_of(ce->inputs[0]->img, ce->dev->factory).detach();
            }
        }
        tt::UnwindUndo in0_u(static_cast<ID2D1Bitmap1 *>(in0), [](void *p) { if (p) static_cast<ID2D1Bitmap1 *>(p)->Release(); });
        if (in0) {
            if (in0->dev->factory != ce->dev->factory) { in0_u.end(); in0->Release(); return D2DERR_WRONG_FACTORY; }
            if (in0->dev->dev != ce->dev->dev) { in0_u.end(); in0->Release(); return D2DERR_WRONG_RESOURCE_DOMAIN; }
        }
        int64_t w = (int64_t)out_r.right - (int64_t)out_r.left;
        int64_t ht = (int64_t)out_r.bottom - (int64_t)out_r.top;
        if (custom_ps && w > 0 && ht > 0) {
            UINT32 bw = (UINT32)std::min<int64_t>(w, MAX_BITMAP), bh = (UINT32)std::min<int64_t>(ht, MAX_BITMAP);
            Bitmap *tmp = nullptr;
            D2D1_PIXEL_FORMAT pf = { DXGI_FORMAT_B8G8R8A8_UNORM_, D2D1_ALPHA_MODE_PREMULTIPLIED };
            hr = bitmap_create(ce->dev, { bw, bh }, nullptr, 0, pf, h.dpix, h.dpiy, D2D1_BITMAP_OPTIONS_TARGET, &tmp);
            if (SUCCEEDED(hr)) {
                tt::UnwindUndo tmp_u(static_cast<ID2D1Bitmap1 *>(tmp), [](void *p) { if (p) static_cast<ID2D1Bitmap1 *>(p)->Release(); });
                bool drew = false;
                {
                    FLock l(ce->dev->factory);
                    if (tmp->rtv && ce->dev->opacity_pipeline()) {
                        void *samp = ce->dev->sampler(false, 0, 0);
                        if (ce->dev->full()) ce->dev->submit();
                        ce->dev->keep_owner(tmp);
                        auto &t = ce->dev->record(Device::C_TARGET, tmp->rtv);
                        t.x1 = (int)bw; t.y1 = (int)bh;
                        ce->dev->bound = nullptr;
                        Params op = {};
                        size_t ooff = ce->dev->push_data(&op, sizeof op);
                        ce->dev->record(Device::C_OPACITY, custom_ps, nullptr, nullptr).off = ooff;
                        Params p = {};
                        p.vp[0] = 2.f / bw; p.vp[1] = -2.f / bh;
                        p.quad[0] = 0; p.quad[1] = 0; p.quad[2] = (float)bw; p.quad[3] = (float)bh;
                        size_t off = ce->dev->push_data(&p, sizeof p);
                        if (in0) ce->dev->keep_owner(in0);
                        auto &c = ce->dev->record(Device::C_DRAW, nullptr, in0 ? in0->srv : nullptr, samp);
                        c.off = off;
                        c.blend = D2D1_PRIMITIVE_BLEND_COPY;
                        c.x0 = 0; c.y0 = 0; c.x1 = (int)bw; c.y1 = (int)bh;
                        ce->dev->record(Device::C_OPACITY_END);
                        drew = true;
                    }
                }
                if (drew) dc->DrawImage(tmp, &offset, nullptr, interp, composite);
                tmp_u.end();
                tmp->Release();
            }
            in0_u.end();
            if (in0) in0->Release();
            return hr;
        }
        in0_u.end();
        if (in0) in0->Release();
    }
    ID2D1ComputeTransform *ct = nullptr;
    qi_hr = qi_guest_local(nr_pin.p->node, IID_ID2D1ComputeTransform, (void **)&ct);
    if (SUCCEEDED(qi_hr) && ct) {
        if (!probe_qi_iface(ct, 9)) return E_INVALIDARG;
        GuestPin ct_pin(ct);
        UINT32 dx = 0, dy = 0, dz = 0;
        {
            tt::AppCall ac;
            hr = ct->CalculateThreadgroups(&out_r, &dx, &dy, &dz);
        }
        ct_pin.reset();
        if (FAILED(hr)) return hr;
    }
    ID2D1AnalysisTransform *at = nullptr;
    qi_hr = qi_guest_local(nr_pin.p->node, IID_ID2D1AnalysisTransform, (void **)&at);
    if (SUCCEEDED(qi_hr) && at) {
        if (!probe_qi_iface(at, 4)) return E_INVALIDARG;
        GuestPin at_pin(at);
        BYTE sample[16] = {};
        {
            tt::AppCall ac;
            hr = at->ProcessAnalysisResults(sample, sizeof(sample));
        }
        at_pin.reset();
        if (FAILED(hr)) return hr;
    }
    return S_OK;
}

HRESULT custom_effect_invalidate(const EffectHost &h, tt::IUnknown *o, UINT32 input, const D2D1_RECT_F &r)
{
    CustomEffect *ce = custom_effect_pin(o);
    if (!ce) return E_INVALIDARG;
    AdoptPin ce_pin(static_cast<ID2D1Effect *>(ce));
    if (ce->dev->factory != h.dev->factory) return D2DERR_WRONG_FACTORY;
    TransformGraphImpl::NodeRef *nr_raw = nullptr;
    {
        FLock l(ce->dev->factory);
        if (input >= ce->inputs.size()) return E_INVALIDARG;
        if (ce->graph) ce->graph->snapshot(nullptr, nullptr, &nr_raw);
    }
    NodePin nr_pin(nr_raw);
    D2D1_RECT_F dirty_rect = r;
    ID2D1Transform *tr = nullptr;
    HRESULT qi_hr = E_NOINTERFACE;
    if (nr_pin.p && nr_pin.p->node) {
        qi_hr = qi_guest_local(nr_pin.p->node, IID_ID2D1Transform, (void **)&tr);
    }
    if (SUCCEEDED(qi_hr) && tr) {
        if (!probe_qi_iface(tr, 7)) return E_INVALIDARG;
        GuestPin tr_pin(tr);
        nr_pin.reset();
        D2D1_RECT_L_ out_r{};
        HRESULT hr;
        {
            tt::AppCall ac;
            hr = tr->MapInvalidRect(input, rectf_to_rectl(r), &out_r);
        }
        tr_pin.reset();
        if (FAILED(hr)) return hr;
        dirty_rect = { (float)out_r.left / (float)h.sx(), (float)out_r.top / (float)h.sy(), (float)out_r.right / (float)h.sx(), (float)out_r.bottom / (float)h.sy() };
    }
    FLock l(ce->dev->factory);
    if (!tt::try_vec_grow(ce->dirty, ce->dirty.size() + 1u)) return E_OUTOFMEMORY;
    ce->dirty.push_back(dirty_rect);
    return S_OK;
}

HRESULT custom_effect_dirty(const EffectHost &h, tt::IUnknown *o, std::vector<D2D1_RECT_F> *out)
{
    CustomEffect *ce = custom_effect_pin(o);
    if (!ce) return E_INVALIDARG;
    AdoptPin ce_pin(static_cast<ID2D1Effect *>(ce));
    if (!out) return E_INVALIDARG;
    if (ce->dev->factory != h.dev->factory) return D2DERR_WRONG_FACTORY;
    bool all = false;
    {
        FLock l(ce->dev->factory);
        all = ce->dirty_all;
        if (!all) *out = ce->dirty;
    }
    if (all) {
        D2D1_RECT_F b{};
        HRESULT hr = custom_effect_bounds(h, o, &b);
        if (FAILED(hr)) return hr;
        out->assign(1, b);
    }
    return S_OK;
}

HRESULT custom_effect_required(const EffectHost &h, tt::IUnknown *o, const D2D1_RECT_F &region, const EffectInput *in, D2D1_RECT_F *out, UINT32 n)
{
    CustomEffect *ce = custom_effect_pin(o);
    if (!ce) return E_INVALIDARG;
    AdoptPin ce_pin(static_cast<ID2D1Effect *>(ce));
    if (ce->dev->factory != h.dev->factory) return D2DERR_WRONG_FACTORY;
    TransformGraphImpl::NodeRef *nr_raw = nullptr;
    {
        FLock l(ce->dev->factory);
        if (ce->graph) ce->graph->snapshot(nullptr, nullptr, &nr_raw);
    }
    NodePin nr_pin(nr_raw);
    ID2D1Transform *tr = nullptr;
    HRESULT qi_hr = E_NOINTERFACE;
    if (nr_pin.p && nr_pin.p->node) {
        qi_hr = qi_guest_local(nr_pin.p->node, IID_ID2D1Transform, (void **)&tr);
    }
    if (SUCCEEDED(qi_hr) && tr) {
        if (!probe_qi_iface(tr, 7)) return E_INVALIDARG;
        GuestPin tr_pin(tr);
        nr_pin.reset();
        UINT32 cnt = 0;
        { tt::AppCall ac; cnt = tr->GetInputCount(); }
        size_t req_bytes = 0;
        if (cnt && !tt::checked_mul((size_t)cnt, sizeof(D2D1_RECT_L_), &req_bytes)) return E_OUTOFMEMORY;
        D2D1_RECT_L_ reg = rectf_to_rectl(region);
        auto *req = cnt ? (D2D1_RECT_L_ *)tt_heap_alloc(req_bytes, false) : nullptr;
        if (cnt && !req) return E_OUTOFMEMORY;
        tt::UnwindUndo g_undo(req, [](void *x) { if (x) tt_heap_free(x); });
        for (UINT32 i = 0; i < cnt; i++) req[i] = reg;
        HRESULT hr;
        {
            tt::AppCall ac;
            hr = tr->MapOutputRectToInputRects(&reg, req, cnt);
        }
        tr_pin.reset();
        if (FAILED(hr)) { g_undo.end(); if (req) tt_heap_free(req); return hr; }
        for (UINT32 i = 0; i < n; i++) {
            UINT32 idx = in[i].index;
            if (idx < cnt) out[i] = { (float)req[idx].left, (float)req[idx].top, (float)req[idx].right, (float)req[idx].bottom };
            else out[i] = region;
        }
        g_undo.end();
        if (req) tt_heap_free(req);
        return S_OK;
    }
    for (UINT32 i = 0; i < n; i++) out[i] = region;
    return S_OK;
}
} // namespace d2d
