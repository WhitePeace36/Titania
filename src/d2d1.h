/*
 * Direct2D (d2d1.dll), shared between src/d2d1.cpp (factory, devices, brushes, bitmaps; with
 * src/d2d1_internal.h), src/d2d1_target.cpp (render targets, text), src/d2d1_geom.cpp (geometries,
 * flattening, stroking, the coverage rasterizer), src/d2d1_clip.cpp (boolean operations,
 * triangles) and src/d2d1_mesh.cpp (meshes).
 * Design: docs/arch/graphics.md, "Direct2D".
 *
 * Interfaces have external linkage on purpose: Titania calls methods of application objects
 * (geometry sinks, DirectWrite font faces and layouts, WIC bitmaps, DXGI surfaces), and an
 * interface with internal linkage and one implementation in its file gets devirtualised
 * (CLAUDE.md gotchas). Methods that return a structure use the MSVC convention explicitly: the
 * caller passes the result's address after `this` and gets it back.
 */
#pragma once
#include "titania.h"
#include "com.h"
#include "util/code_ptr.h"
#include "util/guest_probe.h"
#include "util/unwind_lock.h"
#include "util/unwind_undo.h"
#include "util/fiber_tls.h"
#include <math.h>
#include <vector>

#ifndef SUCCEEDED
#define SUCCEEDED(hr) ((HRESULT)(hr) >= 0)
#define FAILED(hr) ((HRESULT)(hr) < 0)
#endif

namespace d2d {

typedef float FLOAT;
typedef ULONGLONG D2D1_TAG;
typedef uint16_t UINT16;

constexpr HRESULT D2DERR_WRONG_STATE = (HRESULT)0x88990001, D2DERR_NOT_INITIALIZED = (HRESULT)0x88990002,
    D2DERR_UNSUPPORTED_OPERATION = (HRESULT)0x88990003, D2DERR_BAD_NUMBER = (HRESULT)0x88990011,
    D2DERR_RECREATE_TARGET = (HRESULT)0x8899000C, D2DERR_WRONG_FACTORY = (HRESULT)0x88990012,
    D2DERR_LAYER_ALREADY_IN_USE = (HRESULT)0x88990013, D2DERR_POP_CALL_DID_NOT_MATCH_PUSH = (HRESULT)0x88990014,
    D2DERR_WRONG_RESOURCE_DOMAIN = (HRESULT)0x88990015, D2DERR_BITMAP_BOUND_AS_TARGET = (HRESULT)0x88990025, D2DERR_PUSH_POP_UNBALANCED = (HRESULT)0x88990016,
    D2DERR_RENDER_TARGET_HAS_LAYER_OR_CLIPRECT = (HRESULT)0x88990017, D2DERR_INVALID_CALL = (HRESULT)0x8899000A,
    D2DERR_NO_HARDWARE_DEVICE = (HRESULT)0x8899000B, D2DERR_TARGET_NOT_GDI_COMPATIBLE = (HRESULT)0x8899001A,
    D2DERR_EXCEEDS_MAX_BITMAP_SIZE = (HRESULT)0x8899001D, D2DERR_INTERNAL_ERROR = (HRESULT)0x88990008,
    D2DERR_UNSUPPORTED_PIXEL_FORMAT = (HRESULT)0x88982F80 /* WINCODEC_ERR_UNSUPPORTEDPIXELFORMAT */,
    D2DERR_INCOMPATIBLE_BRUSH_TYPES = (HRESULT)0x88990018,
    D2DERR_INVALID_GRAPH_CONFIGURATION = (HRESULT)0x8899001E, D2DERR_EFFECT_IS_NOT_REGISTERED = (HRESULT)0x88990028,
    D2DERR_INVALID_PROPERTY = (HRESULT)0x88990029, D2DERR_NO_SUBPROPERTIES = (HRESULT)0x8899002A,
    D2DERR_CYCLIC_GRAPH = (HRESULT)0x88990020, D2DERR_INVALID_TARGET = (HRESULT)0x88990024, D2DERR_INSUFFICIENT_BUFFER = (HRESULT)0x8007007A,
    D2DERR_SHADER_COMPILE_FAILED = (HRESULT)0x8899000E, D2DERR_INSUFFICIENT_DEVICE_CAPABILITIES = (HRESULT)0x88990026,
    D2DERR_PRINT_JOB_CLOSED = (HRESULT)0x8899002B;

struct D2D1_POINT_2F { FLOAT x, y; };
struct D2D1_POINT_2U { UINT32 x, y; };
struct D2D1_SIZE_F { FLOAT width, height; };
struct D2D1_SIZE_U { UINT32 width, height; };
struct D2D1_RECT_F { FLOAT left, top, right, bottom; };
struct D2D1_RECT_U { UINT32 left, top, right, bottom; };
struct D2D1_COLOR_F { FLOAT r, g, b, a; };
struct D2D1_MATRIX_3X2_F { FLOAT _11, _12, _21, _22, _31, _32; };
struct D2D1_BEZIER_SEGMENT { D2D1_POINT_2F point1, point2, point3; };
struct D2D1_QUADRATIC_BEZIER_SEGMENT { D2D1_POINT_2F point1, point2; };
struct D2D1_ARC_SEGMENT { D2D1_POINT_2F point; D2D1_SIZE_F size; FLOAT rotationAngle; UINT32 sweepDirection, arcSize; };
struct D2D1_ROUNDED_RECT { D2D1_RECT_F rect; FLOAT radiusX, radiusY; };
struct D2D1_ELLIPSE { D2D1_POINT_2F point; FLOAT radiusX, radiusY; };
struct D2D1_TRIANGLE { D2D1_POINT_2F point1, point2, point3; };
struct D2D1_PIXEL_FORMAT { UINT32 format, alphaMode; };
struct D2D1_RENDER_TARGET_PROPERTIES { UINT32 type; D2D1_PIXEL_FORMAT pixelFormat; FLOAT dpiX, dpiY; UINT32 usage, minLevel; };
struct D2D1_HWND_RENDER_TARGET_PROPERTIES { HWND hwnd; D2D1_SIZE_U pixelSize; UINT32 presentOptions; };
struct D2D1_BITMAP_PROPERTIES { D2D1_PIXEL_FORMAT pixelFormat; FLOAT dpiX, dpiY; };
struct ID2D1ColorContext;
struct D2D1_BITMAP_PROPERTIES1 { D2D1_PIXEL_FORMAT pixelFormat; FLOAT dpiX, dpiY; UINT32 bitmapOptions; ID2D1ColorContext *colorContext; };
struct D2D1_BITMAP_BRUSH_PROPERTIES { UINT32 extendModeX, extendModeY, interpolationMode; };
struct D2D1_BITMAP_BRUSH_PROPERTIES1 { UINT32 extendModeX, extendModeY, interpolationMode; };
struct D2D1_IMAGE_BRUSH_PROPERTIES { D2D1_RECT_F sourceRectangle; UINT32 extendModeX, extendModeY, interpolationMode; };
struct D2D1_BRUSH_PROPERTIES { FLOAT opacity; D2D1_MATRIX_3X2_F transform; };
struct D2D1_GRADIENT_STOP { FLOAT position; D2D1_COLOR_F color; };
struct D2D1_LINEAR_GRADIENT_BRUSH_PROPERTIES { D2D1_POINT_2F startPoint, endPoint; };
struct D2D1_RADIAL_GRADIENT_BRUSH_PROPERTIES { D2D1_POINT_2F center, gradientOriginOffset; FLOAT radiusX, radiusY; };
struct D2D1_STROKE_STYLE_PROPERTIES { UINT32 startCap, endCap, dashCap, lineJoin; FLOAT miterLimit; UINT32 dashStyle; FLOAT dashOffset; };
struct D2D1_STROKE_STYLE_PROPERTIES1 { UINT32 startCap, endCap, dashCap, lineJoin; FLOAT miterLimit; UINT32 dashStyle; FLOAT dashOffset; UINT32 transformType; };
struct ID2D1Geometry; struct ID2D1Brush;
struct D2D1_LAYER_PARAMETERS { D2D1_RECT_F contentBounds; ID2D1Geometry *geometricMask; UINT32 maskAntialiasMode; D2D1_MATRIX_3X2_F maskTransform; FLOAT opacity; ID2D1Brush *opacityBrush; UINT32 layerOptions; };
struct D2D1_DRAWING_STATE_DESCRIPTION { UINT32 antialiasMode, textAntialiasMode; D2D1_TAG tag1, tag2; D2D1_MATRIX_3X2_F transform; };
struct D2D1_DRAWING_STATE_DESCRIPTION1 { UINT32 antialiasMode, textAntialiasMode; D2D1_TAG tag1, tag2; D2D1_MATRIX_3X2_F transform; UINT32 primitiveBlend, unitMode; };
static_assert(sizeof(D2D1_DRAWING_STATE_DESCRIPTION) == 48 && alignof(D2D1_DRAWING_STATE_DESCRIPTION) == 8 &&
              offsetof(D2D1_DRAWING_STATE_DESCRIPTION, tag1) == 8 && offsetof(D2D1_DRAWING_STATE_DESCRIPTION, transform) == 24 &&
              sizeof(D2D1_DRAWING_STATE_DESCRIPTION1) == 56 && alignof(D2D1_DRAWING_STATE_DESCRIPTION1) == 8 &&
              offsetof(D2D1_DRAWING_STATE_DESCRIPTION1, primitiveBlend) == 48);
struct D2D1_FACTORY_OPTIONS { UINT32 debugLevel; };
struct D2D1_CREATION_PROPERTIES { UINT32 threadingMode, debugLevel, options; };
struct D2D1_MAPPED_RECT { UINT32 pitch; BYTE *bits; };
struct D2D1_RENDERING_CONTROLS { UINT32 bufferPrecision; D2D1_SIZE_U tileSize; };
enum : UINT32 { D2D1_COLOR_SPACE_CUSTOM = 0, D2D1_COLOR_SPACE_SRGB = 1, D2D1_COLOR_SPACE_SCRGB = 2 };
/* d2d1_3.h: ID2D1ColorContext1 */
enum : UINT32 { D2D1_COLOR_CONTEXT_TYPE_ICC = 0, D2D1_COLOR_CONTEXT_TYPE_SIMPLE = 1, D2D1_COLOR_CONTEXT_TYPE_DXGI = 2 };
enum : UINT32 { D2D1_GAMMA1_G22 = 0, D2D1_GAMMA1_G10 = 1, D2D1_GAMMA1_G2084 = 2 };
enum : UINT32 { DXGI_COLOR_SPACE_RGB_FULL_G22_NONE_P709_ = 0, DXGI_COLOR_SPACE_RGB_FULL_G10_NONE_P709_ = 1, DXGI_COLOR_SPACE_CUSTOM_ = 0xffffffffu };
struct D2D1_SIMPLE_COLOR_PROFILE { D2D1_POINT_2F redPrimary, greenPrimary, bluePrimary, whitePointXZ; UINT32 gamma; };
static_assert(sizeof(D2D1_SIMPLE_COLOR_PROFILE) == 36);
struct D2D1_GRADIENT_MESH_PATCH {
    D2D1_POINT_2F point00, point01, point02, point03;
    D2D1_POINT_2F point10, point11, point12, point13;
    D2D1_POINT_2F point20, point21, point22, point23;
    D2D1_POINT_2F point30, point31, point32, point33;
    D2D1_COLOR_F color00, color03, color30, color33;
    UINT32 topEdgeMode, leftEdgeMode, bottomEdgeMode, rightEdgeMode;
};
static_assert(sizeof(D2D1_GRADIENT_MESH_PATCH) == 208);
struct D2D1_PRINT_CONTROL_PROPERTIES { UINT32 fontSubset; FLOAT rasterDPI; UINT32 colorSpace; };
static_assert(sizeof(D2D1_PRINT_CONTROL_PROPERTIES) == 12);
enum : UINT32 { DWRITE_PAINT_FEATURE_LEVEL_NONE_ = 0, DWRITE_PAINT_FEATURE_LEVEL_COLR_V0_ = 1, DWRITE_PAINT_FEATURE_LEVEL_COLR_V1_ = 2 };
struct D2D1_MATRIX_4X4_F { FLOAT m[16]; };
struct D2D1_POINT_DESCRIPTION { D2D1_POINT_2F point, unitTangentVector; UINT32 endSegment, endFigure; FLOAT lengthToEndSegment; };

enum : UINT32 { D2D1_FACTORY_TYPE_SINGLE_THREADED = 0, D2D1_FACTORY_TYPE_MULTI_THREADED = 1 };
enum : UINT32 { D2D1_ALPHA_MODE_UNKNOWN = 0, D2D1_ALPHA_MODE_PREMULTIPLIED = 1, D2D1_ALPHA_MODE_STRAIGHT = 2, D2D1_ALPHA_MODE_IGNORE = 3 };
enum : UINT32 { D2D1_RENDER_TARGET_TYPE_DEFAULT = 0, D2D1_RENDER_TARGET_TYPE_SOFTWARE = 1, D2D1_RENDER_TARGET_TYPE_HARDWARE = 2 };
enum : UINT32 { D2D1_RENDER_TARGET_USAGE_GDI_COMPATIBLE = 2 };
enum : UINT32 { D2D1_PRESENT_OPTIONS_RETAIN_CONTENTS = 1, D2D1_PRESENT_OPTIONS_IMMEDIATELY = 2 };
enum : UINT32 { D2D1_ANTIALIAS_MODE_PER_PRIMITIVE = 0, D2D1_ANTIALIAS_MODE_ALIASED = 1 };
enum : UINT32 { D2D1_TEXT_ANTIALIAS_MODE_DEFAULT = 0, D2D1_TEXT_ANTIALIAS_MODE_CLEARTYPE = 1, D2D1_TEXT_ANTIALIAS_MODE_GRAYSCALE = 2, D2D1_TEXT_ANTIALIAS_MODE_ALIASED = 3 };
enum : UINT32 { D2D1_EXTEND_MODE_CLAMP = 0, D2D1_EXTEND_MODE_WRAP = 1, D2D1_EXTEND_MODE_MIRROR = 2 };
enum : UINT32 { D2D1_GAMMA_2_2 = 0, D2D1_GAMMA_1_0 = 1 };
enum : UINT32 { D2D1_FILL_MODE_ALTERNATE = 0, D2D1_FILL_MODE_WINDING = 1 };
enum : UINT32 { D2D1_FIGURE_BEGIN_FILLED = 0, D2D1_FIGURE_BEGIN_HOLLOW = 1 };
enum : UINT32 { D2D1_FIGURE_END_OPEN = 0, D2D1_FIGURE_END_CLOSED = 1 };
enum : UINT32 { D2D1_PATH_SEGMENT_FORCE_UNSTROKED = 1, D2D1_PATH_SEGMENT_FORCE_ROUND_LINE_JOIN = 2 };
enum : UINT32 { D2D1_CAP_STYLE_FLAT = 0, D2D1_CAP_STYLE_SQUARE = 1, D2D1_CAP_STYLE_ROUND = 2, D2D1_CAP_STYLE_TRIANGLE = 3 };
enum : UINT32 { D2D1_LINE_JOIN_MITER = 0, D2D1_LINE_JOIN_BEVEL = 1, D2D1_LINE_JOIN_ROUND = 2, D2D1_LINE_JOIN_MITER_OR_BEVEL = 3 };
enum : UINT32 { D2D1_DASH_STYLE_SOLID = 0, D2D1_DASH_STYLE_DASH, D2D1_DASH_STYLE_DOT, D2D1_DASH_STYLE_DASH_DOT, D2D1_DASH_STYLE_DASH_DOT_DOT, D2D1_DASH_STYLE_CUSTOM };
enum : UINT32 { D2D1_STROKE_TRANSFORM_TYPE_NORMAL = 0, D2D1_STROKE_TRANSFORM_TYPE_FIXED = 1, D2D1_STROKE_TRANSFORM_TYPE_HAIRLINE = 2 };
enum : UINT32 { D2D1_GEOMETRY_SIMPLIFICATION_OPTION_CUBICS_AND_LINES = 0, D2D1_GEOMETRY_SIMPLIFICATION_OPTION_LINES = 1 };
enum : UINT32 { D2D1_COMBINE_MODE_UNION = 0, D2D1_COMBINE_MODE_INTERSECT = 1, D2D1_COMBINE_MODE_XOR = 2, D2D1_COMBINE_MODE_EXCLUDE = 3 };
enum : UINT32 { D2D1_GEOMETRY_RELATION_UNKNOWN = 0, D2D1_GEOMETRY_RELATION_DISJOINT = 1, D2D1_GEOMETRY_RELATION_IS_CONTAINED = 2, D2D1_GEOMETRY_RELATION_CONTAINS = 3, D2D1_GEOMETRY_RELATION_OVERLAP = 4 };
enum : UINT32 { D2D1_BITMAP_OPTIONS_TARGET = 1, D2D1_BITMAP_OPTIONS_CANNOT_DRAW = 2, D2D1_BITMAP_OPTIONS_CPU_READ = 4, D2D1_BITMAP_OPTIONS_GDI_COMPATIBLE = 8 };
enum : UINT32 { D2D1_MAP_OPTIONS_READ = 1, D2D1_MAP_OPTIONS_WRITE = 2, D2D1_MAP_OPTIONS_DISCARD = 4 };
enum : UINT32 { D2D1_PRIMITIVE_BLEND_SOURCE_OVER = 0, D2D1_PRIMITIVE_BLEND_COPY = 1, D2D1_PRIMITIVE_BLEND_MIN = 2, D2D1_PRIMITIVE_BLEND_ADD = 3, D2D1_PRIMITIVE_BLEND_MAX = 4 };
enum : UINT32 { D2D1_COMPOSITE_MODE_SOURCE_OVER, D2D1_COMPOSITE_MODE_DESTINATION_OVER, D2D1_COMPOSITE_MODE_SOURCE_IN, D2D1_COMPOSITE_MODE_DESTINATION_IN,
    D2D1_COMPOSITE_MODE_SOURCE_OUT, D2D1_COMPOSITE_MODE_DESTINATION_OUT, D2D1_COMPOSITE_MODE_SOURCE_ATOP, D2D1_COMPOSITE_MODE_DESTINATION_ATOP,
    D2D1_COMPOSITE_MODE_XOR, D2D1_COMPOSITE_MODE_PLUS, D2D1_COMPOSITE_MODE_SOURCE_COPY, D2D1_COMPOSITE_MODE_BOUNDED_SOURCE_COPY, D2D1_COMPOSITE_MODE_MASK_INVERT };
enum : UINT32 { D2D1_UNIT_MODE_DIPS = 0, D2D1_UNIT_MODE_PIXELS = 1 };
enum : UINT32 { D2D1_DRAW_TEXT_OPTIONS_NO_SNAP = 1, D2D1_DRAW_TEXT_OPTIONS_CLIP = 2 };
/* DXGI formats Direct2D renders into or samples */
enum : UINT32 { DXGI_FORMAT_UNKNOWN_ = 0, DXGI_FORMAT_R8G8B8A8_UNORM_ = 28, DXGI_FORMAT_R8_UNORM_ = 61, DXGI_FORMAT_A8_UNORM_ = 65,
                DXGI_FORMAT_B8G8R8A8_UNORM_ = 87, DXGI_FORMAT_B8G8R8X8_UNORM_ = 88 };

/* ---- DirectWrite (only what Direct2D calls; the objects are DirectWrite's) ---- */
struct DWRITE_GLYPH_OFFSET { FLOAT advanceOffset, ascenderOffset; };
struct DWRITE_MATRIX { FLOAT m11, m12, m21, m22, dx, dy; };
struct IDWriteFontFace;
struct DWRITE_GLYPH_RUN { IDWriteFontFace *fontFace; FLOAT fontEmSize; UINT32 glyphCount; const UINT16 *glyphIndices;
                          const FLOAT *glyphAdvances; const DWRITE_GLYPH_OFFSET *glyphOffsets; BOOL isSideways; UINT32 bidiLevel; };
struct DWRITE_GLYPH_RUN_DESCRIPTION { const WCHAR *localeName, *string; UINT32 stringLength; const UINT16 *clusterMap; UINT32 textPosition; };
struct DWRITE_UNDERLINE { FLOAT width, thickness, offset, runHeight; UINT32 readingDirection, flowDirection; const WCHAR *localeName; UINT32 measuringMode; };
struct DWRITE_STRIKETHROUGH { FLOAT width, thickness, offset; UINT32 readingDirection, flowDirection; const WCHAR *localeName; UINT32 measuringMode; };
struct IDWriteRenderingParams : tt::IUnknown {};
struct ID2D1SimplifiedGeometrySink;
struct IDWriteFontFace : tt::IUnknown {   /* slots 3..13 are not called */
    virtual void WINAPI s3() = 0; virtual void WINAPI s4() = 0; virtual void WINAPI s5() = 0; virtual void WINAPI s6() = 0;
    virtual void WINAPI s7() = 0; virtual void WINAPI s8() = 0; virtual void WINAPI s9() = 0; virtual void WINAPI s10() = 0;
    virtual void WINAPI s11() = 0; virtual void WINAPI s12() = 0; virtual void WINAPI s13() = 0;
    virtual HRESULT WINAPI GetGlyphRunOutline(FLOAT em, const UINT16 *glyphs, const FLOAT *adv, const DWRITE_GLYPH_OFFSET *offs, UINT32 n,
                                              BOOL sideways, BOOL rtl, ID2D1SimplifiedGeometrySink *sink) = 0;
};
struct IDWriteTextRenderer;
struct IDWriteInlineObject : tt::IUnknown {
    virtual HRESULT WINAPI Draw(void *ctx, IDWriteTextRenderer *r, FLOAT x, FLOAT y, BOOL sideways, BOOL rtl, tt::IUnknown *effect) = 0;
};
struct IDWritePixelSnapping : tt::IUnknown {
    virtual HRESULT WINAPI IsPixelSnappingDisabled(void *ctx, BOOL *disabled) = 0;
    virtual HRESULT WINAPI GetCurrentTransform(void *ctx, DWRITE_MATRIX *m) = 0;
    virtual HRESULT WINAPI GetPixelsPerDip(void *ctx, FLOAT *ppd) = 0;
};
struct IDWriteTextRenderer : IDWritePixelSnapping {
    virtual HRESULT WINAPI DrawGlyphRun(void *ctx, FLOAT x, FLOAT y, UINT32 mode, const DWRITE_GLYPH_RUN *run, const DWRITE_GLYPH_RUN_DESCRIPTION *desc, tt::IUnknown *effect) = 0;
    virtual HRESULT WINAPI DrawUnderline(void *ctx, FLOAT x, FLOAT y, const DWRITE_UNDERLINE *u, tt::IUnknown *effect) = 0;
    virtual HRESULT WINAPI DrawStrikethrough(void *ctx, FLOAT x, FLOAT y, const DWRITE_STRIKETHROUGH *s, tt::IUnknown *effect) = 0;
    virtual HRESULT WINAPI DrawInlineObject(void *ctx, FLOAT x, FLOAT y, IDWriteInlineObject *o, BOOL sideways, BOOL rtl, tt::IUnknown *effect) = 0;
};
/* dwrite_2.h: vertical text; angle is a DWRITE_GLYPH_ORIENTATION_ANGLE */
struct IDWriteTextRenderer1 : IDWriteTextRenderer {
    virtual HRESULT WINAPI DrawGlyphRun(void *ctx, FLOAT x, FLOAT y, UINT32 angle, UINT32 mode, const DWRITE_GLYPH_RUN *run,
                                        const DWRITE_GLYPH_RUN_DESCRIPTION *desc, tt::IUnknown *effect) = 0;
    virtual HRESULT WINAPI DrawUnderline(void *ctx, FLOAT x, FLOAT y, UINT32 angle, const DWRITE_UNDERLINE *u, tt::IUnknown *effect) = 0;
    virtual HRESULT WINAPI DrawStrikethrough(void *ctx, FLOAT x, FLOAT y, UINT32 angle, const DWRITE_STRIKETHROUGH *s, tt::IUnknown *effect) = 0;
    virtual HRESULT WINAPI DrawInlineObject(void *ctx, FLOAT x, FLOAT y, UINT32 angle, IDWriteInlineObject *o, BOOL sideways, BOOL rtl, tt::IUnknown *effect) = 0;
    using IDWriteTextRenderer::DrawGlyphRun; using IDWriteTextRenderer::DrawUnderline;
    using IDWriteTextRenderer::DrawStrikethrough; using IDWriteTextRenderer::DrawInlineObject;
};
struct IDWriteTextFormat : tt::IUnknown {};
struct IDWriteTextLayout : tt::IUnknown {};   /* Draw is slot 58 (IDWriteTextFormat's 25 methods, then the layout's) */

/* ---- Direct2D interfaces (d2d1.h, d2d1_1.h order) ---- */
struct ID2D1Factory;
struct ID2D1Resource : tt::IUnknown {
    virtual void WINAPI GetFactory(ID2D1Factory **factory) = 0;
};
struct ID2D1SimplifiedGeometrySink : tt::IUnknown {
    virtual void WINAPI SetFillMode(UINT32 mode) = 0;
    virtual void WINAPI SetSegmentFlags(UINT32 flags) = 0;
    virtual void WINAPI BeginFigure(D2D1_POINT_2F p, UINT32 begin) = 0;
    virtual void WINAPI AddLines(const D2D1_POINT_2F *pts, UINT32 n) = 0;
    virtual void WINAPI AddBeziers(const D2D1_BEZIER_SEGMENT *b, UINT32 n) = 0;
    virtual void WINAPI EndFigure(UINT32 end) = 0;
    virtual HRESULT WINAPI Close() = 0;
};
struct ID2D1GeometrySink : ID2D1SimplifiedGeometrySink {
    virtual void WINAPI AddLine(D2D1_POINT_2F p) = 0;
    virtual void WINAPI AddBezier(const D2D1_BEZIER_SEGMENT *b) = 0;
    virtual void WINAPI AddQuadraticBezier(const D2D1_QUADRATIC_BEZIER_SEGMENT *b) = 0;
    virtual void WINAPI AddQuadraticBeziers(const D2D1_QUADRATIC_BEZIER_SEGMENT *b, UINT32 n) = 0;
    virtual void WINAPI AddArc(const D2D1_ARC_SEGMENT *a) = 0;
};
struct ID2D1TessellationSink : tt::IUnknown {
    virtual void WINAPI AddTriangles(const D2D1_TRIANGLE *t, UINT32 n) = 0;
    virtual HRESULT WINAPI Close() = 0;
};
struct ID2D1Mesh : ID2D1Resource {
    virtual HRESULT WINAPI Open(ID2D1TessellationSink **sink) = 0;
};
struct ID2D1StrokeStyle : ID2D1Resource {
    virtual UINT32 WINAPI GetStartCap() = 0;
    virtual UINT32 WINAPI GetEndCap() = 0;
    virtual UINT32 WINAPI GetDashCap() = 0;
    virtual FLOAT WINAPI GetMiterLimit() = 0;
    virtual UINT32 WINAPI GetLineJoin() = 0;
    virtual FLOAT WINAPI GetDashOffset() = 0;
    virtual UINT32 WINAPI GetDashStyle() = 0;
    virtual UINT32 WINAPI GetDashesCount() = 0;
    virtual void WINAPI GetDashes(FLOAT *dashes, UINT32 n) = 0;
};
struct ID2D1StrokeStyle1 : ID2D1StrokeStyle {
    virtual UINT32 WINAPI GetStrokeTransformType() = 0;
};
struct ID2D1Geometry : ID2D1Resource {
    virtual HRESULT WINAPI GetBounds(const D2D1_MATRIX_3X2_F *xf, D2D1_RECT_F *bounds) = 0;
    virtual HRESULT WINAPI GetWidenedBounds(FLOAT width, ID2D1StrokeStyle *style, const D2D1_MATRIX_3X2_F *xf, FLOAT tol, D2D1_RECT_F *bounds) = 0;
    virtual HRESULT WINAPI StrokeContainsPoint(D2D1_POINT_2F p, FLOAT width, ID2D1StrokeStyle *style, const D2D1_MATRIX_3X2_F *xf, FLOAT tol, BOOL *contains) = 0;
    virtual HRESULT WINAPI FillContainsPoint(D2D1_POINT_2F p, const D2D1_MATRIX_3X2_F *xf, FLOAT tol, BOOL *contains) = 0;
    virtual HRESULT WINAPI CompareWithGeometry(ID2D1Geometry *g, const D2D1_MATRIX_3X2_F *xf, FLOAT tol, UINT32 *relation) = 0;
    virtual HRESULT WINAPI Simplify(UINT32 option, const D2D1_MATRIX_3X2_F *xf, FLOAT tol, ID2D1SimplifiedGeometrySink *sink) = 0;
    virtual HRESULT WINAPI Tessellate(const D2D1_MATRIX_3X2_F *xf, FLOAT tol, ID2D1TessellationSink *sink) = 0;
    virtual HRESULT WINAPI CombineWithGeometry(ID2D1Geometry *g, UINT32 mode, const D2D1_MATRIX_3X2_F *xf, FLOAT tol, ID2D1SimplifiedGeometrySink *sink) = 0;
    virtual HRESULT WINAPI Outline(const D2D1_MATRIX_3X2_F *xf, FLOAT tol, ID2D1SimplifiedGeometrySink *sink) = 0;
    virtual HRESULT WINAPI ComputeArea(const D2D1_MATRIX_3X2_F *xf, FLOAT tol, FLOAT *area) = 0;
    virtual HRESULT WINAPI ComputeLength(const D2D1_MATRIX_3X2_F *xf, FLOAT tol, FLOAT *length) = 0;
    virtual HRESULT WINAPI ComputePointAtLength(FLOAT len, const D2D1_MATRIX_3X2_F *xf, FLOAT tol, D2D1_POINT_2F *p, D2D1_POINT_2F *tangent) = 0;
    virtual HRESULT WINAPI Widen(FLOAT width, ID2D1StrokeStyle *style, const D2D1_MATRIX_3X2_F *xf, FLOAT tol, ID2D1SimplifiedGeometrySink *sink) = 0;
};
struct ID2D1RectangleGeometry : ID2D1Geometry { virtual void WINAPI GetRect(D2D1_RECT_F *r) = 0; };
struct ID2D1RoundedRectangleGeometry : ID2D1Geometry { virtual void WINAPI GetRoundedRect(D2D1_ROUNDED_RECT *r) = 0; };
struct ID2D1EllipseGeometry : ID2D1Geometry { virtual void WINAPI GetEllipse(D2D1_ELLIPSE *e) = 0; };
struct ID2D1GeometryGroup : ID2D1Geometry {
    virtual UINT32 WINAPI GetFillMode() = 0;
    virtual UINT32 WINAPI GetSourceGeometryCount() = 0;
    virtual void WINAPI GetSourceGeometries(ID2D1Geometry **g, UINT32 n) = 0;
};
struct ID2D1TransformedGeometry : ID2D1Geometry {
    virtual void WINAPI GetSourceGeometry(ID2D1Geometry **g) = 0;
    virtual void WINAPI GetTransform(D2D1_MATRIX_3X2_F *m) = 0;
};
struct ID2D1PathGeometry : ID2D1Geometry {
    virtual HRESULT WINAPI Open(ID2D1GeometrySink **sink) = 0;
    virtual HRESULT WINAPI Stream(ID2D1GeometrySink *sink) = 0;
    virtual HRESULT WINAPI GetSegmentCount(UINT32 *n) = 0;
    virtual HRESULT WINAPI GetFigureCount(UINT32 *n) = 0;
};
struct ID2D1PathGeometry1 : ID2D1PathGeometry {
    virtual HRESULT WINAPI ComputePointAndSegmentAtLength(FLOAT len, UINT32 start, const D2D1_MATRIX_3X2_F *xf, FLOAT tol, D2D1_POINT_DESCRIPTION *d) = 0;
};
struct ID2D1DrawingStateBlock : ID2D1Resource {
    virtual void WINAPI GetDescription(D2D1_DRAWING_STATE_DESCRIPTION *d) = 0;
    virtual void WINAPI SetDescription(const D2D1_DRAWING_STATE_DESCRIPTION *d) = 0;
    virtual void WINAPI SetTextRenderingParams(IDWriteRenderingParams *p) = 0;
    virtual void WINAPI GetTextRenderingParams(IDWriteRenderingParams **p) = 0;
};
struct ID2D1DrawingStateBlock1 : ID2D1DrawingStateBlock {
    virtual void WINAPI GetDescription1(D2D1_DRAWING_STATE_DESCRIPTION1 *d) = 0;
    virtual void WINAPI SetDescription1(const D2D1_DRAWING_STATE_DESCRIPTION1 *d) = 0;
};

/* ---- internal geometry (src/d2d1_geom.cpp) ---- */
struct Pt { float x, y; };
static inline Pt operator+(Pt a, Pt b) { return { a.x + b.x, a.y + b.y }; }
static inline Pt operator-(Pt a, Pt b) { return { a.x - b.x, a.y - b.y }; }
static inline Pt operator*(Pt a, float s) { return { a.x * s, a.y * s }; }
static inline float dot(Pt a, Pt b) { return a.x * b.x + a.y * b.y; }
static inline float cross(Pt a, Pt b) { return a.x * b.y - a.y * b.x; }
static inline float len(Pt a) { return sqrtf(a.x * a.x + a.y * a.y); }

/* x' = x*_11 + y*_21 + _31, y' = x*_12 + y*_22 + _32 */
typedef D2D1_MATRIX_3X2_F Mat;
constexpr Mat IDENTITY = { 1, 0, 0, 1, 0, 0 };
static inline Pt apply(const Mat &m, Pt p) { return { p.x * m._11 + p.y * m._21 + m._31, p.x * m._12 + p.y * m._22 + m._32 }; }
Mat mul(const Mat &a, const Mat &b);   /* a then b */
static inline float fast_sqrtf(float x)
{
#if defined(__SSE__)
    float r;
    __asm__("sqrtss %1, %0" : "=x"(r) : "xm"(x));
    return r;
#else
    return sqrtf(x);
#endif
}
static inline bool invert(const Mat &m, Mat *out)
{
    float det = m._11 * m._22 - m._12 * m._21;
    if (det == 0.f || !__builtin_isfinite(det)) return false;
    float i = 1.f / det;
    Mat r = { m._22 * i, -m._12 * i, -m._21 * i, m._11 * i, 0.f, 0.f };
    r._31 = -(m._31 * r._11 + m._32 * r._21);
    r._32 = -(m._31 * r._12 + m._32 * r._22);
    *out = r;
    return true;
}
static inline float max_scale(const Mat &m)   /* the largest stretch of the linear part */
{
    float a = m._11, b = m._12, c = m._21, d = m._22;
    float s1 = a * a + b * b + c * c + d * d, det = a * d - b * c;
    float diff = s1 * s1 - 4.f * det * det;
    float disc = fast_sqrtf(diff > 0.f ? diff : 0.f);
    return fast_sqrtf((s1 + disc) * 0.5f);
}

/* a figure: pts[0] is the start point; each segment is a line (1 point) or a cubic Bezier (3 points) */
enum : uint8_t { SEG_LINE = 0, SEG_BEZIER = 1, SEG_UNSTROKED = 0x80 };
struct Figure { std::vector<Pt> pts; std::vector<uint8_t> segs; bool closed = false, filled = true; };
struct Path { std::vector<Figure> figs; UINT32 fill_mode = D2D1_FILL_MODE_ALTERNATE; };
void path_transform(Path &p, const Mat &m);
void path_rect(Path &p, const D2D1_RECT_F &r);
void path_rounded_rect(Path &p, const D2D1_ROUNDED_RECT &r);
void path_ellipse(Path &p, const D2D1_ELLIPSE &e);
void path_arc(Figure &f, Pt from, const D2D1_ARC_SEGMENT &a);   /* appends Beziers (or a line) */

/* flattened outlines */
struct Poly { std::vector<Pt> p; std::vector<uint8_t> smooth; std::vector<Pt> tan; bool closed = false, filled = true; };
/* max_points: stops soon after that many (for callers that refuse more); pow2: Beziers split in halves
 * until within tol, as Direct2D's ComputeArea and Simplify do */
void flatten(const Path &p, const Mat &m, float tol, std::vector<Poly> &out, bool for_stroke, size_t max_points = SIZE_MAX, bool pow2 = false, const Mat *metric = nullptr);

/* boolean operations (src/d2d1_clip.cpp). The result: closed loops that do not cross themselves or each other,
 * counterclockwise (y points down), holes clockwise, so both fill modes give the same area. D2DERR_BAD_NUMBER: a point is not
 * finite; E_OUTOFMEMORY: too many points or crossings */
constexpr size_t MAX_CLIP_POINTS = 1u << 22;   /* crossings/edges budget for Arrangement::cut (same on x64 and i386) */
struct Filled { std::vector<Poly> polys; bool nonzero = false; };
HRESULT combine(const Filled &a, const Filled *b, UINT32 mode, std::vector<Poly> &out);   /* b NULL: a alone (union) */
HRESULT compare(const Filled &a, const Filled &b, UINT32 *relation);   /* D2D1_GEOMETRY_RELATION of a to b */
HRESULT tessellate(const Filled &a, std::vector<D2D1_TRIANGLE> &out);   /* they do not overlap; clockwise, as documented */
void emit_loops(const std::vector<Poly> &loops, ID2D1SimplifiedGeometrySink *sink);   /* combine()'s result as filled figures; the caller closes the sink */

struct StrokeProps {
    UINT32 start_cap = D2D1_CAP_STYLE_FLAT, end_cap = D2D1_CAP_STYLE_FLAT, dash_cap = D2D1_CAP_STYLE_FLAT, join = D2D1_LINE_JOIN_MITER;
    float miter_limit = 10, dash_offset = 0;
    UINT32 dash_style = D2D1_DASH_STYLE_SOLID, transform_type = D2D1_STROKE_TRANSFORM_TYPE_NORMAL;
    std::vector<float> dashes;   /* custom pattern (in stroke widths) */
};
/* widens polylines into outlines; filled with the nonzero rule all of them together are the stroke (the inner edge
 * of a closed line turns the other way) */
/* vis: dashes only inside this rectangle (the polylines' space, inflated by the stroke's reach); the
 * dash phase still runs through the rest. NULL: everywhere */
void stroke(const std::vector<Poly> &in, float width, const StrokeProps &s, float tol, std::vector<Poly> &out,
            const D2D1_RECT_F *vis = nullptr);
bool stroke_props_of(ID2D1StrokeStyle *s, StrokeProps *out);   /* false: not a Titania stroke style */

/* coverage mask over device pixels [x0, x0+w) x [y0, y0+h) */
struct Mask { int x0 = 0, y0 = 0, w = 0, h = 0; std::vector<uint8_t> a; };
struct IRect { int l, t, r, b; };
bool rasterize(const std::vector<Poly> &polys, bool nonzero, const IRect &clip, bool aliased, Mask &out);

/* meshes (src/d2d1_mesh.cpp) */
struct Factory;
HRESULT create_mesh(Factory *f, tt::IUnknown **out);
struct MeshTriangles { tt::ComPtr<tt::IUnknown> keep; const D2D1_TRIANGLE *t = nullptr; size_t n = 0; };   /* keep: the mesh, referenced */
HRESULT mesh_triangles(tt::IUnknown *mesh, Factory *f, MeshTriangles &out);   /* fails for what is not a closed mesh of f (NULL: of any factory) */
bool mesh_bounds(const MeshTriangles &mesh, const Mat &m, D2D1_RECT_F &out);   /* false: nothing to draw */
int rasterize_triangles(const MeshTriangles &mesh, const Mat &m, const IRect &clip, Mask &count);   /* aliased; how many triangles cover each pixel. Returns the highest count */
void mask_layer(const Mask &count, int layer, Mask &out);   /* where the count is above layer (which must be below the highest) */

/* bounds and hit tests */
void poly_bounds(const std::vector<Poly> &polys, D2D1_RECT_F *r);
bool polys_contain(const std::vector<Poly> &polys, bool nonzero, Pt p, float tol);

#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif

/* Reference-counted COM base with lock-free CAS try_addref() for safe live-map pinning. */
struct Factory;
extern tt::FiberVal<Factory *> t_flock_factory;
void WINAPI pin_release(tt::IUnknown *u);

struct QiScope {
    QiScope *prev;
    void *token = nullptr;
    void *released = nullptr;
    int net_refs = 0;
};
extern tt::FiberVal<QiScope *> t_qi_top;
void WINAPI __attribute__((noinline, cold)) qi_note_addref(void *iface);
void WINAPI __attribute__((noinline, cold)) qi_note_release(void *iface);

/* Non-COMDAT WINAPI fault-safe guest memory & QI helpers (defined in src/d2d1.cpp):
 * zero COMDAT tt_peek_table relocs, zero redundant tt_mem_* syscalls, zero XMM6-15 spills. */
bool WINAPI TT_NOSP d2d_peek_copy_ms(void *dst, const void *src, size_t n);
bool WINAPI TT_NOSP d2d_poke_copy_ms(void *dst, const void *src, size_t n);
bool WINAPI TT_NOSP d2d_poke_ptr_ms(void *dst, void *val);
void WINAPI TT_NOSP d2d_get_iface_ms(tt::IUnknown *obj, void **out);
HRESULT WINAPI TT_NOSP d2d_qi_ms(tt::IUnknown *self, const GUID *piid, void **out,
                                 const GUID *const *iids, size_t n_iids,
                                 const GUID *qi_token_iid = nullptr);

template <class Derived, class I> class Com : public I {
    LONG refs_ = 1;
    void WINAPI __attribute__((noinline, cold)) destroy_cold()
    {
        if constexpr (requires { Derived::destroy(static_cast<void *>(nullptr)); }) {
            Derived::destroy(static_cast<Derived *>(this));
        } else {
            static_cast<Derived *>(this)->unpublish();
            delete static_cast<Derived *>(this);
        }
    }
public:
    void unpublish() {}
    ULONG WINAPI TT_NOSP AddRef() override
    {
        if (__builtin_expect(t_qi_top.get() != nullptr, 0)) qi_note_addref(static_cast<void *>(static_cast<I *>(this)));
        return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
    }
    ULONG WINAPI TT_NOSP Release() override
    {
        if (__builtin_expect(t_qi_top.get() != nullptr, 0)) qi_note_release(static_cast<void *>(static_cast<I *>(this)));
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) destroy_cold();
        return (ULONG)r;
    }
    bool try_addref()
    {
        LONG r = __atomic_load_n(&refs_, __ATOMIC_ACQUIRE);
        while (r > 0) {
            if (__atomic_compare_exchange_n(&refs_, &r, r + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return true;
        }
        return false;
    }
protected:
    HRESULT TT_NOSP qi(const GUID &iid, void **out, std::initializer_list<const GUID *> iids,
                       const GUID *qi_token_iid = nullptr)
    {
        return d2d_qi_ms(static_cast<I *>(this), tt_refiid_ptr(iid), out, iids.begin(), iids.size(), qi_token_iid);
    }
};

/* Direct live-instance registry (no untrusted guest QueryInterface downcasts or un-AddRef'd pointers). */
enum class ObjKind : uint8_t {
    ColorContext, Bitmap, GradientStops, Brush, Layer, StateBlock,
    Realization, CommandList, SvgGlyphStyle, GradientMesh, GdiMetafile,
    Effect, CustomEffect, Geometry, StrokeStyle, Ink, InkStyle,
    SpriteBatch, ImageSource, Mesh, SvgAttr, SvgElem, SvgDoc, RenderTarget,
};
struct LiveEntry {
    void *obj;
    tt::IUnknown *ref_obj;
    bool (WINAPI *try_ref)(void *);
    ObjKind kind;
};
void WINAPI live_reg(const void *iface, LiveEntry e);
void WINAPI live_unreg(const void *iface);
bool WINAPI TT_NOSP live_pin_raw(const void *iface, ObjKind kind, LiveEntry *out);
bool WINAPI live_pin_or_qi_raw(tt::IUnknown *u, const GUID &public_iid, ObjKind kind, LiveEntry *out);
bool WINAPI TT_NOSP live_contains(const void *iface);

template <class RefT>
static bool WINAPI live_try_addref(void *p) { return static_cast<RefT *>(p)->try_addref(); }
template <class RefT>
inline void live_reg_obj(const void *iface, void *obj, RefT *ref_obj, ObjKind kind)
{
    live_reg(iface, {
        obj, static_cast<tt::IUnknown *>(ref_obj),
        &live_try_addref<RefT>,
        kind,
    });
}
static inline void pin_release_v(void *p) { if (p && !tt_unwind_ending) pin_release(static_cast<tt::IUnknown *>(p)); }
template <class T> struct Pin {
    T *p = nullptr;
    tt::IUnknown *ref_obj = nullptr;
    tt::UnwindUndo undo;
    __attribute__((always_inline)) Pin() : undo(nullptr, pin_release_v) {}
    __attribute__((always_inline)) Pin(T *ptr, tt::IUnknown *ro) : p(ptr), ref_obj(ro), undo(ro, pin_release_v) {}
    Pin(const Pin &) = delete;
    Pin &operator=(const Pin &) = delete;
    __attribute__((always_inline)) Pin(Pin &&o) noexcept : p(o.p), ref_obj(o.ref_obj), undo(o.ref_obj, pin_release_v)
    {
        o.undo.held(nullptr);
        o.p = nullptr;
        o.ref_obj = nullptr;
    }
    __attribute__((always_inline)) Pin &operator=(Pin &&o) noexcept
    {
        if (this != &o) {
            reset();
            p = o.p;
            ref_obj = o.ref_obj;
            undo.held(ref_obj);
            o.undo.held(nullptr);
            o.p = nullptr;
            o.ref_obj = nullptr;
        }
        return *this;
    }
    __attribute__((always_inline)) ~Pin() { reset(); }
    __attribute__((always_inline)) void reset()
    {
        tt::IUnknown *ro = ref_obj;
        p = nullptr;
        ref_obj = nullptr;
        undo.held(nullptr);
        if (ro) pin_release(ro);
    }
    T *get() const { return p; }
    T *operator->() const { return p; }
    T &operator*() const { return *p; }
    explicit operator bool() const { return p != nullptr; }
    __attribute__((always_inline)) T *detach()
    {
        T *r = p;
        p = nullptr;
        ref_obj = nullptr;
        undo.held(nullptr);
        return r;
    }
    __attribute__((always_inline)) tt::IUnknown *detach_ref()
    {
        tt::IUnknown *ro = ref_obj;
        p = nullptr;
        ref_obj = nullptr;
        undo.held(nullptr);
        return ro;
    }
};
template <class T> static inline __attribute__((always_inline)) Pin<T> live_pin(const void *iface, ObjKind kind)
{
    LiveEntry e{};
    if (!iface || !live_pin_raw(iface, kind, &e)) return {};
    return Pin<T>(static_cast<T *>(e.obj), e.ref_obj);
}
template <class T> static inline __attribute__((always_inline)) Pin<T> live_pin_or_qi(tt::IUnknown *u, const GUID &public_iid, ObjKind kind)
{
    LiveEntry e{};
    if (!u || !live_pin_or_qi_raw(u, public_iid, kind, &e)) return {};
    return Pin<T>(static_cast<T *>(e.obj), e.ref_obj);
}

/* geometry objects: pinned via live_pin(..., ObjKind::Geometry) */
struct GeometryImpl;
GeometryImpl *geometry_impl(ID2D1Geometry *g);   /* AddRef'd, or NULL for a foreign object */
const Path &geometry_path(GeometryImpl *g);       /* in the geometry's own coordinates (its transform applied) */
void geometry_release(GeometryImpl *g);
uint64_t geometry_id(GeometryImpl *g);              /* unique per geometry; 0 while a path is not closed */
struct Factory;
Factory *geometry_factory(GeometryImpl *g);

struct Factory;
void WINAPI TT_NOSP factory_addref(Factory *f);
void WINAPI TT_NOSP factory_release(Factory *f);
ID2D1Factory *WINAPI TT_NOSP factory_iface(Factory *f);
HRESULT create_rect_geometry(Factory *f, const D2D1_RECT_F &r, ID2D1RectangleGeometry **out);
HRESULT create_rounded_rect_geometry(Factory *f, const D2D1_ROUNDED_RECT &r, ID2D1RoundedRectangleGeometry **out);
HRESULT create_ellipse_geometry(Factory *f, const D2D1_ELLIPSE &e, ID2D1EllipseGeometry **out);
HRESULT create_geometry_group(Factory *f, UINT32 fill, ID2D1Geometry **g, UINT32 n, ID2D1GeometryGroup **out);
HRESULT create_transformed_geometry(Factory *f, ID2D1Geometry *src, const D2D1_MATRIX_3X2_F &m, ID2D1TransformedGeometry **out);
HRESULT create_path_geometry(Factory *f, ID2D1PathGeometry1 **out);
HRESULT create_stroke_style(Factory *f, const D2D1_STROKE_STYLE_PROPERTIES1 &p, const FLOAT *dashes, UINT32 n, ID2D1StrokeStyle1 **out);
/* a geometry sink that collects a Path (glyph outlines: IDWriteFontFace::GetGlyphRunOutline) */
struct PathSink;
PathSink *path_sink_create();
ID2D1SimplifiedGeometrySink *path_sink_iface(PathSink *s);
Path &path_sink_path(PathSink *s);
void path_sink_release(PathSink *s);

/* Fault-safe COM vtable probe before calling QueryInterface on caller-supplied D2D1 objects
 * (Windows validates pointers such as SaveDrawingState((ID2D1DrawingStateBlock *)&bad_ptr) without crashing). */
static inline bool safe_com_vtable(const void *obj)
{
    void *vptr = nullptr, *qi_fn = nullptr;
    return obj && tt_peek_ptr(obj, &vptr) && vptr && tt_peek_ptr(vptr, &qi_fn) && tt_code_callable(qi_fn);
}

} // namespace d2d
