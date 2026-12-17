/*
 * DirectWrite: the SDK interfaces and structures (vtable order and layouts as in dwrite.h) and what
 * the parts of the builtin share: src/dwrite.cpp (fonts, faces, rasterization), src/dwrite_tables.cpp
 * (what the DirectWrite 1, 2 and 3 font interfaces read from a face, color glyph runs),
 * src/dwrite_fontset.cpp (DirectWrite 3 font sets, builder, references, string lists, download queue),
 * src/dwrite_fallback.cpp (font fallback), src/dwrite_text.cpp (text analyzer, shaping, number
 * substitution, typography) and src/dwrite_layout.cpp (text formats and layouts).
 */
#pragma once
#pragma GCC diagnostic ignored "-Woverloaded-virtual"   /* IDWriteTextLayout's getters overload IDWriteTextFormat's */
#include "titania.h"
#include "com.h"
#include <ft2build.h>
#include FT_FREETYPE_H
#include <memory>
#include <vector>
#include <atomic>
#include <string>
#include <unordered_map>
#include <stdlib.h>

typedef float FLOAT;
typedef uint8_t UINT8;
#ifndef FAILED
#define FAILED(hr) ((HRESULT)(hr) < 0)
#endif
typedef uint16_t UINT16;
typedef int16_t INT16;
typedef int32_t INT32;
typedef struct { DWORD dwLowDateTime, dwHighDateTime; } FILETIME;
#define DWRITE_E_FILEFORMAT ((HRESULT)0x88985000)
#define DWRITE_E_NOFONT ((HRESULT)0x88985002)
#define DWRITE_E_FILENOTFOUND ((HRESULT)0x88985003)
#define DWRITE_E_ALREADYREGISTERED ((HRESULT)0x88985006)
#define DWRITE_E_NOCOLOR ((HRESULT)0x8898500C)
#define DWRITE_E_FLOWDIRECTIONCONFLICTS ((HRESULT)0x8898500B)   /* reading and flow directions not perpendicular */
#define E_NOT_SUFFICIENT_BUFFER_ ((HRESULT)0x8007007A)
#define E_NOT_VALID_STATE_ ((HRESULT)0x8007139F)   /* HRESULT_FROM_WIN32(ERROR_INVALID_STATE) */

TT_GUID(IID_IDWriteFactory, 0xb859ee5a, 0xd838, 0x4b5b, 0xa2, 0xe8, 0x1a, 0xdc, 0x7d, 0x93, 0xdb, 0x48);
TT_GUID(IID_IDWriteFontCollection, 0xa84cee02, 0x3eea, 0x4eee, 0xa8, 0x27, 0x87, 0xc1, 0xa0, 0x2a, 0x0f, 0xcc);
TT_GUID(IID_IDWriteFontList, 0x1a0d8438, 0x1d97, 0x4ec1, 0xae, 0xf9, 0xa2, 0xfb, 0x86, 0xed, 0x6a, 0xcb);
TT_GUID(IID_IDWriteFontFamily, 0xda20d8ef, 0x812a, 0x4c43, 0x98, 0x02, 0x62, 0xec, 0x4a, 0xbd, 0x7a, 0xdd);
TT_GUID(IID_IDWriteFont, 0xacd16696, 0x8c14, 0x4f5d, 0x87, 0x7e, 0xfe, 0x3f, 0xc1, 0xd3, 0x27, 0x37);
TT_GUID(IID_IDWriteFontFace, 0x5f49804d, 0x7024, 0x4d43, 0xbf, 0xa9, 0xd2, 0x59, 0x84, 0xf5, 0x38, 0x49);
TT_GUID(IID_IDWriteFontFile, 0x739d886a, 0xcef5, 0x47dc, 0x87, 0x69, 0x1a, 0x8b, 0x41, 0xbe, 0xbb, 0xb0);
TT_GUID(IID_IDWriteFontFileLoader, 0x727cad4e, 0xd6af, 0x4c9e, 0x8a, 0x08, 0xd6, 0x95, 0xb1, 0x1c, 0xaa, 0x49);
TT_GUID(IID_IDWriteLocalFontFileLoader, 0xb2d9f3ec, 0xc9fe, 0x4a11, 0xa2, 0xec, 0xd8, 0x62, 0x08, 0xf7, 0xc0, 0xa2);
TT_GUID(IID_IDWriteFontFileStream, 0x6d4865fe, 0x0ab8, 0x4d91, 0x8f, 0x62, 0x5d, 0xd6, 0xbe, 0x34, 0xa3, 0xe0);
TT_GUID(IID_IDWriteLocalizedStrings, 0x08256209, 0x099a, 0x4b34, 0xb8, 0x6d, 0xc2, 0x2b, 0x11, 0x0e, 0x77, 0x71);
TT_GUID(IID_IDWriteRenderingParams, 0x2f0da53a, 0x2add, 0x47cd, 0x82, 0xee, 0xd9, 0xec, 0x34, 0x68, 0x8e, 0x75);
TT_GUID(IID_IDWriteGlyphRunAnalysis, 0x7d97dbf7, 0xe085, 0x42d4, 0x81, 0xe3, 0x6a, 0x88, 0x3b, 0xde, 0xd1, 0x18);
TT_GUID(IID_IDWriteBitmapRenderTarget, 0x5e5a32a3, 0x8dff, 0x4773, 0x9f, 0xf6, 0x06, 0x96, 0xea, 0xb7, 0x72, 0x67);
TT_GUID(IID_IDWriteBitmapRenderTarget1, 0x791e8298, 0x3ef3, 0x4230, 0x98, 0x80, 0xc9, 0xbd, 0xec, 0xc4, 0x20, 0x64);
TT_GUID(IID_IDWriteGdiInterop, 0x1edd9491, 0x9853, 0x4299, 0x89, 0x8f, 0x64, 0x32, 0x98, 0x3b, 0x6f, 0x3a);
TT_GUID(IID_IDWriteFactory1, 0x30572f99, 0xdac6, 0x41db, 0xa1, 0x6e, 0x04, 0x86, 0x30, 0x7e, 0x60, 0x6a);
TT_GUID(IID_IDWriteFactory2, 0x0439fc60, 0xca44, 0x4994, 0x8d, 0xee, 0x3a, 0x9a, 0xf7, 0xb7, 0x32, 0xec);
TT_GUID(IID_IDWriteFont1, 0xacd16696, 0x8c14, 0x4f5d, 0x87, 0x7e, 0xfe, 0x3f, 0xc1, 0xd3, 0x27, 0x38);
TT_GUID(IID_IDWriteFont2, 0x29748ed6, 0x8c9c, 0x4a6a, 0xbe, 0x0b, 0xd9, 0x12, 0xe8, 0x53, 0x89, 0x44);   /* also IDWriteFont3's */
TT_GUID(IID_IDWriteFontFace1, 0xa71efdb4, 0x9fdb, 0x4838, 0xad, 0x90, 0xcf, 0xc3, 0xbe, 0x8c, 0x3d, 0xaf);
TT_GUID(IID_IDWriteFontFace2, 0xd8b768ff, 0x64bc, 0x4e66, 0x98, 0x2b, 0xec, 0x8e, 0x87, 0xf6, 0x93, 0xf7);
TT_GUID(IID_IDWriteRenderingParams1, 0x94413cf4, 0xa6fc, 0x4248, 0x8b, 0x50, 0x66, 0x74, 0x34, 0x8f, 0xca, 0xd3);
TT_GUID(IID_IDWriteRenderingParams2, 0xf9d711c3, 0x9777, 0x40ae, 0x87, 0xe8, 0x3e, 0x5a, 0xf9, 0xbf, 0x09, 0x48);
TT_GUID(IID_IDWriteFontFallback, 0xefa008f9, 0xf7a1, 0x48bf, 0xb0, 0x5c, 0xf2, 0x24, 0x71, 0x3c, 0xc0, 0xff);
TT_GUID(IID_IDWriteFontFallbackBuilder, 0xfd882d06, 0x8aba, 0x4fb8, 0xb8, 0x49, 0x8b, 0xe8, 0xb7, 0x3e, 0x14, 0xde);
TT_GUID(IID_IDWriteColorGlyphRunEnumerator, 0xd31fbe17, 0xf157, 0x41a2, 0x8d, 0x24, 0xcb, 0x77, 0x9e, 0x05, 0x60, 0xe8);
/* DirectWrite 3 (dwrite_3.h) */
TT_GUID(IID_IDWriteFontDownloadListener, 0xb06fe5b9, 0x43ec, 0x4393, 0x88, 0x1b, 0xdb, 0xe4, 0xdc, 0x72, 0xfd, 0xa7);
TT_GUID(IID_IDWriteFontDownloadQueue, 0xb71e6052, 0x5aea, 0x4fa3, 0x83, 0x2e, 0xf6, 0x0d, 0x43, 0x1f, 0x7e, 0x91);
TT_GUID(IID_IDWriteRenderingParams3, 0xb7924baa, 0x391b, 0x412a, 0x8c, 0x5c, 0xe4, 0x4c, 0xc2, 0xd8, 0x67, 0xdc);
TT_GUID(IID_IDWriteStringList, 0xcfee3140, 0x1157, 0x47ca, 0x8b, 0x85, 0x31, 0xbf, 0xcf, 0x3f, 0x2d, 0x0e);
TT_GUID(IID_IDWriteFontSet, 0x53585141, 0xd9f8, 0x4095, 0x83, 0x21, 0xd7, 0x3c, 0xf6, 0xbd, 0x11, 0x6b);
TT_GUID(IID_IDWriteFontCollection1, 0x53585141, 0xd9f8, 0x4095, 0x83, 0x21, 0xd7, 0x3c, 0xf6, 0xbd, 0x11, 0x6c);
TT_GUID(IID_IDWriteFontFaceReference, 0x5e7fa7ca, 0xdde3, 0x424c, 0x89, 0xf0, 0x9f, 0xcd, 0x6f, 0xed, 0x58, 0xcd);
TT_GUID(IID_IDWriteFontList1, 0xda20d8ef, 0x812a, 0x4c43, 0x98, 0x02, 0x62, 0xec, 0x4a, 0xbd, 0x7a, 0xde);
TT_GUID(IID_IDWriteFontFamily1, 0xda20d8ef, 0x812a, 0x4c43, 0x98, 0x02, 0x62, 0xec, 0x4a, 0xbd, 0x7a, 0xdf);
TT_GUID(IID_IDWriteFontFace3, 0xd37d7598, 0x09be, 0x4222, 0xa2, 0x36, 0x20, 0x81, 0x34, 0x1c, 0xc1, 0xf2);
TT_GUID(IID_IDWriteFontSetBuilder, 0x2f642afe, 0x9c68, 0x4f40, 0xb8, 0xbe, 0x45, 0x74, 0x01, 0xaf, 0xcb, 0x3d);
TT_GUID(IID_IDWriteFactory3, 0x9a1b41c3, 0xd3bb, 0x466a, 0x87, 0xfc, 0xfe, 0x67, 0x55, 0x6a, 0x3b, 0x65);
TT_GUID(IID_IDWriteGdiInterop1, 0x4556be70, 0x3abd, 0x4f70, 0x90, 0xbe, 0x42, 0x17, 0x80, 0xa6, 0xf5, 0x15);

/* ================================================================== interfaces (SDK vtable order) */

struct IDWriteFontCollection; struct IDWriteFontFamily; struct IDWriteFont; struct IDWriteFontFace;
struct IDWriteFontFile; struct IDWriteFontFileLoader; struct IDWriteFontFileStream; struct IDWriteLocalizedStrings;
struct IDWriteRenderingParams; struct IDWriteGlyphRunAnalysis; struct IDWriteGdiInterop; struct IDWriteFontList;
struct IDWriteFontCollectionLoader; struct IDWriteFontFileEnumerator; struct IDWriteFactory_;
struct IDWriteFontFaceReference; struct IDWriteFontFace3; struct IDWriteFontSet;
struct IDWriteFontDownloadQueue; struct IDWriteStringList; struct IDWriteRenderingParams3;
struct IDWriteFontCollection1; struct IDWriteFontFamily1; struct IDWriteFontSetBuilder;

struct DWRITE_FONT_METRICS_ { UINT16 designUnitsPerEm, ascent, descent; INT16 lineGap; UINT16 capHeight, xHeight; INT16 underlinePosition; UINT16 underlineThickness; INT16 strikethroughPosition; UINT16 strikethroughThickness; };
struct DWRITE_GLYPH_METRICS_ { INT32 leftSideBearing; UINT32 advanceWidth; INT32 rightSideBearing, topSideBearing; UINT32 advanceHeight; INT32 bottomSideBearing, verticalOriginY; };
struct DWRITE_GLYPH_OFFSET_ { FLOAT advanceOffset, ascenderOffset; };
struct DWRITE_MATRIX_ { FLOAT m11, m12, m21, m22, dx, dy; };
struct DWRITE_GLYPH_RUN_ { IDWriteFontFace *fontFace; FLOAT fontEmSize; UINT32 glyphCount; const UINT16 *glyphIndices; const FLOAT *glyphAdvances; const DWRITE_GLYPH_OFFSET_ *glyphOffsets; BOOL isSideways; UINT32 bidiLevel; };
struct POINT2F { FLOAT x, y; };
struct BEZIER { POINT2F p1, p2, p3; };
struct LOGFONTW_ { LONG lfHeight, lfWidth, lfEscapement, lfOrientation, lfWeight; BYTE lfItalic, lfUnderline, lfStrikeOut, lfCharSet, lfOutPrecision, lfClipPrecision, lfQuality, lfPitchAndFamily; WCHAR lfFaceName[32]; };
struct RECT_ { LONG left, top, right, bottom; };
struct SIZE_ { LONG cx, cy; };
TT_ASSERT64(sizeof(DWRITE_GLYPH_RUN_) == 48 && sizeof(LOGFONTW_) == 92, "DirectWrite layouts");
struct DWRITE_FONT_METRICS1_ {
    DWRITE_FONT_METRICS_ base;
    INT16 glyphBoxLeft, glyphBoxTop, glyphBoxRight, glyphBoxBottom;
    INT16 subscriptPositionX, subscriptPositionY, subscriptSizeX, subscriptSizeY;
    INT16 superscriptPositionX, superscriptPositionY, superscriptSizeX, superscriptSizeY;
    BOOL hasTypographicMetrics;
};
struct DWRITE_CARET_METRICS_ { INT16 slopeRise, slopeRun, offset; };
struct DWRITE_UNICODE_RANGE_ { UINT32 first, last; };
struct DWRITE_PANOSE_ { UINT8 values[10]; };
struct DWRITE_COLOR_F_ { FLOAT r, g, b, a; };
struct DWRITE_GLYPH_RUN_DESCRIPTION_;
struct DWRITE_COLOR_GLYPH_RUN_ {
    DWRITE_GLYPH_RUN_ glyphRun;
    DWRITE_GLYPH_RUN_DESCRIPTION_ *glyphRunDescription;
    FLOAT baselineOriginX, baselineOriginY;
    DWRITE_COLOR_F_ runColor;
    UINT16 paletteIndex;   /* 0xFFFF: the text color, runColor is not used */
};
static_assert(sizeof(DWRITE_FONT_METRICS1_) == 48 && offsetof(DWRITE_FONT_METRICS1_, glyphBoxLeft) == 20 && sizeof(DWRITE_CARET_METRICS_) == 6 &&
              sizeof(DWRITE_COLOR_GLYPH_RUN_) == (sizeof(void *) == 8 ? 88 : 64), "DirectWrite 1 and 2 layouts");

/* DirectWrite 3 enums and structs. DWRITE_RENDERING_MODE1_ is a distinct enum type so virtual methods
 * taking it in IDWriteFontFace3 / IDWriteFactory3 get their own vtable slots instead of overriding v2. */
enum DWRITE_LOCALITY_ : int {
    DWRITE_LOCALITY_REMOTE_ = 0,
    DWRITE_LOCALITY_PARTIAL_ = 1,
    DWRITE_LOCALITY_LOCAL_ = 2,
};
enum DWRITE_RENDERING_MODE1_ : int {
    DWRITE_RENDERING_MODE1_DEFAULT_ = 0,
    DWRITE_RENDERING_MODE1_ALIASED_ = 1,
    DWRITE_RENDERING_MODE1_GDI_CLASSIC_ = 2,
    DWRITE_RENDERING_MODE1_GDI_NATURAL_ = 3,
    DWRITE_RENDERING_MODE1_NATURAL_ = 4,
    DWRITE_RENDERING_MODE1_NATURAL_SYMMETRIC_ = 5,
    DWRITE_RENDERING_MODE1_OUTLINE_ = 6,
    DWRITE_RENDERING_MODE1_NATURAL_SYMMETRIC_DOWNSAMPLED_ = 7,
};
enum DWRITE_FONT_PROPERTY_ID_ : int {
    DWRITE_FONT_PROPERTY_ID_NONE_ = 0,
    DWRITE_FONT_PROPERTY_ID_WEIGHT_STRETCH_STYLE_FAMILY_NAME_ = 1,
    DWRITE_FONT_PROPERTY_ID_TYPOGRAPHIC_FAMILY_NAME_ = 2,
    DWRITE_FONT_PROPERTY_ID_WEIGHT_STRETCH_STYLE_FACE_NAME_ = 3,
    DWRITE_FONT_PROPERTY_ID_FULL_NAME_ = 4,
    DWRITE_FONT_PROPERTY_ID_WIN32_FAMILY_NAME_ = 5,
    DWRITE_FONT_PROPERTY_ID_POSTSCRIPT_NAME_ = 6,
    DWRITE_FONT_PROPERTY_ID_DESIGN_SCRIPT_LANGUAGE_TAG_ = 7,
    DWRITE_FONT_PROPERTY_ID_SUPPORTED_SCRIPT_LANGUAGE_TAG_ = 8,
    DWRITE_FONT_PROPERTY_ID_SEMANTIC_TAG_ = 9,
    DWRITE_FONT_PROPERTY_ID_WEIGHT_ = 10,
    DWRITE_FONT_PROPERTY_ID_STRETCH_ = 11,
    DWRITE_FONT_PROPERTY_ID_STYLE_ = 12,
    DWRITE_FONT_PROPERTY_ID_TYPOGRAPHIC_FACE_NAME_ = 13,
    DWRITE_FONT_PROPERTY_ID_TOTAL_RS3_ = 14,
};
struct DWRITE_FONT_PROPERTY_ {
    int propertyId;
    const WCHAR *propertyValue;
    const WCHAR *localeName;
};
struct FONTSIGNATURE_ {
    DWORD fsUsb[4];
    DWORD fsCsb[2];
};
static_assert(sizeof(DWRITE_FONT_PROPERTY_) == (sizeof(void *) == 8 ? 24 : 12) &&
              offsetof(DWRITE_FONT_PROPERTY_, propertyValue) == (sizeof(void *) == 8 ? 8 : 4) &&
              offsetof(DWRITE_FONT_PROPERTY_, localeName) == (sizeof(void *) == 8 ? 16 : 8) &&
              sizeof(FONTSIGNATURE_) == 24 && sizeof(FILETIME) == 8, "DirectWrite 3 layouts");

struct IDWriteGeometrySink : tt::IUnknown {   /* ID2D1SimplifiedGeometrySink, implemented by the caller */
    virtual void WINAPI SetFillMode(int mode) = 0;
    virtual void WINAPI SetSegmentFlags(int flags) = 0;
    virtual void WINAPI BeginFigure(POINT2F start, int begin) = 0;
    virtual void WINAPI AddLines(const POINT2F *pts, UINT n) = 0;
    virtual void WINAPI AddBeziers(const BEZIER *b, UINT n) = 0;
    virtual void WINAPI EndFigure(int end) = 0;
    virtual HRESULT WINAPI Close() = 0;
};
struct IDWriteFontFileStream : tt::IUnknown {
    virtual HRESULT WINAPI ReadFileFragment(const void **start, UINT64 off, UINT64 size, void **ctx) = 0;
    virtual void WINAPI ReleaseFileFragment(void *ctx) = 0;
    virtual HRESULT WINAPI GetFileSize(UINT64 *size) = 0;
    virtual HRESULT WINAPI GetLastWriteTime(UINT64 *t) = 0;
};
struct IDWriteFontFileLoader : tt::IUnknown {
    virtual HRESULT WINAPI CreateStreamFromKey(const void *key, UINT32 size, IDWriteFontFileStream **stream) = 0;
};
struct IDWriteLocalFontFileLoader : IDWriteFontFileLoader {
    virtual HRESULT WINAPI GetFilePathLengthFromKey(const void *key, UINT32 size, UINT32 *len) = 0;
    virtual HRESULT WINAPI GetFilePathFromKey(const void *key, UINT32 size, WCHAR *path, UINT32 len) = 0;
    virtual HRESULT WINAPI GetLastWriteTimeFromKey(const void *key, UINT32 size, int64_t *t) = 0;
};
struct IDWriteFontFile : tt::IUnknown {
    virtual HRESULT WINAPI GetReferenceKey(const void **key, UINT32 *size) = 0;
    virtual HRESULT WINAPI GetLoader(IDWriteFontFileLoader **loader) = 0;
    virtual HRESULT WINAPI Analyze(BOOL *supported, int *file_type, int *face_type, UINT32 *faces) = 0;
};
struct IDWriteFontFileEnumerator : tt::IUnknown {
    virtual HRESULT WINAPI MoveNext(BOOL *has_current) = 0;
    virtual HRESULT WINAPI GetCurrentFontFile(IDWriteFontFile **file) = 0;
};
struct IDWriteFontCollectionLoader : tt::IUnknown {
    virtual HRESULT WINAPI CreateEnumeratorFromKey(IDWriteFactory_ *factory, const void *key, UINT32 size, IDWriteFontFileEnumerator **e) = 0;
};
struct IDWriteLocalizedStrings : tt::IUnknown {
    virtual UINT32 WINAPI GetCount() = 0;
    virtual HRESULT WINAPI FindLocaleName(const WCHAR *locale, UINT32 *index, BOOL *exists) = 0;
    virtual HRESULT WINAPI GetLocaleNameLength(UINT32 i, UINT32 *len) = 0;
    virtual HRESULT WINAPI GetLocaleName(UINT32 i, WCHAR *buf, UINT32 size) = 0;
    virtual HRESULT WINAPI GetStringLength(UINT32 i, UINT32 *len) = 0;
    virtual HRESULT WINAPI GetString(UINT32 i, WCHAR *buf, UINT32 size) = 0;
};
struct IDWriteRenderingParams : tt::IUnknown {
    virtual FLOAT WINAPI GetGamma() = 0;
    virtual FLOAT WINAPI GetEnhancedContrast() = 0;
    virtual FLOAT WINAPI GetClearTypeLevel() = 0;
    virtual int WINAPI GetPixelGeometry() = 0;
    virtual int WINAPI GetRenderingMode() = 0;
};
struct IDWriteFontFace : tt::IUnknown {
    virtual int WINAPI GetType() = 0;
    virtual HRESULT WINAPI GetFiles(UINT32 *n, IDWriteFontFile **files) = 0;
    virtual UINT32 WINAPI GetIndex() = 0;
    virtual int WINAPI GetSimulations() = 0;
    virtual BOOL WINAPI IsSymbolFont() = 0;
    virtual void WINAPI GetMetrics(DWRITE_FONT_METRICS_ *m) = 0;
    virtual UINT16 WINAPI GetGlyphCount() = 0;
    virtual HRESULT WINAPI GetDesignGlyphMetrics(const UINT16 *glyphs, UINT32 n, DWRITE_GLYPH_METRICS_ *m, BOOL sideways) = 0;
    virtual HRESULT WINAPI GetGlyphIndices(const UINT32 *cps, UINT32 n, UINT16 *glyphs) = 0;
    virtual HRESULT WINAPI TryGetFontTable(UINT32 tag, const void **data, UINT32 *size, void **ctx, BOOL *exists) = 0;
    virtual void WINAPI ReleaseFontTable(void *ctx) = 0;
    virtual HRESULT WINAPI GetGlyphRunOutline(FLOAT em, const UINT16 *glyphs, const FLOAT *adv, const DWRITE_GLYPH_OFFSET_ *offs, UINT32 n, BOOL sideways, BOOL rtl, IDWriteGeometrySink *sink) = 0;
    virtual HRESULT WINAPI GetRecommendedRenderingMode(FLOAT em, FLOAT ppd, int measuring, IDWriteRenderingParams *params, int *mode) = 0;
    virtual HRESULT WINAPI GetGdiCompatibleMetrics(FLOAT em, FLOAT ppd, const DWRITE_MATRIX_ *t, DWRITE_FONT_METRICS_ *m) = 0;
    virtual HRESULT WINAPI GetGdiCompatibleGlyphMetrics(FLOAT em, FLOAT ppd, const DWRITE_MATRIX_ *t, BOOL natural, const UINT16 *glyphs, UINT32 n, DWRITE_GLYPH_METRICS_ *m, BOOL sideways) = 0;
};
struct IDWriteFont : tt::IUnknown {
    virtual HRESULT WINAPI GetFontFamily(IDWriteFontFamily **family) = 0;
    virtual int WINAPI GetWeight() = 0;
    virtual int WINAPI GetStretch() = 0;
    virtual int WINAPI GetStyle() = 0;
    virtual BOOL WINAPI IsSymbolFont() = 0;
    virtual HRESULT WINAPI GetFaceNames(IDWriteLocalizedStrings **names) = 0;
    virtual HRESULT WINAPI GetInformationalStrings(int id, IDWriteLocalizedStrings **s, BOOL *exists) = 0;
    virtual int WINAPI GetSimulations() = 0;
    virtual void WINAPI GetMetrics(DWRITE_FONT_METRICS_ *m) = 0;
    virtual HRESULT WINAPI HasCharacter(UINT32 cp, BOOL *exists) = 0;
    virtual HRESULT WINAPI CreateFontFace(IDWriteFontFace **face) = 0;
};
struct IDWriteFontList : tt::IUnknown {
    virtual HRESULT WINAPI GetFontCollection(IDWriteFontCollection **c) = 0;
    virtual UINT32 WINAPI GetFontCount() = 0;
    virtual HRESULT WINAPI GetFont(UINT32 i, IDWriteFont **font) = 0;
};
struct IDWriteFontFamily : IDWriteFontList {
    virtual HRESULT WINAPI GetFamilyNames(IDWriteLocalizedStrings **names) = 0;
    virtual HRESULT WINAPI GetFirstMatchingFont(int weight, int stretch, int style, IDWriteFont **font) = 0;
    virtual HRESULT WINAPI GetMatchingFonts(int weight, int stretch, int style, IDWriteFontList **fonts) = 0;
};
struct IDWriteFontCollection : tt::IUnknown {
    virtual UINT32 WINAPI GetFontFamilyCount() = 0;
    virtual HRESULT WINAPI GetFontFamily(UINT32 i, IDWriteFontFamily **family) = 0;
    virtual HRESULT WINAPI FindFamilyName(const WCHAR *name, UINT32 *index, BOOL *exists) = 0;
    virtual HRESULT WINAPI GetFontFromFontFace(IDWriteFontFace *face, IDWriteFont **font) = 0;
};
struct IDWriteGlyphRunAnalysis : tt::IUnknown {
    virtual HRESULT WINAPI GetAlphaTextureBounds(int type, RECT_ *bounds) = 0;
    virtual HRESULT WINAPI CreateAlphaTexture(int type, const RECT_ *bounds, BYTE *alpha, UINT32 size) = 0;
    virtual HRESULT WINAPI GetAlphaBlendParams(IDWriteRenderingParams *p, FLOAT *gamma, FLOAT *contrast, FLOAT *cleartype) = 0;
};
struct IDWriteBitmapRenderTarget : tt::IUnknown {
    virtual HRESULT WINAPI DrawGlyphRun(FLOAT x, FLOAT y, int measuring, const DWRITE_GLYPH_RUN_ *run, IDWriteRenderingParams *params, DWORD color, RECT_ *blackbox) = 0;
    virtual HDC WINAPI GetMemoryDC() = 0;
    virtual FLOAT WINAPI GetPixelsPerDip() = 0;
    virtual HRESULT WINAPI SetPixelsPerDip(FLOAT ppd) = 0;
    virtual HRESULT WINAPI GetCurrentTransform(DWRITE_MATRIX_ *t) = 0;
    virtual HRESULT WINAPI SetCurrentTransform(const DWRITE_MATRIX_ *t) = 0;
    virtual HRESULT WINAPI GetSize(SIZE_ *sz) = 0;
    virtual HRESULT WINAPI Resize(UINT32 w, UINT32 h) = 0;
};
struct IDWriteBitmapRenderTarget1 : IDWriteBitmapRenderTarget {
    virtual int WINAPI GetTextAntialiasMode() = 0;
    virtual HRESULT WINAPI SetTextAntialiasMode(int mode) = 0;
};
struct IDWriteGdiInterop : tt::IUnknown {
    virtual HRESULT WINAPI CreateFontFromLOGFONT(const LOGFONTW_ *lf, IDWriteFont **font) = 0;
    virtual HRESULT WINAPI ConvertFontToLOGFONT(IDWriteFont *font, LOGFONTW_ *lf, BOOL *system) = 0;
    virtual HRESULT WINAPI ConvertFontFaceToLOGFONT(IDWriteFontFace *face, LOGFONTW_ *lf) = 0;
    virtual HRESULT WINAPI CreateFontFaceFromHdc(HDC dc, IDWriteFontFace **face) = 0;
    virtual HRESULT WINAPI CreateBitmapRenderTarget(HDC dc, UINT32 w, UINT32 h, void **target) = 0;
};
struct IDWriteFactory_ : tt::IUnknown {
    virtual HRESULT WINAPI GetSystemFontCollection(IDWriteFontCollection **c, BOOL check) = 0;
    virtual HRESULT WINAPI CreateCustomFontCollection(IDWriteFontCollectionLoader *l, const void *key, UINT32 size, IDWriteFontCollection **c) = 0;
    virtual HRESULT WINAPI RegisterFontCollectionLoader(IDWriteFontCollectionLoader *l) = 0;
    virtual HRESULT WINAPI UnregisterFontCollectionLoader(IDWriteFontCollectionLoader *l) = 0;
    virtual HRESULT WINAPI CreateFontFileReference(const WCHAR *path, const FILETIME *t, IDWriteFontFile **f) = 0;
    virtual HRESULT WINAPI CreateCustomFontFileReference(const void *key, UINT32 size, IDWriteFontFileLoader *l, IDWriteFontFile **f) = 0;
    virtual HRESULT WINAPI CreateFontFace(int type, UINT32 n, IDWriteFontFile *const *files, UINT32 index, int sims, IDWriteFontFace **face) = 0;
    virtual HRESULT WINAPI CreateRenderingParams(IDWriteRenderingParams **p) = 0;
    virtual HRESULT WINAPI CreateMonitorRenderingParams(void *monitor, IDWriteRenderingParams **p) = 0;
    virtual HRESULT WINAPI CreateCustomRenderingParams(FLOAT gamma, FLOAT contrast, FLOAT cleartype, int geometry, int mode, IDWriteRenderingParams **p) = 0;
    virtual HRESULT WINAPI RegisterFontFileLoader(IDWriteFontFileLoader *l) = 0;
    virtual HRESULT WINAPI UnregisterFontFileLoader(IDWriteFontFileLoader *l) = 0;
    virtual HRESULT WINAPI CreateTextFormat(const WCHAR *family, IDWriteFontCollection *c, int weight, int style, int stretch, FLOAT size, const WCHAR *locale, void **format) = 0;
    virtual HRESULT WINAPI CreateTypography(void **t) = 0;
    virtual HRESULT WINAPI GetGdiInterop(IDWriteGdiInterop **g) = 0;
    virtual HRESULT WINAPI CreateTextLayout(const WCHAR *s, UINT32 len, void *format, FLOAT w, FLOAT h, void **layout) = 0;
    virtual HRESULT WINAPI CreateGdiCompatibleTextLayout(const WCHAR *s, UINT32 len, void *format, FLOAT w, FLOAT h, FLOAT ppd, const DWRITE_MATRIX_ *t, BOOL natural, void **layout) = 0;
    virtual HRESULT WINAPI CreateEllipsisTrimmingSign(void *format, void **sign) = 0;
    virtual HRESULT WINAPI CreateTextAnalyzer(void **a) = 0;
    virtual HRESULT WINAPI CreateNumberSubstitution(int method, const WCHAR *locale, BOOL ignore, void **s) = 0;
    virtual HRESULT WINAPI CreateGlyphRunAnalysis(const DWRITE_GLYPH_RUN_ *run, FLOAT ppd, const DWRITE_MATRIX_ *t, int mode, int measuring, FLOAT x, FLOAT y, IDWriteGlyphRunAnalysis **a) = 0;
};

/* ---- DirectWrite 1 and 2 (dwrite_1.h, dwrite_2.h). Overloads of inherited methods are slots of their own. */
struct IDWriteTextAnalysisSource;
struct IDWriteRenderingParams1 : IDWriteRenderingParams {
    virtual FLOAT WINAPI GetGrayscaleEnhancedContrast() = 0;
};
struct IDWriteRenderingParams2 : IDWriteRenderingParams1 {
    virtual int WINAPI GetGridFitMode() = 0;
};
struct IDWriteFontFace1 : IDWriteFontFace {
    virtual void WINAPI GetMetrics(DWRITE_FONT_METRICS1_ *m) = 0;
    virtual HRESULT WINAPI GetGdiCompatibleMetrics(FLOAT em, FLOAT ppd, const DWRITE_MATRIX_ *t, DWRITE_FONT_METRICS1_ *m) = 0;
    virtual void WINAPI GetCaretMetrics(DWRITE_CARET_METRICS_ *m) = 0;
    virtual HRESULT WINAPI GetUnicodeRanges(UINT32 max, DWRITE_UNICODE_RANGE_ *ranges, UINT32 *count) = 0;
    virtual BOOL WINAPI IsMonospacedFont() = 0;
    virtual HRESULT WINAPI GetDesignGlyphAdvances(UINT32 n, const UINT16 *glyphs, INT32 *advances, BOOL sideways) = 0;
    virtual HRESULT WINAPI GetGdiCompatibleGlyphAdvances(FLOAT em, FLOAT ppd, const DWRITE_MATRIX_ *t, BOOL natural, BOOL sideways, UINT32 n, const UINT16 *glyphs, INT32 *advances) = 0;
    virtual HRESULT WINAPI GetKerningPairAdjustments(UINT32 n, const UINT16 *glyphs, INT32 *adjustments) = 0;
    virtual BOOL WINAPI HasKerningPairs() = 0;
    virtual HRESULT WINAPI GetRecommendedRenderingMode(FLOAT em, FLOAT dpi_x, FLOAT dpi_y, const DWRITE_MATRIX_ *t, BOOL sideways, int threshold, int measuring, int *mode) = 0;
    virtual HRESULT WINAPI GetVerticalGlyphVariants(UINT32 n, const UINT16 *nominal, UINT16 *vertical) = 0;
    virtual BOOL WINAPI HasVerticalGlyphVariants() = 0;
};
struct IDWriteFontFace2 : IDWriteFontFace1 {
    virtual BOOL WINAPI IsColorFont() = 0;
    virtual UINT32 WINAPI GetColorPaletteCount() = 0;
    virtual UINT32 WINAPI GetPaletteEntryCount() = 0;
    virtual HRESULT WINAPI GetPaletteEntries(UINT32 palette, UINT32 first, UINT32 n, DWRITE_COLOR_F_ *entries) = 0;
    virtual HRESULT WINAPI GetRecommendedRenderingMode(FLOAT em, FLOAT dpi_x, FLOAT dpi_y, const DWRITE_MATRIX_ *t, BOOL sideways, int threshold, int measuring,
        IDWriteRenderingParams *params, int *mode, int *grid_fit) = 0;
};
struct IDWriteFont1 : IDWriteFont {
    virtual void WINAPI GetMetrics(DWRITE_FONT_METRICS1_ *m) = 0;
    virtual void WINAPI GetPanose(DWRITE_PANOSE_ *p) = 0;
    virtual HRESULT WINAPI GetUnicodeRanges(UINT32 max, DWRITE_UNICODE_RANGE_ *ranges, UINT32 *count) = 0;
    virtual BOOL WINAPI IsMonospacedFont() = 0;
};
struct IDWriteFont2 : IDWriteFont1 {
    virtual BOOL WINAPI IsColorFont() = 0;
};
/* The SDK gives IDWriteFont3 the IID of IDWriteFont2, so whoever asks for either gets this vtable. */
struct IDWriteFont3 : IDWriteFont2 {
    virtual HRESULT WINAPI CreateFontFace(IDWriteFontFace3 **face3) = 0;
    virtual BOOL WINAPI Equals(IDWriteFont *font) = 0;
    virtual HRESULT WINAPI GetFontFaceReference(IDWriteFontFaceReference **reference) = 0;
    virtual BOOL WINAPI HasCharacter(UINT32 cp) = 0;
    virtual int WINAPI GetLocality() = 0;
};
struct IDWriteColorGlyphRunEnumerator : tt::IUnknown {
    virtual HRESULT WINAPI MoveNext(BOOL *has_run) = 0;
    virtual HRESULT WINAPI GetCurrentRun(const DWRITE_COLOR_GLYPH_RUN_ **run) = 0;
};
struct IDWriteFontFallback : tt::IUnknown {
    virtual HRESULT WINAPI MapCharacters(IDWriteTextAnalysisSource *src, UINT32 pos, UINT32 len, IDWriteFontCollection *base_coll, const WCHAR *base_family,
        int weight, int style, int stretch, UINT32 *mapped_len, IDWriteFont **mapped_font, FLOAT *scale) = 0;
};
struct IDWriteFontFallbackBuilder : tt::IUnknown {
    virtual HRESULT WINAPI AddMapping(const DWRITE_UNICODE_RANGE_ *ranges, UINT32 range_count, const WCHAR **families, UINT32 family_count,
        IDWriteFontCollection *coll, const WCHAR *locale, const WCHAR *base_family, FLOAT scale) = 0;
    virtual HRESULT WINAPI AddMappings(IDWriteFontFallback *fallback) = 0;
    virtual HRESULT WINAPI CreateFontFallback(IDWriteFontFallback **fallback) = 0;
};
struct IDWriteFactory1 : IDWriteFactory_ {
    virtual HRESULT WINAPI GetEudcFontCollection(IDWriteFontCollection **c, BOOL check) = 0;
    virtual HRESULT WINAPI CreateCustomRenderingParams(FLOAT gamma, FLOAT contrast, FLOAT gray_contrast, FLOAT cleartype, int geometry, int mode, IDWriteRenderingParams1 **p) = 0;
};
struct IDWriteFactory2 : IDWriteFactory1 {
    virtual HRESULT WINAPI GetSystemFontFallback(IDWriteFontFallback **f) = 0;
    virtual HRESULT WINAPI CreateFontFallbackBuilder(IDWriteFontFallbackBuilder **b) = 0;
    virtual HRESULT WINAPI TranslateColorGlyphRun(FLOAT x, FLOAT y, const DWRITE_GLYPH_RUN_ *run, const DWRITE_GLYPH_RUN_DESCRIPTION_ *desc, int measuring,
        const DWRITE_MATRIX_ *t, UINT32 palette, IDWriteColorGlyphRunEnumerator **layers) = 0;
    virtual HRESULT WINAPI CreateCustomRenderingParams(FLOAT gamma, FLOAT contrast, FLOAT gray_contrast, FLOAT cleartype, int geometry, int mode, int grid_fit, IDWriteRenderingParams2 **p) = 0;
    virtual HRESULT WINAPI CreateGlyphRunAnalysis(const DWRITE_GLYPH_RUN_ *run, const DWRITE_MATRIX_ *t, int mode, int measuring, int grid_fit, int antialias, FLOAT x, FLOAT y, IDWriteGlyphRunAnalysis **a) = 0;
};

/* ---- DirectWrite 3 (dwrite_3.h). Same-interface overloads are declared in MSVC COM vtable order
 * (which reverses C++ SDK declaration order; matches mingw dwrite_3.h C Vtbl). */
/* implemented by the caller: global scope (see CLAUDE.md, devirtualisation) */
struct IDWriteFontDownloadListener : tt::IUnknown {
    virtual void WINAPI DownloadCompleted(IDWriteFontDownloadQueue *queue, tt::IUnknown *context, HRESULT result) = 0;
};
struct IDWriteFontDownloadQueue : tt::IUnknown {
    virtual HRESULT WINAPI AddListener(IDWriteFontDownloadListener *listener, UINT32 *token) = 0;
    virtual HRESULT WINAPI RemoveListener(UINT32 token) = 0;
    virtual BOOL WINAPI IsEmpty() = 0;
    virtual HRESULT WINAPI BeginDownload(tt::IUnknown *context) = 0;
    virtual HRESULT WINAPI CancelDownload() = 0;
    virtual UINT64 WINAPI GetGenerationCount() = 0;
};
struct IDWriteRenderingParams3 : IDWriteRenderingParams2 {
    virtual DWRITE_RENDERING_MODE1_ WINAPI GetRenderingMode1() = 0;
};
struct IDWriteStringList : tt::IUnknown {
    virtual UINT32 WINAPI GetCount() = 0;
    virtual HRESULT WINAPI GetLocaleNameLength(UINT32 i, UINT32 *len) = 0;
    virtual HRESULT WINAPI GetLocaleName(UINT32 i, WCHAR *buf, UINT32 size) = 0;
    virtual HRESULT WINAPI GetStringLength(UINT32 i, UINT32 *len) = 0;
    virtual HRESULT WINAPI GetString(UINT32 i, WCHAR *buf, UINT32 size) = 0;
};
struct IDWriteFontFaceReference : tt::IUnknown {
    virtual HRESULT WINAPI CreateFontFace(IDWriteFontFace3 **fontface) = 0;
    virtual HRESULT WINAPI CreateFontFaceWithSimulations(int simulations, IDWriteFontFace3 **fontface) = 0;
    virtual BOOL WINAPI Equals(IDWriteFontFaceReference *reference) = 0;
    virtual UINT32 WINAPI GetFontFaceIndex() = 0;
    virtual int WINAPI GetSimulations() = 0;
    virtual HRESULT WINAPI GetFontFile(IDWriteFontFile **fontfile) = 0;
    virtual UINT64 WINAPI GetLocalFileSize() = 0;
    virtual UINT64 WINAPI GetFileSize() = 0;
    virtual HRESULT WINAPI GetFileTime(FILETIME *writetime) = 0;
    virtual int WINAPI GetLocality() = 0;
    virtual HRESULT WINAPI EnqueueFontDownloadRequest() = 0;
    virtual HRESULT WINAPI EnqueueCharacterDownloadRequest(const WCHAR *chars, UINT32 count) = 0;
    virtual HRESULT WINAPI EnqueueGlyphDownloadRequest(const UINT16 *glyphs, UINT32 count) = 0;
    virtual HRESULT WINAPI EnqueueFileFragmentDownloadRequest(UINT64 offset, UINT64 size) = 0;
};
struct IDWriteFontFace3 : IDWriteFontFace2 {
    virtual HRESULT WINAPI GetFontFaceReference(IDWriteFontFaceReference **reference) = 0;
    virtual void WINAPI GetPanose(DWRITE_PANOSE_ *panose) = 0;
    virtual int WINAPI GetWeight() = 0;
    virtual int WINAPI GetStretch() = 0;
    virtual int WINAPI GetStyle() = 0;
    virtual HRESULT WINAPI GetFamilyNames(IDWriteLocalizedStrings **names) = 0;
    virtual HRESULT WINAPI GetFaceNames(IDWriteLocalizedStrings **names) = 0;
    virtual HRESULT WINAPI GetInformationalStrings(int id, IDWriteLocalizedStrings **strings, BOOL *exists) = 0;
    virtual BOOL WINAPI HasCharacter(UINT32 cp) = 0;
    virtual HRESULT WINAPI GetRecommendedRenderingMode(FLOAT em, FLOAT dpi_x, FLOAT dpi_y, const DWRITE_MATRIX_ *t, BOOL sideways, int threshold, int measuring,
        IDWriteRenderingParams *params, DWRITE_RENDERING_MODE1_ *mode, int *grid_fit) = 0;
    virtual BOOL WINAPI IsCharacterLocal(UINT32 cp) = 0;
    virtual BOOL WINAPI IsGlyphLocal(UINT16 glyph) = 0;
    virtual HRESULT WINAPI AreCharactersLocal(const WCHAR *chars, UINT32 count, BOOL enqueue_if_not, BOOL *are_local) = 0;
    virtual HRESULT WINAPI AreGlyphsLocal(const UINT16 *glyphs, UINT32 count, BOOL enqueue_if_not, BOOL *are_local) = 0;
};
struct IDWriteFontList1 : IDWriteFontList {
    virtual int WINAPI GetFontLocality(UINT32 index) = 0;
    virtual HRESULT WINAPI GetFont(UINT32 index, IDWriteFont3 **font) = 0;
    virtual HRESULT WINAPI GetFontFaceReference(UINT32 index, IDWriteFontFaceReference **reference) = 0;
};
struct IDWriteFontFamily1 : IDWriteFontFamily {
    virtual int WINAPI GetFontLocality(UINT32 index) = 0;
    virtual HRESULT WINAPI GetFont(UINT32 index, IDWriteFont3 **font) = 0;
    virtual HRESULT WINAPI GetFontFaceReference(UINT32 index, IDWriteFontFaceReference **reference) = 0;
};
struct IDWriteFontCollection1 : IDWriteFontCollection {
    virtual HRESULT WINAPI GetFontSet(IDWriteFontSet **fontset) = 0;
    virtual HRESULT WINAPI GetFontFamily(UINT32 index, IDWriteFontFamily1 **family) = 0;
};
struct IDWriteFontSet : tt::IUnknown {
    virtual UINT32 WINAPI GetFontCount() = 0;
    virtual HRESULT WINAPI GetFontFaceReference(UINT32 index, IDWriteFontFaceReference **reference) = 0;
    virtual HRESULT WINAPI FindFontFaceReference(IDWriteFontFaceReference *reference, UINT32 *index, BOOL *exists) = 0;
    virtual HRESULT WINAPI FindFontFace(IDWriteFontFace *fontface, UINT32 *index, BOOL *exists) = 0;
    virtual HRESULT WINAPI GetPropertyValues(int id, IDWriteStringList **values) = 0;
    virtual HRESULT WINAPI GetPropertyValues(int id, const WCHAR *preferred_locales, IDWriteStringList **values) = 0;
    virtual HRESULT WINAPI GetPropertyValues(UINT32 index, int id, BOOL *exists, IDWriteLocalizedStrings **values) = 0;
    virtual HRESULT WINAPI GetPropertyOccurrenceCount(const DWRITE_FONT_PROPERTY_ *property, UINT32 *count) = 0;
    virtual HRESULT WINAPI GetMatchingFonts(const WCHAR *family, int weight, int stretch, int style, IDWriteFontSet **fontset) = 0;
    virtual HRESULT WINAPI GetMatchingFonts(const DWRITE_FONT_PROPERTY_ *props, UINT32 count, IDWriteFontSet **fontset) = 0;
};
struct IDWriteFontSetBuilder : tt::IUnknown {
    virtual HRESULT WINAPI AddFontFaceReference(IDWriteFontFaceReference *ref, const DWRITE_FONT_PROPERTY_ *props, UINT32 prop_count) = 0;
    virtual HRESULT WINAPI AddFontFaceReference(IDWriteFontFaceReference *ref) = 0;
    virtual HRESULT WINAPI AddFontSet(IDWriteFontSet *fontset) = 0;
    virtual HRESULT WINAPI CreateFontSet(IDWriteFontSet **fontset) = 0;
};
struct IDWriteFactory3 : IDWriteFactory2 {
    virtual HRESULT WINAPI CreateGlyphRunAnalysis(const DWRITE_GLYPH_RUN_ *run, const DWRITE_MATRIX_ *t, DWRITE_RENDERING_MODE1_ mode, int measuring,
        int grid_fit, int antialias, FLOAT x, FLOAT y, IDWriteGlyphRunAnalysis **a) = 0;
    virtual HRESULT WINAPI CreateCustomRenderingParams(FLOAT gamma, FLOAT contrast, FLOAT gray_contrast, FLOAT cleartype, int geometry,
        DWRITE_RENDERING_MODE1_ mode, int grid_fit, IDWriteRenderingParams3 **p) = 0;
    virtual HRESULT WINAPI CreateFontFaceReference(IDWriteFontFile *file, UINT32 index, int sims, IDWriteFontFaceReference **ref) = 0;
    virtual HRESULT WINAPI CreateFontFaceReference(const WCHAR *path, const FILETIME *writetime, UINT32 index, int sims, IDWriteFontFaceReference **ref) = 0;
    virtual HRESULT WINAPI GetSystemFontSet(IDWriteFontSet **fontset) = 0;
    virtual HRESULT WINAPI CreateFontSetBuilder(IDWriteFontSetBuilder **builder) = 0;
    virtual HRESULT WINAPI CreateFontCollectionFromFontSet(IDWriteFontSet *fontset, IDWriteFontCollection1 **collection) = 0;
    virtual HRESULT WINAPI GetSystemFontCollection(BOOL include_downloadable, IDWriteFontCollection1 **collection, BOOL check_for_updates) = 0;
    virtual HRESULT WINAPI GetFontDownloadQueue(IDWriteFontDownloadQueue **queue) = 0;
};
struct IDWriteGdiInterop1 : IDWriteGdiInterop {
    virtual HRESULT WINAPI CreateFontFromLOGFONT(const LOGFONTW_ *lf, IDWriteFontCollection *coll, IDWriteFont **font) = 0;
    virtual HRESULT WINAPI GetFontSignature(IDWriteFontFace *face, FONTSIGNATURE_ *sig) = 0;
    virtual HRESULT WINAPI GetFontSignature(IDWriteFont *font, FONTSIGNATURE_ *sig) = 0;
    virtual HRESULT WINAPI GetMatchingFontsByLOGFONT(const LOGFONTW_ *lf, IDWriteFontSet *fontset, IDWriteFontSet **subset) = 0;
};

/* an opened face: a file (mapped) or memory, with its own lock (FT_Face is not thread-safe) */
struct FaceData {
    FT_Library lib = NULL;
    FT_Face face = NULL;
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    uint8_t *memory = nullptr;     /* custom-loaded files: malloc'd copy, freed after the face */
    /* the shaper's font object (src/dwrite_text.cpp), created on first use; its table callback
     * takes `lock`, so it is never created or used with `lock` held */
    std::atomic<void *> shaper{ nullptr };
    void (*shaper_free)(void *) = nullptr;
    /* read once, under `lock` (src/dwrite_tables.cpp) */
    bool have_ranges = false, have_vertical = false;
    std::vector<DWRITE_UNICODE_RANGE_> ranges;
    std::unordered_map<UINT16, UINT16> vertical;
    ~FaceData();
};

/* ================================================================== text analysis (SDK layouts) */

struct DWRITE_SCRIPT_ANALYSIS_ { UINT16 script; int shapes; };   /* shapes: DWRITE_SCRIPT_SHAPES (1 = NO_VISUAL) */
struct DWRITE_LINE_BREAKPOINT_ { UINT8 breakConditionBefore : 2, breakConditionAfter : 2, isWhitespace : 1, isSoftHyphen : 1, padding : 2; };
struct DWRITE_SHAPING_TEXT_PROPERTIES_ { UINT16 isShapedAlone : 1, reserved1 : 1, canBreakShapingAfter : 1, reserved : 13; };
struct DWRITE_SHAPING_GLYPH_PROPERTIES_ { UINT16 justification : 4, isClusterStart : 1, isDiacritic : 1, isZeroWidthSpace : 1, reserved : 9; };
struct DWRITE_FONT_FEATURE_ { UINT32 nameTag, parameter; };
struct DWRITE_TYPOGRAPHIC_FEATURES_ { DWRITE_FONT_FEATURE_ *features; UINT32 featureCount; };
struct DWRITE_SCRIPT_PROPERTIES_ { UINT32 isoScriptCode, isoScriptNumber, clusterLookahead, justificationCharacter;
    UINT32 restrictCaretToClusters : 1, usesWordDividers : 1, isDiscreteWriting : 1, isBlockWriting : 1, isDistributedWithinCluster : 1,
           isConnectedWriting : 1, isCursiveWriting : 1, reserved : 25; };
enum { DWRITE_BREAK_NEUTRAL = 0, DWRITE_BREAK_CAN = 1, DWRITE_BREAK_MAY_NOT = 2, DWRITE_BREAK_MUST = 3 };
static_assert(sizeof(DWRITE_SCRIPT_ANALYSIS_) == 8 && sizeof(DWRITE_LINE_BREAKPOINT_) == 1 && sizeof(DWRITE_SHAPING_TEXT_PROPERTIES_) == 2 &&
              sizeof(DWRITE_SHAPING_GLYPH_PROPERTIES_) == 2 && sizeof(DWRITE_SCRIPT_PROPERTIES_) == 20, "DirectWrite analysis layouts");

/* implemented by the caller: global scope (see CLAUDE.md, devirtualisation) */
struct IDWriteNumberSubstitution : tt::IUnknown {};
struct IDWriteTextAnalysisSource : tt::IUnknown {
    virtual HRESULT WINAPI GetTextAtPosition(UINT32 pos, const WCHAR **text, UINT32 *len) = 0;
    virtual HRESULT WINAPI GetTextBeforePosition(UINT32 pos, const WCHAR **text, UINT32 *len) = 0;
    virtual int WINAPI GetParagraphReadingDirection() = 0;
    virtual HRESULT WINAPI GetLocaleName(UINT32 pos, UINT32 *len, const WCHAR **locale) = 0;
    virtual HRESULT WINAPI GetNumberSubstitution(UINT32 pos, UINT32 *len, IDWriteNumberSubstitution **subst) = 0;
};
struct IDWriteTextAnalysisSink : tt::IUnknown {
    virtual HRESULT WINAPI SetScriptAnalysis(UINT32 pos, UINT32 len, const DWRITE_SCRIPT_ANALYSIS_ *sa) = 0;
    virtual HRESULT WINAPI SetLineBreakpoints(UINT32 pos, UINT32 len, const DWRITE_LINE_BREAKPOINT_ *bp) = 0;
    virtual HRESULT WINAPI SetBidiLevel(UINT32 pos, UINT32 len, UINT8 explicit_level, UINT8 resolved_level) = 0;
    virtual HRESULT WINAPI SetNumberSubstitution(UINT32 pos, UINT32 len, IDWriteNumberSubstitution *subst) = 0;
};
struct IDWriteTypography : tt::IUnknown {
    virtual HRESULT WINAPI AddFontFeature(DWRITE_FONT_FEATURE_ f) = 0;
    virtual UINT32 WINAPI GetFontFeatureCount() = 0;
    virtual HRESULT WINAPI GetFontFeature(UINT32 i, DWRITE_FONT_FEATURE_ *f) = 0;
};
struct IDWriteTextAnalyzer : tt::IUnknown {
    virtual HRESULT WINAPI AnalyzeScript(IDWriteTextAnalysisSource *src, UINT32 pos, UINT32 len, IDWriteTextAnalysisSink *sink) = 0;
    virtual HRESULT WINAPI AnalyzeBidi(IDWriteTextAnalysisSource *src, UINT32 pos, UINT32 len, IDWriteTextAnalysisSink *sink) = 0;
    virtual HRESULT WINAPI AnalyzeNumberSubstitution(IDWriteTextAnalysisSource *src, UINT32 pos, UINT32 len, IDWriteTextAnalysisSink *sink) = 0;
    virtual HRESULT WINAPI AnalyzeLineBreakpoints(IDWriteTextAnalysisSource *src, UINT32 pos, UINT32 len, IDWriteTextAnalysisSink *sink) = 0;
    virtual HRESULT WINAPI GetGlyphs(const WCHAR *text, UINT32 len, IDWriteFontFace *face, BOOL sideways, BOOL rtl, const DWRITE_SCRIPT_ANALYSIS_ *sa,
        const WCHAR *locale, IDWriteNumberSubstitution *subst, const DWRITE_TYPOGRAPHIC_FEATURES_ **features, const UINT32 *feature_lens,
        UINT32 feature_ranges, UINT32 max_glyphs, UINT16 *clusters, DWRITE_SHAPING_TEXT_PROPERTIES_ *text_props, UINT16 *glyphs,
        DWRITE_SHAPING_GLYPH_PROPERTIES_ *glyph_props, UINT32 *glyph_count) = 0;
    virtual HRESULT WINAPI GetGlyphPlacements(const WCHAR *text, const UINT16 *clusters, DWRITE_SHAPING_TEXT_PROPERTIES_ *text_props, UINT32 len,
        const UINT16 *glyphs, const DWRITE_SHAPING_GLYPH_PROPERTIES_ *glyph_props, UINT32 glyph_count, IDWriteFontFace *face, FLOAT em,
        BOOL sideways, BOOL rtl, const DWRITE_SCRIPT_ANALYSIS_ *sa, const WCHAR *locale, const DWRITE_TYPOGRAPHIC_FEATURES_ **features,
        const UINT32 *feature_lens, UINT32 feature_ranges, FLOAT *advances, DWRITE_GLYPH_OFFSET_ *offsets) = 0;
    virtual HRESULT WINAPI GetGdiCompatibleGlyphPlacements(const WCHAR *text, const UINT16 *clusters, DWRITE_SHAPING_TEXT_PROPERTIES_ *text_props,
        UINT32 len, const UINT16 *glyphs, const DWRITE_SHAPING_GLYPH_PROPERTIES_ *glyph_props, UINT32 glyph_count, IDWriteFontFace *face,
        FLOAT em, FLOAT ppd, const DWRITE_MATRIX_ *transform, BOOL natural, BOOL sideways, BOOL rtl, const DWRITE_SCRIPT_ANALYSIS_ *sa,
        const WCHAR *locale, const DWRITE_TYPOGRAPHIC_FEATURES_ **features, const UINT32 *feature_lens, UINT32 feature_ranges,
        FLOAT *advances, DWRITE_GLYPH_OFFSET_ *offsets) = 0;
};
struct DWRITE_JUSTIFICATION_OPPORTUNITY_ { FLOAT expansionMinimum, expansionMaximum, compressionMaximum;
    UINT32 expansionPriority : 8, compressionPriority : 8, allowResidualExpansion : 1, allowResidualCompression : 1,
           applyToLeadingEdge : 1, applyToTrailingEdge : 1, reserved : 12; };
static_assert(sizeof(DWRITE_JUSTIFICATION_OPPORTUNITY_) == 16, "DWRITE_JUSTIFICATION_OPPORTUNITY");
/* implemented by the caller: global scope (see CLAUDE.md, devirtualisation) */
struct IDWriteTextAnalysisSource1 : IDWriteTextAnalysisSource {
    /* orientation: DWRITE_VERTICAL_GLYPH_ORIENTATION (0 DEFAULT, 1 STACKED) */
    virtual HRESULT WINAPI GetVerticalGlyphOrientation(UINT32 pos, UINT32 *len, int *orientation, UINT8 *bidi_level) = 0;
};
struct IDWriteTextAnalysisSink1 : IDWriteTextAnalysisSink {
    virtual HRESULT WINAPI SetGlyphOrientation(UINT32 pos, UINT32 len, int angle, UINT8 bidi_level, BOOL sideways, BOOL rtl) = 0;
};
/* IDWriteTextAnalyzer1 and IDWriteTextAnalyzer2 in Windows' vtable order, implemented in src/dwrite_analysis.cpp;
 * the analyzer object (TextAnalyzer, src/dwrite_text.cpp) adds IDWriteTextAnalyzer's methods */
struct DWriteTextAnalyzer2 : IDWriteTextAnalyzer {
    virtual HRESULT WINAPI ApplyCharacterSpacing(FLOAT leading, FLOAT trailing, FLOAT min_advance, UINT32 len, UINT32 glyph_count,
        const UINT16 *clusters, const FLOAT *advances, const DWRITE_GLYPH_OFFSET_ *offsets, const DWRITE_SHAPING_GLYPH_PROPERTIES_ *props,
        FLOAT *out_advances, DWRITE_GLYPH_OFFSET_ *out_offsets);
    virtual HRESULT WINAPI GetBaseline(IDWriteFontFace *face, int baseline, BOOL vertical, BOOL simulation_allowed, DWRITE_SCRIPT_ANALYSIS_ sa,
        const WCHAR *locale, INT32 *coordinate, BOOL *exists);
    virtual HRESULT WINAPI AnalyzeVerticalGlyphOrientation(IDWriteTextAnalysisSource1 *src, UINT32 pos, UINT32 len, IDWriteTextAnalysisSink1 *sink);
    virtual HRESULT WINAPI GetGlyphOrientationTransform(int angle, BOOL sideways, DWRITE_MATRIX_ *m);
    virtual HRESULT WINAPI GetScriptProperties(DWRITE_SCRIPT_ANALYSIS_ sa, DWRITE_SCRIPT_PROPERTIES_ *props);
    virtual HRESULT WINAPI GetTextComplexity(const WCHAR *text, UINT32 len, IDWriteFontFace *face, BOOL *simple, UINT32 *len_read, UINT16 *glyphs);
    virtual HRESULT WINAPI GetJustificationOpportunities(IDWriteFontFace *face, FLOAT em, DWRITE_SCRIPT_ANALYSIS_ sa, UINT32 len, UINT32 glyph_count,
        const WCHAR *text, const UINT16 *clusters, const DWRITE_SHAPING_GLYPH_PROPERTIES_ *props, DWRITE_JUSTIFICATION_OPPORTUNITY_ *jo);
    virtual HRESULT WINAPI JustifyGlyphAdvances(FLOAT width, UINT32 glyph_count, const DWRITE_JUSTIFICATION_OPPORTUNITY_ *jo, const FLOAT *advances,
        const DWRITE_GLYPH_OFFSET_ *offsets, FLOAT *out_advances, DWRITE_GLYPH_OFFSET_ *out_offsets);
    virtual HRESULT WINAPI GetJustifiedGlyphs(IDWriteFontFace *face, FLOAT em, DWRITE_SCRIPT_ANALYSIS_ sa, UINT32 len, UINT32 glyph_count,
        UINT32 max_glyphs, const UINT16 *clusters, const UINT16 *glyphs, const FLOAT *advances, const FLOAT *justified_advances,
        const DWRITE_GLYPH_OFFSET_ *justified_offsets, const DWRITE_SHAPING_GLYPH_PROPERTIES_ *props, UINT32 *actual_count,
        UINT16 *out_clusters, UINT16 *out_glyphs, FLOAT *out_advances, DWRITE_GLYPH_OFFSET_ *out_offsets);
    /* IDWriteTextAnalyzer2 */
    virtual HRESULT WINAPI GetGlyphOrientationTransform(int angle, BOOL sideways, FLOAT origin_x, FLOAT origin_y, DWRITE_MATRIX_ *m);
    virtual HRESULT WINAPI GetTypographicFeatures(IDWriteFontFace *face, DWRITE_SCRIPT_ANALYSIS_ sa, const WCHAR *locale, UINT32 max_tags,
        UINT32 *actual_tags, UINT32 *tags);
    virtual HRESULT WINAPI CheckTypographicFeature(IDWriteFontFace *face, DWRITE_SCRIPT_ANALYSIS_ sa, const WCHAR *locale, UINT32 feature,
        UINT32 glyph_count, const UINT16 *glyphs, UINT8 *applies);
};

/* ================================================================== shared between the parts */

/* the face behind one of our IDWriteFontFace objects (null for faces the program implements) */
std::shared_ptr<FaceData> dwrite_face_data(IDWriteFontFace *face, int *sims);
HRESULT dwrite_create_text_analyzer(void **out);
/* [pos, pos + len) of the source's text; shorter when the source has less */
std::u16string dwrite_fetch_text(IDWriteTextAnalysisSource *src, UINT32 pos, UINT32 len);

/* src/dwrite_tables.cpp. Selects the charmap for Unicode lookups; true: it is a symbol font's. Under the face's lock. */
bool dwrite_select_charmap(FT_Face f);
/* The slant of simulated oblique faces, 16.16 (about 12 degrees). */
constexpr FT_Fixed DWRITE_OBLIQUE_SLANT = 0x366A;
void dwrite_metrics1(FaceData *d, DWRITE_FONT_METRICS1_ *m);   /* the members after `base` */
void dwrite_caret_metrics(FaceData *d, int sims, DWRITE_CARET_METRICS_ *m);
void dwrite_panose(FaceData *d, DWRITE_PANOSE_ *p);
HRESULT dwrite_unicode_ranges(FaceData *d, UINT32 max, DWRITE_UNICODE_RANGE_ *ranges, UINT32 *count);
BOOL dwrite_is_monospaced(FaceData *d);
BOOL dwrite_has_kerning(FaceData *d);
void dwrite_kerning(FaceData *d, const UINT16 *glyphs, UINT32 n, INT32 *adjustments);   /* n > 0 */
BOOL dwrite_has_vertical_glyphs(FaceData *d);
void dwrite_vertical_glyphs(FaceData *d, const UINT16 *nominal, UINT32 n, UINT16 *vertical);
/* DWRITE_RENDERING_MODE and DWRITE_GRID_FIT_MODE for a size in pixels; what is already set (not 0) stays */
void dwrite_recommended_mode(FaceData *d, double ppem, bool aliased_threshold, int measuring, int *mode, int *grid_fit);
BOOL dwrite_is_color_font(FaceData *d);
void dwrite_palette_size(FaceData *d, UINT32 *palettes, UINT32 *entries);
HRESULT dwrite_palette_entries(FaceData *d, UINT32 palette, UINT32 first, UINT32 n, DWRITE_COLOR_F_ *entries);
constexpr UINT32 DWRITE_MAX_GLYPHS = 1u << 24;   /* in one run; more is E_OUTOFMEMORY (a failed vector allocation is abort()) */
/* the font's advances for a run that has none, in the measuring mode */
HRESULT dwrite_run_advances(const DWRITE_GLYPH_RUN_ *run, int measuring, FLOAT ppd, const DWRITE_MATRIX_ *t, std::vector<FLOAT> &adv);
HRESULT dwrite_translate_color_run(FLOAT x, FLOAT y, const DWRITE_GLYPH_RUN_ *run, int measuring, const DWRITE_MATRIX_ *t, UINT32 palette, IDWriteColorGlyphRunEnumerator **out);
/* DirectWrite 3 face table readers (src/dwrite_tables.cpp) */
void dwrite_face_style_props(FaceData *d, int *weight, int *stretch, int *style);
void dwrite_face_font_signature(FaceData *d, FONTSIGNATURE_ *sig);
std::vector<std::pair<std::u16string, std::u16string>> dwrite_face_info_strings(FaceData *d, int info_id);
std::vector<std::pair<std::u16string, std::u16string>> dwrite_face_family_names(FaceData *d);
std::vector<std::pair<std::u16string, std::u16string>> dwrite_face_face_names(FaceData *d);

/* DirectWrite 3 shared helpers between src/dwrite.cpp and src/dwrite_fontset.cpp */
struct DWriteFontDesc {
    std::string unix_path;
    tt::ComPtr<IDWriteFontFile> file;
    UINT32 index = 0;
    int sims = 0;
    int weight = 400, stretch = 5, style = 0;
    std::u16string family, face_name, full_name, postscript;
};
IDWriteLocalizedStrings *dwrite_make_localized_strings(std::vector<std::pair<std::u16string, std::u16string>> items);
HRESULT dwrite_create_face_from_file(IDWriteFontFile *file, const std::string &unix_path, UINT32 index, int sims, IDWriteFontFace3 **out, std::shared_ptr<FaceData> d = nullptr);
IDWriteFontFile *dwrite_local_file(const std::string &unix_path);
std::string dwrite_font_file_unix_path(IDWriteFontFile *file);
bool dwrite_font_files_equal(IDWriteFontFile *a, IDWriteFontFile *b);
bool dwrite_face_identity(IDWriteFontFace *face, std::string *unix_path, tt::ComPtr<IDWriteFontFile> *file, UINT32 *index, int *sims);
std::vector<DWriteFontDesc> dwrite_system_font_descs(void);
HRESULT dwrite_create_collection_from_descs(std::vector<DWriteFontDesc> descs, IDWriteFontSet *source_set, IDWriteFontCollection1 **out);

/* src/dwrite_fontset.cpp */
HRESULT dwrite_create_font_face_ref(IDWriteFontFile *file, const std::string &unix_path, UINT32 index, int sims, IDWriteFontFaceReference **out);
HRESULT dwrite_create_font_set_from_descs(const std::vector<DWriteFontDesc> &descs, IDWriteFontSet **out);
HRESULT dwrite_get_system_font_set(IDWriteFontSet **out);
HRESULT dwrite_create_font_set_builder(IDWriteFontSetBuilder **out);
HRESULT dwrite_create_collection_from_font_set(IDWriteFontSet *fontset, IDWriteFontCollection1 **out);
HRESULT dwrite_create_download_queue(IDWriteFontDownloadQueue **out);

/* src/dwrite_fallback.cpp */
HRESULT dwrite_system_fallback(IDWriteFontFallback **out);
HRESULT dwrite_create_fallback_builder(IDWriteFontFallbackBuilder **out);
/* a copy of the program's text, false (E_OUTOFMEMORY) when it cannot be allocated (review 139 L1: with
 * -fno-exceptions a failed std::u16string allocation is abort()) */
inline bool dwrite_copy_text(std::u16string &t, const WCHAR *p, size_t n)
{
    if (n >= t.max_size()) return false;
    if (n > 65536) {   /* only a large text can realistically fail: small ones skip the probe */
        void *probe = malloc((n + 1) * sizeof(char16_t));
        if (!probe) return false;
        free(probe);
    }
    t.assign((const char16_t *)p, n);
    return true;
}
HRESULT dwrite_create_number_substitution(int method, const WCHAR *locale, BOOL ignore_user_override, void **out);
HRESULT dwrite_create_typography(void **out);

/* ================================================================== text formats and layouts (SDK layouts) */

struct DWRITE_TRIMMING_ { int granularity; UINT32 delimiter, delimiterCount; };
struct DWRITE_TEXT_RANGE_ { UINT32 startPosition, length; };
struct DWRITE_TEXT_METRICS_ { FLOAT left, top, width, widthIncludingTrailingWhitespace, height, layoutWidth, layoutHeight; UINT32 maxBidiReorderingDepth, lineCount; };
struct DWRITE_LINE_METRICS_ { UINT32 length, trailingWhitespaceLength, newlineLength; FLOAT height, baseline; BOOL isTrimmed; };
struct DWRITE_CLUSTER_METRICS_ { FLOAT width; UINT16 length; UINT16 canWrapLineAfter : 1, isWhitespace : 1, isNewline : 1, isSoftHyphen : 1, isRightToLeft : 1, padding : 11; };
struct DWRITE_OVERHANG_METRICS_ { FLOAT left, top, right, bottom; };
struct DWRITE_HIT_TEST_METRICS_ { UINT32 textPosition, length; FLOAT left, top, width, height; UINT32 bidiLevel; BOOL isText, isTrimmed; };
struct DWRITE_INLINE_OBJECT_METRICS_ { FLOAT width, height, baseline; BOOL supportsSideways; };
struct DWRITE_GLYPH_RUN_DESCRIPTION_ { const WCHAR *localeName; const WCHAR *string; UINT32 stringLength; const UINT16 *clusterMap; UINT32 textPosition; };
struct DWRITE_UNDERLINE_ { FLOAT width, thickness, offset, runHeight; int readingDirection, flowDirection; const WCHAR *localeName; int measuringMode; };
struct DWRITE_STRIKETHROUGH_ { FLOAT width, thickness, offset; int readingDirection, flowDirection; const WCHAR *localeName; int measuringMode; };
TT_ASSERT64(sizeof(DWRITE_TEXT_METRICS_) == 36 && sizeof(DWRITE_LINE_METRICS_) == 24 && sizeof(DWRITE_CLUSTER_METRICS_) == 8 &&
            sizeof(DWRITE_HIT_TEST_METRICS_) == 36 && sizeof(DWRITE_GLYPH_RUN_DESCRIPTION_) == 40 && sizeof(DWRITE_UNDERLINE_) == 40 &&
            sizeof(DWRITE_STRIKETHROUGH_) == 40, "DirectWrite layout structures");

struct IDWriteTextRenderer;
/* implemented by the caller (or ours: the ellipsis sign) */
struct IDWriteInlineObject : tt::IUnknown {
    virtual HRESULT WINAPI Draw(void *ctx, IDWriteTextRenderer *r, FLOAT x, FLOAT y, BOOL sideways, BOOL rtl, tt::IUnknown *effect) = 0;
    virtual HRESULT WINAPI GetMetrics(DWRITE_INLINE_OBJECT_METRICS_ *m) = 0;
    virtual HRESULT WINAPI GetOverhangMetrics(DWRITE_OVERHANG_METRICS_ *m) = 0;
    virtual HRESULT WINAPI GetBreakConditions(int *before, int *after) = 0;
};
struct IDWritePixelSnapping : tt::IUnknown {
    virtual HRESULT WINAPI IsPixelSnappingDisabled(void *ctx, BOOL *disabled) = 0;
    virtual HRESULT WINAPI GetCurrentTransform(void *ctx, DWRITE_MATRIX_ *m) = 0;
    virtual HRESULT WINAPI GetPixelsPerDip(void *ctx, FLOAT *ppd) = 0;
};
struct IDWriteTextRenderer : IDWritePixelSnapping {
    virtual HRESULT WINAPI DrawGlyphRun(void *ctx, FLOAT x, FLOAT y, int mode, const DWRITE_GLYPH_RUN_ *run, const DWRITE_GLYPH_RUN_DESCRIPTION_ *desc, tt::IUnknown *effect) = 0;
    virtual HRESULT WINAPI DrawUnderline(void *ctx, FLOAT x, FLOAT y, const DWRITE_UNDERLINE_ *u, tt::IUnknown *effect) = 0;
    virtual HRESULT WINAPI DrawStrikethrough(void *ctx, FLOAT x, FLOAT y, const DWRITE_STRIKETHROUGH_ *s, tt::IUnknown *effect) = 0;
    virtual HRESULT WINAPI DrawInlineObject(void *ctx, FLOAT x, FLOAT y, IDWriteInlineObject *o, BOOL sideways, BOOL rtl, tt::IUnknown *effect) = 0;
};
struct IDWriteTextFormat : tt::IUnknown {
    virtual HRESULT WINAPI SetTextAlignment(int a) = 0;
    virtual HRESULT WINAPI SetParagraphAlignment(int a) = 0;
    virtual HRESULT WINAPI SetWordWrapping(int w) = 0;
    virtual HRESULT WINAPI SetReadingDirection(int d) = 0;
    virtual HRESULT WINAPI SetFlowDirection(int d) = 0;
    virtual HRESULT WINAPI SetIncrementalTabStop(FLOAT t) = 0;
    virtual HRESULT WINAPI SetTrimming(const DWRITE_TRIMMING_ *t, IDWriteInlineObject *sign) = 0;
    virtual HRESULT WINAPI SetLineSpacing(int method, FLOAT spacing, FLOAT baseline) = 0;
    virtual int WINAPI GetTextAlignment() = 0;
    virtual int WINAPI GetParagraphAlignment() = 0;
    virtual int WINAPI GetWordWrapping() = 0;
    virtual int WINAPI GetReadingDirection() = 0;
    virtual int WINAPI GetFlowDirection() = 0;
    virtual FLOAT WINAPI GetIncrementalTabStop() = 0;
    virtual HRESULT WINAPI GetTrimming(DWRITE_TRIMMING_ *t, IDWriteInlineObject **sign) = 0;
    virtual HRESULT WINAPI GetLineSpacing(int *method, FLOAT *spacing, FLOAT *baseline) = 0;
    virtual HRESULT WINAPI GetFontCollection(IDWriteFontCollection **c) = 0;
    virtual UINT32 WINAPI GetFontFamilyNameLength() = 0;
    virtual HRESULT WINAPI GetFontFamilyName(WCHAR *name, UINT32 size) = 0;
    virtual int WINAPI GetFontWeight() = 0;
    virtual int WINAPI GetFontStyle() = 0;
    virtual int WINAPI GetFontStretch() = 0;
    virtual FLOAT WINAPI GetFontSize() = 0;
    virtual UINT32 WINAPI GetLocaleNameLength() = 0;
    virtual HRESULT WINAPI GetLocaleName(WCHAR *name, UINT32 size) = 0;
};
TT_GUID(IID_IDWriteTextFormat1, 0x5f174b49, 0x0d8b, 0x4cfb, 0x8b, 0xca, 0xf1, 0xcc, 0xe9, 0xd0, 0x6c, 0x67);
TT_GUID(IID_IDWriteTextRenderer1, 0xd3e0e934, 0x22a0, 0x427e, 0xaa, 0xe4, 0x7d, 0x95, 0x74, 0xb5, 0x9d, 0xb1);
/* dwrite_2.h; orientation: DWRITE_VERTICAL_GLYPH_ORIENTATION, alignment: DWRITE_OPTICAL_ALIGNMENT */
struct IDWriteTextFormat1 : IDWriteTextFormat {
    virtual HRESULT WINAPI SetVerticalGlyphOrientation(int orientation) = 0;
    virtual int WINAPI GetVerticalGlyphOrientation() = 0;
    virtual HRESULT WINAPI SetLastLineWrapping(BOOL wrap) = 0;
    virtual BOOL WINAPI GetLastLineWrapping() = 0;
    virtual HRESULT WINAPI SetOpticalAlignment(int alignment) = 0;
    virtual int WINAPI GetOpticalAlignment() = 0;
    virtual HRESULT WINAPI SetFontFallback(IDWriteFontFallback *fallback) = 0;
    virtual HRESULT WINAPI GetFontFallback(IDWriteFontFallback **fallback) = 0;
};
/* implemented by the caller: global scope (see CLAUDE.md, devirtualisation). angle: DWRITE_GLYPH_ORIENTATION_ANGLE */
struct IDWriteTextRenderer1 : IDWriteTextRenderer {
    virtual HRESULT WINAPI DrawGlyphRun(void *ctx, FLOAT x, FLOAT y, int angle, int mode, const DWRITE_GLYPH_RUN_ *run, const DWRITE_GLYPH_RUN_DESCRIPTION_ *desc,
                                        tt::IUnknown *effect) = 0;
    virtual HRESULT WINAPI DrawUnderline(void *ctx, FLOAT x, FLOAT y, int angle, const DWRITE_UNDERLINE_ *u, tt::IUnknown *effect) = 0;
    virtual HRESULT WINAPI DrawStrikethrough(void *ctx, FLOAT x, FLOAT y, int angle, const DWRITE_STRIKETHROUGH_ *s, tt::IUnknown *effect) = 0;
    virtual HRESULT WINAPI DrawInlineObject(void *ctx, FLOAT x, FLOAT y, int angle, IDWriteInlineObject *o, BOOL sideways, BOOL rtl, tt::IUnknown *effect) = 0;
    using IDWriteTextRenderer::DrawGlyphRun; using IDWriteTextRenderer::DrawUnderline;
    using IDWriteTextRenderer::DrawStrikethrough; using IDWriteTextRenderer::DrawInlineObject;
};
/* the per-position getters overload the format's (separate vtable slots, as in the SDK) */
struct IDWriteTextLayout : IDWriteTextFormat {
    virtual HRESULT WINAPI SetMaxWidth(FLOAT w) = 0;
    virtual HRESULT WINAPI SetMaxHeight(FLOAT h) = 0;
    virtual HRESULT WINAPI SetFontCollection(IDWriteFontCollection *c, DWRITE_TEXT_RANGE_ r) = 0;
    virtual HRESULT WINAPI SetFontFamilyName(const WCHAR *name, DWRITE_TEXT_RANGE_ r) = 0;
    virtual HRESULT WINAPI SetFontWeight(int w, DWRITE_TEXT_RANGE_ r) = 0;
    virtual HRESULT WINAPI SetFontStyle(int s, DWRITE_TEXT_RANGE_ r) = 0;
    virtual HRESULT WINAPI SetFontStretch(int s, DWRITE_TEXT_RANGE_ r) = 0;
    virtual HRESULT WINAPI SetFontSize(FLOAT s, DWRITE_TEXT_RANGE_ r) = 0;
    virtual HRESULT WINAPI SetUnderline(BOOL u, DWRITE_TEXT_RANGE_ r) = 0;
    virtual HRESULT WINAPI SetStrikethrough(BOOL s, DWRITE_TEXT_RANGE_ r) = 0;
    virtual HRESULT WINAPI SetDrawingEffect(tt::IUnknown *e, DWRITE_TEXT_RANGE_ r) = 0;
    virtual HRESULT WINAPI SetInlineObject(IDWriteInlineObject *o, DWRITE_TEXT_RANGE_ r) = 0;
    virtual HRESULT WINAPI SetTypography(IDWriteTypography *t, DWRITE_TEXT_RANGE_ r) = 0;
    virtual HRESULT WINAPI SetLocaleName(const WCHAR *name, DWRITE_TEXT_RANGE_ r) = 0;
    virtual FLOAT WINAPI GetMaxWidth() = 0;
    virtual FLOAT WINAPI GetMaxHeight() = 0;
    virtual HRESULT WINAPI GetFontCollection(UINT32 pos, IDWriteFontCollection **c, DWRITE_TEXT_RANGE_ *r) = 0;
    virtual HRESULT WINAPI GetFontFamilyNameLength(UINT32 pos, UINT32 *len, DWRITE_TEXT_RANGE_ *r) = 0;
    virtual HRESULT WINAPI GetFontFamilyName(UINT32 pos, WCHAR *name, UINT32 size, DWRITE_TEXT_RANGE_ *r) = 0;
    virtual HRESULT WINAPI GetFontWeight(UINT32 pos, int *w, DWRITE_TEXT_RANGE_ *r) = 0;
    virtual HRESULT WINAPI GetFontStyle(UINT32 pos, int *s, DWRITE_TEXT_RANGE_ *r) = 0;
    virtual HRESULT WINAPI GetFontStretch(UINT32 pos, int *s, DWRITE_TEXT_RANGE_ *r) = 0;
    virtual HRESULT WINAPI GetFontSize(UINT32 pos, FLOAT *s, DWRITE_TEXT_RANGE_ *r) = 0;
    virtual HRESULT WINAPI GetUnderline(UINT32 pos, BOOL *u, DWRITE_TEXT_RANGE_ *r) = 0;
    virtual HRESULT WINAPI GetStrikethrough(UINT32 pos, BOOL *s, DWRITE_TEXT_RANGE_ *r) = 0;
    virtual HRESULT WINAPI GetDrawingEffect(UINT32 pos, tt::IUnknown **e, DWRITE_TEXT_RANGE_ *r) = 0;
    virtual HRESULT WINAPI GetInlineObject(UINT32 pos, IDWriteInlineObject **o, DWRITE_TEXT_RANGE_ *r) = 0;
    virtual HRESULT WINAPI GetTypography(UINT32 pos, IDWriteTypography **t, DWRITE_TEXT_RANGE_ *r) = 0;
    virtual HRESULT WINAPI GetLocaleNameLength(UINT32 pos, UINT32 *len, DWRITE_TEXT_RANGE_ *r) = 0;
    virtual HRESULT WINAPI GetLocaleName(UINT32 pos, WCHAR *name, UINT32 size, DWRITE_TEXT_RANGE_ *r) = 0;
    virtual HRESULT WINAPI Draw(void *ctx, IDWriteTextRenderer *r, FLOAT x, FLOAT y) = 0;
    virtual HRESULT WINAPI GetLineMetrics(DWRITE_LINE_METRICS_ *m, UINT32 max, UINT32 *count) = 0;
    virtual HRESULT WINAPI GetMetrics(DWRITE_TEXT_METRICS_ *m) = 0;
    virtual HRESULT WINAPI GetOverhangMetrics(DWRITE_OVERHANG_METRICS_ *m) = 0;
    virtual HRESULT WINAPI GetClusterMetrics(DWRITE_CLUSTER_METRICS_ *m, UINT32 max, UINT32 *count) = 0;
    virtual HRESULT WINAPI DetermineMinWidth(FLOAT *w) = 0;
    virtual HRESULT WINAPI HitTestPoint(FLOAT x, FLOAT y, BOOL *trailing, BOOL *inside, DWRITE_HIT_TEST_METRICS_ *m) = 0;
    virtual HRESULT WINAPI HitTestTextPosition(UINT32 pos, BOOL trailing, FLOAT *x, FLOAT *y, DWRITE_HIT_TEST_METRICS_ *m) = 0;
    virtual HRESULT WINAPI HitTestTextRange(UINT32 pos, UINT32 len, FLOAT ox, FLOAT oy, DWRITE_HIT_TEST_METRICS_ *m, UINT32 max, UINT32 *count) = 0;
};
/* dwrite_2.h / dwrite_3.h. method: DWRITE_LINE_SPACING_METHOD, fontLineGapUsage: DWRITE_FONT_LINE_GAP_USAGE */
struct DWRITE_TEXT_METRICS1_ : DWRITE_TEXT_METRICS_ { FLOAT heightIncludingTrailingWhitespace; };
struct DWRITE_LINE_METRICS1_ : DWRITE_LINE_METRICS_ { FLOAT leadingBefore, leadingAfter; };
struct DWRITE_LINE_SPACING_ { int method; FLOAT height, baseline, leadingBefore; int fontLineGapUsage; };
static_assert(sizeof(DWRITE_TEXT_METRICS1_) == 40 && sizeof(DWRITE_LINE_METRICS1_) == 32 && sizeof(DWRITE_LINE_SPACING_) == 20, "DirectWrite 2/3 layout structures");
TT_GUID(IID_IDWriteTextFormat2, 0xf67e0edd, 0x9e3d, 0x4ecc, 0x8c, 0x32, 0x41, 0x83, 0x25, 0x3d, 0xfe, 0x70);
TT_GUID(IID_IDWriteTextLayout1, 0x9064d822, 0x80a7, 0x465c, 0xa9, 0x86, 0xdf, 0x65, 0xf7, 0x8b, 0x8f, 0xeb);
TT_GUID(IID_IDWriteTextLayout2, 0x1093c18f, 0x8d5e, 0x43f0, 0xb0, 0x64, 0x09, 0x17, 0x31, 0x1b, 0x52, 0x5e);
TT_GUID(IID_IDWriteTextLayout3, 0x07ddcd52, 0x020e, 0x4de8, 0xac, 0x33, 0x6c, 0x95, 0x3d, 0x83, 0xf9, 0x2d);
struct IDWriteTextFormat2 : IDWriteTextFormat1 {
    virtual HRESULT WINAPI SetLineSpacing(const DWRITE_LINE_SPACING_ *s) = 0;
    virtual HRESULT WINAPI GetLineSpacing(DWRITE_LINE_SPACING_ *s) = 0;
};
struct IDWriteTextLayout1 : IDWriteTextLayout {
    virtual HRESULT WINAPI SetPairKerning(BOOL enable, DWRITE_TEXT_RANGE_ r) = 0;
    virtual HRESULT WINAPI GetPairKerning(UINT32 pos, BOOL *enable, DWRITE_TEXT_RANGE_ *r) = 0;
    virtual HRESULT WINAPI SetCharacterSpacing(FLOAT leading, FLOAT trailing, FLOAT min_advance, DWRITE_TEXT_RANGE_ r) = 0;
    virtual HRESULT WINAPI GetCharacterSpacing(UINT32 pos, FLOAT *leading, FLOAT *trailing, FLOAT *min_advance, DWRITE_TEXT_RANGE_ *r) = 0;
};
/* IDWriteTextFormat1's methods again, in this vtable */
struct IDWriteTextLayout2 : IDWriteTextLayout1 {
    virtual HRESULT WINAPI GetMetrics(DWRITE_TEXT_METRICS1_ *m) = 0;
    virtual HRESULT WINAPI SetVerticalGlyphOrientation(int orientation) = 0;
    virtual int WINAPI GetVerticalGlyphOrientation() = 0;
    virtual HRESULT WINAPI SetLastLineWrapping(BOOL wrap) = 0;
    virtual BOOL WINAPI GetLastLineWrapping() = 0;
    virtual HRESULT WINAPI SetOpticalAlignment(int alignment) = 0;
    virtual int WINAPI GetOpticalAlignment() = 0;
    virtual HRESULT WINAPI SetFontFallback(IDWriteFontFallback *fallback) = 0;
    virtual HRESULT WINAPI GetFontFallback(IDWriteFontFallback **fallback) = 0;
};
struct IDWriteTextLayout3 : IDWriteTextLayout2 {
    virtual HRESULT WINAPI InvalidateLayout() = 0;
    virtual HRESULT WINAPI SetLineSpacing(const DWRITE_LINE_SPACING_ *s) = 0;
    virtual HRESULT WINAPI GetLineSpacing(DWRITE_LINE_SPACING_ *s) = 0;
    virtual HRESULT WINAPI GetLineMetrics(DWRITE_LINE_METRICS1_ *m, UINT32 max, UINT32 *count) = 0;
};

/* the system font (index for dwrite_system_font, -1: none) for a character the family does not show */
int dwrite_fallback_index(const WCHAR *family, const WCHAR *locale, UINT32 cp, int weight, int style);
IDWriteFont *dwrite_system_font(int index, int weight, int style);
HRESULT dwrite_fallback_font(const WCHAR *family, const WCHAR *locale, UINT32 cp, int weight, int style, int stretch, IDWriteFont **out);
IDWriteFontCollection *dwrite_system_collection(void);
/* ICU's grapheme (UBRK_CHARACTER) iterator over s, the calling thread's; not closed by the caller */
struct UBreakIterator;
UBreakIterator *dwrite_char_breaks(const WCHAR *s, UINT32 n);
HRESULT dwrite_create_text_format(const WCHAR *family, IDWriteFontCollection *c, int weight, int style, int stretch, FLOAT size, const WCHAR *locale, void **out);
/* measuring mode: 0 NATURAL, 1 GDI_CLASSIC, 2 GDI_NATURAL (with ppd and transform) */
HRESULT dwrite_create_text_layout(const WCHAR *s, UINT32 len, void *format, FLOAT w, FLOAT h, int mode, FLOAT ppd, const DWRITE_MATRIX_ *t, void **out);
HRESULT dwrite_create_ellipsis_sign(void *format, void **out);
