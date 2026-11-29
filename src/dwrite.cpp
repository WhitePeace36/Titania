/*
 * DirectWrite on fontconfig + FreeType.
 *
 * What is provided (what Chromium/Skia, Electron, Godot and Paint.NET's stack ask for):
 *   - IDWriteFactory: the system font collection, custom collections from collection loaders,
 *     font files (local and custom-loaded), font faces, rendering params, GDI interop, glyph run
 *     analysis (rasterization)
 *   - families, fonts, faces: names, weight/stretch/style matching, metrics, glyph indices,
 *     design glyph metrics, raw OpenType tables, glyph run outlines (quadratic curves as cubics)
 *   - local font file loader (keys hold a FILETIME and the Windows path, like Windows)
 * Not yet: text formats/layouts, text analyzers, typography, the DirectWrite 1+ interfaces (they
 * are absent from QueryInterface; callers such as Skia fall back).
 *
 * The system collection lists fontconfig's families. Well-known Windows families that are not
 * installed (Segoe UI, Arial, Times New Roman, Consolas, ...) are aliases of fontconfig's best
 * match for them, so programs asking for them get a reasonable font, as Wine's substitutes do.
 */
#include "titania.h"
#include "com.h"
#include <fontconfig/fontconfig.h>
#include <ft2build.h>
#include FT_FREETYPE_H
#include FT_TRUETYPE_TABLES_H
#include FT_OUTLINE_H
#include FT_SYNTHESIS_H
#include FT_FONT_FORMATS_H
#include <sys/mman.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <math.h>
#include <string>
#include <vector>
#include <memory>
#include <unordered_map>
#include <algorithm>

typedef float FLOAT;
typedef uint16_t UINT16;
typedef int16_t INT16;
typedef int32_t INT32;
typedef struct { DWORD dwLowDateTime, dwHighDateTime; } FILETIME;
#define DWRITE_E_FILEFORMAT ((HRESULT)0x88985000)
#define DWRITE_E_NOFONT ((HRESULT)0x88985002)
#define DWRITE_E_FILENOTFOUND ((HRESULT)0x88985003)
#define DWRITE_E_ALREADYREGISTERED ((HRESULT)0x88985006)
#define E_NOT_SUFFICIENT_BUFFER_ ((HRESULT)0x8007007A)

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
TT_GUID(IID_IDWriteGdiInterop, 0x1edd9491, 0x9853, 0x4299, 0x89, 0x8f, 0x64, 0x32, 0x98, 0x3b, 0x6f, 0x3a);

/* ================================================================== interfaces (SDK vtable order) */

struct IDWriteFontCollection; struct IDWriteFontFamily; struct IDWriteFont; struct IDWriteFontFace;
struct IDWriteFontFile; struct IDWriteFontFileLoader; struct IDWriteFontFileStream; struct IDWriteLocalizedStrings;
struct IDWriteRenderingParams; struct IDWriteGlyphRunAnalysis; struct IDWriteGdiInterop; struct IDWriteFontList;
struct IDWriteFontCollectionLoader; struct IDWriteFontFileEnumerator; struct IDWriteFactory_;

struct DWRITE_FONT_METRICS_ { UINT16 designUnitsPerEm, ascent, descent; INT16 lineGap; UINT16 capHeight, xHeight; INT16 underlinePosition; UINT16 underlineThickness; INT16 strikethroughPosition; UINT16 strikethroughThickness; };
struct DWRITE_GLYPH_METRICS_ { INT32 leftSideBearing; UINT32 advanceWidth; INT32 rightSideBearing, topSideBearing; UINT32 advanceHeight; INT32 bottomSideBearing, verticalOriginY; };
struct DWRITE_GLYPH_OFFSET_ { FLOAT advanceOffset, ascenderOffset; };
struct DWRITE_MATRIX_ { FLOAT m11, m12, m21, m22, dx, dy; };
struct DWRITE_GLYPH_RUN_ { IDWriteFontFace *fontFace; FLOAT fontEmSize; UINT32 glyphCount; const UINT16 *glyphIndices; const FLOAT *glyphAdvances; const DWRITE_GLYPH_OFFSET_ *glyphOffsets; BOOL isSideways; UINT32 bidiLevel; };
struct POINT2F { FLOAT x, y; };
struct BEZIER { POINT2F p1, p2, p3; };
struct LOGFONTW_ { LONG lfHeight, lfWidth, lfEscapement, lfOrientation, lfWeight; BYTE lfItalic, lfUnderline, lfStrikeOut, lfCharSet, lfOutPrecision, lfClipPrecision, lfQuality, lfPitchAndFamily; WCHAR lfFaceName[32]; };
struct RECT_ { LONG left, top, right, bottom; };
TT_ASSERT64(sizeof(DWRITE_GLYPH_RUN_) == 48 && sizeof(LOGFONTW_) == 92, "DirectWrite layouts");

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

/* ================================================================== font data */

namespace {
typedef std::u16string ws;
ws W(const char *s) { WCHAR *w = tt_u2w(s ? s : "", -1); ws r((const char16_t *)w); free(w); return r; }
ws W(const WCHAR *s) { return s ? ws((const char16_t *)s) : ws(); }
bool ieq(const ws &a, const ws &b)
{
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); i++) { char16_t x = a[i], y = b[i]; if (x < 128) x = (char16_t)tolower(x); if (y < 128) y = (char16_t)tolower(y); if (x != y) return false; }
    return true;
}
HRESULT copy_out(const ws &s, WCHAR *buf, UINT32 size)
{
    if (!buf || size < s.size() + 1) { if (buf && size) buf[0] = 0; return E_NOT_SUFFICIENT_BUFFER_; }
    memcpy(buf, s.c_str(), (s.size() + 1) * 2);
    return S_OK;
}

pthread_mutex_t ft_lock = PTHREAD_MUTEX_INITIALIZER;   /* FT_Library and face creation */
FT_Library ft_lib;
FT_Library library(void) { if (!ft_lib) FT_Init_FreeType(&ft_lib); return ft_lib; }

/* an opened face: a file (mapped) or memory, with its own lock (FT_Face is not thread-safe) */
struct FaceData {
    FT_Face face = NULL;
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    std::vector<uint8_t> memory;   /* custom-loaded files */
    ~FaceData() { if (face) { tt::ScopedLock l(ft_lock); FT_Done_Face(face); } }
};
std::shared_ptr<FaceData> open_face_file(const std::string &path, int index)
{
    static pthread_mutex_t cache_lock = PTHREAD_MUTEX_INITIALIZER;
    static std::unordered_map<std::string, std::weak_ptr<FaceData>> *cache;
    std::string k = path + "\n" + std::to_string(index);
    tt::ScopedLock cl(cache_lock);
    if (!cache) cache = new std::unordered_map<std::string, std::weak_ptr<FaceData>>();
    if (auto s = (*cache)[k].lock()) return s;
    auto d = std::make_shared<FaceData>();
    { tt::ScopedLock l(ft_lock); if (FT_New_Face(library(), path.c_str(), index, &d->face)) d->face = NULL; }
    if (!d->face) return nullptr;
    (*cache)[k] = d;
    return d;
}
std::shared_ptr<FaceData> open_face_memory(std::vector<uint8_t> &&bytes, int index)
{
    auto d = std::make_shared<FaceData>();
    d->memory = std::move(bytes);
    tt::ScopedLock l(ft_lock);
    if (FT_New_Memory_Face(library(), d->memory.data(), (FT_Long)d->memory.size(), index, &d->face)) return nullptr;
    return d;
}

/* one font of a collection */
struct FontEntry {
    std::string path;                 /* unix path (system and local files) */
    tt::ComPtr<IDWriteFontFile> file; /* set for custom-loaded files */
    int index = 0;
    int weight = 400, stretch = 5, style = 0;
    ws family, face_name, full_name, postscript;
    int family_idx = 0;
};
struct FamilyEntry { ws name; std::vector<int> fonts; };
struct CollectionData {
    std::vector<FontEntry> fonts;
    std::vector<FamilyEntry> families;
    void group(void)
    {
        for (size_t i = 0; i < fonts.size(); i++) {
            size_t f = 0;
            for (; f < families.size(); f++) if (ieq(families[f].name, fonts[i].family)) break;
            if (f == families.size()) families.push_back({ fonts[i].family, {} });
            families[f].fonts.push_back((int)i);
            fonts[i].family_idx = (int)f;
        }
    }
    int find_family(const ws &n) const { for (size_t i = 0; i < families.size(); i++) if (ieq(families[i].name, n)) return (int)i; return -1; }
};

int fc_weight_to_dw(int w) { return (int)lround(FcWeightToOpenTypeDouble(w)); }
int fc_width_to_dw(int w)
{
    static const int widths[] = { 50, 63, 75, 87, 100, 113, 125, 150, 200 };
    int best = 5, bd = 1000;
    for (int i = 0; i < 9; i++) { int d = abs(widths[i] - w); if (d < bd) { bd = d; best = i + 1; } }
    return best;
}
int fc_slant_to_dw(int s) { return s >= 110 ? 1 /* OBLIQUE */ : s >= 100 ? 2 /* ITALIC */ : 0; }
std::string fc_string(FcPattern *p, const char *obj) { FcChar8 *s = NULL; return FcPatternGetString(p, obj, 0, &s) == FcResultMatch && s ? std::string((const char *)s) : std::string(); }

/* the system collection: fontconfig's scalable fonts, plus aliases for common Windows families */
CollectionData *system_data;
pthread_once_t system_once = PTHREAD_ONCE_INIT;
void build_system(void)
{
    CollectionData *c = new CollectionData();
    FcInit();
    FcPattern *pat = FcPatternCreate();
    FcPatternAddBool(pat, FC_SCALABLE, FcTrue);
    FcObjectSet *os = FcObjectSetBuild(FC_FAMILY, FC_STYLE, FC_FILE, FC_INDEX, FC_WEIGHT, FC_WIDTH, FC_SLANT, FC_FULLNAME, FC_POSTSCRIPT_NAME, (char *)0);
    FcFontSet *set = FcFontList(NULL, pat, os);
    for (int i = 0; set && i < set->nfont; i++) {
        FcPattern *p = set->fonts[i];
        FontEntry e;
        e.path = fc_string(p, FC_FILE);
        std::string fam = fc_string(p, FC_FAMILY);
        if (e.path.empty() || fam.empty()) continue;
        int v;
        e.index = FcPatternGetInteger(p, FC_INDEX, 0, &v) == FcResultMatch ? (v & 0xFFFF) : 0;
        e.weight = FcPatternGetInteger(p, FC_WEIGHT, 0, &v) == FcResultMatch ? fc_weight_to_dw(v) : 400;
        e.stretch = FcPatternGetInteger(p, FC_WIDTH, 0, &v) == FcResultMatch ? fc_width_to_dw(v) : 5;
        e.style = FcPatternGetInteger(p, FC_SLANT, 0, &v) == FcResultMatch ? fc_slant_to_dw(v) : 0;
        e.family = W(fam.c_str());
        std::string st = fc_string(p, FC_STYLE);
        e.face_name = W(st.empty() ? "Regular" : st.c_str());
        e.full_name = W(fc_string(p, FC_FULLNAME).c_str());
        e.postscript = W(fc_string(p, FC_POSTSCRIPT_NAME).c_str());
        c->fonts.push_back(std::move(e));
    }
    if (set) FcFontSetDestroy(set);
    FcObjectSetDestroy(os); FcPatternDestroy(pat);
    c->group();
    /* aliases: fontconfig's match for well-known Windows families that are not installed */
    static const char *const windows_families[] = { "Segoe UI", "Arial", "Times New Roman", "Courier New", "Tahoma", "Verdana", "Calibri",
        "Cambria", "Consolas", "Georgia", "Trebuchet MS", "Microsoft Sans Serif", "Segoe UI Emoji", "Segoe UI Symbol", "Lucida Console",
        "Microsoft YaHei", "SimSun", "Malgun Gothic", "Meiryo", "MS Gothic", "Yu Gothic", "Arial Black", "Comic Sans MS", "Impact",
        "Segoe UI Variable", "Segoe UI Semibold", "Segoe Print", "Palatino Linotype", "Book Antiqua", "Garamond" };
    std::unordered_map<std::string, int> installed;   /* ASCII family names, lowercased -> index */
    for (size_t i = 0; i < c->families.size(); i++) {
        std::string n; bool ascii = true;
        for (char16_t ch : c->families[i].name) { if (ch >= 0x80) ascii = false; n += (char)tolower((int)(ch & 0x7F)); }
        if (ascii) installed.emplace(n, (int)i);
    }
    for (const char *wf : windows_families) {
        if (c->find_family(W(wf)) >= 0) continue;
        /* the first installed family of fontconfig's substitution list: what FcFontMatch picks for
         * the family, without scoring every font (30 matches cost ~13 ms of every start) */
        FcPattern *q = FcNameParse((const FcChar8 *)wf);
        FcConfigSubstitute(NULL, q, FcMatchPattern); FcDefaultSubstitute(q);
        int target = -1;
        FcChar8 *fam = NULL;
        for (int k = 0; target < 0 && FcPatternGetString(q, FC_FAMILY, k, &fam) == FcResultMatch; k++) {
            std::string lf = (const char *)fam;
            bool ascii = true;
            for (char &ch : lf) { if ((unsigned char)ch >= 0x80) ascii = false; ch = (char)tolower((unsigned char)ch); }
            if (!ascii) { target = c->find_family(W((const char *)fam)); continue; }
            auto it = installed.find(lf);
            if (it != installed.end()) target = it->second;
        }
        FcPatternDestroy(q);
        if (target < 0) continue;
        FamilyEntry alias{ W(wf), {} };
        int fam_idx = (int)c->families.size();
        for (int fi : std::vector<int>(c->families[target].fonts)) {
            FontEntry e = c->fonts[fi];
            e.family = W(wf); e.family_idx = fam_idx;
            alias.fonts.push_back((int)c->fonts.size());
            c->fonts.push_back(e);
        }
        c->families.push_back(alias);
    }
    system_data = c;
    TT_TRACE("dwrite: %zu fonts in %zu families\n", c->fonts.size(), c->families.size());
}
CollectionData *system_collection(void) { pthread_once(&system_once, build_system); return system_data; }

/* DirectWrite's matching: closest stretch, then style (italic and oblique stand in for each other),
 * then weight (CSS rules: lighter first below 400, heavier first above 500) */
int match_font(const CollectionData *c, const FamilyEntry &f, int weight, int stretch, int style)
{
    int best = -1; long best_score = 0;
    for (int fi : f.fonts) {
        const FontEntry &e = c->fonts[fi];
        long s = (long)abs(e.stretch - stretch) * 100000;
        if (e.style != style) s += (style == 0 || e.style == 0) ? 20000 : 10000;
        int wd = e.weight - weight;
        if (weight < 400) s += wd <= 0 ? -wd : 1000 + wd;
        else if (weight > 500) s += wd >= 0 ? wd : 1000 - wd;
        else s += (e.weight >= weight && e.weight <= 500) ? wd : 2000 + abs(wd);
        if (best < 0 || s < best_score) { best = fi; best_score = s; }
    }
    return best;
}
} // namespace

/* ================================================================== COM objects */

namespace {

struct LocalizedStrings final : tt::Com<LocalizedStrings, IDWriteLocalizedStrings> {
    std::vector<std::pair<ws, ws>> items;   /* locale, string */
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDWriteLocalizedStrings }); }
    UINT32 WINAPI GetCount() override { return (UINT32)items.size(); }
    HRESULT WINAPI FindLocaleName(const WCHAR *locale, UINT32 *index, BOOL *exists) override
    {
        if (!index || !exists) return E_INVALIDARG;
        *exists = FALSE; *index = 0xFFFFFFFF;
        ws l = W(locale);
        for (size_t i = 0; i < items.size(); i++) if (ieq(items[i].first, l)) { *index = (UINT32)i; *exists = TRUE; break; }
        return S_OK;
    }
    HRESULT WINAPI GetLocaleNameLength(UINT32 i, UINT32 *len) override { if (i >= items.size() || !len) return E_INVALIDARG; *len = (UINT32)items[i].first.size(); return S_OK; }
    HRESULT WINAPI GetLocaleName(UINT32 i, WCHAR *buf, UINT32 size) override { if (i >= items.size()) return E_INVALIDARG; return copy_out(items[i].first, buf, size); }
    HRESULT WINAPI GetStringLength(UINT32 i, UINT32 *len) override { if (i >= items.size() || !len) return E_INVALIDARG; *len = (UINT32)items[i].second.size(); return S_OK; }
    HRESULT WINAPI GetString(UINT32 i, WCHAR *buf, UINT32 size) override { if (i >= items.size()) return E_INVALIDARG; return copy_out(items[i].second, buf, size); }
};
IDWriteLocalizedStrings *strings_of(const ws &s) { auto *l = new LocalizedStrings(); l->items.push_back({ u"en-us", s }); return l; }

/* local font files: key = { FILETIME last write; WCHAR windows_path[] } */
struct MappedStream final : tt::Com<MappedStream, IDWriteFontFileStream> {
    void *map = MAP_FAILED; size_t size = 0; int64_t mtime = 0;
    ~MappedStream() { if (map != MAP_FAILED) munmap(map, size); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDWriteFontFileStream }); }
    HRESULT WINAPI ReadFileFragment(const void **start, UINT64 off, UINT64 n, void **ctx) override
    {
        if (!start || !ctx) return E_INVALIDARG;
        *ctx = NULL;
        if (off > size || n > size - off) { *start = NULL; return E_FAIL; }
        *start = (const uint8_t *)map + off;
        return S_OK;
    }
    void WINAPI ReleaseFileFragment(void *) override {}
    HRESULT WINAPI GetFileSize(UINT64 *s) override { if (!s) return E_INVALIDARG; *s = size; return S_OK; }
    HRESULT WINAPI GetLastWriteTime(UINT64 *t) override { if (!t) return E_INVALIDARG; *t = (UINT64)mtime; return S_OK; }
};
int64_t file_time(const struct stat &st) { return ((int64_t)st.st_mtim.tv_sec + 11644473600LL) * 10000000LL + st.st_mtim.tv_nsec / 100; }
std::string key_to_unix(const void *key, UINT32 size)
{
    if (!key || size < 8 + 2) return std::string();
    const WCHAR *p = (const WCHAR *)((const uint8_t *)key + 8);
    char *u = tt_w2u(p, (int)((size - 8) / 2) - 1), *x = tt_win_to_unix(u); free(u);
    std::string r = x ? x : ""; free(x);
    return r;
}
struct LocalLoader final : tt::Com<LocalLoader, IDWriteLocalFontFileLoader> {
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDWriteFontFileLoader, &IID_IDWriteLocalFontFileLoader }); }
    ULONG WINAPI AddRef() override { return 2; }   /* one per process */
    ULONG WINAPI Release() override { return 1; }
    HRESULT WINAPI CreateStreamFromKey(const void *key, UINT32 size, IDWriteFontFileStream **stream) override
    {
        if (!stream) return E_INVALIDARG;
        *stream = NULL;
        std::string path = key_to_unix(key, size);
        int fd = path.empty() ? -1 : open(path.c_str(), O_RDONLY | O_CLOEXEC);
        if (fd < 0) return DWRITE_E_FILENOTFOUND;
        struct stat st; fstat(fd, &st);
        auto *s = new MappedStream();
        s->size = (size_t)st.st_size; s->mtime = file_time(st);
        s->map = s->size ? mmap(NULL, s->size, PROT_READ, MAP_PRIVATE, fd, 0) : MAP_FAILED;
        close(fd);
        if (s->size && s->map == MAP_FAILED) { s->Release(); return E_FAIL; }
        *stream = s;
        return S_OK;
    }
    HRESULT WINAPI GetFilePathLengthFromKey(const void *key, UINT32 size, UINT32 *len) override
    {
        if (!key || size < 10 || !len) return E_INVALIDARG;
        *len = (UINT32)tt_wcslen((const WCHAR *)((const uint8_t *)key + 8));
        return S_OK;
    }
    HRESULT WINAPI GetFilePathFromKey(const void *key, UINT32 size, WCHAR *path, UINT32 len) override
    {
        if (!key || size < 10) return E_INVALIDARG;
        return copy_out(W((const WCHAR *)((const uint8_t *)key + 8)), path, len);
    }
    HRESULT WINAPI GetLastWriteTimeFromKey(const void *key, UINT32 size, int64_t *t) override
    {
        if (!key || size < 8 || !t) return E_INVALIDARG;
        memcpy(t, key, 8);
        return S_OK;
    }
};
LocalLoader local_loader;

struct FontFile final : tt::Com<FontFile, IDWriteFontFile> {
    std::vector<uint8_t> key;
    tt::ComPtr<IDWriteFontFileLoader> loader;   /* null: the local loader */
    std::string unix_path;                       /* local files */
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDWriteFontFile }); }
    HRESULT WINAPI GetReferenceKey(const void **k, UINT32 *size) override { if (!k || !size) return E_INVALIDARG; *k = key.data(); *size = (UINT32)key.size(); return S_OK; }
    HRESULT WINAPI GetLoader(IDWriteFontFileLoader **l) override
    {
        if (!l) return E_INVALIDARG;
        *l = loader ? loader.get() : (IDWriteFontFileLoader *)&local_loader;
        (*l)->AddRef();
        return S_OK;
    }
    /* the face for index i: local files open directly, others are read through their stream */
    std::shared_ptr<FaceData> face(int index)
    {
        if (!unix_path.empty()) return open_face_file(unix_path, index);
        IDWriteFontFileStream *s = NULL;
        if (!loader || loader->CreateStreamFromKey(key.data(), (UINT32)key.size(), &s) || !s) return nullptr;
        UINT64 size = 0; const void *p = NULL; void *ctx = NULL;
        std::vector<uint8_t> bytes;
        if (!s->GetFileSize(&size) && size && !s->ReadFileFragment(&p, 0, size, &ctx) && p) {
            bytes.assign((const uint8_t *)p, (const uint8_t *)p + size);
            s->ReleaseFileFragment(ctx);
        }
        s->Release();
        return bytes.empty() ? nullptr : open_face_memory(std::move(bytes), index);
    }
    HRESULT WINAPI Analyze(BOOL *supported, int *file_type, int *face_type, UINT32 *faces) override
    {
        if (!supported || !file_type || !face_type || !faces) return E_INVALIDARG;
        *supported = FALSE; *file_type = 0; *face_type = 6 /* DWRITE_FONT_FACE_TYPE_UNKNOWN */; *faces = 0;
        auto d = face(0);
        if (!d) return S_OK;
        tt::ScopedLock l(d->lock);
        bool collection = d->face->num_faces > 1;
        *supported = (d->face->face_flags & FT_FACE_FLAG_SFNT) != 0;
        if (!*supported) return S_OK;
        const char *fmt = FT_Get_Font_Format(d->face);
        bool is_cff = fmt && !strcmp(fmt, "CFF");
        *file_type = collection ? 4 /* TRUETYPE_COLLECTION */ : is_cff ? 1 /* CFF */ : 2 /* TRUETYPE */;
        *face_type = collection ? 2 /* TRUETYPE_COLLECTION */ : is_cff ? 0 /* CFF */ : 1 /* TRUETYPE */;
        *faces = (UINT32)d->face->num_faces;
        return S_OK;
    }
};
IDWriteFontFile *local_file(const std::string &unix_path)
{
    struct stat st;
    if (stat(unix_path.c_str(), &st)) return NULL;
    auto *f = new FontFile();
    f->unix_path = unix_path;
    char *w = tt_unix_to_win(unix_path.c_str());
    ws wp = W(w); free(w);
    f->key.resize(8 + (wp.size() + 1) * 2);
    int64_t t = file_time(st);
    memcpy(f->key.data(), &t, 8);
    memcpy(f->key.data() + 8, wp.c_str(), (wp.size() + 1) * 2);
    return f;
}

struct RenderingParams final : tt::Com<RenderingParams, IDWriteRenderingParams> {
    FLOAT gamma = 1.8f, contrast = 0.5f, cleartype = 1.0f; int geometry = 1 /* RGB */, mode = 5 /* NATURAL_SYMMETRIC */;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDWriteRenderingParams }); }
    FLOAT WINAPI GetGamma() override { return gamma; }
    FLOAT WINAPI GetEnhancedContrast() override { return contrast; }
    FLOAT WINAPI GetClearTypeLevel() override { return cleartype; }
    int WINAPI GetPixelGeometry() override { return geometry; }
    int WINAPI GetRenderingMode() override { return mode; }
};

/* ---- font faces ---- */
struct FontFace final : tt::Com<FontFace, IDWriteFontFace> {
    std::shared_ptr<FaceData> data;
    std::vector<tt::ComPtr<IDWriteFontFile>> files;
    UINT32 index = 0; int sims = 0, type = 1;
    std::string unix_path;   /* identity for GetFontFromFontFace (local files) */
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDWriteFontFace }); }
    int WINAPI GetType() override { return type; }
    HRESULT WINAPI GetFiles(UINT32 *n, IDWriteFontFile **out) override
    {
        if (!n) return E_INVALIDARG;
        if (out) { if (*n < files.size()) return E_INVALIDARG; for (size_t i = 0; i < files.size(); i++) { out[i] = files[i].get(); out[i]->AddRef(); } }
        *n = (UINT32)files.size();
        return S_OK;
    }
    UINT32 WINAPI GetIndex() override { return index; }
    int WINAPI GetSimulations() override { return sims; }
    BOOL WINAPI IsSymbolFont() override
    {
        tt::ScopedLock l(data->lock);
        for (int i = 0; i < data->face->num_charmaps; i++) if (data->face->charmaps[i]->encoding == FT_ENCODING_MS_SYMBOL) return TRUE;
        return FALSE;
    }
    void WINAPI GetMetrics(DWRITE_FONT_METRICS_ *m) override
    {
        if (!m) return;
        tt::ScopedLock l(data->lock);
        FT_Face f = data->face;
        memset(m, 0, sizeof *m);
        m->designUnitsPerEm = f->units_per_EM ? f->units_per_EM : 2048;
        TT_OS2 *os2 = (TT_OS2 *)FT_Get_Sfnt_Table(f, FT_SFNT_OS2);
        TT_HoriHeader *hh = (TT_HoriHeader *)FT_Get_Sfnt_Table(f, FT_SFNT_HHEA);
        if (os2 && os2->version != 0xFFFF) {
            if (os2->fsSelection & 0x80) {   /* USE_TYPO_METRICS */
                m->ascent = (UINT16)os2->sTypoAscender; m->descent = (UINT16)-os2->sTypoDescender; m->lineGap = os2->sTypoLineGap;
            } else {
                m->ascent = os2->usWinAscent; m->descent = os2->usWinDescent;
                int gap = hh ? hh->Ascender - hh->Descender + hh->Line_Gap - (os2->usWinAscent + os2->usWinDescent) : 0;
                m->lineGap = (INT16)(gap > 0 ? gap : 0);
            }
            m->capHeight = os2->version >= 2 && os2->sCapHeight ? (UINT16)os2->sCapHeight : (UINT16)(m->designUnitsPerEm * 7 / 10);
            m->xHeight = os2->version >= 2 && os2->sxHeight ? (UINT16)os2->sxHeight : (UINT16)(m->designUnitsPerEm / 2);
            m->strikethroughPosition = os2->yStrikeoutPosition; m->strikethroughThickness = (UINT16)os2->yStrikeoutSize;
        } else {
            m->ascent = (UINT16)f->ascender; m->descent = (UINT16)-f->descender;
            m->lineGap = (INT16)(f->height - (f->ascender - f->descender));
            m->capHeight = (UINT16)(m->designUnitsPerEm * 7 / 10); m->xHeight = (UINT16)(m->designUnitsPerEm / 2);
            m->strikethroughPosition = (INT16)(m->designUnitsPerEm / 4); m->strikethroughThickness = (UINT16)(m->designUnitsPerEm / 20);
        }
        m->underlinePosition = f->underline_position; m->underlineThickness = (UINT16)f->underline_thickness;
        if (!m->underlineThickness) m->underlineThickness = (UINT16)(m->designUnitsPerEm / 14);
        if (!m->strikethroughThickness) m->strikethroughThickness = m->underlineThickness;
    }
    UINT16 WINAPI GetGlyphCount() override { tt::ScopedLock l(data->lock); return (UINT16)data->face->num_glyphs; }
    HRESULT WINAPI GetDesignGlyphMetrics(const UINT16 *glyphs, UINT32 n, DWRITE_GLYPH_METRICS_ *m, BOOL sideways) override
    {
        (void)sideways;
        if (!glyphs || !m) return E_INVALIDARG;
        DWRITE_FONT_METRICS_ fm; GetMetrics(&fm);
        tt::ScopedLock l(data->lock);
        FT_Face f = data->face;
        for (UINT32 i = 0; i < n; i++) {
            memset(&m[i], 0, sizeof m[i]);
            if (FT_Load_Glyph(f, glyphs[i], FT_LOAD_NO_SCALE | FT_LOAD_NO_HINTING | FT_LOAD_IGNORE_TRANSFORM)) continue;
            FT_Glyph_Metrics &gm = f->glyph->metrics;
            m[i].leftSideBearing = (INT32)gm.horiBearingX;
            m[i].advanceWidth = (UINT32)gm.horiAdvance;
            m[i].rightSideBearing = (INT32)(gm.horiAdvance - gm.horiBearingX - gm.width);
            m[i].verticalOriginY = fm.ascent;
            m[i].advanceHeight = (UINT32)(fm.ascent + fm.descent);
            m[i].topSideBearing = (INT32)(fm.ascent - gm.horiBearingY);
            m[i].bottomSideBearing = (INT32)(m[i].advanceHeight - m[i].topSideBearing - gm.height);
        }
        return S_OK;
    }
    HRESULT WINAPI GetGlyphIndices(const UINT32 *cps, UINT32 n, UINT16 *glyphs) override
    {
        if (!cps || !glyphs) return E_INVALIDARG;
        tt::ScopedLock l(data->lock);
        FT_Face f = data->face;
        bool symbol = false;
        if (FT_Select_Charmap(f, FT_ENCODING_UNICODE)) symbol = !FT_Select_Charmap(f, FT_ENCODING_MS_SYMBOL);
        for (UINT32 i = 0; i < n; i++) {
            FT_UInt g = FT_Get_Char_Index(f, cps[i]);
            if (!g && symbol && cps[i] < 0x100) g = FT_Get_Char_Index(f, cps[i] + 0xF000);
            glyphs[i] = (UINT16)g;
        }
        return S_OK;
    }
    HRESULT WINAPI TryGetFontTable(UINT32 tag, const void **out, UINT32 *size, void **ctx, BOOL *exists) override
    {
        if (!out || !size || !ctx || !exists) return E_INVALIDARG;
        *out = NULL; *size = 0; *ctx = NULL; *exists = FALSE;
        FT_ULong ft_tag = ((tag & 0xFF) << 24) | ((tag & 0xFF00) << 8) | ((tag >> 8) & 0xFF00) | (tag >> 24);   /* DWRITE_MAKE_OPENTYPE_TAG is little-endian */
        tt::ScopedLock l(data->lock);
        FT_ULong len = 0;
        if (FT_Load_Sfnt_Table(data->face, ft_tag, 0, NULL, &len) || !len) return S_OK;
        uint8_t *buf = (uint8_t *)malloc(len);
        if (!buf) return E_OUTOFMEMORY;
        if (FT_Load_Sfnt_Table(data->face, ft_tag, 0, buf, &len)) { free(buf); return S_OK; }
        *out = buf; *size = (UINT32)len; *ctx = buf; *exists = TRUE;
        return S_OK;
    }
    void WINAPI ReleaseFontTable(void *ctx) override { free(ctx); }
    HRESULT WINAPI GetGlyphRunOutline(FLOAT em, const UINT16 *glyphs, const FLOAT *adv, const DWRITE_GLYPH_OFFSET_ *offs, UINT32 n, BOOL sideways, BOOL rtl, IDWriteGeometrySink *sink) override;
    HRESULT WINAPI GetRecommendedRenderingMode(FLOAT em, FLOAT ppd, int measuring, IDWriteRenderingParams *params, int *mode) override
    {
        (void)measuring;
        if (!mode) return E_INVALIDARG;
        FLOAT px = em * ppd;
        *mode = px >= 100 ? 6 /* OUTLINE */ : params ? params->GetRenderingMode() : 5 /* NATURAL_SYMMETRIC */;
        if (*mode == 0) *mode = 5;
        return S_OK;
    }
    HRESULT WINAPI GetGdiCompatibleMetrics(FLOAT em, FLOAT ppd, const DWRITE_MATRIX_ *t, DWRITE_FONT_METRICS_ *m) override { (void)em; (void)ppd; (void)t; if (!m) return E_INVALIDARG; GetMetrics(m); return S_OK; }
    HRESULT WINAPI GetGdiCompatibleGlyphMetrics(FLOAT em, FLOAT ppd, const DWRITE_MATRIX_ *t, BOOL natural, const UINT16 *glyphs, UINT32 n, DWRITE_GLYPH_METRICS_ *m, BOOL sideways) override
    { (void)em; (void)ppd; (void)t; (void)natural; return GetDesignGlyphMetrics(glyphs, n, m, sideways); }
};

/* outlines: FreeType's (y up, design units) to DirectWrite's (y down, DIPs), quadratics as cubics */
struct OutlineCtx { IDWriteGeometrySink *sink; FLOAT scale, ox, oy; bool open; POINT2F last; };
POINT2F pt_of(const OutlineCtx *c, const FT_Vector *v) { return { c->ox + v->x * c->scale, c->oy - v->y * c->scale }; }
int ol_move(const FT_Vector *to, void *u)
{
    OutlineCtx *c = (OutlineCtx *)u;
    if (c->open) c->sink->EndFigure(1 /* CLOSED */);
    c->last = pt_of(c, to);
    c->sink->BeginFigure(c->last, 0 /* FILLED */);
    c->open = true;
    return 0;
}
int ol_line(const FT_Vector *to, void *u) { OutlineCtx *c = (OutlineCtx *)u; c->last = pt_of(c, to); c->sink->AddLines(&c->last, 1); return 0; }
int ol_conic(const FT_Vector *ctl, const FT_Vector *to, void *u)
{
    OutlineCtx *c = (OutlineCtx *)u;
    POINT2F q = pt_of(c, ctl), p = pt_of(c, to), s = c->last;
    BEZIER b = { { s.x + 2.f / 3 * (q.x - s.x), s.y + 2.f / 3 * (q.y - s.y) }, { p.x + 2.f / 3 * (q.x - p.x), p.y + 2.f / 3 * (q.y - p.y) }, p };
    c->sink->AddBeziers(&b, 1);
    c->last = p;
    return 0;
}
int ol_cubic(const FT_Vector *c1, const FT_Vector *c2, const FT_Vector *to, void *u)
{
    OutlineCtx *c = (OutlineCtx *)u;
    BEZIER b = { pt_of(c, c1), pt_of(c, c2), pt_of(c, to) };
    c->sink->AddBeziers(&b, 1);
    c->last = b.p3;
    return 0;
}
HRESULT WINAPI FontFace::GetGlyphRunOutline(FLOAT em, const UINT16 *glyphs, const FLOAT *adv, const DWRITE_GLYPH_OFFSET_ *offs, UINT32 n, BOOL sideways, BOOL rtl, IDWriteGeometrySink *sink)
{
    (void)sideways;
    if (!sink || (n && !glyphs)) return E_INVALIDARG;
    sink->SetFillMode(1 /* D2D1_FILL_MODE_WINDING */);
    tt::ScopedLock l(data->lock);
    FT_Face f = data->face;
    FLOAT scale = em / (f->units_per_EM ? f->units_per_EM : 2048), pen = 0;
    FT_Outline_Funcs fn = { ol_move, ol_line, ol_conic, ol_cubic, 0, 0 };
    for (UINT32 i = 0; i < n; i++) {
        if (FT_Load_Glyph(f, glyphs[i], FT_LOAD_NO_SCALE | FT_LOAD_NO_HINTING | FT_LOAD_NO_BITMAP)) continue;
        FLOAT advance = adv ? adv[i] : f->glyph->metrics.horiAdvance * scale;
        if (rtl) pen -= advance;
        if (f->glyph->format == FT_GLYPH_FORMAT_OUTLINE) {
            if (sims & 1) FT_Outline_Embolden(&f->glyph->outline, f->units_per_EM / 24);   /* DWRITE_FONT_SIMULATIONS_BOLD */
            if (sims & 2) { FT_Matrix sl = { 0x10000, 0x0366A, 0, 0x10000 }; FT_Outline_Transform(&f->glyph->outline, &sl); }   /* OBLIQUE: ~12 degrees */
            OutlineCtx c = { sink, scale, pen + (offs ? offs[i].advanceOffset * (rtl ? -1.f : 1.f) : 0), offs ? -offs[i].ascenderOffset : 0, false, { 0, 0 } };
            FT_Outline_Decompose(&f->glyph->outline, &fn, &c);
            if (c.open) sink->EndFigure(1);
        }
        if (!rtl) pen += advance;
    }
    return S_OK;
}

HRESULT make_face(IDWriteFontFile *file, const std::string &unix_path, UINT32 index, int sims, IDWriteFontFace **out)
{
    *out = NULL;
    std::shared_ptr<FaceData> d;
    if (!unix_path.empty()) d = open_face_file(unix_path, (int)index);
    else if (file) d = static_cast<FontFile *>(file)->face((int)index);
    if (!d) return DWRITE_E_FILEFORMAT;
    auto *f = new FontFace();
    f->data = d; f->index = index; f->sims = sims; f->unix_path = unix_path;
    if (file) { file->AddRef(); f->files.push_back(tt::ComPtr<IDWriteFontFile>(file)); }
    else if (IDWriteFontFile *lf = local_file(unix_path)) f->files.push_back(tt::ComPtr<IDWriteFontFile>(lf));
    const char *fmt = FT_Get_Font_Format(d->face);
    f->type = d->face->num_faces > 1 ? 2 : fmt && !strcmp(fmt, "CFF") ? 0 : 1;
    *out = f;
    return S_OK;
}

/* ---- collections, families, fonts ---- */
struct Collection;
struct Font final : tt::Com<Font, IDWriteFont> {
    tt::ComPtr<IDWriteFontCollection> coll; const CollectionData *data; int fi; int sims;
    const FontEntry &e() const { return data->fonts[fi]; }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDWriteFont }); }
    HRESULT WINAPI GetFontFamily(IDWriteFontFamily **family) override;
    int WINAPI GetWeight() override { return (sims & 1) ? 700 : e().weight; }
    int WINAPI GetStretch() override { return e().stretch; }
    int WINAPI GetStyle() override { return (sims & 2) ? 1 : e().style; }
    BOOL WINAPI IsSymbolFont() override { IDWriteFontFace *f = NULL; if (CreateFontFace(&f)) return FALSE; BOOL r = f->IsSymbolFont(); f->Release(); return r; }
    HRESULT WINAPI GetFaceNames(IDWriteLocalizedStrings **names) override { if (!names) return E_INVALIDARG; *names = strings_of(e().face_name); return S_OK; }
    HRESULT WINAPI GetInformationalStrings(int id, IDWriteLocalizedStrings **s, BOOL *exists) override
    {
        if (!s || !exists) return E_INVALIDARG;
        *s = NULL; *exists = FALSE;
        ws v;
        switch (id) {
        case 11: case 13: case 19: v = e().family; break;        /* WIN32_FAMILY_NAMES, TYPOGRAPHIC_FAMILY_NAMES, WWS_FAMILY_NAME */
        case 12: case 14: v = e().face_name; break;              /* WIN32_SUBFAMILY_NAMES, TYPOGRAPHIC_SUBFAMILY_NAMES */
        case 16: v = e().full_name.empty() ? e().family + u" " + e().face_name : e().full_name; break;   /* FULL_NAME */
        case 17: v = e().postscript; break;                      /* POSTSCRIPT_NAME */
        default: break;
        }
        if (v.empty()) return S_OK;
        *s = strings_of(v); *exists = TRUE;
        return S_OK;
    }
    int WINAPI GetSimulations() override { return sims; }
    void WINAPI GetMetrics(DWRITE_FONT_METRICS_ *m) override { IDWriteFontFace *f = NULL; if (CreateFontFace(&f)) { if (m) memset(m, 0, sizeof *m); return; } f->GetMetrics(m); f->Release(); }
    HRESULT WINAPI HasCharacter(UINT32 cp, BOOL *exists) override
    {
        if (!exists) return E_INVALIDARG;
        IDWriteFontFace *f = NULL; HRESULT hr = CreateFontFace(&f);
        if (hr) { *exists = FALSE; return hr; }
        UINT16 g = 0; f->GetGlyphIndices(&cp, 1, &g); f->Release();
        *exists = g != 0;
        return S_OK;
    }
    HRESULT WINAPI CreateFontFace(IDWriteFontFace **face) override
    {
        if (!face) return E_INVALIDARG;
        return make_face(e().file.get(), e().path, (UINT32)e().index, sims, face);
    }
};
IDWriteFont *new_font(IDWriteFontCollection *c, const CollectionData *d, int fi, int sims)
{
    auto *f = new Font();
    c->AddRef(); f->coll = tt::ComPtr<IDWriteFontCollection>(c); f->data = d; f->fi = fi; f->sims = sims;
    return f;
}
struct FontList final : tt::Com<FontList, IDWriteFontFamily> {
    tt::ComPtr<IDWriteFontCollection> coll; const CollectionData *data; std::vector<int> fonts; int family;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDWriteFontList, &IID_IDWriteFontFamily }); }
    HRESULT WINAPI GetFontCollection(IDWriteFontCollection **c) override { if (!c) return E_INVALIDARG; *c = coll.get(); (*c)->AddRef(); return S_OK; }
    UINT32 WINAPI GetFontCount() override { return (UINT32)fonts.size(); }
    HRESULT WINAPI GetFont(UINT32 i, IDWriteFont **font) override
    {
        if (!font) return E_INVALIDARG;
        *font = NULL;
        if (i >= fonts.size()) return E_INVALIDARG;
        *font = new_font(coll.get(), data, fonts[i], 0);
        return S_OK;
    }
    HRESULT WINAPI GetFamilyNames(IDWriteLocalizedStrings **names) override { if (!names) return E_INVALIDARG; *names = strings_of(data->families[family].name); return S_OK; }
    HRESULT WINAPI GetFirstMatchingFont(int weight, int stretch, int style, IDWriteFont **font) override
    {
        if (!font) return E_INVALIDARG;
        *font = NULL;
        int fi = match_font(data, data->families[family], weight, stretch, style);
        if (fi < 0) return DWRITE_E_NOFONT;
        const FontEntry &e = data->fonts[fi];
        int sims = 0;
        if (weight >= 600 && e.weight <= 500) sims |= 1;                       /* bold simulation */
        if (style != 0 && e.style == 0) sims |= 2;                             /* oblique simulation */
        *font = new_font(coll.get(), data, fi, sims);
        return S_OK;
    }
    HRESULT WINAPI GetMatchingFonts(int weight, int stretch, int style, IDWriteFontList **out) override
    {
        if (!out) return E_INVALIDARG;
        auto *l = new FontList();
        coll->AddRef(); l->coll = tt::ComPtr<IDWriteFontCollection>(coll.get()); l->data = data; l->family = family;
        l->fonts = fonts;
        /* best matches first */
        std::vector<std::pair<long, int>> scored;
        for (int fi : fonts) {
            const FontEntry &e = data->fonts[fi];
            long s = (long)abs(e.stretch - stretch) * 100000 + (e.style != style ? 10000 : 0) + abs(e.weight - weight);
            scored.push_back({ s, fi });
        }
        std::sort(scored.begin(), scored.end());
        l->fonts.clear();
        for (auto &p : scored) l->fonts.push_back(p.second);
        *out = l;
        return S_OK;
    }
};
struct Collection final : tt::Com<Collection, IDWriteFontCollection> {
    CollectionData *data; bool owned = false;
    ~Collection() { if (owned) delete data; }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDWriteFontCollection }); }
    UINT32 WINAPI GetFontFamilyCount() override { return (UINT32)data->families.size(); }
    HRESULT WINAPI GetFontFamily(UINT32 i, IDWriteFontFamily **family) override
    {
        if (!family) return E_INVALIDARG;
        *family = NULL;
        if (i >= data->families.size()) return E_INVALIDARG;
        auto *f = new FontList();
        AddRef(); f->coll = tt::ComPtr<IDWriteFontCollection>(this); f->data = data; f->family = (int)i; f->fonts = data->families[i].fonts;
        *family = f;
        return S_OK;
    }
    HRESULT WINAPI FindFamilyName(const WCHAR *name, UINT32 *index, BOOL *exists) override
    {
        if (!name || !index || !exists) return E_INVALIDARG;
        int i = data->find_family(W(name));
        *index = i < 0 ? 0xFFFFFFFF : (UINT32)i; *exists = i >= 0;
        return S_OK;
    }
    HRESULT WINAPI GetFontFromFontFace(IDWriteFontFace *face, IDWriteFont **font) override
    {
        if (!face || !font) return E_INVALIDARG;
        *font = NULL;
        FontFace *ff = static_cast<FontFace *>(face);
        for (size_t i = 0; i < data->fonts.size(); i++) {
            const FontEntry &e = data->fonts[i];
            bool same = !ff->unix_path.empty() ? e.path == ff->unix_path : (e.file && ff->files.size() && e.file.get() == ff->files[0].get());
            if (same && (UINT32)e.index == ff->index) { *font = new_font(this, data, (int)i, ff->sims); return S_OK; }
        }
        return DWRITE_E_NOFONT;
    }
};
Collection *system_coll;
HRESULT WINAPI Font::GetFontFamily(IDWriteFontFamily **family) { return coll->GetFontFamily((UINT32)e().family_idx, family); }

/* ---- glyph run analysis: FreeType rendering with the run's transform ---- */
struct GlyphBitmap { int x, y, w, h; std::vector<uint8_t> a; };
struct GlyphRunAnalysis final : tt::Com<GlyphRunAnalysis, IDWriteGlyphRunAnalysis> {
    std::vector<GlyphBitmap> glyphs; RECT_ bounds = { 0, 0, 0, 0 }; bool aliased = false;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDWriteGlyphRunAnalysis }); }
    HRESULT WINAPI GetAlphaTextureBounds(int type, RECT_ *b) override
    {
        if (!b) return E_INVALIDARG;
        bool ours = aliased ? type == 0 /* ALIASED_1x1 */ : type == 1 /* CLEARTYPE_3x1 */;
        *b = ours ? bounds : RECT_{ 0, 0, 0, 0 };
        return S_OK;
    }
    HRESULT WINAPI CreateAlphaTexture(int type, const RECT_ *b, BYTE *out, UINT32 size) override
    {
        if (!b || !out) return E_INVALIDARG;
        int w = b->right - b->left, h = b->bottom - b->top, bpp = type == 1 ? 3 : 1;
        if (w <= 0 || h <= 0) return S_OK;
        if ((UINT64)w * h * bpp > size) return E_NOT_SUFFICIENT_BUFFER_;
        memset(out, 0, (size_t)w * h * bpp);
        bool ours = aliased ? type == 0 : type == 1;
        if (!ours) return S_OK;
        for (const GlyphBitmap &g : glyphs)
            for (int y = 0; y < g.h; y++) {
                int ty = g.y + y - b->top;
                if (ty < 0 || ty >= h) continue;
                for (int x = 0; x < g.w; x++) {
                    int tx = g.x + x - b->left;
                    if (tx < 0 || tx >= w) continue;
                    uint8_t v = g.a[(size_t)y * g.w + x];
                    BYTE *p = out + ((size_t)ty * w + tx) * bpp;
                    for (int k = 0; k < bpp; k++) { int s = p[k] + v; p[k] = (BYTE)(s > 255 ? 255 : s); }
                }
            }
        return S_OK;
    }
    HRESULT WINAPI GetAlphaBlendParams(IDWriteRenderingParams *p, FLOAT *gamma, FLOAT *contrast, FLOAT *cleartype) override
    {
        if (!gamma || !contrast || !cleartype) return E_INVALIDARG;
        *gamma = p ? p->GetGamma() : 1.8f; *contrast = p ? p->GetEnhancedContrast() : 0.5f; *cleartype = p ? p->GetClearTypeLevel() : 1.0f;
        return S_OK;
    }
};
HRESULT build_analysis(const DWRITE_GLYPH_RUN_ *run, FLOAT ppd, const DWRITE_MATRIX_ *t, int mode, FLOAT ox, FLOAT oy, IDWriteGlyphRunAnalysis **out)
{
    *out = NULL;
    if (!run || !run->fontFace || mode == 6 /* OUTLINE */) return E_INVALIDARG;
    FontFace *ff = static_cast<FontFace *>(run->fontFace);
    DWRITE_MATRIX_ m = t ? *t : DWRITE_MATRIX_{ 1, 0, 0, 1, 0, 0 };
    auto *a = new GlyphRunAnalysis();
    a->aliased = mode == 1;
    tt::ScopedLock l(ff->data->lock);
    FT_Face f = ff->data->face;
    FLOAT px = run->fontEmSize * ppd;
    FT_Set_Char_Size(f, 0, (FT_F26Dot6)lround(px * 64), 72, 72);
    FT_Matrix fm = { (FT_Fixed)lround(m.m11 * 65536), (FT_Fixed)lround(-m.m21 * 65536), (FT_Fixed)lround(-m.m12 * 65536), (FT_Fixed)lround(m.m22 * 65536) };
    bool first = true;
    FLOAT pen = 0;
    bool rtl = run->bidiLevel & 1;
    for (UINT32 i = 0; i < run->glyphCount; i++) {
        FLOAT advance = run->glyphAdvances ? run->glyphAdvances[i] : 0;
        if (rtl) pen -= advance;
        FLOAT gx = ox + pen + (run->glyphOffsets ? run->glyphOffsets[i].advanceOffset * (rtl ? -1.f : 1.f) : 0);
        FLOAT gy = oy - (run->glyphOffsets ? run->glyphOffsets[i].ascenderOffset : 0);
        /* device position of the glyph origin, split into whole pixels and a 26.6 remainder */
        double dx = (gx * m.m11 + gy * m.m21) * ppd + m.dx, dy = (gx * m.m12 + gy * m.m22) * ppd + m.dy;
        double ix = floor(dx), iy = floor(dy);
        FT_Vector delta = { (FT_Pos)lround((dx - ix) * 64), (FT_Pos)lround(-(dy - iy) * 64) };
        FT_Set_Transform(f, &fm, &delta);
        int flags = FT_LOAD_NO_BITMAP | FT_LOAD_NO_HINTING | (a->aliased ? FT_LOAD_TARGET_MONO : FT_LOAD_TARGET_NORMAL);
        if (!FT_Load_Glyph(f, run->glyphIndices[i], flags)) {
            if (ff->sims & 1 && f->glyph->format == FT_GLYPH_FORMAT_OUTLINE) FT_Outline_Embolden(&f->glyph->outline, (FT_Pos)(px * 64 / 24));
            if (!FT_Render_Glyph(f->glyph, a->aliased ? FT_RENDER_MODE_MONO : FT_RENDER_MODE_NORMAL)) {
                FT_Bitmap &bm = f->glyph->bitmap;
                GlyphBitmap g;
                g.x = (int)ix + f->glyph->bitmap_left; g.y = (int)iy - f->glyph->bitmap_top; g.w = (int)bm.width; g.h = (int)bm.rows;
                g.a.resize((size_t)g.w * g.h);
                for (int y = 0; y < g.h; y++)
                    for (int x = 0; x < g.w; x++) {
                        const uint8_t *row = bm.buffer + (ptrdiff_t)y * bm.pitch;
                        g.a[(size_t)y * g.w + x] = bm.pixel_mode == FT_PIXEL_MODE_MONO ? ((row[x >> 3] >> (7 - (x & 7))) & 1) * 255 : row[x];
                    }
                if (g.w && g.h) {
                    RECT_ r = { g.x, g.y, g.x + g.w, g.y + g.h };
                    if (first) { a->bounds = r; first = false; }
                    else { a->bounds.left = std::min(a->bounds.left, r.left); a->bounds.top = std::min(a->bounds.top, r.top); a->bounds.right = std::max(a->bounds.right, r.right); a->bounds.bottom = std::max(a->bounds.bottom, r.bottom); }
                    a->glyphs.push_back(std::move(g));
                }
            }
        }
        if (!rtl) pen += advance;
    }
    FT_Set_Transform(f, NULL, NULL);
    *out = a;
    return S_OK;
}

/* ---- GDI interop ---- */
struct GdiInterop final : tt::Com<GdiInterop, IDWriteGdiInterop> {
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDWriteGdiInterop }); }
    HRESULT WINAPI CreateFontFromLOGFONT(const LOGFONTW_ *lf, IDWriteFont **font) override
    {
        if (!lf || !font) return E_INVALIDARG;
        *font = NULL;
        CollectionData *d = system_collection();
        int fam = d->find_family(W(lf->lfFaceName));
        if (fam < 0) return DWRITE_E_NOFONT;
        IDWriteFontFamily *f = NULL;
        system_coll->GetFontFamily((UINT32)fam, &f);
        HRESULT hr = f->GetFirstMatchingFont(lf->lfWeight ? (int)lf->lfWeight : 400, 5, lf->lfItalic ? 2 : 0, font);
        f->Release();
        return hr;
    }
    HRESULT WINAPI ConvertFontToLOGFONT(IDWriteFont *font, LOGFONTW_ *lf, BOOL *system) override
    {
        if (!font || !lf || !system) return E_INVALIDARG;
        memset(lf, 0, sizeof *lf);
        Font *f = static_cast<Font *>(font);
        lf->lfWeight = f->GetWeight(); lf->lfItalic = f->GetStyle() != 0; lf->lfCharSet = 1 /* DEFAULT_CHARSET */;
        lf->lfOutPrecision = 4 /* OUT_OUTLINE_PRECIS */; lf->lfQuality = 0;
        ws n = f->e().family; size_t k = n.size() < 31 ? n.size() : 31;
        memcpy(lf->lfFaceName, n.data(), k * 2); lf->lfFaceName[k] = 0;
        *system = f->data == system_collection();
        return S_OK;
    }
    HRESULT WINAPI ConvertFontFaceToLOGFONT(IDWriteFontFace *face, LOGFONTW_ *lf) override
    {
        if (!face || !lf) return E_INVALIDARG;
        IDWriteFont *font = NULL;
        HRESULT hr = system_coll->GetFontFromFontFace(face, &font);
        if (hr) return hr;
        BOOL sys; hr = ConvertFontToLOGFONT(font, lf, &sys);
        font->Release();
        return hr;
    }
    HRESULT WINAPI CreateFontFaceFromHdc(HDC dc, IDWriteFontFace **face) override { (void)dc; if (face) *face = NULL; return E_NOTIMPL; }
    HRESULT WINAPI CreateBitmapRenderTarget(HDC dc, UINT32 w, UINT32 h, void **t) override { (void)dc; (void)w; (void)h; if (t) *t = NULL; return E_NOTIMPL; }
};

/* ---- factory ---- */
struct Factory final : tt::Com<Factory, IDWriteFactory_> {
    std::vector<tt::IUnknown *> loaders;   /* registered file and collection loaders */
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDWriteFactory }); }
    HRESULT WINAPI GetSystemFontCollection(IDWriteFontCollection **c, BOOL check) override
    {
        (void)check;
        if (!c) return E_INVALIDARG;
        system_collection();
        *c = system_coll; system_coll->AddRef();
        return S_OK;
    }
    HRESULT WINAPI CreateCustomFontCollection(IDWriteFontCollectionLoader *l, const void *key, UINT32 size, IDWriteFontCollection **out) override
    {
        if (!l || !out) return E_INVALIDARG;
        *out = NULL;
        IDWriteFontFileEnumerator *en = NULL;
        HRESULT hr = l->CreateEnumeratorFromKey(this, key, size, &en);
        if (hr || !en) return hr ? hr : E_FAIL;
        auto *data = new CollectionData();
        BOOL more = FALSE;
        while (!en->MoveNext(&more) && more) {
            IDWriteFontFile *file = NULL;
            if (en->GetCurrentFontFile(&file) || !file) continue;
            FontFile *ff = static_cast<FontFile *>(file);
            BOOL ok; int ft, fct; UINT32 faces = 0;
            ff->Analyze(&ok, &ft, &fct, &faces);
            for (UINT32 i = 0; ok && i < faces; i++) {
                auto d = ff->face((int)i);
                if (!d) continue;
                FontEntry e;
                e.path = ff->unix_path; file->AddRef(); e.file = tt::ComPtr<IDWriteFontFile>(file); e.index = (int)i;
                tt::ScopedLock fl(d->lock);
                e.family = W(d->face->family_name ? d->face->family_name : "Unknown");
                e.face_name = W(d->face->style_name ? d->face->style_name : "Regular");
                TT_OS2 *os2 = (TT_OS2 *)FT_Get_Sfnt_Table(d->face, FT_SFNT_OS2);
                e.weight = os2 && os2->usWeightClass ? os2->usWeightClass : (d->face->style_flags & FT_STYLE_FLAG_BOLD ? 700 : 400);
                e.stretch = os2 && os2->usWidthClass >= 1 && os2->usWidthClass <= 9 ? os2->usWidthClass : 5;
                e.style = d->face->style_flags & FT_STYLE_FLAG_ITALIC ? 2 : 0;
                const char *ps = FT_Get_Postscript_Name(d->face);
                e.postscript = W(ps ? ps : "");
                data->fonts.push_back(std::move(e));
            }
            file->Release();
        }
        en->Release();
        data->group();
        auto *c = new Collection();
        c->data = data; c->owned = true;
        *out = c;
        return S_OK;
    }
    HRESULT reg(tt::IUnknown *l)
    {
        if (!l) return E_INVALIDARG;
        tt::ScopedLock g(lock);
        for (auto *x : loaders) if (x == l) return DWRITE_E_ALREADYREGISTERED;
        l->AddRef(); loaders.push_back(l);
        return S_OK;
    }
    HRESULT unreg(tt::IUnknown *l)
    {
        tt::ScopedLock g(lock);
        for (size_t i = 0; i < loaders.size(); i++) if (loaders[i] == l) { loaders[i]->Release(); loaders.erase(loaders.begin() + (long)i); return S_OK; }
        return E_INVALIDARG;
    }
    HRESULT WINAPI RegisterFontCollectionLoader(IDWriteFontCollectionLoader *l) override { return reg(l); }
    HRESULT WINAPI UnregisterFontCollectionLoader(IDWriteFontCollectionLoader *l) override { return unreg(l); }
    HRESULT WINAPI CreateFontFileReference(const WCHAR *path, const FILETIME *t, IDWriteFontFile **f) override
    {
        (void)t;
        if (!path || !f) return E_INVALIDARG;
        char *u = tt_w2u(path, -1), *x = tt_win_to_unix(u); free(u);
        std::string up = x ? x : ""; free(x);
        *f = up.empty() ? NULL : local_file(up);
        return *f ? S_OK : DWRITE_E_FILENOTFOUND;
    }
    HRESULT WINAPI CreateCustomFontFileReference(const void *key, UINT32 size, IDWriteFontFileLoader *l, IDWriteFontFile **f) override
    {
        if (!l || !f || (size && !key)) return E_INVALIDARG;
        if (l == (IDWriteFontFileLoader *)&local_loader) {   /* the local loader's own keys */
            std::string up = key_to_unix(key, size);
            *f = up.empty() ? NULL : local_file(up);
            return *f ? S_OK : DWRITE_E_FILENOTFOUND;
        }
        auto *file = new FontFile();
        file->key.assign((const uint8_t *)key, (const uint8_t *)key + size);
        l->AddRef(); file->loader = tt::ComPtr<IDWriteFontFileLoader>(l);
        *f = file;
        return S_OK;
    }
    HRESULT WINAPI CreateFontFace(int type, UINT32 n, IDWriteFontFile *const *files, UINT32 index, int sims, IDWriteFontFace **face) override
    {
        (void)type;
        if (!face || !n || !files || !files[0]) return E_INVALIDARG;
        FontFile *ff = static_cast<FontFile *>(files[0]);
        return make_face(ff, ff->unix_path, index, sims, face);
    }
    HRESULT WINAPI CreateRenderingParams(IDWriteRenderingParams **p) override { if (!p) return E_INVALIDARG; *p = new RenderingParams(); return S_OK; }
    HRESULT WINAPI CreateMonitorRenderingParams(void *monitor, IDWriteRenderingParams **p) override { (void)monitor; return CreateRenderingParams(p); }
    HRESULT WINAPI CreateCustomRenderingParams(FLOAT gamma, FLOAT contrast, FLOAT cleartype, int geometry, int mode, IDWriteRenderingParams **p) override
    {
        if (!p || gamma <= 0 || gamma > 256 || contrast < 0 || cleartype < 0 || cleartype > 1) return E_INVALIDARG;
        auto *r = new RenderingParams();
        r->gamma = gamma; r->contrast = contrast; r->cleartype = cleartype; r->geometry = geometry; r->mode = mode;
        *p = r;
        return S_OK;
    }
    HRESULT WINAPI RegisterFontFileLoader(IDWriteFontFileLoader *l) override { return l == (IDWriteFontFileLoader *)&local_loader ? DWRITE_E_ALREADYREGISTERED : reg(l); }
    HRESULT WINAPI UnregisterFontFileLoader(IDWriteFontFileLoader *l) override { return unreg(l); }
    HRESULT WINAPI CreateTextFormat(const WCHAR *, IDWriteFontCollection *, int, int, int, FLOAT, const WCHAR *, void **f) override { if (f) *f = NULL; return E_NOTIMPL; }
    HRESULT WINAPI CreateTypography(void **t) override { if (t) *t = NULL; return E_NOTIMPL; }
    HRESULT WINAPI GetGdiInterop(IDWriteGdiInterop **g) override { if (!g) return E_INVALIDARG; system_collection(); *g = new GdiInterop(); return S_OK; }
    HRESULT WINAPI CreateTextLayout(const WCHAR *, UINT32, void *, FLOAT, FLOAT, void **l) override { if (l) *l = NULL; return E_NOTIMPL; }
    HRESULT WINAPI CreateGdiCompatibleTextLayout(const WCHAR *, UINT32, void *, FLOAT, FLOAT, FLOAT, const DWRITE_MATRIX_ *, BOOL, void **l) override { if (l) *l = NULL; return E_NOTIMPL; }
    HRESULT WINAPI CreateEllipsisTrimmingSign(void *, void **s) override { if (s) *s = NULL; return E_NOTIMPL; }
    HRESULT WINAPI CreateTextAnalyzer(void **a) override { if (a) *a = NULL; return E_NOTIMPL; }
    HRESULT WINAPI CreateNumberSubstitution(int, const WCHAR *, BOOL, void **s) override { if (s) *s = NULL; return E_NOTIMPL; }
    HRESULT WINAPI CreateGlyphRunAnalysis(const DWRITE_GLYPH_RUN_ *run, FLOAT ppd, const DWRITE_MATRIX_ *t, int mode, int measuring, FLOAT x, FLOAT y, IDWriteGlyphRunAnalysis **a) override
    {
        (void)measuring;
        if (!a) return E_INVALIDARG;
        return build_analysis(run, ppd, t, mode, x, y, a);
    }
};
} // namespace

/* DWRITE_FACTORY_TYPE_SHARED (0) / ISOLATED (1); one system collection either way */
static WINAPI HRESULT tt_DWriteCreateFactory(int type, const GUID *iid, void **out)
{
    if (!out) return E_INVALIDARG;
    *out = NULL;
    if ((type != 0 && type != 1) || !iid) return E_INVALIDARG;
    if (!system_coll) {
        static pthread_mutex_t l = PTHREAD_MUTEX_INITIALIZER;
        tt::ScopedLock g(l);
        if (!system_coll) { auto *c = new Collection(); c->data = system_collection(); system_coll = c; }
    }
    Factory *f = new Factory();
    HRESULT hr = f->QueryInterface(*iid, out);
    f->Release();
    return hr;
}

TT_EXPORTS("dwrite", dwrite, TT_X(DWriteCreateFactory))
