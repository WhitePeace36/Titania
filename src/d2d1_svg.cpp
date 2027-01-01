/* d2d1_svg.cpp: Direct2D SVG documents (d2d1svg.h): ID2D1SvgDocument, ID2D1SvgElement and the attribute objects
 * ID2D1SvgPaint, ID2D1SvgStrokeDashArray, ID2D1SvgPointCollection and ID2D1SvgPathData. XML is read with libxml2
 * (no network, no external entities, depth and node caps) and written back as UTF-8; DrawSvgDocument walks the tree
 * through the device context's own methods (geometries, brushes, layers), so command lists record it too.
 * Design: docs/arch/graphics.md, "Direct2D".
 *
 * Ownership: the document holds its root, an element its children and its attribute objects; elements and attributes
 * hold the shared DocLife (factory reference, weak document pointer), so an element the program keeps outlives its
 * document safely (GetDocument then gives NULL). Everything runs under the factory lock. */
#include "d2d1_internal.h"
#include "util/base64.h"
#include "util/box_vec.h"
#include "util/com_box.h"
#include "util/file_url.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/istream_read.h"
#include "util/peek_len.h"
#include "util/stack_room.h"
#include "util/str_conv.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include "util/url_pct.h"
#include "util/xml_esc.h"
#include <libxml/parser.h>
#include <libxml/tree.h>
#include <new>
#include <string>
#include <unordered_map>
#include <unordered_set>

namespace d2d {

/* ---- d2d1svg.h. MSVC puts overloaded virtual methods next to each other in reverse declaration order: the
 * element's SetAttributeValue/GetAttributeValue and the dash array's UpdateDashes/GetDashes are in vtable order here. */
struct D2D1_SVG_LENGTH { FLOAT value; UINT32 units; };
struct D2D1_SVG_PRESERVE_ASPECT_RATIO { BOOL defer; UINT32 align, meetOrSlice; };
struct D2D1_SVG_VIEWBOX { FLOAT x, y, width, height; };
static_assert(sizeof(D2D1_SVG_LENGTH) == 8 && sizeof(D2D1_SVG_PRESERVE_ASPECT_RATIO) == 12 && sizeof(D2D1_SVG_VIEWBOX) == 16);
enum : UINT32 { PAINT_NONE, PAINT_COLOR, PAINT_CURRENT, PAINT_URI, PAINT_URI_NONE, PAINT_URI_COLOR, PAINT_URI_CURRENT };
enum : UINT32 { POD_FLOAT = 0, POD_LENGTH = 13, STR_SVG = 0, STR_ID = 1 };

TT_GUID(IID_ID2D1SvgAttribute, 0xc9cdb0dd, 0xf8c9, 0x4e70, 0xb7, 0xc2, 0x30, 0x1c, 0x80, 0x29, 0x2c, 0x5e);
TT_GUID(IID_ID2D1SvgPaint, 0xd59bab0a, 0x68a2, 0x455b, 0xa5, 0xdc, 0x9e, 0xb2, 0x85, 0x4e, 0x24, 0x90);
TT_GUID(IID_ID2D1SvgStrokeDashArray, 0xf1c0ca52, 0x92a3, 0x4f00, 0xb4, 0xce, 0xf3, 0x56, 0x91, 0xef, 0xd9, 0xd9);
TT_GUID(IID_ID2D1SvgPointCollection, 0x9dbe4c0d, 0x3572, 0x4dd9, 0x98, 0x25, 0x55, 0x30, 0x81, 0x3b, 0xb7, 0x12);
TT_GUID(IID_ID2D1SvgPathData, 0xc095e4f4, 0xbb98, 0x43d6, 0x97, 0x45, 0x4d, 0x1b, 0x84, 0xec, 0x98, 0x88);
TT_GUID(IID_ID2D1SvgElement, 0xac7b67a6, 0x183e, 0x49c1, 0xa8, 0x23, 0x0e, 0xbe, 0x40, 0xb0, 0xdb, 0x29);
TT_GUID(IID_ID2D1SvgDocument, 0x86b88e4d, 0xafa4, 0x4d7b, 0x88, 0xe4, 0x68, 0xa5, 0x1c, 0x4a, 0x0a, 0xec);
/* Titania's own objects answer these with themselves (AddRef'd) */
/* SVG DOM objects are pinned via d2d::live_pin */

struct ID2D1SvgElement;
struct ID2D1SvgAttribute : ID2D1Resource {
    virtual void WINAPI GetElement(ID2D1SvgElement **e) = 0;
    virtual HRESULT WINAPI Clone(ID2D1SvgAttribute **out) = 0;
};
struct ID2D1SvgPaint : ID2D1SvgAttribute {
    virtual HRESULT WINAPI SetPaintType(UINT32 t) = 0;
    virtual UINT32 WINAPI GetPaintType() = 0;
    virtual HRESULT WINAPI SetColor(const D2D1_COLOR_F *c) = 0;
    virtual void WINAPI GetColor(D2D1_COLOR_F *c) = 0;
    virtual HRESULT WINAPI SetId(const WCHAR *id) = 0;
    virtual HRESULT WINAPI GetId(WCHAR *id, UINT32 n) = 0;
    virtual UINT32 WINAPI GetIdLength() = 0;
};
struct ID2D1SvgStrokeDashArray : ID2D1SvgAttribute {
    virtual HRESULT WINAPI RemoveDashesAtEnd(UINT32 n) = 0;
    virtual HRESULT WINAPI UpdateDashesL(const D2D1_SVG_LENGTH *d, UINT32 n, UINT32 start) = 0;
    virtual HRESULT WINAPI UpdateDashesF(const FLOAT *d, UINT32 n, UINT32 start) = 0;
    virtual HRESULT WINAPI GetDashesL(D2D1_SVG_LENGTH *d, UINT32 n, UINT32 start) = 0;
    virtual HRESULT WINAPI GetDashesF(FLOAT *d, UINT32 n, UINT32 start) = 0;
    virtual UINT32 WINAPI GetDashesCount() = 0;
};
struct ID2D1SvgPointCollection : ID2D1SvgAttribute {
    virtual HRESULT WINAPI RemovePointsAtEnd(UINT32 n) = 0;
    virtual HRESULT WINAPI UpdatePoints(const D2D1_POINT_2F *p, UINT32 n, UINT32 start) = 0;
    virtual HRESULT WINAPI GetPoints(D2D1_POINT_2F *p, UINT32 n, UINT32 start) = 0;
    virtual UINT32 WINAPI GetPointsCount() = 0;
};
struct ID2D1SvgPathData : ID2D1SvgAttribute {
    virtual HRESULT WINAPI RemoveSegmentDataAtEnd(UINT32 n) = 0;
    virtual HRESULT WINAPI UpdateSegmentData(const FLOAT *d, UINT32 n, UINT32 start) = 0;
    virtual HRESULT WINAPI GetSegmentData(FLOAT *d, UINT32 n, UINT32 start) = 0;
    virtual UINT32 WINAPI GetSegmentDataCount() = 0;
    virtual HRESULT WINAPI RemoveCommandsAtEnd(UINT32 n) = 0;
    virtual HRESULT WINAPI UpdateCommands(const UINT32 *c, UINT32 n, UINT32 start) = 0;
    virtual HRESULT WINAPI GetCommands(UINT32 *c, UINT32 n, UINT32 start) = 0;
    virtual UINT32 WINAPI GetCommandsCount() = 0;
    virtual HRESULT WINAPI CreatePathGeometry(UINT32 fill, ID2D1PathGeometry1 **out) = 0;
};
struct ID2D1SvgDocument;
struct ID2D1SvgElement : ID2D1Resource {
    virtual void WINAPI GetDocument(ID2D1SvgDocument **d) = 0;
    virtual HRESULT WINAPI GetTagName(WCHAR *s, UINT32 n) = 0;
    virtual UINT32 WINAPI GetTagNameLength() = 0;
    virtual BOOL WINAPI IsTextContent() = 0;
    virtual void WINAPI GetParent(ID2D1SvgElement **p) = 0;
    virtual BOOL WINAPI HasChildren() = 0;
    virtual void WINAPI GetFirstChild(ID2D1SvgElement **c) = 0;
    virtual void WINAPI GetLastChild(ID2D1SvgElement **c) = 0;
    virtual HRESULT WINAPI GetPreviousChild(ID2D1SvgElement *ref, ID2D1SvgElement **c) = 0;
    virtual HRESULT WINAPI GetNextChild(ID2D1SvgElement *ref, ID2D1SvgElement **c) = 0;
    virtual HRESULT WINAPI InsertChildBefore(ID2D1SvgElement *c, ID2D1SvgElement *ref) = 0;
    virtual HRESULT WINAPI AppendChild(ID2D1SvgElement *c) = 0;
    virtual HRESULT WINAPI ReplaceChild(ID2D1SvgElement *c, ID2D1SvgElement *old) = 0;
    virtual HRESULT WINAPI RemoveChild(ID2D1SvgElement *old) = 0;
    virtual HRESULT WINAPI CreateChild(const WCHAR *tag, ID2D1SvgElement **c) = 0;
    virtual BOOL WINAPI IsAttributeSpecified(const WCHAR *name, BOOL *inherited) = 0;
    virtual UINT32 WINAPI GetSpecifiedAttributeCount() = 0;
    virtual HRESULT WINAPI GetSpecifiedAttributeName(UINT32 i, WCHAR *s, UINT32 n, BOOL *inherited) = 0;
    virtual HRESULT WINAPI GetSpecifiedAttributeNameLength(UINT32 i, UINT32 *len, BOOL *inherited) = 0;
    virtual HRESULT WINAPI RemoveAttribute(const WCHAR *name) = 0;
    virtual HRESULT WINAPI SetTextValue(const WCHAR *s, UINT32 n) = 0;
    virtual HRESULT WINAPI GetTextValue(WCHAR *s, UINT32 n) = 0;
    virtual UINT32 WINAPI GetTextValueLength() = 0;
    virtual HRESULT WINAPI SetAttributeObj(const WCHAR *name, ID2D1SvgAttribute *a) = 0;
    virtual HRESULT WINAPI SetAttributePod(const WCHAR *name, UINT32 type, const void *v, UINT32 size) = 0;
    virtual HRESULT WINAPI SetAttributeStr(const WCHAR *name, UINT32 type, const WCHAR *v) = 0;
    virtual HRESULT WINAPI GetAttributeObj(const WCHAR *name, const GUID *iid, void **out) = 0;
    virtual HRESULT WINAPI GetAttributePod(const WCHAR *name, UINT32 type, void *v, UINT32 size) = 0;
    virtual HRESULT WINAPI GetAttributeStr(const WCHAR *name, UINT32 type, WCHAR *v, UINT32 n) = 0;
    virtual HRESULT WINAPI GetAttributeValueLength(const WCHAR *name, UINT32 type, UINT32 *len) = 0;
};
struct ID2D1SvgDocument : ID2D1Resource {
    virtual HRESULT WINAPI SetViewportSize(D2D1_SIZE_F s) = 0;
    virtual D2D1_SIZE_F *WINAPI GetViewportSize(D2D1_SIZE_F *ret) = 0;
    virtual HRESULT WINAPI SetRoot(ID2D1SvgElement *root) = 0;
    virtual void WINAPI GetRoot(ID2D1SvgElement **root) = 0;
    virtual HRESULT WINAPI FindElementById(const WCHAR *id, ID2D1SvgElement **e) = 0;
    virtual HRESULT WINAPI Serialize(tt::IUnknown *stream, ID2D1SvgElement *subtree) = 0;
    virtual HRESULT WINAPI Deserialize(tt::IUnknown *stream, ID2D1SvgElement **subtree) = 0;
    virtual HRESULT WINAPI CreatePaint(UINT32 type, const D2D1_COLOR_F *c, const WCHAR *id, ID2D1SvgPaint **out) = 0;
    virtual HRESULT WINAPI CreateStrokeDashArray(const D2D1_SVG_LENGTH *d, UINT32 n, ID2D1SvgStrokeDashArray **out) = 0;
    virtual HRESULT WINAPI CreatePointCollection(const D2D1_POINT_2F *p, UINT32 n, ID2D1SvgPointCollection **out) = 0;
    virtual HRESULT WINAPI CreatePathData(const FLOAT *d, UINT32 nd, const UINT32 *c, UINT32 nc, ID2D1SvgPathData **out) = 0;
};
/* called on the program's IStream */
struct SvgStream : tt::IUnknown {
    virtual HRESULT WINAPI Read(void *buf, ULONG n, ULONG *got) = 0;
    virtual HRESULT WINAPI Write(const void *buf, ULONG n, ULONG *put) = 0;
};

/* ---- strings ---- */
static bool from_w(const WCHAR *w, std::string &out)   /* false: NULL, unreadable or unterminated */
{
    out.clear();
    std::u16string snap;
    if (!tt_peek_guest_wstr(w, snap)) return false;
    return tt_u16_to_utf8(snap, out);
}
static UINT32 wlen(const std::string &s) { return s.empty() ? 0 : (UINT32)tt_utf8_to_utf16(s.data(), (int)s.size(), nullptr, 0); }
static HRESULT to_w(const std::string &s, WCHAR *buf, UINT32 n)
{
    UINT32 len = wlen(s);
    if (!buf) return E_INVALIDARG;
    if (n <= len) return D2DERR_INSUFFICIENT_BUFFER;
    WCHAR stack[256];
    std::vector<WCHAR> heap;
    WCHAR *tmp = stack;
    if (len >= 256u) {
        if (!tt::try_vec_grow(heap, (size_t)len + 1u)) return E_OUTOFMEMORY;
        heap.resize((size_t)len + 1u);
        tmp = heap.data();
    }
    if (len) tt_utf8_to_utf16(s.data(), (int)s.size(), tmp, (int)len);
    tmp[len] = 0;
    if (!tt_probe_poke_copy(buf, tmp, ((size_t)len + 1u) * sizeof(WCHAR))) return E_INVALIDARG;
    return S_OK;
}

/* ---- the SVG value syntax ---- */
struct Scan {
    const char *p, *e;
    explicit Scan(const std::string &s) : p(s.data()), e(s.data() + s.size()) {}
    void ws() { while (p < e && (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r')) p++; }
    void sep() { ws(); if (p < e && *p == ',') { p++; ws(); } }   /* comma-wsp */
    bool end() { ws(); return p >= e; }
    bool lit(const char *s)
    {
        size_t n = strlen(s);
        if ((size_t)(e - p) < n || memcmp(p, s, n)) return false;
        p += n;
        return true;
    }
    bool flag(float &v) { ws(); if (p < e && (*p == '0' || *p == '1')) { v = (float)(*p++ - '0'); return true; } return false; }
    bool num(float &v)   /* locale-free: [+-]digits[.digits][e[+-]digits] */
    {
        ws();
        const char *s = p;
        double sign = 1, m = 0;
        int digits = 0, ex = 0;
        if (s < e && (*s == '+' || *s == '-')) sign = *s++ == '-' ? -1 : 1;
        for (; s < e && *s >= '0' && *s <= '9'; s++, digits++) { if (m < 1e18) m = m * 10 + (*s - '0'); else ex++; }
        if (s < e && *s == '.')
            for (s++; s < e && *s >= '0' && *s <= '9'; s++, digits++) if (m < 1e18) { m = m * 10 + (*s - '0'); ex--; }
        if (!digits) return false;
        if (s < e && (*s == 'e' || *s == 'E')) {
            const char *t = s + 1;
            int es = 1, x = 0;
            if (t < e && (*t == '+' || *t == '-')) es = *t++ == '-' ? -1 : 1;
            if (t < e && *t >= '0' && *t <= '9') {
                for (; t < e && *t >= '0' && *t <= '9'; t++) if (x < 10000) x = x * 10 + (*t - '0');
                ex += es * x;
                s = t;
            }
        }
        float f = (float)(sign * m * pow(10.0, ex));
        if (!isfinite(f)) return false;
        v = f;
        p = s;
        return true;
    }
};
static void put_num(std::string &s, float v)   /* the shortest text that reads back as v */
{
    char b[32];
    for (int prec = 6; prec <= 9; prec++) { snprintf(b, sizeof b, "%.*g", prec, (double)v); if (strtof(b, nullptr) == v) break; }
    s += b;
}
static std::string trim(const std::string &s)
{
    size_t a = s.find_first_not_of(" \t\r\n"), b = s.find_last_not_of(" \t\r\n");
    return a == std::string::npos ? std::string() : s.substr(a, b - a + 1);
}
static bool ieq(const char *a, const char *b, size_t n)   /* ASCII case-insensitive, b NUL-terminated */
{
    for (size_t i = 0; i < n; i++) if ((a[i] | 0x20) != (b[i] | 0x20) || !b[i]) return false;
    return !b[n];
}

/* colours: #rgb, #rrggbb, rgb(r, g, b) (numbers or percentages), the SVG 1.1 keywords */
static const struct { const char *n; uint32_t rgb; } named_colors[] = {
    {"aliceblue",0xf0f8ff},{"antiquewhite",0xfaebd7},{"aqua",0x00ffff},{"aquamarine",0x7fffd4},{"azure",0xf0ffff},{"beige",0xf5f5dc},
    {"bisque",0xffe4c4},{"black",0x000000},{"blanchedalmond",0xffebcd},{"blue",0x0000ff},{"blueviolet",0x8a2be2},{"brown",0xa52a2a},
    {"burlywood",0xdeb887},{"cadetblue",0x5f9ea0},{"chartreuse",0x7fff00},{"chocolate",0xd2691e},{"coral",0xff7f50},
    {"cornflowerblue",0x6495ed},{"cornsilk",0xfff8dc},{"crimson",0xdc143c},{"cyan",0x00ffff},{"darkblue",0x00008b},{"darkcyan",0x008b8b},
    {"darkgoldenrod",0xb8860b},{"darkgray",0xa9a9a9},{"darkgreen",0x006400},{"darkgrey",0xa9a9a9},{"darkkhaki",0xbdb76b},
    {"darkmagenta",0x8b008b},{"darkolivegreen",0x556b2f},{"darkorange",0xff8c00},{"darkorchid",0x9932cc},{"darkred",0x8b0000},
    {"darksalmon",0xe9967a},{"darkseagreen",0x8fbc8f},{"darkslateblue",0x483d8b},{"darkslategray",0x2f4f4f},{"darkslategrey",0x2f4f4f},
    {"darkturquoise",0x00ced1},{"darkviolet",0x9400d3},{"deeppink",0xff1493},{"deepskyblue",0x00bfff},{"dimgray",0x696969},
    {"dimgrey",0x696969},{"dodgerblue",0x1e90ff},{"firebrick",0xb22222},{"floralwhite",0xfffaf0},{"forestgreen",0x228b22},
    {"fuchsia",0xff00ff},{"gainsboro",0xdcdcdc},{"ghostwhite",0xf8f8ff},{"gold",0xffd700},{"goldenrod",0xdaa520},{"gray",0x808080},
    {"grey",0x808080},{"green",0x008000},{"greenyellow",0xadff2f},{"honeydew",0xf0fff0},{"hotpink",0xff69b4},{"indianred",0xcd5c5c},
    {"indigo",0x4b0082},{"ivory",0xfffff0},{"khaki",0xf0e68c},{"lavender",0xe6e6fa},{"lavenderblush",0xfff0f5},{"lawngreen",0x7cfc00},
    {"lemonchiffon",0xfffacd},{"lightblue",0xadd8e6},{"lightcoral",0xf08080},{"lightcyan",0xe0ffff},{"lightgoldenrodyellow",0xfafad2},
    {"lightgray",0xd3d3d3},{"lightgreen",0x90ee90},{"lightgrey",0xd3d3d3},{"lightpink",0xffb6c1},{"lightsalmon",0xffa07a},
    {"lightseagreen",0x20b2aa},{"lightskyblue",0x87cefa},{"lightslategray",0x778899},{"lightslategrey",0x778899},
    {"lightsteelblue",0xb0c4de},{"lightyellow",0xffffe0},{"lime",0x00ff00},{"limegreen",0x32cd32},{"linen",0xfaf0e6},
    {"magenta",0xff00ff},{"maroon",0x800000},{"mediumaquamarine",0x66cdaa},{"mediumblue",0x0000cd},{"mediumorchid",0xba55d3},
    {"mediumpurple",0x9370db},{"mediumseagreen",0x3cb371},{"mediumslateblue",0x7b68ee},{"mediumspringgreen",0x00fa9a},
    {"mediumturquoise",0x48d1cc},{"mediumvioletred",0xc71585},{"midnightblue",0x191970},{"mintcream",0xf5fffa},{"mistyrose",0xffe4e1},
    {"moccasin",0xffe4b5},{"navajowhite",0xffdead},{"navy",0x000080},{"oldlace",0xfdf5e6},{"olive",0x808000},{"olivedrab",0x6b8e23},
    {"orange",0xffa500},{"orangered",0xff4500},{"orchid",0xda70d6},{"palegoldenrod",0xeee8aa},{"palegreen",0x98fb98},
    {"paleturquoise",0xafeeee},{"palevioletred",0xdb7093},{"papayawhip",0xffefd5},{"peachpuff",0xffdab9},{"peru",0xcd853f},
    {"pink",0xffc0cb},{"plum",0xdda0dd},{"powderblue",0xb0e0e6},{"purple",0x800080},{"red",0xff0000},{"rosybrown",0xbc8f8f},
    {"royalblue",0x4169e1},{"saddlebrown",0x8b4513},{"salmon",0xfa8072},{"sandybrown",0xf4a460},{"seagreen",0x2e8b57},
    {"seashell",0xfff5ee},{"sienna",0xa0522d},{"silver",0xc0c0c0},{"skyblue",0x87ceeb},{"slateblue",0x6a5acd},{"slategray",0x708090},
    {"slategrey",0x708090},{"snow",0xfffafa},{"springgreen",0x00ff7f},{"steelblue",0x4682b4},{"tan",0xd2b48c},{"teal",0x008080},
    {"thistle",0xd8bfd8},{"tomato",0xff6347},{"turquoise",0x40e0d0},{"violet",0xee82ee},{"wheat",0xf5deb3},{"white",0xffffff},
    {"whitesmoke",0xf5f5f5},{"yellow",0xffff00},{"yellowgreen",0x9acd32},
};
static D2D1_COLOR_F rgb_color(uint32_t v) { return { (v >> 16 & 255) / 255.f, (v >> 8 & 255) / 255.f, (v & 255) / 255.f, 1 }; }
static int hexv(char c) { return c >= '0' && c <= '9' ? c - '0' : (c | 0x20) >= 'a' && (c | 0x20) <= 'f' ? (c | 0x20) - 'a' + 10 : -1; }
static bool parse_color(Scan &sc, D2D1_COLOR_F &c)
{
    sc.ws();
    if (sc.p < sc.e && *sc.p == '#') {
        const char *h = ++sc.p;
        while (sc.p < sc.e && hexv(*sc.p) >= 0) sc.p++;
        size_t n = (size_t)(sc.p - h);
        uint32_t v = 0;
        if (n == 3) for (size_t i = 0; i < 3; i++) v = v << 8 | (uint32_t)hexv(h[i]) * 17;
        else if (n == 6) for (size_t i = 0; i < 6; i++) v = v << 4 | (uint32_t)hexv(h[i]);
        else return false;
        c = rgb_color(v);
        return true;
    }
    if (sc.lit("rgb(")) {
        float v[3];
        for (int i = 0; i < 3; i++) {
            if (i) sc.sep();
            if (!sc.num(v[i])) return false;
            bool pct = sc.p < sc.e && *sc.p == '%';
            if (pct) sc.p++;
            v[i] = fminf(fmaxf(pct ? v[i] / 100 : v[i] / 255, 0), 1);
        }
        sc.ws();
        if (!sc.lit(")")) return false;
        c = { v[0], v[1], v[2], 1 };
        return true;
    }
    const char *w = sc.p;
    while (sc.p < sc.e && ((*sc.p | 0x20) >= 'a' && (*sc.p | 0x20) <= 'z')) sc.p++;
    for (const auto &nc : named_colors)
        if (ieq(w, nc.n, (size_t)(sc.p - w))) { c = rgb_color(nc.rgb); return true; }
    sc.p = w;
    return false;
}
static void put_color(std::string &s, const D2D1_COLOR_F &c)
{
    char b[8];
    auto ch = [](float v) { return (unsigned)lrintf(fminf(fmaxf(v, 0), 1) * 255); };
    snprintf(b, sizeof b, "#%02x%02x%02x", ch(c.r), ch(c.g), ch(c.b));
    s += b;
}

/* transform lists: "A B" applies B first */
static bool parse_transform(Scan &sc, Mat &out)
{
    out = IDENTITY;
    static const char *const names[] = { "matrix", "translate", "scale", "rotate", "skewX", "skewY" };
    static const int min_args[] = { 6, 1, 1, 1, 1, 1 }, max_args[] = { 6, 2, 2, 3, 1, 1 };
    while (!sc.end()) {
        int k = -1;
        for (int i = 0; i < 6 && k < 0; i++) if (sc.lit(names[i])) k = i;
        if (k < 0) return false;
        sc.ws();
        if (!sc.lit("(")) return false;
        float a[6];
        int n = 0;
        for (sc.ws(); n < max_args[k] && sc.num(a[n]); n++) sc.sep();
        sc.ws();
        if (n < min_args[k] || (k == 3 && n == 2) || !sc.lit(")")) return false;
        Mat m = IDENTITY;
        float r = a[0] * (float)(M_PI / 180);
        switch (k) {
        case 0: m = { a[0], a[1], a[2], a[3], a[4], a[5] }; break;
        case 1: m._31 = a[0]; m._32 = n > 1 ? a[1] : 0; break;
        case 2: m._11 = a[0]; m._22 = n > 1 ? a[1] : a[0]; break;
        case 3:
            m = { cosf(r), sinf(r), -sinf(r), cosf(r), 0, 0 };
            if (n == 3) m = mul(mul(Mat{ 1, 0, 0, 1, -a[1], -a[2] }, m), Mat{ 1, 0, 0, 1, a[1], a[2] });
            break;
        case 4: m._21 = tanf(r); break;
        case 5: m._12 = tanf(r); break;
        }
        out = mul(m, out);
        sc.sep();
    }
    return true;
}
static const char *const align_names[] = { "none", "xMinYMin", "xMidYMin", "xMaxYMin", "xMinYMid", "xMidYMid", "xMaxYMid", "xMinYMax", "xMidYMax", "xMaxYMax" };
static bool parse_par(Scan &sc, D2D1_SVG_PRESERVE_ASPECT_RATIO &par)
{
    sc.ws();
    par = { sc.lit("defer"), 5, 0 };
    sc.ws();
    int a = -1;
    for (int i = 9; i >= 0 && a < 0; i--) if (sc.lit(align_names[i])) a = i;
    if (a < 0) return false;
    par.align = (UINT32)a;
    sc.ws();
    if (sc.lit("slice")) par.meetOrSlice = 1;
    else sc.lit("meet");
    return sc.end();
}

/* ---- attributes: one kind per name. The first 13 kinds are D2D1_SVG_ATTRIBUTE_POD_TYPE values (K_NUM also LENGTH). ---- */
enum Kind : uint8_t { K_NUM, K_COLOR, K_FILL, K_DISPLAY, K_OVERFLOW, K_CAP, K_JOIN, K_VIS, K_MATRIX, K_UNITS, K_SPREAD, K_PAR, K_VIEWBOX,
                      K_STR, K_ID, K_PAINT, K_DASH, K_POINTS, K_PATH, K_NONE };
static const struct { const char *n; Kind k; } attr_kinds[] = {
    {"id",K_ID},{"href",K_STR},{"xlink:href",K_STR},{"clip-path",K_STR},{"d",K_PATH},{"points",K_POINTS},{"fill",K_PAINT},
    {"stroke",K_PAINT},{"stroke-dasharray",K_DASH},{"transform",K_MATRIX},{"gradientTransform",K_MATRIX},{"viewBox",K_VIEWBOX},
    {"preserveAspectRatio",K_PAR},{"x",K_NUM},{"y",K_NUM},{"width",K_NUM},{"height",K_NUM},{"rx",K_NUM},{"ry",K_NUM},{"cx",K_NUM},
    {"cy",K_NUM},{"r",K_NUM},{"x1",K_NUM},{"y1",K_NUM},{"x2",K_NUM},{"y2",K_NUM},{"fx",K_NUM},{"fy",K_NUM},{"offset",K_NUM},
    {"opacity",K_NUM},{"fill-opacity",K_NUM},{"stroke-opacity",K_NUM},{"stop-opacity",K_NUM},{"stroke-width",K_NUM},
    {"stroke-miterlimit",K_NUM},{"stroke-dashoffset",K_NUM},{"color",K_COLOR},{"stop-color",K_COLOR},{"fill-rule",K_FILL},
    {"clip-rule",K_FILL},{"display",K_DISPLAY},{"overflow",K_OVERFLOW},{"stroke-linecap",K_CAP},{"stroke-linejoin",K_JOIN},
    {"visibility",K_VIS},{"gradientUnits",K_UNITS},{"clipPathUnits",K_UNITS},{"spreadMethod",K_SPREAD},
};
static Kind kind_of(const std::string &n)
{
    for (const auto &a : attr_kinds) if (n == a.n) return a.k;
    return K_NONE;
}
struct Kw { const char *w; UINT32 v; };
static const Kw kw_fill[] = {{"nonzero",1},{"evenodd",0}}, kw_display[] = {{"inline",0},{"none",1}},
    kw_overflow[] = {{"visible",0},{"hidden",1},{"auto",0},{"scroll",1}}, kw_cap[] = {{"butt",0},{"square",1},{"round",2}},
    kw_join[] = {{"miter",3},{"bevel",1},{"round",2}}, kw_vis[] = {{"visible",0},{"hidden",1},{"collapse",1}},
    kw_units[] = {{"userSpaceOnUse",0},{"objectBoundingBox",1}}, kw_spread[] = {{"pad",0},{"repeat",1},{"reflect",2}};
static const struct { const Kw *kw; size_t n; } kws[K_SPREAD + 1] = {
    {}, {}, {kw_fill,2}, {kw_display,2}, {kw_overflow,4}, {kw_cap,3}, {kw_join,3}, {kw_vis,3}, {}, {kw_units,2}, {kw_spread,3} };
static bool is_kw(Kind k) { return k <= K_SPREAD && kws[k].kw; }
static UINT32 pod_size(UINT32 t)
{
    static const uint8_t sz[] = { 4, sizeof(D2D1_COLOR_F), 4, 4, 4, 4, 4, 4, sizeof(Mat), 4, 4, 12, 16, 8 };
    return t < sizeof sz ? sz[t] : 0;
}
union Pod { float f; D2D1_COLOR_F c; UINT32 u; Mat m; D2D1_SVG_PRESERVE_ASPECT_RATIO par; D2D1_SVG_VIEWBOX vb; D2D1_SVG_LENGTH len; };

/* type: the POD type wanted (K_NUM: FLOAT refuses percentages) */
static bool pod_parse(Kind k, const std::string &s, UINT32 type, Pod &out)
{
    Scan sc(s);
    if (is_kw(k)) {
        std::string t = trim(s);
        for (size_t i = 0; i < kws[k].n; i++) if (t == kws[k].kw[i].w) { out.u = kws[k].kw[i].v; return true; }
        return false;
    }
    switch (k) {
    case K_NUM: {
        float v;
        if (!sc.num(v)) return false;
        bool pct = sc.lit("%");
        if (!pct) sc.lit("px");
        if (!sc.end() || (pct && type == POD_FLOAT)) return false;
        if (type == POD_FLOAT) out.f = v; else out.len = { v, pct ? 1u : 0u };
        return true;
    }
    case K_COLOR: return parse_color(sc, out.c) && sc.end();
    case K_MATRIX: return parse_transform(sc, out.m);
    case K_PAR: return parse_par(sc, out.par);
    case K_VIEWBOX: {
        D2D1_SVG_VIEWBOX &v = out.vb;
        if (!sc.num(v.x)) return false;
        sc.sep();
        if (!sc.num(v.y)) return false;
        sc.sep();
        if (!sc.num(v.width)) return false;
        sc.sep();
        return sc.num(v.height) && sc.end() && v.width >= 0 && v.height >= 0;
    }
    default: return false;
    }
}
/* false: not a valid value of that type */
static bool pod_format(Kind k, UINT32 type, const void *v, std::string &s)
{
    Pod p;
    memcpy(&p, v, pod_size(type));
    if (is_kw(k)) {
        for (size_t i = 0; i < kws[k].n; i++) if (kws[k].kw[i].v == p.u) { s = kws[k].kw[i].w; return true; }
        return false;
    }
    switch (k) {
    case K_NUM:
        if (type == POD_FLOAT) { if (!isfinite(p.f)) return false; put_num(s, p.f); return true; }
        if (!isfinite(p.len.value) || p.len.units > 1) return false;
        put_num(s, p.len.value);
        if (p.len.units) s += '%';
        return true;
    case K_COLOR: put_color(s, p.c); return true;
    case K_MATRIX:
        s = "matrix(";
        for (int i = 0; i < 6; i++) { if (!isfinite((&p.m._11)[i])) return false; if (i) s += ' '; put_num(s, (&p.m._11)[i]); }
        s += ')';
        return true;
    case K_PAR:
        if (p.par.align > 9 || p.par.meetOrSlice > 1) return false;
        s = p.par.defer ? "defer " : "";
        s += align_names[p.par.align];
        if (p.par.meetOrSlice) s += " slice";
        return true;
    case K_VIEWBOX: {
        const float *f = &p.vb.x;
        if (!(p.vb.width >= 0 && p.vb.height >= 0)) return false;
        for (int i = 0; i < 4; i++) { if (!isfinite(f[i])) return false; if (i) s += ' '; put_num(s, f[i]); }
        return true;
    }
    default: return false;
    }
}

/* the values of the attribute objects */
struct PaintVal {
    UINT32 type = PAINT_NONE;
    D2D1_COLOR_F color = { 0, 0, 0, 1 };
    std::string id;
    bool copy_from(const PaintVal &o) { *this = o; return true; }
};
struct PathVal {
    FallibleVec<float> d;
    FallibleVec<UINT32> c;
    bool copy_from(const PathVal &o) { return d.copy_from(o.d) && c.copy_from(o.c); }
};
static bool parse_paint(const std::string &s, PaintVal &v)
{
    Scan sc(s);
    sc.ws();
    v = PaintVal();
    if (sc.lit("url(")) {
        sc.ws();
        if (!sc.lit("#")) return false;
        const char *id = sc.p;
        while (sc.p < sc.e && *sc.p != ')' && *sc.p != ' ') sc.p++;
        v.id.assign(id, sc.p);
        sc.ws();
        if (v.id.empty() || !sc.lit(")")) return false;
        if (sc.end()) { v.type = PAINT_URI; return true; }
        if (sc.lit("none")) v.type = PAINT_URI_NONE;
        else if (sc.lit("currentColor")) v.type = PAINT_URI_CURRENT;
        else if (parse_color(sc, v.color)) v.type = PAINT_URI_COLOR;
        else return false;
        return sc.end();
    }
    if (sc.lit("none")) v.type = PAINT_NONE;
    else if (sc.lit("currentColor")) v.type = PAINT_CURRENT;
    else if (parse_color(sc, v.color)) v.type = PAINT_COLOR;
    else return false;
    return sc.end();
}
static std::string fmt_paint(const PaintVal &v)
{
    std::string s;
    if (v.type >= PAINT_URI) s = "url(#" + v.id + ")" + (v.type == PAINT_URI ? "" : " ");
    UINT32 t = v.type >= PAINT_URI ? v.type - PAINT_URI_NONE : v.type;   /* the fallback */
    if (v.type == PAINT_URI) return s;
    if (t == PAINT_NONE) s += "none";
    else if (t == PAINT_CURRENT) s += "currentColor";
    else put_color(s, v.color);
    return s;
}
static bool parse_dashes(const std::string &s, FallibleVec<D2D1_SVG_LENGTH> &v)
{
    Scan sc(s);
    v.clear();
    if (sc.lit("none")) return sc.end();
    while (!sc.end()) {
        float f;
        if (!sc.num(f) || f < 0) return false;
        bool pct = sc.lit("%");
        if (!pct) sc.lit("px");
        if (!v.push_back({ f, pct ? 1u : 0u })) return false;
        sc.sep();
    }
    return true;
}
static std::string fmt_dashes(const FallibleVec<D2D1_SVG_LENGTH> &v)
{
    std::string s;
    for (const auto &d : v) { if (!s.empty()) s += ' '; put_num(s, d.value); if (d.units) s += '%'; }
    return s.empty() ? "none" : s;
}
static bool parse_points(const std::string &s, FallibleVec<D2D1_POINT_2F> &v)   /* false: an error (v: the points before it) */
{
    Scan sc(s);
    v.clear();
    while (!sc.end()) {
        D2D1_POINT_2F p;
        if (!sc.num(p.x)) return false;
        sc.sep();
        if (!sc.num(p.y)) return false;
        if (!v.push_back(p)) return false;
        sc.sep();
    }
    return true;
}
static std::string fmt_points(const FallibleVec<D2D1_POINT_2F> &v)
{
    std::string s;
    for (const auto &p : v) { if (!s.empty()) s += ' '; put_num(s, p.x); s += ','; put_num(s, p.y); }
    return s;
}
/* D2D1_SVG_PATH_COMMAND: its letter and how many numbers it takes */
static const char cmd_letter[] = "ZMmLlCcQqAaHhVvSsTt";
static const uint8_t cmd_args[] = { 0, 2, 2, 2, 2, 6, 6, 4, 4, 7, 7, 1, 1, 1, 1, 4, 4, 2, 2 };
enum : UINT32 { CMD_MAX = 18 };
static bool parse_path(const std::string &s, PathVal &v)   /* false: an error (v: the segments before it, as SVG draws) */
{
    Scan sc(s);
    v = PathVal();
    int cur = -1;
    while (!sc.end()) {
        const char *l = strchr(cmd_letter, *sc.p == 'z' ? 'Z' : *sc.p);   /* z and Z are the same command */
        if (*sc.p && l) {
            sc.p++;
            cur = (int)(l - cmd_letter);
            if (!cur) { if (v.c.empty() || !v.c.push_back(0)) return false; cur = -1; sc.sep(); continue; }
        } else if (cur < 0) return false;
        if (v.c.empty() && cur != 1 && cur != 2) return false;   /* a path starts with a moveto */
        float a[7];
        for (int i = 0; i < cmd_args[cur]; i++) {
            if (i) sc.sep();
            if (!((cur == 9 || cur == 10) && (i == 3 || i == 4) ? sc.flag(a[i]) : sc.num(a[i]))) return false;
        }
        if (!v.c.push_back((UINT32)cur) || !v.d.append(a, cmd_args[cur])) return false;
        sc.sep();
        if (cur == 1 || cur == 2) cur += 2;   /* more pairs after a moveto are linetos */
    }
    return true;
}
static std::string fmt_path(const PathVal &v)
{
    std::string s;
    size_t i = 0;
    for (UINT32 c : v.c) {
        if (c > CMD_MAX) break;
        s += cmd_letter[c];
        for (int k = 0; k < cmd_args[c] && i < v.d.size(); k++) { if (k) s += ' '; put_num(s, v.d[i++]); }
    }
    return s;
}
/* path data -> a path geometry; stops at missing numbers, as SVG stops at an error */
static HRESULT build_path(Factory *f, const PathVal &v, UINT32 fill, ID2D1PathGeometry1 **out)
{
    ID2D1PathGeometry1 *g = nullptr;
    ID2D1GeometrySink *s = nullptr;
    HRESULT hr = create_path_geometry(f, &g);
    if (SUCCEEDED(hr)) hr = g->Open(&s);
    if (FAILED(hr)) { if (g) g->Release(); return hr; }
    s->SetFillMode(fill);
    D2D1_POINT_2F cur = { 0, 0 }, start = cur, ctl = cur;
    bool open = false;
    UINT32 prev = 0;
    size_t i = 0;
    auto pt = [](D2D1_POINT_2F b, const float *a) { return D2D1_POINT_2F{ b.x + a[0], b.y + a[1] }; };
    auto refl = [&](bool cond) { return cond ? D2D1_POINT_2F{ 2 * cur.x - ctl.x, 2 * cur.y - ctl.y } : cur; };
    for (UINT32 k : v.c) {
        if (k > CMD_MAX || i + cmd_args[k] > v.d.size()) break;
        const float *a = v.d.data() + i;
        i += cmd_args[k];
        D2D1_POINT_2F base = k && !(k & 1) ? cur : D2D1_POINT_2F{ 0, 0 };
        if (k == 0) { if (open) s->EndFigure(D2D1_FIGURE_END_CLOSED); open = false; cur = start; prev = k; continue; }
        if (k <= 2) {
            if (open) s->EndFigure(D2D1_FIGURE_END_OPEN);
            cur = start = pt(base, a);
            s->BeginFigure(cur, D2D1_FIGURE_BEGIN_FILLED);
            open = true;
            prev = k;
            continue;
        }
        if (!open) { s->BeginFigure(cur, D2D1_FIGURE_BEGIN_FILLED); start = cur; open = true; }   /* after a closepath */
        D2D1_POINT_2F p;
        switch (k) {
        case 3: case 4: p = pt(base, a); s->AddLine(p); break;
        case 11: case 12: p = { a[0] + base.x, cur.y }; s->AddLine(p); break;
        case 13: case 14: p = { cur.x, a[0] + base.y }; s->AddLine(p); break;
        case 5: case 6: case 15: case 16: {
            bool smooth = k >= 15;
            D2D1_BEZIER_SEGMENT b = { smooth ? refl(prev == 5 || prev == 6 || prev == 15 || prev == 16) : pt(base, a),
                                      pt(base, a + (smooth ? 0 : 2)), pt(base, a + (smooth ? 2 : 4)) };
            s->AddBezier(&b);
            ctl = b.point2;
            p = b.point3;
            break;
        }
        case 7: case 8: case 17: case 18: {
            bool smooth = k >= 17;
            D2D1_QUADRATIC_BEZIER_SEGMENT q = { smooth ? refl(prev == 7 || prev == 8 || prev == 17 || prev == 18) : pt(base, a),
                                                pt(base, a + (smooth ? 0 : 2)) };
            s->AddQuadraticBezier(&q);
            ctl = q.point1;
            p = q.point2;
            break;
        }
        default: {   /* arcs: radii 0 are a line; the sink scales radii that are too small */
            p = pt(base, a + 5);
            if (p.x == cur.x && p.y == cur.y) break;
            if (a[0] == 0 || a[1] == 0) { s->AddLine(p); break; }
            D2D1_ARC_SEGMENT arc = { p, { fabsf(a[0]), fabsf(a[1]) }, a[2], a[4] != 0 ? 1u : 0u, a[3] != 0 ? 1u : 0u };
            s->AddArc(&arc);
            break;
        }
        }
        cur = p;
        prev = k;
    }
    if (open) s->EndFigure(D2D1_FIGURE_END_OPEN);
    hr = s->Close();
    s->Release();
    if (FAILED(hr)) { g->Release(); return hr; }
    *out = g;
    return S_OK;
}

/* ---- objects ---- */
struct Doc;
struct DocLife { LONG refs; Doc *doc; Factory *f; };   /* doc: NULL once the document is gone */
static void life_ref(DocLife *l) { __atomic_add_fetch(&l->refs, 1, __ATOMIC_ACQ_REL); }
static void life_unref(DocLife *l) { if (!__atomic_sub_fetch(&l->refs, 1, __ATOMIC_ACQ_REL)) { factory_release(l->f); delete l; } }

struct Elem;
struct AttrBase {   /* what the element knows of an attribute object */
    DocLife *life;
    Kind kind;
    ID2D1SvgAttribute *self;
    Elem *elem = nullptr;   /* the element it is set on (weak: the element clears it) */
};
template <class D, class I> struct AttrT : Com<D, I>, AttrBase {
    AttrT(DocLife *l, Kind k) : AttrBase{ l, k, this } { life_ref(l); }
    void publish() { live_reg_obj(static_cast<ID2D1SvgAttribute *>(this), static_cast<AttrBase *>(this), static_cast<D *>(this), ObjKind::SvgAttr); }
    void unpublish() { live_unreg(static_cast<ID2D1SvgAttribute *>(this)); }
    ~AttrT() { unpublish(); life_unref(life); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = this->qi(iid, out, { &IID_ID2D1Resource_, &IID_ID2D1SvgAttribute, &D::iid });
        if (QiScope *qs = t_qi_top.get(); SUCCEEDED(hr) && out && *out && qs) {
            const GUID *piid = tt_refiid_ptr(iid);
            if (piid && *piid == IID_ID2D1SvgAttribute) { qs->token = *out; qs->net_refs = 1; }
        }
        return hr;
    }
    void WINAPI TT_NOSP GetFactory(ID2D1Factory **f) override
    {
        if (!f || !tt_mem_writable(f, sizeof *f)) return;
        ID2D1Factory *fac = factory_iface(life->f);
        factory_addref(life->f);
        if (!tt_probe_poke_copy(f, &fac, sizeof fac)) factory_release(life->f);
    }
    void WINAPI GetElement(ID2D1SvgElement **e) override;
    HRESULT WINAPI Clone(ID2D1SvgAttribute **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        D *c = nullptr;
        {
            FLock l(life->f);
            c = new (std::nothrow) D(life);
            if (!c) return E_OUTOFMEMORY;
            if (!c->val.copy_from(static_cast<D *>(this)->val)) { c->Release(); return E_OUTOFMEMORY; }
        }
        return d2d_publish_out(out, c);
    }
};
/* vectors of the attribute objects: start may be the end (appends) */
[[gnu::noinline]] static WINAPI TT_NOSP bool svg_peek_copy(void *dst, const void *src, size_t n) { return tt_peek_copy(dst, src, n); }
[[gnu::noinline]] static WINAPI TT_NOSP bool svg_poke_copy(void *dst, const void *src, size_t n) { return tt_poke_copy(dst, src, n); }

template <class T> static HRESULT vec_update(Factory *f, FallibleVec<T> &v, const T *src, UINT32 n, UINT32 start)
{
    if (n && !src) return E_INVALIDARG;
    size_t bytes = 0;
    if (n && !tt::checked_mul((size_t)n, sizeof(T), &bytes)) return E_INVALIDARG;
    FallibleVec<T> tmp;
    if (n) {
        if (!tmp.resize(n)) return E_OUTOFMEMORY;
        if (!svg_peek_copy(tmp.data(), src, bytes)) return E_INVALIDARG;
    }
    FLock l(f);
    if (start > v.size()) return E_INVALIDARG;
    size_t total = 0;
    if (!tt::checked_add((size_t)start, (size_t)n, &total)) return E_OUTOFMEMORY;
    if (total > v.size() && !v.resize(total)) return E_OUTOFMEMORY;
    if (n) memcpy(v.data() + start, tmp.data(), bytes);
    return S_OK;
}
template <class T> static HRESULT vec_get(Factory *f, const FallibleVec<T> &v, T *dst, UINT32 n, UINT32 start)
{
    if (n && !dst) return E_INVALIDARG;
    size_t bytes = 0;
    if (n && (!tt::checked_mul((size_t)n, sizeof(T), &bytes) || !tt_mem_writable(dst, bytes))) return E_INVALIDARG;
    FallibleVec<T> tmp;
    {
        FLock l(f);
        if (start > v.size() || n > v.size() - start) return E_INVALIDARG;
        if (n && !tmp.assign(v.data() + start, n)) return E_OUTOFMEMORY;
    }
    if (n && !svg_poke_copy(dst, tmp.data(), bytes)) return E_INVALIDARG;
    return S_OK;
}
template <class T> static HRESULT vec_remove(FallibleVec<T> &v, UINT32 n)
{
    if (n > v.size()) return E_INVALIDARG;
    v.shrink_to(v.size() - n);
    return S_OK;
}

struct Paint final : AttrT<Paint, ID2D1SvgPaint> {
    static constexpr const GUID &iid = IID_ID2D1SvgPaint;
    PaintVal val;
    explicit Paint(DocLife *l) : AttrT(l, K_PAINT) {}
    HRESULT WINAPI SetPaintType(UINT32 t) override { if (t > PAINT_URI_CURRENT) return E_INVALIDARG; FLock l(life->f); val.type = t; return S_OK; }
    UINT32 WINAPI GetPaintType() override { FLock l(life->f); return val.type; }
    HRESULT WINAPI TT_NOSP SetColor(const D2D1_COLOR_F *c) override
    {
        D2D1_COLOR_F tmp;
        if (!c || !svg_peek_copy(&tmp, c, sizeof tmp)) return E_INVALIDARG;
        FLock l(life->f);
        val.color = tmp;
        return S_OK;
    }
    void WINAPI TT_NOSP GetColor(D2D1_COLOR_F *c) override
    {
        if (!c) return;
        D2D1_COLOR_F tmp;
        { FLock l(life->f); tmp = val.color; }
        (void)svg_poke_copy(c, &tmp, sizeof tmp);
    }
    HRESULT WINAPI SetId(const WCHAR *id) override
    {
        std::string s;
        if (!from_w(id, s)) return E_INVALIDARG;
        FLock l(life->f);
        val.id = std::move(s);
        return S_OK;
    }
    HRESULT WINAPI GetId(WCHAR *id, UINT32 n) override
    {
        std::string copy;
        { FLock l(life->f); copy = val.id; }
        return to_w(copy, id, n);
    }
    UINT32 WINAPI GetIdLength() override { FLock l(life->f); return wlen(val.id); }
};
struct Dashes final : AttrT<Dashes, ID2D1SvgStrokeDashArray> {
    static constexpr const GUID &iid = IID_ID2D1SvgStrokeDashArray;
    FallibleVec<D2D1_SVG_LENGTH> val;
    explicit Dashes(DocLife *l) : AttrT(l, K_DASH) {}
    HRESULT WINAPI RemoveDashesAtEnd(UINT32 n) override { FLock l(life->f); return vec_remove(val, n); }
    HRESULT WINAPI UpdateDashesL(const D2D1_SVG_LENGTH *d, UINT32 n, UINT32 start) override
    {
        if (n && !d) return E_INVALIDARG;
        size_t bytes = 0;
        if (n && !tt::checked_mul((size_t)n, sizeof *d, &bytes)) return E_INVALIDARG;
        FallibleVec<D2D1_SVG_LENGTH> in;
        if (n) {
            if (!in.resize(n)) return E_OUTOFMEMORY;
            if (!svg_peek_copy(in.data(), d, bytes)) return E_INVALIDARG;
        }
        for (UINT32 i = 0; i < n; i++)
            if (!(in[i].value >= 0) || !isfinite(in[i].value) || in[i].units > 1) return E_INVALIDARG;
        FLock l(life->f);
        if (start > val.size()) return E_INVALIDARG;
        size_t total = 0;
        if (!tt::checked_add((size_t)start, (size_t)n, &total)) return E_OUTOFMEMORY;
        if (total > val.size() && !val.resize(total)) return E_OUTOFMEMORY;
        if (n) memcpy(val.data() + start, in.data(), bytes);
        return S_OK;
    }
    HRESULT WINAPI UpdateDashesF(const FLOAT *d, UINT32 n, UINT32 start) override
    {
        size_t bytes = 0;
        if (n && (!d || !tt::checked_mul((size_t)n, sizeof *d, &bytes))) return E_INVALIDARG;
        FallibleVec<FLOAT> f;
        FallibleVec<D2D1_SVG_LENGTH> t;
        if (n) {
            if (!f.resize(n) || !t.resize(n)) return E_OUTOFMEMORY;
            if (!svg_peek_copy(f.data(), d, bytes)) return E_INVALIDARG;
            for (UINT32 i = 0; i < n; i++) t[i] = { f[i], 0 };
        }
        return UpdateDashesL(t.data(), n, start);
    }
    HRESULT WINAPI GetDashesL(D2D1_SVG_LENGTH *d, UINT32 n, UINT32 start) override { return vec_get(life->f, val, d, n, start); }
    HRESULT WINAPI GetDashesF(FLOAT *d, UINT32 n, UINT32 start) override
    {
        if (n && !d) return E_INVALIDARG;
        size_t bytes = 0;
        if (n && (!tt::checked_mul((size_t)n, sizeof *d, &bytes) || !tt_mem_writable(d, bytes))) return E_INVALIDARG;
        FallibleVec<FLOAT> tmp;
        {
            FLock l(life->f);
            if (start > val.size() || n > val.size() - start) return E_INVALIDARG;
            if (n && !tmp.resize(n)) return E_OUTOFMEMORY;
            for (UINT32 i = 0; i < n; i++) tmp[i] = val[start + i].value;
        }
        if (n && !svg_poke_copy(d, tmp.data(), bytes)) return E_INVALIDARG;
        return S_OK;
    }
    UINT32 WINAPI GetDashesCount() override { FLock l(life->f); return (UINT32)val.size(); }
};
struct Points final : AttrT<Points, ID2D1SvgPointCollection> {
    static constexpr const GUID &iid = IID_ID2D1SvgPointCollection;
    FallibleVec<D2D1_POINT_2F> val;
    explicit Points(DocLife *l) : AttrT(l, K_POINTS) {}
    HRESULT WINAPI RemovePointsAtEnd(UINT32 n) override { FLock l(life->f); return vec_remove(val, n); }
    HRESULT WINAPI UpdatePoints(const D2D1_POINT_2F *p, UINT32 n, UINT32 start) override { return vec_update(life->f, val, p, n, start); }
    HRESULT WINAPI GetPoints(D2D1_POINT_2F *p, UINT32 n, UINT32 start) override { return vec_get(life->f, val, p, n, start); }
    UINT32 WINAPI GetPointsCount() override { FLock l(life->f); return (UINT32)val.size(); }
};
struct PathData final : AttrT<PathData, ID2D1SvgPathData> {
    static constexpr const GUID &iid = IID_ID2D1SvgPathData;
    PathVal val;
    explicit PathData(DocLife *l) : AttrT(l, K_PATH) {}
    HRESULT WINAPI RemoveSegmentDataAtEnd(UINT32 n) override { FLock l(life->f); return vec_remove(val.d, n); }
    HRESULT WINAPI UpdateSegmentData(const FLOAT *d, UINT32 n, UINT32 start) override { return vec_update(life->f, val.d, d, n, start); }
    HRESULT WINAPI GetSegmentData(FLOAT *d, UINT32 n, UINT32 start) override { return vec_get(life->f, val.d, d, n, start); }
    UINT32 WINAPI GetSegmentDataCount() override { FLock l(life->f); return (UINT32)val.d.size(); }
    HRESULT WINAPI RemoveCommandsAtEnd(UINT32 n) override { FLock l(life->f); return vec_remove(val.c, n); }
    HRESULT WINAPI UpdateCommands(const UINT32 *c, UINT32 n, UINT32 start) override
    {
        if (n && !c) return E_INVALIDARG;
        size_t bytes = 0;
        if (n && !tt::checked_mul((size_t)n, sizeof *c, &bytes)) return E_INVALIDARG;
        FallibleVec<UINT32> in;
        if (n) {
            if (!in.resize(n)) return E_OUTOFMEMORY;
            if (!svg_peek_copy(in.data(), c, bytes)) return E_INVALIDARG;
        }
        for (UINT32 i = 0; i < n; i++) if (in[i] > CMD_MAX) return E_INVALIDARG;
        FLock l(life->f);
        if (start > val.c.size()) return E_INVALIDARG;
        size_t total = 0;
        if (!tt::checked_add((size_t)start, (size_t)n, &total)) return E_OUTOFMEMORY;
        if (total > val.c.size() && !val.c.resize(total)) return E_OUTOFMEMORY;
        if (n) memcpy(val.c.data() + start, in.data(), bytes);
        return S_OK;
    }
    HRESULT WINAPI GetCommands(UINT32 *c, UINT32 n, UINT32 start) override { return vec_get(life->f, val.c, c, n, start); }
    UINT32 WINAPI GetCommandsCount() override { FLock l(life->f); return (UINT32)val.c.size(); }
    HRESULT WINAPI CreatePathGeometry(UINT32 fill, ID2D1PathGeometry1 **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        *out = nullptr;
        if (fill > D2D1_FILL_MODE_WINDING) return E_INVALIDARG;
        ID2D1PathGeometry1 *res = nullptr;
        HRESULT hr;
        {
            FLock l(life->f);
            hr = build_path(life->f, val, fill, &res);
        }
        if (SUCCEEDED(hr)) *out = res;
        return hr;
    }
};
static AttrBase *new_attr(DocLife *l, Kind k)   /* NULL: out of memory */
{
    switch (k) {
    case K_PAINT: return new (std::nothrow) Paint(l);
    case K_DASH: return new (std::nothrow) Dashes(l);
    case K_POINTS: return new (std::nothrow) Points(l);
    default: return new (std::nothrow) PathData(l);
    }
}
static void publish_attr(AttrBase *a)
{
    switch (a->kind) {
    case K_PAINT: static_cast<Paint *>(a)->publish(); break;
    case K_DASH: static_cast<Dashes *>(a)->publish(); break;
    case K_POINTS: static_cast<Points *>(a)->publish(); break;
    default: static_cast<PathData *>(a)->publish(); break;
    }
}
/* strict: the whole text must be valid (SetAttributeValue); parsing a file keeps what comes before an error */
static bool attr_parse(AttrBase *a, const std::string &s, bool strict)
{
    switch (a->kind) {
    case K_PAINT: { PaintVal v; if (!parse_paint(s, v)) return false; static_cast<Paint *>(a)->val = std::move(v); return true; }
    case K_DASH: { FallibleVec<D2D1_SVG_LENGTH> v; if (!parse_dashes(s, v)) return false; static_cast<Dashes *>(a)->val.swap(v); return true; }
    case K_POINTS: { FallibleVec<D2D1_POINT_2F> v; if (!parse_points(s, v) && strict) return false; static_cast<Points *>(a)->val.swap(v); return true; }
    default: { PathVal v; if (!parse_path(s, v) && (strict || v.c.empty())) return false; static_cast<PathData *>(a)->val = std::move(v); return true; }
    }
}
static std::string attr_format(const AttrBase *a)
{
    switch (a->kind) {
    case K_PAINT: return fmt_paint(static_cast<const Paint *>(a)->val);
    case K_DASH: return fmt_dashes(static_cast<const Dashes *>(a)->val);
    case K_POINTS: return fmt_points(static_cast<const Points *>(a)->val);
    default: return fmt_path(static_cast<const PathData *>(a)->val);
    }
}
struct AttrPin {
    AttrBase *p = nullptr;
    explicit AttrPin(AttrBase *x) : p(x) {}
    ~AttrPin() { if (p) p->self->Release(); }
    AttrPin(const AttrPin &) = delete;
    AttrPin &operator=(const AttrPin &) = delete;
};
static AttrBase *attr_of_ref(tt::IUnknown *u)   /* Titania's attribute object (AddRef'd), or NULL */
{
    return live_pin_or_qi<AttrBase>(u, IID_ID2D1SvgAttribute, ObjKind::SvgAttr).detach();
}

/* elements Direct2D knows; title and desc hold text */
static const char *const known_tags[] = { "svg", "g", "defs", "path", "rect", "circle", "ellipse", "line", "polyline", "polygon", "use",
                                          "linearGradient", "radialGradient", "stop", "clipPath", "symbol", "image", "title", "desc" };
static bool known_tag(const std::string &t) { for (const char *k : known_tags) if (t == k) return true; return false; }
static bool text_tag(const std::string &t) { return t == "title" || t == "desc"; }
/* attributes only some elements have (SVG 1.1; Win11 26100: "d" or "transform" on <svg> is E_INVALIDARG); id and the
 * presentation attributes go on every element */
static const struct { const char *attr, *tags; } attr_elems[] = {
    {"d"," path "},{"points"," polyline polygon "},{"offset"," stop "},{"clipPathUnits"," clipPath "},
    {"transform"," g defs use image path rect circle ellipse line polyline polygon clipPath "},
    {"x"," svg rect use image "},{"y"," svg rect use image "},{"width"," svg symbol rect use image "},{"height"," svg symbol rect use image "},
    {"rx"," rect ellipse "},{"ry"," rect ellipse "},{"cx"," circle ellipse radialGradient "},{"cy"," circle ellipse radialGradient "},
    {"r"," circle radialGradient "},{"fx"," radialGradient "},{"fy"," radialGradient "},
    {"x1"," line linearGradient "},{"y1"," line linearGradient "},{"x2"," line linearGradient "},{"y2"," line linearGradient "},
    {"gradientTransform"," linearGradient radialGradient "},{"gradientUnits"," linearGradient radialGradient "},
    {"spreadMethod"," linearGradient radialGradient "},{"viewBox"," svg symbol "},{"preserveAspectRatio"," svg symbol image "},
    {"href"," use image linearGradient radialGradient "},{"xlink:href"," use image linearGradient radialGradient "},
};
static bool attr_on(const std::string &tag, const std::string &name)
{
    for (const auto &a : attr_elems)
        if (name == a.attr) return strstr(a.tags, (" " + tag + " ").c_str()) != nullptr;
    return true;
}

struct Attr { std::string name, val; AttrBase *obj = nullptr; };   /* obj: the value of object kinds */
struct Elem final : tt::Com<Elem, ID2D1SvgElement> {
    DocLife *life;
    std::string tag, text;
    Elem *parent = nullptr;          /* weak */
    std::vector<Elem *> kids;        /* referenced */
    std::vector<Attr> attrs;         /* in the order they were specified */
    Elem(DocLife *l, std::string t) : life(l), tag(std::move(t)) { life_ref(l); }
    void publish() { live_reg_obj(static_cast<ID2D1SvgElement *>(this), this, this, ObjKind::SvgElem); }
    void unpublish() { live_unreg(static_cast<ID2D1SvgElement *>(this)); }
    ~Elem() { unpublish(); life_unref(life); }
    static void drop(Attr &a) { if (a.obj) { a.obj->elem = nullptr; a.obj->self->Release(); a.obj = nullptr; } }
    /* the last reference goes under the lock and the whole teardown happens in that same critical section, like
       Doc::Release: GetParent / GetElement never AddRef a dying element, and no kid or attribute ever looks free
       (adoptable) while this element still owns it; a kid's Release nests the (recursive) lock of the same factory */
    LONG refs = 1;
    bool try_addref()
    {
        LONG r = __atomic_load_n(&refs, __ATOMIC_ACQUIRE);
        while (r > 0) {
            if (__atomic_compare_exchange_n(&refs, &r, r + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return true;
        }
        return false;
    }
    [[gnu::noinline, gnu::cold]] ULONG WINAPI release_slow()
    {
        LONG r;
        Elem *dead = nullptr;
        {
            FLock l(life->f);
            r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL);
            if (!r) {
                /* Intrusive zero-allocation stack via parent (dead once refs == 0). */
                Elem *work = this;
                this->parent = nullptr;
                while (work) {
                    Elem *cur = work;
                    work = cur->parent;
                    cur->parent = dead;
                    dead = cur;
                    for (Attr &a : cur->attrs) cur->drop(a);
                    cur->attrs.clear();
                    for (Elem *k : cur->kids) {
                        k->parent = nullptr;
                        if (__atomic_sub_fetch(&k->refs, 1, __ATOMIC_ACQ_REL) == 0) {
                            k->parent = work;
                            work = k;
                        }
                    }
                    cur->kids.clear();
                }
            }
        }
        while (dead) {
            Elem *cur = dead;
            dead = cur->parent;
            cur->parent = nullptr;
            cur->unpublish();
            delete cur;
        }
        return (ULONG)r;
    }
    ULONG WINAPI TT_NOSP AddRef() override
    {
        if (__builtin_expect(t_qi_top.get() != nullptr, 0)) qi_note_addref(static_cast<void *>(static_cast<ID2D1SvgElement *>(this)));
        return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL);
    }
    ULONG WINAPI TT_NOSP Release() override
    {
        if (__builtin_expect(t_qi_top.get() != nullptr, 0)) qi_note_release(static_cast<void *>(static_cast<ID2D1SvgElement *>(this)));
        LONG c = __atomic_load_n(&refs, __ATOMIC_ACQUIRE);
        while (c > 1) {
            if (__atomic_compare_exchange_n(&refs, &c, c - 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return (ULONG)(c - 1);
        }
        return release_slow();
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = qi(iid, out, { &IID_ID2D1Resource_, &IID_ID2D1SvgElement });
        if (QiScope *qs = t_qi_top.get(); SUCCEEDED(hr) && out && *out && qs) {
            const GUID *piid = tt_refiid_ptr(iid);
            if (piid && *piid == IID_ID2D1SvgElement) { qs->token = *out; qs->net_refs = 1; }
        }
        return hr;
    }
    void WINAPI TT_NOSP GetFactory(ID2D1Factory **f) override
    {
        if (!f || !tt_mem_writable(f, sizeof *f)) return;
        ID2D1Factory *fac = factory_iface(life->f);
        factory_addref(life->f);
        if (!tt_probe_poke_copy(f, &fac, sizeof fac)) factory_release(life->f);
    }
    void WINAPI GetDocument(ID2D1SvgDocument **d) override;
    HRESULT WINAPI GetTagName(WCHAR *s, UINT32 n) override
    {
        std::string copy;
        { FLock l(life->f); copy = tag; }
        return to_w(copy, s, n);
    }
    UINT32 WINAPI GetTagNameLength() override { FLock l(life->f); return wlen(tag); }
    BOOL WINAPI IsTextContent() override { return text_tag(tag); }
    static void give(Elem *e, ID2D1SvgElement **out) { if (e) e->AddRef(); *out = e; }
    void WINAPI GetParent(ID2D1SvgElement **p) override
    {
        if (!p || !tt_mem_writable(p, sizeof *p)) return;
        Elem *res = nullptr;
        { FLock l(life->f); res = parent; if (res) res->AddRef(); }
        ID2D1SvgElement *out_p = res;
        if (!tt_probe_poke_copy(p, &out_p, sizeof out_p) && res) res->Release();
    }
    BOOL WINAPI HasChildren() override { FLock l(life->f); return !kids.empty(); }
    void WINAPI GetFirstChild(ID2D1SvgElement **c) override
    {
        if (!c || !tt_mem_writable(c, sizeof *c)) return;
        Elem *res = nullptr;
        { FLock l(life->f); res = kids.empty() ? nullptr : kids.front(); if (res) res->AddRef(); }
        ID2D1SvgElement *out_c = res;
        if (!tt_probe_poke_copy(c, &out_c, sizeof out_c) && res) res->Release();
    }
    void WINAPI GetLastChild(ID2D1SvgElement **c) override
    {
        if (!c || !tt_mem_writable(c, sizeof *c)) return;
        Elem *res = nullptr;
        { FLock l(life->f); res = kids.empty() ? nullptr : kids.back(); if (res) res->AddRef(); }
        ID2D1SvgElement *out_c = res;
        if (!tt_probe_poke_copy(c, &out_c, sizeof out_c) && res) res->Release();
    }
    size_t index_of(ID2D1SvgElement *e) const
    {
        for (size_t i = 0; i < kids.size(); i++) if (kids[i] == e) return i;
        return SIZE_MAX;
    }
    HRESULT sibling(ID2D1SvgElement *ref, ID2D1SvgElement **out, int dir)
    {
        ID2D1SvgElement *z = nullptr;
        if (!out || !tt_mem_writable(out, sizeof *out) || !tt_probe_poke_copy(out, &z, sizeof z)) return E_POINTER;
        Elem *res = nullptr;
        {
            FLock l(life->f);
            size_t i = index_of(ref);
            if (i == SIZE_MAX) return E_INVALIDARG;
            if (i + dir < kids.size()) { res = kids[i + dir]; if (res) res->AddRef(); }
        }
        return d2d_poke_published(out, res);
    }
    HRESULT WINAPI GetPreviousChild(ID2D1SvgElement *ref, ID2D1SvgElement **c) override { return sibling(ref, c, -1); }
    HRESULT WINAPI GetNextChild(ID2D1SvgElement *ref, ID2D1SvgElement **c) override { return sibling(ref, c, 1); }
    /* c may go under this element: same document, not the root, not this element or one above it, not too deep */
    HRESULT can_adopt(Elem *c);
    void unlink(Elem *c) { c->parent->kids.erase(c->parent->kids.begin() + (ptrdiff_t)c->parent->index_of(c)); c->parent = nullptr; c->Release(); }
    HRESULT WINAPI InsertChildBefore(ID2D1SvgElement *c, ID2D1SvgElement *ref) override;
    HRESULT WINAPI AppendChild(ID2D1SvgElement *c) override { return InsertChildBefore(c, nullptr); }
    HRESULT WINAPI ReplaceChild(ID2D1SvgElement *c, ID2D1SvgElement *old) override;
    HRESULT WINAPI RemoveChild(ID2D1SvgElement *old) override
    {
        FLock l(life->f);
        size_t i = index_of(old);
        if (i == SIZE_MAX) return E_INVALIDARG;
        unlink(kids[i]);
        return S_OK;
    }
    HRESULT WINAPI CreateChild(const WCHAR *tag_, ID2D1SvgElement **c) override;

    /* attributes */
    Attr *find(const std::string &n) { for (Attr &a : attrs) if (a.name == n) return &a; return nullptr; }
    const Attr *get(const char *n) const { for (const Attr &a : attrs) if (a.name == n) return &a; return nullptr; }
    Attr *slot(const std::string &n)
    {
        if (Attr *a = find(n)) return a;
        if (!tt::try_vec_grow(attrs, attrs.size() + 1u)) return nullptr;
        std::string nm;
        if (!tt::try_str_reserve(nm, n.size())) return nullptr;
        nm = n;
        attrs.push_back({ std::move(nm), {}, nullptr });
        return &attrs.back();
    }
    std::string value(const Attr &a) const { return a.obj ? attr_format(a.obj) : a.val; }
    HRESULT set_string(const std::string &name, const std::string &raw, bool strict)
    {
        Kind k = kind_of(name);
        if (k == K_NONE || !attr_on(tag, name)) return E_INVALIDARG;
        std::string v = trim(raw);
        Pod p;
        if (k >= K_PAINT && v != "inherit") {
            Attr *a = find(name);
            AttrBase *o = a && a->obj ? a->obj : nullptr;
            bool created = !o;
            if (!o && !(o = new_attr(life, k))) return E_OUTOFMEMORY;
            if (!attr_parse(o, v, strict)) { if (created) o->self->Release(); return E_INVALIDARG; }
            Attr *s = slot(name);
            if (!s) { if (created) o->self->Release(); return E_OUTOFMEMORY; }
            if (created) publish_attr(o);
            if (s->obj != o) { s->obj = o; o->elem = this; }
            s->val.clear();
            return S_OK;
        }
        if (k < K_STR && v != "inherit" && !pod_parse(k, v, POD_LENGTH, p)) return E_INVALIDARG;
        Attr *s = slot(name);
        if (!s) return E_OUTOFMEMORY;
        drop(*s);
        s->val = std::move(v);
        return S_OK;
    }
    BOOL WINAPI IsAttributeSpecified(const WCHAR *name, BOOL *inherited) override
    {
        std::string n;
        if (!from_w(name, n)) return FALSE;
        bool found = false, inh = false;
        {
            FLock l(life->f);
            const Attr *a = find(n);
            found = a != nullptr;
            inh = a && !a->obj && a->val == "inherit";
        }
        if (inherited) {
            BOOL v = inh ? TRUE : FALSE;
            (void)tt_probe_poke_copy(inherited, &v, sizeof v);
        }
        return found;
    }
    UINT32 WINAPI GetSpecifiedAttributeCount() override { FLock l(life->f); return (UINT32)attrs.size(); }
    HRESULT WINAPI GetSpecifiedAttributeName(UINT32 i, WCHAR *s, UINT32 n, BOOL *inherited) override
    {
        std::string nm;
        bool inh = false;
        {
            FLock l(life->f);
            if (i >= attrs.size()) return E_INVALIDARG;
            nm = attrs[i].name;
            inh = !attrs[i].obj && attrs[i].val == "inherit";
        }
        if (inherited) {
            BOOL v = inh ? TRUE : FALSE;
            (void)tt_probe_poke_copy(inherited, &v, sizeof v);
        }
        return to_w(nm, s, n);
    }
    HRESULT WINAPI GetSpecifiedAttributeNameLength(UINT32 i, UINT32 *len, BOOL *inherited) override
    {
        if (!len || !tt_mem_writable(len, sizeof *len)) return E_INVALIDARG;
        UINT32 lval = 0;
        bool inh = false;
        {
            FLock l(life->f);
            if (i >= attrs.size()) return E_INVALIDARG;
            inh = !attrs[i].obj && attrs[i].val == "inherit";
            lval = wlen(attrs[i].name);
        }
        if (inherited) {
            BOOL v = inh ? TRUE : FALSE;
            (void)tt_probe_poke_copy(inherited, &v, sizeof v);
        }
        return tt_probe_poke_copy(len, &lval, sizeof lval) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI RemoveAttribute(const WCHAR *name) override
    {
        std::string n;
        if (!from_w(name, n) || kind_of(n) == K_NONE) return E_INVALIDARG;
        FLock l(life->f);
        if (Attr *a = find(n)) { drop(*a); attrs.erase(attrs.begin() + (a - attrs.data())); }
        return S_OK;
    }
    HRESULT WINAPI SetTextValue(const WCHAR *s, UINT32 n) override
    {
        if (!text_tag(tag) || (n && !s) || n > (UINT32)INT_MAX) return E_INVALIDARG;
        std::u16string snap;
        bool oom = false;
        if (n && !tt_peek_guest_wstr_n(s, n, snap, &oom)) return oom ? E_OUTOFMEMORY : E_INVALIDARG;
        const WCHAR *ws = reinterpret_cast<const WCHAR *>(snap.data());
        int m = n ? tt_utf16_to_utf8(ws, (int)n, nullptr, 0) : 0;
        if (m < 0) return E_INVALIDARG;
        std::string t;
        if (m) {
            if (!tt::try_str_reset_resize(t, (size_t)m)) return E_OUTOFMEMORY;
            tt_utf16_to_utf8(ws, (int)n, t.data(), m);
        }
        FLock l(life->f);
        text.swap(t);
        return S_OK;
    }
    HRESULT WINAPI GetTextValue(WCHAR *s, UINT32 n) override
    {
        std::string copy;
        { FLock l(life->f); copy = text; }
        return to_w(copy, s, n);
    }
    UINT32 WINAPI GetTextValueLength() override { FLock l(life->f); return wlen(text); }
    HRESULT WINAPI SetAttributeObj(const WCHAR *name, ID2D1SvgAttribute *v) override
    {
        std::string n;
        if (!from_w(name, n)) return E_INVALIDARG;
        AttrPin pin(attr_of_ref(v));
        AttrBase *o = pin.p;
        if (!o || o->life != life || o->kind != kind_of(n) || !attr_on(tag, n)) return E_INVALIDARG;
        FLock l(life->f);
        if (const Attr *cur = find(n); cur && cur->obj == o) return S_OK;
        if (o->elem) return E_INVALIDARG;   /* set on an element already (Clone makes a free one) */
        Attr *a = slot(n);
        if (!a) return E_OUTOFMEMORY;
        drop(*a);
        o->self->AddRef();
        a->obj = o;
        a->val.clear();
        o->elem = this;
        return S_OK;
    }
    HRESULT WINAPI SetAttributePod(const WCHAR *name, UINT32 type, const void *v, UINT32 size) override
    {
        std::string n, s;
        if (!from_w(name, n)) return E_INVALIDARG;
        Kind k = kind_of(n);
        Pod p{};
        if (k > K_VIEWBOX || !(type == k || (k == K_NUM && type == POD_LENGTH)) || size != pod_size(type) || size > sizeof p || !v || !tt_probe_peek_copy(&p, v, size)) return E_INVALIDARG;
        if (!pod_format(k, type, &p, s)) return E_INVALIDARG;
        FLock l(life->f);
        return set_string(n, s, true);
    }
    HRESULT WINAPI SetAttributeStr(const WCHAR *name, UINT32 type, const WCHAR *v) override
    {
        std::string n, s;
        if (!from_w(name, n) || !from_w(v, s) || type > STR_ID) return E_INVALIDARG;
        Kind k = kind_of(n);
        if (type == STR_ID && k != K_ID) return E_INVALIDARG;
        FLock l(life->f);
        return set_string(n, s, true);
    }
    HRESULT WINAPI GetAttributeObj(const WCHAR *name, const GUID *iid, void **out) override
    {
        if (!out || !tt_poke_zero(out, sizeof *out)) return E_POINTER;
        std::string n;
        GUID g{};
        if (!from_w(name, n) || !iid || !tt_probe_peek_copy(&g, iid, sizeof g)) return E_INVALIDARG;
        ID2D1SvgAttribute *obj = nullptr;
        {
            FLock l(life->f);
            Attr *a = find(n);
            if (!a || !a->obj) return E_INVALIDARG;
            obj = a->obj->self;
            obj->AddRef();
        }
        HRESULT hr = obj->QueryInterface(g, out);
        obj->Release();
        return hr;
    }
    HRESULT WINAPI GetAttributePod(const WCHAR *name, UINT32 type, void *v, UINT32 size) override
    {
        std::string n;
        if (!from_w(name, n)) return E_INVALIDARG;
        Kind k = kind_of(n);
        if (k > K_VIEWBOX || !(type == k || (k == K_NUM && type == POD_LENGTH)) || size != pod_size(type) || !v || !tt_mem_writable(v, size)) return E_INVALIDARG;
        Pod p;
        {
            FLock l(life->f);
            const Attr *a = find(n);
            if (!a || !pod_parse(k, a->val, type, p)) return E_INVALIDARG;
        }
        return tt_probe_poke_copy(v, &p, size) ? S_OK : E_INVALIDARG;
    }
    HRESULT string_of_locked(const std::string &n, UINT32 type, std::string &out)
    {
        Kind k = kind_of(n);
        if (k == K_NONE || (type == STR_ID && k != K_ID)) return E_INVALIDARG;
        const Attr *a = find(n);
        if (!a) return E_INVALIDARG;
        out = value(*a);
        return S_OK;
    }
    HRESULT WINAPI GetAttributeStr(const WCHAR *name, UINT32 type, WCHAR *v, UINT32 n) override
    {
        std::string nm;
        if (!from_w(name, nm) || type > STR_ID) return E_INVALIDARG;
        std::string s;
        HRESULT hr;
        { FLock l(life->f); hr = string_of_locked(nm, type, s); }
        return FAILED(hr) ? hr : to_w(s, v, n);
    }
    HRESULT WINAPI GetAttributeValueLength(const WCHAR *name, UINT32 type, UINT32 *len) override
    {
        if (!len || !tt_mem_writable(len, sizeof *len)) return E_INVALIDARG;
        std::string nm;
        if (!from_w(name, nm) || type > STR_ID) {
            UINT32 zero = 0;
            (void)tt_probe_poke_copy(len, &zero, sizeof zero);
            return E_INVALIDARG;
        }
        std::string s;
        HRESULT hr;
        { FLock l(life->f); hr = string_of_locked(nm, type, s); }
        UINT32 out_len = SUCCEEDED(hr) ? wlen(s) : 0;   /* Win11: 0 on failure */
        if (!tt_probe_poke_copy(len, &out_len, sizeof out_len)) return E_INVALIDARG;
        return hr;
    }
};
template <class D, class I> void WINAPI AttrT<D, I>::GetElement(ID2D1SvgElement **e)
{
    if (!e || !tt_mem_writable(e, sizeof *e)) return;
    Elem *res = nullptr;
    { FLock l(life->f); res = elem; if (res) res->AddRef(); }
    ID2D1SvgElement *out_e = res;
    if (!tt_probe_poke_copy(e, &out_e, sizeof out_e) && res) res->Release();
}
struct ElemPin {
    Elem *p = nullptr;
    explicit ElemPin(Elem *x) : p(x) {}
    ~ElemPin() { if (p) p->Release(); }
    ElemPin(const ElemPin &) = delete;
    ElemPin &operator=(const ElemPin &) = delete;
};
static Elem *elem_of_ref(ID2D1SvgElement *u)   /* Titania's element (AddRef'd), or NULL */
{
    return live_pin_or_qi<Elem>(u, IID_ID2D1SvgElement, ObjKind::SvgElem).detach();
}

struct Doc final : ID2D1SvgDocument {
    LONG refs = 1;
    DocLife *life;
    Elem *root = nullptr;
    D2D1_SIZE_F vp;
    Doc(DocLife *l, D2D1_SIZE_F v) : life(l), vp(v) { l->doc = this; }
    void publish() { live_reg_obj(static_cast<ID2D1SvgDocument *>(this), this, this, ObjKind::SvgDoc); }
    void unpublish() { live_unreg(static_cast<ID2D1SvgDocument *>(this)); }
    ~Doc() { unpublish(); }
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
        GUID g{};
        if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
        if (g == IID_IUnknown || g == IID_ID2D1Resource_ || g == IID_ID2D1SvgDocument) {
            AddRef();
            return tt_com_qi_publish_ref(out, static_cast<ID2D1SvgDocument *>(this), static_cast<ID2D1SvgDocument *>(this));
        }
        return E_NOINTERFACE;
    }
    [[gnu::noinline, gnu::cold]] ULONG WINAPI release_slow()
    {
        LONG r;
        Elem *old = nullptr;
        {
            FLock l(life->f);
            r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL);
            if (!r) { life->doc = nullptr; old = root; root = nullptr; }
        }
        if (!r) { unpublish(); if (old) old->Release(); life_unref(life); delete this; }
        return (ULONG)r;
    }
    ULONG WINAPI TT_NOSP AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    /* under the lock, so an element never hands out a document that is going away */
    ULONG WINAPI TT_NOSP Release() override
    {
        LONG c = __atomic_load_n(&refs, __ATOMIC_ACQUIRE);
        while (c > 1) {
            if (__atomic_compare_exchange_n(&refs, &c, c - 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return (ULONG)(c - 1);
        }
        return release_slow();
    }
    void WINAPI TT_NOSP GetFactory(ID2D1Factory **f) override
    {
        if (!f) return;
        ID2D1Factory *fac = factory_iface(life->f);
        factory_addref(life->f);
        if (!tt_probe_poke_copy(f, &fac, sizeof fac)) factory_release(life->f);
    }
    HRESULT WINAPI SetViewportSize(D2D1_SIZE_F s) override
    {
        if (!(s.width >= 0 && s.height >= 0) || !isfinite(s.width) || !isfinite(s.height)) return E_INVALIDARG;
        FLock l(life->f);
        vp = s;
        return S_OK;
    }
    D2D1_SIZE_F *WINAPI TT_NOSP GetViewportSize(D2D1_SIZE_F *ret) override
    {
        D2D1_SIZE_F tmp;
        { FLock l(life->f); tmp = vp; }
        if (ret) (void)tt_probe_poke_copy(ret, &tmp, sizeof tmp);
        return ret;
    }
    HRESULT WINAPI SetRoot(ID2D1SvgElement *r) override
    {
        ElemPin ep(elem_of_ref(r));
        Elem *e = ep.p;
        Elem *old = nullptr;
        {
            FLock l(life->f);
            if (!e || e->life != life || e->parent || e->tag != "svg") return E_INVALIDARG;
            if (e == root) return S_OK;
            e->AddRef();
            old = root;
            root = e;
        }
        if (old) old->Release();
        return S_OK;
    }
    void WINAPI GetRoot(ID2D1SvgElement **r) override
    {
        if (!r || !tt_mem_writable(r, sizeof *r)) return;
        Elem *res = nullptr;
        { FLock l(life->f); res = root; if (res) res->AddRef(); }
        ID2D1SvgElement *out_r = res;
        if (!tt_probe_poke_copy(r, &out_r, sizeof out_r) && res) res->Release();
    }
    static Elem *find_id(Elem *e, const std::string &id, bool *oom)
    {
        *oom = false;
        if (!e) return nullptr;
        std::vector<Elem *> stack;
        if (!tt::try_vec_grow(stack, 1)) { *oom = true; return nullptr; }
        stack.push_back(e);
        while (!stack.empty()) {
            Elem *cur = stack.back();
            stack.pop_back();
            if (const Attr *a = cur->get("id"); a && a->val == id) return cur;
            if (!cur->kids.empty()) {
                size_t need = 0;
                if (!tt::checked_add(stack.size(), cur->kids.size(), &need) || !tt::try_vec_grow(stack, need)) {
                    *oom = true;
                    return nullptr;
                }
                for (size_t i = cur->kids.size(); i-- > 0;) stack.push_back(cur->kids[i]);
            }
        }
        return nullptr;
    }
    HRESULT WINAPI FindElementById(const WCHAR *id, ID2D1SvgElement **e) override
    {
        ID2D1SvgElement *z = nullptr;
        if (!e || !tt_mem_writable(e, sizeof *e) || !tt_probe_poke_copy(e, &z, sizeof z)) return E_POINTER;
        std::string s;
        if (!from_w(id, s)) return E_INVALIDARG;
        Elem *res = nullptr;
        bool oom = false;
        { FLock l(life->f); res = find_id(root, s, &oom); if (res) res->AddRef(); }
        if (oom) return E_OUTOFMEMORY;
        return d2d_poke_published(e, res);
    }
    HRESULT WINAPI Serialize(tt::IUnknown *stream, ID2D1SvgElement *subtree) override;
    HRESULT WINAPI Deserialize(tt::IUnknown *stream, ID2D1SvgElement **subtree) override;
    HRESULT WINAPI CreatePaint(UINT32 type, const D2D1_COLOR_F *c, const WCHAR *id, ID2D1SvgPaint **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out) || !tt_poke_zero(out, sizeof *out)) return E_POINTER;
        bool need_color = type == PAINT_COLOR || type == PAINT_URI_COLOR;
        D2D1_COLOR_F color = {};
        std::string s;
        /* the id is optional, also for the URI types (Win11: URI with a NULL id is S_OK) */
        if (type > PAINT_URI_CURRENT || (need_color && (!c || !tt_probe_peek_copy(&color, c, sizeof color))) || (id && !from_w(id, s)))
            return E_INVALIDARG;
        Paint *p = new (std::nothrow) Paint(life);
        if (!p) return E_OUTOFMEMORY;
        p->val.type = type;
        if (need_color) p->val.color = color;
        p->val.id = std::move(s);
        return d2d_publish_out(out, p);
    }
    HRESULT WINAPI CreateStrokeDashArray(const D2D1_SVG_LENGTH *d, UINT32 n, ID2D1SvgStrokeDashArray **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        *out = nullptr;
        Dashes *o = new (std::nothrow) Dashes(life);
        if (!o) return E_OUTOFMEMORY;
        HRESULT hr = o->UpdateDashesL(d, n, 0);
        if (FAILED(hr)) { o->Release(); return hr; }
        return d2d_publish_out(out, o);
    }
    HRESULT WINAPI CreatePointCollection(const D2D1_POINT_2F *p, UINT32 n, ID2D1SvgPointCollection **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        *out = nullptr;
        Points *o = new (std::nothrow) Points(life);
        if (!o) return E_OUTOFMEMORY;
        HRESULT hr = o->UpdatePoints(p, n, 0);
        if (FAILED(hr)) { o->Release(); return hr; }
        return d2d_publish_out(out, o);
    }
    HRESULT WINAPI CreatePathData(const FLOAT *d, UINT32 nd, const UINT32 *c, UINT32 nc, ID2D1SvgPathData **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        *out = nullptr;
        PathData *o = new (std::nothrow) PathData(life);
        if (!o) return E_OUTOFMEMORY;
        HRESULT hr = o->UpdateSegmentData(d, nd, 0);
        if (SUCCEEDED(hr)) hr = o->UpdateCommands(c, nc, 0);
        if (FAILED(hr)) { o->Release(); return hr; }
        return d2d_publish_out(out, o);
    }
};

void WINAPI TT_NOSP Elem::GetDocument(ID2D1SvgDocument **d)
{
    if (!d || !tt_mem_writable(d, sizeof *d)) return;
    ID2D1SvgDocument *res = nullptr;
    { FLock l(life->f); res = life->doc; if (res) res->AddRef(); }
    if (!tt_probe_poke_copy(d, &res, sizeof res) && res) res->Release();
}
HRESULT Elem::can_adopt(Elem *c)
{
    if (!c || c->life != life || (life->doc && life->doc->root == c)) return E_INVALIDARG;
    for (const Elem *a = this; a; a = a->parent) if (a == c) return E_INVALIDARG;
    return S_OK;
}
HRESULT WINAPI Elem::InsertChildBefore(ID2D1SvgElement *nc, ID2D1SvgElement *ref)
{
    ElemPin ep(elem_of_ref(nc));
    Elem *c = ep.p;
    FLock l(life->f);
    HRESULT hr = can_adopt(c);
    if (FAILED(hr)) return hr;
    if (ref && index_of(ref) == SIZE_MAX) return E_INVALIDARG;
    if (c == ref) return S_OK;
    if (c->parent != this && !tt::try_vec_grow(kids, kids.size() + 1u)) return E_OUTOFMEMORY;
    c->AddRef();
    if (c->parent) unlink(c);
    size_t i = ref ? index_of(ref) : kids.size();
    kids.insert(kids.begin() + (ptrdiff_t)i, c);
    c->parent = this;
    return S_OK;
}
HRESULT WINAPI Elem::ReplaceChild(ID2D1SvgElement *nc, ID2D1SvgElement *old)
{
    ElemPin ep(elem_of_ref(nc));
    Elem *c = ep.p;
    Elem *drop_o = nullptr;
    {
        FLock l(life->f);
        if (index_of(old) == SIZE_MAX) return E_INVALIDARG;
        if (c == old) return c ? S_OK : E_INVALIDARG;
        HRESULT hr = can_adopt(c);
        if (FAILED(hr)) return hr;
        c->AddRef();
        if (c->parent) unlink(c);
        size_t i = index_of(old);
        drop_o = kids[i];
        kids[i] = c;
        c->parent = this;
        drop_o->parent = nullptr;
    }
    if (drop_o) drop_o->Release();
    return S_OK;
}
HRESULT WINAPI Elem::CreateChild(const WCHAR *tag_, ID2D1SvgElement **c)
{
    if (!c || !tt_mem_writable(c, sizeof *c)) return E_POINTER;
    *c = nullptr;
    std::string t;
    if (!from_w(tag_, t) || !known_tag(t)) return E_INVALIDARG;
    Elem *e = nullptr;
    {
        FLock l(life->f);
        if (!tt::try_vec_grow(kids, kids.size() + 1u)) return E_OUTOFMEMORY;
        e = new (std::nothrow) Elem(life, std::move(t));
        if (!e) return E_OUTOFMEMORY;
        kids.push_back(e);
        e->parent = this;
        e->AddRef();
        e->publish();
    }
    ID2D1SvgElement *out_e = e;
    if (!tt_probe_poke_copy(c, &out_e, sizeof out_e)) {
        bool detached = false;
        {
            FLock l(life->f);
            if (e->parent == this) {
                auto it = std::find(kids.begin(), kids.end(), e);
                if (it != kids.end()) { kids.erase(it); e->parent = nullptr; detached = true; }
            }
        }
        if (detached) e->Release();
        e->Release();
        return E_POINTER;
    }
    return S_OK;
}

/* ---- XML ---- */
TT_GUID(IID_SvgSeqStream_, 0x0c733a30, 0x2a1c, 0x11ce, 0xad, 0xe5, 0x00, 0xaa, 0x00, 0x44, 0x77, 0x3d);
TT_GUID(IID_SvgIStream_, 0x0000000c, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
static SvgStream *qi_svg_stream(tt::IUnknown *u)
{
    if (!u || !tt_probe_com_iface(u, 3, true)) return nullptr;
    struct QiStage { GUID iid_seq, iid_stm; SvgStream *s; };
    auto *qs = static_cast<QiStage *>(tt_heap_alloc(sizeof(QiStage), true));
    if (!qs) return nullptr;
    tt::UnwindUndo qs_undo(qs, tt_heap_free);
    qs->iid_seq = IID_SvgSeqStream_;
    qs->iid_stm = IID_SvgIStream_;
    {
        tt::AppCall ac;
        if (FAILED(u->QueryInterface(qs->iid_seq, (void **)&qs->s)) || !qs->s) {
            qs->s = nullptr;
            if (FAILED(u->QueryInterface(qs->iid_stm, (void **)&qs->s))) qs->s = nullptr;
        }
    }
    SvgStream *s = qs->s;
    qs_undo.end();
    tt_heap_free(qs);
    if (!s) return nullptr;
    if (!tt_probe_com_iface(s, 5, true)) {
        tt::com_release_safe(s);
        return nullptr;
    }
    return s;
}
/* the program's stream, read without the lock into a fallible buffer */
static HRESULT read_stream(tt::IUnknown *u, tt::TryBuf &out)
{
    SvgStream *s = qi_svg_stream(u);
    if (!s) return E_INVALIDARG;
    tt::UnwindUndo s_undo(s, [](void *p) { tt::com_release_safe(static_cast<SvgStream *>(p)); });
    HRESULT hr = tt_istream_read_all(s, out);
    s_undo.end();
    tt::com_release_safe(s);
    return hr;
}
static const char SVG_NS[] = "http://www.w3.org/2000/svg", XLINK_NS[] = "http://www.w3.org/1999/xlink";
struct Builder { DocLife *life; bool over = false; };
static Elem *build_elem_node(Builder &b, xmlNode *x)
{
    if (x->ns && x->ns->href && strcmp((const char *)x->ns->href, SVG_NS)) return nullptr;   /* other vocabularies (editors' metadata) */
    std::string tag = (const char *)x->name;
    if (!known_tag(tag)) return nullptr;
    Elem *e = new (std::nothrow) Elem(b.life, std::move(tag));
    if (!e) { b.over = true; return nullptr; }
    for (xmlAttr *a = x->properties; a; a = a->next) {
        std::string name = (const char *)a->name;
        if (a->ns && a->ns->href && !strcmp((const char *)a->ns->href, XLINK_NS)) name = "xlink:" + name;
        else if (a->ns) continue;
        xmlChar *v = xmlNodeGetContent((xmlNode *)a);
        if (v) { e->set_string(name, (const char *)v, false); xmlFree(v); }   /* what Direct2D does not know or cannot read is left out */
    }
    return e;
}
static Elem *build(Builder &b, xmlNode *root_x)
{
    Elem *root = build_elem_node(b, root_x);
    if (!root) return nullptr;
    struct Frame { Elem *e; xmlNode *next_child; };
    std::vector<Frame> stack;
    if (!tt::try_vec_grow(stack, 1)) { root->Release(); b.over = true; return nullptr; }
    stack.push_back({ root, root_x->children });
    while (!stack.empty()) {
        Frame &fr = stack.back();
        if (b.over || !fr.next_child) {
            fr.e->publish();
            stack.pop_back();
            continue;
        }
        xmlNode *c = fr.next_child;
        fr.next_child = c->next;
        Elem *cur_e = fr.e;
        if (text_tag(cur_e->tag)) {
            if ((c->type == XML_TEXT_NODE || c->type == XML_CDATA_SECTION_NODE) && c->content)
                cur_e->text += (const char *)c->content;
            continue;
        }
        if (c->type != XML_ELEMENT_NODE) continue;
        if (Elem *k = build_elem_node(b, c)) {
            if (!tt::try_vec_grow(cur_e->kids, cur_e->kids.size() + 1) || !tt::try_vec_grow(stack, stack.size() + 1)) {
                k->Release();
                b.over = true;
                break;
            }
            k->parent = cur_e;
            cur_e->kids.push_back(k);
            stack.push_back({ k, c->children });
        }
    }
    if (b.over) {
        while (!stack.empty()) { stack.back().e->publish(); stack.pop_back(); }
        root->Release();
        return nullptr;
    }
    return root;
}
static HRESULT parse_xml(DocLife *life, const char *xml, size_t xml_len, Elem **out)
{
    *out = nullptr;
    if (xml_len > (size_t)INT_MAX) return E_OUTOFMEMORY;
    /* no XML_PARSE_NOENT / DTDLOAD: external entities and DTDs are never fetched; XML_PARSE_HUGE removes libxml2's 256-depth cap */
    xmlDocPtr d = xmlReadMemory(xml ? xml : "", (int)xml_len, nullptr, nullptr, XML_PARSE_NONET | XML_PARSE_NOERROR | XML_PARSE_NOWARNING | XML_PARSE_HUGE);
    if (!d) return E_INVALIDARG;
    Builder b{ life };
    xmlNode *r = xmlDocGetRootElement(d);
    Elem *e = r ? build(b, r) : nullptr;
    xmlFreeDoc(d);
    if (b.over) { if (e) e->Release(); return E_OUTOFMEMORY; }
    if (!e) return E_INVALIDARG;
    *out = e;
    return S_OK;
}
static bool append_lit(std::string &o, const char *p, size_t n)
{
    size_t need = 0;
    if (__builtin_add_overflow(o.size(), n, &need) || !tt::try_str_reserve(o, need)) return false;
    o.append(p, n);
    return true;
}
static bool append_spaces(std::string &o, size_t n)
{
    size_t need = 0;
    if (__builtin_add_overflow(o.size(), n, &need) || !tt::try_str_reserve(o, need)) return false;
    o.append(n, ' ');
    return true;
}
static bool escape(std::string &o, const std::string &s, bool attr)
{
    return tt_xml_escape_append_u8(o, s, attr ? TT_XML_ESC_QUOT : TT_XML_ESC_TEXT);
}
/* as Windows writes it: the attributes, then (top element) both namespaces; no empty-element tags, every child on its
 * own CRLF line indented by two spaces per level, no line end after the last tag. Text content stays on the tag's line. */
static bool serialize(const Elem *root, std::string &o, bool top)
{
    struct Frame { const Elem *e; size_t depth, idx; bool top, entered; };
    std::vector<Frame> stack;
    if (!tt::try_vec_grow(stack, 1)) return false;
    stack.push_back({ root, 0, 0, top, false });
    while (!stack.empty()) {
        Frame &fr = stack.back();
        const Elem *e = fr.e;
        size_t pad = 0;
        if (__builtin_mul_overflow(fr.depth, (size_t)2u, &pad)) return false;
        if (!fr.entered) {
            if (!append_spaces(o, pad) || !append_lit(o, "<", 1) || !append_lit(o, e->tag.data(), e->tag.size()))
                return false;
            for (const Attr &a : e->attrs) {
                if (!append_lit(o, " ", 1) || !append_lit(o, a.name.data(), a.name.size()) ||
                    !append_lit(o, "=\"", 2) || !escape(o, e->value(a), true) || !append_lit(o, "\"", 1))
                    return false;
            }
            if (fr.top) {
                if (!append_lit(o, " xmlns=\"", 8) || !append_lit(o, SVG_NS, strlen(SVG_NS)) ||
                    !append_lit(o, "\" xmlns:xlink=\"", 15) || !append_lit(o, XLINK_NS, strlen(XLINK_NS)) ||
                    !append_lit(o, "\"", 1))
                    return false;
            }
            if (!append_lit(o, ">", 1)) return false;
            if (text_tag(e->tag)) {
                if (!escape(o, e->text, false) ||
                    !append_lit(o, "</", 2) || !append_lit(o, e->tag.data(), e->tag.size()) || !append_lit(o, ">", 1))
                    return false;
                stack.pop_back();
                if (!stack.empty() && !append_lit(o, "\r\n", 2)) return false;
                continue;
            }
            if (!append_lit(o, "\r\n", 2)) return false;
            fr.entered = true;
        }
        if (fr.idx < e->kids.size()) {
            const Elem *k = e->kids[fr.idx++];
            size_t next_depth = fr.depth + 1;
            if (!tt::try_vec_grow(stack, stack.size() + 1)) return false;
            stack.push_back({ k, next_depth, 0, false, false });
            continue;
        }
        if (!append_spaces(o, pad) || !append_lit(o, "</", 2) || !append_lit(o, e->tag.data(), e->tag.size()) || !append_lit(o, ">", 1))
            return false;
        stack.pop_back();
        if (!stack.empty() && !append_lit(o, "\r\n", 2)) return false;
    }
    return true;
}
HRESULT WINAPI Doc::Serialize(tt::IUnknown *stream, ID2D1SvgElement *subtree)
{
    tt::SelfPin<ID2D1SvgDocument> self_pin(this);
    SvgStream *s = qi_svg_stream(stream);
    if (!s) return E_INVALIDARG;
    tt::UnwindUndo s_undo(s, [](void *p) { if (p && !tt_unwind_ending) tt::com_release_safe(static_cast<SvgStream *>(p)); });
    HRESULT hr = S_OK;
    {
        tt::Box<std::string> xml;
        if (!xml) {
            hr = E_OUTOFMEMORY;
        } else {
            {
                ElemPin ep(subtree ? elem_of_ref(subtree) : nullptr);
                FLock l(life->f);
                Elem *e = subtree ? ep.p : root;
                if (!e || e->life != life) hr = E_INVALIDARG;
                else if (!serialize(e, *xml, true)) hr = E_OUTOFMEMORY;
            }
            if (SUCCEEDED(hr) && !xml->empty())
                hr = tt_istream_write_all(s, xml->data(), xml->size());
        }
    }
    s_undo.back();
    s_undo.end();
    tt::com_release_safe(s);
    return hr;
}
HRESULT WINAPI Doc::Deserialize(tt::IUnknown *stream, ID2D1SvgElement **subtree)
{
    if (!subtree || !tt_mem_writable(subtree, sizeof *subtree)) return E_POINTER;
    *subtree = nullptr;
    if (!stream) return E_INVALIDARG;
    tt::SelfPin<ID2D1SvgDocument> self_pin(this);
    auto *xml = new (std::nothrow) tt::TryBuf();
    if (!xml) return E_OUTOFMEMORY;
    tt::UnwindUndo xml_undo(xml, [](void *p) { delete (tt::TryBuf *)p; });
    HRESULT hr = read_stream(stream, *xml);
    Elem *e = nullptr;
    if (SUCCEEDED(hr)) hr = parse_xml(life, xml->data(), xml->size(), &e);
    xml_undo.end();
    delete xml;
    return d2d_poke_published(subtree, e, hr);
}

HRESULT svg_create_document(Factory *f, tt::IUnknown *stream, D2D1_SIZE_F vp, tt::IUnknown **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    *out = nullptr;
    if (!(vp.width > 0 && vp.height > 0) || !isfinite(vp.width) || !isfinite(vp.height)) return E_INVALIDARG;   /* Win11: {0,0} too */
    tt::UnwindUndo f_undo(nullptr, [](void *p) { if (p && !tt_unwind_ending) factory_release((Factory *)p); });
    factory_addref(f);
    f_undo.held(f);
    struct FPinEnd { Factory *f; tt::UnwindUndo &u; ~FPinEnd() { u.back(); u.end(); factory_release(f); } } f_end{ f, f_undo };
    auto *xml = new (std::nothrow) tt::TryBuf();
    if (!xml) return E_OUTOFMEMORY;
    tt::UnwindUndo xml_undo(xml, [](void *p) { delete (tt::TryBuf *)p; });
    HRESULT hr = stream ? read_stream(stream, *xml) : S_OK;
    if (FAILED(hr)) { xml_undo.end(); delete xml; return hr; }
    DocLife *life = new (std::nothrow) DocLife{ 1, nullptr, f };
    Doc *d = life ? new (std::nothrow) Doc(life, vp) : nullptr;
    if (!d) { delete life; xml_undo.end(); delete xml; return E_OUTOFMEMORY; }
    factory_addref(f);
    Elem *root = nullptr;
    if (!stream && !(root = new (std::nothrow) Elem(d->life, "svg"))) hr = E_OUTOFMEMORY;
    else if (!stream) root->publish();
    else if (stream && SUCCEEDED(hr = parse_xml(d->life, xml->data(), xml->size(), &root)) && root->tag != "svg") hr = E_INVALIDARG;
    xml_undo.end();
    delete xml;
    if (FAILED(hr)) { if (root) root->Release(); d->Release(); return hr; }
    d->root = root;
    return d2d_publish_out(out, d);
}

/* ---- drawing ---- */
static const PaintVal black_paint = { PAINT_COLOR, { 0, 0, 0, 1 }, {} }, no_paint;
struct Style {   /* the inherited properties */
    const PaintVal *fill = &black_paint, *stroke = &no_paint;
    const FallibleVec<D2D1_SVG_LENGTH> *dashes = nullptr;
    float fill_op = 1, stroke_op = 1, width = 1, miter = 4, dash_off = 0;
    UINT32 fill_rule = D2D1_FILL_MODE_WINDING, cap = D2D1_CAP_STYLE_FLAT, join = D2D1_LINE_JOIN_MITER_OR_BEVEL;
    bool visible = true;
    D2D1_COLOR_F color = { 0, 0, 0, 1 };
};
struct Draw {
    ID2D1DeviceContext *dc;
    Factory *f;
    Doc *doc;
    ID2D1SolidColorBrush *solid;
    D2D1_SIZE_F vp;                     /* the nearest viewport, for percentages */
    std::vector<const Elem *> uses;     /* the <use> targets being drawn: no cycles */
    size_t budget = 1u << 20;           /* <use> fan-out guard (10 uses of 10 uses ... is exponential) */
    std::unordered_map<std::string_view, const Elem *> ids;   /* the first element of each id in document order */
};
static bool index_ids(Draw &d, const Elem *root)
{
    if (!root) return true;
    std::vector<const Elem *> stack;
    if (!tt::try_vec_grow(stack, 1)) return false;
    stack.push_back(root);
    while (!stack.empty()) {
        const Elem *e = stack.back();
        stack.pop_back();
        if (const Attr *a = e->get("id")) {
            if (!d.ids.count(a->val)) {
                if (!tt::try_hash_insert_probe(d.ids)) return false;
                d.ids.emplace(a->val, e);   /* emplace keeps the first */
            }
        }
        if (!e->kids.empty()) {
            size_t need = 0;
            if (!tt::checked_add(stack.size(), e->kids.size(), &need) || !tt::try_vec_grow(stack, need))
                return false;
            for (size_t i = e->kids.size(); i-- > 0;) stack.push_back(e->kids[i]);
        }
    }
    return true;
}
static const Elem *by_id(const Draw &d, std::string_view id)
{
    auto it = d.ids.find(id);
    return it == d.ids.end() ? nullptr : it->second;
}
static float pct_base(const Draw &d, const char *n)
{
    if (*n == 'x' || !strcmp(n, "width") || !strcmp(n, "rx") || !strcmp(n, "cx") || !strcmp(n, "fx")) return d.vp.width;
    if (*n == 'y' || !strcmp(n, "height") || !strcmp(n, "ry") || !strcmp(n, "cy") || !strcmp(n, "fy")) return d.vp.height;
    return sqrtf((d.vp.width * d.vp.width + d.vp.height * d.vp.height) / 2);
}
/* a number attribute; base: what 100% is (NAN: the viewport's width, height or diagonal for the name) */
static float num(const Draw &d, const Elem *e, const char *n, float def, float base = NAN)
{
    const Attr *a = e->get(n);
    Pod p;
    if (!a || !pod_parse(K_NUM, a->val, POD_LENGTH, p)) return def;
    return p.len.units ? p.len.value / 100 * (isnan(base) ? pct_base(d, n) : base) : p.len.value;
}
static bool kw(const Elem *e, const char *n, Kind k, UINT32 &out)
{
    const Attr *a = e->get(n);
    Pod p;
    if (!a || !pod_parse(k, a->val, 0, p)) return false;
    out = p.u;
    return true;
}
static void apply_style(const Draw &d, const Elem *e, Style &s)
{
    for (const Attr &a : e->attrs) {
        if (a.obj) {
            if (a.name == "fill") s.fill = &static_cast<const Paint *>(a.obj)->val;
            else if (a.name == "stroke") s.stroke = &static_cast<const Paint *>(a.obj)->val;
            else if (a.name == "stroke-dasharray") s.dashes = &static_cast<const Dashes *>(a.obj)->val;
        }
    }
    auto clamp01 = [](float v) { return fminf(fmaxf(v, 0), 1); };
    s.fill_op = clamp01(num(d, e, "fill-opacity", s.fill_op, 1));
    s.stroke_op = clamp01(num(d, e, "stroke-opacity", s.stroke_op, 1));
    s.width = num(d, e, "stroke-width", s.width);
    s.miter = num(d, e, "stroke-miterlimit", s.miter);
    s.dash_off = num(d, e, "stroke-dashoffset", s.dash_off);
    UINT32 v;
    if (kw(e, "fill-rule", K_FILL, v)) s.fill_rule = v;
    if (kw(e, "stroke-linecap", K_CAP, v)) s.cap = v;
    if (kw(e, "stroke-linejoin", K_JOIN, v)) s.join = v;
    if (kw(e, "visibility", K_VIS, v)) s.visible = !v;
    Pod p;
    if (const Attr *a = e->get("color"); a && pod_parse(K_COLOR, a->val, 0, p)) s.color = p.c;
}
static const Elem *by_href(const Draw &d, const Elem *e)
{
    const Attr *a = e->get("href");
    if (!a) a = e->get("xlink:href");
    if (!a || a->val.size() < 2 || a->val[0] != '#') return nullptr;
    return by_id(d, std::string_view(a->val).substr(1));
}
/* a gradient paint server; follows href/xlink:href chains with cycle guard; NULL: none to draw with */
static ID2D1Brush *gradient(Draw &d, const Elem *g, float op, ID2D1Geometry *geom)
{
    std::vector<const Elem *> chain;
    std::unordered_set<const Elem *> seen;
    for (const Elem *cur = g; cur && (cur->tag == "linearGradient" || cur->tag == "radialGradient"); cur = by_href(d, cur)) {
        if (!seen.insert(cur).second) break;
        chain.push_back(cur);
    }
    std::vector<D2D1_GRADIENT_STOP> stops;
    for (const Elem *src : chain) {
        float last = 0;
        for (const Elem *k : src->kids) {
            if (!d.budget) return nullptr;
            d.budget--;
            if (k->tag != "stop") continue;
            D2D1_GRADIENT_STOP s = { fmaxf(last, fminf(fmaxf(num(d, k, "offset", 0, 1), 0), 1)), { 0, 0, 0, 1 } };
            Pod p;
            if (const Attr *a = k->get("stop-color"); a && pod_parse(K_COLOR, a->val, 0, p)) s.color = p.c;
            s.color.a = fminf(fmaxf(num(d, k, "stop-opacity", 1, 1), 0), 1);
            stops.push_back(s);
            last = s.position;
        }
        if (!stops.empty()) break;
    }
    if (stops.empty()) return nullptr;
    auto chain_attr = [&](const char *name) -> const Attr * {
        for (const Elem *src : chain) if (const Attr *a = src->get(name)) return a;
        return nullptr;
    };
    auto chain_kw = [&](const char *name, Kind k, UINT32 &out) {
        for (const Elem *src : chain) if (kw(src, name, k, out)) return;
    };
    auto chain_num = [&](const char *name, float def, float base) -> float {
        for (const Elem *src : chain) {
            if (const Attr *a = src->get(name)) {
                Pod p;
                if (pod_parse(K_NUM, a->val, POD_LENGTH, p))
                    return p.len.units ? p.len.value / 100 * (isnan(base) ? pct_base(d, name) : base) : p.len.value;
            }
        }
        return def;
    };
    UINT32 units = 1, spread = D2D1_EXTEND_MODE_CLAMP;
    chain_kw("gradientUnits", K_UNITS, units);
    chain_kw("spreadMethod", K_SPREAD, spread);
    Mat xf = IDENTITY;
    Pod p;
    if (const Attr *a = chain_attr("gradientTransform"); a && pod_parse(K_MATRIX, a->val, 0, p)) xf = p.m;
    D2D1_RECT_F bb;
    if (units) {   /* objectBoundingBox: fractions of the shape's bounds */
        if (FAILED(geom->GetBounds(nullptr, &bb)) || bb.right <= bb.left || bb.bottom <= bb.top) return nullptr;
        xf = mul(xf, Mat{ bb.right - bb.left, 0, 0, bb.bottom - bb.top, bb.left, bb.top });
    }
    float one = units ? 1 : NAN;
    ID2D1GradientStopCollection *sc = nullptr;
    if (FAILED(d.dc->CreateGradientStopCollection(stops.data(), (UINT32)stops.size(), D2D1_GAMMA_2_2, spread, &sc))) return nullptr;
    D2D1_BRUSH_PROPERTIES bp = { op, xf };
    ID2D1Brush *b = nullptr;
    if (g->tag == "linearGradient") {
        D2D1_LINEAR_GRADIENT_BRUSH_PROPERTIES lp = { { chain_num("x1", 0, one), chain_num("y1", 0, one) },
                                                    { chain_num("x2", units ? 1 : d.vp.width, one), chain_num("y2", 0, one) } };
        d.dc->CreateLinearGradientBrush(&lp, &bp, sc, (ID2D1LinearGradientBrush **)&b);
    } else {
        float cx = chain_num("cx", units ? .5f : d.vp.width / 2, one), cy = chain_num("cy", units ? .5f : d.vp.height / 2, one);
        float r = chain_num("r", units ? .5f : pct_base(d, "r") / 2, one);
        D2D1_RADIAL_GRADIENT_BRUSH_PROPERTIES rp = { { cx, cy }, { chain_num("fx", cx, one) - cx, chain_num("fy", cy, one) - cy }, r, r };
        if (r > 0) d.dc->CreateRadialGradientBrush(&rp, &bp, sc, (ID2D1RadialGradientBrush **)&b);
    }
    sc->Release();
    return b;
}
/* the brush of a paint (referenced; NULL: nothing to draw) */
static ID2D1Brush *brush(Draw &d, const PaintVal &pv, const Style &s, float op, ID2D1Geometry *geom)
{
    UINT32 t = pv.type;
    if (t >= PAINT_URI) {
        const Elem *g = by_id(d, pv.id);
        if (g && (g->tag == "linearGradient" || g->tag == "radialGradient")) return gradient(d, g, op, geom);
        t = t == PAINT_URI ? PAINT_NONE : t - PAINT_URI_NONE;   /* the fallback */
    }
    if (t == PAINT_NONE || op <= 0) return nullptr;
    D2D1_COLOR_F c = t == PAINT_CURRENT ? s.color : pv.color;
    c.a *= op;
    d.solid->SetColor(&c);
    d.solid->AddRef();
    return d.solid;
}
static void paint_geometry(Draw &d, ID2D1Geometry *g, const Style &s, const Mat &xf)
{
    if (!s.visible) return;
    d.dc->SetTransform(&xf);
    if (ID2D1Brush *b = brush(d, *s.fill, s, s.fill_op, g)) { d.dc->FillGeometry(g, b, nullptr); b->Release(); }
    if (!(s.width > 0)) return;
    ID2D1Brush *b = brush(d, *s.stroke, s, s.stroke_op, g);
    if (!b) return;
    /* Direct2D's dashes and offset are in stroke widths; SVG repeats an odd list twice */
    std::vector<float> dash;
    float sum = 0;
    for (int rep = s.dashes ? (s.dashes->size() & 1 ? 2 : 1) : 0; rep > 0; rep--)
        for (const auto &l : *s.dashes) { float v = (l.units ? l.value / 100 * pct_base(d, "") : l.value) / s.width; dash.push_back(v); sum += v; }
    if (!(sum > 0)) dash.clear();
    D2D1_STROKE_STYLE_PROPERTIES1 p = { s.cap, s.cap, s.cap, s.join, s.miter, dash.empty() ? D2D1_DASH_STYLE_SOLID : D2D1_DASH_STYLE_CUSTOM,
                                        dash.empty() ? 0 : s.dash_off / s.width, 0 };
    ID2D1StrokeStyle1 *ss = nullptr;
    if (SUCCEEDED(create_stroke_style(d.f, p, dash.empty() ? nullptr : dash.data(), (UINT32)dash.size(), &ss))) {
        d.dc->DrawGeometry(g, b, s.width, ss);
        ss->Release();
    }
    b->Release();
}
static ID2D1Geometry *shape(Draw &d, const Elem *e, const Style &s)
{
    const std::string &t = e->tag;
    ID2D1Geometry *g = nullptr;
    if (t == "rect") {
        float w = num(d, e, "width", 0), h = num(d, e, "height", 0);
        if (!(w > 0 && h > 0)) return nullptr;
        float rx = num(d, e, "rx", -1), ry = num(d, e, "ry", -1);
        if (rx < 0) rx = ry;
        if (ry < 0) ry = rx;
        D2D1_RECT_F r = { num(d, e, "x", 0), num(d, e, "y", 0), 0, 0 };
        r.right = r.left + w;
        r.bottom = r.top + h;
        if (rx > 0 && ry > 0) {
            D2D1_ROUNDED_RECT rr = { r, fminf(rx, w / 2), fminf(ry, h / 2) };
            create_rounded_rect_geometry(d.f, rr, (ID2D1RoundedRectangleGeometry **)&g);
        } else create_rect_geometry(d.f, r, (ID2D1RectangleGeometry **)&g);
    } else if (t == "circle" || t == "ellipse") {
        bool c = t == "circle";
        float rx = num(d, e, c ? "r" : "rx", 0), ry = c ? rx : num(d, e, "ry", 0);
        if (!(rx > 0 && ry > 0)) return nullptr;
        D2D1_ELLIPSE el = { { num(d, e, "cx", 0), num(d, e, "cy", 0) }, rx, ry };
        create_ellipse_geometry(d.f, el, (ID2D1EllipseGeometry **)&g);
    } else if (t == "path") {
        const Attr *a = e->get("d");
        if (a && a->obj) build_path(d.f, static_cast<const PathData *>(a->obj)->val, s.fill_rule, (ID2D1PathGeometry1 **)&g);
    } else if (t == "line" || t == "polyline" || t == "polygon") {
        D2D1_POINT_2F line_pts[2];
        const D2D1_POINT_2F *pts_data = nullptr;
        size_t pts_n = 0;
        if (t == "line") {
            line_pts[0] = { num(d, e, "x1", 0), num(d, e, "y1", 0) };
            line_pts[1] = { num(d, e, "x2", 0), num(d, e, "y2", 0) };
            pts_data = line_pts; pts_n = 2;
        } else if (const Attr *a = e->get("points"); a && a->obj) {
            const auto &pv = static_cast<const Points *>(a->obj)->val;
            pts_data = pv.data(); pts_n = pv.size();
        }
        if (pts_n < 2) return nullptr;
        ID2D1PathGeometry1 *pg = nullptr;
        ID2D1GeometrySink *sink = nullptr;
        if (FAILED(create_path_geometry(d.f, &pg))) return nullptr;
        if (SUCCEEDED(pg->Open(&sink))) {
            sink->SetFillMode(s.fill_rule);
            sink->BeginFigure(pts_data[0], D2D1_FIGURE_BEGIN_FILLED);
            sink->AddLines(pts_data + 1, (UINT32)pts_n - 1);
            sink->EndFigure(t == "polygon" ? D2D1_FIGURE_END_CLOSED : D2D1_FIGURE_END_OPEN);
            HRESULT hr = sink->Close();
            sink->Release();
            if (SUCCEEDED(hr)) return pg;
        }
        pg->Release();
    }
    return g;
}
/* a viewport (an <svg>): where the viewBox goes; false: nothing is drawn (a viewBox of zero size) */
static bool viewport(const Elem *e, float x, float y, float w, float h, Mat &out)
{
    out = { 1, 0, 0, 1, x, y };
    const Attr *a = e->get("viewBox");
    Pod vb, par;
    if (!a || !pod_parse(K_VIEWBOX, a->val, 0, vb)) return true;
    if (!(vb.vb.width > 0 && vb.vb.height > 0)) return false;
    D2D1_SVG_PRESERVE_ASPECT_RATIO pr = { FALSE, 5, 0 };
    if (const Attr *pa = e->get("preserveAspectRatio"); pa && pod_parse(K_PAR, pa->val, 0, par)) pr = par.par;
    float sx = w / vb.vb.width, sy = h / vb.vb.height;
    if (pr.align) sx = sy = pr.meetOrSlice ? fmaxf(sx, sy) : fminf(sx, sy);
    float tx = x - vb.vb.x * sx, ty = y - vb.vb.y * sy;
    if (pr.align) { tx += (w - vb.vb.width * sx) * ((pr.align - 1) % 3) / 2; ty += (h - vb.vb.height * sy) * ((pr.align - 1) / 3) / 2; }
    out = { sx, 0, 0, sy, tx, ty };
    return true;
}
/* Minimal WIC COM interfaces (external linkage in namespace d2d) for SVG <image> decoding */
struct SvgWicStream : tt::IUnknown {
    virtual HRESULT WINAPI Read(void *, ULONG, ULONG *) = 0;
    virtual HRESULT WINAPI Write(const void *, ULONG, ULONG *) = 0;
    virtual HRESULT WINAPI Seek(int64_t, DWORD, uint64_t *) = 0;
    virtual HRESULT WINAPI SetSize(uint64_t) = 0;
    virtual HRESULT WINAPI CopyTo(void *, uint64_t, uint64_t *, uint64_t *) = 0;
    virtual HRESULT WINAPI Commit(DWORD) = 0;
    virtual HRESULT WINAPI Revert() = 0;
    virtual HRESULT WINAPI LockRegion(uint64_t, uint64_t, DWORD) = 0;
    virtual HRESULT WINAPI UnlockRegion(uint64_t, uint64_t, DWORD) = 0;
    virtual HRESULT WINAPI Stat(void *, DWORD) = 0;
    virtual HRESULT WINAPI Clone(void **) = 0;
    virtual HRESULT WINAPI InitializeFromIStream(void *) = 0;
    virtual HRESULT WINAPI InitializeFromFilename(const WCHAR *, DWORD) = 0;
    virtual HRESULT WINAPI InitializeFromMemory(BYTE *, DWORD) = 0;
};
struct SvgWicFrameDecode : IWICBitmapSource_ {};
struct SvgWicDecoder : tt::IUnknown {
    virtual HRESULT WINAPI QueryCapability(void *, DWORD *) = 0;
    virtual HRESULT WINAPI Initialize(void *, DWORD) = 0;
    virtual HRESULT WINAPI GetContainerFormat(GUID *) = 0;
    virtual HRESULT WINAPI GetDecoderInfo(void **) = 0;
    virtual HRESULT WINAPI CopyPalette(void *) = 0;
    virtual HRESULT WINAPI GetMetadataQueryReader(void **) = 0;
    virtual HRESULT WINAPI GetPreview(void **) = 0;
    virtual HRESULT WINAPI GetColorContexts(UINT, void **, UINT *) = 0;
    virtual HRESULT WINAPI GetThumbnail(void **) = 0;
    virtual HRESULT WINAPI GetFrameCount(UINT *) = 0;
    virtual HRESULT WINAPI GetFrame(UINT, SvgWicFrameDecode **) = 0;
};
struct SvgWicFormatConverter : IWICBitmapSource_ {
    virtual HRESULT WINAPI Initialize(IWICBitmapSource_ *, const GUID &, DWORD, void *, double, DWORD) = 0;
};
struct SvgWicFactory : tt::IUnknown {
    virtual HRESULT WINAPI CreateDecoderFromFilename(const WCHAR *, const GUID *, DWORD, DWORD, SvgWicDecoder **) = 0;
    virtual HRESULT WINAPI CreateDecoderFromStream(void *, const GUID *, DWORD, SvgWicDecoder **) = 0;
    virtual HRESULT WINAPI CreateDecoderFromFileHandle(ULONG_PTR, const GUID *, DWORD, SvgWicDecoder **) = 0;
    virtual HRESULT WINAPI CreateComponentInfo(const GUID &, void **) = 0;
    virtual HRESULT WINAPI CreateDecoder(const GUID &, const GUID *, SvgWicDecoder **) = 0;
    virtual HRESULT WINAPI CreateEncoder(const GUID &, const GUID *, void **) = 0;
    virtual HRESULT WINAPI CreatePalette(void **) = 0;
    virtual HRESULT WINAPI CreateFormatConverter(SvgWicFormatConverter **) = 0;
    virtual HRESULT WINAPI CreateBitmapScaler(void **) = 0;
    virtual HRESULT WINAPI CreateBitmapClipper(void **) = 0;
    virtual HRESULT WINAPI CreateBitmapFlipRotator(void **) = 0;
    virtual HRESULT WINAPI CreateStream(SvgWicStream **) = 0;
};
static ID2D1Bitmap *decode_svg_image(Draw &d, std::string_view href)
{
    if (href.empty()) return nullptr;
    typedef HRESULT (WINAPI *wic_fac_fn)(UINT, SvgWicFactory **);
    static void *wic_slot_ = nullptr;
    auto create_wic = (wic_fac_fn)tt_cached_builtin(&wic_slot_, "windowscodecs", "WICCreateImagingFactory_Proxy");
    if (!create_wic) return nullptr;
    SvgWicFactory *wf = nullptr;
    if (FAILED(create_wic(0x236u, &wf)) || !wf) return nullptr;
    SvgWicDecoder *dec = nullptr;
    SvgWicStream *ws = nullptr;
    std::vector<uint8_t> decoded;
    if (href.size() > 5 && !strncasecmp(href.data(), "data:", 5)) {
        size_t comma = href.find(',', 5);
        if (comma != std::string_view::npos) {
            std::string_view meta = href.substr(5, comma - 5);
            std::string_view payload = href.substr(comma + 1);
            bool is_b64 = false;
            for (size_t i = 0; i + 7 <= meta.size(); i++)
                if (!strncasecmp(meta.data() + i, ";base64", 7)) { is_b64 = true; break; }
            if (is_b64) {
                if (!tt_base64_decode(payload.data(), payload.size(), decoded, TT_B64_SKIP_WS)) decoded.clear();
            } else if (tt::try_vec_grow(decoded, payload.size())) {
                for (size_t i = 0; i < payload.size(); i++) {
                    uint8_t b = 0;
                    if (payload[i] == '%' && tt_pct_decode_byte(payload.data(), payload.size(), i, &b)) {
                        decoded.push_back(b); i += 2;
                    } else decoded.push_back((uint8_t)payload[i]);
                }
            }
            if (!decoded.empty() && decoded.size() <= UINT32_MAX && SUCCEEDED(wf->CreateStream(&ws)) && ws) {
                if (SUCCEEDED(ws->InitializeFromMemory(decoded.data(), (DWORD)decoded.size())))
                    wf->CreateDecoderFromStream(ws, nullptr, 0, &dec);
            }
        }
    } else {
        std::u16string wpath;
        if (href.size() > 5 && !strncasecmp(href.data(), "file:", 5)) {
            std::u16string u16 = tt_utf8_to_u16(std::string(href));
            tt_file_url_to_win_path(u16, &wpath);
        } else {
            wpath = tt_utf8_to_u16(std::string(href));
        }
        if (!wpath.empty()) wf->CreateDecoderFromFilename((const WCHAR *)wpath.c_str(), nullptr, 0x80000000u /* GENERIC_READ */, 0, &dec);
    }
    ID2D1Bitmap *bmp = nullptr;
    if (dec) {
        SvgWicFrameDecode *fr = nullptr;
        if (SUCCEEDED(dec->GetFrame(0, &fr)) && fr) {
            SvgWicFormatConverter *conv = nullptr;
            if (SUCCEEDED(wf->CreateFormatConverter(&conv)) && conv) {
                if (SUCCEEDED(conv->Initialize(fr, GUID_WICPixelFormat32bppPBGRA, 0, nullptr, 0.0, 0)))
                    d.dc->CreateBitmapFromWicBitmap(conv, nullptr, &bmp);
                conv->Release();
            }
            fr->Release();
        }
        dec->Release();
    }
    if (ws) ws->Release();
    wf->Release();
    return bmp;
}
static std::string_view parse_url_ref(std::string_view v)
{
    auto trim = [](std::string_view s) {
        while (!s.empty() && (s.front() == ' ' || s.front() == '\t' || s.front() == '\r' || s.front() == '\n')) s.remove_prefix(1);
        while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r' || s.back() == '\n')) s.remove_suffix(1);
        return s;
    };
    v = trim(v);
    if (v.size() < 6 || strncasecmp(v.data(), "url(", 4) != 0 || v.back() != ')') return {};
    v = trim(v.substr(4, v.size() - 5));
    if (v.size() >= 2 && ((v.front() == '\'' && v.back() == '\'') || (v.front() == '"' && v.back() == '"')))
        v = v.substr(1, v.size() - 2);
    if (v.size() < 2 || v.front() != '#') return {};
    return v.substr(1);
}
static ID2D1Geometry *build_clip_geometry(Draw &d, const Elem *cp, const Style &s, const Elem *target)
{
    UINT32 units = 0; /* userSpaceOnUse = 0, objectBoundingBox = 1 */
    kw(cp, "clipPathUnits", K_UNITS, units);
    Mat base = IDENTITY;
    Pod p;
    if (const Attr *a = cp->get("transform"); a && pod_parse(K_MATRIX, a->val, 0, p)) base = p.m;
    if (units == 1 && target) {
        if (ID2D1Geometry *tg = shape(d, target, s)) {
            D2D1_RECT_F bb;
            if (SUCCEEDED(tg->GetBounds(nullptr, &bb)) && bb.right > bb.left && bb.bottom > bb.top)
                base = mul(base, Mat{ bb.right - bb.left, 0, 0, bb.bottom - bb.top, bb.left, bb.top });
            tg->Release();
        }
    }
    std::vector<ID2D1Geometry *> parts;
    for (const Elem *k : cp->kids) {
        UINT32 dv = 0;
        if (kw(k, "display", K_DISPLAY, dv) && dv) continue;
        Style ks = s;
        apply_style(d, k, ks);
        ID2D1Geometry *g = shape(d, k, ks);
        if (!g) continue;
        Mat km = base;
        if (const Attr *a = k->get("transform"); a && pod_parse(K_MATRIX, a->val, 0, p)) km = mul(p.m, km);
        if (memcmp(&km, &IDENTITY, sizeof km) != 0) {
            ID2D1TransformedGeometry *tg = nullptr;
            if (SUCCEEDED(create_transformed_geometry(d.f, g, km, &tg))) { g->Release(); g = tg; }
        }
        parts.push_back(g);
    }
    if (parts.empty()) return nullptr;
    if (parts.size() == 1) return parts[0];
    ID2D1GeometryGroup *grp = nullptr;
    HRESULT hr = create_geometry_group(d.f, D2D1_FILL_MODE_WINDING, parts.data(), (UINT32)parts.size(), &grp);
    for (ID2D1Geometry *g : parts) g->Release();
    return SUCCEEDED(hr) ? grp : nullptr;
}
static void draw_elem(Draw &d, const Elem *e, Style s, Mat xf, bool referenced, const D2D1_SIZE_F *use_size = nullptr);
static void draw_body(Draw &d, const Elem *e, Style &s, Mat xf, bool referenced, const D2D1_SIZE_F *use_size = nullptr);
static void draw_kids(Draw &d, const Elem *e, const Style &s, const Mat &xf)
{
    for (const Elem *k : e->kids) draw_elem(d, k, s, xf, false);
}
static void draw_elem(Draw &d, const Elem *e, Style s, Mat xf, bool referenced, const D2D1_SIZE_F *use_size)
{
    if (!d.uses.empty()) {
        if (!d.budget) { TT_FIXME("d2d1: SVG <use> expansion exceeded fan-out guard, stopping\n"); return; }
        d.budget--;
    }
    const std::string &t = e->tag;
    UINT32 v;
    if ((kw(e, "display", K_DISPLAY, v) && v) || t == "defs" || t == "title" || t == "desc" || t == "stop" || t == "clipPath"
        || t == "linearGradient" || t == "radialGradient" || (t == "symbol" && !referenced))
        return;
    if (tt_stack_ends(65536)) return;
    draw_body(d, e, s, xf, referenced, use_size);
}
static void draw_body(Draw &d, const Elem *e, Style &s, Mat xf, bool referenced, const D2D1_SIZE_F *use_size)
{
    const std::string &t = e->tag;
    UINT32 v;
    apply_style(d, e, s);
    Pod p;
    if (const Attr *a = e->get("transform"); a && pod_parse(K_MATRIX, a->val, 0, p)) xf = mul(p.m, xf);
    float op = fminf(fmaxf(num(d, e, "opacity", 1, 1), 0), 1);
    if (op <= 0) return;
    ID2D1Geometry *clip_g = nullptr;
    if (const Attr *cpa = e->get("clip-path")) {
        std::string_view cid = parse_url_ref(cpa->val);
        if (!cid.empty()) {
            const Elem *cp = by_id(d, cid);
            if (cp && cp->tag == "clipPath") clip_g = build_clip_geometry(d, cp, s, e);
        }
    }
    bool layer = (op < 1) || (clip_g != nullptr);
    if (layer) {
        D2D1_LAYER_PARAMETERS lp = { { -INFINITY, -INFINITY, INFINITY, INFINITY }, clip_g, D2D1_ANTIALIAS_MODE_PER_PRIMITIVE, IDENTITY, op, nullptr, 0 };
        d.dc->SetTransform(&xf);
        d.dc->PushLayer(&lp, nullptr);
        if (clip_g) clip_g->Release();
    }
    if (t == "g") draw_kids(d, e, s, xf);
    else if (t == "symbol") {
        float w = (use_size && !isnan(use_size->width)) ? use_size->width : num(d, e, "width", d.vp.width);
        float h = (use_size && !isnan(use_size->height)) ? use_size->height : num(d, e, "height", d.vp.height);
        Mat vx;
        if (w > 0 && h > 0 && viewport(e, 0, 0, w, h, vx)) {
            bool clip = !(kw(e, "overflow", K_OVERFLOW, v) && !v);
            D2D1_SIZE_F outer = d.vp;
            const Attr *vb = e->get("viewBox");
            if (vb && pod_parse(K_VIEWBOX, vb->val, 0, p)) d.vp = { p.vb.width, p.vb.height };
            else d.vp = { w, h };
            if (clip) {
                D2D1_RECT_F r = { 0, 0, w, h };
                d.dc->SetTransform(&xf);
                d.dc->PushAxisAlignedClip(&r, D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);
            }
            draw_kids(d, e, s, mul(vx, xf));
            if (clip) d.dc->PopAxisAlignedClip();
            d.vp = outer;
        }
    } else if (t == "svg") {
        bool top = d.doc->root == e && !referenced;
        float w = (referenced && use_size && !isnan(use_size->width)) ? use_size->width : num(d, e, "width", d.vp.width);
        float h = (referenced && use_size && !isnan(use_size->height)) ? use_size->height : num(d, e, "height", d.vp.height);
        float x = top ? 0 : num(d, e, "x", 0), y = top ? 0 : num(d, e, "y", 0);
        Mat vx;
        if (w > 0 && h > 0 && viewport(e, x, y, w, h, vx)) {
            bool clip = !(kw(e, "overflow", K_OVERFLOW, v) && !v);
            D2D1_SIZE_F outer = d.vp;
            const Attr *vb = e->get("viewBox");
            if (vb && pod_parse(K_VIEWBOX, vb->val, 0, p)) d.vp = { p.vb.width, p.vb.height };
            else d.vp = { w, h };
            if (clip) {
                D2D1_RECT_F r = { x, y, x + w, y + h };
                d.dc->SetTransform(&xf);
                d.dc->PushAxisAlignedClip(&r, D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);
            }
            draw_kids(d, e, s, mul(vx, xf));
            if (clip) d.dc->PopAxisAlignedClip();
            d.vp = outer;
        }
    } else if (t == "use") {
        const Elem *r = by_href(d, e);
        bool cycle = std::find(d.uses.begin(), d.uses.end(), r) != d.uses.end();
        for (const Elem *a = e; a && !cycle; a = a->parent) cycle = a == r;
        if (r && !cycle && !tt_stack_ends(65536)) {
            bool has_w = e->get("width") != nullptr, has_h = e->get("height") != nullptr;
            D2D1_SIZE_F usz = { has_w ? num(d, e, "width", d.vp.width) : NAN, has_h ? num(d, e, "height", d.vp.height) : NAN };
            d.uses.push_back(r);
            draw_elem(d, r, s, mul(Mat{ 1, 0, 0, 1, num(d, e, "x", 0), num(d, e, "y", 0) }, xf), true,
                      (has_w || has_h) ? &usz : nullptr);
            d.uses.pop_back();
        }
    } else if (t == "image") {
        if (s.visible) {
            float w = num(d, e, "width", 0), h = num(d, e, "height", 0);
            const Attr *ha = e->get("href");
            if (!ha) ha = e->get("xlink:href");
            if (w > 0 && h > 0 && ha && !ha->val.empty()) {
                if (ID2D1Bitmap *bmp = decode_svg_image(d, ha->val)) {
                    D2D1_RECT_F dst = { num(d, e, "x", 0), num(d, e, "y", 0), 0, 0 };
                    dst.right = dst.left + w;
                    dst.bottom = dst.top + h;
                    d.dc->SetTransform(&xf);
                    d.dc->DrawBitmap(bmp, &dst, 1.0f, 1, nullptr);
                    bmp->Release();
                }
            }
        }
    } else if (ID2D1Geometry *g = shape(d, e, s)) {
        paint_geometry(d, g, s, xf);
        g->Release();
    }
    if (layer) d.dc->PopLayer();
}

HRESULT svg_draw_document(ID2D1DeviceContext *dc, Factory *f, tt::IUnknown *u)
{
    auto doc = live_pin<Doc>(u, ObjKind::SvgDoc);
    if (!doc) return E_INVALIDARG;
    HRESULT hr = S_OK;
    if (doc->life->f != f) hr = D2DERR_WRONG_FACTORY;   /* compared before any lock: another factory's lock is not taken */
    else {
        FLock l(f);
        static const D2D1_COLOR_F black = { 0, 0, 0, 1 };
        ID2D1SolidColorBrush *solid = nullptr;
        if (doc->root && SUCCEEDED(hr = dc->CreateSolidColorBrush(&black, nullptr, &solid))) {
            Mat saved;
            dc->GetTransform(&saved);
            Draw d{ dc, f, doc.get(), solid, doc->vp, {} };
            if (!index_ids(d, doc->root)) hr = E_OUTOFMEMORY;
            else draw_elem(d, doc->root, Style(), saved, false);
            dc->SetTransform(&saved);
            solid->Release();
        }
    }
    return hr;
}

} // namespace d2d
