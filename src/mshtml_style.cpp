/*
 * Trident CSS Style Engine:
 * IHTMLStyle1..6, IHTMLCSSStyleDeclaration1..2, IHTMLRuleStyle,
 * IHTMLCurrentStyle1..4, CSS declaration parser/serializer, shorthands & cascade.
 */
#include "mshtml_internal.h"
#include "util/ascii.h"
#include "util/c_locale.h"
#include "util/guest_probe.h"
#include "util/str_conv.h"
#include "util/sysv_lock.h"
#include "util/try_alloc.h"
#include "util/try_shared.h"
#include "util/unwind_undo.h"
#include "util/box_vec.h"
#include "util/com_cold.h"
#include "util/com_publish.h"

#include <pthread.h>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <locale.h>
#include <new>
#include <stdarg.h>
#include <unordered_map>
#include <unordered_set>
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif

namespace {
static double css_c_strtod(const char *s, char **end) noexcept
{
    locale_t c = tt_c_numeric_locale();
    return c ? strtod_l(s, end, c) : std::strtod(s, end);
}

__attribute__((format(printf, 3, 4)))
static int css_c_snprintf(char *buf, size_t sz, const char *fmt, ...) noexcept
{
    locale_t c = tt_c_numeric_locale();
    locale_t prev = c ? uselocale(c) : (locale_t)0;
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sz, fmt, ap);
    va_end(ap);
    if (c && prev) uselocale(prev);
    return n;
}
}

namespace tt_mshtml {

#define ST_GUID(name, d1, d2, d3, b0, b1, b2, b3, b4, b5, b6, b7) \
    static constexpr GUID name = { d1, d2, d3, { b0, b1, b2, b3, b4, b5, b6, b7 } }

ST_GUID(IID_IDispatch_s,                 0x00020400, 0x0000, 0x0000, 0xC0,0x00, 0x00,0x00,0x00,0x00,0x00,0x46);

static inline __attribute__((always_inline)) bool st_poke_u16(void *dst, uint16_t v)
{
    uintptr_t a = (uintptr_t)dst;
    return a != 0u && a + sizeof(uint16_t) - 1u >= a && tt_probe_poke_u16(dst, v);
}
static inline __attribute__((always_inline)) bool st_poke_u32(void *dst, uint32_t v)
{
    return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(dst), v);
}
ST_GUID(IID_IDispatchEx_s,               0xA6EF9860, 0xC720, 0x11D0, 0x93,0x37, 0x00,0xA0,0xC9,0x0D,0xCA,0xA9);
ST_GUID(IID_IHTMLStyle_s,                0x3050F25E, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
ST_GUID(IID_IHTMLStyle2_s,               0x3050F4A2, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
ST_GUID(IID_IHTMLStyle3_s,               0x3050F656, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
ST_GUID(IID_IHTMLStyle4_s,               0x3050F816, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
ST_GUID(IID_IHTMLStyle5_s,               0x3050F33A, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
ST_GUID(IID_IHTMLStyle6_s,               0x30510480, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
ST_GUID(IID_IHTMLCSSStyleDeclaration_s,  0x30510740, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
ST_GUID(IID_IHTMLCSSStyleDeclaration2_s, 0x305107D1, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
ST_GUID(IID_IHTMLRuleStyle_s,            0x3050F3CF, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
ST_GUID(IID_IHTMLCurrentStyle_s,         0x3050F3DB, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
ST_GUID(IID_IHTMLCurrentStyle2_s,        0x3050F658, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
ST_GUID(IID_IHTMLCurrentStyle3_s,        0x3050F818, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
ST_GUID(IID_IHTMLCurrentStyle4_s,        0x3050F33B, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
ST_GUID(DIID_DispHTMLStyle_s,            0x3050F55A, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
ST_GUID(DIID_DispHTMLCurrentStyle_s,     0x3050F557, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
ST_GUID(DIID_DispHTMLW3CComputedStyle_s, 0x30590070, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
ST_GUID(DIID_DispHTMLRuleStyle_s,        0x3050F55E, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);

static constexpr HRESULT kDispEUnknown_s = (HRESULT)0x80020006u;
static constexpr HRESULT kDispEMember_s  = (HRESULT)0x80020003u;
static constexpr HRESULT kDispEBadIdx_s  = (HRESULT)0x8002000Bu;
static constexpr HRESULT kReadOnlyErr_s  = (HRESULT)0x80700007u; /* DOM NO_MODIFICATION_ALLOWED_ERR */

/* ---- Safe BSTR / string utilities ---- */
static inline bool read_guest_wstr_s(const WCHAR *w, std::u16string &out)
{
    return tt_peek_guest_wstr(w, out);
}

static inline bool read_bstr_s(BSTR b, std::u16string &out, bool *was_null = nullptr)
{
    out.clear();
    if (was_null) *was_null = (b == nullptr);
    if (!b) return true;
    return read_guest_wstr_s(reinterpret_cast<const WCHAR *>(b), out);
}

static inline bool is_ws_u16(char16_t c)
{
    return c == u' ' || c == u'\t' || c == u'\r' || c == u'\n' || c == u'\f';
}

static std::u16string trim_u16(const std::u16string &s)
{
    size_t a = 0, b = s.size();
    while (a < b && is_ws_u16(s[a])) a++;
    while (b > a && is_ws_u16(s[b - 1])) b--;
    return s.substr(a, b - a);
}

static std::u16string ascii_to_u16(const char *s)
{
    std::u16string r;
    if (!s) return r;
    while (*s) r.push_back((char16_t)(unsigned char)*s++);
    return r;
}

static std::u16string format_double_u16(double d)
{
    if (!std::isfinite(d)) return u"0";
    if (std::fabs(d - std::round(d)) < 1e-6 && std::fabs(d) < 1e12) {
        char buf[32];
        std::snprintf(buf, sizeof(buf), "%lld", (long long)std::llround(d));
        return ascii_to_u16(buf);
    }
    char buf[48];
    css_c_snprintf(buf, sizeof(buf), "%.6g", d);
    return ascii_to_u16(buf);
}

/* Convert JS/COM camelCase property name (or kebab-case) to canonical lowercase CSS property name. */
static std::u16string camel_to_css_name(const std::u16string &in)
{
    std::u16string t = trim_u16(in);
    if (t.empty()) return {};
    if (tt_u16_ieq(t, u"styleFloat") || tt_u16_ieq(t, u"cssFloat") || tt_u16_ieq(t, u"float"))
        return u"float";
    /* If already contains '-', lowercase directly */
    if (t.find(u'-') != std::u16string::npos)
        return tt_u16_ascii_lower(t);

    /* Case-insensitive known all-lowercase/camelCase aliases (e.g. borderbottomstyle) */
    std::u16string low = tt_u16_ascii_lower(t);
    static const struct { const char16_t *flat; const char16_t *css; } kAliases[] = {
        { u"borderleftstyle", u"border-left-style" }, { u"borderrightstyle", u"border-right-style" },
        { u"bordertopstyle", u"border-top-style" },   { u"borderbottomstyle", u"border-bottom-style" },
        { u"borderleftwidth", u"border-left-width" }, { u"borderrightwidth", u"border-right-width" },
        { u"bordertopwidth", u"border-top-width" },   { u"borderbottomwidth", u"border-bottom-width" },
        { u"borderleftcolor", u"border-left-color" }, { u"borderrightcolor", u"border-right-color" },
        { u"bordertopcolor", u"border-top-color" },   { u"borderbottomcolor", u"border-bottom-color" },
        { u"borderstyle", u"border-style" },          { u"borderwidth", u"border-width" },
        { u"bordercolor", u"border-color" },          { u"backgroundcolor", u"background-color" },
        { u"backgroundimage", u"background-image" },  { u"backgroundrepeat", u"background-repeat" },
        { u"backgroundattachment", u"background-attachment" },
        { u"backgroundposition", u"background-position" },
        { u"backgroundpositionx", u"background-position-x" },
        { u"backgroundpositiony", u"background-position-y" },
        { u"backgroundclip", u"background-clip" },    { u"backgroundorigin", u"background-origin" },
        { u"backgroundsize", u"background-size" },    { u"fontfamily", u"font-family" },
        { u"fontstyle", u"font-style" },              { u"fontvariant", u"font-variant" },
        { u"fontweight", u"font-weight" },            { u"fontsize", u"font-size" },
        { u"textdecoration", u"text-decoration" },    { u"textalign", u"text-align" },
        { u"textindent", u"text-indent" },            { u"texttransform", u"text-transform" },
        { u"textoverflow", u"text-overflow" },        { u"lineheight", u"line-height" },
        { u"letterspacing", u"letter-spacing" },      { u"wordspacing", u"word-spacing" },
        { u"verticalalign", u"vertical-align" },      { u"whitespace", u"white-space" },
        { u"wordwrap", u"word-wrap" },                { u"wordbreak", u"word-break" },
        { u"margintop", u"margin-top" },              { u"marginright", u"margin-right" },
        { u"marginbottom", u"margin-bottom" },        { u"marginleft", u"margin-left" },
        { u"paddingtop", u"padding-top" },            { u"paddingright", u"padding-right" },
        { u"paddingbottom", u"padding-bottom" },      { u"paddingleft", u"padding-left" },
        { u"minwidth", u"min-width" },                { u"maxwidth", u"max-width" },
        { u"minheight", u"min-height" },              { u"maxheight", u"max-height" },
        { u"overflowx", u"overflow-x" },              { u"overflowy", u"overflow-y" },
        { u"zindex", u"z-index" },                    { u"pagebreakbefore", u"page-break-before" },
        { u"pagebreakafter", u"page-break-after" },   { u"pagebreakinside", u"page-break-inside" },
        { u"liststyle", u"list-style" },              { u"liststyletype", u"list-style-type" },
        { u"liststyleposition", u"list-style-position" },
        { u"liststyleimage", u"list-style-image" },   { u"tablelayout", u"table-layout" },
        { u"bordercollapse", u"border-collapse" },    { u"borderspacing", u"border-spacing" },
        { u"boxsizing", u"box-sizing" },              { u"outlinewidth", u"outline-width" },
        { u"outlinestyle", u"outline-style" },        { u"outlinecolor", u"outline-color" },
        { u"columncount", u"column-count" },          { u"columnwidth", u"column-width" },
        { u"columngap", u"column-gap" },              { u"columnfill", u"column-fill" },
        { u"columnspan", u"column-span" },            { u"columnrule", u"column-rule" },
        { u"columnrulecolor", u"column-rule-color" }, { u"columnrulestyle", u"column-rule-style" },
        { u"columnrulewidth", u"column-rule-width" }, { u"animationname", u"animation-name" },
    };
    for (const auto &a : kAliases) {
        if (low == a.flat) return a.css;
    }

    std::u16string out;
    out.reserve(t.size() + 6);
    if (t.size() >= 3 && t[0] == u'm' && t[1] == u's' && t[2] >= u'A' && t[2] <= u'Z')
        out.append(u"-ms");
    size_t start = (t.size() >= 3 && t[0] == u'm' && t[1] == u's' && t[2] >= u'A' && t[2] <= u'Z') ? 2 : 0;
    for (size_t i = start; i < t.size(); i++) {
        char16_t c = t[i];
        if (c >= u'A' && c <= u'Z') {
            out.push_back(u'-');
            out.push_back((char16_t)(c + (u'a' - u'A')));
        } else {
            out.push_back(c);
        }
    }
    return out;
}

static std::u16string ascii_camel_to_css(const char *nm)
{
    return camel_to_css_name(ascii_to_u16(nm));
}

/* ---- CSS Token & Value Validation Helpers ---- */
static LONG clamp_double_to_long(double v)
{
    if (!std::isfinite(v)) return 0;
    if (v >= 2147483647.0) return 2147483647;
    if (v <= -2147483648.0) return (-2147483647 - 1);
    return (LONG)v;
}

static LONG clamp_llround_to_long(double v)
{
    if (!std::isfinite(v)) return 0;
    if (v >= 2147483647.0) return 2147483647;
    if (v <= -2147483648.0) return (-2147483647 - 1);
    return (LONG)std::llround(v);
}

static bool parse_number_prefix(const std::u16string &s, double &val, size_t &end_pos)
{
    if (s.empty() || is_ws_u16(s[0])) return false;
    std::string a;
    a.reserve(s.size());
    for (char16_t c : s) {
        if (c < 128) a.push_back((char)c);
        else break;
    }
    if (a.empty()) return false;
    size_t p = 0;
    if (a[p] == '+' || a[p] == '-') p++;
    if (p >= a.size()) return false;
    /* Reject nan/inf and hex floats (0x/0X) */
    if (!((a[p] >= '0' && a[p] <= '9') || (a[p] == '.' && p + 1 < a.size() && a[p + 1] >= '0' && a[p + 1] <= '9')))
        return false;
    if (a[p] == '0' && p + 1 < a.size() && (a[p + 1] == 'x' || a[p + 1] == 'X'))
        return false;
    char *ep = nullptr;
    double v = css_c_strtod(a.c_str(), &ep);
    if (!ep || ep == a.c_str() || !std::isfinite(v)) return false;
    val = v;
    end_pos = (size_t)(ep - a.c_str());
    return true;
}

static bool is_valid_length_unit(const std::u16string &u)
{
    static const char16_t *kUnits[] = {
        u"px", u"pt", u"em", u"ex", u"in", u"cm", u"mm", u"pc", u"%", u"rem", u"vw", u"vh", u"vmin", u"vmax"
    };
    std::u16string l = tt_u16_ascii_lower(u);
    for (auto *k : kUnits) if (l == k) return true;
    return false;
}

static bool str_in_list(const std::u16string &low, const char16_t *const *list)
{
    for (size_t i = 0; list[i]; i++) {
        if (low == list[i]) return true;
    }
    return false;
}

static std::vector<std::u16string> split_css_tokens(const std::u16string &s)
{
    std::vector<std::u16string> out;
    size_t i = 0, n = s.size();
    while (i < n) {
        while (i < n && is_ws_u16(s[i])) i++;
        if (i >= n) break;
        size_t start = i;
        int paren = 0;
        char16_t quote = 0;
        while (i < n) {
            char16_t c = s[i];
            if (quote) {
                if (c == u'\\' && i + 1 < n) { i += 2; continue; }
                if (c == quote) quote = 0;
            } else {
                if (c == u'"' || c == u'\'') quote = c;
                else if (c == u'(') paren++;
                else if (c == u')' && paren > 0) paren--;
                else if (paren == 0 && is_ws_u16(c)) break;
            }
            i++;
        }
        out.push_back(s.substr(start, i - start));
    }
    return out;
}

static bool is_border_style_kw(const std::u16string &low)
{
    static const char16_t *kStyles[] = {
        u"none", u"hidden", u"dotted", u"dashed", u"solid", u"double",
        u"groove", u"ridge", u"inset", u"outset", u"window-inset", u"inherit", nullptr
    };
    return str_in_list(low, kStyles);
}

static bool is_border_width_tok(const std::u16string &tok, bool ie9, std::u16string &norm)
{
    std::u16string low = tt_u16_ascii_lower(tok);
    if (low == u"thin" || low == u"medium" || low == u"thick" || low == u"inherit") {
        norm = low;
        return true;
    }
    double v = 0.0; size_t ep = 0;
    if (parse_number_prefix(low, v, ep) && v >= 0.0) {
        std::u16string unit = low.substr(ep);
        if (unit.empty()) {
            if (v == 0.0) { norm = u"0px"; return true; }
            if (!ie9) { norm = format_double_u16(v) + u"px"; return true; }
            return false;
        }
        if (is_valid_length_unit(unit)) {
            norm = format_double_u16(v) + unit;
            return true;
        }
    }
    return false;
}

static bool normalize_url_token(const std::u16string &tok, bool ie9, std::u16string &out)
{
    if (tok.size() < 5) return false;
    std::u16string pfx = tt_u16_ascii_lower(tok.substr(0, 4));
    if (pfx != u"url(" || tok.back() != u')') return false;
    std::u16string inner = trim_u16(tok.substr(4, tok.size() - 5));
    bool quoted = inner.size() >= 2 &&
                  ((inner.front() == u'"' && inner.back() == u'"') ||
                   (inner.front() == u'\'' && inner.back() == u'\''));
    if (quoted) {
        std::u16string raw = inner.substr(1, inner.size() - 2);
        if (ie9) out = u"url(\"" + raw + u"\")";
        else     out = u"url(" + raw + u")";
        return true;
    }
    /* Unquoted url(...) */
    bool has_bad_ie9 = false;
    for (size_t i = 0; i < inner.size(); i++) {
        char16_t c = inner[i];
        if (c == u'\\' && i + 1 < inner.size()) { i++; continue; }
        if (c == u'(' || c == u')' || c == u'"' || c == u'\'' || is_ws_u16(c)) {
            has_bad_ie9 = true;
            break;
        }
    }
    if (ie9) {
        if (has_bad_ie9) return false;
        out = u"url(\"" + inner + u"\")";
        return true;
    }
    /* Quirks mode: percent-encode '(' inside unquoted url(...) */
    std::u16string enc;
    enc.reserve(inner.size() + 8);
    for (char16_t c : inner) {
        if (c == u'(') enc.append(u"%28");
        else enc.push_back(c);
    }
    out = u"url(" + enc + u")";
    return true;
}

/* Normalize a single non-shorthand CSS property value.
 * Returns: 1 = accepted (out set), 0 = clear property, -1 = invalid (quirks: E_INVALIDARG, IE9: S_OK no-op). */
enum class NormRes { Clear = 0, Ok = 1, Invalid = -1 };

static NormRes normalize_single_prop(const std::u16string &css_name, const std::u16string &raw,
                                     bool from_numeric_var, bool ie9, std::u16string &out)
{
    std::u16string t = trim_u16(raw);
    if (t.empty()) return NormRes::Clear;
    std::u16string low = tt_u16_ascii_lower(t);

    /* Free-form properties preserved as-is (trimmed) */
    if (css_name == u"filter" || css_name == u"font-family" || css_name == u"behavior" ||
        css_name == u"quotes" || css_name == u"transform" || css_name == u"-ms-transform" ||
        css_name == u"transform-origin" || css_name == u"-ms-transform-origin" ||
        css_name == u"transition" || css_name == u"-ms-transition" ||
        css_name == u"animation" || css_name == u"-ms-animation" ||
        css_name == u"animation-name" || css_name == u"-ms-animation-name" ||
        css_name == u"box-shadow" || css_name == u"text-shadow" ||
        css_name == u"background-size" || css_name == u"content") {
        if (css_name == u"content" && (low == u"normal" || low == u"none")) {
            out = low; return NormRes::Ok;
        }
        out = t;
        return NormRes::Ok;
    }

    /* clip: rect(t, r, b, l) vs rect(t r b l) */
    if (css_name == u"clip") {
        if (low == u"auto" || low == u"inherit") { out = low; return NormRes::Ok; }
        if (low.size() > 5 && low.substr(0, 5) == u"rect(" && low.back() == u')') {
            std::u16string inner = low.substr(5, low.size() - 6);
            std::vector<std::u16string> parts;
            std::u16string cur;
            for (char16_t c : inner) {
                if (c == u',' || is_ws_u16(c)) {
                    if (!cur.empty()) { parts.push_back(cur); cur.clear(); }
                } else cur.push_back(c);
            }
            if (!cur.empty()) parts.push_back(cur);
            if (parts.size() == 4) {
                for (auto &p : parts) {
                    if (p == u"auto") continue;
                    double v = 0; size_t ep = 0;
                    if (parse_number_prefix(p, v, ep)) {
                        std::u16string u = p.substr(ep);
                        if (u.empty()) p = format_double_u16(v) + u"px";
                        else if (is_valid_length_unit(u)) p = format_double_u16(v) + u;
                        else return NormRes::Invalid;
                    } else return NormRes::Invalid;
                }
                const char16_t *sep = ie9 ? u", " : u" ";
                out = u"rect(" + parts[0] + sep + parts[1] + sep + parts[2] + sep + parts[3] + u")";
                return NormRes::Ok;
            }
        }
        return NormRes::Invalid;
    }

    /* background-image / list-style-image */
    if (css_name == u"background-image" || css_name == u"list-style-image") {
        if (low == u"none" || low == u"inherit") { out = low; return NormRes::Ok; }
        if (normalize_url_token(t, ie9, out)) return NormRes::Ok;
        return NormRes::Invalid;
    }

    /* z-index */
    if (css_name == u"z-index") {
        if (low == u"auto" || low == u"inherit") { out = low; return NormRes::Ok; }
        double v = 0; size_t ep = 0;
        if (parse_number_prefix(low, v, ep) && ep == low.size()) {
            out = format_double_u16((double)clamp_llround_to_long(v));
            return NormRes::Ok;
        }
        return NormRes::Invalid;
    }

    /* Unitless number properties: opacity, column-count, orphans, widows */
    if (css_name == u"opacity" || css_name == u"column-count" ||
        css_name == u"orphans" || css_name == u"widows" ||
        css_name == u"fill-opacity" || css_name == u"stop-opacity" || css_name == u"stroke-opacity") {
        if (low == u"auto" || low == u"inherit") { out = low; return NormRes::Ok; }
        double v = 0; size_t ep = 0;
        if (parse_number_prefix(low, v, ep) && ep == low.size()) {
            if (css_name == u"opacity") {
                if (v < 0.0) v = 0.0;
                if (v > 1.0) v = 1.0;
            }
            out = format_double_u16(v);
            return NormRes::Ok;
        }
        return NormRes::Invalid;
    }

    /* zoom */
    if (css_name == u"zoom") {
        if (low == u"normal" || low == u"inherit") { out = low; return NormRes::Ok; }
        double v = 0; size_t ep = 0;
        if (parse_number_prefix(low, v, ep) && v >= 0.0) {
            std::u16string u = low.substr(ep);
            if (u.empty()) { out = format_double_u16(v); return NormRes::Ok; }
            if (u == u"%") { out = format_double_u16(v) + u"%"; return NormRes::Ok; }
        }
        return NormRes::Invalid;
    }

    /* line-height */
    if (css_name == u"line-height") {
        if (low == u"normal" || low == u"inherit") { out = low; return NormRes::Ok; }
        double v = 0; size_t ep = 0;
        if (parse_number_prefix(low, v, ep) && v >= 0.0) {
            std::u16string u = low.substr(ep);
            if (u.empty()) { out = format_double_u16(v); return NormRes::Ok; }
            if (is_valid_length_unit(u)) { out = format_double_u16(v) + u; return NormRes::Ok; }
        }
        return NormRes::Invalid;
    }

    /* Enum-validated properties */
    if (css_name == u"font-weight") {
        static const char16_t *k[] = {
            u"normal", u"bold", u"bolder", u"lighter", u"inherit",
            u"100", u"200", u"300", u"400", u"500", u"600", u"700", u"800", u"900", nullptr
        };
        if (str_in_list(low, k)) { out = low; return NormRes::Ok; }
        return NormRes::Invalid;
    }
    if (css_name == u"font-style") {
        static const char16_t *k[] = { u"normal", u"italic", u"oblique", u"inherit", nullptr };
        if (str_in_list(low, k)) { out = low; return NormRes::Ok; }
        return NormRes::Invalid;
    }
    if (css_name == u"font-variant") {
        static const char16_t *k[] = { u"normal", u"small-caps", u"inherit", nullptr };
        if (str_in_list(low, k)) { out = low; return NormRes::Ok; }
        return NormRes::Invalid;
    }
    if (css_name == u"text-decoration") {
        static const char16_t *k[] = {
            u"none", u"underline", u"overline", u"line-through", u"blink", u"inherit", nullptr
        };
        auto toks = split_css_tokens(low);
        if (toks.empty()) return NormRes::Clear;
        std::u16string built;
        for (const auto &tk : toks) {
            if (!str_in_list(tk, k)) return NormRes::Invalid;
            if (!built.empty()) built.push_back(u' ');
            built += tk;
        }
        out = built;
        return NormRes::Ok;
    }
    if (css_name == u"overflow" || css_name == u"overflow-x" || css_name == u"overflow-y") {
        static const char16_t *k[] = { u"visible", u"hidden", u"scroll", u"auto", u"inherit", nullptr };
        if (str_in_list(low, k)) { out = low; return NormRes::Ok; }
        return NormRes::Invalid;
    }
    if (css_name == u"text-overflow") {
        static const char16_t *k[] = { u"clip", u"ellipsis", u"inherit", nullptr };
        if (str_in_list(low, k)) { out = low; return NormRes::Ok; }
        return NormRes::Invalid;
    }
    if (css_name == u"background-repeat") {
        static const char16_t *k[] = { u"repeat", u"repeat-x", u"repeat-y", u"no-repeat", u"inherit", nullptr };
        if (str_in_list(low, k)) { out = low; return NormRes::Ok; }
        return NormRes::Invalid;
    }
    if (css_name == u"background-attachment") {
        static const char16_t *k[] = { u"scroll", u"fixed", u"local", u"inherit", nullptr };
        if (str_in_list(low, k)) { out = low; return NormRes::Ok; }
        return NormRes::Invalid;
    }
    if (css_name == u"border-top-style" || css_name == u"border-right-style" ||
        css_name == u"border-bottom-style" || css_name == u"border-left-style" ||
        css_name == u"outline-style" || css_name == u"column-rule-style") {
        if (is_border_style_kw(low)) { out = low; return NormRes::Ok; }
        return NormRes::Invalid;
    }
    if (css_name == u"position") {
        static const char16_t *k[] = { u"static", u"relative", u"absolute", u"fixed", u"inherit", nullptr };
        if (str_in_list(low, k)) { out = low; return NormRes::Ok; }
        return NormRes::Invalid;
    }
    if (css_name == u"float") {
        static const char16_t *k[] = { u"none", u"left", u"right", u"inherit", nullptr };
        if (str_in_list(low, k)) { out = low; return NormRes::Ok; }
        return NormRes::Invalid;
    }
    if (css_name == u"clear") {
        static const char16_t *k[] = { u"none", u"left", u"right", u"both", u"inherit", nullptr };
        if (str_in_list(low, k)) { out = low; return NormRes::Ok; }
        return NormRes::Invalid;
    }
    if (css_name == u"direction") {
        static const char16_t *k[] = { u"ltr", u"rtl", u"inherit", nullptr };
        if (str_in_list(low, k)) { out = low; return NormRes::Ok; }
        return NormRes::Invalid;
    }
    if (css_name == u"visibility") {
        static const char16_t *k[] = { u"visible", u"hidden", u"collapse", u"inherit", nullptr };
        if (str_in_list(low, k)) { out = low; return NormRes::Ok; }
        return NormRes::Invalid;
    }
    if (css_name == u"table-layout") {
        static const char16_t *k[] = { u"auto", u"fixed", u"inherit", nullptr };
        if (str_in_list(low, k)) { out = low; return NormRes::Ok; }
        return NormRes::Invalid;
    }
    if (css_name == u"border-collapse") {
        static const char16_t *k[] = { u"separate", u"collapse", u"inherit", nullptr };
        if (str_in_list(low, k)) { out = low; return NormRes::Ok; }
        return NormRes::Invalid;
    }
    if (css_name == u"white-space") {
        static const char16_t *k[] = { u"normal", u"pre", u"nowrap", u"pre-wrap", u"pre-line", u"inherit", nullptr };
        if (str_in_list(low, k)) { out = low; return NormRes::Ok; }
        return NormRes::Invalid;
    }
    if (css_name == u"text-transform") {
        static const char16_t *k[] = { u"none", u"capitalize", u"uppercase", u"lowercase", u"inherit", nullptr };
        if (str_in_list(low, k)) { out = low; return NormRes::Ok; }
        return NormRes::Invalid;
    }
    if (css_name == u"text-align") {
        static const char16_t *k[] = { u"left", u"right", u"center", u"justify", u"inherit", nullptr };
        if (str_in_list(low, k)) { out = low; return NormRes::Ok; }
        return NormRes::Invalid;
    }
    if (css_name == u"page-break-before" || css_name == u"page-break-after") {
        static const char16_t *k[] = { u"auto", u"always", u"avoid", u"left", u"right", u"inherit", nullptr };
        if (str_in_list(low, k)) { out = low; return NormRes::Ok; }
        return NormRes::Invalid;
    }
    if (css_name == u"box-sizing") {
        static const char16_t *k[] = { u"content-box", u"border-box", u"inherit", nullptr };
        if (str_in_list(low, k)) { out = low; return NormRes::Ok; }
        return NormRes::Invalid;
    }
    if (css_name == u"word-wrap") {
        static const char16_t *k[] = { u"normal", u"break-word", u"inherit", nullptr };
        if (str_in_list(low, k)) { out = low; return NormRes::Ok; }
        return NormRes::Invalid;
    }
    if (css_name == u"background-clip" || css_name == u"background-origin") {
        static const char16_t *k[] = { u"border-box", u"padding-box", u"content-box", u"inherit", nullptr };
        if (str_in_list(low, k)) { out = low; return NormRes::Ok; }
        return NormRes::Invalid;
    }
    if (css_name == u"list-style-position") {
        static const char16_t *k[] = { u"inside", u"outside", u"inherit", nullptr };
        if (str_in_list(low, k)) { out = low; return NormRes::Ok; }
        return NormRes::Invalid;
    }
    if (css_name == u"column-fill") {
        static const char16_t *k[] = { u"auto", u"balance", u"inherit", nullptr };
        if (str_in_list(low, k)) { out = low; return NormRes::Ok; }
        return NormRes::Invalid;
    }
    if (css_name == u"column-span") {
        static const char16_t *k[] = { u"none", u"all", u"1", u"inherit", nullptr };
        if (str_in_list(low, k)) { out = low; return NormRes::Ok; }
        return NormRes::Invalid;
    }

    /* Length / dimension properties */
    auto is_len_prop = [&]() -> bool {
        return css_name == u"margin-top" || css_name == u"margin-right" ||
               css_name == u"margin-bottom" || css_name == u"margin-left" ||
               css_name == u"padding-top" || css_name == u"padding-right" ||
               css_name == u"padding-bottom" || css_name == u"padding-left" ||
               css_name == u"top" || css_name == u"left" || css_name == u"right" || css_name == u"bottom" ||
               css_name == u"width" || css_name == u"height" ||
               css_name == u"min-width" || css_name == u"max-width" ||
               css_name == u"min-height" || css_name == u"max-height" ||
               css_name == u"font-size" || css_name == u"text-indent" ||
               css_name == u"vertical-align" || css_name == u"letter-spacing" ||
               css_name == u"word-spacing" ||
               css_name == u"border-top-width" || css_name == u"border-right-width" ||
               css_name == u"border-bottom-width" || css_name == u"border-left-width" ||
               css_name == u"outline-width" || css_name == u"column-rule-width" ||
               css_name == u"background-position-x" || css_name == u"background-position-y" ||
               css_name == u"column-gap" || css_name == u"column-width" || css_name == u"perspective";
    };
    if (is_len_prop()) {
        /* Property-specific keywords */
        if (low == u"inherit") { out = low; return NormRes::Ok; }
        if ((css_name == u"margin-top" || css_name == u"margin-right" || css_name == u"margin-bottom" ||
             css_name == u"margin-left" || css_name == u"top" || css_name == u"left" ||
             css_name == u"right" || css_name == u"bottom" || css_name == u"width" ||
             css_name == u"height" || css_name == u"column-width") && low == u"auto") {
            out = low; return NormRes::Ok;
        }
        if ((css_name == u"max-width" || css_name == u"max-height" || css_name == u"perspective") &&
            low == u"none") {
            out = low; return NormRes::Ok;
        }
        if ((css_name == u"letter-spacing" || css_name == u"word-spacing" || css_name == u"column-gap") &&
            low == u"normal") {
            out = low; return NormRes::Ok;
        }
        if (css_name == u"border-top-width" || css_name == u"border-right-width" ||
            css_name == u"border-bottom-width" || css_name == u"border-left-width" ||
            css_name == u"outline-width" || css_name == u"column-rule-width") {
            if (low == u"thin" || low == u"medium" || low == u"thick") { out = low; return NormRes::Ok; }
        }
        if (css_name == u"vertical-align") {
            static const char16_t *k[] = {
                u"baseline", u"sub", u"super", u"top", u"text-top", u"middle", u"bottom", u"text-bottom", u"auto", nullptr
            };
            if (str_in_list(low, k)) { out = low; return NormRes::Ok; }
        }
        if (css_name == u"background-position-x" || css_name == u"background-position-y") {
            static const char16_t *k[] = { u"left", u"center", u"right", u"top", u"bottom", nullptr };
            if (str_in_list(low, k)) { out = low; return NormRes::Ok; }
        }
        if (css_name == u"font-size") {
            static const char16_t *k[] = {
                u"xx-small", u"x-small", u"small", u"medium", u"large", u"x-large", u"xx-large",
                u"smaller", u"larger", nullptr
            };
            if (str_in_list(low, k)) { out = low; return NormRes::Ok; }
        }
        double v = 0.0; size_t ep = 0;
        if (parse_number_prefix(low, v, ep)) {
            std::u16string u = low.substr(ep);
            if (u.empty()) {
                if (!ie9) {
                    out = format_double_u16(v) + u"px";
                    return NormRes::Ok;
                }
                /* In IE9+ standards mode, unitless non-zero lengths (and numeric VARIANTs) are ignored */
                if (!from_numeric_var && v == 0.0) {
                    out = u"0px";
                    return NormRes::Ok;
                }
                return NormRes::Invalid;
            }
            if (is_valid_length_unit(u)) {
                out = format_double_u16(v) + u;
                return NormRes::Ok;
            }
        }
        return NormRes::Invalid;
    }

    /* Default: store lowercased for keywords/colors */
    out = low;
    return NormRes::Ok;
}

/* Shared shorthand property lookup over any raw-property resolver (CssStyleStore or cascaded rules). */
template <typename RawLookup>
static bool resolve_4side_via_raw(const char16_t *t_p, const char16_t *r_p, const char16_t *b_p, const char16_t *l_p,
                                  const RawLookup &get_raw, std::u16string &out)
{
    std::u16string t, r, b, l;
    if (!get_raw(t_p, t) || !get_raw(r_p, r) || !get_raw(b_p, b) || !get_raw(l_p, l)) return false;
    if (t == r && r == b && b == l) { out = t; return true; }
    if (t == b && r == l) { out = t + u" " + r; return true; }
    if (r == l) { out = t + u" " + r + u" " + b; return true; }
    out = t + u" " + r + u" " + b + u" " + l;
    return true;
}

template <typename RawLookup>
static bool resolve_border_side_via_raw(const char16_t *w_p, const char16_t *s_p, const char16_t *c_p,
                                        const RawLookup &get_raw, std::u16string &out)
{
    std::u16string w, s, c;
    bool hw = get_raw(w_p, w), hs = get_raw(s_p, s), hc = get_raw(c_p, c);
    if (!hw && !hs && !hc) return false;
    out.clear();
    if (hw) out += w;
    if (hs) { if (!out.empty()) out.push_back(u' '); out += s; }
    if (hc) { if (!out.empty()) out.push_back(u' '); out += c; }
    return true;
}

template <typename RawLookup>
static bool resolve_prop_via_raw(const std::u16string &css_name, bool ie9,
                                 const RawLookup &get_raw, std::u16string &out)
{
    if (css_name == u"margin")
        return resolve_4side_via_raw(u"margin-top", u"margin-right", u"margin-bottom", u"margin-left", get_raw, out);
    if (css_name == u"padding")
        return resolve_4side_via_raw(u"padding-top", u"padding-right", u"padding-bottom", u"padding-left", get_raw, out);
    if (css_name == u"border-width")
        return resolve_4side_via_raw(u"border-top-width", u"border-right-width", u"border-bottom-width", u"border-left-width", get_raw, out);
    if (css_name == u"border-style")
        return resolve_4side_via_raw(u"border-top-style", u"border-right-style", u"border-bottom-style", u"border-left-style", get_raw, out);
    if (css_name == u"border-color")
        return resolve_4side_via_raw(u"border-top-color", u"border-right-color", u"border-bottom-color", u"border-left-color", get_raw, out);
    if (css_name == u"border-top")
        return resolve_border_side_via_raw(u"border-top-width", u"border-top-style", u"border-top-color", get_raw, out);
    if (css_name == u"border-right")
        return resolve_border_side_via_raw(u"border-right-width", u"border-right-style", u"border-right-color", get_raw, out);
    if (css_name == u"border-bottom")
        return resolve_border_side_via_raw(u"border-bottom-width", u"border-bottom-style", u"border-bottom-color", get_raw, out);
    if (css_name == u"border-left")
        return resolve_border_side_via_raw(u"border-left-width", u"border-left-style", u"border-left-color", get_raw, out);
    if (css_name == u"border") {
        std::u16string t, r, b, l;
        if (resolve_border_side_via_raw(u"border-top-width", u"border-top-style", u"border-top-color", get_raw, t) &&
            resolve_border_side_via_raw(u"border-right-width", u"border-right-style", u"border-right-color", get_raw, r) &&
            resolve_border_side_via_raw(u"border-bottom-width", u"border-bottom-style", u"border-bottom-color", get_raw, b) &&
            resolve_border_side_via_raw(u"border-left-width", u"border-left-style", u"border-left-color", get_raw, l) &&
            t == r && r == b && b == l) {
            out = t;
            return true;
        }
        return false;
    }
    if (css_name == u"outline")
        return resolve_border_side_via_raw(u"outline-width", u"outline-style", u"outline-color", get_raw, out);
    if (css_name == u"column-rule")
        return resolve_border_side_via_raw(u"column-rule-width", u"column-rule-style", u"column-rule-color", get_raw, out);
    if (css_name == u"background-position") {
        std::u16string px, py;
        bool hx = get_raw(u"background-position-x", px);
        bool hy = get_raw(u"background-position-y", py);
        if (!hx && !hy) return false;
        out = (hx ? px : u"0%") + u" " + (hy ? py : u"0%");
        return true;
    }
    if (css_name == u"background") {
        std::u16string col, img, rep, att, px, py;
        bool hcol = get_raw(u"background-color", col);
        bool himg = get_raw(u"background-image", img);
        bool hrep = get_raw(u"background-repeat", rep);
        bool hatt = get_raw(u"background-attachment", att);
        bool hpx  = get_raw(u"background-position-x", px);
        bool hpy  = get_raw(u"background-position-y", py);
        if (!hcol && !himg && !hrep && !hatt && !hpx && !hpy) return false;
        out.clear();
        auto app = [&](const std::u16string &s) { if (!s.empty()) { if (!out.empty()) out.push_back(u' '); out += s; } };
        if (hcol) app(col);
        if (himg) app(img);
        if (hrep) app(rep);
        if (hatt) app(att);
        if (hpx || hpy) { app(hpx ? px : u"0%"); app(hpy ? py : u"0%"); }
        return !out.empty();
    }
    if (css_name == u"list-style") {
        std::u16string ty, pos, im;
        bool hty = get_raw(u"list-style-type", ty);
        bool hpos = get_raw(u"list-style-position", pos);
        bool him = get_raw(u"list-style-image", im);
        if (!hty && !hpos && !him) return false;
        out.clear();
        auto app = [&](const std::u16string &s) { if (!s.empty()) { if (!out.empty()) out.push_back(u' '); out += s; } };
        if (hty) app(ty);
        if (hpos) app(pos);
        /* In IE9+ standards mode, default list-style-image: none is omitted when type/position is set */
        if (him && (!ie9 || im != u"none" || (!hty && !hpos))) app(im);
        return !out.empty();
    }
    return get_raw(css_name, out);
}

/* ---- CssStyleStore ---- */
struct CssDecl {
    std::u16string prop; /* lowercase canonical CSS name */
    std::u16string val;
    bool important = false;
};

struct CssStyleStore {
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<CssDecl> decls_;
    std::unordered_map<std::u16string, size_t> prop_index_;
    std::unordered_set<std::u16string> *removed_tracker_ = nullptr;
    std::unordered_map<std::u16string, std::shared_ptr<VariantBox>> expandos_;

    bool get_raw_locked(const std::u16string &prop, std::u16string &out, bool *imp = nullptr) const
    {
        auto it = prop_index_.find(prop);
        if (it == prop_index_.end()) return false;
        const auto &d = decls_[it->second];
        if (!tt::try_str_reserve(out, d.val.size())) return false;
        out = d.val;
        if (imp) *imp = d.important;
        return true;
    }

    void set_raw_locked(const std::u16string &prop, const std::u16string &val, bool imp = false)
    {
        if (removed_tracker_) removed_tracker_->erase(prop);
        auto it = prop_index_.find(prop);
        if (it != prop_index_.end()) {
            if (!tt::try_str_reset_resize(decls_[it->second].val, val.size())) return;
            if (!val.empty()) memcpy(&decls_[it->second].val[0], val.data(), val.size() * sizeof(char16_t));
            decls_[it->second].important = imp;
            return;
        }
        if (decls_.size() == SIZE_MAX || !tt::try_vec_grow(decls_, decls_.size() + 1u)) return;
        CssDecl d{};
        if (!tt::try_str_reserve(d.prop, prop.size()) || !tt::try_str_reserve(d.val, val.size())) return;
        d.prop = prop;
        d.val = val;
        d.important = imp;
        size_t pb = (d.prop.size() + 1u) * sizeof(char16_t);
        if (!tt::try_hash_insert_probe(prop_index_, pb)) return;
        size_t idx = decls_.size();
        decls_.push_back(std::move(d));
        prop_index_.emplace(decls_.back().prop, idx);
    }

    bool remove_raw_locked(const std::u16string &prop)
    {
        if (removed_tracker_ && removed_tracker_->find(prop) == removed_tracker_->end() &&
            tt::try_hash_insert_probe(*removed_tracker_, (prop.size() + 1u) * sizeof(char16_t)))
            removed_tracker_->insert(prop);
        auto it = prop_index_.find(prop);
        if (it == prop_index_.end()) return false;
        size_t idx = it->second;
        prop_index_.erase(it);
        decls_.erase(decls_.begin() + (ptrdiff_t)idx);
        for (size_t i = idx; i < decls_.size(); i++) {
            auto pit = prop_index_.find(decls_[i].prop);
            if (pit != prop_index_.end()) pit->second = i;
        }
        return true;
    }

    HRESULT set_4side_locked(const char16_t *t_p, const char16_t *r_p, const char16_t *b_p, const char16_t *l_p,
                             const std::u16string &raw, bool ie9, bool imp)
    {
        std::u16string trimmed = trim_u16(raw);
        if (trimmed.empty()) {
            remove_raw_locked(t_p); remove_raw_locked(r_p);
            remove_raw_locked(b_p); remove_raw_locked(l_p);
            return S_OK;
        }
        auto toks = split_css_tokens(trimmed);
        if (toks.empty()) return ie9 ? S_OK : E_INVALIDARG;
        if (toks.size() > 4) return S_OK;
        std::u16string norm[4];
        const char16_t *ps[4] = { t_p, r_p, b_p, l_p };
        for (size_t i = 0; i < toks.size(); i++) {
            NormRes nr = normalize_single_prop(ps[i], toks[i], false, ie9, norm[i]);
            if (nr != NormRes::Ok) return ie9 ? S_OK : E_INVALIDARG;
        }
        std::u16string v[4];
        if (toks.size() == 1)      { v[0] = v[1] = v[2] = v[3] = norm[0]; }
        else if (toks.size() == 2) { v[0] = v[2] = norm[0]; v[1] = v[3] = norm[1]; }
        else if (toks.size() == 3) { v[0] = norm[0]; v[1] = v[3] = norm[1]; v[2] = norm[2]; }
        else                       { v[0] = norm[0]; v[1] = norm[1]; v[2] = norm[2]; v[3] = norm[3]; }
        for (int i = 0; i < 4; i++) set_raw_locked(ps[i], v[i], imp);
        return S_OK;
    }

    HRESULT set_border_side_locked(const char16_t *w_p, const char16_t *s_p, const char16_t *c_p,
                                   const std::u16string &raw, bool ie9, bool imp)
    {
        std::u16string trimmed = trim_u16(raw);
        if (trimmed.empty()) {
            remove_raw_locked(w_p); remove_raw_locked(s_p); remove_raw_locked(c_p);
            return S_OK;
        }
        auto toks = split_css_tokens(trimmed);
        std::u16string wv, sv, cv;
        bool hw = false, hs = false, hc = false;
        for (const auto &tk : toks) {
            std::u16string low = tt_u16_ascii_lower(tk), norm;
            if (!hs && is_border_style_kw(low)) { sv = low; hs = true; }
            else if (!hw && is_border_width_tok(tk, ie9, norm)) { wv = norm; hw = true; }
            else if (!hc) { cv = low; hc = true; }
            else return ie9 ? S_OK : E_INVALIDARG;
        }
        if (hw) set_raw_locked(w_p, wv, imp); else remove_raw_locked(w_p);
        if (hs) set_raw_locked(s_p, sv, imp); else remove_raw_locked(s_p);
        if (hc) set_raw_locked(c_p, cv, imp); else remove_raw_locked(c_p);
        return S_OK;
    }

    /* High-level property setter (handles shorthands + single props) */
    HRESULT set_prop_locked(const std::u16string &css_name, const std::u16string &raw,
                            bool from_numeric_var, bool ie9, bool imp = false)
    {
        if (css_name == u"margin")
            return set_4side_locked(u"margin-top", u"margin-right", u"margin-bottom", u"margin-left", raw, ie9, imp);
        if (css_name == u"padding")
            return set_4side_locked(u"padding-top", u"padding-right", u"padding-bottom", u"padding-left", raw, ie9, imp);
        if (css_name == u"border-width")
            return set_4side_locked(u"border-top-width", u"border-right-width", u"border-bottom-width", u"border-left-width", raw, ie9, imp);
        if (css_name == u"border-style")
            return set_4side_locked(u"border-top-style", u"border-right-style", u"border-bottom-style", u"border-left-style", raw, ie9, imp);
        if (css_name == u"border-color")
            return set_4side_locked(u"border-top-color", u"border-right-color", u"border-bottom-color", u"border-left-color", raw, ie9, imp);
        if (css_name == u"border-top")
            return set_border_side_locked(u"border-top-width", u"border-top-style", u"border-top-color", raw, ie9, imp);
        if (css_name == u"border-right")
            return set_border_side_locked(u"border-right-width", u"border-right-style", u"border-right-color", raw, ie9, imp);
        if (css_name == u"border-bottom")
            return set_border_side_locked(u"border-bottom-width", u"border-bottom-style", u"border-bottom-color", raw, ie9, imp);
        if (css_name == u"border-left")
            return set_border_side_locked(u"border-left-width", u"border-left-style", u"border-left-color", raw, ie9, imp);
        if (css_name == u"border") {
            HRESULT hr = set_border_side_locked(u"border-top-width", u"border-top-style", u"border-top-color", raw, ie9, imp);
            if (hr < 0) return hr;
            set_border_side_locked(u"border-right-width", u"border-right-style", u"border-right-color", raw, ie9, imp);
            set_border_side_locked(u"border-bottom-width", u"border-bottom-style", u"border-bottom-color", raw, ie9, imp);
            set_border_side_locked(u"border-left-width", u"border-left-style", u"border-left-color", raw, ie9, imp);
            return S_OK;
        }
        if (css_name == u"outline")
            return set_border_side_locked(u"outline-width", u"outline-style", u"outline-color", raw, ie9, imp);
        if (css_name == u"column-rule")
            return set_border_side_locked(u"column-rule-width", u"column-rule-style", u"column-rule-color", raw, ie9, imp);

        if (css_name == u"background-position") {
            std::u16string trimmed = trim_u16(raw);
            if (trimmed.empty()) {
                remove_raw_locked(u"background-position-x");
                remove_raw_locked(u"background-position-y");
                return S_OK;
            }
            auto toks = split_css_tokens(trimmed);
            if (toks.empty() || toks.size() > 2) return ie9 ? S_OK : E_INVALIDARG;
            std::u16string nx, ny;
            if (normalize_single_prop(u"background-position-x", toks[0], false, ie9, nx) != NormRes::Ok)
                return ie9 ? S_OK : E_INVALIDARG;
            if (toks.size() == 2) {
                if (normalize_single_prop(u"background-position-y", toks[1], false, ie9, ny) != NormRes::Ok)
                    return ie9 ? S_OK : E_INVALIDARG;
            } else {
                ny = u"center";
            }
            set_raw_locked(u"background-position-x", nx, imp);
            set_raw_locked(u"background-position-y", ny, imp);
            return S_OK;
        }

        if (css_name == u"background") {
            std::u16string trimmed = trim_u16(raw);
            if (trimmed.empty()) {
                remove_raw_locked(u"background-color");
                remove_raw_locked(u"background-image");
                remove_raw_locked(u"background-repeat");
                remove_raw_locked(u"background-attachment");
                remove_raw_locked(u"background-position-x");
                remove_raw_locked(u"background-position-y");
                return S_OK;
            }
            /* Check for url(...) directly (may contain spaces in quirks mode) */
            std::u16string low = tt_u16_ascii_lower(trimmed);
            if (low.size() >= 5 && low.substr(0, 4) == u"url(" && low.back() == u')') {
                std::u16string nu;
                if (!normalize_url_token(trimmed, ie9, nu)) return S_OK; /* invalid url in IE9: keep prior */
                remove_raw_locked(u"background-color");
                set_raw_locked(u"background-image", nu, imp);
                remove_raw_locked(u"background-repeat");
                remove_raw_locked(u"background-attachment");
                remove_raw_locked(u"background-position-x");
                remove_raw_locked(u"background-position-y");
                return S_OK;
            }
            auto toks = split_css_tokens(trimmed);
            std::u16string col, img, rep, att, px, py;
            bool hcol = false, himg = false, hrep = false, hatt = false, hpx = false, hpy = false;
            for (const auto &tk : toks) {
                std::u16string l = tt_u16_ascii_lower(tk), norm;
                if (!himg && l.size() >= 5 && l.substr(0, 4) == u"url(" && l.back() == u')') {
                    if (!normalize_url_token(tk, ie9, norm)) return S_OK;
                    img = norm; himg = true;
                } else if (!himg && l == u"none") {
                    img = u"none"; himg = true;
                } else if (!hrep && (l == u"repeat" || l == u"repeat-x" || l == u"repeat-y" || l == u"no-repeat")) {
                    rep = l; hrep = true;
                } else if (!hatt && (l == u"scroll" || l == u"fixed" || l == u"local")) {
                    att = l; hatt = true;
                } else if (!hpx && (l == u"left" || l == u"center" || l == u"right" || l == u"top" || l == u"bottom" ||
                                    (tk[0] >= u'0' && tk[0] <= u'9') || tk[0] == u'-')) {
                    if (normalize_single_prop(u"background-position-x", tk, false, ie9, norm) == NormRes::Ok) {
                        px = norm; hpx = true;
                    }
                } else if (hpx && !hpy && (l == u"left" || l == u"center" || l == u"right" || l == u"top" || l == u"bottom" ||
                                           (tk[0] >= u'0' && tk[0] <= u'9') || tk[0] == u'-')) {
                    if (normalize_single_prop(u"background-position-y", tk, false, ie9, norm) == NormRes::Ok) {
                        py = norm; hpy = true;
                    }
                } else if (!hcol) {
                    col = l; hcol = true;
                }
            }
            if (hcol) set_raw_locked(u"background-color", col, imp); else remove_raw_locked(u"background-color");
            if (himg) set_raw_locked(u"background-image", img, imp); else remove_raw_locked(u"background-image");
            if (hrep) set_raw_locked(u"background-repeat", rep, imp); else remove_raw_locked(u"background-repeat");
            if (hatt) set_raw_locked(u"background-attachment", att, imp); else remove_raw_locked(u"background-attachment");
            if (hpx)  set_raw_locked(u"background-position-x", px, imp); else remove_raw_locked(u"background-position-x");
            if (hpy)  set_raw_locked(u"background-position-y", py, imp); else remove_raw_locked(u"background-position-y");
            return S_OK;
        }

        if (css_name == u"list-style") {
            std::u16string trimmed = trim_u16(raw);
            if (trimmed.empty()) {
                remove_raw_locked(u"list-style-type");
                remove_raw_locked(u"list-style-position");
                remove_raw_locked(u"list-style-image");
                return S_OK;
            }
            auto toks = split_css_tokens(trimmed);
            std::u16string ty, pos, im;
            bool hty = false, hpos = false, him = false;
            for (const auto &tk : toks) {
                std::u16string l = tt_u16_ascii_lower(tk), norm;
                if (!hpos && (l == u"inside" || l == u"outside")) { pos = l; hpos = true; }
                else if (!him && l.size() >= 5 && l.substr(0, 4) == u"url(" && l.back() == u')') {
                    if (normalize_url_token(tk, ie9, norm)) { im = norm; him = true; }
                } else if (!him && l == u"none" && hty) { im = u"none"; him = true; }
                else if (!hty) { ty = l; hty = true; }
                else if (!him && l == u"none") { im = u"none"; him = true; }
            }
            if (hty) set_raw_locked(u"list-style-type", ty, imp); else remove_raw_locked(u"list-style-type");
            if (hpos) set_raw_locked(u"list-style-position", pos, imp); else remove_raw_locked(u"list-style-position");
            if (him) set_raw_locked(u"list-style-image", im, imp); else remove_raw_locked(u"list-style-image");
            return S_OK;
        }

        if (css_name == u"animation") {
            std::u16string trimmed = trim_u16(raw);
            if (trimmed.empty()) {
                remove_raw_locked(u"animation");
                remove_raw_locked(u"animation-name");
                return S_OK;
            }
            set_raw_locked(u"animation", trimmed, imp);
            auto toks = split_css_tokens(trimmed);
            if (!toks.empty()) set_raw_locked(u"animation-name", toks[0], imp);
            return S_OK;
        }

        if (css_name == u"overflow") {
            std::u16string norm;
            NormRes nr = normalize_single_prop(css_name, raw, from_numeric_var, ie9, norm);
            if (nr == NormRes::Clear) {
                remove_raw_locked(u"overflow");
                remove_raw_locked(u"overflow-x");
                remove_raw_locked(u"overflow-y");
                return S_OK;
            }
            if (nr == NormRes::Invalid) return ie9 ? S_OK : E_INVALIDARG;
            set_raw_locked(u"overflow", norm, imp);
            set_raw_locked(u"overflow-x", norm, imp);
            set_raw_locked(u"overflow-y", norm, imp);
            return S_OK;
        }

        std::u16string norm;
        NormRes nr = normalize_single_prop(css_name, raw, from_numeric_var, ie9, norm);
        if (nr == NormRes::Clear) {
            remove_raw_locked(css_name);
            return S_OK;
        }
        if (nr == NormRes::Invalid) {
            /* Trident quirks mode: invalid text-decoration clears prior value and returns E_INVALIDARG */
            if (!ie9 && css_name == u"text-decoration") remove_raw_locked(css_name);
            return ie9 ? S_OK : E_INVALIDARG;
        }
        set_raw_locked(css_name, norm, imp);
        return S_OK;
    }

    bool get_prop_locked(const std::u16string &css_name, bool ie9, std::u16string &out) const
    {
        return resolve_prop_via_raw(css_name, ie9,
            [&](const std::u16string &p, std::u16string &v) { return get_raw_locked(p, v); }, out);
    }

    void parse_css_text_locked(const std::u16string &css, bool ie9, bool clear_first)
    {
        if (clear_first) { decls_.clear(); prop_index_.clear(); }
        size_t i = 0, n = css.size();
        while (i < n) {
            /* Skip whitespace and comments */
            while (i < n) {
                if (is_ws_u16(css[i]) || css[i] == u';') { i++; continue; }
                if (i + 1 < n && css[i] == u'/' && css[i + 1] == u'*') {
                    size_t end = css.find(u"*/", i + 2);
                    i = (end == std::u16string::npos) ? n : end + 2;
                    continue;
                }
                break;
            }
            if (i >= n) break;
            /* Read property name up to ':' or ';' */
            size_t ns = i;
            while (i < n && css[i] != u':' && css[i] != u';') i++;
            if (i >= n || css[i] != u':') { if (i < n) i++; continue; }
            std::u16string pname = camel_to_css_name(css.substr(ns, i - ns));
            i++; /* skip ':' */
            /* Read value up to ';' respecting quotes and parentheses */
            size_t vs = i;
            int paren = 0;
            char16_t quote = 0;
            while (i < n) {
                char16_t c = css[i];
                if (quote) {
                    if (c == u'\\' && i + 1 < n) { i += 2; continue; }
                    if (c == quote) quote = 0;
                } else {
                    if (c == u'"' || c == u'\'') quote = c;
                    else if (c == u'(') paren++;
                    else if (c == u')' && paren > 0) paren--;
                    else if (c == u';' && (paren == 0 || (i > vs && css[i - 1] == u')'))) break;
                }
                i++;
            }
            std::u16string val = trim_u16(css.substr(vs, i - vs));
            if (i < n && css[i] == u';') i++;
            bool imp = false;
            std::u16string vlow = tt_u16_ascii_lower(val);
            size_t bang = vlow.rfind(u"!important");
            if (bang != std::u16string::npos && trim_u16(vlow.substr(bang + 10)).empty()) {
                imp = true;
                val = trim_u16(val.substr(0, bang));
            }
            if (!pname.empty() && !val.empty()) {
                set_prop_locked(pname, val, false, ie9, imp);
            }
        }
    }

    std::u16string serialize_css_text_locked(bool ie9) const
    {
        if (decls_.empty()) return {};
        size_t need = 0;
        for (size_t i = 0; i < decls_.size(); i++) {
            size_t add = (i > 0 ? 2u : 0u) + 2u + (decls_[i].important ? 11u : 0u);
            if (__builtin_add_overflow(need, add, &need) ||
                __builtin_add_overflow(need, decls_[i].prop.size(), &need) ||
                __builtin_add_overflow(need, decls_[i].val.size(), &need))
                return {};
        }
        if (ie9 && __builtin_add_overflow(need, (size_t)1u, &need)) return {};
        std::u16string out;
        if (!tt::try_str_reserve(out, need)) return {};
        for (size_t i = 0; i < decls_.size(); i++) {
            if (i > 0) out += u"; ";
            if (ie9) {
                out += decls_[i].prop;
            } else {
                for (char16_t ch : decls_[i].prop)
                    out.push_back((ch >= u'a' && ch <= u'z') ? (char16_t)(ch - u'a' + u'A') : ch);
            }
            out += u": ";
            out += decls_[i].val;
            if (decls_[i].important) out += u" !important";
        }
        if (ie9 && !out.empty()) out.push_back(u';');
        return out;
    }
};

std::shared_ptr<CssStyleStore> tt_mshtml_create_style_store()
{
    return tt::try_make_shared<CssStyleStore>();
}

void tt_mshtml_style_store_sync_from_attr(const std::shared_ptr<CssStyleStore> &store,
                                          const std::u16string &css, bool ie9)
{
    if (!store) return;
    pthread_mutex_lock(&store->mu_);
    store->parse_css_text_locked(css, ie9, true);
    pthread_mutex_unlock(&store->mu_);
}

std::u16string tt_mshtml_style_store_serialize(const std::shared_ptr<CssStyleStore> &store, bool ie9)
{
    if (!store) return {};
    pthread_mutex_lock(&store->mu_);
    std::u16string s = store->serialize_css_text_locked(ie9);
    pthread_mutex_unlock(&store->mu_);
    return s;
}

/* ---- Exact Windows SDK mshtml.idl Style Interfaces ---- */

struct IDispatchEx_s : IDispatch {
    virtual HRESULT WINAPI GetDispID(BSTR bstrName, DWORD grfdex, DISPID *pid) = 0;
    virtual HRESULT WINAPI InvokeEx(DISPID id, LCID lcid, WORD wFlags, DISPPARAMS *pdp,
                                    VARIANT *pvarRes, EXCEPINFO *pei, void *pspCaller) = 0;
    virtual HRESULT WINAPI DeleteMemberByName(BSTR bstrName, DWORD grfdex) = 0;
    virtual HRESULT WINAPI DeleteMemberByDispID(DISPID id) = 0;
    virtual HRESULT WINAPI GetMemberProperties(DISPID id, DWORD grfdexFetch, DWORD *pgrfdex) = 0;
    virtual HRESULT WINAPI GetMemberName(DISPID id, BSTR *pbstrName) = 0;
    virtual HRESULT WINAPI GetNextDispID(DWORD grfdex, DISPID id, DISPID *pid) = 0;
    virtual HRESULT WINAPI GetNameSpaceParent(tt::IUnknown **ppunk) = 0;
};

#define TT_ST1_PROPS(P_B, P_V, P_BOOL, P_GB, P_L, P_F) \
    P_B(fontFamily) P_B(fontStyle) P_B(fontVariant) P_B(fontWeight) P_V(fontSize) P_B(font) \
    P_V(color) P_B(background) P_V(backgroundColor) P_B(backgroundImage) P_B(backgroundRepeat) P_B(backgroundAttachment) \
    P_B(backgroundPosition) P_V(backgroundPositionX) P_V(backgroundPositionY) P_V(wordSpacing) P_V(letterSpacing) P_B(textDecoration) \
    P_BOOL(textDecorationNone) P_BOOL(textDecorationUnderline) P_BOOL(textDecorationOverline) P_BOOL(textDecorationLineThrough) P_BOOL(textDecorationBlink) P_V(verticalAlign) \
    P_B(textTransform) P_B(textAlign) P_V(textIndent) P_V(lineHeight) P_V(marginTop) P_V(marginRight) \
    P_V(marginBottom) P_V(marginLeft) P_B(margin) P_V(paddingTop) P_V(paddingRight) P_V(paddingBottom) \
    P_V(paddingLeft) P_B(padding) P_B(border) P_B(borderTop) P_B(borderRight) P_B(borderBottom) \
    P_B(borderLeft) P_B(borderColor) P_V(borderTopColor) P_V(borderRightColor) P_V(borderBottomColor) P_V(borderLeftColor) \
    P_B(borderWidth) P_V(borderTopWidth) P_V(borderRightWidth) P_V(borderBottomWidth) P_V(borderLeftWidth) P_B(borderStyle) \
    P_B(borderTopStyle) P_B(borderRightStyle) P_B(borderBottomStyle) P_B(borderLeftStyle) P_V(width) P_V(height) \
    P_B(styleFloat) P_B(clear) P_B(display) P_B(visibility) P_B(listStyleType) P_B(listStylePosition) \
    P_B(listStyleImage) P_B(listStyle) P_B(whiteSpace) P_V(top) P_V(left) P_GB(position) \
    P_V(zIndex) P_B(overflow) P_B(pageBreakBefore) P_B(pageBreakAfter) P_B(cssText) P_L(pixelTop) \
    P_L(pixelLeft) P_L(pixelWidth) P_L(pixelHeight) P_F(posTop) P_F(posLeft) P_F(posWidth) \
    P_F(posHeight) P_B(cursor) P_B(clip) P_B(filter)

#define TT_RULE_PROPS(P_B, P_V, P_BOOL, P_GB) \
    P_B(fontFamily) P_B(fontStyle) P_B(fontVariant) P_B(fontWeight) P_V(fontSize) P_B(font) \
    P_V(color) P_B(background) P_V(backgroundColor) P_B(backgroundImage) P_B(backgroundRepeat) P_B(backgroundAttachment) \
    P_B(backgroundPosition) P_V(backgroundPositionX) P_V(backgroundPositionY) P_V(wordSpacing) P_V(letterSpacing) P_B(textDecoration) \
    P_BOOL(textDecorationNone) P_BOOL(textDecorationUnderline) P_BOOL(textDecorationOverline) P_BOOL(textDecorationLineThrough) P_BOOL(textDecorationBlink) P_V(verticalAlign) \
    P_B(textTransform) P_B(textAlign) P_V(textIndent) P_V(lineHeight) P_V(marginTop) P_V(marginRight) \
    P_V(marginBottom) P_V(marginLeft) P_B(margin) P_V(paddingTop) P_V(paddingRight) P_V(paddingBottom) \
    P_V(paddingLeft) P_B(padding) P_B(border) P_B(borderTop) P_B(borderRight) P_B(borderBottom) \
    P_B(borderLeft) P_B(borderColor) P_V(borderTopColor) P_V(borderRightColor) P_V(borderBottomColor) P_V(borderLeftColor) \
    P_B(borderWidth) P_V(borderTopWidth) P_V(borderRightWidth) P_V(borderBottomWidth) P_V(borderLeftWidth) P_B(borderStyle) \
    P_B(borderTopStyle) P_B(borderRightStyle) P_B(borderBottomStyle) P_B(borderLeftStyle) P_V(width) P_V(height) \
    P_B(styleFloat) P_B(clear) P_B(display) P_B(visibility) P_B(listStyleType) P_B(listStylePosition) \
    P_B(listStyleImage) P_B(listStyle) P_B(whiteSpace) P_V(top) P_V(left) P_GB(position) \
    P_V(zIndex) P_B(overflow) P_B(pageBreakBefore) P_B(pageBreakAfter) P_B(cssText) P_B(cursor) \
    P_B(clip) P_B(filter)

#define TT_ST2_PROPS_A(P_B) \
    P_B(tableLayout) P_B(borderCollapse) P_B(direction) P_B(behavior)

#define TT_ST2_PROPS_B(P_B, P_V, P_L, P_F) \
    P_B(position) P_B(unicodeBidi) P_V(bottom) P_V(right) \
    P_L(pixelBottom) P_L(pixelRight) P_F(posBottom) P_F(posRight) \
    P_B(imeMode) P_B(rubyAlign) P_B(rubyPosition) P_B(rubyOverhang) \
    P_V(layoutGridChar) P_V(layoutGridLine) P_B(layoutGridMode) P_B(layoutGridType) P_B(layoutGrid) \
    P_B(wordBreak) P_B(lineBreak) P_B(textJustify) P_B(textJustifyTrim) P_V(textKashida) P_B(textAutospace) \
    P_B(overflowX) P_B(overflowY) P_B(accelerator)

#define TT_ST3_PROPS(P_B, P_V) \
    P_B(layoutFlow) P_V(zoom) P_B(wordWrap) P_B(textUnderlinePosition) \
    P_V(scrollbarBaseColor) P_V(scrollbarFaceColor) P_V(scrollbar3dLightColor) P_V(scrollbarShadowColor) \
    P_V(scrollbarHighlightColor) P_V(scrollbarDarkShadowColor) P_V(scrollbarArrowColor) P_V(scrollbarTrackColor) \
    P_B(writingMode) P_B(textAlignLast) P_V(textKashidaSpace)

#define TT_ST4_PROPS(P_B, P_V) \
    P_B(textOverflow) P_V(minHeight)

#define TT_ST5_PROPS(P_B, P_V) \
    P_B(msInterpolationMode) P_V(maxHeight) P_V(minWidth) P_V(maxWidth)

#define TT_ST6_PROPS(P_B, P_V) \
    P_B(content) P_B(captionSide) P_B(counterIncrement) P_B(counterReset) \
    P_B(outline) P_V(outlineWidth) P_B(outlineStyle) P_V(outlineColor) \
    P_B(boxSizing) P_B(borderSpacing) P_V(orphans) P_V(widows) \
    P_B(pageBreakInside) P_B(emptyCells) P_B(msBlockProgression) P_B(quotes)

#define TT_CSS1_PROPS(P_B, P_V, P_GV) \
    P_B(fontFamily) P_B(fontStyle) P_B(fontVariant) P_B(fontWeight) P_V(fontSize) P_B(font) \
    P_V(color) P_B(background) P_V(backgroundColor) P_B(backgroundImage) P_B(backgroundRepeat) P_B(backgroundAttachment) \
    P_B(backgroundPosition) P_V(backgroundPositionX) P_V(backgroundPositionY) P_V(wordSpacing) P_V(letterSpacing) P_B(textDecoration) \
    P_V(verticalAlign) P_B(textTransform) P_B(textAlign) P_V(textIndent) P_V(lineHeight) P_V(marginTop) \
    P_V(marginRight) P_V(marginBottom) P_V(marginLeft) P_B(margin) P_V(paddingTop) P_V(paddingRight) \
    P_V(paddingBottom) P_V(paddingLeft) P_B(padding) P_B(border) P_B(borderTop) P_B(borderRight) \
    P_B(borderBottom) P_B(borderLeft) P_B(borderColor) P_V(borderTopColor) P_V(borderRightColor) P_V(borderBottomColor) \
    P_V(borderLeftColor) P_B(borderWidth) P_V(borderTopWidth) P_V(borderRightWidth) P_V(borderBottomWidth) P_V(borderLeftWidth) \
    P_B(borderStyle) P_B(borderTopStyle) P_B(borderRightStyle) P_B(borderBottomStyle) P_B(borderLeftStyle) P_V(width) \
    P_V(height) P_B(styleFloat) P_B(clear) P_B(display) P_B(visibility) P_B(listStyleType) \
    P_B(listStylePosition) P_B(listStyleImage) P_B(listStyle) P_B(whiteSpace) P_V(top) P_V(left) \
    P_V(zIndex) P_B(overflow) P_B(pageBreakBefore) P_B(pageBreakAfter) P_B(cssText) P_B(cursor) \
    P_B(clip) P_B(filter) P_B(tableLayout) P_B(borderCollapse) P_B(direction) P_B(behavior) \
    P_B(position) P_B(unicodeBidi) P_V(bottom) P_V(right) P_B(imeMode) P_B(rubyAlign) \
    P_B(rubyPosition) P_B(rubyOverhang) P_V(layoutGridChar) P_V(layoutGridLine) P_B(layoutGridMode) P_B(layoutGridType) \
    P_B(layoutGrid) P_B(textAutospace) P_B(wordBreak) P_B(lineBreak) P_B(textJustify) P_B(textJustifyTrim) \
    P_V(textKashida) P_B(overflowX) P_B(overflowY) P_B(accelerator) P_B(layoutFlow) P_V(zoom) \
    P_B(wordWrap) P_B(textUnderlinePosition) P_V(scrollbarBaseColor) P_V(scrollbarFaceColor) P_V(scrollbar3dLightColor) P_V(scrollbarShadowColor) \
    P_V(scrollbarHighlightColor) P_V(scrollbarDarkShadowColor) P_V(scrollbarArrowColor) P_V(scrollbarTrackColor) P_B(writingMode) P_B(textAlignLast) \
    P_V(textKashidaSpace) P_B(textOverflow) P_V(minHeight) P_B(msInterpolationMode) P_V(maxHeight) P_V(minWidth) \
    P_V(maxWidth) P_B(content) P_B(captionSide) P_B(counterIncrement) P_B(counterReset) P_B(outline) \
    P_V(outlineWidth) P_B(outlineStyle) P_V(outlineColor) P_B(boxSizing) P_B(borderSpacing) P_V(orphans) \
    P_V(widows) P_B(pageBreakInside) P_B(emptyCells) P_B(msBlockProgression) P_B(quotes) P_B(alignmentBaseline) \
    P_V(baselineShift) P_B(dominantBaseline) P_V(fontSizeAdjust) P_B(fontStretch) P_V(opacity) P_B(clipPath) \
    P_B(clipRule) P_B(fill) P_V(fillOpacity) P_B(fillRule) P_V(kerning) P_B(marker) \
    P_B(markerEnd) P_B(markerMid) P_B(markerStart) P_B(mask) P_B(pointerEvents) P_V(stopColor) \
    P_V(stopOpacity) P_B(stroke) P_B(strokeDasharray) P_V(strokeDashoffset) P_B(strokeLinecap) P_B(strokeLinejoin) \
    P_V(strokeMiterlimit) P_V(strokeOpacity) P_V(strokeWidth) P_B(textAnchor) P_V(glyphOrientationHorizontal) P_V(glyphOrientationVertical) \
    P_B(borderRadius) P_B(borderTopLeftRadius) P_B(borderTopRightRadius) P_B(borderBottomRightRadius) P_B(borderBottomLeftRadius) P_V(clipTop) \
    P_V(clipRight) P_GV(clipBottom) P_V(clipLeft) P_B(cssFloat) P_B(backgroundClip) P_B(backgroundOrigin) \
    P_B(backgroundSize) P_B(boxShadow) P_B(msTransform) P_B(msTransformOrigin)

#define TT_CSS2_PROPS(P_B, P_V) \
    P_B(msScrollChaining) P_B(msContentZooming) P_B(msContentZoomSnapType) P_B(msScrollRails) P_B(msContentZoomChaining) P_B(msScrollSnapType) \
    P_B(msContentZoomLimit) P_B(msContentZoomSnap) P_B(msContentZoomSnapPoints) P_V(msContentZoomLimitMin) P_V(msContentZoomLimitMax) P_B(msScrollSnapX) \
    P_B(msScrollSnapY) P_B(msScrollSnapPointsX) P_B(msScrollSnapPointsY) P_V(msGridColumn) P_B(msGridColumnAlign) P_B(msGridColumns) \
    P_V(msGridColumnSpan) P_V(msGridRow) P_B(msGridRowAlign) P_B(msGridRows) P_V(msGridRowSpan) P_B(msWrapThrough) \
    P_V(msWrapMargin) P_B(msWrapFlow) P_B(msAnimationName) P_B(msAnimationDuration) P_B(msAnimationTimingFunction) P_B(msAnimationDelay) \
    P_B(msAnimationDirection) P_B(msAnimationPlayState) P_B(msAnimationIterationCount) P_B(msAnimation) P_B(msAnimationFillMode) P_B(colorInterpolationFilters) \
    P_V(columnCount) P_V(columnWidth) P_V(columnGap) P_B(columnFill) P_B(columnSpan) P_B(columns) \
    P_B(columnRule) P_V(columnRuleColor) P_B(columnRuleStyle) P_V(columnRuleWidth) P_B(breakBefore) P_B(breakAfter) \
    P_B(breakInside) P_V(floodColor) P_V(floodOpacity) P_V(lightingColor) P_V(msScrollLimitXMin) P_V(msScrollLimitYMin) \
    P_V(msScrollLimitXMax) P_V(msScrollLimitYMax) P_B(msScrollLimit) P_B(textShadow) P_B(msFlowFrom) P_B(msFlowInto) \
    P_B(msHyphens) P_V(msHyphenateLimitZone) P_B(msHyphenateLimitChars) P_V(msHyphenateLimitLines) P_B(msHighContrastAdjust) P_B(enableBackground) \
    P_B(msFontFeatureSettings) P_B(msUserSelect) P_B(msOverflowStyle) P_B(msTransformStyle) P_B(msBackfaceVisibility) P_V(msPerspective) \
    P_B(msPerspectiveOrigin) P_B(msTransitionProperty) P_B(msTransitionDuration) P_B(msTransitionTimingFunction) P_B(msTransitionDelay) P_B(msTransition) \
    P_B(msTouchAction) P_B(msScrollTranslation) P_B(msFlex) P_V(msFlexPositive) P_V(msFlexNegative) P_V(msFlexPreferredSize) \
    P_B(msFlexFlow) P_B(msFlexDirection) P_B(msFlexWrap) P_B(msFlexAlign) P_B(msFlexItemAlign) P_B(msFlexPack) \
    P_B(msFlexLinePack) P_V(msFlexOrder) P_B(msTouchSelect) P_B(transform) P_B(transformOrigin) P_B(transformStyle) \
    P_B(backfaceVisibility) P_V(perspective) P_B(perspectiveOrigin) P_B(transitionProperty) P_B(transitionDuration) P_B(transitionTimingFunction) \
    P_B(transitionDelay) P_B(transition) P_B(fontFeatureSettings) P_B(animationName) P_B(animationDuration) P_B(animationTimingFunction) \
    P_B(animationDelay) P_B(animationDirection) P_B(animationPlayState) P_B(animationIterationCount) P_B(animation) P_B(animationFillMode)

#define TT_CUR1_A(P_GB, P_GV) \
    P_GB(position) P_GB(styleFloat) P_GV(color) P_GV(backgroundColor) P_GB(fontFamily) P_GB(fontStyle) \
    P_GB(fontVariant) P_GV(fontWeight) P_GV(fontSize) P_GB(backgroundImage) P_GV(backgroundPositionX) P_GV(backgroundPositionY) \
    P_GB(backgroundRepeat) P_GV(borderLeftColor) P_GV(borderTopColor) P_GV(borderRightColor) P_GV(borderBottomColor) P_GB(borderTopStyle) \
    P_GB(borderRightStyle) P_GB(borderBottomStyle) P_GB(borderLeftStyle) P_GV(borderTopWidth) P_GV(borderRightWidth) P_GV(borderBottomWidth) \
    P_GV(borderLeftWidth) P_GV(left) P_GV(top) P_GV(width) P_GV(height) P_GV(paddingLeft) \
    P_GV(paddingTop) P_GV(paddingRight) P_GV(paddingBottom) P_GB(textAlign) P_GB(textDecoration) P_GB(display) \
    P_GB(visibility) P_GV(zIndex) P_GV(letterSpacing) P_GV(lineHeight) P_GV(textIndent) P_GV(verticalAlign) \
    P_GB(backgroundAttachment) P_GV(marginTop) P_GV(marginRight) P_GV(marginBottom) P_GV(marginLeft) P_GB(clear) \
    P_GB(listStyleType) P_GB(listStylePosition) P_GB(listStyleImage) P_GV(clipTop) P_GV(clipRight) P_GV(clipBottom) \
    P_GV(clipLeft) P_GB(overflow) P_GB(pageBreakBefore) P_GB(pageBreakAfter) P_GB(cursor) P_GB(tableLayout) \
    P_GB(borderCollapse) P_GB(direction) P_GB(behavior)

#define TT_CUR1_B(P_GB, P_GV) \
    P_GB(unicodeBidi) P_GV(right) P_GV(bottom) P_GB(imeMode) P_GB(rubyAlign) P_GB(rubyPosition) \
    P_GB(rubyOverhang) P_GB(textAutospace) P_GB(lineBreak) P_GB(wordBreak) P_GB(textJustify) P_GB(textJustifyTrim) \
    P_GV(textKashida) P_GB(blockDirection) P_GV(layoutGridChar) P_GV(layoutGridLine) P_GV(layoutGridMode) P_GV(layoutGridType) \
    P_GB(borderStyle) P_GB(borderColor) P_GB(borderWidth) P_GB(padding) P_GB(margin) P_GB(accelerator) \
    P_GB(overflowX) P_GB(overflowY) P_GB(textTransform)

#define TT_CUR2_PROPS(P_GB, P_GV, P_GBOOL) \
    P_GB(layoutFlow) P_GB(wordWrap) P_GB(textUnderlinePosition) P_GBOOL(hasLayout) \
    P_GV(scrollbarBaseColor) P_GV(scrollbarFaceColor) P_GV(scrollbar3dLightColor) P_GV(scrollbarShadowColor) \
    P_GV(scrollbarHighlightColor) P_GV(scrollbarDarkShadowColor) P_GV(scrollbarArrowColor) P_GV(scrollbarTrackColor) \
    P_GB(writingMode) P_GV(zoom) P_GB(filter) P_GB(textAlignLast) P_GV(textKashidaSpace) P_GBOOL(isBlock)

#define TT_CUR3_PROPS(P_GB, P_GV) \
    P_GB(textOverflow) P_GV(minHeight) P_GV(wordSpacing) P_GB(whiteSpace)

#define TT_CUR4_PROPS(P_GB, P_GV) \
    P_GB(msInterpolationMode) P_GV(maxHeight) P_GV(minWidth) P_GV(maxWidth)

struct IHTMLStyle_s : IDispatch {
    #define M_B(nm)    virtual HRESULT WINAPI put_##nm(BSTR v) = 0; virtual HRESULT WINAPI get_##nm(BSTR *p) = 0;
    #define M_V(nm)    virtual HRESULT WINAPI put_##nm(VARIANT v) = 0; virtual HRESULT WINAPI get_##nm(VARIANT *p) = 0;
    #define M_BOOL(nm) virtual HRESULT WINAPI put_##nm(VARIANT_BOOL v) = 0; virtual HRESULT WINAPI get_##nm(VARIANT_BOOL *p) = 0;
    #define M_GB(nm)   virtual HRESULT WINAPI get_##nm(BSTR *p) = 0;
    #define M_L(nm)    virtual HRESULT WINAPI put_##nm(LONG v) = 0; virtual HRESULT WINAPI get_##nm(LONG *p) = 0;
    #define M_F(nm)    virtual HRESULT WINAPI put_##nm(float v) = 0; virtual HRESULT WINAPI get_##nm(float *p) = 0;
    TT_ST1_PROPS(M_B, M_V, M_BOOL, M_GB, M_L, M_F)
    #undef M_B
    #undef M_V
    #undef M_BOOL
    #undef M_GB
    #undef M_L
    #undef M_F
    virtual HRESULT WINAPI setAttribute(BSTR name, VARIANT val, LONG flags) = 0;
    virtual HRESULT WINAPI getAttribute(BSTR name, LONG flags, VARIANT *val) = 0;
    virtual HRESULT WINAPI removeAttribute(BSTR name, LONG flags, VARIANT_BOOL *ok) = 0;
    virtual HRESULT WINAPI toString(BSTR *s) = 0;
};

struct IHTMLStyle2_s : IDispatch {
    #define M_B(nm)  virtual HRESULT WINAPI put_##nm(BSTR v) = 0; virtual HRESULT WINAPI get_##nm(BSTR *p) = 0;
    #define M_V(nm)  virtual HRESULT WINAPI put_##nm(VARIANT v) = 0; virtual HRESULT WINAPI get_##nm(VARIANT *p) = 0;
    #define M_L(nm)  virtual HRESULT WINAPI put_##nm(LONG v) = 0; virtual HRESULT WINAPI get_##nm(LONG *p) = 0;
    #define M_F(nm)  virtual HRESULT WINAPI put_##nm(float v) = 0; virtual HRESULT WINAPI get_##nm(float *p) = 0;
    TT_ST2_PROPS_A(M_B)
    virtual HRESULT WINAPI setExpression(BSTR propname, BSTR expr, BSTR lang) = 0;
    virtual HRESULT WINAPI getExpression(BSTR propname, VARIANT *expr) = 0;
    virtual HRESULT WINAPI removeExpression(BSTR propname, VARIANT_BOOL *ok) = 0;
    TT_ST2_PROPS_B(M_B, M_V, M_L, M_F)
    #undef M_B
    #undef M_V
    #undef M_L
    #undef M_F
};

struct IHTMLStyle3_s : IDispatch {
    #define M_B(nm) virtual HRESULT WINAPI put_##nm(BSTR v) = 0; virtual HRESULT WINAPI get_##nm(BSTR *p) = 0;
    #define M_V(nm) virtual HRESULT WINAPI put_##nm(VARIANT v) = 0; virtual HRESULT WINAPI get_##nm(VARIANT *p) = 0;
    TT_ST3_PROPS(M_B, M_V)
    #undef M_B
    #undef M_V
};

struct IHTMLStyle4_s : IDispatch {
    #define M_B(nm) virtual HRESULT WINAPI put_##nm(BSTR v) = 0; virtual HRESULT WINAPI get_##nm(BSTR *p) = 0;
    #define M_V(nm) virtual HRESULT WINAPI put_##nm(VARIANT v) = 0; virtual HRESULT WINAPI get_##nm(VARIANT *p) = 0;
    TT_ST4_PROPS(M_B, M_V)
    #undef M_B
    #undef M_V
};

struct IHTMLStyle5_s : IDispatch {
    #define M_B(nm) virtual HRESULT WINAPI put_##nm(BSTR v) = 0; virtual HRESULT WINAPI get_##nm(BSTR *p) = 0;
    #define M_V(nm) virtual HRESULT WINAPI put_##nm(VARIANT v) = 0; virtual HRESULT WINAPI get_##nm(VARIANT *p) = 0;
    TT_ST5_PROPS(M_B, M_V)
    #undef M_B
    #undef M_V
};

struct IHTMLStyle6_s : IDispatch {
    #define M_B(nm) virtual HRESULT WINAPI put_##nm(BSTR v) = 0; virtual HRESULT WINAPI get_##nm(BSTR *p) = 0;
    #define M_V(nm) virtual HRESULT WINAPI put_##nm(VARIANT v) = 0; virtual HRESULT WINAPI get_##nm(VARIANT *p) = 0;
    TT_ST6_PROPS(M_B, M_V)
    #undef M_B
    #undef M_V
};

struct IHTMLCSSStyleDeclaration_s : IDispatch {
    virtual HRESULT WINAPI get_length(LONG *p) = 0;
    virtual HRESULT WINAPI get_parentRule(VARIANT *p) = 0;
    virtual HRESULT WINAPI getPropertyValue(BSTR name, BSTR *out) = 0;
    virtual HRESULT WINAPI getPropertyPriority(BSTR name, BSTR *out) = 0;
    virtual HRESULT WINAPI removeProperty(BSTR name, BSTR *out) = 0;
    virtual HRESULT WINAPI setProperty(BSTR name, VARIANT *val, VARIANT *prio) = 0;
    virtual HRESULT WINAPI item(LONG idx, BSTR *out) = 0;
    #define M_B(nm)  virtual HRESULT WINAPI put_##nm(BSTR v) = 0; virtual HRESULT WINAPI get_##nm(BSTR *p) = 0;
    #define M_V(nm)  virtual HRESULT WINAPI put_##nm(VARIANT v) = 0; virtual HRESULT WINAPI get_##nm(VARIANT *p) = 0;
    #define M_GV(nm) virtual HRESULT WINAPI get_##nm(VARIANT *p) = 0;
    TT_CSS1_PROPS(M_B, M_V, M_GV)
    #undef M_B
    #undef M_V
    #undef M_GV
};

struct IHTMLCSSStyleDeclaration2_s : IDispatch {
    #define M_B(nm) virtual HRESULT WINAPI put_##nm(BSTR v) = 0; virtual HRESULT WINAPI get_##nm(BSTR *p) = 0;
    #define M_V(nm) virtual HRESULT WINAPI put_##nm(VARIANT v) = 0; virtual HRESULT WINAPI get_##nm(VARIANT *p) = 0;
    TT_CSS2_PROPS(M_B, M_V)
    #undef M_B
    #undef M_V
};

struct IHTMLRuleStyle_s : IDispatch {
    #define M_B(nm)    virtual HRESULT WINAPI put_##nm(BSTR v) = 0; virtual HRESULT WINAPI get_##nm(BSTR *p) = 0;
    #define M_V(nm)    virtual HRESULT WINAPI put_##nm(VARIANT v) = 0; virtual HRESULT WINAPI get_##nm(VARIANT *p) = 0;
    #define M_BOOL(nm) virtual HRESULT WINAPI put_##nm(VARIANT_BOOL v) = 0; virtual HRESULT WINAPI get_##nm(VARIANT_BOOL *p) = 0;
    #define M_GB(nm)   virtual HRESULT WINAPI get_##nm(BSTR *p) = 0;
    TT_RULE_PROPS(M_B, M_V, M_BOOL, M_GB)
    #undef M_B
    #undef M_V
    #undef M_BOOL
    #undef M_GB
    virtual HRESULT WINAPI setAttribute(BSTR name, VARIANT val, LONG flags) = 0;
    virtual HRESULT WINAPI getAttribute(BSTR name, LONG flags, VARIANT *val) = 0;
    virtual HRESULT WINAPI removeAttribute(BSTR name, LONG flags, VARIANT_BOOL *ok) = 0;
};

struct IHTMLCurrentStyle_s : IDispatch {
    #define M_GB(nm) virtual HRESULT WINAPI get_##nm(BSTR *p) = 0;
    #define M_GV(nm) virtual HRESULT WINAPI get_##nm(VARIANT *p) = 0;
    TT_CUR1_A(M_GB, M_GV)
    virtual HRESULT WINAPI getAttribute(BSTR name, LONG flags, VARIANT *val) = 0;
    TT_CUR1_B(M_GB, M_GV)
    #undef M_GB
    #undef M_GV
};

struct IHTMLCurrentStyle2_s : IDispatch {
    #define M_GB(nm)    virtual HRESULT WINAPI get_##nm(BSTR *p) = 0;
    #define M_GV(nm)    virtual HRESULT WINAPI get_##nm(VARIANT *p) = 0;
    #define M_GBOOL(nm) virtual HRESULT WINAPI get_##nm(VARIANT_BOOL *p) = 0;
    TT_CUR2_PROPS(M_GB, M_GV, M_GBOOL)
    #undef M_GB
    #undef M_GV
    #undef M_GBOOL
};

struct IHTMLCurrentStyle3_s : IDispatch {
    #define M_GB(nm) virtual HRESULT WINAPI get_##nm(BSTR *p) = 0;
    #define M_GV(nm) virtual HRESULT WINAPI get_##nm(VARIANT *p) = 0;
    TT_CUR3_PROPS(M_GB, M_GV)
    #undef M_GB
    #undef M_GV
};

struct IHTMLCurrentStyle4_s : IDispatch {
    #define M_GB(nm) virtual HRESULT WINAPI get_##nm(BSTR *p) = 0;
    #define M_GV(nm) virtual HRESULT WINAPI get_##nm(VARIANT *p) = 0;
    TT_CUR4_PROPS(M_GB, M_GV)
    #undef M_GB
    #undef M_GV
};

/* ---- Cascade Resolver (shared by IHTMLCurrentStyle1..4 and getComputedStyle) ---- */
static bool is_inherited_prop(const std::u16string &p)
{
    static const char16_t *kInh[] = {
        u"color", u"font-family", u"font-style", u"font-variant", u"font-weight", u"font-size",
        u"text-align", u"text-indent", u"text-transform", u"line-height", u"letter-spacing",
        u"word-spacing", u"white-space", u"direction", u"cursor", u"visibility",
        u"list-style-type", u"list-style-position", u"list-style-image", u"border-collapse",
        u"border-spacing", u"caption-side", u"empty-cells", u"quotes", u"word-wrap", u"word-break",
        nullptr
    };
    return str_in_list(p, kInh);
}

static bool is_block_tag(const std::u16string &tag)
{
    static const char16_t *kBlk[] = {
        u"HTML", u"BODY", u"DIV", u"P", u"H1", u"H2", u"H3", u"H4", u"H5", u"H6",
        u"UL", u"OL", u"LI", u"DL", u"DT", u"DD", u"PRE", u"BLOCKQUOTE", u"FORM",
        u"FIELDSET", u"HR", u"ADDRESS", u"HEADER", u"FOOTER", u"SECTION", u"ARTICLE",
        u"NAV", u"ASIDE", u"MAIN", u"FIGURE", u"FIGCAPTION", u"CENTER", nullptr
    };
    return str_in_list(tag, kBlk);
}

static std::u16string ua_default_value(const std::u16string &tag, const std::u16string &prop)
{
    if (prop == u"display") {
        if (tag == u"HEAD" || tag == u"TITLE" || tag == u"META" || tag == u"LINK" ||
            tag == u"STYLE" || tag == u"SCRIPT" || tag == u"NOSCRIPT") return u"none";
        if (tag == u"TABLE") return u"table";
        if (tag == u"TR") return u"table-row";
        if (tag == u"TD" || tag == u"TH") return u"table-cell";
        if (tag == u"TBODY") return u"table-row-group";
        if (tag == u"THEAD") return u"table-header-group";
        if (tag == u"TFOOT") return u"table-footer-group";
        if (tag == u"LI") return u"list-item";
        return is_block_tag(tag) ? u"block" : u"inline";
    }
    if (prop == u"position") return u"static";
    if (prop == u"float") return u"none";
    if (prop == u"clear") return u"none";
    if (prop == u"color") return u"#000000";
    if (prop == u"background-color") return u"transparent";
    if (prop == u"background-image") return u"none";
    if (prop == u"background-repeat") return u"repeat";
    if (prop == u"background-attachment") return u"scroll";
    if (prop == u"background-position-x" || prop == u"background-position-y") return u"0%";
    if (prop == u"font-family") return u"Times New Roman";
    if (prop == u"font-style" || prop == u"font-variant") return u"normal";
    if (prop == u"font-weight") return u"400";
    if (prop == u"font-size") return u"12pt";
    if (prop == u"border-top-style" || prop == u"border-right-style" ||
        prop == u"border-bottom-style" || prop == u"border-left-style" || prop == u"border-style") return u"none";
    if (prop == u"border-top-width" || prop == u"border-right-width" ||
        prop == u"border-bottom-width" || prop == u"border-left-width" || prop == u"border-width") return u"medium";
    if (prop == u"border-top-color" || prop == u"border-right-color" ||
        prop == u"border-bottom-color" || prop == u"border-left-color" || prop == u"border-color") return u"#000000";
    if (prop == u"text-align") return u"left";
    if (prop == u"text-decoration") return u"none";
    if (prop == u"text-transform") return u"none";
    if (prop == u"text-indent") return u"0px";
    if (prop == u"vertical-align") return u"baseline";
    if (prop == u"letter-spacing" || prop == u"word-spacing" || prop == u"line-height" || prop == u"white-space") return u"normal";
    if (prop == u"cursor") return u"auto";
    if (prop == u"visibility") return u"inherit";
    if (prop == u"overflow" || prop == u"overflow-x" || prop == u"overflow-y") return u"visible";
    if (prop == u"direction") return u"ltr";
    if (prop == u"unicode-bidi") return u"normal";
    if (prop == u"table-layout") return u"auto";
    if (prop == u"border-collapse") return u"separate";
    if (prop == u"list-style-type") return u"disc";
    if (prop == u"list-style-position") return u"outside";
    if (prop == u"list-style-image") return u"none";
    if (prop == u"page-break-before" || prop == u"page-break-after") return u"auto";
    if (prop == u"left" || prop == u"top" || prop == u"right" || prop == u"bottom" ||
        prop == u"width" || prop == u"height" || prop == u"min-width" || prop == u"min-height" ||
        prop == u"max-width" || prop == u"max-height" ||
        prop == u"clip-top" || prop == u"clip-right" || prop == u"clip-bottom" || prop == u"clip-left") return u"auto";
    if (prop == u"margin-top" || prop == u"margin-right" || prop == u"margin-bottom" || prop == u"margin-left" ||
        prop == u"padding-top" || prop == u"padding-right" || prop == u"padding-bottom" || prop == u"padding-left" ||
        prop == u"margin" || prop == u"padding") return u"0px";
    if (prop == u"z-index") return u"0";
    if (prop == u"zoom") return u"normal";
    if (prop == u"opacity") return u"1";
    if (prop == u"word-wrap") return u"normal";
    if (prop == u"text-overflow") return u"clip";
    if (prop == u"box-sizing") return u"content-box";
    return {};
}

/* Two-generation immutable parsed CSS rule-body cache (pure function of rule text + ie9). */
struct ParsedRule {
    std::unordered_map<std::u16string, std::u16string> props;
    std::unordered_set<std::u16string> removed;
    size_t approx_bytes = sizeof(ParsedRule);
};

struct ParsedRuleCache {
    std::unordered_map<std::u16string, std::shared_ptr<const ParsedRule>> cur[2], old[2];
};
static pthread_once_t g_parsed_rule_cache_once = PTHREAD_ONCE_INIT;
static ParsedRuleCache *g_parsed_rule_cache = nullptr;
static void parsed_rule_cache_init(void)
{
    alignas(ParsedRuleCache) static unsigned char buf[sizeof(ParsedRuleCache)];
    __atomic_store_n(&g_parsed_rule_cache, new (buf) ParsedRuleCache(), __ATOMIC_RELEASE);
}
static __attribute__((noinline, cold)) ParsedRuleCache *parsed_rule_cache_slow(void)
{
    pthread_once(&g_parsed_rule_cache_once, parsed_rule_cache_init);
    return __atomic_load_n(&g_parsed_rule_cache, __ATOMIC_ACQUIRE);
}
static inline ParsedRuleCache &parsed_rule_cache(void)
{
    ParsedRuleCache *c = __atomic_load_n(&g_parsed_rule_cache, __ATOMIC_ACQUIRE);
    return __builtin_expect(c != nullptr, 1) ? *c : *parsed_rule_cache_slow();
}

static std::shared_ptr<const ParsedRule> get_parsed_rule(const std::u16string &body, bool ie9)
{
    static pthread_mutex_t cache_mu = PTHREAD_MUTEX_INITIALIZER;
    auto &rc = parsed_rule_cache();
    auto &cur = rc.cur;
    auto &old = rc.old;
    static size_t cur_bytes[2] = { 0, 0 };
    static constexpr size_t kGenLimit = 4096;
    static constexpr size_t kGenByteLimit = 4u << 20; /* 4 MiB per gen/mode (<= 16 MiB total) */
    const int m = ie9 ? 1 : 0;

    {
        std::unordered_map<std::u16string, std::shared_ptr<const ParsedRule>> evicted;
        std::shared_ptr<const ParsedRule> hit;
        pthread_mutex_lock(&cache_mu);
        auto it = cur[m].find(body);
        if (it != cur[m].end()) {
            hit = it->second;
        } else {
            auto oit = old[m].find(body);
            if (oit != old[m].end()) {
                hit = oit->second;
                size_t key_chars = 0, key_bytes = 0, entry_bytes = 0;
                if (tt::checked_add(body.size(), (size_t)1u, &key_chars) &&
                    tt::checked_mul(key_chars, sizeof(char16_t), &key_bytes) &&
                    tt::checked_add(key_bytes, hit->approx_bytes, &entry_bytes) &&
                    tt::checked_add(entry_bytes, (size_t)64u, &entry_bytes)) {
                    if (cur[m].size() >= kGenLimit || cur_bytes[m] >= kGenByteLimit) {
                        evicted.swap(old[m]);
                        old[m].swap(cur[m]);
                        cur_bytes[m] = 0;
                    }
                    if (tt::try_hash_insert_probe(cur[m], key_bytes)) {
                        auto ins = cur[m].emplace(body, hit);
                        if (ins.second) cur_bytes[m] += entry_bytes;
                    }
                }
            }
        }
        pthread_mutex_unlock(&cache_mu);
        if (hit) return hit;
    }

    auto pr = tt::try_make_shared<ParsedRule>();
    if (!pr) return nullptr;
    CssStyleStore tmp;
    tmp.removed_tracker_ = &pr->removed;
    tmp.parse_css_text_locked(body, ie9, false);
    size_t est = sizeof(ParsedRule);
    for (auto &d : tmp.decls_) {
        if (!tt::try_hash_insert_probe(pr->props)) return nullptr;
        est += (d.prop.size() + d.val.size() + 2u) * sizeof(char16_t) + 64u;
        pr->props.emplace(std::move(d.prop), std::move(d.val));
    }
    for (const auto &rm : pr->removed)
        est += (rm.size() + 1u) * sizeof(char16_t) + 48u;
    pr->approx_bytes = est;

    size_t key_chars = 0, key_bytes = 0, entry_bytes = 0;
    if (tt::checked_add(body.size(), (size_t)1u, &key_chars) &&
        tt::checked_mul(key_chars, sizeof(char16_t), &key_bytes) &&
        tt::checked_add(key_bytes, pr->approx_bytes, &entry_bytes) &&
        tt::checked_add(entry_bytes, (size_t)64u, &entry_bytes)) {
        std::unordered_map<std::u16string, std::shared_ptr<const ParsedRule>> evicted;
        std::shared_ptr<const ParsedRule> res = pr;
        pthread_mutex_lock(&cache_mu);
        if (cur[m].size() >= kGenLimit || cur_bytes[m] >= kGenByteLimit) {
            evicted.swap(old[m]);
            old[m].swap(cur[m]);
            cur_bytes[m] = 0;
        }
        auto existing = cur[m].find(body);
        if (existing != cur[m].end()) {
            res = existing->second;
        } else if (tt::try_hash_insert_probe(cur[m], key_bytes)) {
            auto ins = cur[m].emplace(body, pr);
            if (ins.second) cur_bytes[m] += entry_bytes;
            res = ins.first->second;
        }
        pthread_mutex_unlock(&cache_mu);
        return res;
    }
    return pr;
}

static bool get_pres_attr_raw(IStyleNodeBridge *bridge, const std::u16string &prop,
                              bool ie9, std::u16string &out)
{
    std::u16string v;
    if (prop == u"background-color")
        return bridge->style_get_pres_attr(u"bgcolor", v) && !v.empty() &&
               normalize_single_prop(prop, v, false, ie9, out) == NormRes::Ok;
    if (prop == u"color")
        return bridge->style_get_pres_attr(u"text", v) && !v.empty() &&
               normalize_single_prop(prop, v, false, ie9, out) == NormRes::Ok;
    if (prop == u"text-align")
        return bridge->style_get_pres_attr(u"align", v) && !v.empty() &&
               normalize_single_prop(prop, v, false, ie9, out) == NormRes::Ok;
    if (prop == u"direction")
        return bridge->style_get_pres_attr(u"dir", v) && !v.empty() &&
               normalize_single_prop(prop, v, false, ie9, out) == NormRes::Ok;
    if (prop == u"width")
        return bridge->style_get_pres_attr(u"width", v) && !v.empty() &&
               normalize_single_prop(prop, v, false, false /* pres attr allows unitless */, out) == NormRes::Ok;
    if (prop == u"height")
        return bridge->style_get_pres_attr(u"height", v) && !v.empty() &&
               normalize_single_prop(prop, v, false, false, out) == NormRes::Ok;
    if (prop == u"display") {
        if (!bridge->style_get_pres_attr(u"hidden", v)) return false;
        out = u"none";
        return true;
    }
    return false;
}

struct NodeRuleSnapshot {
    IStyleNodeBridge *bridge = nullptr;
    bool ie9 = false;
    bool collected = false;
    std::vector<std::shared_ptr<const ParsedRule>> rules;

    void ensure_collected()
    {
        if (collected || !bridge) return;
        collected = true;
        std::vector<std::u16string> raw_rules;
        bridge->style_collect_matching_rules(raw_rules);
        if (!tt::try_vec_grow(rules, raw_rules.size())) return;
        for (const auto &r : raw_rules) {
            if (auto pr = get_parsed_rule(r, ie9)) rules.push_back(std::move(pr));
        }
    }
};

static bool resolve_node_own_prop(IStyleNodeBridge *node, const std::u16string &css_name,
                                  bool ie9, std::u16string &out, NodeRuleSnapshot *snap)
{
    /* 1. runtimeStyle (highest priority) */
    if (auto rt = node->style_get_runtime_store()) {
        pthread_mutex_lock(&rt->mu_);
        bool found = rt->get_prop_locked(css_name, ie9, out);
        pthread_mutex_unlock(&rt->mu_);
        if (found) return true;
    }

    /* 2. inline style */
    if (auto inl = node->style_get_inline_store()) {
        pthread_mutex_lock(&inl->mu_);
        bool found = inl->get_prop_locked(css_name, ie9, out);
        pthread_mutex_unlock(&inl->mu_);
        if (found) return true;
    }

    /* 3. Matching stylesheet rules (cached parse) + lazy presentational attributes */
    NodeRuleSnapshot local_snap{ node, ie9 };
    NodeRuleSnapshot &rs = (snap && snap->bridge == node && snap->ie9 == ie9) ? *snap : local_snap;
    rs.ensure_collected();
    auto lookup_raw = [&](const std::u16string &prop, std::u16string &val_out) -> bool {
        for (size_t i = rs.rules.size(); i > 0; i--) {
            const ParsedRule &pr = *rs.rules[i - 1];
            auto it = pr.props.find(prop);
            if (it != pr.props.end()) {
                val_out = it->second;
                return true;
            }
            if (pr.removed.find(prop) != pr.removed.end()) return false;
        }
        return get_pres_attr_raw(node, prop, ie9, val_out);
    };
    return resolve_prop_via_raw(css_name, ie9, lookup_raw, out);
}

static bool resolve_cascaded_prop(IStyleNodeBridge *bridge, const std::u16string &css_name,
                                  std::u16string &out, NodeRuleSnapshot *self_snap = nullptr)
{
    if (!bridge) return false;
    bool ie9 = bridge->style_is_ie9();
    NodeRuleSnapshot local_snap{ bridge, ie9 };
    NodeRuleSnapshot *snap = (self_snap && self_snap->bridge == bridge && self_snap->ie9 == ie9)
                                 ? self_snap : &local_snap;

    /* CSS 2.1: position: absolute|fixed forces computed float to none */
    if (css_name == u"float") {
        std::u16string pos_v;
        if (resolve_cascaded_prop(bridge, u"position", pos_v, snap) &&
            (pos_v == u"absolute" || pos_v == u"fixed")) {
            out = u"none";
            return true;
        }
    }

    /* 1..3 on target element itself */
    if (resolve_node_own_prop(bridge, css_name, ie9, out, snap)) return true;

    /* 4. Inherited properties from ancestors (iterative + cycle guard, no artificial depth cap) */
    if (is_inherited_prop(css_name)) {
        IStyleNodeBridge *seen_buf[32];
        size_t seen_n = 0;
        std::unordered_set<IStyleNodeBridge *> seen_ovf;
        IStyleNodeBridge *cur = bridge->style_get_parent();
        while (cur) {
            bool dup = (cur == bridge);
            if (!dup) {
                for (size_t i = 0; i < seen_n; i++) {
                    if (seen_buf[i] == cur) { dup = true; break; }
                }
            }
            if (!dup && !seen_ovf.empty() && seen_ovf.find(cur) != seen_ovf.end())
                dup = true;
            if (dup) { cur->style_release(); break; }
            if (seen_n < 32) {
                seen_buf[seen_n++] = cur;
            } else {
                if (!tt::try_hash_insert_probe(seen_ovf)) { cur->style_release(); break; }
                seen_ovf.insert(cur);
            }
            std::u16string inh;
            if (resolve_node_own_prop(cur, css_name, cur->style_is_ie9(), inh, nullptr)) {
                if (!inh.empty() && inh != u"inherit") {
                    cur->style_release();
                    out = std::move(inh);
                    return true;
                }
            }
            IStyleNodeBridge *next = cur->style_get_parent();
            cur->style_release();
            cur = next;
        }
    }

    /* 5. UA default */
    if (css_name == u"filter") return false; /* filter unset returns NULL in currentStyle */
    out = ua_default_value(bridge->style_get_tag_upper(), css_name);
    return !out.empty();
}

/* ---- Variant <-> CSS conversion ---- */
static bool is_color_prop(const std::u16string &css_name)
{
    return css_name == u"color" || css_name == u"background-color" ||
           css_name == u"border-top-color" || css_name == u"border-right-color" ||
           css_name == u"border-bottom-color" || css_name == u"border-left-color" ||
           css_name == u"outline-color" || css_name == u"column-rule-color" ||
           css_name == u"flood-color" || css_name == u"lighting-color" ||
           css_name == u"stop-color" ||
           (css_name.size() >= 6 && css_name.substr(css_name.size() - 6) == u"-color");
}

static bool variant_to_css_value(const VARIANT &v_in, bool is_color,
                                 std::u16string &out, bool &is_numeric)
{
    out.clear();
    is_numeric = false;
    VARIANT v;
    if (!mshtml_unwrap_byref(v_in, &v)) return false;
    switch (v.vt) {
    case VT_EMPTY:
    case VT_NULL:
        return true;
    case VT_BSTR:
        return read_bstr_s(v.bstrVal, out);
    case VT_I2:
    case VT_I4:
    case VT_UI4:
    case VT_INT: {
        LONG iv = (v.vt == VT_I2) ? (LONG)v.iVal : v.lVal;
        if (is_color) {
            char buf[16];
            std::snprintf(buf, sizeof(buf), "#%06x", (unsigned)(iv & 0xFFFFFF));
            out = ascii_to_u16(buf);
            return true;
        }
        is_numeric = true;
        out = format_double_u16((double)iv);
        return true;
    }
    case VT_R4:
        is_numeric = true;
        out = format_double_u16((double)v.fltVal);
        return true;
    case VT_R8:
        is_numeric = true;
        out = format_double_u16(v.dblVal);
        return true;
    default:
        return false;
    }
}

/* ---- HtmlStyleObj: full multi-interface CSSStyleDeclaration / IHTMLStyle1..6 / IHTMLRuleStyle ---- */
class HtmlStyleObj final : public IHTMLStyle_s {
    LONG refs_ = 1;
    IStyleNodeBridge *bridge_ = nullptr; /* addref'd when attached to element */
    std::shared_ptr<CssStyleStore> store_;
    bool is_runtime_ = false;
    bool read_only_ = false;
    bool rule_mode_ = false;
    bool fixed_ie9_ = false;

    bool is_ie9() const { return bridge_ ? bridge_->style_is_ie9() : fixed_ie9_; }

    void sync_back_attr()
    {
        if (!bridge_ || is_runtime_ || read_only_ || rule_mode_) return;
        bool ie9 = is_ie9();
        pthread_mutex_lock(&store_->mu_);
        std::u16string s = store_->serialize_css_text_locked(ie9);
        pthread_mutex_unlock(&store_->mu_);
        bridge_->style_set_inline_attr(s);
    }

    ~HtmlStyleObj()
    {
        if (bridge_) bridge_->style_release();
    }

    /* Core typed property accessors shared by all 9 sub-interfaces */
    HRESULT WINAPI core_put_bstr(const char *prop_camel, BSTR v)
    {
        if (read_only_) return kReadOnlyErr_s;
        std::u16string s;
        if (!read_bstr_s(v, s)) return E_INVALIDARG;
        if (std::strcmp(prop_camel, "cssText") == 0) {
            bool ie9 = is_ie9();
            pthread_mutex_lock(&store_->mu_);
            store_->parse_css_text_locked(s, ie9, true);
            pthread_mutex_unlock(&store_->mu_);
            sync_back_attr();
            return S_OK;
        }
        std::u16string css = ascii_camel_to_css(prop_camel);
        bool ie9 = is_ie9();
        pthread_mutex_lock(&store_->mu_);
        HRESULT hr = store_->set_prop_locked(css, s, false, ie9);
        pthread_mutex_unlock(&store_->mu_);
        if (hr >= 0) sync_back_attr();
        return hr;
    }

    HRESULT WINAPI core_get_bstr(const char *prop_camel, BSTR *p)
    {
        if (!p) return E_INVALIDARG;
        if (!tt::com_clear(p)) return E_POINTER;
        bool ie9 = is_ie9();
        if (std::strcmp(prop_camel, "cssText") == 0) {
            if (read_only_ && bridge_) return mshtml_alloc_bstr_opt(u"", false, p);
            pthread_mutex_lock(&store_->mu_);
            std::u16string s = store_->serialize_css_text_locked(ie9);
            pthread_mutex_unlock(&store_->mu_);
            return mshtml_alloc_bstr_opt(s, !s.empty(), p);
        }
        std::u16string css = ascii_camel_to_css(prop_camel);
        std::u16string val;
        bool found = false;
        if (read_only_ && bridge_) {
            found = resolve_cascaded_prop(bridge_, css, val);
        } else {
            pthread_mutex_lock(&store_->mu_);
            found = store_->get_prop_locked(css, ie9, val);
            pthread_mutex_unlock(&store_->mu_);
        }
        /* Trident quirks mode: unset outline returns non-null empty BSTR L"" */
        if (!found && !ie9 && css == u"outline") return mshtml_alloc_bstr(u"", p);
        return mshtml_alloc_bstr_opt(val, found, p);
    }

    HRESULT WINAPI core_put_var(const char *prop_camel, VARIANT v)
    {
        if (read_only_) return kReadOnlyErr_s;
        std::u16string css = ascii_camel_to_css(prop_camel);
        std::u16string s;
        bool is_num = false;
        if (!variant_to_css_value(v, is_color_prop(css), s, is_num)) return E_INVALIDARG;
        bool ie9 = is_ie9();
        pthread_mutex_lock(&store_->mu_);
        HRESULT hr = store_->set_prop_locked(css, s, is_num, ie9);
        pthread_mutex_unlock(&store_->mu_);
        if (hr >= 0) sync_back_attr();
        return hr;
    }

    HRESULT WINAPI core_get_var(const char *prop_camel, VARIANT *p)
    {
        if (!p) return E_INVALIDARG;
        if (!tt_poke_zero(p, sizeof(VARIANT))) return E_POINTER;
        bool ie9 = is_ie9();
        std::u16string css = ascii_camel_to_css(prop_camel);
        std::u16string val;
        bool found = false;
        if (read_only_ && bridge_) {
            found = resolve_cascaded_prop(bridge_, css, val);
        } else {
            pthread_mutex_lock(&store_->mu_);
            found = store_->get_prop_locked(css, ie9, val);
            pthread_mutex_unlock(&store_->mu_);
        }
        VARIANT out_v{};
        tt_VariantInit(&out_v);
        if (css == u"z-index") {
            if (!found) {
                if (!ie9) { out_v.vt = VT_I4; out_v.lVal = 0; }
                else { out_v.vt = VT_BSTR; out_v.bstrVal = nullptr; }
                return tt_probe_poke_copy(p, &out_v, sizeof(out_v)) ? S_OK : E_POINTER;
            }
            double dv = 0; size_t ep = 0;
            if (parse_number_prefix(val, dv, ep) && ep == val.size()) {
                out_v.vt = VT_I4;
                out_v.lVal = clamp_llround_to_long(dv);
                return tt_probe_poke_copy(p, &out_v, sizeof(out_v)) ? S_OK : E_POINTER;
            }
        }
        out_v.vt = VT_BSTR;
        if (!found) {
            out_v.bstrVal = nullptr;
            return tt_probe_poke_copy(p, &out_v, sizeof(out_v)) ? S_OK : E_POINTER;
        }
        BSTR b = tt_alloc_bstr(val);
        if (!b) return E_OUTOFMEMORY;
        out_v.bstrVal = b;
        if (!tt_probe_poke_copy(p, &out_v, sizeof(out_v))) {
            tt_SysFreeString(b);
            return E_POINTER;
        }
        return S_OK;
    }

    HRESULT WINAPI core_put_tdec_bool(const char16_t *kw, VARIANT_BOOL v)
    {
        if (read_only_) return kReadOnlyErr_s;
        std::u16string cur;
        pthread_mutex_lock(&store_->mu_);
        store_->get_raw_locked(u"text-decoration", cur);
        pthread_mutex_unlock(&store_->mu_);
        auto toks = split_css_tokens(tt_u16_ascii_lower(cur));
        std::vector<std::u16string> next;
        if (!tt::try_vec_grow(next, toks.size() + 1u)) return E_OUTOFMEMORY;
        bool has = false;
        bool is_none = (std::u16string(kw) == u"none");
        for (auto &tk : toks) {
            if (tk == kw) { has = true; if (v != VARIANT_FALSE) next.push_back(std::move(tk)); }
            else if (is_none && v != VARIANT_FALSE) { /* none clears others */ }
            else if (tk == u"none" && v != VARIANT_FALSE) { /* adding keyword clears none */ }
            else next.push_back(std::move(tk));
        }
        if (v != VARIANT_FALSE && !has) {
            std::u16string kws;
            size_t kwlen = 0;
            while (kw[kwlen]) kwlen++;
            if (!tt::try_str_reserve(kws, kwlen)) return E_OUTOFMEMORY;
            kws.assign(kw, kwlen);
            next.push_back(std::move(kws));
        }
        std::u16string built;
        if (!next.empty()) {
            size_t bneed = next.size() - 1u;
            for (const auto &s : next) {
                if (__builtin_add_overflow(bneed, s.size(), &bneed)) return E_OUTOFMEMORY;
            }
            if (!tt::try_str_reserve(built, bneed)) return E_OUTOFMEMORY;
            for (size_t i = 0; i < next.size(); i++) { if (i) built.push_back(u' '); built += next[i]; }
        }
        pthread_mutex_lock(&store_->mu_);
        if (next.empty()) store_->remove_raw_locked(u"text-decoration");
        else store_->set_raw_locked(u"text-decoration", built);
        pthread_mutex_unlock(&store_->mu_);
        sync_back_attr();
        return S_OK;
    }

    HRESULT WINAPI core_get_tdec_bool(const char16_t *kw, VARIANT_BOOL *p)
    {
        if (!st_poke_u16(p, (uint16_t)VARIANT_FALSE)) return E_POINTER;
        std::u16string cur;
        pthread_mutex_lock(&store_->mu_);
        store_->get_raw_locked(u"text-decoration", cur);
        pthread_mutex_unlock(&store_->mu_);
        for (const auto &tk : split_css_tokens(tt_u16_ascii_lower(cur))) {
            if (tk == kw) return st_poke_u16(p, (uint16_t)VARIANT_TRUE) ? S_OK : E_POINTER;
        }
        return S_OK;
    }

    HRESULT WINAPI core_put_pixel(const char *base_prop, LONG v)
    {
        if (read_only_) return kReadOnlyErr_s;
        std::u16string val = format_double_u16((double)v) + u"px";
        std::u16string css = tt_u16_ascii_lower(ascii_to_u16(base_prop));
        pthread_mutex_lock(&store_->mu_);
        store_->set_raw_locked(css, val);
        pthread_mutex_unlock(&store_->mu_);
        sync_back_attr();
        return S_OK;
    }

    HRESULT WINAPI core_get_pixel(const char *base_prop, LONG *p)
    {
        if (!st_poke_u32(p, 0u)) return E_POINTER;
        std::u16string cur, css = tt_u16_ascii_lower(ascii_to_u16(base_prop));
        pthread_mutex_lock(&store_->mu_);
        bool found = store_->get_raw_locked(css, cur);
        pthread_mutex_unlock(&store_->mu_);
        if (!found) return S_OK;
        double d = 0.0; size_t ep = 0;
        if (parse_number_prefix(cur, d, ep)) {
            std::u16string u = tt_u16_ascii_lower(trim_u16(cur.substr(ep)));
            if (u == u"%") return S_OK;
            if (u == u"pt") d = d * 96.0 / 72.0;
            else if (u == u"in") d = d * 96.0;
            else if (u == u"cm") d = d * 96.0 / 2.54;
            else if (u == u"mm") d = d * 96.0 / 25.4;
            else if (u == u"pc") d = d * 16.0;
            return st_poke_u32(p, (uint32_t)clamp_double_to_long(d)) ? S_OK : E_POINTER;
        }
        return S_OK;
    }

    HRESULT WINAPI core_put_pos(const char *base_prop, float v)
    {
        if (read_only_) return kReadOnlyErr_s;
        std::u16string val = format_double_u16((double)v) + u"px";
        std::u16string css = tt_u16_ascii_lower(ascii_to_u16(base_prop));
        pthread_mutex_lock(&store_->mu_);
        store_->set_raw_locked(css, val);
        pthread_mutex_unlock(&store_->mu_);
        sync_back_attr();
        return S_OK;
    }

    HRESULT WINAPI core_get_pos(const char *base_prop, float *p)
    {
        if (!st_poke_u32(p, 0u)) return E_POINTER;
        std::u16string cur, css = tt_u16_ascii_lower(ascii_to_u16(base_prop));
        pthread_mutex_lock(&store_->mu_);
        bool found = store_->get_raw_locked(css, cur);
        pthread_mutex_unlock(&store_->mu_);
        if (!found) return S_OK;
        double d = 0.0; size_t ep = 0;
        if (parse_number_prefix(cur, d, ep)) {
            float fv = (float)d;
            return st_poke_u32(p, __builtin_bit_cast(uint32_t, fv)) ? S_OK : E_POINTER;
        }
        return S_OK;
    }

    HRESULT WINAPI core_set_attribute(BSTR name, VARIANT val, LONG flags)
    {
        (void)flags;
        if (read_only_) return kReadOnlyErr_s;
        bool is_null = false;
        std::u16string nm;
        if (!read_bstr_s(name, nm, &is_null) || is_null || nm.empty()) return E_INVALIDARG;
        std::u16string css = camel_to_css_name(nm);
        std::u16string s;
        bool is_num = false;
        if (variant_to_css_value(val, is_color_prop(css), s, is_num)) {
            bool ie9 = is_ie9();
            pthread_mutex_lock(&store_->mu_);
            HRESULT hr = store_->set_prop_locked(css, s, is_num, ie9);
            pthread_mutex_unlock(&store_->mu_);
            if (hr >= 0) sync_back_attr();
            return hr;
        }
        std::u16string low = tt_u16_ascii_lower(nm);
        if (low.empty()) return E_OUTOFMEMORY;
        auto box = VariantBox::copy_from(val);
        if (!box) return E_OUTOFMEMORY;
        std::shared_ptr<VariantBox> old;
        pthread_mutex_lock(&store_->mu_);
        auto it = store_->expandos_.find(low);
        if (it == store_->expandos_.end()) {
            if (!tt::try_hash_insert_probe(store_->expandos_)) {
                pthread_mutex_unlock(&store_->mu_);
                return E_OUTOFMEMORY;
            }
            store_->expandos_.emplace(std::move(low), std::move(box));
        } else {
            old = std::move(it->second);
            it->second = std::move(box);
        }
        pthread_mutex_unlock(&store_->mu_);
        return S_OK;
    }

    HRESULT WINAPI core_get_attribute(BSTR name, LONG flags, VARIANT *val)
    {
        (void)flags;
        if (!val) return E_INVALIDARG;
        if (!tt_poke_zero(val, sizeof(VARIANT))) return E_POINTER;
        bool is_null = false;
        std::u16string nm;
        if (!read_bstr_s(name, nm, &is_null) || is_null || nm.empty()) return E_INVALIDARG;
        std::u16string css = camel_to_css_name(nm);
        bool ie9 = is_ie9();
        std::u16string low = tt_u16_ascii_lower(nm);
        if (low.empty()) return E_OUTOFMEMORY;
        std::u16string sval;
        bool found = false;
        std::shared_ptr<VariantBox> exp;
        pthread_mutex_lock(&store_->mu_);
        found = store_->get_prop_locked(css, ie9, sval);
        if (!found) {
            auto it = store_->expandos_.find(low);
            if (it != store_->expandos_.end()) exp = it->second;
        }
        pthread_mutex_unlock(&store_->mu_);
        if (exp) {
            tt::Box<std::shared_ptr<VariantBox>> eh;
            if (!eh) return E_OUTOFMEMORY;
            *eh = std::move(exp);
            VARIANT rv{};
            tt_VariantInit(&rv);
            HRESULT hr = tt_VariantCopy(&rv, &(*eh)->v);
            if (hr < 0) return hr;
            if (!tt_probe_poke_copy(val, &rv, sizeof(rv))) {
                tt_VariantClear(&rv);
                return E_POINTER;
            }
            return S_OK;
        }
        VARIANT out_v{};
        tt_VariantInit(&out_v);
        out_v.vt = VT_BSTR;
        if (!found) {
            out_v.bstrVal = nullptr;
            return tt_probe_poke_copy(val, &out_v, sizeof(out_v)) ? S_OK : E_POINTER;
        }
        BSTR b = tt_alloc_bstr(sval);
        if (!b) return E_OUTOFMEMORY;
        out_v.bstrVal = b;
        if (!tt_probe_poke_copy(val, &out_v, sizeof(out_v))) {
            tt_SysFreeString(b);
            return E_POINTER;
        }
        return S_OK;
    }

    HRESULT WINAPI core_remove_attribute(BSTR name, LONG flags, VARIANT_BOOL *ok)
    {
        (void)flags;
        if (ok && !st_poke_u16(ok, (uint16_t)VARIANT_FALSE)) return E_POINTER;
        if (read_only_) return kReadOnlyErr_s;
        bool is_null = false;
        std::u16string nm;
        if (!read_bstr_s(name, nm, &is_null) || is_null || nm.empty()) return E_INVALIDARG;
        std::u16string css = camel_to_css_name(nm);
        std::u16string low = tt_u16_ascii_lower(nm);
        if (low.empty()) return E_OUTOFMEMORY;
        bool removed = false;
        std::shared_ptr<VariantBox> dropped;
        pthread_mutex_lock(&store_->mu_);
        removed = store_->remove_raw_locked(css);
        if (!removed) {
            auto it = store_->expandos_.find(low);
            if (it != store_->expandos_.end()) { dropped = std::move(it->second); store_->expandos_.erase(it); removed = true; }
        }
        pthread_mutex_unlock(&store_->mu_);
        if (removed) sync_back_attr();
        if (ok && !st_poke_u16(ok, (uint16_t)(removed ? VARIANT_TRUE : VARIANT_FALSE))) return E_POINTER;
        return S_OK;
    }

    /* ---- Dynamic IDispatch / IDispatchEx ---- */
    pthread_mutex_t disp_mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<std::u16string> disp_names_;
    std::unordered_map<std::u16string, DISPID> disp_map_;

    DISPID intern_disp_name(const std::u16string &nm)
    {
        std::u16string low = tt_u16_ascii_lower(nm);
        if (low.empty()) return -1;
        tt::SysvScopedLock l(disp_mu_);
        auto it = disp_map_.find(low);
        if (it != disp_map_.end()) return it->second;
        if (disp_names_.size() == SIZE_MAX || !tt::try_vec_grow(disp_names_, disp_names_.size() + 1u))
            return -1;
        std::u16string nm_copy;
        if (!tt::try_str_reserve(nm_copy, nm.size())) return -1;
        nm_copy = nm;
        if (!tt::try_hash_insert_probe(disp_map_, 0)) return -1;
        DISPID id = (DISPID)(0x2000 + disp_names_.size());
        disp_names_.push_back(std::move(nm_copy));
        disp_map_.emplace(std::move(low), id);
        return id;
    }

    bool lookup_disp_name(DISPID id, std::u16string &out)
    {
        if (id < 0x2000) return false;
        size_t idx = (size_t)(id - 0x2000);
        tt::SysvScopedLock l(disp_mu_);
        if (idx >= disp_names_.size()) return false;
        const auto &src = disp_names_[idx];
        if (!tt::try_str_reserve(out, src.size())) return false;
        out = src;
        return true;
    }

    HRESULT WINAPI disp_invoke_common(DISPID id, WORD wFlags, DISPPARAMS *pdp, VARIANT *pvarRes)
    {
        if (pvarRes && !tt_poke_zero(pvarRes, sizeof(VARIANT))) return E_POINTER;
        if (id == 0 && (wFlags & 2) && pvarRes) {
            BSTR b = nullptr;
            HRESULT hr = mshtml_alloc_bstr(u"[object]", &b);
            if (hr >= 0) {
                VARIANT v{}; tt_VariantInit(&v); v.vt = VT_BSTR; v.bstrVal = b;
                if (!tt_probe_poke_copy(pvarRes, &v, sizeof(v))) { tt_SysFreeString(b); return E_POINTER; }
            }
            return hr;
        }
        std::u16string nm;
        if (!lookup_disp_name(id, nm)) return kDispEMember_s;
        if (wFlags & (4 | 8)) { /* DISPATCH_PROPERTYPUT / PUTREF */
            DISPPARAMS dsnap{};
            VARIANT arg0{};
            if (!pdp || !tt_probe_peek_copy(&dsnap, pdp, sizeof(dsnap)) || dsnap.cArgs < 1 ||
                !dsnap.rgvarg || !tt_probe_peek_copy(&arg0, dsnap.rgvarg, sizeof(arg0)))
                return E_INVALIDARG;
            BSTR bnm = tt_alloc_bstr(nm);
            if (!bnm) return E_OUTOFMEMORY;
            tt::UnwindUndo bnm_u(bnm, [](void *p) { tt_SysFreeString(static_cast<BSTR>(p)); });
            HRESULT hr = core_set_attribute(bnm, arg0, 0);
            bnm_u.end();
            tt_SysFreeString(bnm);
            return hr;
        }
        if ((wFlags & 2) && pvarRes) {
            BSTR bnm = tt_alloc_bstr(nm);
            if (!bnm) return E_OUTOFMEMORY;
            tt::UnwindUndo bnm_u(bnm, [](void *p) { tt_SysFreeString(static_cast<BSTR>(p)); });
            HRESULT hr = core_get_attribute(bnm, 0, pvarRes);
            bnm_u.end();
            tt_SysFreeString(bnm);
            return hr;
        }
        return kDispEMember_s;
    }

    /* ---- Sub-interfaces ---- */
    struct DispExSub final : public IDispatchEx_s {
        HtmlStyleObj *o_;
        explicit DispExSub(HtmlStyleObj *o) : o_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return o_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }
        HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return o_->GetTypeInfoCount(n); }
        HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **t) override { return o_->GetTypeInfo(i, l, t); }
        HRESULT WINAPI GetIDsOfNames(const GUID &r, WCHAR **n, UINT c, LCID l, DISPID *ids) override { return o_->GetIDsOfNames(r, n, c, l, ids); }
        HRESULT WINAPI Invoke(DISPID id, const GUID &r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae) override { return o_->Invoke(id, r, l, f, dp, res, ei, ae); }
        HRESULT WINAPI GetDispID(BSTR name, DWORD, DISPID *pid) override
        {
            if (!st_poke_u32(pid, (uint32_t)-1)) return E_POINTER;
            std::u16string nm;
            if (!read_bstr_s(name, nm) || nm.empty()) return kDispEUnknown_s;
            DISPID id = o_->intern_disp_name(nm);
            if (id == -1) return E_OUTOFMEMORY;
            return st_poke_u32(pid, (uint32_t)id) ? S_OK : E_POINTER;
        }
        HRESULT WINAPI InvokeEx(DISPID id, LCID, WORD wFlags, DISPPARAMS *pdp, VARIANT *pvarRes, EXCEPINFO *, void *) override
        {
            return o_->disp_invoke_common(id, wFlags, pdp, pvarRes);
        }
        HRESULT WINAPI DeleteMemberByName(BSTR name, DWORD) override
        {
            VARIANT_BOOL ok = VARIANT_FALSE;
            return o_->core_remove_attribute(name, 0, &ok);
        }
        HRESULT WINAPI DeleteMemberByDispID(DISPID) override { return S_OK; }
        HRESULT WINAPI GetMemberProperties(DISPID, DWORD, DWORD *p) override { if (p) (void)st_poke_u32(p, 0u); return S_OK; }
        HRESULT WINAPI GetMemberName(DISPID id, BSTR *p) override
        {
            std::u16string nm;
            if (!o_->lookup_disp_name(id, nm)) return kDispEMember_s;
            return mshtml_alloc_bstr(nm, p);
        }
        HRESULT WINAPI GetNextDispID(DWORD, DISPID, DISPID *pid) override { if (pid) (void)st_poke_u32(pid, (uint32_t)-1); return S_FALSE; }
        HRESULT WINAPI GetNameSpaceParent(tt::IUnknown **p) override { return tt::com_clear(p) ? E_NOTIMPL : E_POINTER; }
    } dispex_{ this };

    struct Style2Sub final : public IHTMLStyle2_s {
        HtmlStyleObj *o_;
        explicit Style2Sub(HtmlStyleObj *o) : o_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return o_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }
        HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return o_->GetTypeInfoCount(n); }
        HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **t) override { return o_->GetTypeInfo(i, l, t); }
        HRESULT WINAPI GetIDsOfNames(const GUID &r, WCHAR **n, UINT c, LCID l, DISPID *ids) override { return o_->GetIDsOfNames(r, n, c, l, ids); }
        HRESULT WINAPI Invoke(DISPID id, const GUID &r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae) override { return o_->Invoke(id, r, l, f, dp, res, ei, ae); }
        #define M_B(nm) \
            HRESULT WINAPI put_##nm(BSTR v) override { return o_->core_put_bstr(#nm, v); } \
            HRESULT WINAPI get_##nm(BSTR *p) override { return o_->core_get_bstr(#nm, p); }
        #define M_V(nm) \
            HRESULT WINAPI put_##nm(VARIANT v) override { return o_->core_put_var(#nm, v); } \
            HRESULT WINAPI get_##nm(VARIANT *p) override { return o_->core_get_var(#nm, p); }
        #define M_L(nm) \
            HRESULT WINAPI put_##nm(LONG v) override { return o_->core_put_pixel(#nm + 5, v); } \
            HRESULT WINAPI get_##nm(LONG *p) override { return o_->core_get_pixel(#nm + 5, p); }
        #define M_F(nm) \
            HRESULT WINAPI put_##nm(float v) override { return o_->core_put_pos(#nm + 3, v); } \
            HRESULT WINAPI get_##nm(float *p) override { return o_->core_get_pos(#nm + 3, p); }
        TT_ST2_PROPS_A(M_B)
        HRESULT WINAPI setExpression(BSTR, BSTR, BSTR) override { return S_OK; }
        HRESULT WINAPI getExpression(BSTR, VARIANT *e) override { return (e && tt_poke_zero(e, sizeof(VARIANT))) ? S_OK : E_POINTER; }
        HRESULT WINAPI removeExpression(BSTR, VARIANT_BOOL *ok) override { if (ok) (void)st_poke_u16(ok, (uint16_t)VARIANT_FALSE); return S_OK; }
        TT_ST2_PROPS_B(M_B, M_V, M_L, M_F)
        #undef M_B
        #undef M_V
        #undef M_L
        #undef M_F
    } style2_{ this };

    struct Style3Sub final : public IHTMLStyle3_s {
        HtmlStyleObj *o_;
        explicit Style3Sub(HtmlStyleObj *o) : o_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return o_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }
        HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return o_->GetTypeInfoCount(n); }
        HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **t) override { return o_->GetTypeInfo(i, l, t); }
        HRESULT WINAPI GetIDsOfNames(const GUID &r, WCHAR **n, UINT c, LCID l, DISPID *ids) override { return o_->GetIDsOfNames(r, n, c, l, ids); }
        HRESULT WINAPI Invoke(DISPID id, const GUID &r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae) override { return o_->Invoke(id, r, l, f, dp, res, ei, ae); }
        #define M_B(nm) \
            HRESULT WINAPI put_##nm(BSTR v) override { return o_->core_put_bstr(#nm, v); } \
            HRESULT WINAPI get_##nm(BSTR *p) override { return o_->core_get_bstr(#nm, p); }
        #define M_V(nm) \
            HRESULT WINAPI put_##nm(VARIANT v) override { return o_->core_put_var(#nm, v); } \
            HRESULT WINAPI get_##nm(VARIANT *p) override { return o_->core_get_var(#nm, p); }
        TT_ST3_PROPS(M_B, M_V)
        #undef M_B
        #undef M_V
    } style3_{ this };

    struct Style4Sub final : public IHTMLStyle4_s {
        HtmlStyleObj *o_;
        explicit Style4Sub(HtmlStyleObj *o) : o_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return o_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }
        HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return o_->GetTypeInfoCount(n); }
        HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **t) override { return o_->GetTypeInfo(i, l, t); }
        HRESULT WINAPI GetIDsOfNames(const GUID &r, WCHAR **n, UINT c, LCID l, DISPID *ids) override { return o_->GetIDsOfNames(r, n, c, l, ids); }
        HRESULT WINAPI Invoke(DISPID id, const GUID &r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae) override { return o_->Invoke(id, r, l, f, dp, res, ei, ae); }
        #define M_B(nm) \
            HRESULT WINAPI put_##nm(BSTR v) override { return o_->core_put_bstr(#nm, v); } \
            HRESULT WINAPI get_##nm(BSTR *p) override { return o_->core_get_bstr(#nm, p); }
        #define M_V(nm) \
            HRESULT WINAPI put_##nm(VARIANT v) override { return o_->core_put_var(#nm, v); } \
            HRESULT WINAPI get_##nm(VARIANT *p) override { return o_->core_get_var(#nm, p); }
        TT_ST4_PROPS(M_B, M_V)
        #undef M_B
        #undef M_V
    } style4_{ this };

    struct Style5Sub final : public IHTMLStyle5_s {
        HtmlStyleObj *o_;
        explicit Style5Sub(HtmlStyleObj *o) : o_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return o_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }
        HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return o_->GetTypeInfoCount(n); }
        HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **t) override { return o_->GetTypeInfo(i, l, t); }
        HRESULT WINAPI GetIDsOfNames(const GUID &r, WCHAR **n, UINT c, LCID l, DISPID *ids) override { return o_->GetIDsOfNames(r, n, c, l, ids); }
        HRESULT WINAPI Invoke(DISPID id, const GUID &r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae) override { return o_->Invoke(id, r, l, f, dp, res, ei, ae); }
        #define M_B(nm) \
            HRESULT WINAPI put_##nm(BSTR v) override { return o_->core_put_bstr(#nm, v); } \
            HRESULT WINAPI get_##nm(BSTR *p) override { return o_->core_get_bstr(#nm, p); }
        #define M_V(nm) \
            HRESULT WINAPI put_##nm(VARIANT v) override { return o_->core_put_var(#nm, v); } \
            HRESULT WINAPI get_##nm(VARIANT *p) override { return o_->core_get_var(#nm, p); }
        TT_ST5_PROPS(M_B, M_V)
        #undef M_B
        #undef M_V
    } style5_{ this };

    struct Style6Sub final : public IHTMLStyle6_s {
        HtmlStyleObj *o_;
        explicit Style6Sub(HtmlStyleObj *o) : o_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return o_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }
        HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return o_->GetTypeInfoCount(n); }
        HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **t) override { return o_->GetTypeInfo(i, l, t); }
        HRESULT WINAPI GetIDsOfNames(const GUID &r, WCHAR **n, UINT c, LCID l, DISPID *ids) override { return o_->GetIDsOfNames(r, n, c, l, ids); }
        HRESULT WINAPI Invoke(DISPID id, const GUID &r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae) override { return o_->Invoke(id, r, l, f, dp, res, ei, ae); }
        #define M_B(nm) \
            HRESULT WINAPI put_##nm(BSTR v) override { return o_->core_put_bstr(#nm, v); } \
            HRESULT WINAPI get_##nm(BSTR *p) override { return o_->core_get_bstr(#nm, p); }
        #define M_V(nm) \
            HRESULT WINAPI put_##nm(VARIANT v) override { return o_->core_put_var(#nm, v); } \
            HRESULT WINAPI get_##nm(VARIANT *p) override { return o_->core_get_var(#nm, p); }
        TT_ST6_PROPS(M_B, M_V)
        #undef M_B
        #undef M_V
    } style6_{ this };

    struct CssDecl1Sub final : public IHTMLCSSStyleDeclaration_s {
        HtmlStyleObj *o_;
        explicit CssDecl1Sub(HtmlStyleObj *o) : o_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return o_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }
        HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return o_->GetTypeInfoCount(n); }
        HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **t) override { return o_->GetTypeInfo(i, l, t); }
        HRESULT WINAPI GetIDsOfNames(const GUID &r, WCHAR **n, UINT c, LCID l, DISPID *ids) override { return o_->GetIDsOfNames(r, n, c, l, ids); }
        HRESULT WINAPI Invoke(DISPID id, const GUID &r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae) override { return o_->Invoke(id, r, l, f, dp, res, ei, ae); }
        HRESULT WINAPI get_length(LONG *p) override
        {
            if (!p) return E_POINTER;
            pthread_mutex_lock(&o_->store_->mu_);
            LONG n = (LONG)o_->store_->decls_.size();
            pthread_mutex_unlock(&o_->store_->mu_);
            return st_poke_u32(p, (uint32_t)n) ? S_OK : E_POINTER;
        }
        HRESULT WINAPI get_parentRule(VARIANT *p) override
        {
            if (!p || !tt_poke_zero(p, sizeof(*p))) return E_POINTER;
            return st_poke_u16(&p->vt, (uint16_t)VT_NULL) ? S_OK : E_POINTER;
        }
        HRESULT WINAPI getPropertyValue(BSTR name, BSTR *out) override
        {
            if (!tt::com_clear(out)) return E_POINTER;
            std::u16string nm;
            if (!read_bstr_s(name, nm) || nm.empty()) return mshtml_alloc_bstr(u"", out);
            std::u16string css = camel_to_css_name(nm);
            std::u16string val;
            bool found = false;
            if (o_->read_only_ && o_->bridge_) {
                found = resolve_cascaded_prop(o_->bridge_, css, val);
            } else {
                bool ie9 = o_->is_ie9();
                pthread_mutex_lock(&o_->store_->mu_);
                found = o_->store_->get_prop_locked(css, ie9, val);
                pthread_mutex_unlock(&o_->store_->mu_);
            }
            return mshtml_alloc_bstr(found ? val : u"", out);
        }
        HRESULT WINAPI getPropertyPriority(BSTR name, BSTR *out) override
        {
            if (!tt::com_clear(out)) return E_POINTER;
            std::u16string nm;
            if (!read_bstr_s(name, nm) || nm.empty()) return mshtml_alloc_bstr(u"", out);
            std::u16string css = camel_to_css_name(nm), val;
            bool imp = false;
            pthread_mutex_lock(&o_->store_->mu_);
            bool found = o_->store_->get_raw_locked(css, val, &imp);
            pthread_mutex_unlock(&o_->store_->mu_);
            return mshtml_alloc_bstr((found && imp) ? u"important" : u"", out);
        }
        HRESULT WINAPI removeProperty(BSTR name, BSTR *out) override
        {
            if (out && !tt::com_clear(out)) return E_POINTER;
            if (o_->read_only_) return kReadOnlyErr_s;
            std::u16string nm;
            if (!read_bstr_s(name, nm) || nm.empty()) return out ? mshtml_alloc_bstr(u"", out) : S_OK;
            std::u16string css = camel_to_css_name(nm), prev;
            bool ie9 = o_->is_ie9();
            pthread_mutex_lock(&o_->store_->mu_);
            bool found = o_->store_->get_prop_locked(css, ie9, prev);
            o_->store_->set_prop_locked(css, u"", false, ie9);
            pthread_mutex_unlock(&o_->store_->mu_);
            o_->sync_back_attr();
            return out ? mshtml_alloc_bstr(found ? prev : u"", out) : S_OK;
        }
        HRESULT WINAPI setProperty(BSTR name, VARIANT *val, VARIANT *prio) override
        {
            if (o_->read_only_) return kReadOnlyErr_s;
            std::u16string nm;
            if (!read_bstr_s(name, nm) || nm.empty()) return E_INVALIDARG;
            std::u16string css = camel_to_css_name(nm);
            std::u16string sval;
            bool is_num = false;
            if (val) {
                VARIANT vv{};
                if (!tt_probe_peek_copy(&vv, val, sizeof(vv))) return E_POINTER;
                if (!variant_to_css_value(vv, is_color_prop(css), sval, is_num)) return E_INVALIDARG;
            }
            bool imp = false;
            if (prio) {
                VARIANT pv{};
                if (!tt_probe_peek_copy(&pv, prio, sizeof(pv))) return E_POINTER;
                std::u16string ps; bool pn = false;
                if (variant_to_css_value(pv, false, ps, pn))
                    imp = tt_u16_ieq(trim_u16(ps), u"important");
            }
            bool ie9 = o_->is_ie9();
            pthread_mutex_lock(&o_->store_->mu_);
            HRESULT hr = o_->store_->set_prop_locked(css, sval, is_num, ie9, imp);
            pthread_mutex_unlock(&o_->store_->mu_);
            if (hr >= 0) o_->sync_back_attr();
            return hr;
        }
        HRESULT WINAPI item(LONG idx, BSTR *out) override
        {
            if (!tt::com_clear(out)) return E_POINTER;
            std::u16string res;
            pthread_mutex_lock(&o_->store_->mu_);
            if (idx >= 0 && (size_t)idx < o_->store_->decls_.size())
                res = o_->store_->decls_[(size_t)idx].prop;
            pthread_mutex_unlock(&o_->store_->mu_);
            return mshtml_alloc_bstr(res, out);
        }
        #define M_B(nm) \
            HRESULT WINAPI put_##nm(BSTR v) override { return o_->core_put_bstr(#nm, v); } \
            HRESULT WINAPI get_##nm(BSTR *p) override { return o_->core_get_bstr(#nm, p); }
        #define M_V(nm) \
            HRESULT WINAPI put_##nm(VARIANT v) override { return o_->core_put_var(#nm, v); } \
            HRESULT WINAPI get_##nm(VARIANT *p) override { return o_->core_get_var(#nm, p); }
        #define M_GV(nm) \
            HRESULT WINAPI get_##nm(VARIANT *p) override { return o_->core_get_var(#nm, p); }
        TT_CSS1_PROPS(M_B, M_V, M_GV)
        #undef M_B
        #undef M_V
        #undef M_GV
    } css1_{ this };

    struct CssDecl2Sub final : public IHTMLCSSStyleDeclaration2_s {
        HtmlStyleObj *o_;
        explicit CssDecl2Sub(HtmlStyleObj *o) : o_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return o_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }
        HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return o_->GetTypeInfoCount(n); }
        HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **t) override { return o_->GetTypeInfo(i, l, t); }
        HRESULT WINAPI GetIDsOfNames(const GUID &r, WCHAR **n, UINT c, LCID l, DISPID *ids) override { return o_->GetIDsOfNames(r, n, c, l, ids); }
        HRESULT WINAPI Invoke(DISPID id, const GUID &r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae) override { return o_->Invoke(id, r, l, f, dp, res, ei, ae); }
        #define M_B(nm) \
            HRESULT WINAPI put_##nm(BSTR v) override { return o_->core_put_bstr(#nm, v); } \
            HRESULT WINAPI get_##nm(BSTR *p) override { return o_->core_get_bstr(#nm, p); }
        #define M_V(nm) \
            HRESULT WINAPI put_##nm(VARIANT v) override { return o_->core_put_var(#nm, v); } \
            HRESULT WINAPI get_##nm(VARIANT *p) override { return o_->core_get_var(#nm, p); }
        TT_CSS2_PROPS(M_B, M_V)
        #undef M_B
        #undef M_V
    } css2_{ this };

    struct RuleStyleSub final : public IHTMLRuleStyle_s {
        HtmlStyleObj *o_;
        explicit RuleStyleSub(HtmlStyleObj *o) : o_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return o_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }
        HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return o_->GetTypeInfoCount(n); }
        HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **t) override { return o_->GetTypeInfo(i, l, t); }
        HRESULT WINAPI GetIDsOfNames(const GUID &r, WCHAR **n, UINT c, LCID l, DISPID *ids) override { return o_->GetIDsOfNames(r, n, c, l, ids); }
        HRESULT WINAPI Invoke(DISPID id, const GUID &r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae) override { return o_->Invoke(id, r, l, f, dp, res, ei, ae); }
        #define M_B(nm) \
            HRESULT WINAPI put_##nm(BSTR v) override { return o_->core_put_bstr(#nm, v); } \
            HRESULT WINAPI get_##nm(BSTR *p) override { return o_->core_get_bstr(#nm, p); }
        #define M_V(nm) \
            HRESULT WINAPI put_##nm(VARIANT v) override { return o_->core_put_var(#nm, v); } \
            HRESULT WINAPI get_##nm(VARIANT *p) override { return o_->core_get_var(#nm, p); }
        #define M_BOOL(nm) \
            HRESULT WINAPI put_##nm(VARIANT_BOOL v) override { return o_->put_##nm(v); } \
            HRESULT WINAPI get_##nm(VARIANT_BOOL *p) override { return o_->get_##nm(p); }
        #define M_GB(nm) \
            HRESULT WINAPI get_##nm(BSTR *p) override { return o_->core_get_bstr(#nm, p); }
        TT_RULE_PROPS(M_B, M_V, M_BOOL, M_GB)
        #undef M_B
        #undef M_V
        #undef M_BOOL
        #undef M_GB
        HRESULT WINAPI setAttribute(BSTR n, VARIANT v, LONG f) override { return o_->core_set_attribute(n, v, f); }
        HRESULT WINAPI getAttribute(BSTR n, LONG f, VARIANT *v) override { return o_->core_get_attribute(n, f, v); }
        HRESULT WINAPI removeAttribute(BSTR n, LONG f, VARIANT_BOOL *ok) override { return o_->core_remove_attribute(n, f, ok); }
    } rule_{ this };

public:
    HtmlStyleObj(IStyleNodeBridge *bridge, std::shared_ptr<CssStyleStore> store,
                 bool is_runtime, bool read_only, bool rule_mode, bool fixed_ie9 = false)
        : bridge_(bridge), store_(std::move(store)), is_runtime_(is_runtime),
          read_only_(read_only), rule_mode_(rule_mode), fixed_ie9_(fixed_ie9)
    {
        if (bridge_) bridge_->style_addref();
        if (!store_) store_ = tt_mshtml_create_style_store();
    }

    IHTMLCSSStyleDeclaration_s *as_css1() { return &css1_; }
    IHTMLRuleStyle_s *as_rule() { return &rule_; }

    static inline __attribute__((always_inline)) bool guid_eq_s(const GUID &a, const GUID &b)
    {
        uint64_t a0, a1, b0, b1;
        memcpy(&a0, &a, 8); memcpy(&a1, reinterpret_cast<const char *>(&a) + 8, 8);
        memcpy(&b0, &b, 8); memcpy(&b1, reinterpret_cast<const char *>(&b) + 8, 8);
        return ((a0 ^ b0) | (a1 ^ b1)) == 0;
    }

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &riid, void **ppv) override
    {
        HRESULT err = E_NOINTERFACE; GUID giid{};
        if (!mshtml_probe_qi(tt_refiid_ptr(riid), ppv, &giid, &err)) return err;
        void *iface = nullptr;
        if (read_only_) {
            if (guid_eq_s(giid, IID_IUnknown) || guid_eq_s(giid, IID_IDispatch_s) || guid_eq_s(giid, IID_IHTMLCSSStyleDeclaration_s))
                iface = static_cast<IHTMLCSSStyleDeclaration_s *>(&css1_);
            else if (guid_eq_s(giid, IID_IHTMLCSSStyleDeclaration2_s))
                iface = static_cast<IHTMLCSSStyleDeclaration2_s *>(&css2_);
            else if (guid_eq_s(giid, IID_IDispatchEx_s))
                iface = static_cast<IDispatchEx_s *>(&dispex_);
            else
                return E_NOINTERFACE;
            return tt::com_publish(ppv, iface, this);
        }
        if (rule_mode_) {
            if (guid_eq_s(giid, IID_IUnknown) || guid_eq_s(giid, IID_IDispatch_s) || guid_eq_s(giid, IID_IHTMLRuleStyle_s))
                iface = static_cast<IHTMLRuleStyle_s *>(&rule_);
        } else {
            if (guid_eq_s(giid, IID_IUnknown) || guid_eq_s(giid, IID_IDispatch_s) || guid_eq_s(giid, IID_IHTMLStyle_s))
                iface = static_cast<IHTMLStyle_s *>(this);
        }
        if (!iface) {
            if (guid_eq_s(giid, IID_IHTMLStyle_s))                     iface = static_cast<IHTMLStyle_s *>(this);
            else if (guid_eq_s(giid, IID_IHTMLStyle2_s))               iface = static_cast<IHTMLStyle2_s *>(&style2_);
            else if (guid_eq_s(giid, IID_IHTMLStyle3_s))               iface = static_cast<IHTMLStyle3_s *>(&style3_);
            else if (guid_eq_s(giid, IID_IHTMLStyle4_s))               iface = static_cast<IHTMLStyle4_s *>(&style4_);
            else if (guid_eq_s(giid, IID_IHTMLStyle5_s))               iface = static_cast<IHTMLStyle5_s *>(&style5_);
            else if (guid_eq_s(giid, IID_IHTMLStyle6_s))               iface = static_cast<IHTMLStyle6_s *>(&style6_);
            else if (guid_eq_s(giid, IID_IHTMLCSSStyleDeclaration_s))  iface = static_cast<IHTMLCSSStyleDeclaration_s *>(&css1_);
            else if (guid_eq_s(giid, IID_IHTMLCSSStyleDeclaration2_s)) iface = static_cast<IHTMLCSSStyleDeclaration2_s *>(&css2_);
            else if (guid_eq_s(giid, IID_IHTMLRuleStyle_s))            iface = static_cast<IHTMLRuleStyle_s *>(&rule_);
            else if (guid_eq_s(giid, IID_IDispatchEx_s))               iface = static_cast<IDispatchEx_s *>(&dispex_);
            else return E_NOINTERFACE;
        }
        return tt::com_publish(ppv, iface, this);
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (r == 0) TT_COM_DELETE_THIS(); return (ULONG)r; }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return st_poke_u32(n, 1u) ? S_OK : E_POINTER; }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ITypeInfo **t) override
    {
        if (!tt::com_clear(t)) return E_POINTER;
        if (i != 0) return kDispEBadIdx_s;
        const GUID &diid = read_only_ ? DIID_DispHTMLW3CComputedStyle_s
                                      : (rule_mode_ ? DIID_DispHTMLRuleStyle_s : DIID_DispHTMLStyle_s);
        return tt_mshtml_create_disp_typeinfo(diid, t);
    }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT c, LCID, DISPID *ids) override
    {
        if (!ids || !names || c == 0) return E_INVALIDARG;
        if (!tt_probe_read_array(names, c, sizeof(WCHAR *)) ||
            !tt_probe_write_array(ids, c, sizeof(DISPID))) return E_POINTER;
        WCHAR *name0 = nullptr;
        if (!tt_probe_peek_copy(&name0, names, sizeof(name0))) return E_POINTER;
        std::u16string nm;
        if (!read_guest_wstr_s(name0, nm) || nm.empty()) {
            for (UINT i = 0; i < c; i++) if (!st_poke_u32(&ids[i], (uint32_t)-1)) return E_POINTER;
            return kDispEUnknown_s;
        }
        DISPID id = intern_disp_name(nm);
        if (id == -1) {
            for (UINT i = 0; i < c; i++) if (!st_poke_u32(&ids[i], (uint32_t)-1)) return E_POINTER;
            return E_OUTOFMEMORY;
        }
        if (!st_poke_u32(&ids[0], (uint32_t)id)) return E_POINTER;
        for (UINT i = 1; i < c; i++) if (!st_poke_u32(&ids[i], (uint32_t)-1)) return E_POINTER;
        return c == 1 ? S_OK : kDispEUnknown_s;
    }
    HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID, WORD wFlags, DISPPARAMS *pdp,
                          VARIANT *pvarRes, EXCEPINFO *, UINT *) override
    {
        return disp_invoke_common(id, wFlags, pdp, pvarRes);
    }

    /* IHTMLStyle_s methods */
    #define M_B(nm) \
        HRESULT WINAPI put_##nm(BSTR v) override { return core_put_bstr(#nm, v); } \
        HRESULT WINAPI get_##nm(BSTR *p) override { return core_get_bstr(#nm, p); }
    #define M_V(nm) \
        HRESULT WINAPI put_##nm(VARIANT v) override { return core_put_var(#nm, v); } \
        HRESULT WINAPI get_##nm(VARIANT *p) override { return core_get_var(#nm, p); }
    #define M_BOOL(nm) \
        HRESULT WINAPI put_##nm(VARIANT_BOOL v) override { return put_tdec_##nm(v); } \
        HRESULT WINAPI get_##nm(VARIANT_BOOL *p) override { return get_tdec_##nm(p); }
    #define M_GB(nm) \
        HRESULT WINAPI get_##nm(BSTR *p) override { return core_get_bstr(#nm, p); }
    #define M_L(nm) \
        HRESULT WINAPI put_##nm(LONG v) override { return core_put_pixel(#nm + 5, v); } \
        HRESULT WINAPI get_##nm(LONG *p) override { return core_get_pixel(#nm + 5, p); }
    #define M_F(nm) \
        HRESULT WINAPI put_##nm(float v) override { return core_put_pos(#nm + 3, v); } \
        HRESULT WINAPI get_##nm(float *p) override { return core_get_pos(#nm + 3, p); }
    TT_ST1_PROPS(M_B, M_V, M_BOOL, M_GB, M_L, M_F)
    #undef M_B
    #undef M_V
    #undef M_BOOL
    #undef M_GB
    #undef M_L
    #undef M_F

    HRESULT put_tdec_textDecorationNone(VARIANT_BOOL v)        { return core_put_tdec_bool(u"none", v); }
    HRESULT get_tdec_textDecorationNone(VARIANT_BOOL *p)       { return core_get_tdec_bool(u"none", p); }
    HRESULT put_tdec_textDecorationUnderline(VARIANT_BOOL v)   { return core_put_tdec_bool(u"underline", v); }
    HRESULT get_tdec_textDecorationUnderline(VARIANT_BOOL *p)  { return core_get_tdec_bool(u"underline", p); }
    HRESULT put_tdec_textDecorationOverline(VARIANT_BOOL v)    { return core_put_tdec_bool(u"overline", v); }
    HRESULT get_tdec_textDecorationOverline(VARIANT_BOOL *p)   { return core_get_tdec_bool(u"overline", p); }
    HRESULT put_tdec_textDecorationLineThrough(VARIANT_BOOL v) { return core_put_tdec_bool(u"line-through", v); }
    HRESULT get_tdec_textDecorationLineThrough(VARIANT_BOOL *p){ return core_get_tdec_bool(u"line-through", p); }
    HRESULT put_tdec_textDecorationBlink(VARIANT_BOOL v)       { return core_put_tdec_bool(u"blink", v); }
    HRESULT get_tdec_textDecorationBlink(VARIANT_BOOL *p)      { return core_get_tdec_bool(u"blink", p); }

    HRESULT WINAPI setAttribute(BSTR name, VARIANT val, LONG flags) override { return core_set_attribute(name, val, flags); }
    HRESULT WINAPI getAttribute(BSTR name, LONG flags, VARIANT *val) override { return core_get_attribute(name, flags, val); }
    HRESULT WINAPI removeAttribute(BSTR name, LONG flags, VARIANT_BOOL *ok) override { return core_remove_attribute(name, flags, ok); }
    HRESULT WINAPI toString(BSTR *s) override { return mshtml_alloc_bstr(u"[object]", s); }
};

/* ---- HtmlCurrentStyleObj: IHTMLCurrentStyle1..4 ---- */
class HtmlCurrentStyleObj final : public IHTMLCurrentStyle_s {
    LONG refs_ = 1;
    IStyleNodeBridge *bridge_ = nullptr;

    ~HtmlCurrentStyleObj() { if (bridge_) bridge_->style_release(); }

    HRESULT WINAPI cur_get_bstr(const char *prop_camel, BSTR *p)
    {
        if (!p) return E_INVALIDARG;
        if (!tt::com_clear(p)) return E_POINTER;
        std::u16string css = ascii_camel_to_css(prop_camel);
        std::u16string val;
        bool found = resolve_cascaded_prop(bridge_, css, val);
        return mshtml_alloc_bstr_opt(val, found, p);
    }

    HRESULT WINAPI cur_get_var(const char *prop_camel, VARIANT *p)
    {
        if (!p) return E_INVALIDARG;
        if (!tt_poke_zero(p, sizeof(VARIANT))) return E_POINTER;
        std::u16string css = ascii_camel_to_css(prop_camel);
        std::u16string val;
        bool found = resolve_cascaded_prop(bridge_, css, val);
        VARIANT out_v{};
        tt_VariantInit(&out_v);
        if (css == u"font-weight") {
            LONG w = 400;
            if (found) {
                std::u16string l = tt_u16_ascii_lower(val);
                if (l == u"bold") w = 700;
                else if (l == u"normal") w = 400;
                else { double d = 400; size_t ep = 0; if (parse_number_prefix(l, d, ep)) w = clamp_double_to_long(d); }
            }
            out_v.vt = VT_I4; out_v.lVal = w;
            return tt_probe_poke_copy(p, &out_v, sizeof(out_v)) ? S_OK : E_POINTER;
        }
        if (css == u"z-index") {
            if (!found || tt_u16_ieq(val, u"auto")) {
                out_v.vt = VT_I4; out_v.lVal = 0;
                return tt_probe_poke_copy(p, &out_v, sizeof(out_v)) ? S_OK : E_POINTER;
            }
            double d = 0; size_t ep = 0;
            if (parse_number_prefix(val, d, ep) && ep == val.size()) {
                out_v.vt = VT_I4; out_v.lVal = clamp_llround_to_long(d);
                return tt_probe_poke_copy(p, &out_v, sizeof(out_v)) ? S_OK : E_POINTER;
            }
        }
        out_v.vt = VT_BSTR;
        if (!found) {
            out_v.bstrVal = nullptr;
            return tt_probe_poke_copy(p, &out_v, sizeof(out_v)) ? S_OK : E_POINTER;
        }
        BSTR b = tt_alloc_bstr(val);
        if (!b) return E_OUTOFMEMORY;
        out_v.bstrVal = b;
        if (!tt_probe_poke_copy(p, &out_v, sizeof(out_v))) {
            tt_SysFreeString(b);
            return E_POINTER;
        }
        return S_OK;
    }

    HRESULT WINAPI cur_get_bool(const char *prop_camel, VARIANT_BOOL *p)
    {
        if (!st_poke_u16(p, (uint16_t)VARIANT_FALSE)) return E_POINTER;
        if (std::strcmp(prop_camel, "hasLayout") == 0) {
            std::u16string tag = bridge_ ? bridge_->style_get_tag_upper() : u"";
            if (tag == u"BODY" || tag == u"HTML" || tag == u"TABLE" || tag == u"TD" || tag == u"IMG" || tag == u"INPUT")
                return st_poke_u16(p, (uint16_t)VARIANT_TRUE) ? S_OK : E_POINTER;
            NodeRuleSnapshot snap{ bridge_, bridge_ ? bridge_->style_is_ie9() : false };
            std::u16string v;
            if ((resolve_cascaded_prop(bridge_, u"width", v, &snap) && v != u"auto") ||
                (resolve_cascaded_prop(bridge_, u"height", v, &snap) && v != u"auto") ||
                (resolve_cascaded_prop(bridge_, u"position", v, &snap) && v == u"absolute") ||
                (resolve_cascaded_prop(bridge_, u"float", v, &snap) && v != u"none") ||
                (resolve_cascaded_prop(bridge_, u"zoom", v, &snap) && v != u"normal"))
                return st_poke_u16(p, (uint16_t)VARIANT_TRUE) ? S_OK : E_POINTER;
            return S_OK;
        }
        if (std::strcmp(prop_camel, "isBlock") == 0) {
            std::u16string d;
            if (resolve_cascaded_prop(bridge_, u"display", d) && d == u"block")
                return st_poke_u16(p, (uint16_t)VARIANT_TRUE) ? S_OK : E_POINTER;
            return S_OK;
        }
        return S_OK;
    }

    struct DispExSub final : public IDispatchEx_s {
        HtmlCurrentStyleObj *o_;
        explicit DispExSub(HtmlCurrentStyleObj *o) : o_(o) {}
        HRESULT WINAPI TT_NOSP QueryInterface(const GUID &riid, void **ppv) override { return o_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }
        HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return o_->GetTypeInfoCount(n); }
        HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **t) override { return o_->GetTypeInfo(i, l, t); }
        HRESULT WINAPI GetIDsOfNames(const GUID &r, WCHAR **n, UINT c, LCID l, DISPID *ids) override { return o_->GetIDsOfNames(r, n, c, l, ids); }
        HRESULT WINAPI Invoke(DISPID id, const GUID &r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae) override { return o_->Invoke(id, r, l, f, dp, res, ei, ae); }
        HRESULT WINAPI GetDispID(BSTR, DWORD, DISPID *pid) override { if (pid) (void)st_poke_u32(pid, (uint32_t)-1); return kDispEUnknown_s; }
        HRESULT WINAPI InvokeEx(DISPID id, LCID l, WORD f, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, void *) override { return o_->Invoke(id, IID_IUnknown, l, f, dp, res, ei, nullptr); }
        HRESULT WINAPI DeleteMemberByName(BSTR, DWORD) override { return S_OK; }
        HRESULT WINAPI DeleteMemberByDispID(DISPID) override { return S_OK; }
        HRESULT WINAPI GetMemberProperties(DISPID, DWORD, DWORD *p) override { if (p) (void)st_poke_u32(p, 0u); return S_OK; }
        HRESULT WINAPI GetMemberName(DISPID, BSTR *p) override { if (p) (void)tt::com_clear(p); return kDispEMember_s; }
        HRESULT WINAPI GetNextDispID(DWORD, DISPID, DISPID *p) override { if (p) (void)st_poke_u32(p, (uint32_t)-1); return S_FALSE; }
        HRESULT WINAPI GetNameSpaceParent(tt::IUnknown **p) override { return tt::com_clear(p) ? E_NOTIMPL : E_POINTER; }
    } dispex_{ this };

    struct Cur2Sub final : public IHTMLCurrentStyle2_s {
        HtmlCurrentStyleObj *o_;
        explicit Cur2Sub(HtmlCurrentStyleObj *o) : o_(o) {}
        HRESULT WINAPI TT_NOSP QueryInterface(const GUID &riid, void **ppv) override { return o_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }
        HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return o_->GetTypeInfoCount(n); }
        HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **t) override { return o_->GetTypeInfo(i, l, t); }
        HRESULT WINAPI GetIDsOfNames(const GUID &r, WCHAR **n, UINT c, LCID l, DISPID *ids) override { return o_->GetIDsOfNames(r, n, c, l, ids); }
        HRESULT WINAPI Invoke(DISPID id, const GUID &r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae) override { return o_->Invoke(id, r, l, f, dp, res, ei, ae); }
        #define M_GB(nm)    HRESULT WINAPI get_##nm(BSTR *p) override { return o_->cur_get_bstr(#nm, p); }
        #define M_GV(nm)    HRESULT WINAPI get_##nm(VARIANT *p) override { return o_->cur_get_var(#nm, p); }
        #define M_GBOOL(nm) HRESULT WINAPI get_##nm(VARIANT_BOOL *p) override { return o_->cur_get_bool(#nm, p); }
        TT_CUR2_PROPS(M_GB, M_GV, M_GBOOL)
        #undef M_GB
        #undef M_GV
        #undef M_GBOOL
    } cur2_{ this };

    struct Cur3Sub final : public IHTMLCurrentStyle3_s {
        HtmlCurrentStyleObj *o_;
        explicit Cur3Sub(HtmlCurrentStyleObj *o) : o_(o) {}
        HRESULT WINAPI TT_NOSP QueryInterface(const GUID &riid, void **ppv) override { return o_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }
        HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return o_->GetTypeInfoCount(n); }
        HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **t) override { return o_->GetTypeInfo(i, l, t); }
        HRESULT WINAPI GetIDsOfNames(const GUID &r, WCHAR **n, UINT c, LCID l, DISPID *ids) override { return o_->GetIDsOfNames(r, n, c, l, ids); }
        HRESULT WINAPI Invoke(DISPID id, const GUID &r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae) override { return o_->Invoke(id, r, l, f, dp, res, ei, ae); }
        #define M_GB(nm) HRESULT WINAPI get_##nm(BSTR *p) override { return o_->cur_get_bstr(#nm, p); }
        #define M_GV(nm) HRESULT WINAPI get_##nm(VARIANT *p) override { return o_->cur_get_var(#nm, p); }
        TT_CUR3_PROPS(M_GB, M_GV)
        #undef M_GB
        #undef M_GV
    } cur3_{ this };

    struct Cur4Sub final : public IHTMLCurrentStyle4_s {
        HtmlCurrentStyleObj *o_;
        explicit Cur4Sub(HtmlCurrentStyleObj *o) : o_(o) {}
        HRESULT WINAPI TT_NOSP QueryInterface(const GUID &riid, void **ppv) override { return o_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }
        HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return o_->GetTypeInfoCount(n); }
        HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **t) override { return o_->GetTypeInfo(i, l, t); }
        HRESULT WINAPI GetIDsOfNames(const GUID &r, WCHAR **n, UINT c, LCID l, DISPID *ids) override { return o_->GetIDsOfNames(r, n, c, l, ids); }
        HRESULT WINAPI Invoke(DISPID id, const GUID &r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae) override { return o_->Invoke(id, r, l, f, dp, res, ei, ae); }
        #define M_GB(nm) HRESULT WINAPI get_##nm(BSTR *p) override { return o_->cur_get_bstr(#nm, p); }
        #define M_GV(nm) HRESULT WINAPI get_##nm(VARIANT *p) override { return o_->cur_get_var(#nm, p); }
        TT_CUR4_PROPS(M_GB, M_GV)
        #undef M_GB
        #undef M_GV
    } cur4_{ this };

public:
    explicit HtmlCurrentStyleObj(IStyleNodeBridge *bridge) : bridge_(bridge)
    {
        if (bridge_) bridge_->style_addref();
    }

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &riid, void **ppv) override
    {
        HRESULT err = E_NOINTERFACE; GUID giid{};
        if (!mshtml_probe_qi(tt_refiid_ptr(riid), ppv, &giid, &err)) return err;
        if (giid == IID_IUnknown || giid == IID_IDispatch_s || giid == IID_IHTMLCurrentStyle_s)
            return tt::com_publish(ppv, static_cast<IHTMLCurrentStyle_s *>(this), this);
        if (giid == IID_IHTMLCurrentStyle2_s) return tt::com_publish(ppv, static_cast<IHTMLCurrentStyle2_s *>(&cur2_), this);
        if (giid == IID_IHTMLCurrentStyle3_s) return tt::com_publish(ppv, static_cast<IHTMLCurrentStyle3_s *>(&cur3_), this);
        if (giid == IID_IHTMLCurrentStyle4_s) return tt::com_publish(ppv, static_cast<IHTMLCurrentStyle4_s *>(&cur4_), this);
        if (giid == IID_IDispatchEx_s)        return tt::com_publish(ppv, static_cast<IDispatchEx_s *>(&dispex_), this);
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (r == 0) TT_COM_DELETE_THIS(); return (ULONG)r; }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return st_poke_u32(n, 1u) ? S_OK : E_POINTER; }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ITypeInfo **t) override
    {
        if (!tt::com_clear(t)) return E_POINTER;
        return i == 0 ? tt_mshtml_create_disp_typeinfo(DIID_DispHTMLCurrentStyle_s, t) : kDispEBadIdx_s;
    }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT c, LCID, DISPID *ids) override
    {
        if (!ids || !names || c == 0) return E_INVALIDARG;
        size_t names_bytes = 0, ids_bytes = 0;
        if (!tt::checked_mul((size_t)c, sizeof(WCHAR *), &names_bytes) ||
            !tt::checked_mul((size_t)c, sizeof(DISPID), &ids_bytes) ||
            !tt_mem_readable(names, names_bytes) || !tt_mem_writable(ids, ids_bytes))
            return E_POINTER;
        for (UINT i = 0; i < c; i++) {
            if (!st_poke_u32(&ids[i], (uint32_t)-1)) return E_POINTER;
        }
        return kDispEUnknown_s;
    }
    HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID, WORD flags, DISPPARAMS *, VARIANT *res, EXCEPINFO *, UINT *) override
    {
        if (res && !tt_poke_zero(res, sizeof(VARIANT))) return E_POINTER;
        if (id == 0 && (flags & 2) && res) {
            BSTR b = nullptr; HRESULT hr = mshtml_alloc_bstr(u"[object]", &b);
            if (hr >= 0) {
                VARIANT v{}; tt_VariantInit(&v); v.vt = VT_BSTR; v.bstrVal = b;
                if (!tt_probe_poke_copy(res, &v, sizeof(v))) { tt_SysFreeString(b); return E_POINTER; }
            }
            return hr;
        }
        return kDispEMember_s;
    }
    #define M_GB(nm) HRESULT WINAPI get_##nm(BSTR *p) override { return cur_get_bstr(#nm, p); }
    #define M_GV(nm) HRESULT WINAPI get_##nm(VARIANT *p) override { return cur_get_var(#nm, p); }
    TT_CUR1_A(M_GB, M_GV)
    HRESULT WINAPI getAttribute(BSTR name, LONG, VARIANT *val) override
    {
        if (!val) return E_INVALIDARG;
        if (!tt_poke_zero(val, sizeof(VARIANT))) return E_POINTER;
        bool is_null = false;
        std::u16string nm;
        if (!read_bstr_s(name, nm, &is_null) || is_null || nm.empty()) return E_INVALIDARG;
        std::u16string css = camel_to_css_name(nm), sval;
        bool found = resolve_cascaded_prop(bridge_, css, sval);
        VARIANT out_v{};
        tt_VariantInit(&out_v);
        out_v.vt = VT_BSTR;
        if (!found) {
            out_v.bstrVal = nullptr;
            return tt_probe_poke_copy(val, &out_v, sizeof(out_v)) ? S_OK : E_POINTER;
        }
        BSTR b = tt_alloc_bstr(sval);
        if (!b) return E_OUTOFMEMORY;
        out_v.bstrVal = b;
        if (!tt_probe_poke_copy(val, &out_v, sizeof(out_v))) {
            tt_SysFreeString(b);
            return E_POINTER;
        }
        return S_OK;
    }
    TT_CUR1_B(M_GB, M_GV)
    #undef M_GB
    #undef M_GV
};

/* ---- Public Factory Functions ---- */
HRESULT tt_mshtml_create_elem_style(IStyleNodeBridge *bridge, bool is_runtime, void **ppv)
{
    if (!tt::com_clear(ppv)) return E_POINTER;
    if (!bridge) return E_INVALIDARG;
    auto store = is_runtime ? bridge->style_get_runtime_store() : bridge->style_get_inline_store();
    if (!store) return E_OUTOFMEMORY;
    auto *obj = new (std::nothrow) HtmlStyleObj(bridge, std::move(store), is_runtime, false, false);
    return tt::com_publish_owned(ppv, static_cast<IHTMLStyle_s *>(obj), obj);
}

HRESULT tt_mshtml_create_current_style(IStyleNodeBridge *bridge, void **ppv)
{
    if (!tt::com_clear(ppv)) return E_POINTER;
    if (!bridge) return E_INVALIDARG;
    auto *obj = new (std::nothrow) HtmlCurrentStyleObj(bridge);
    return tt::com_publish_owned(ppv, static_cast<IHTMLCurrentStyle_s *>(obj), obj);
}

HRESULT tt_mshtml_create_computed_style(IStyleNodeBridge *bridge, void **ppv)
{
    if (!tt::com_clear(ppv)) return E_POINTER;
    auto store = bridge ? bridge->style_get_inline_store() : tt_mshtml_create_style_store();
    auto *obj = new (std::nothrow) HtmlStyleObj(bridge, std::move(store), false, true, false, true);
    return tt::com_publish_owned(ppv, obj ? static_cast<IHTMLCSSStyleDeclaration_s *>(obj->as_css1()) : nullptr, obj);
}

HRESULT tt_mshtml_create_rule_style(const std::shared_ptr<CssStyleStore> &store, bool ie9, void **ppv)
{
    if (!tt::com_clear(ppv)) return E_POINTER;
    auto *obj = new (std::nothrow) HtmlStyleObj(nullptr, store, false, false, true, ie9);
    return tt::com_publish_owned(ppv, obj ? static_cast<IHTMLRuleStyle_s *>(obj->as_rule()) : nullptr, obj);
}

} // namespace tt_mshtml
