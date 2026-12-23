/*
 * mshtml_text.cpp: decodes, wraps and draws the WebBrowser control's page as text (mshtml_text.h).
 * The page is untrusted: every step is one pass over a text of bounded size.
 */
#include "mshtml_text.h"
#include "ui.h"
#include "util/ascii.h"
#include "util/charset.h"
#include "util/str_conv.h"
#include <algorithm>

namespace tt_mshtml {

/* the code page named after "charset" in s (lower case); 0: none, or not known */
static UINT charset_in(const std::string &s)
{
    size_t p = s.find("charset");
    if (p == std::string::npos) return 0;
    p = s.find_first_not_of(" \t=\"'", p + 7);
    if (p == std::string::npos) return 0;
    return tt_mlang_charset_cp(s.substr(p, s.find_first_of(" \t\r\n;\"'/>", p) - p));
}

std::u16string tt_mshtml_decode_html(const std::string &b, const std::string &content_type)
{
    auto starts = [&](const char *s, size_t n) { return b.compare(0, n, s, n) == 0; };
    UINT cp = 0;
    size_t skip = 0;
    if (starts("\xEF\xBB\xBF", 3)) { cp = 65001; skip = 3; }
    else if (starts("\xFF\xFE", 2)) { cp = 1200; skip = 2; }
    else if (starts("\xFE\xFF", 2)) { cp = 1201; skip = 2; }
    else if (starts("<\0", 2)) cp = 1200;   /* a program's own UTF-16 string, saved without a byte order mark */
    else if (starts("\0<", 2)) cp = 1201;
    if (!cp) cp = charset_in(tt_ascii_lower_str(content_type));
    if (!cp) {
        std::string head = tt_ascii_lower_str(b.substr(0, 4096));
        for (size_t p = head.find("<meta"); p != std::string::npos && !cp; p = head.find("<meta", p + 5))
            cp = charset_in(head.substr(p, head.find('>', p) - p));
        if (cp == 1200 || cp == 1201) cp = 65001;   /* it was readable as bytes, so it is not UTF-16 */
    }
    std::u16string out;
    if (!cp) {   /* not declared */
        if (tt_utf8_to_u16_strict((const uint8_t *)b.data(), b.size(), out)) return out;
        return tt_acp_to_u16(b);
    }
    if (!tt_mlang_decode(cp, b.data() + skip, b.size() - skip, out)) return tt_acp_to_u16(b);
    return out;
}

/* UTF-8, with a byte order mark unless it is ASCII: the page's own <meta> may name another charset */
std::string tt_mshtml_encode_html(const std::u16string &html)
{
    std::string b = tt_u16_to_utf8(html);
    return b.size() == html.size() ? b : "\xEF\xBB\xBF" + b;
}

/* the logical units of an inch: pixels, but not in a metric mapping mode */
static int units_per_inch(HDC dc)
{
    UI("gdi32", GetMapMode, int (WINAPI *)(HDC));
    UI("gdi32", GetDeviceCaps, int (WINAPI *)(HDC, int));
    static constexpr int kMetric[] = { 254, 2540, 100, 1000, 1440 };   /* MM_LOMETRIC (2) to MM_TWIPS (6) */
    const int mode = GetMapMode_(dc), n = mode >= 2 && mode <= 6 ? kMetric[mode - 2] : GetDeviceCaps_(dc, 90 /* LOGPIXELSY */);
    return n > 0 ? n : 96;
}

/* the page's fonts, selected into a DC whose state is restored at the end */
struct PageFonts {
    HDC dc;
    int dpi;
    HANDLE font[8] = {};
    int height[8] = {};
    explicit PageFonts(HDC d) : dc(d), dpi(units_per_inch(d))
    {
        UI("gdi32", SaveDC, int (WINAPI *)(HDC));
        SaveDC_(dc);
    }
    ~PageFonts()
    {
        UI("gdi32", RestoreDC, BOOL (WINAPI *)(HDC, int));
        UI("gdi32", DeleteObject, BOOL (WINAPI *)(HANDLE));
        RestoreDC_(dc, -1);
        for (HANDLE f : font) if (f) DeleteObject_(f);
    }
    int px(int at_96) const { return tt_ui::muldiv(at_96, dpi, 96); }
    /* selects the font of a style; returns its line height */
    int select(uint8_t style)
    {
        static constexpr int kPixels[8] = { 16, 32, 24, 19, 16, 14, 12, 16 };   /* Internet Explorer's sizes at 96 dpi */
        UI("gdi32", CreateFontW, HANDLE (WINAPI *)(int, int, int, int, int, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, LPCWSTR));
        int i = style & 7;
        tt_ui::gdi g(dc);
        if (!font[i]) {
            font[i] = CreateFontW_(-px(kPixels[i]), 0, 0, 0, i ? 700 : 400, 0, 0, 0, 1 /* DEFAULT_CHARSET */, 0, 0, 0, 0, (LPCWSTR)u"Segoe UI");
            g.select(font[i]);
            height[i] = g.line_height();
        } else g.select(font[i]);
        return height[i];
    }
};

/* a line may end before or after these without a space */
static bool ideograph(char16_t c)
{
    return (c >= 0x2E80 && c < 0xA4D0) || (c >= 0xAC00 && c < 0xE000 /* Hangul, surrogate pairs */) || (c >= 0xF900 && c < 0xFB00) ||
           (c >= 0xFE30 && c < 0xFE50) || (c >= 0xFF00 && c < 0xFFF0);
}
static bool may_break(const std::u16string &t, size_t i)   /* between t[i - 1] and t[i] */
{
    char16_t a = t[i - 1], b = t[i];
    if (a == u' ') return true;
    if (!ideograph(a) && !ideograph(b)) return a == u'-';
    static constexpr std::u16string_view kNotFirst = u"\u3001\u3002\uFF0C\uFF0E\uFF1A\uFF1B\uFF1F\uFF01\uFF09\u300B\u300D\u300F\u3011\u3015\u3009"
                                                     u"\u201D\u2019\u2026\u2014\u30FC\u00B7\u00A0\uFF05%),.:;?!]}";
    static constexpr std::u16string_view kNotLast = u"\uFF08\u300A\u300C\u300E\u3010\u3014\u3008\u201C\u2018\u00A0([{";
    return !(b >= 0xDC00 && b < 0xE000) && kNotFirst.find(b) == std::u16string_view::npos && kNotLast.find(a) == std::u16string_view::npos;
}

HtmlLayout tt_mshtml_layout_text(HDC dc, const HtmlText &t, int width)
{
    UI("gdi32", GetTextExtentExPointW, BOOL (WINAPI *)(HDC, LPCWSTR, int, int, int *, int *, SIZE *));
    HtmlLayout l;
    PageFonts fonts(dc);
    const size_t n = t.text.size();
    l.width = width;
    l.line_height = fonts.select(0);
    l.advance.resize(n);
    int dx[1024];
    for (size_t i = 0; i < n;) {
        size_t e = i + 1;
        while (e < n && e - i < 1024 && t.style[e] == t.style[i]) e++;
        if (e < n && e - i > 1 && t.text[e] >= 0xDC00 && t.text[e] < 0xE000) e--;   /* a pair stays whole */
        fonts.select(t.style[i]);
        SIZE sz;
        int last = 0;
        if (!GetTextExtentExPointW_(dc, (LPCWSTR)t.text.data() + i, (int)(e - i), 0, nullptr, dx, &sz)) std::fill_n(dx, e - i, 0);
        for (size_t k = i; k < e; k++) { l.advance[k] = t.text[k] == u'\n' ? 0 : dx[k - i] - last; last = dx[k - i]; }
        i = e;
    }

    const int margin = fonts.px(8), indent = fonts.px(24);
    int y = margin;
    for (size_t i = 0; i < n;) {
        const int x = margin + (t.style[i] >> 4) * indent, room = std::max(width - margin - x, indent);
        size_t j = i, brk = i;
        int w = 0;
        for (; j < n && t.text[j] != u'\n'; w += l.advance[j++]) {
            if (j > i && may_break(t.text, j)) brk = j;
            if (j > i && ((w + l.advance[j] > room && t.text[j] != u' ') || j - i >= 4096)) {
                if (brk > i) j = brk;
                else if (j - i > 1 && t.text[j] >= 0xDC00 && t.text[j] < 0xE000) j--;
                break;
            }
        }
        int h = fonts.height[t.style[i] & 7];
        for (size_t k = i; k < j; k++) h = std::max(h, fonts.height[t.style[k] & 7]);
        l.lines.push_back({ (uint32_t)i, (uint32_t)(j - i), x, y });
        y += h;
        i = j + (j < n && t.text[j] == u'\n');
    }
    l.height = y + margin;
    return l;
}

void tt_mshtml_draw_text(HDC dc, const RECT &rc, const HtmlText &t, const HtmlLayout &l, int scroll)
{
    UI("gdi32", TextOutW, BOOL (WINAPI *)(HDC, int, int, LPCWSTR, int));
    UI("gdi32", SetTextAlign, UINT (WINAPI *)(HDC, UINT));
    UI("gdi32", IntersectClipRect, int (WINAPI *)(HDC, int, int, int, int));
    PageFonts fonts(dc);
    tt_ui::gdi g(dc);
    IntersectClipRect_(dc, rc.left, rc.top, rc.right, rc.bottom);
    SetTextAlign_(dc, 0);
    g.mode(1 /* TRANSPARENT */);
    g.fg(tt_ui::syscolor(8 /* COLOR_WINDOWTEXT */));
    const int right = rc.right < rc.left ? -1 : 1, down = rc.bottom < rc.top ? -1 : 1;
    auto line = std::upper_bound(l.lines.begin(), l.lines.end(), scroll, [](int at, const HtmlLine &i) { return at < i.y; });
    if (line != l.lines.begin()) --line;   /* the one the top edge cuts */
    for (; line != l.lines.end() && line->y - scroll < (rc.bottom - rc.top) * down; ++line) {
        int x = rc.left + line->x * right;
        for (size_t i = line->pos, end = i + line->len; i < end;) {
            size_t e = i;
            int w = 0;
            while (e < end && t.style[e] == t.style[i]) w += l.advance[e++];
            fonts.select(t.style[i]);
            TextOutW_(dc, x, rc.top + (line->y - scroll) * down, (LPCWSTR)t.text.data() + i, (int)(e - i));
            x += w * right;
            i = e;
        }
    }
}

HRESULT tt_mshtml_draw_view(DWORD aspect, HDC dc, const void *bounds, const HtmlText &t, int scroll)
{
    if (aspect != 1 /* DVASPECT_CONTENT */) return (HRESULT)0x8004006Bu;   /* DV_E_DVASPECT */
    UI("gdi32", GetObjectType, DWORD (WINAPI *)(HDC));
    UI("gdi32", LPtoDP, BOOL (WINAPI *)(HDC, POINT *, int));
    RECT rc;
    if (!bounds || !tt_mem_readable(bounds, sizeof rc)) return E_INVALIDARG;
    const DWORD type = GetObjectType_(dc);
    if (type != 3 /* OBJ_DC */ && type != 4 /* OBJ_METADC */ && type != 10 /* OBJ_MEMDC */ && type != 12 /* OBJ_ENHMETADC */)
        return E_INVALIDARG;   /* inferred, not seen on Windows */
    memcpy(&rc, bounds, sizeof rc);
    if (rc.left == rc.right || rc.top == rc.bottom) return S_OK;
    for (LONG *v : { &rc.left, &rc.top, &rc.right, &rc.bottom }) *v = std::clamp<LONG>(*v, -(1 << 28), 1 << 28);   /* sums of them fit an int */
    /* the page's top left corner is the bounds' on the device: y may point up. A Windows metafile has no device: as given */
    POINT p[2] = { { rc.left, rc.top }, { rc.right, rc.bottom } };
    if (type != 4 && LPtoDP_(dc, p, 2)) {
        if (p[0].x > p[1].x) std::swap(rc.left, rc.right);
        if (p[0].y > p[1].y) std::swap(rc.top, rc.bottom);
    }
    if (scroll) {   /* it is in the window's pixels */
        tt_ui::window_dc screen(nullptr, false);
        scroll = tt_ui::muldiv(scroll, units_per_inch(dc), units_per_inch(screen.dc));
    }
    tt_ui::gdi(dc).fill({ std::min(rc.left, rc.right), std::min(rc.top, rc.bottom), std::max(rc.left, rc.right), std::max(rc.top, rc.bottom) }, tt_ui::sysbrush(5 /* COLOR_WINDOW */));
    tt_mshtml_draw_text(dc, rc, t, tt_mshtml_layout_text(dc, t, std::abs(rc.right - rc.left)), scroll);
    return S_OK;
}

} // namespace tt_mshtml
