/*
 * The WebBrowser control's page as readable text: no browser engine (no CSS, images or scripts).
 * bytes -> tt_mshtml_decode_html -> tt_mshtml_html_to_text -> tt_mshtml_layout_text -> tt_mshtml_draw_text
 */
#pragma once
#include "com.h"
#include "user.h"
#include <climits>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace tt_mshtml {

constexpr size_t kMaxHtml = SIZE_MAX;   /* unbounded (bounded only by real OOM) */
constexpr uint8_t kHtmlBold = 7;

/* style[i] of text[i]: low half the font (0 normal, 1..6 a heading's, 7 bold), high half the indent level */
struct HtmlText { std::u16string text; std::vector<uint8_t> style; };
struct HtmlLine { uint32_t pos, len; int x, y; };
struct HtmlLayout {
    int width = -1, height = 0, line_height = 16;
    std::vector<int> advance;       /* of each character */
    std::vector<HtmlLine> lines;    /* top to bottom */
};

/* content_type: the HTTP header, whose charset goes before the page's own <meta> */
std::u16string tt_mshtml_decode_html(const std::string &bytes, const std::string &content_type = {});
std::string tt_mshtml_encode_html(const std::u16string &html);   /* for a Save; the function above reads it back */
HtmlText tt_mshtml_html_to_text(const std::u16string &html);   /* src/mshtml_dom.cpp */
struct DomTree;
HtmlText tt_mshtml_dom_to_text(const std::shared_ptr<DomTree> &tree, size_t max_chars = SIZE_MAX);
HtmlLayout tt_mshtml_layout_text(HDC dc, const HtmlText &t, int width, int max_y = INT_MAX);
void tt_mshtml_draw_text(HDC dc, const RECT &rc, const HtmlText &t, const HtmlLayout &l, int scroll);
/* IViewObject::Draw of a page; bounds is the caller's RECTL */
HRESULT tt_mshtml_draw_view(DWORD aspect, HDC dc, const void *bounds, const HtmlText &t, int scroll);
HRESULT tt_mshtml_draw_dom_view(DWORD aspect, HDC dc, const void *bounds, const std::shared_ptr<DomTree> &tree);

} // namespace tt_mshtml
