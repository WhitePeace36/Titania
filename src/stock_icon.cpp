/* The pictures of the system icons (IDI_APPLICATION ... IDI_SHIELD, 32512-32518), drawn in code at the size asked for:
 * no program file or theme is needed. cursoricon.cpp loads what tt_stock_icon returns as an icon resource. */
#include "titania.h"
#include <cmath>
#include <vector>

namespace {
/* the colour (ARGB) of the icon id at x, y in 0..1; 0 = nothing there */
uint32_t colour(unsigned id, float x, float y)
{
    constexpr uint32_t white = 0xFFFFFFFF, yellow = 0xFFFFC83D, blue = 0xFF0078D4;
    const float dx = x - .5f, dy = y - .5f, ax = std::fabs(dx), r = std::hypot(dx, dy);
    switch (id) {
    case 32513: case 32514: case 32516:   /* IDI_HAND, IDI_QUESTION, IDI_ASTERISK: a disc */
        if (r > .47f) return 0;
        if (id == 32513) return (std::fabs(dx - dy) < .09f || std::fabs(dx + dy) < .09f) && ax < .2f && std::fabs(dy) < .2f ? white : 0xFFD13438;
        if (id == 32516) return std::hypot(dx, dy + .22f) < .065f || (ax < .055f && dy > -.1f && dy < .27f) ? white : blue;
        {
            const float ring = std::fabs(std::hypot(dx, dy + .1f) - .13f);
            const bool bow = ring < .05f && (dy < -.1f || dx > 0), stem = ax < .05f && dy > .01f && dy < .13f;
            return bow || stem || std::hypot(dx, dy - .25f) < .065f ? white : blue;
        }
    case 32515:   /* IDI_EXCLAMATION: a triangle */
        if (y < .06f || y > .92f || ax > .47f * (y - .06f) / .86f) return 0;
        return (ax < .05f && y > .36f && y < .66f) || std::hypot(dx, y - .78f) < .058f ? 0xFF202020 : yellow;
    case 32518: {   /* IDI_SHIELD */
        if (y < .04f || y > .96f) return 0;
        const float low = (y - .5f) / .46f, half = y < .5f ? .4f : .4f * std::sqrt(1 - low * low);
        return ax > half ? 0 : (dx < 0) != (dy < 0) ? yellow : 0xFF2B7CD3;
    }
    default:      /* IDI_APPLICATION, IDI_WINLOGO: a window */
        if (ax > .45f || std::fabs(dy) > .38f) return 0;
        if (ax > .41f || std::fabs(dy) > .34f) return 0xFF5A6B7D;
        return y < .28f ? blue : 0xFFF4F6F8;
    }
}
}

/* the icon id at w x h as an icon resource (RT_ICON): a 32-bit DIB and its AND mask */
std::vector<BYTE> tt_stock_icon(unsigned id, int w, int h)
{
    const size_t row = (size_t)(w + 31) / 32 * 4, pixels = (size_t)w * h * 4;
    std::vector<BYTE> r(40 + pixels + row * h, 0);
    const uint32_t head[] = { 40, (uint32_t)w, (uint32_t)h * 2, 1 | 32 << 16 };
    memcpy(r.data(), head, sizeof head);
    for (int y = 0; y < h; y++)
        for (int x = 0; x < w; x++) {
            unsigned sum[4] = {};   /* of 4 x 4 points: blue, green, red (of the opaque ones), alpha */
            for (int i = 0; i < 16; i++) {
                uint32_t c = colour(id, (x + (i % 4 + .5f) / 4) / w, (y + (i / 4 + .5f) / 4) / h);
                for (int k = 0; k < 4; k++) sum[k] += c >> (8 * k) & 255;
            }
            const unsigned n = sum[3] / 255;   /* opaque points */
            const size_t up = (size_t)(h - 1 - y);
            BYTE *p = &r[40 + (up * w + x) * 4];
            for (int k = 0; k < 3; k++) p[k] = (BYTE)(n ? sum[k] / n : 0);
            p[3] = (BYTE)(sum[3] / 16);
            if (!n) r[40 + pixels + up * row + x / 8] |= (BYTE)(0x80 >> x % 8);
        }
    return r;
}
