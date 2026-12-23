#pragma once
/* Lines of Chinese, Japanese and Korean text: they may end between two characters, without a space. Shared by DrawText and the
 * browser control. */
#include <string_view>

/* ideographs, kana, Hangul, full-width forms, surrogate pairs */
static inline constexpr bool tt_cjk_char(char16_t c)
{
    return (c >= 0x2E80 && c < 0xA4D0) || (c >= 0xAC00 && c < 0xE000 /* Hangul, surrogate pairs */) || (c >= 0xF900 && c < 0xFB00) ||
           (c >= 0xFE30 && c < 0xFE50) || (c >= 0xFF00 && c < 0xFFF0);
}
/* May a line end between a and b because one of them is such a character? Not before a closing mark, not after an opening one,
 * not inside a surrogate pair. */
static inline bool tt_cjk_break(char16_t a, char16_t b)
{
    if (!tt_cjk_char(a) && !tt_cjk_char(b)) return false;
    constexpr std::u16string_view not_first = u"\u3001\u3002\uFF0C\uFF0E\uFF1A\uFF1B\uFF1F\uFF01\uFF09\u300B\u300D\u300F\u3011\u3015\u3009"
                                              u"\u201D\u2019\u2026\u2014\u30FC\u00B7\u00A0\uFF05%),.:;?!]}";
    constexpr std::u16string_view not_last = u"\uFF08\u300A\u300C\u300E\u3010\u3014\u3008\u201C\u2018\u00A0([{";
    return !(b >= 0xDC00 && b < 0xE000) && not_first.find(b) == std::u16string_view::npos && not_last.find(a) == std::u16string_view::npos;
}
