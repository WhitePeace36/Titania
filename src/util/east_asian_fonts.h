#pragma once
/* Windows 11's East Asian fonts: the English name and the one in the font's own language (a program may ask for either, and is told
 * the English one: recorded on 26100, sweep212 lang.CreateFontW and lang.IDWriteFontCollection), and the host's families that
 * stand in for a font that is not installed, best first. Shared by GDI (gdi_text.cpp) and DirectWrite (dwrite.cpp). */
#include "ascii.h"
#include <string_view>

inline constexpr const char *tt_ea_jp_sans[] = { "Noto Sans CJK JP", "Noto Sans Mono CJK JP", "IPAexGothic", "IPAGothic", "VL Gothic", "TakaoPGothic", "Droid Sans Fallback", nullptr };
inline constexpr const char *tt_ea_jp_mono[] = { "Noto Sans Mono CJK JP", "Noto Sans CJK JP", "IPAGothic", "IPAexGothic", "VL Gothic", "TakaoGothic", "Droid Sans Fallback", nullptr };
inline constexpr const char *tt_ea_jp_serif[] = { "Noto Serif CJK JP", "IPAexMincho", "IPAMincho", "TakaoMincho", "Noto Sans CJK JP", nullptr };
inline constexpr const char *tt_ea_sc_sans[] = { "Noto Sans CJK SC", "WenQuanYi Micro Hei", "WenQuanYi Zen Hei", "Droid Sans Fallback", nullptr };
inline constexpr const char *tt_ea_sc_serif[] = { "Noto Serif CJK SC", "AR PL UMing CN", "Noto Sans CJK SC", "WenQuanYi Micro Hei", nullptr };
inline constexpr const char *tt_ea_tc_sans[] = { "Noto Sans CJK TC", "Noto Sans CJK HK", "WenQuanYi Micro Hei", "Droid Sans Fallback", nullptr };
inline constexpr const char *tt_ea_tc_serif[] = { "Noto Serif CJK TC", "AR PL UMing TW", "Noto Sans CJK TC", "Noto Sans CJK HK", nullptr };
inline constexpr const char *tt_ea_kr_sans[] = { "Noto Sans CJK KR", "NanumGothic", "UnDotum", "Baekmuk Gulim", "Droid Sans Fallback", nullptr };
inline constexpr const char *tt_ea_kr_serif[] = { "Noto Serif CJK KR", "NanumMyeongjo", "UnBatang", "Baekmuk Batang", "Noto Sans CJK KR", nullptr };

struct tt_ea_font { const char *name; const char16_t *own; /* nullptr: the same name */ const char *lang; const char *const *hosts; };
inline constexpr tt_ea_font tt_ea_fonts[] = {
    { "MS Gothic", u"\uFF2D\uFF33 \u30B4\u30B7\u30C3\u30AF", "ja", tt_ea_jp_mono },                        /* ＭＳ ゴシック */
    { "MS PGothic", u"\uFF2D\uFF33 \uFF30\u30B4\u30B7\u30C3\u30AF", "ja", tt_ea_jp_sans },                 /* ＭＳ Ｐゴシック */
    { "MS UI Gothic", nullptr, "ja", tt_ea_jp_sans },
    { "MS Mincho", u"\uFF2D\uFF33 \u660E\u671D", "ja", tt_ea_jp_serif },                                   /* ＭＳ 明朝 */
    { "MS PMincho", u"\uFF2D\uFF33 \uFF30\u660E\u671D", "ja", tt_ea_jp_serif },                            /* ＭＳ Ｐ明朝 */
    { "Meiryo", u"\u30E1\u30A4\u30EA\u30AA", "ja", tt_ea_jp_sans },                                        /* メイリオ */
    { "Meiryo UI", nullptr, "ja", tt_ea_jp_sans },
    { "Yu Gothic", u"\u6E38\u30B4\u30B7\u30C3\u30AF", "ja", tt_ea_jp_sans },                               /* 游ゴシック */
    { "Yu Gothic Medium", u"\u6E38\u30B4\u30B7\u30C3\u30AF Medium", "ja", tt_ea_jp_sans },
    { "Yu Gothic UI", nullptr, "ja", tt_ea_jp_sans },
    { "Yu Mincho", u"\u6E38\u660E\u671D", "ja", tt_ea_jp_serif },                                          /* 游明朝 */
    { "Microsoft YaHei", u"\u5FAE\u8F6F\u96C5\u9ED1", "zh-cn", tt_ea_sc_sans },                            /* 微软雅黑 */
    { "Microsoft YaHei UI", nullptr, "zh-cn", tt_ea_sc_sans },
    { "SimHei", u"\u9ED1\u4F53", "zh-cn", tt_ea_sc_sans },                                                 /* 黑体 */
    { "DengXian", u"\u7B49\u7EBF", "zh-cn", tt_ea_sc_sans },                                               /* 等线 */
    { "SimSun", u"\u5B8B\u4F53", "zh-cn", tt_ea_sc_serif },                                                /* 宋体 */
    { "NSimSun", u"\u65B0\u5B8B\u4F53", "zh-cn", tt_ea_sc_serif },                                         /* 新宋体 */
    { "FangSong", u"\u4EFF\u5B8B", "zh-cn", tt_ea_sc_serif },                                              /* 仿宋 */
    { "KaiTi", u"\u6977\u4F53", "zh-cn", tt_ea_sc_serif },                                                 /* 楷体 */
    { "Microsoft JhengHei", u"\u5FAE\u8EDF\u6B63\u9ED1\u9AD4", "zh-tw", tt_ea_tc_sans },                   /* 微軟正黑體 */
    { "Microsoft JhengHei UI", nullptr, "zh-tw", tt_ea_tc_sans },
    { "PMingLiU", u"\u65B0\u7D30\u660E\u9AD4", "zh-tw", tt_ea_tc_serif },                                  /* 新細明體 */
    { "MingLiU", u"\u7D30\u660E\u9AD4", "zh-tw", tt_ea_tc_serif },                                         /* 細明體 */
    { "DFKai-SB", u"\u6A19\u6977\u9AD4", "zh-tw", tt_ea_tc_serif },                                        /* 標楷體 */
    { "Malgun Gothic", u"\uB9D1\uC740 \uACE0\uB515", "ko", tt_ea_kr_sans },                                /* 맑은 고딕 */
    { "Gulim", u"\uAD74\uB9BC", "ko", tt_ea_kr_sans },                                                     /* 굴림 */
    { "GulimChe", u"\uAD74\uB9BC\uCCB4", "ko", tt_ea_kr_sans },                                            /* 굴림체 */
    { "Dotum", u"\uB3CB\uC6C0", "ko", tt_ea_kr_sans },                                                     /* 돋움 */
    { "DotumChe", u"\uB3CB\uC6C0\uCCB4", "ko", tt_ea_kr_sans },                                            /* 돋움체 */
    { "Batang", u"\uBC14\uD0D5", "ko", tt_ea_kr_serif },                                                   /* 바탕 */
    { "BatangChe", u"\uBC14\uD0D5\uCCB4", "ko", tt_ea_kr_serif },                                          /* 바탕체 */
    { "Gungsuh", u"\uAD81\uC11C", "ko", tt_ea_kr_serif },                                                  /* 궁서 */
    { "GungsuhChe", u"\uAD81\uC11C\uCCB4", "ko", tt_ea_kr_serif },                                         /* 궁서체 */
};

/* the English name of a font asked for by its own one, else nullptr */
static inline const char *tt_ea_english(std::u16string_view name)
{
    if (name.empty() || name[0] < 0x80) return nullptr;   /* no own name begins with an ASCII character */
    for (const tt_ea_font &f : tt_ea_fonts) if (f.own && tt_u16_ieq(name, std::u16string_view(f.own))) return f.name;
    return nullptr;
}
