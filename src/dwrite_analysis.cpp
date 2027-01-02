/*
 * DirectWrite text analysis, versions 1 and 2: the methods IDWriteTextAnalyzer1/2 add (DWriteTextAnalyzer2, src/dwrite.h;
 * the object is TextAnalyzer in src/dwrite_text.cpp). Script values are ICU's UScriptCode, as AnalyzeScript reports them.
 *
 *  - ApplyCharacterSpacing: per cluster, negative spacing first, then the minimum advance (given back on the side that
 *    was trimmed, half on each side when both or none were), then positive spacing. Leading spacing goes to the first
 *    glyph with an advance, trailing spacing to the last; zero-width glyphs keep theirs and every glyph keeps its place
 *    relative to the cluster's first spacing glyph.
 *  - GetBaseline: the font's BASE table (OpenType coordinates are y-up: horizontal values turn y-down like the metrics
 *    DirectWrite reports, vertical ones are measured from the em box's left edge as stored). Without one, and when
 *    simulation is allowed, values from the font metrics; *exists stays FALSE for those.
 *  - AnalyzeVerticalGlyphOrientation: the orientation of glyphs as if set top to bottom; like Windows 11 it ignores
 *    the paragraph's reading direction. Characters whose UAX #50 vertical orientation (ICU) is not R stand upright:
 *    a sideways glyph run (DWRITE_GLYPH_RUN::isSideways: vertical metrics) at angle 0. R characters turn a quarter
 *    right (a normal run at 90 degrees), keeping their bidi level. STACKED ranges stand R characters up too, except
 *    brackets, dashes, spaces and connected scripts (Arabic), which turn: at 270 degrees in RTL text. STACKED makes
 *    the bidi level even (upright glyphs read top to bottom, isRightToLeft FALSE; turned ones keep it TRUE).
 *  - GetScriptProperties: Windows' table (ISO 15924 code and number, cluster lookahead, justification character,
 *    writing-system flags; the data is Wine's), found by the script's ISO 15924 code.
 *  - GetTextComplexity: a run of characters from scripts that need no shaping, or of characters that do.
 *  - Justification: GetJustificationOpportunities derives them from GetGlyphs' justification classes; Windows' amounts
 *    are not documented, so blanks stretch first, then letters (scripts with word dividers) or every character
 *    (scripts without), and for connected scripts (justification character U+0640) the joins before kashida-class
 *    glyphs stretch first. JustifyGlyphAdvances applies the minimums, then fills by priority (highest first, each
 *    glyph by its share of its tier's room), then spreads what is left over the residual glyphs. GetJustifiedGlyphs
 *    fills the stretched joins of connected scripts with kashida (U+0640) glyphs.
 *  - GetTypographicFeatures/CheckTypographicFeature: GSUB and GPOS script, language system and feature lists; a lookup
 *    applies to a glyph in the first coverage of one of its subtables (lookup flags are not applied).
 * Fonts are untrusted: every read is bounds checked and the work is bounded.
 */
#include "dwrite.h"
#include "util/com_publish.h"
#include "util/guest_array.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/read_once.h"
#include "util/try_alloc.h"
#include "util/unwind_lock.h"
#include "util/unwind_undo.h"
#include <limits.h>
#include <math.h>
#include <algorithm>
#include <atomic>
#include <memory>
#define U_SHOW_CPLUSPLUS_API 0
#define U_HIDE_OBSOLETE_UTF_OLD_H 1
#include <unicode/uchar.h>
#include <unicode/uscript.h>
#include <unicode/utf16.h>
#include "harfbuzz.h"

namespace {

/* ================================================================== script properties */

enum : UINT8 { RCC = 1, UWD = 2, DISC = 4, BLOCK = 8, DIST = 16, CONN = 32, CURS = 64, /* DWRITE_SCRIPT_PROPERTIES bits */
               SIMPLE = 128 /* GetTextComplexity: no shaping needed */ };
struct ScriptInfo { char iso[5]; UINT16 number; UINT8 lookahead; UINT16 just; UINT8 flags; char ot[2][5]; };
const ScriptInfo SCRIPTS[] = {   /* Zzzz first: scripts Windows does not know answer as it */
    { "Zzzz", 999, 15, 0x0020, SIMPLE, {  } },
    { "Zyyy", 998,  1, 0x0020, UWD|DISC|SIMPLE, {  } },
    { "Zinh", 994, 15, 0x0020, RCC|SIMPLE, {  } },
    { "Arab", 160,  8, 0x0640, UWD|CONN|CURS, { "arab" } },
    { "Armn", 230,  1, 0x0020, UWD|DISC|SIMPLE, { "armn" } },
    { "Avst", 134,  8, 0x0020, UWD|DISC|SIMPLE, { "avst" } },
    { "Bali", 360, 15, 0x0020, RCC|DISC|SIMPLE, { "bali" } },
    { "Bamu", 435,  8, 0x0020, RCC|UWD|DISC|SIMPLE, { "bamu" } },
    { "Batk", 365,  8, 0x0020, UWD|DISC|SIMPLE, { "batk" } },
    { "Beng", 325, 15, 0x0020, RCC|UWD|CONN, { "bng2", "beng" } },
    { "Bopo", 285,  1, 0x0020, DISC|BLOCK|SIMPLE, { "bopo" } },
    { "Brah", 300,  8, 0x0020, UWD|DISC|SIMPLE, { "brah" } },
    { "Brai", 570,  1, 0x0020, UWD|DISC, { "brai" } },
    { "Bugi", 367,  8, 0x0020, UWD|DISC|SIMPLE, { "bugi" } },
    { "Buhd", 372,  8, 0x0020, DISC|SIMPLE, { "buhd" } },
    { "Cans", 440,  1, 0x0020, UWD|DISC, { "cans" } },
    { "Cari", 201,  1, 0x0020, DISC|SIMPLE, { "cari" } },
    { "Cham", 358,  8, 0x0020, RCC|UWD|DISC|SIMPLE, { "cham" } },
    { "Cher", 445,  1, 0x0020, UWD|DISC, { "cher" } },
    { "Copt", 204,  8, 0x0020, UWD|DISC|SIMPLE, { "copt" } },
    { "Xsux",  20,  1, 0x0020, DISC|BLOCK|SIMPLE, { "xsux" } },
    { "Cprt", 403,  1, 0x0020, DISC|SIMPLE, { "cprt" } },
    { "Cyrl", 220,  8, 0x0020, UWD|DISC|SIMPLE, { "cyrl" } },
    { "Dsrt", 250,  1, 0x0020, UWD|DISC, { "dsrt" } },
    { "Deva", 315, 15, 0x0020, RCC|UWD|CONN, { "dev2", "deva" } },
    { "Egyp",  50,  1, 0x0020, DISC|BLOCK|SIMPLE, { "egyp" } },
    { "Ethi", 430,  8, 0x0020, UWD|DISC, { "ethi" } },
    { "Geor", 240,  1, 0x0020, UWD|DISC|SIMPLE, { "geor" } },
    { "Glag", 225,  1, 0x0020, UWD|DISC|SIMPLE, { "glag" } },
    { "Goth", 206,  1, 0x0020, UWD|DISC|SIMPLE, { "goth" } },
    { "Grek", 200,  1, 0x0020, UWD|DISC|SIMPLE, { "grek" } },
    { "Gujr", 320, 15, 0x0020, RCC|UWD|DISC, { "gjr2", "gujr" } },
    { "Guru", 310, 15, 0x0020, RCC|UWD|CONN, { "gur2", "guru" } },
    { "Hani", 500,  8, 0x0020, DISC|BLOCK|SIMPLE, { "hani" } },
    { "Hang", 286,  8, 0x0020, RCC|UWD|DISC|BLOCK, { "hang" } },
    { "Hano", 371,  8, 0x0020, DISC|SIMPLE, { "hano" } },
    { "Hebr", 125,  8, 0x0020, RCC|UWD|DISC, { "hebr" } },
    { "Hira", 410,  8, 0x0020, DISC|BLOCK|SIMPLE, { "kana" } },
    { "Armi", 124,  1, 0x0020, UWD|DISC|SIMPLE, { "armi" } },
    { "Phli", 131,  1, 0x0020, UWD|DISC|SIMPLE, { "phli" } },
    { "Prti", 130,  1, 0x0020, UWD|DISC|SIMPLE, { "prti" } },
    { "Java", 361, 15, 0x0020, RCC|DISC|SIMPLE, { "java" } },
    { "Kthi", 317, 15, 0x0020, RCC|UWD|CONN|SIMPLE, { "kthi" } },
    { "Knda", 345, 15, 0x0020, RCC|UWD|DISC, { "knd2", "knda" } },
    { "Kana", 411,  8, 0x0020, DISC|BLOCK|SIMPLE, { "kana" } },
    { "Kali", 357,  8, 0x0020, UWD|DISC|SIMPLE, { "kali" } },
    { "Khar", 305, 15, 0x0020, RCC|DISC|SIMPLE, { "khar" } },
    { "Khmr", 355,  8, 0x0020, RCC|DISC|DIST, { "khmr" } },
    { "Laoo", 356,  8, 0x0020, RCC|DISC|DIST, { "lao " } },
    { "Latn", 215,  1, 0x0020, UWD|DISC|SIMPLE, { "latn" } },
    { "Lepc", 335,  8, 0x0020, RCC|UWD|DISC|SIMPLE, { "lepc" } },
    { "Limb", 336,  8, 0x0020, RCC|UWD|DISC|SIMPLE, { "limb" } },
    { "Linb", 401,  1, 0x0020, DISC|BLOCK|SIMPLE, { "linb" } },
    { "Lisu", 399,  1, 0x0020, UWD|DISC|SIMPLE, { "lisu" } },
    { "Lyci", 202,  1, 0x0020, UWD|DISC|SIMPLE, { "lyci" } },
    { "Lydi", 116,  1, 0x0020, UWD|DISC|SIMPLE, { "lydi" } },
    { "Mlym", 347, 15, 0x0020, RCC|UWD|DISC, { "mlm2", "mlym" } },
    { "Mand", 140,  8, 0x0640, UWD|CONN|CURS|SIMPLE, { "mand" } },
    { "Mtei", 337,  8, 0x0020, RCC|UWD|DISC|SIMPLE, { "mtei" } },
    { "Mong", 145,  8, 0x0020, UWD|CONN|CURS, { "mong" } },
    { "Mymr", 350, 15, 0x0020, RCC|UWD|DISC, { "mymr" } },
    { "Talu", 354,  8, 0x0020, RCC|UWD|DISC, { "talu" } },
    { "Nkoo", 165,  8, 0x0020, UWD|CONN|CURS, { "nko " } },
    { "Ogam", 212,  1, 0x1680, UWD|CONN, { "ogam" } },
    { "Olck", 261,  1, 0x0020, UWD|DISC|SIMPLE, { "olck" } },
    { "Ital", 210,  1, 0x0020, UWD|DISC|SIMPLE, { "ital" } },
    { "Xpeo",  30,  1, 0x0020, UWD|DISC|BLOCK, { "xpeo" } },
    { "Sarb", 105,  1, 0x0020, UWD|DISC|SIMPLE, { "sarb" } },
    { "Orkh", 175,  1, 0x0020, UWD|DISC|SIMPLE, { "orkh" } },
    { "Orya", 327, 15, 0x0020, RCC|UWD|DISC, { "ory2", "orya" } },
    { "Osma", 260,  8, 0x0020, UWD|DISC, { "osma" } },
    { "Phag", 331,  8, 0x0020, UWD|CONN|CURS, { "phag" } },
    { "Phnx", 115,  1, 0x0020, DISC|SIMPLE, { "phnx" } },
    { "Rjng", 363,  8, 0x0020, RCC|DISC|SIMPLE, { "rjng" } },
    { "Runr", 211,  1, 0x0020, DISC, { "runr" } },
    { "Samr", 123,  8, 0x0020, UWD|DISC|SIMPLE, { "samr" } },
    { "Saur", 344,  8, 0x0020, RCC|UWD|DISC|SIMPLE, { "saur" } },
    { "Shaw", 281,  1, 0x0020, UWD|DISC|SIMPLE, { "shaw" } },
    { "Sinh", 348,  8, 0x0020, RCC|UWD|DISC, { "sinh" } },
    { "Sund", 362,  8, 0x0020, RCC|UWD|DISC|SIMPLE, { "sund" } },
    { "Sylo", 316,  8, 0x0020, RCC|UWD|CONN|SIMPLE, { "sylo" } },
    { "Syrc", 135,  8, 0x0640, UWD|CONN|CURS, { "syrc" } },
    { "Tglg", 370,  8, 0x0020, UWD|DISC|SIMPLE, { "tglg" } },
    { "Tagb", 373,  8, 0x0020, UWD|DISC|SIMPLE, { "tagb" } },
    { "Tale", 353,  1, 0x0020, UWD|DISC, { "tale" } },
    { "Lana", 351,  8, 0x0020, RCC|DISC|SIMPLE, { "lana" } },
    { "Tavt", 359,  8, 0x0020, RCC|DISC|DIST|SIMPLE, { "tavt" } },
    { "Taml", 346, 15, 0x0020, RCC|UWD|DISC, { "tml2", "taml" } },
    { "Telu", 340, 15, 0x0020, RCC|UWD|DISC, { "tel2", "telu" } },
    { "Thaa", 170,  8, 0x0020, RCC|UWD|DISC, { "thaa" } },
    { "Thai", 352,  8, 0x0020, RCC|DISC|DIST, { "thai" } },
    { "Tibt", 330,  8, 0x0020, RCC|UWD|DISC, { "tibt" } },
    { "Tfng", 120,  8, 0x0020, RCC|UWD|DISC, { "tfng" } },
    { "Ugar",  40,  1, 0x0020, DISC|BLOCK|SIMPLE, { "ugar" } },
    { "Vaii", 470,  1, 0x0020, UWD|DISC, { "vai " } },
    { "Yiii", 460,  1, 0x0020, DISC|BLOCK, { "yi  " } },
    { "Cakm", 349,  8, 0x0020, RCC|UWD|DISC, { "cakm" } },
    { "Merc", 101,  1, 0x0020, UWD|DISC, { "merc" } },
    { "Mero", 100,  1, 0x0020, UWD|DISC|BLOCK, { "mero" } },
    { "Plrd", 282,  8, 0x0020, RCC|DISC, { "plrd" } },
    { "Shrd", 319,  8, 0x0020, RCC|UWD|DISC, { "shrd" } },
    { "Sora", 398,  8, 0x0020, RCC|UWD|DISC, { "sora" } },
    { "Takr", 321,  8, 0x0020, RCC|UWD|DISC, { "takr" } },
    { "Bass", 259,  8, 0x0020, UWD|DISC, { "bass" } },
    { "Aghb", 239,  8, 0x0020, UWD|DISC, { "aghb" } },
    { "Dupl", 755,  8, 0x0020, UWD|CONN|CURS, { "dupl" } },
    { "Elba", 226,  8, 0x0020, UWD|DISC, { "elba" } },
    { "Gran", 343, 15, 0x0020, RCC|UWD|DISC, { "gran" } },
    { "Khoj", 322, 15, 0x0020, RCC|UWD|DISC, { "khoj" } },
    { "Sind", 318,  8, 0x0020, RCC|UWD|DISC, { "sind" } },
    { "Lina", 400,  1, 0x0020, DISC|BLOCK, { "lina" } },
    { "Mahj", 314,  8, 0x0020, UWD|DISC, { "mahj" } },
    { "Mani", 139,  8, 0x0640, UWD|CONN|CURS, { "mani" } },
    { "Mend", 438,  1, 0x0020, UWD|DISC, { "mend" } },
    { "Modi", 324, 15, 0x0020, RCC|UWD|CONN, { "modi" } },
    { "Mroo", 199,  8, 0x0020, UWD|DISC, { "mroo" } },
    { "Nbat", 159,  8, 0x0020, RCC|UWD|DISC, { "nbat" } },
    { "Narb", 106,  1, 0x0020, UWD|DISC, { "narb" } },
    { "Perm", 227,  8, 0x0020, UWD|DISC, { "perm" } },
    { "Hmng", 450,  8, 0x0020, UWD|DISC, { "hmng" } },
    { "Palm", 126,  8, 0x0020, RCC|UWD|DISC, { "palm" } },
    { "Pauc", 263,  8, 0x0020, UWD|DISC, { "pauc" } },
    { "Phlp", 132,  8, 0x0640, UWD|CONN|CURS, { "phlp" } },
    { "Sidd", 302,  8, 0x0020, RCC|DISC|BLOCK, { "sidd" } },
    { "Tirh", 326, 15, 0x0020, RCC|UWD|CONN, { "tirh" } },
    { "Wara", 262,  8, 0x0020, UWD|DISC, { "wara" } },
    { "Adlm", 166,  8, 0x0020, UWD|DISC, { "adlm" } },
    { "Ahom", 338,  8, 0x0020, UWD|DISC, { "ahom" } },
    { "Hluw",  80,  8, 0x0020, UWD|DISC, { "hluw" } },
    { "Bhks", 334,  8, 0x0020, UWD|DISC, { "bhks" } },
    { "Hatr", 127,  8, 0x0020, UWD|DISC, { "hatr" } },
    { "Marc", 332,  8, 0x0020, UWD|DISC, { "marc" } },
    { "Mult", 323,  8, 0x0020, UWD|DISC, { "mult" } },
    { "Newa", 333,  8, 0x0020, UWD|DISC, { "newa" } },
    { "Hung", 176,  8, 0x0020, UWD|DISC, { "hung" } },
    { "Osge", 219,  8, 0x0020, UWD|DISC, { "osge" } },
    { "Sgnw",  95,  8, 0x0020, UWD|DISC, { "sgnw" } },
    { "Tang", 520,  8, 0x0020, UWD|DISC, { "tang" } },
    { "Gonm", 313,  8, 0x0020, UWD|DISC, { "gonm" } },
    { "Nshu", 499,  1, 0x0020, DISC|BLOCK, { "nshu" } },
    { "Soyo", 329,  8, 0x0020, UWD|DISC, { "soyo" } },
    { "Zanb", 339,  8, 0x0020, UWD|DISC, { "zanb" } },
    { "Dogr", 328,  8, 0x0020, RCC|UWD|DISC, { "dogr" } },
    { "Gong", 312,  8, 0x0020, RCC|UWD|CONN, { "gong" } },
    { "Rohg", 167,  8, 0x0020, UWD|CONN|CURS, { "rohg" } },
    { "Maka", 366,  8, 0x0020, UWD|DISC, { "maka" } },
    { "Medf", 265,  8, 0x0020, UWD|DISC, { "medf" } },
    { "Sogo", 142,  8, 0x0020, RCC|UWD|DISC, { "sogo" } },
    { "Sogd", 141,  8, 0x0020, RCC|UWD|CONN|CURS, { "sogd" } },
    { "Elym", 128,  1, 0x0020, DISC, { "elym" } },
    { "Hmnp", 451,  8, 0x0020, RCC|UWD, { "hmnp" } },
    { "Nand", 311,  8, 0x0020, RCC|UWD|CONN, { "nand" } },
    { "Wcho", 283,  8, 0x0020, RCC|UWD, { "wcho" } },
    { "Chrs", 109,  8, 0x0020, UWD|CONN|CURS, { "chrs" } },
    { "Diak", 342,  8, 0x0020, RCC|UWD, { "diak" } },
    { "Kits", 288,  8, 0x0020, RCC|DISC|BLOCK, { "kits" } },
    { "Yezi", 192,  8, 0x0020, UWD|DISC, { "yezi" } },
    { "Cpmn", 402,  8, 0x0020, DISC|BLOCK, { "cpmn" } },
    { "Kawi", 368, 15, 0x0020, RCC|DISC, { "kawi" } },
    { "Nagm", 295,  8, 0x0020, UWD|DISC, { "nagm" } },
    { "Ougr", 143,  8, 0x0020, UWD|CONN|CURS, { "ougr" } },
    { "Tnsa", 275,  8, 0x0020, UWD|DISC, { "tnsa" } },
    { "Toto", 294,  8, 0x0020, UWD|DISC, { "toto" } },
    { "Vith", 228,  8, 0x0020, UWD|DISC, { "vith" } },
    { "Gara", 164,  8, 0x0020, UWD|DISC, { "gara" } },
    { "Gukh", 397,  8, 0x0020, RCC|UWD|DISC, { "gukh" } },
    { "Krai", 396,  8, 0x0020, UWD|DISC, { "krai" } },
    { "Onao", 296,  8, 0x0020, UWD|DISC, { "onao" } },
    { "Sunu", 274,  8, 0x0020, UWD|DISC, { "sunu" } },
    { "Todr", 229,  8, 0x0020, UWD|DISC, { "todr" } },
    { "Tutg", 341,  8, 0x0020, RCC|UWD|DISC, { "tutg" } },
};

#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif

/* the entry of an ICU script code, nullptr for a value that is no script */
struct ScriptIndex {
    INT16 *entries;
    size_t size;
};
static std::atomic<const ScriptIndex *> g_script_idx{ nullptr };

[[gnu::noinline, gnu::cold]] static const ScriptInfo *WINAPI script_info_slow(UINT16 script)
{
    const ScriptIndex *idx = g_script_idx.load(std::memory_order_acquire);
    if (!idx) {
        int32_t max_sc = u_getIntPropertyMaxValue(UCHAR_SCRIPT);
        size_t n = max_sc >= 0 ? (size_t)max_sc + 1u : 0u;
        if (n > (size_t)USCRIPT_INHERITED) {
            auto *tbl = static_cast<ScriptIndex *>(malloc(sizeof(ScriptIndex)));
            auto *arr = static_cast<INT16 *>(calloc(n, sizeof(INT16)));
            if (tbl && arr) {
                for (size_t sc = 0; sc < n; sc++) {
                    const char *name = uscript_getShortName((UScriptCode)sc);
                    for (size_t i = 0; name && i < sizeof SCRIPTS / sizeof *SCRIPTS; i++)
                        if (!strcmp(SCRIPTS[i].iso, name)) { arr[sc] = (INT16)i; break; }
                }
                /* Windows' script ids 0 and 1 are Unknown and Common: AnalyzeScript reports runs of only Common
                 * characters as 0 (USCRIPT_COMMON) and no-visual runs as 1 (USCRIPT_INHERITED), as Windows does */
                arr[USCRIPT_COMMON] = 0;
                arr[USCRIPT_INHERITED] = 1;
                tbl->entries = arr;
                tbl->size = n;
                const ScriptIndex *expected = nullptr;
                if (g_script_idx.compare_exchange_strong(expected, tbl, std::memory_order_acq_rel, std::memory_order_acquire)) {
                    idx = tbl;
                } else {
                    free(arr);
                    free(tbl);
                    idx = expected;
                }
            } else {
                free(arr);
                free(tbl);
            }
        }
    }
    if (idx && script < idx->size) return &SCRIPTS[idx->entries[script]];
    return uscript_getShortName((UScriptCode)script) ? &SCRIPTS[0] : nullptr;
}

static inline const ScriptInfo *script_info(UINT16 script)
{
    const ScriptIndex *idx = g_script_idx.load(std::memory_order_acquire);
    if (__builtin_expect(idx != nullptr && script < idx->size, 1))
        return &SCRIPTS[idx->entries[script]];
    return script_info_slow(script);
}

constexpr UINT32 ot_tag(const char *s) { return s[0] ? (UINT32)(uint8_t)s[0] << 24 | (uint8_t)s[1] << 16 | (uint8_t)s[2] << 8 | (uint8_t)s[3] : 0; }

/* ================================================================== font tables */

/* big-endian reads; out of range reads 0 */
struct Bytes {
    const uint8_t *p = nullptr;
    size_t n = 0;
    uint32_t u16(size_t o) const { return o < n && n - o >= 2 ? (uint32_t)p[o] << 8 | p[o + 1] : 0; }
    uint32_t u32(size_t o) const { return u16(o) << 16 | u16(o + 2); }
    /* the table at offset `off` (16 bits) from `base`, 0 for a null offset */
    size_t at(size_t base, size_t off) const { uint32_t v = u16(off); return v ? base + v : 0; }
};
/* one table of the face, held until the end of the scope */
struct FaceTable : Bytes {
    IDWriteFontFace *face;
    void *ctx = nullptr;
    BOOL exists = FALSE;
    FaceTable(IDWriteFontFace *f, const char *tag) : face(f)
    {
        const void *data = nullptr; UINT32 size = 0;
        UINT32 le = __builtin_bswap32(ot_tag(tag));   /* DWRITE_MAKE_OPENTYPE_TAG is little-endian */
        HRESULT hr;
        { tt::CallOut app; hr = f->TryGetFontTable(le, &data, &size, &ctx, &exists); }
        if (FAILED(hr)) exists = FALSE;
        if (exists && data && tt_mem_readable(data, size)) { p = (const uint8_t *)data; n = size; }
    }
    void release() { if (exists) { exists = FALSE; tt::CallOut app; face->ReleaseFontTable(ctx); } }
    ~FaceTable() = default;
    FaceTable(const FaceTable &) = delete;
    FaceTable &operator=(const FaceTable &) = delete;
};

/* the script tags to look for: the script's own, then the defaults OpenType layout engines fall back to */
unsigned script_tags(const ScriptInfo *s, UINT32 *tags /* [5] */)
{
    unsigned n = 0;
    for (const char *t : s->ot) if (t[0]) tags[n++] = ot_tag(t);
    tags[n++] = ot_tag("DFLT"); tags[n++] = ot_tag("dflt"); tags[n++] = ot_tag("latn");
    return n;
}
#ifdef TT_HAVE_HARFBUZZ
struct LangTagMemoSlot {
    char tag[64];
    uint8_t tag_len;
    uint8_t nl;
    UINT32 tags[4];
};
struct LangTagMemo {
    static constexpr unsigned kSlots = 4;
    LangTagMemoSlot slots[kSlots];
    unsigned next;
};
pthread_key_t lang_tag_memo_key;
bool lang_tag_memo_key_ok = false;
pthread_once_t lang_tag_memo_once = PTHREAD_ONCE_INIT;
void lang_tag_memo_key_init() { lang_tag_memo_key_ok = (pthread_key_create(&lang_tag_memo_key, free) == 0); }
LangTagMemo *thread_lang_tag_memo()
{
    pthread_once(&lang_tag_memo_once, lang_tag_memo_key_init);
    if (!lang_tag_memo_key_ok) return nullptr;
    auto *m = static_cast<LangTagMemo *>(pthread_getspecific(lang_tag_memo_key));
    if (!m) {
        m = static_cast<LangTagMemo *>(calloc(1, sizeof(LangTagMemo)));
        if (!m) return nullptr;
        if (pthread_setspecific(lang_tag_memo_key, m) != 0) { free(m); return nullptr; }
    }
    return m;
}
#endif

#ifdef TT_HAVE_HARFBUZZ
static pthread_once_t dwrite_no_hb_once = PTHREAD_ONCE_INIT;
static bool dwrite_no_hb_val = false;
static bool dwrite_no_hb_ready = false;
static void dwrite_no_hb_init(void)
{
    dwrite_no_hb_val = getenv("TITANIA_DWRITE_NO_HARFBUZZ") != nullptr;
    __atomic_store_n(&dwrite_no_hb_ready, true, __ATOMIC_RELEASE);
}
[[gnu::noinline, gnu::cold]] static bool dwrite_no_hb_slow(void)
{
    pthread_once(&dwrite_no_hb_once, dwrite_no_hb_init);
    return dwrite_no_hb_val;
}
static inline bool dwrite_no_hb(void)
{
    return __builtin_expect(__atomic_load_n(&dwrite_no_hb_ready, __ATOMIC_ACQUIRE), 1)
           ? dwrite_no_hb_val : dwrite_no_hb_slow();
}
#endif

/* the OpenType language system tags of a locale, best first. shortcut: needs the host's HarfBuzz (its BCP 47 table);
 * without it only the default language systems are used, upgrade with a table of our own if hosts without it matter */
unsigned language_tags_n(const WCHAR *locale, size_t len, UINT32 *tags /* [4] */)
{
#ifdef TT_HAVE_HARFBUZZ
    const tt_hb_api *hb = locale && len && !dwrite_no_hb() ? tt_harfbuzz() : nullptr;
    if (!hb || len > (size_t)INT_MAX) return 0;
    char sbuf[128];
    std::unique_ptr<char[]> hbuf;
    char *tag = sbuf;
    if (len >= sizeof sbuf) {
        hbuf.reset(new (std::nothrow) char[len + 1]);
        if (!hbuf) return 0;
        tag = hbuf.get();
    }
    for (size_t i = 0; i < len; i++) {
        if (locale[i] > 0x7E) return 0;   /* BCP 47 is ASCII */
        tag[i] = (char)locale[i];
    }
    tag[len] = 0;
    LangTagMemo *memo = len < sizeof(LangTagMemoSlot::tag) ? thread_lang_tag_memo() : nullptr;
    if (memo) {
        for (const LangTagMemoSlot &s : memo->slots) {
            if (s.tag_len == len && memcmp(s.tag, tag, len) == 0) {
                for (unsigned k = 0; k < s.nl; k++) tags[k] = s.tags[k];
                return s.nl;
            }
        }
    }
    hb_tag_t st[3], lt[4];
    unsigned ns = 3, nl = 4;
    hb->ot_tags_from_script_and_language(HB_SCRIPT_UNKNOWN, hb->language_from_string(tag, (int)len), &ns, st, &nl, lt);
    for (unsigned k = 0; k < nl; k++) tags[k] = lt[k];
    if (memo) {
        LangTagMemoSlot &dst = memo->slots[memo->next++ % LangTagMemo::kSlots];
        memcpy(dst.tag, tag, len);
        dst.tag[len] = 0;
        dst.tag_len = (uint8_t)len;
        dst.nl = (uint8_t)nl;
        for (unsigned k = 0; k < nl; k++) dst.tags[k] = lt[k];
    }
    return nl;
#else
    (void)locale; (void)len; (void)tags;
    return 0;
#endif
}

/* Fault-safe, unbounded single-pass guest locale probe + HarfBuzz language tag extraction.
 * Returns S_OK on valid/NULL locale, E_INVALIDARG on unreadable guest memory, E_OUTOFMEMORY on OOM. */
HRESULT peek_locale_tags(const WCHAR *locale, UINT32 *tags /* [4] */, unsigned *out_nl)
{
    *out_nl = 0;
    if (!locale) return S_OK;
    std::u16string tmp;
    tt_probe_str_status st = tt_peek_cstr_u16(locale, tmp, SIZE_MAX, false);
    if (st == TT_PROBE_STR_OOM) return E_OUTOFMEMORY;
    if (st != TT_PROBE_STR_OK) return E_INVALIDARG;
    if (tmp.empty()) return S_OK;
    *out_nl = language_tags_n(reinterpret_cast<const WCHAR *>(tmp.data()), tmp.size(), tags);
    return S_OK;
}

/* GSUB or GPOS */
struct Layout : FaceTable {
    using FaceTable::FaceTable;
    bool ok() const { return n >= 10 && u16(0) == 1; }
    /* the language system for the first of `scripts` the table has and the first of `langs` that script has (else
     * its default), 0 for none */
    size_t langsys(const UINT32 *scripts, unsigned ns, const UINT32 *langs, unsigned nl) const
    {
        size_t list = at(0, 4);
        if (!ok() || !list) return 0;
        uint32_t count = u16(list);
        for (unsigned s = 0; s < ns; s++) {
            for (uint32_t i = 0; i < count; i++) {
                if (u32(list + 2 + 6 * (size_t)i) != scripts[s]) continue;
                size_t script = at(list, list + 6 + 6 * (size_t)i);
                if (!script) return 0;
                uint32_t nls = u16(script + 2);
                for (unsigned l = 0; l < nl; l++)
                    for (uint32_t k = 0; k < nls; k++)
                        if (u32(script + 4 + 6 * (size_t)k) == langs[l]) return at(script, script + 8 + 6 * (size_t)k);
                return at(script, script);
            }
        }
        return 0;
    }
    /* calls f(feature index) for the language system's required feature and its features */
    template <class F> void features(size_t ls, F f) const
    {
        if (!ls) return;
        if (uint32_t req = u16(ls + 2); req != 0xFFFF) f(req);
        for (uint32_t i = 0, c = u16(ls + 4); i < c; i++) f(u16(ls + 6 + 2 * (size_t)i));
    }
    size_t feature_list() const { return at(0, 6); }
    UINT32 feature_tag(uint32_t index) const
    {
        size_t list = feature_list();
        return list && index < u16(list) ? u32(list + 2 + 6 * (size_t)index) : 0;
    }
    bool covers(size_t cov, UINT16 g) const
    {
        if (!cov) return false;
        uint32_t format = u16(cov), lo = 0, hi = u16(cov + 2);
        if (format != 1 && format != 2) return false;
        while (lo < hi) {   /* both formats are sorted by glyph */
            uint32_t mid = (lo + hi) / 2;
            size_t r = cov + 4 + (format == 1 ? 2 : 6) * (size_t)mid;
            uint32_t first = u16(r), last = format == 1 ? first : u16(r + 2);
            if (g < first) hi = mid;
            else if (g > last) lo = mid + 1;
            else return true;
        }
        return false;
    }
    /* the coverage a subtable's input starts with: of the first input glyph for (chained) context format 3 */
    size_t first_coverage(size_t sub, unsigned type, bool gsub) const
    {
        uint32_t format = u16(sub);
        if (!format || format > 3) return 0;
        if (format == 3 && type == (gsub ? 5u : 7u)) return at(sub, sub + 6);
        if (format == 3 && type == (gsub ? 6u : 8u)) return at(sub, sub + 6 + 2 * (size_t)u16(sub + 2));
        return at(sub, sub + 2);
    }
    /* calls f(coverage) for each subtable of the lookup, extensions resolved, until f returns false; false then.
     * Null and broken subtables get f(0) too, so the caller's work budget also counts them */
    template <class F> bool lookup_coverages(uint32_t index, bool gsub, F f) const
    {
        size_t list = at(0, 8);
        if (!list || index >= u16(list)) return true;
        size_t lk = at(list, list + 2 + 2 * (size_t)index);
        if (!lk) return true;
        unsigned type = u16(lk), ext = gsub ? 7 : 9;
        for (uint32_t i = 0, c = u16(lk + 4); i < c; i++) {
            size_t sub = at(lk, lk + 6 + 2 * (size_t)i);
            unsigned t = type;
            if (sub && t == ext) {
                uint32_t off = u32(sub + 4);
                sub = u16(sub) == 1 && (t = u16(sub + 2)) != ext && off && off < n - sub ? sub + off : 0;
            }
            if (!f(sub ? first_coverage(sub, t, gsub) : 0)) return false;
        }
        return true;
    }
};

/* ================================================================== baselines */

/* the BASE table's value; false when it has none */
bool base_value(IDWriteFontFace *face, int baseline, bool vertical, const ScriptInfo *si, const UINT32 *lt, unsigned nl, INT32 *out)
{
    FaceTable base(face, "BASE");
    bool ok = [&]() -> bool {
        size_t axis = base.n >= 8 && base.u16(0) == 1 ? base.at(0, vertical ? 6 : 4) : 0;
        if (!axis) return false;
        size_t tags = base.at(axis, axis), scripts = base.at(axis, axis + 2);
        if (!scripts) return false;
        UINT32 st[5];
        unsigned ns = script_tags(si, st);
        size_t script = 0;
        for (unsigned s = 0; s < ns && !script; s++)
            for (uint32_t i = 0, c = base.u16(scripts); i < c && !script; i++)
                if (base.u32(scripts + 2 + 6 * (size_t)i) == st[s]) script = base.at(scripts, scripts + 6 + 6 * (size_t)i);
        if (!script) return false;
        auto coord = [&](size_t bc, INT32 *v) { if (!bc || base.u16(bc) < 1 || base.u16(bc) > 3) return false; *v = (INT16)base.u16(bc + 2); return true; };
        INT32 v = 0;
        if (baseline == 7 /* MINIMUM */ || baseline == 8 /* MAXIMUM */) {
            /* the locale's language system's extents, else the script's default ones */
            auto minmax = [&]() -> size_t {
                for (unsigned l = 0; l < nl; l++)
                    for (uint32_t i = 0, c = base.u16(script + 4); i < c; i++)
                        if (base.u32(script + 6 + 6 * (size_t)i) == lt[l]) return base.at(script, script + 10 + 6 * (size_t)i);
                return base.at(script, script + 2);
            };
            size_t mm = minmax();
            if (!mm || !coord(base.at(mm, mm + (baseline == 7 ? 0 : 2)), &v)) return false;
        } else {
            size_t values = base.at(script, script);
            if (!tags || !values) return false;
            auto find = [&](const char *t, INT32 *val) {
                for (uint32_t i = 0, c = std::min(base.u16(tags), base.u16(values + 2)); i < c; i++)
                    if (base.u32(tags + 2 + 4 * (size_t)i) == ot_tag(t)) return coord(base.at(values, values + 4 + 2 * (size_t)i), val);
                return false;
            };
            static const char *const names[] = { "", "romn", "", "math", "hang", "ideo", "idtp" };
            if (baseline == 2 /* CENTRAL: the middle of the ideographic em box */) {
                INT32 lo, hi;
                if (!find("ideo", &lo) || !find("idtp", &hi)) return false;
                v = (lo + hi) / 2;
            } else if (!find(names[baseline], &v)) return false;
        }
        *out = vertical ? v : -v;
        return true;
    }();
    base.release();
    return ok;
}

/* ================================================================== justification */

enum : UINT8 { PRIORITY_LETTER = 1, PRIORITY_BLANK = 2, PRIORITY_KASHIDA = 3 };
bool kashida_class(unsigned j) { return j >= 7 && j <= 15; }   /* SCRIPT_JUSTIFY_ARABIC_NORMAL .. ARABIC_SEEN_M */
bool blank_class(unsigned j) { return j == 1 || j == 4; }      /* SCRIPT_JUSTIFY_ARABIC_BLANK, BLANK */

/* the cluster map must point into the glyphs, in logical order */
bool clusters_ok(const UINT16 *clusters, UINT32 len, UINT32 glyph_count)
{
    for (UINT32 i = 0; i < len; i++)
        if (clusters[i] >= glyph_count || (i && clusters[i] < clusters[i - 1])) return false;
    return true;
}

/* one cluster [start, end) of ApplyCharacterSpacing; `deltas` has room for it */
void space_cluster(FLOAT leading, FLOAT trailing, FLOAT min_advance, UINT32 start, UINT32 end, const FLOAT *adv,
                   const DWRITE_GLYPH_OFFSET_ *offs, const DWRITE_SHAPING_GLYPH_PROPERTIES_ *props, FLOAT *out_adv,
                   DWRITE_GLYPH_OFFSET_ *out_offs, FLOAT *deltas)
{
    UINT32 first = start, last = end - 1;
    while (first < end && props[first].isZeroWidthSpace) first++;
    if (first == end) {   /* nothing to space */
        for (UINT32 g = start; g < end; g++) { out_adv[g] = adv[g]; out_offs[g] = offs[g]; }
        return;
    }
    while (last > first && props[last].isZeroWidthSpace) last--;
    /* each glyph's position relative to the one before; read before writing, the output may be the input */
    FLOAT advance = 0;
    for (UINT32 g = start; g < end; g++) {
        deltas[g - start] = g == start ? 0 : adv[g - 1] + offs[g].advanceOffset - offs[g - 1].advanceOffset;
        advance += adv[g];
    }
    for (UINT32 g = start; g < end; g++) { out_adv[g] = adv[g]; out_offs[g] = offs[g]; }
    if (leading < 0) { advance += leading; out_adv[first] += leading; out_offs[first].advanceOffset += leading; }
    if (trailing < 0) { advance += trailing; out_adv[last] += trailing; }
    if (FLOAT grow = min_advance - advance; grow > 0) {
        bool both = (leading < 0) == (trailing < 0);   /* trimmed on both sides or on none */
        FLOAT lead = both ? grow / 2 : leading < 0 ? grow : 0;
        out_adv[first] += lead; out_offs[first].advanceOffset += lead;
        out_adv[last] += grow - lead;
    }
    if (leading > 0) { out_adv[first] += leading; out_offs[first].advanceOffset += leading; }
    if (trailing > 0) out_adv[last] += trailing;
    for (UINT32 g = first; g > start; g--)
        out_offs[g - 1].advanceOffset = out_adv[g - 1] + out_offs[g].advanceOffset - deltas[g - start];
    for (UINT32 g = first + 1; g < end; g++)
        out_offs[g].advanceOffset = deltas[g - start] + out_offs[g - 1].advanceOffset - out_adv[g - 1];
}

/* JustifyGlyphAdvances' share of each glyph: `room(g)` is what glyph g can take at its priority `prio(g)` */
template <class Room, class Prio, class Residual>
void distribute(UINT32 n, double want, FLOAT *extra, Room room, Prio prio, Residual residual)
{
    bool present[256] = {};
    for (UINT32 g = 0; g < n; g++) present[prio(g)] = true;
    for (int p = 255; p >= 0 && want > 0; p--) {
        if (!present[p]) continue;
        double total = 0;
        for (UINT32 g = 0; g < n; g++) if (prio(g) == p) total += room(g);
        if (!(total > 0)) continue;
        double take = std::min(want, total);
        for (UINT32 g = 0; g < n; g++) if (prio(g) == p) extra[g] += room(g) * take / total;
        want -= take;
    }
    UINT32 nres = 0;
    for (UINT32 g = 0; g < n; g++) nres += residual(g);
    if (want > 0 && nres)
        for (UINT32 g = 0; g < n; g++) if (residual(g)) extra[g] += want / nres;
}
double nonneg(FLOAT v) { return v > 0 ? (double)v : 0.0; }   /* NaN too */

static HRESULT justify_glyph_advances_sysv(FLOAT width, UINT32 glyph_count, const DWRITE_JUSTIFICATION_OPPORTUNITY_ *jo,
    const FLOAT *advances, const DWRITE_GLYPH_OFFSET_ *offsets, FLOAT *out_advances, DWRITE_GLYPH_OFFSET_ *out_offsets)
{
    if (!glyph_count) return S_OK;
    size_t jcb = 0, acb = 0, ocb = 0;
    if (!jo || !advances || !offsets || !out_advances || !out_offsets || !isfinite(width) ||
        !tt::checked_mul((size_t)glyph_count, sizeof(DWRITE_JUSTIFICATION_OPPORTUNITY_), &jcb) || !tt_mem_readable(jo, jcb) ||
        !tt::checked_mul((size_t)glyph_count, sizeof(FLOAT), &acb) || !tt_mem_readable(advances, acb) || !tt_mem_writable(out_advances, acb) ||
        !tt::checked_mul((size_t)glyph_count, sizeof(DWRITE_GLYPH_OFFSET_), &ocb) || !tt_mem_readable(offsets, ocb) || !tt_mem_writable(out_offsets, ocb))
        return E_INVALIDARG;
    tt::guest_array<DWRITE_JUSTIFICATION_OPPORTUNITY_, 64> in_jo(glyph_count);
    tt::guest_array<FLOAT, 64> in_adv(glyph_count), out_adv(glyph_count);
    tt::guest_array<DWRITE_GLYPH_OFFSET_, 64> in_off(glyph_count), out_off(glyph_count);
    if (!in_jo.p || !in_adv.p || !out_adv.p || !in_off.p || !out_off.p) return E_OUTOFMEMORY;
    if (!tt_peek_copy(in_jo.p, jo, jcb) || !tt_peek_copy(in_adv.p, advances, acb) || !tt_peek_copy(in_off.p, offsets, ocb))
        return E_INVALIDARG;
    double total = 0;
    for (UINT32 g = 0; g < glyph_count; g++) total += in_adv.p[g];
    double want = (double)width - total;
    std::unique_ptr<FLOAT[]> extra(new (std::nothrow) FLOAT[glyph_count]());
    if (!extra) return E_OUTOFMEMORY;
    if (want > 0) {
        for (UINT32 g = 0; g < glyph_count; g++) { extra[g] = nonneg(in_jo.p[g].expansionMinimum); want -= extra[g]; }
        distribute(glyph_count, want, extra.get(), [&](UINT32 g) { return std::max(0.0, nonneg(in_jo.p[g].expansionMaximum) - nonneg(in_jo.p[g].expansionMinimum)); },
                   [&](UINT32 g) { return (int)in_jo.p[g].expansionPriority; }, [&](UINT32 g) { return (UINT32)in_jo.p[g].allowResidualExpansion; });
    } else if (want < 0) {
        distribute(glyph_count, -want, extra.get(), [&](UINT32 g) { return nonneg(in_jo.p[g].compressionMaximum); },
                   [&](UINT32 g) { return (int)in_jo.p[g].compressionPriority; }, [&](UINT32 g) { return (UINT32)in_jo.p[g].allowResidualCompression; });
        for (UINT32 g = 0; g < glyph_count; g++) extra[g] = -extra[g];
    }
    for (UINT32 g = 0; g < glyph_count; g++) {
        FLOAT e = extra[g];
        DWRITE_GLYPH_OFFSET_ o = in_off.p[g];
        if (in_jo.p[g].applyToLeadingEdge) o.advanceOffset += in_jo.p[g].applyToTrailingEdge ? e / 2 : e;   /* the glyph moves by its leading share */
        out_adv.p[g] = in_adv.p[g] + e;
        out_off.p[g] = o;
    }
    if (!tt_mem_writable(out_advances, acb) || !tt_mem_writable(out_offsets, ocb) ||
        !tt_poke_copy(out_advances, out_adv.p, acb) || !tt_poke_copy(out_offsets, out_off.p, ocb))
        return E_INVALIDARG;
    return S_OK;
}

} // namespace

/* ================================================================== IDWriteTextAnalyzer1 */

HRESULT WINAPI DWriteTextAnalyzer2::ApplyCharacterSpacing(FLOAT leading, FLOAT trailing, FLOAT min_advance, UINT32 len, UINT32 glyph_count,
    const UINT16 *clusters, const FLOAT *advances, const DWRITE_GLYPH_OFFSET_ *offsets, const DWRITE_SHAPING_GLYPH_PROPERTIES_ *props,
    FLOAT *out_advances, DWRITE_GLYPH_OFFSET_ *out_offsets)
{
    if (!(min_advance >= 0)) {   /* Windows clears a separate output first */
        size_t ocb = 0;
        if (out_advances && out_advances != advances &&
            tt::checked_mul((size_t)glyph_count, sizeof(FLOAT), &ocb))
            (void)tt_poke_zero(out_advances, ocb);
        return E_INVALIDARG;
    }
    if (!len || !glyph_count) return S_OK;
    size_t ccb = 0, acb = 0, ocb = 0, pcb = 0;
    if (!clusters || !advances || !offsets || !props || !out_advances || !out_offsets ||
        !tt::checked_mul((size_t)len, sizeof(UINT16), &ccb) || !tt_mem_readable(clusters, ccb) ||
        !tt::checked_mul((size_t)glyph_count, sizeof(FLOAT), &acb) || !tt_mem_readable(advances, acb) || !tt_mem_writable(out_advances, acb) ||
        !tt::checked_mul((size_t)glyph_count, sizeof(DWRITE_GLYPH_OFFSET_), &ocb) || !tt_mem_readable(offsets, ocb) || !tt_mem_writable(out_offsets, ocb) ||
        !tt::checked_mul((size_t)glyph_count, sizeof(DWRITE_SHAPING_GLYPH_PROPERTIES_), &pcb) || !tt_mem_readable(props, pcb))
        return E_INVALIDARG;
    tt::guest_array<UINT16, 64> in_clusters(len);
    tt::guest_array<FLOAT, 64> in_adv(glyph_count), out_adv(glyph_count);
    tt::guest_array<DWRITE_GLYPH_OFFSET_, 64> in_off(glyph_count), out_off(glyph_count);
    tt::guest_array<DWRITE_SHAPING_GLYPH_PROPERTIES_, 64> in_props(glyph_count);
    if (!in_clusters.p || !in_adv.p || !out_adv.p || !in_off.p || !out_off.p || !in_props.p)
        return E_OUTOFMEMORY;
    if (!tt_peek_copy(in_clusters.p, clusters, ccb) ||
        !tt_peek_copy(in_adv.p, advances, acb) ||
        !tt_peek_copy(in_off.p, offsets, ocb) ||
        !tt_peek_copy(in_props.p, props, pcb))
        return E_INVALIDARG;
    if (!clusters_ok(in_clusters.p, len, glyph_count)) return E_INVALIDARG;
    UINT32 start = in_clusters.p[0];
    /* glyphs before the first cluster stay as they are */
    for (UINT32 g = 0; g < start; g++) {
        out_adv.p[g] = in_adv.p[g];
        out_off.p[g] = in_off.p[g];
    }
    FLOAT deltas_fixed[64];
    std::unique_ptr<FLOAT[]> deltas_heap;
    size_t deltas_cap = 64;
    for (UINT32 i = 0; i < len;) {
        UINT32 next = i + 1, end = glyph_count;
        for (; next < len; next++) {
            UINT16 c = in_clusters.p[next];
            if (c != start) { end = c; break; }
        }
        if (end <= start || end > glyph_count) return E_INVALIDARG;
        size_t need = end - start;
        if (need > deltas_cap) {
            std::unique_ptr<FLOAT[]> grown(new (std::nothrow) FLOAT[need]);
            if (!grown) return E_OUTOFMEMORY;
            deltas_heap = std::move(grown);
            deltas_cap = need;
        }
        FLOAT *dp = deltas_heap ? deltas_heap.get() : deltas_fixed;
        space_cluster(leading, trailing, min_advance, start, end, in_adv.p, in_off.p, in_props.p, out_adv.p, out_off.p, dp);
        i = next; start = end;
    }
    if (!tt_mem_writable(out_advances, acb) || !tt_mem_writable(out_offsets, ocb) ||
        !tt_poke_copy(out_advances, out_adv.p, acb) || !tt_poke_copy(out_offsets, out_off.p, ocb))
        return E_INVALIDARG;
    return S_OK;
}

HRESULT WINAPI DWriteTextAnalyzer2::GetBaseline(IDWriteFontFace *face, int baseline, BOOL vertical, BOOL simulation_allowed,
    DWRITE_SCRIPT_ANALYSIS_ sa, const WCHAR *locale, INT32 *coordinate, BOOL *exists)
{
    if (!coordinate || !exists || !tt_mem_writable(coordinate, sizeof *coordinate) || !tt_mem_writable(exists, sizeof *exists))
        return E_INVALIDARG;
    if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(coordinate), 0) ||
        !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(exists), (uint32_t)FALSE))
        return E_INVALIDARG;
    if (!baseline) baseline = vertical ? 2 /* CENTRAL */ : 1 /* ROMAN */;
    const ScriptInfo *si = script_info(sa.script);
    if (!face || !tt_probe_com_iface(face, 18, true) || baseline < 0 || baseline > 8 /* MAXIMUM */ || !si) return E_INVALIDARG;
    UINT32 lt[4];
    unsigned nl = 0;
    HRESULT lhr = peek_locale_tags(locale, lt, &nl);
    if (FAILED(lhr)) return lhr;
    INT32 coord = 0;
    if (base_value(face, baseline, vertical, si, lt, nl, &coord)) {
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(coordinate), (uint32_t)coord)) return E_INVALIDARG;
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(exists), (uint32_t)TRUE)) {
            (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(coordinate), 0);
            return E_INVALIDARG;
        }
        return S_OK;
    }
    if (!simulation_allowed) return S_OK;
    DWRITE_FONT_METRICS_ m;
    { tt::CallOut app; face->GetMetrics(&m); }
    INT32 a = m.ascent, d = m.descent, hang = m.capHeight * 6 / 7;
    switch (baseline) {
    case 1: coord = vertical ? d : 0; break;                                  /* ROMAN */
    case 2: coord = vertical ? (a + d) / 2 : -(a - d) / 2; break;             /* CENTRAL */
    case 3: coord = vertical ? (a + d) / 2 : -(a + d) / 2; break;             /* MATH */
    case 4: coord = vertical ? hang + d : -hang; break;                       /* HANGING */
    case 5: case 7: coord = vertical ? 0 : d; break;                          /* IDEOGRAPHIC_BOTTOM, MINIMUM */
    default: coord = vertical ? a + d : -a; break;                            /* IDEOGRAPHIC_TOP, MAXIMUM */
    }
    return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(coordinate), (uint32_t)coord) ? S_OK : E_INVALIDARG;
}

HRESULT WINAPI DWriteTextAnalyzer2::AnalyzeVerticalGlyphOrientation(IDWriteTextAnalysisSource1 *src, UINT32 pos, UINT32 len, IDWriteTextAnalysisSink1 *sink)
{
    if (!src || !sink || !tt_probe_com_iface(src, 9, true) || !tt_probe_com_iface(sink, 8, true)) return E_INVALIDARG;
    if (!len) return S_OK;
    constexpr UINT32 kVertSbo = 256;
    char16_t sbuf[kVertSbo];
    tt::TryBuf *tb = nullptr;
    const UChar *text = nullptr;
    UINT32 n = 0;
    if (len <= kVertSbo) {
        HRESULT fhr = dwrite_fetch_text_sbo(src, pos, len, sbuf, kVertSbo, &n);
        if (FAILED(fhr)) return fhr;
        text = (const UChar *)sbuf;
    } else {
        tb = new (std::nothrow) tt::TryBuf;
        if (!tb) return E_OUTOFMEMORY;
        tt::UnwindUndo tb_fetch_undo(tb, [](void *p) { delete static_cast<tt::TryBuf *>(p); });
        HRESULT fhr = dwrite_fetch_text(src, pos, len, *tb);
        tb_fetch_undo.end();
        if (FAILED(fhr)) { delete tb; return fhr; }
        text = (const UChar *)tb->data();
        n = (UINT32)(tb->size() / sizeof(char16_t));
    }
    auto run_vert = [&]() -> HRESULT {
        struct Orient { int angle; UINT8 level; bool side, rtl; bool operator==(const Orient &) const = default; };
        Orient last = {};   /* the previous character's: a combining mark keeps it, so it is shaped with its base */
        for (UINT32 i = 0; i < n;) {
            UINT32 range = 0; int orientation = 0; UINT8 level = 0;
            HRESULT hr;
            { tt::CallOut app; hr = src->GetVerticalGlyphOrientation(pos + i, &range, &orientation, &level); }
            if (FAILED(hr)) return hr;
            UINT32 end = range && range < n - i ? i + range : n;
            bool stacked = orientation == 1 /* STACKED */, odd = level & 1;
            UINT8 even = odd ? (UINT8)std::min(level + 1, 126) : level;
            auto turn = [&](UChar32 c) -> Orient {
                if (u_getIntPropertyValue(c, UCHAR_VERTICAL_ORIENTATION) != U_VO_ROTATED)
                    return stacked ? Orient{ 0, even, true, false } : Orient{ 0, level, true, odd };
                if (!stacked) return { 1 /* 90 */, level, false, odd };
                UErrorCode err = U_ZERO_ERROR;
                const ScriptInfo *si = script_info((UINT16)uscript_getScript(c, &err));
                bool turns = (U_GET_GC_MASK(c) & (U_GC_PS_MASK | U_GC_PE_MASK | U_GC_PD_MASK | U_GC_ZS_MASK)) || (si && (si->flags & CONN));
                return turns ? Orient{ odd ? 3 /* 270 */ : 1, even, false, odd } : Orient{ 0, even, true, false };
            };
            /* reads the character at k (a surrogate pair whole, even across ranges) and moves past it */
            auto orient = [&](UINT32 &k) -> Orient {
                UINT32 at = k; UChar32 c; U16_NEXT(text, k, n, c);
                return at && (U_GET_GC_MASK(c) & U_GC_M_MASK) ? last : (last = turn(c));
            };
            while (i < end) {
                UINT32 start = i;
                Orient o = orient(i);
                for (UINT32 k = i; k < end && orient(k) == o; ) i = k;
                { tt::CallOut app; hr = sink->SetGlyphOrientation(pos + start, i - start, o.angle, o.level, o.side, o.rtl); }
                if (FAILED(hr)) return hr;
            }
        }
        return S_OK;
    };
    if (!tb) return run_vert();
    tt::UnwindUndo tb_undo(tb, [](void *p) { delete static_cast<tt::TryBuf *>(p); });
    HRESULT hr = run_vert();
    tb_undo.end();
    delete tb;
    return hr;
}

HRESULT WINAPI TT_NOSP DWriteTextAnalyzer2::GetGlyphOrientationTransform(int angle, BOOL sideways, DWRITE_MATRIX_ *m)
{
    return GetGlyphOrientationTransform(angle, sideways, 0, 0, m);
}

HRESULT WINAPI TT_NOSP DWriteTextAnalyzer2::GetScriptProperties(DWRITE_SCRIPT_ANALYSIS_ sa, DWRITE_SCRIPT_PROPERTIES_ *props)
{
    if (!props || !tt_mem_writable(props, sizeof *props)) return E_INVALIDARG;
    const ScriptInfo *si = script_info(sa.script);
    if (!si) return E_INVALIDARG;
    DWRITE_SCRIPT_PROPERTIES_ out = {};
    out.isoScriptCode = (UINT32)(uint8_t)si->iso[0] | (uint8_t)si->iso[1] << 8 | (uint8_t)si->iso[2] << 16 | (UINT32)(uint8_t)si->iso[3] << 24;
    out.isoScriptNumber = si->number;
    out.clusterLookahead = si->lookahead;
    out.justificationCharacter = si->just;
    out.restrictCaretToClusters = !!(si->flags & RCC);
    out.usesWordDividers = !!(si->flags & UWD);
    out.isDiscreteWriting = !!(si->flags & DISC);
    out.isBlockWriting = !!(si->flags & BLOCK);
    out.isDistributedWithinCluster = !!(si->flags & DIST);
    out.isConnectedWriting = !!(si->flags & CONN);
    out.isCursiveWriting = !!(si->flags & CURS);
    return tt_probe_poke_copy(props, &out, sizeof out) ? S_OK : E_INVALIDARG;
}

HRESULT WINAPI DWriteTextAnalyzer2::GetTextComplexity(const WCHAR *text, UINT32 len, IDWriteFontFace *face, BOOL *simple, UINT32 *len_read, UINT16 *glyphs)
{
    if (!simple || !len_read || !tt_mem_writable(simple, sizeof *simple) || !tt_mem_writable(len_read, sizeof *len_read))
        return E_INVALIDARG;
    if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(simple), (uint32_t)FALSE) ||
        !tt::com_poke_u32_ms(len_read, 0))
        return E_INVALIDARG;
    if (!face || !tt_probe_com_iface(face, 18, true)) return E_INVALIDARG;
    if (!len) return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(simple), (uint32_t)TRUE) ? S_OK : E_INVALIDARG;
    size_t tcb = 0;
    if (!text || !tt::checked_mul((size_t)len, sizeof(WCHAR), &tcb) || !tt_mem_readable(text, tcb)) return E_INVALIDARG;
    auto is_simple = [](WCHAR c) {
        if (U16_IS_SURROGATE(c) || c == 0x200E || c == 0x200F || (c >= 0x202A && c <= 0x202E)) return false;   /* bidi controls */
        UErrorCode err = U_ZERO_ERROR;
        UScriptCode sc = uscript_getScript(c, &err);
        const ScriptInfo *si = U_SUCCESS(err) ? script_info((UINT16)sc) : nullptr;
        return si && (si->flags & SIMPLE);
    };
    /* a run of simple characters, else everything up to the next simple one; a NUL ends the text */
    WCHAR chunk[256];
    bool s = false;
    UINT32 i = 0;
    for (UINT32 off = 0; off < len;) {
        UINT32 k = std::min(256u, len - off);
        if (!tt_peek_copy(chunk, text + off, (size_t)k * sizeof(WCHAR))) return E_INVALIDARG;
        bool stop = false;
        for (UINT32 j = 0; j < k; j++) {
            WCHAR ch = chunk[j];
            if (off == 0 && j == 0) {
                s = ch && is_simple(ch);
                i = 1;
                continue;
            }
            if (!ch) { stop = true; break; }
            if (is_simple(ch)) {
                if (!s) { stop = true; break; }
            } else {
                s = false;
            }
            i++;
        }
        if (stop) break;
        off += k;
    }
    if (s && glyphs) {
        size_t gcb = 0;
        if (!tt::checked_mul((size_t)i, sizeof(UINT16), &gcb) || !tt_mem_writable(glyphs, gcb))
            return E_INVALIDARG;
        UINT32 cps[256];
        UINT16 gchunk[256];
        bool native_face = dwrite_face_data(face, nullptr) != nullptr;
        for (UINT32 off = 0, k = 0; off < i; off += k) {
            k = std::min(256u, i - off);
            if (!tt_peek_copy(chunk, text + off, (size_t)k * sizeof(WCHAR))) return E_INVALIDARG;
            for (UINT32 j = 0; j < k; j++) cps[j] = chunk[j];
            HRESULT hr;
            if (native_face) {
                hr = face->GetGlyphIndices(cps, k, gchunk);
                if (FAILED(hr)) return hr;
                if (!tt_poke_copy(glyphs + off, gchunk, (size_t)k * sizeof(UINT16))) return E_INVALIDARG;
            } else {
                if (off && !tt_mem_writable(glyphs + off, (size_t)k * sizeof(UINT16))) return E_INVALIDARG;
                { tt::CallOut app; hr = face->GetGlyphIndices(cps, k, glyphs + off); }
                if (FAILED(hr)) return hr;
            }
        }
    }
    if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(simple), (uint32_t)(s ? TRUE : FALSE))) return E_INVALIDARG;
    if (!tt::com_poke_u32_ms(len_read, i)) {
        (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(simple), (uint32_t)FALSE);
        return E_INVALIDARG;
    }
    return S_OK;
}

HRESULT WINAPI TT_NOSP DWriteTextAnalyzer2::GetJustificationOpportunities(IDWriteFontFace *, FLOAT em, DWRITE_SCRIPT_ANALYSIS_ sa, UINT32, UINT32 glyph_count,
    const WCHAR *, const UINT16 *, const DWRITE_SHAPING_GLYPH_PROPERTIES_ *props, DWRITE_JUSTIFICATION_OPPORTUNITY_ *jo)
{
    const ScriptInfo *si = script_info(sa.script);
    if (!si || !(em >= 0)) return E_INVALIDARG;
    if (!glyph_count) return S_OK;
    size_t pcb = 0, jcb = 0;
    if (!props || !jo ||
        !tt::checked_mul((size_t)glyph_count, sizeof(DWRITE_SHAPING_GLYPH_PROPERTIES_), &pcb) || !tt_mem_readable(props, pcb) ||
        !tt::checked_mul((size_t)glyph_count, sizeof(DWRITE_JUSTIFICATION_OPPORTUNITY_), &jcb) || !tt_mem_writable(jo, jcb))
        return E_INVALIDARG;
    bool connected = si->just == 0x0640, dividers = si->flags & UWD;
    constexpr UINT32 CHUNK = 64;
    DWRITE_SHAPING_GLYPH_PROPERTIES_ in_props[CHUNK + 1];
    DWRITE_JUSTIFICATION_OPPORTUNITY_ out_jo[CHUNK];
    for (UINT32 off = 0, k = 0; off < glyph_count; off += k) {
        k = std::min(CHUNK, glyph_count - off);
        UINT32 peek_k = (connected && off + k < glyph_count) ? k + 1u : k;
        if (!tt_peek_copy(in_props, props + off, (size_t)peek_k * sizeof(DWRITE_SHAPING_GLYPH_PROPERTIES_)))
            return E_INVALIDARG;
        for (UINT32 i = 0; i < k; i++) {
            DWRITE_JUSTIFICATION_OPPORTUNITY_ o = {};
            const DWRITE_SHAPING_GLYPH_PROPERTIES_ &p = in_props[i];
            bool spacing = !p.isZeroWidthSpace && p.isClusterStart;   /* marks and the rest of a cluster have none */
            if (spacing && blank_class(p.justification)) {   /* word spaces: up to an em wider, a tenth narrower */
                o.expansionMaximum = em; o.compressionMaximum = em / 10;
                o.expansionPriority = o.compressionPriority = PRIORITY_BLANK;
                o.allowResidualExpansion = 1; o.applyToTrailingEdge = 1;
            } else if (spacing && !connected && p.justification == 2 /* CHARACTER */) {
                /* without word dividers every character spaces like a blank would, else letters a little after the blanks */
                o.expansionMaximum = dividers ? em / 20 : em / 2;
                o.expansionPriority = dividers ? PRIORITY_LETTER : PRIORITY_BLANK;
                o.allowResidualExpansion = 1; o.applyToTrailingEdge = 1;
            }
            /* a kashida-class glyph joins the one before it: that join (the end of the previous cluster) can stretch */
            if (connected && off + i + 1u < glyph_count &&
                in_props[i + 1u].isClusterStart && kashida_class(in_props[i + 1u].justification)) {
                o.expansionMaximum = std::max(o.expansionMaximum, em);
                o.expansionPriority = PRIORITY_KASHIDA;
                o.applyToTrailingEdge = 1;
            }
            out_jo[i] = o;
        }
        if (!tt_poke_copy(jo + off, out_jo, (size_t)k * sizeof(DWRITE_JUSTIFICATION_OPPORTUNITY_)))
            return E_INVALIDARG;
    }
    return S_OK;
}

HRESULT WINAPI DWriteTextAnalyzer2::JustifyGlyphAdvances(FLOAT width, UINT32 glyph_count, const DWRITE_JUSTIFICATION_OPPORTUNITY_ *jo,
    const FLOAT *advances, const DWRITE_GLYPH_OFFSET_ *offsets, FLOAT *out_advances, DWRITE_GLYPH_OFFSET_ *out_offsets)
{
    return justify_glyph_advances_sysv(width, glyph_count, jo, advances, offsets, out_advances, out_offsets);
}

HRESULT WINAPI DWriteTextAnalyzer2::GetJustifiedGlyphs(IDWriteFontFace *face, FLOAT em, DWRITE_SCRIPT_ANALYSIS_ sa, UINT32 len, UINT32 glyph_count,
    UINT32 max_glyphs, const UINT16 *clusters, const UINT16 *glyphs, const FLOAT *advances, const FLOAT *justified_advances,
    const DWRITE_GLYPH_OFFSET_ *justified_offsets, const DWRITE_SHAPING_GLYPH_PROPERTIES_ *props, UINT32 *actual_count,
    UINT16 *out_clusters, UINT16 *out_glyphs, FLOAT *out_advances, DWRITE_GLYPH_OFFSET_ *out_offsets)
{
    if (!actual_count || !tt::com_poke_u32_ms(actual_count, 0)) return E_INVALIDARG;
    const ScriptInfo *si = script_info(sa.script);
    if (!si) return E_INVALIDARG;
    size_t ccb = 0;
    if (len && (!clusters || !out_clusters ||
        !tt::checked_mul((size_t)len, sizeof(UINT16), &ccb) ||
        !tt_mem_readable(clusters, ccb) ||
        !tt_mem_writable(out_clusters, ccb)))
        return E_INVALIDARG;
    if (glyph_count > 0xFFFF) return E_INVALIDARG;   /* the cluster map holds 16-bit glyph positions */
    if (glyph_count && (!glyphs || !advances || !justified_advances || !justified_offsets || !props ||
        !out_glyphs || !out_advances || !out_offsets ||
        !tt_mem_readable(glyphs, (size_t)glyph_count * sizeof(UINT16)) ||
        !tt_mem_readable(advances, (size_t)glyph_count * sizeof(FLOAT)) ||
        !tt_mem_readable(justified_advances, (size_t)glyph_count * sizeof(FLOAT)) ||
        !tt_mem_readable(justified_offsets, (size_t)glyph_count * sizeof(DWRITE_GLYPH_OFFSET_)) ||
        !tt_mem_readable(props, (size_t)glyph_count * sizeof(DWRITE_SHAPING_GLYPH_PROPERTIES_))))
        return E_INVALIDARG;
    UINT16 map_fixed[64];
    UINT16 *map_heap = len > 64 ? new (std::nothrow) UINT16[len] : nullptr;
    if (len > 64 && !map_heap) return E_OUTOFMEMORY;
    UINT16 *map_p = len > 64 ? map_heap : map_fixed;
    tt::UnwindUndo map_undo(map_heap, [](void *p) { delete[] static_cast<UINT16 *>(p); });
    struct MapGuard {
        UINT16 *p;
        tt::UnwindUndo &u;
        ~MapGuard() { u.end(); delete[] p; }
    } map_guard{ map_heap, map_undo };
    if (len && !tt_peek_copy(map_p, clusters, ccb)) return E_INVALIDARG;
    for (UINT32 i = 0; i < len; i++) {
        if (map_p[i] >= glyph_count || (i && map_p[i] < map_p[i - 1])) return E_INVALIDARG;
    }
    /* kashidas for the stretched joins of connected scripts, when the font has one */
    UINT16 kashida = 0;
    double width = 0;
    if (si->just == 0x0640 && face && em > 0 && glyph_count > 1) {
        if (!tt_probe_com_iface(face, 18, true)) return E_INVALIDARG;
        UINT32 cp = 0x0640;
        DWRITE_GLYPH_METRICS_ gm; DWRITE_FONT_METRICS_ fm;
        HRESULT hr1, hr2;
        { tt::CallOut app; hr1 = face->GetGlyphIndices(&cp, 1, &kashida); }
        if (!FAILED(hr1) && kashida) {
            { tt::CallOut app; hr2 = face->GetDesignGlyphMetrics(&kashida, 1, &gm, FALSE); }
            if (!FAILED(hr2)) {
                { tt::CallOut app; face->GetMetrics(&fm); }
                width = fm.designUnitsPerEm ? (double)gm.advanceWidth * em / fm.designUnitsPerEm : 0;
            }
        }
    }
    tt::guest_array<UINT16, 32> in_glyphs(glyph_count);
    tt::guest_array<FLOAT, 32> in_adv(glyph_count), in_jadv(glyph_count);
    tt::guest_array<DWRITE_GLYPH_OFFSET_, 32> in_joff(glyph_count);
    tt::guest_array<DWRITE_SHAPING_GLYPH_PROPERTIES_, 32> in_props(glyph_count);
    tt::guest_array<UINT16, 32> insert(glyph_count);
    if (glyph_count && (!in_glyphs.p || !in_adv.p || !in_jadv.p || !in_joff.p || !in_props.p || !insert.p))
        return E_OUTOFMEMORY;
    if (glyph_count) {
        if (!tt_peek_copy(in_glyphs.p, glyphs, (size_t)glyph_count * sizeof(UINT16)) ||
            !tt_peek_copy(in_adv.p, advances, (size_t)glyph_count * sizeof(FLOAT)) ||
            !tt_peek_copy(in_jadv.p, justified_advances, (size_t)glyph_count * sizeof(FLOAT)) ||
            !tt_peek_copy(in_joff.p, justified_offsets, (size_t)glyph_count * sizeof(DWRITE_GLYPH_OFFSET_)) ||
            !tt_peek_copy(in_props.p, props, (size_t)glyph_count * sizeof(DWRITE_SHAPING_GLYPH_PROPERTIES_)))
            return E_INVALIDARG;
        memset(insert.p, 0, (size_t)glyph_count * sizeof(UINT16));
    }
    UINT32 total = glyph_count;
    for (UINT32 g = 0; width > 0 && g + 1 < glyph_count; g++) {
        if (!in_props.p[g + 1].isClusterStart || !kashida_class(in_props.p[g + 1].justification)) continue;
        double stretch = (double)in_jadv.p[g] - in_adv.p[g];
        UINT32 k = stretch >= width ? (UINT32)std::min(stretch / width, (double)(0xFFFF - total)) : 0;
        insert.p[g] = (UINT16)k;
        total += k;
    }
    if (total > max_glyphs) {
        if (!tt::com_poke_u32_ms(actual_count, total)) return E_INVALIDARG;
        return E_NOT_SUFFICIENT_BUFFER_;
    }
    if (total && (!out_glyphs || !out_advances || !out_offsets ||
        !tt_mem_writable(out_glyphs, (size_t)total * sizeof(UINT16)) ||
        !tt_mem_writable(out_advances, (size_t)total * sizeof(FLOAT)) ||
        !tt_mem_writable(out_offsets, (size_t)total * sizeof(DWRITE_GLYPH_OFFSET_))))
        return E_INVALIDARG;
    if (len && !tt_mem_writable(out_clusters, (size_t)len * sizeof(UINT16))) return E_INVALIDARG;
    tt::guest_array<UINT16, 32> og(total);
    tt::guest_array<FLOAT, 32> oa(total);
    tt::guest_array<DWRITE_GLYPH_OFFSET_, 32> oo(total);
    tt::guest_array<UINT16, 32> oc(len);
    if ((total && (!og.p || !oa.p || !oo.p)) || (len && !oc.p)) return E_OUTOFMEMORY;
    for (UINT32 g = glyph_count, o = total; g-- > 0;) {
        for (UINT32 k = 0; k < insert.p[g]; k++) { --o; og.p[o] = kashida; oa.p[o] = (FLOAT)width; oo.p[o] = {}; }
        --o;
        og.p[o] = in_glyphs.p[g];
        oa.p[o] = (FLOAT)(in_jadv.p[g] - insert.p[g] * width);
        oo.p[o] = in_joff.p[g];
    }
    UINT32 shift = 0, g = 0;
    for (UINT32 i = 0; i < len; i++) {
        for (; g < map_p[i]; g++) shift += insert.p[g];
        oc.p[i] = (UINT16)(map_p[i] + shift);
    }
    if (total && (
        !tt_poke_copy(out_glyphs, og.p, (size_t)total * sizeof(UINT16)) ||
        !tt_poke_copy(out_advances, oa.p, (size_t)total * sizeof(FLOAT)) ||
        !tt_poke_copy(out_offsets, oo.p, (size_t)total * sizeof(DWRITE_GLYPH_OFFSET_))))
        return E_INVALIDARG;
    if (len && !tt_poke_copy(out_clusters, oc.p, (size_t)len * sizeof(UINT16)))
        return E_INVALIDARG;
    if (!tt::com_poke_u32_ms(actual_count, total)) return E_INVALIDARG;
    return S_OK;
}

/* ================================================================== IDWriteTextAnalyzer2 */

HRESULT WINAPI TT_NOSP DWriteTextAnalyzer2::GetGlyphOrientationTransform(int angle, BOOL sideways, FLOAT origin_x, FLOAT origin_y, DWRITE_MATRIX_ *m)
{
    static const DWRITE_MATRIX_ rotations[4] = { { 1, 0, 0, 1, 0, 0 }, { 0, 1, -1, 0, 0, 0 }, { -1, 0, 0, -1, 0, 0 }, { 0, -1, 1, 0, 0, 0 } };
    if (!m) return E_INVALIDARG;
    if ((unsigned)angle > 3) {
        (void)tt_poke_zero(m, sizeof *m);
        return E_INVALIDARG;
    }
    unsigned r = (angle + (sideways ? 1 : 0)) & 3;   /* sideways glyphs turn a quarter further */
    DWRITE_MATRIX_ out = rotations[r];
    if (r) {   /* rotate about the origin; no turn -> no shift (also for a non-finite origin) */
        out.dx = origin_x - (out.m11 * origin_x + out.m21 * origin_y);
        out.dy = origin_y - (out.m12 * origin_x + out.m22 * origin_y);
    }
    return tt_probe_poke_copy(m, &out, sizeof out) ? S_OK : E_INVALIDARG;
}

HRESULT WINAPI DWriteTextAnalyzer2::GetTypographicFeatures(IDWriteFontFace *face, DWRITE_SCRIPT_ANALYSIS_ sa, const WCHAR *locale, UINT32 max_tags,
    UINT32 *actual_tags, UINT32 *tags)
{
    if (!actual_tags || !tt::com_poke_u32_ms(actual_tags, 0)) return E_INVALIDARG;
    const ScriptInfo *si = script_info(sa.script);
    if (!face || !tt_probe_com_iface(face, 18, true) || !si) return E_INVALIDARG;
    if (max_tags) {
        size_t tcb = 0;
        if (!tags || !tt::checked_mul((size_t)max_tags, sizeof(UINT32), &tcb) || !tt_mem_writable(tags, tcb))
            return E_INVALIDARG;
    }
    UINT32 st[5], lt[4];
    unsigned ns = script_tags(si, st), nl = 0;
    {
        HRESULT lhr = peek_locale_tags(locale, lt, &nl);
        if (FAILED(lhr)) return lhr;
    }
    auto *found = new (std::nothrow) std::vector<UINT32>;
    if (!found) return E_OUTOFMEMORY;
    tt::UnwindUndo found_undo(found, [](void *p) { delete static_cast<std::vector<UINT32> *>(p); });
    struct VecGuard {
        std::vector<UINT32> *p;
        tt::UnwindUndo &u;
        ~VecGuard() { u.end(); delete p; }
    } found_guard{ found, found_undo };
    for (const char *name : { "GSUB", "GPOS" }) {
        Layout t(face, name);
        t.features(t.langsys(st, ns, lt, nl), [&](uint32_t index) { if (UINT32 tag = t.feature_tag(index)) found->push_back(tag); });
        t.release();
    }
    std::sort(found->begin(), found->end());
    found->erase(std::unique(found->begin(), found->end()), found->end());
    if (found->size() > max_tags) {
        if (!tt::com_poke_u32_ms(actual_tags, (UINT32)found->size())) return E_INVALIDARG;
        return E_NOT_SUFFICIENT_BUFFER_;
    }
    for (UINT32 &v : *found) v = __builtin_bswap32(v);   /* DWRITE_FONT_FEATURE_TAG */
    if (!found->empty() && !tt_poke_copy(tags, found->data(), found->size() * sizeof(UINT32))) return E_INVALIDARG;
    if (!tt::com_poke_u32_ms(actual_tags, (UINT32)found->size())) return E_INVALIDARG;
    return S_OK;
}

HRESULT WINAPI DWriteTextAnalyzer2::CheckTypographicFeature(IDWriteFontFace *face, DWRITE_SCRIPT_ANALYSIS_ sa, const WCHAR *locale, UINT32 feature,
    UINT32 glyph_count, const UINT16 *glyphs, UINT8 *applies)
{
    const ScriptInfo *si = script_info(sa.script);
    if (!face || !tt_probe_com_iface(face, 18, true) || !si || (glyph_count && (!glyphs || !applies))) return E_INVALIDARG;
    if (!glyph_count) return S_OK;
    size_t gcb = 0;
    if (!tt::checked_mul((size_t)glyph_count, sizeof(UINT16), &gcb) ||
        !tt_mem_readable(glyphs, gcb) || !tt_mem_writable(applies, glyph_count))
        return E_INVALIDARG;
    UINT32 st[5], lt[4], want = __builtin_bswap32(feature);
    unsigned ns = script_tags(si, st), nl = 0;
    {
        HRESULT lhr = peek_locale_tags(locale, lt, &nl);
        if (FAILED(lhr)) return lhr;
    }
    struct CheckFeatState {
        std::unique_ptr<UINT16[]> glyphs;
        std::unique_ptr<UINT8[]> applies;
        std::unique_ptr<UINT32[]> pending;
    };
    auto *cfs = new (std::nothrow) CheckFeatState{
        std::unique_ptr<UINT16[]>(new (std::nothrow) UINT16[glyph_count]),
        std::unique_ptr<UINT8[]>(new (std::nothrow) UINT8[glyph_count]()),
        std::unique_ptr<UINT32[]>(new (std::nothrow) UINT32[glyph_count])
    };
    if (!cfs || !cfs->glyphs || !cfs->applies || !cfs->pending) { delete cfs; return E_OUTOFMEMORY; }
    tt::UnwindUndo cfs_undo(cfs, [](void *p) { delete static_cast<CheckFeatState *>(p); });
    struct CfsGuard {
        CheckFeatState *p;
        tt::UnwindUndo &u;
        ~CfsGuard() { u.end(); delete p; }
    } cfs_guard{ cfs, cfs_undo };
    if (!tt_peek_copy(cfs->glyphs.get(), glyphs, gcb)) return E_INVALIDARG;
    size_t pending_n = glyph_count;
    for (UINT32 g = 0; g < glyph_count; g++) cfs->pending[g] = g;
    /* coverage searches and lookup references: a crafted font can repeat features, lookups and subtables; legitimate
     * fonts need far less, so the work stays linear in the input */
    uint64_t budget = ((uint64_t)1 << 22) + 64ull * (uint64_t)glyph_count;
    for (const char *name : { "GSUB", "GPOS" }) {
        Layout t(face, name);
        bool gsub = name[1] == 'S';
        std::vector<bool> seen_lookup, seen_feature;
        if (size_t list = t.at(0, 8)) seen_lookup.resize(t.u16(list));
        if (size_t list = t.feature_list()) seen_feature.resize(t.u16(list));
        t.features(t.langsys(st, ns, lt, nl), [&](uint32_t index) {
            if (!pending_n || !budget || !want || index >= seen_feature.size() || seen_feature[index] || t.feature_tag(index) != want)
                return;
            seen_feature[index] = true;
            size_t ft = t.at(t.feature_list(), t.feature_list() + 2 + 6 * (size_t)index + 4);
            for (uint32_t k = 0, c = ft ? t.u16(ft + 2) : 0; k < c && pending_n && budget; k++) {
                budget--;
                uint32_t lookup = t.u16(ft + 4 + 2 * (size_t)k);
                if (lookup >= seen_lookup.size() || seen_lookup[lookup]) continue;
                seen_lookup[lookup] = true;
                t.lookup_coverages(lookup, gsub, [&](size_t cov) {
                    size_t cost = std::max<size_t>(pending_n, 1);
                    if (budget < cost) { budget = 0; return false; }
                    budget -= cost;
                    for (size_t i = 0; i < pending_n;)   /* matched glyphs leave the list */
                        if (t.covers(cov, cfs->glyphs[cfs->pending[i]])) { cfs->applies[cfs->pending[i]] = 1; cfs->pending[i] = cfs->pending[--pending_n]; }
                        else i++;
                    return pending_n != 0;
                });
            }
        });
        t.release();
    }
    if (!budget) TT_TRACE("dwrite: CheckTypographicFeature: work limit reached, %zu glyphs unchecked\n", pending_n);
    if (!tt_poke_copy(applies, cfs->applies.get(), glyph_count)) return E_INVALIDARG;
    return S_OK;
}
