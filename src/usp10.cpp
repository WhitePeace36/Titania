/*
 * usp10.dll (Uniscribe): itemization, bidi levels, shaping, placement, drawing, caret positions
 * and line breaks of Unicode text, plus the ScriptString* convenience layer on top.
 *
 *  - Itemization (ScriptItemize/ScriptItemizeOpenType): Uniscribe's script classes (one per Unicode
 *    block, with separate numeric/punctuation/control/space classes), bidi levels from ICU's UAX #9
 *    implementation when the caller passes SCRIPT_CONTROL and SCRIPT_STATE, and the item splitting
 *    rules Windows applies (spaces join the previous item, neutrals between numbers, joiners).
 *  - Shaping (ScriptShape/ScriptShapeOpenType): HarfBuzz when the host has it (loaded at run time,
 *    so complex scripts, Arabic joining, Indic reordering, ligatures and OpenType features work);
 *    without it the font's cmap, mirroring for RTL runs and Arabic presentation forms from ICU.
 *    Glyphs come out in visual order for RTL runs (unless fLogicalOrder); pwLogClust points to the
 *    first glyph of a cluster in LTR runs and to its rightmost glyph in RTL runs, as on Windows.
 *  - Placement (ScriptPlace/ScriptPlaceOpenType): GDI's hinted ABC widths of the glyphs plus the
 *    GPOS kerning and mark offsets HarfBuzz computed for the run.
 *  - SCRIPT_CACHE: one shared, reference-counted cache per realized font (LOGFONT + metrics). It
 *    keeps the font's layout tables (copied with GetFontData), so shaping works without a DC once
 *    the cache exists; glyph widths are cached per glyph, and a NULL hdc with data missing returns
 *    E_PENDING like Windows.
 *  - Caret and hit testing (ScriptCPtoX/ScriptXtoCP/ScriptGetLogicalWidths), justification,
 *    ScriptBreak (ICU character, word and line boundaries), digit substitution, OpenType tag
 *    queries (GSUB/GPOS script, language and feature lists), ScriptLayout (UAX #9 rule L2).
 */
#include "titania.h"
#include "util/sysv_lock.h"
#define TT_CACHED_FN(dll, name) ({ \
    static void *slot_ = nullptr; \
    tt_cached_builtin(&slot_, "" dll, "" name); \
})
#include "com.h"
#include "ui.h"
#include "util/guest_array.h"
#include "util/guest_copy.h"
#include "util/read_once.h"
#include "util/rwlock.h"
#include "util/try_alloc.h"
#include <dlfcn.h>
#include <math.h>
#include <limits.h>
#include <algorithm>
#include <deque>
#include <unordered_set>
#include <vector>
#include <unordered_map>
#define U_SHOW_CPLUSPLUS_API 0
#define U_HIDE_OBSOLETE_UTF_OLD_H 1
#include <unicode/uchar.h>
#include <unicode/ubidi.h>
#include <unicode/ubrk.h>
#include <unicode/ushape.h>
#include "harfbuzz.h"
#include "util/fnv1a.h"
#include "util/guest_raise.h"
#include <new>
#ifdef TT_HAVE_HARFBUZZ
#define USP_HB 1
#endif
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif

namespace {
static inline __attribute__((always_inline)) bool usp_peek_readable(const void *p, size_t n)
{
    if (!n) return true;
    if (!p) return false;
    uintptr_t a = (uintptr_t)p, last = a + n - 1;
    if (last < a) return false;
    for (;;) {
        uint8_t b;
        if (!tt_peek_u8((const void *)a, &b)) return false;
        if ((a | 4095u) >= last) return true;
        a = (a | 4095u) + 1;
    }
}
static inline __attribute__((always_inline)) bool usp_peek_writable(void *p, size_t n)
{
    if (!n) return true;
    if (!p) return false;
    uintptr_t a = (uintptr_t)p, last = a + n - 1;
    if (last < a) return false;
    for (;;) {
        if (!tt_touch_write_byte((void *)a)) return false;
        if ((a | 4095u) >= last) return true;
        a = (a | 4095u) + 1;
    }
}
TT_COLD_FN static uintptr_t usp_raise_fault_cold(uintptr_t write, uintptr_t)
{
    tt_raise_guest_fault(write != 0);
    return 0;
}
static inline void usp_guest_read(void *dst, const void *src, size_t n)
{
    while (__builtin_expect(!tt_peek_copy(dst, src, n), 0)) TT_COLD_CALL(usp_raise_fault_cold, 0, 0);
}
static inline void usp_guest_write(void *dst, const void *src, size_t n)
{
    while (__builtin_expect(!tt_poke_copy(dst, src, n), 0)) TT_COLD_CALL(usp_raise_fault_cold, 1, 0);
}
}

/* ---- the SDK structures (layouts as in usp10.h) */
struct SCRIPT_CONTROL_ { DWORD uDefaultLanguage : 16, fContextDigits : 1, fInvertPreBoundDir : 1, fInvertPostBoundDir : 1, fLinkStringBefore : 1,
    fLinkStringAfter : 1, fNeutralOverride : 1, fNumericOverride : 1, fLegacyBidiClass : 1, fMergeNeutralItems : 1, fUseStandardBidi : 1, fReserved : 6; };
struct SCRIPT_STATE_ { WORD uBidiLevel : 5, fOverrideDirection : 1, fInhibitSymSwap : 1, fCharShape : 1, fDigitSubstitute : 1, fInhibitLigate : 1,
    fDisplayZWG : 1, fArabicNumContext : 1, fGcpClusters : 1, fReserved : 1, fEngineReserved : 2; };
struct SCRIPT_ANALYSIS_ { WORD eScript : 10, fRTL : 1, fLayoutRTL : 1, fLinkBefore : 1, fLinkAfter : 1, fLogicalOrder : 1, fNoGlyphIndex : 1; SCRIPT_STATE_ s; };
struct SCRIPT_ITEM_ { int iCharPos; SCRIPT_ANALYSIS_ a; };
struct SCRIPT_VISATTR_ { WORD uJustification : 4, fClusterStart : 1, fDiacritic : 1, fZeroWidth : 1, fReserved : 1, fShapeReserved : 8; };
struct GOFFSET_ { LONG du, dv; };
struct SCRIPT_LOGATTR_ { BYTE fSoftBreak : 1, fWhiteSpace : 1, fCharStop : 1, fWordStop : 1, fInvalid : 1, fReserved : 3; };
struct SCRIPT_PROPERTIES_ { DWORD langid : 16, fNumeric : 1, fComplex : 1, fNeedsWordBreaking : 1, fNeedsCaretInfo : 1, bCharSet : 8, fControl : 1,
    fPrivateUseArea : 1, fNeedsCharacterJustify : 1, fInvalidGlyph : 1, fInvalidLogAttr : 1, fCDM : 1, fAmbiguousCharSet : 1, fClusterSizeVaries : 1, fRejectInvalid : 1; };
struct SCRIPT_FONTPROPERTIES_ { int cBytes; WORD wgBlank, wgDefault, wgInvalid, wgKashida; int iKashidaWidth; };
struct SCRIPT_TABDEF_ { int cTabStops, iScale; int *pTabStops; int iTabOrigin; };
struct SCRIPT_DIGITSUBSTITUTE_ { DWORD NationalDigitLanguage : 16, TraditionalDigitLanguage : 16, DigitSubstitute : 8; DWORD dwReserved; };
struct OPENTYPE_FEATURE_RECORD_ { ULONG tagFeature; LONG lParameter; };
struct TEXTRANGE_PROPERTIES_ { OPENTYPE_FEATURE_RECORD_ *potfRecords; int cotfRecords; };
struct SCRIPT_CHARPROP_ { WORD fCanGlyphAlone : 1, reserved : 15; };
struct SCRIPT_GLYPHPROP_ { SCRIPT_VISATTR_ sva; WORD reserved; };
struct ABC_ { int abcA; UINT abcB; int abcC; };
static_assert(sizeof(SCRIPT_CONTROL_) == 4 && sizeof(SCRIPT_STATE_) == 2 && sizeof(SCRIPT_ANALYSIS_) == 4 && sizeof(SCRIPT_ITEM_) == 8, "usp10 layout");
static_assert(sizeof(SCRIPT_VISATTR_) == 2 && sizeof(SCRIPT_LOGATTR_) == 1 && sizeof(SCRIPT_PROPERTIES_) == 8 && sizeof(SCRIPT_DIGITSUBSTITUTE_) == 12, "usp10 layout");
static_assert(sizeof(SCRIPT_GLYPHPROP_) == 4 && sizeof(SCRIPT_CHARPROP_) == 2 && sizeof(SCRIPT_FONTPROPERTIES_) == 16, "usp10 layout");

using tt_ui::TEXTMETRICW_;
#define E_PENDING_ ((HRESULT)0x8000000A)
#define E_FAIL_ ((HRESULT)0x80004005)
#define USP_E_SCRIPT_NOT_IN_FONT ((HRESULT)0x80040200)
#define SCRIPT_JUSTIFY_NONE 0
#define SCRIPT_JUSTIFY_ARABIC_BLANK 1
#define SCRIPT_JUSTIFY_CHARACTER 2
#define SCRIPT_JUSTIFY_BLANK 4
#define SCRIPT_JUSTIFY_ARABIC_NORMAL 7
#define SCRIPT_JUSTIFY_ARABIC_KASHIDA 8
#define SSA_PASSWORD 0x1
#define SSA_TAB 0x2
#define SSA_CLIP 0x4
#define SSA_FIT 0x8
#define SSA_DZWG 0x10
#define SSA_FALLBACK 0x20
#define SSA_BREAK 0x40
#define SSA_GLYPHS 0x80
#define SSA_RTL 0x100
#define SSA_LINK 0x1000
#define SSA_LAYOUTRTL 0x20000000

namespace {
constexpr ULONG TAG(char a, char b, char c, char d) { return (ULONG)(BYTE)a | (ULONG)(BYTE)b << 8 | (ULONG)(BYTE)c << 16 | (ULONG)(BYTE)d << 24; }

/* ---- Uniscribe's script classes: the SCRIPT_ANALYSIS eScript values and their SCRIPT_PROPERTIES.
 * flags: 1 numeric, 2 complex, 4 word breaking, 8 caret info, 0x10 control, 0x20 private use,
 * 0x40 character justify, 0x80 invalid glyph, 0x100 invalid logattr, 0x200 CDM, 0x400 ambiguous
 * charset, 0x800 cluster size varies, 0x1000 reject invalid. dir: 1 fRTL, 2 fLayoutRTL. */
struct script_info { ULONG tag; BYTE langid; BYTE charset; WORD flags; BYTE dir; };
const script_info scripts[] = {
    { 0,                     0x00,   0, 0x0000, 0 },   /* 0 Undefined */
    { TAG('l','a','t','n'),  0x09,   0, 0x0400, 0 },   /* 1 Latin */
    { 0,                     0x00,   0, 0x0000, 0 },   /* 2 CR (spaces) */
    { 0,                     0x09,   0, 0x0001, 0 },   /* 3 Numeric */
    { 0,                     0x09,   0, 0x0412, 0 },   /* 4 Control */
    { 0,                     0x00,   0, 0x0000, 0 },   /* 5 Punctuation */
    { TAG('a','r','a','b'),  0x01, 178, 0x0c02, 3 },   /* 6 Arabic */
    { TAG('a','r','a','b'),  0x01, 178, 0x0403, 2 },   /* 7 Arabic_Numeric */
    { TAG('h','e','b','r'),  0x0d, 177, 0x000a, 3 },   /* 8 Hebrew */
    { TAG('s','y','r','c'),  0x5a,   1, 0x0902, 3 },   /* 9 Syriac */
    { TAG('a','r','a','b'),  0x29, 178, 0x0003, 2 },   /* 10 Persian */
    { TAG('t','h','a','a'),  0x65,   1, 0x000a, 3 },   /* 11 Thaana */
    { TAG('g','r','e','k'),  0x08, 161, 0x0000, 0 },   /* 12 Greek */
    { TAG('c','y','r','l'),  0x19, 204, 0x0000, 0 },   /* 13 Cyrillic */
    { TAG('a','r','m','n'),  0x2b,   0, 0x0400, 0 },   /* 14 Armenian */
    { TAG('g','e','o','r'),  0x37,   0, 0x0400, 0 },   /* 15 Georgian */
    { TAG('s','i','n','h'),  0x5b,   1, 0x000a, 0 },   /* 16 Sinhala */
    { TAG('t','i','b','t'),  0x51,   1, 0x014e, 0 },   /* 17 Tibetan */
    { TAG('t','i','b','t'),  0x51,   1, 0x0003, 0 },   /* 18 Tibetan_Numeric */
    { TAG('p','h','a','g'),  0x50,   1, 0x0002, 0 },   /* 19 Phags_pa */
    { TAG('t','h','a','i'),  0x1e, 222, 0x114e, 0 },   /* 20 Thai */
    { TAG('t','h','a','i'),  0x1e, 222, 0x0003, 0 },   /* 21 Thai_Numeric */
    { TAG('l','a','o',' '),  0x54,   1, 0x014e, 0 },   /* 22 Lao */
    { TAG('l','a','o',' '),  0x54,   1, 0x0003, 0 },   /* 23 Lao_Numeric */
    { TAG('d','e','v','a'),  0x39,   1, 0x010a, 0 },   /* 24 Devanagari */
    { TAG('d','e','v','a'),  0x39,   1, 0x0003, 0 },   /* 25 Devanagari_Numeric */
    { TAG('b','e','n','g'),  0x45,   1, 0x010a, 0 },   /* 26 Bengali */
    { TAG('b','e','n','g'),  0x45,   1, 0x0003, 0 },   /* 27 Bengali_Numeric */
    { TAG('b','e','n','g'),  0x45,   1, 0x0002, 0 },   /* 28 Bengali_Currency */
    { TAG('g','u','r','u'),  0x46,   1, 0x010a, 0 },   /* 29 Gurmukhi */
    { TAG('g','u','r','u'),  0x46,   1, 0x0003, 0 },   /* 30 Gurmukhi_Numeric */
    { TAG('g','u','j','r'),  0x47,   1, 0x010a, 0 },   /* 31 Gujarati */
    { TAG('g','u','j','r'),  0x47,   1, 0x0003, 0 },   /* 32 Gujarati_Numeric */
    { TAG('g','u','j','r'),  0x47,   1, 0x0002, 0 },   /* 33 Gujarati_Currency */
    { TAG('o','r','y','a'),  0x48,   1, 0x010a, 0 },   /* 34 Oriya */
    { TAG('o','r','y','a'),  0x48,   1, 0x0003, 0 },   /* 35 Oriya_Numeric */
    { TAG('t','a','m','l'),  0x49,   1, 0x010a, 0 },   /* 36 Tamil */
    { TAG('t','a','m','l'),  0x49,   1, 0x0003, 0 },   /* 37 Tamil_Numeric */
    { TAG('t','e','l','u'),  0x4a,   1, 0x010a, 0 },   /* 38 Telugu */
    { TAG('t','e','l','u'),  0x4a,   1, 0x0003, 0 },   /* 39 Telugu_Numeric */
    { TAG('k','n','d','a'),  0x4b,   1, 0x010a, 0 },   /* 40 Kannada */
    { TAG('k','n','d','a'),  0x4b,   1, 0x0003, 0 },   /* 41 Kannada_Numeric */
    { TAG('m','l','y','m'),  0x4c,   1, 0x010a, 0 },   /* 42 Malayalam */
    { TAG('m','l','y','m'),  0x4c,   1, 0x0003, 0 },   /* 43 Malayalam_Numeric */
    { 0,                     0x09,   0, 0x060a, 0 },   /* 44 Diacritical */
    { TAG('l','a','t','n'),  0x09,   0, 0x0000, 0 },   /* 45 Punctuation2 */
    { 0,                     0x09,   0, 0x0401, 0 },   /* 46 Numeric2 */
    { TAG('m','y','m','r'),  0x55,   1, 0x010e, 0 },   /* 47 Myanmar */
    { TAG('m','y','m','r'),  0x55,   1, 0x0003, 0 },   /* 48 Myanmar_Numeric */
    { TAG('t','a','l','e'),  0x00,   1, 0x000a, 0 },   /* 49 Tai_Le */
    { TAG('t','a','l','u'),  0x00,   1, 0x000a, 0 },   /* 50 New_Tai_Lue */
    { TAG('t','a','l','u'),  0x00,   1, 0x000a, 0 },   /* 51 New_Tai_Lue_Numeric */
    { TAG('k','h','m','r'),  0x53,   1, 0x010e, 0 },   /* 52 Khmer */
    { TAG('k','h','m','r'),  0x53,   1, 0x0003, 0 },   /* 53 Khmer_Numeric */
    { TAG('h','a','n','i'),  0x09,   0, 0x0400, 0 },   /* 54 CJK_Han */
    { TAG('h','a','n','i'),  0x09,   0, 0x0400, 0 },   /* 55 Ideograph */
    { TAG('b','o','p','o'),  0x09,   0, 0x0400, 0 },   /* 56 Bopomofo */
    { TAG('k','a','n','a'),  0x09,   0, 0x0400, 0 },   /* 57 Kana */
    { TAG('h','a','n','g'),  0x12,   1, 0x040a, 0 },   /* 58 Hangul */
    { TAG('y','i',' ',' '),  0x09,   1, 0x0400, 0 },   /* 59 Yi */
    { TAG('e','t','h','i'),  0x5e,   1, 0x0002, 0 },   /* 60 Ethiopic */
    { TAG('e','t','h','i'),  0x5e,   1, 0x0003, 0 },   /* 61 Ethiopic_Numeric */
    { TAG('m','o','n','g'),  0x50,   1, 0x0002, 0 },   /* 62 Mongolian */
    { TAG('m','o','n','g'),  0x50,   1, 0x0003, 0 },   /* 63 Mongolian_Numeric */
    { TAG('t','f','n','g'),  0x00,   1, 0x0002, 0 },   /* 64 Tifinagh */
    { TAG('n','k','o',' '),  0x00,   1, 0x0002, 3 },   /* 65 NKo */
    { TAG('v','a','i',' '),  0x00,   1, 0x0002, 0 },   /* 66 Vai */
    { TAG('v','a','i',' '),  0x00,   1, 0x0003, 0 },   /* 67 Vai_Numeric */
    { TAG('c','h','e','r'),  0x5c,   1, 0x0002, 0 },   /* 68 Cherokee */
    { TAG('c','a','n','s'),  0x5d,   1, 0x0002, 0 },   /* 69 Canadian */
    { TAG('o','g','a','m'),  0x00,   1, 0x0002, 0 },   /* 70 Ogham */
    { TAG('r','u','n','r'),  0x00,   1, 0x0002, 0 },   /* 71 Runic */
    { TAG('b','r','a','i'),  0x09,   1, 0x0002, 0 },   /* 72 Braille */
    { 0,                     0x09,   1, 0x040a, 0 },   /* 73 Surrogates */
    { 0,                     0x00,   1, 0x0420, 0 },   /* 74 Private */
    { TAG('d','s','r','t'),  0x00,   1, 0x0002, 0 },   /* 75 Deseret */
    { TAG('o','s','m','a'),  0x00,   1, 0x0002, 0 },   /* 76 Osmanya */
    { TAG('o','s','m','a'),  0x00,   1, 0x0003, 0 },   /* 77 Osmanya_Numeric */
    { TAG('m','a','t','h'),  0x00,   1, 0x0002, 0 },   /* 78 MathAlpha */
    { TAG('h','e','b','r'),  0x0d, 177, 0x0002, 0 },   /* 79 Hebrew_Currency */
    { TAG('l','a','t','n'),  0x2a, 163, 0x0000, 0 },   /* 80 Vietnamese_Currency */
    { TAG('t','h','a','i'),  0x1e, 222, 0x0002, 0 },   /* 81 Thai_Currency */
};
enum : int {
    SC_UNDEF = 0, SC_LATIN = 1, SC_CR = 2, SC_NUMERIC = 3, SC_CONTROL = 4, SC_PUNCT = 5, SC_ARABIC = 6, SC_ARABIC_NUM = 7, SC_HEBREW = 8,
    SC_PERSIAN = 10, SC_THAI = 20, SC_THAI_NUM = 21, SC_LAO_NUM = 23, SC_TIBETAN_NUM = 18, SC_DEVA = 24, SC_DEVA_NUM = 25, SC_BENGALI_NUM = 27,
    SC_BENGALI_CUR = 28, SC_GURMUKHI_NUM = 30, SC_GUJARATI_NUM = 32, SC_GUJARATI_CUR = 33, SC_ORIYA_NUM = 35, SC_TAMIL_NUM = 37, SC_TELUGU_NUM = 39,
    SC_KANNADA_NUM = 41, SC_MALAYALAM = 42, SC_MALAYALAM_NUM = 43, SC_DIACRITICAL = 44, SC_PUNCT2 = 45, SC_NUMERIC2 = 46, SC_MYANMAR_NUM = 48,
    SC_KHMER_NUM = 53, SC_CJK = 54, SC_IDEOGRAPH = 55, SC_BOPOMOFO = 56, SC_KANA = 57, SC_YI = 59, SC_MONGOLIAN_NUM = 63, SC_SURROGATES = 73,
    SC_MATHALPHA = 78, SC_HEBREW_CUR = 79, SC_VIET_CUR = 80, SC_THAI_CUR = 81,
    SC_COUNT = sizeof scripts / sizeof scripts[0],
};
static_assert(SC_COUNT == 82, "script table");
inline bool sc_numeric(int s) { return scripts[s].flags & 1; }
inline bool sc_complex(int s) { return scripts[s].flags & 2; }
inline bool sc_caret(int s) { return scripts[s].flags & 8; }
inline bool sc_indic(int s) { return s >= SC_DEVA && s <= SC_MALAYALAM_NUM; }
inline int sc_indic_base(int s) { while (s > SC_DEVA && (sc_numeric(s) || s == SC_BENGALI_CUR || s == SC_GUJARATI_CUR)) s--; return s; }
inline int level_of(int s) { return scripts[s].dir & 1 ? 1 : scripts[s].dir & 2 ? 2 : 0; }
inline int sc_clamp(unsigned s) { return s < (unsigned)SC_COUNT ? (int)s : SC_UNDEF; }

SCRIPT_PROPERTIES_ props_store[SC_COUNT];
const SCRIPT_PROPERTIES_ *props_ptrs[SC_COUNT];
pthread_once_t props_once = PTHREAD_ONCE_INIT;
int props_ready = 0;
void props_init()
{
    for (int i = 0; i < SC_COUNT; i++) {
        const script_info &s = scripts[i];
        SCRIPT_PROPERTIES_ &p = props_store[i];
        p = {};
        p.langid = s.langid; p.bCharSet = s.charset;
        WORD f = s.flags;
        p.fNumeric = f & 1; p.fComplex = !!(f & 2); p.fNeedsWordBreaking = !!(f & 4); p.fNeedsCaretInfo = !!(f & 8); p.fControl = !!(f & 0x10);
        p.fPrivateUseArea = !!(f & 0x20); p.fNeedsCharacterJustify = !!(f & 0x40); p.fInvalidGlyph = !!(f & 0x80); p.fInvalidLogAttr = !!(f & 0x100);
        p.fCDM = !!(f & 0x200); p.fAmbiguousCharSet = !!(f & 0x400); p.fClusterSizeVaries = !!(f & 0x800); p.fRejectInvalid = !!(f & 0x1000);
        props_ptrs[i] = &p;
    }
    __atomic_store_n(&props_ready, 1, __ATOMIC_RELEASE);
}
TT_COLD_FN static uintptr_t props_init_cold(uintptr_t, uintptr_t)
{
    pthread_once(&props_once, props_init);
    return 0;
}

/* Unicode blocks -> script class, the class of its digits and of its punctuation (0: the block's) */
struct script_range { uint32_t first, last; BYTE script, numeric, punct; };
const script_range ranges[] = {
    { 0x00000, 0x0007a,  1,  3,  5 }, { 0x00080, 0x002ff,  1, 46,  5 }, { 0x00300, 0x0036f, 44,  0,  0 }, { 0x00370, 0x003ff, 12,  0,  0 },
    { 0x00400, 0x0052f, 13,  0,  0 }, { 0x00530, 0x0058f, 14,  0,  0 }, { 0x00590, 0x005ff,  8,  0,  0 }, { 0x00600, 0x006ef,  6,  7,  0 },
    { 0x006f0, 0x006f9, 10,  0,  0 }, { 0x006fa, 0x006ff,  6,  0,  0 }, { 0x00700, 0x0074f,  9,  0,  0 }, { 0x00750, 0x0077f,  6,  0,  0 },
    { 0x00780, 0x007bf, 11,  0,  0 }, { 0x007c0, 0x007ff, 65,  0,  0 }, { 0x00900, 0x0097f, 24, 25,  0 }, { 0x00980, 0x009ff, 26, 27,  0 },
    { 0x00a00, 0x00a7f, 29, 30,  0 }, { 0x00a80, 0x00aff, 31, 32,  0 }, { 0x00b00, 0x00b7f, 34, 35,  0 }, { 0x00b80, 0x00bff, 36, 37,  0 },
    { 0x00c00, 0x00c7f, 38, 39,  0 }, { 0x00c80, 0x00cff, 40, 41,  0 }, { 0x00d00, 0x00d7f, 42, 43,  0 }, { 0x00d80, 0x00dff, 16,  0,  0 },
    { 0x00e00, 0x00e7f, 20, 21,  0 }, { 0x00e80, 0x00eff, 22, 23,  0 }, { 0x00f00, 0x00fff, 17,  0,  0 }, { 0x01000, 0x0109f, 47, 48,  0 },
    { 0x010a0, 0x010ff, 15,  0,  0 }, { 0x01100, 0x011ff, 58,  0,  0 }, { 0x01200, 0x0139f, 60,  0,  0 }, { 0x013a0, 0x013ff, 68,  0,  0 },
    { 0x01400, 0x0167f, 69,  0,  0 }, { 0x01680, 0x0169f, 70,  0,  0 }, { 0x016a0, 0x016f0, 71,  0,  0 }, { 0x01780, 0x017ff, 52, 53,  0 },
    { 0x01800, 0x018af, 62, 63,  0 }, { 0x018b0, 0x018ff, 69,  0,  0 }, { 0x01950, 0x0197f, 49,  0,  0 }, { 0x01980, 0x019df, 50, 51,  0 },
    { 0x019e0, 0x019ff, 52, 53,  0 }, { 0x01cd0, 0x01cff, 24, 25,  0 }, { 0x01d00, 0x01dbf,  1,  0,  0 }, { 0x01dc0, 0x01dff, 44,  0,  0 },
    { 0x01e00, 0x01eff,  1,  0,  0 }, { 0x01f00, 0x01fff, 12,  0,  0 }, { 0x02000, 0x0206f,  1,  0,  0 }, { 0x02070, 0x02070, 46,  0,  0 },
    { 0x02071, 0x02073,  1,  0,  0 }, { 0x02074, 0x02079, 46,  0,  0 }, { 0x0207a, 0x0207f,  1,  0,  0 }, { 0x02080, 0x02089, 46,  0,  0 },
    { 0x0208a, 0x020cf,  1,  0,  0 }, { 0x02100, 0x027ff,  1,  0,  0 }, { 0x02800, 0x028ff, 72,  0,  0 }, { 0x02900, 0x02bff,  1,  0,  0 },
    { 0x02c60, 0x02c7f,  1,  0,  0 }, { 0x02d00, 0x02d2f, 15,  0,  0 }, { 0x02d30, 0x02d7f, 64,  0,  0 }, { 0x02d80, 0x02ddf, 60,  0,  0 },
    { 0x02de0, 0x02dff, 13,  0,  0 }, { 0x02e80, 0x02fdf, 54,  0,  0 }, { 0x02ff0, 0x02fff, 55,  0,  0 }, { 0x03000, 0x03004, 55,  0,  0 },
    { 0x03005, 0x03005, 54,  0,  0 }, { 0x03006, 0x03006, 55,  0,  0 }, { 0x03007, 0x03007, 54,  0,  0 }, { 0x03008, 0x03020, 55,  0,  0 },
    { 0x03021, 0x03029, 54,  0,  0 }, { 0x0302a, 0x03030, 55,  0,  0 }, { 0x03031, 0x03035, 57,  0,  0 }, { 0x03036, 0x03037, 55,  0,  0 },
    { 0x03038, 0x0303b, 54,  0,  0 }, { 0x0303c, 0x0303f, 55,  0,  0 }, { 0x03040, 0x030ff, 57,  0,  0 }, { 0x03100, 0x0312f, 56,  0,  0 },
    { 0x03130, 0x0318f, 58,  0,  0 }, { 0x03190, 0x0319f, 55,  0,  0 }, { 0x031a0, 0x031bf, 56,  0,  0 }, { 0x031c0, 0x031ef, 55,  0,  0 },
    { 0x031f0, 0x031ff, 57,  0,  0 }, { 0x03200, 0x0321f, 58,  0,  0 }, { 0x03220, 0x0325f, 55,  0,  0 }, { 0x03260, 0x0327f, 58,  0,  0 },
    { 0x03280, 0x032ef, 55,  0,  0 }, { 0x03300, 0x03357, 57,  0,  0 }, { 0x03358, 0x033ff, 55,  0,  0 }, { 0x03400, 0x04dbf, 54,  0,  0 },
    { 0x04e00, 0x09fff, 54,  0,  0 }, { 0x0a000, 0x0a4cf, 59,  0,  0 }, { 0x0a500, 0x0a63f, 66, 67,  0 }, { 0x0a640, 0x0a69f, 13,  0,  0 },
    { 0x0a700, 0x0a7ff,  1,  0,  0 }, { 0x0a840, 0x0a87f, 19,  0,  0 }, { 0x0a8e0, 0x0a8ff, 24, 25,  0 }, { 0x0a960, 0x0a97f, 58,  0,  0 },
    { 0x0aa60, 0x0aa7f, 47, 48,  0 }, { 0x0ac00, 0x0d7a3, 58,  0,  0 }, { 0x0d7b0, 0x0d7ff, 58,  0,  0 }, { 0x0d800, 0x0dbfe, 73,  0,  0 },
    { 0x0dbff, 0x0dc00, 74,  0,  0 }, { 0x0dc01, 0x0dfff, 73,  0,  0 }, { 0x0e000, 0x0f8ff, 74,  0,  0 }, { 0x0f900, 0x0faff, 54,  0,  0 },
    { 0x0fb00, 0x0fb06,  1,  0,  0 }, { 0x0fb13, 0x0fb17, 14,  0,  0 }, { 0x0fb1d, 0x0fb4f,  8,  0,  0 }, { 0x0fb50, 0x0fdff,  6,  0,  0 },
    { 0x0fe10, 0x0fe6f, 55,  0,  0 }, { 0x0fe70, 0x0feff,  6,  0,  0 }, { 0x0ff00, 0x0ff64, 55, 46,  0 }, { 0x0ff65, 0x0ff9f, 57,  0,  0 },
    { 0x0ffa0, 0x0ffdf, 58,  0,  0 }, { 0x0ffe0, 0x0ffef, 55,  0,  0 }, { 0x10400, 0x1044f, 75,  0,  0 }, { 0x10480, 0x104af, 76, 77,  0 },
    { 0x1d400, 0x1d7ff, 78,  0,  0 },
};
const script_range *find_range(uint32_t c)
{
    size_t lo = 0, hi = sizeof ranges / sizeof ranges[0];
    while (lo < hi) {
        size_t mid = (lo + hi) / 2;
        if (c < ranges[mid].first) hi = mid;
        else if (c > ranges[mid].last) lo = mid + 1;
        else return &ranges[mid];
    }
    return nullptr;
}
inline bool in_set(const char16_t *set, WCHAR c) { for (; *set; set++) if (*set == c) return true; return false; }
inline bool is_high(WCHAR c) { return c >= 0xD800 && c < 0xDC00; }
inline bool is_low(WCHAR c) { return c >= 0xDC00 && c < 0xE000; }
inline uint32_t pair_at(const WCHAR *s, int i, int n) { return i + 1 < n && is_high(s[i]) && is_low(s[i + 1]) ? 0x10000 + ((s[i] - 0xD800) << 10) + (s[i + 1] - 0xDC00) : 0; }
/* GetStringTypeW's classes as Uniscribe uses them: control (Cc and format characters), digit, punctuation */
inline bool is_cntrl(uint32_t c) { int t = u_charType((UChar32)c); return t == U_CONTROL_CHAR || t == U_FORMAT_CHAR; }
/* C1_DIGIT: decimal digits and the other digits 0-9 (superscripts, circled) */
inline bool is_digit(uint32_t c)
{
    int t = u_charType((UChar32)c);
    if (t == U_DECIMAL_DIGIT_NUMBER) return true;
    if (t != U_OTHER_NUMBER) return false;
    double v = u_getNumericValue((UChar32)c);
    return v >= 0 && v <= 9 && v == (int)v;
}
inline bool is_punct(uint32_t c)
{
    int t = u_charType((UChar32)c);
    return (t >= U_DASH_PUNCTUATION && t <= U_OTHER_PUNCTUATION) || (t >= U_MATH_SYMBOL && t <= U_OTHER_SYMBOL) || t == U_INITIAL_PUNCTUATION || t == U_FINAL_PUNCTUATION;
}

int char_script(const WCHAR *s, int i, int n, int *used)
{
    *used = 1;
    WCHAR c = s[i];
    if (c == 0x0C || c == 0x20 || c == 0x202F) return SC_CR;
    if (c < 0x100 && strchr("#$&',;<>?@\\^_`{|}~", (char)c) && c) return SC_PUNCT2;
    if (c == 0xA0) return SC_PUNCT2;
    if (c == 0x2212 || c == 0x2044) return SC_PUNCT;
    switch (c) {
    case 0x09F2: case 0x09F3: return SC_BENGALI_CUR;
    case 0x0AF1: return 33;
    case 0x0E3F: return SC_THAI_CUR;
    case 0x20AA: case 0xFB29: return SC_HEBREW_CUR;
    case 0x20AB: return SC_VIET_CUR;
    }
    uint32_t ch = pair_at(s, i, n);
    if (ch) *used = 2; else ch = c;
    if (!is_high(c) && !is_low(c) && u_charType((UChar32)ch) == U_UNASSIGNED) return SC_UNDEF;
    if (is_cntrl(ch)) return SC_CONTROL;
    const script_range *r = find_range(ch);
    if (!r) return *used == 2 ? SC_SURROGATES : SC_UNDEF;
    if (r->numeric && (is_digit(ch) || u_charDirection((UChar32)ch) == U_ARABIC_NUMBER)) return r->numeric;
    if (r->punct && is_punct(ch)) return r->punct;
    return r->script;
}

enum { STRENGTH_NEUTRAL = 0, STRENGTH_WEAK = 1, STRENGTH_STRONG = 2 };
int strength_of(WCHAR c)
{
    switch (u_charDirection(c)) {
    case U_LEFT_TO_RIGHT: case U_RIGHT_TO_LEFT: case U_RIGHT_TO_LEFT_ARABIC:
    case U_LEFT_TO_RIGHT_EMBEDDING: case U_LEFT_TO_RIGHT_OVERRIDE: case U_RIGHT_TO_LEFT_EMBEDDING: case U_RIGHT_TO_LEFT_OVERRIDE:
        return STRENGTH_STRONG;
    case U_EUROPEAN_NUMBER: case U_EUROPEAN_NUMBER_SEPARATOR: case U_EUROPEAN_NUMBER_TERMINATOR: case U_ARABIC_NUMBER:
    case U_COMMON_NUMBER_SEPARATOR: case U_BOUNDARY_NEUTRAL: case U_POP_DIRECTIONAL_FORMAT:
        return STRENGTH_WEAK;
    default:
        return STRENGTH_NEUTRAL;
    }
}

template <typename T> static inline bool usp_vec_resize(std::vector<T> &v, size_t n)
{
    if (!tt::try_vec_grow(v, n)) return false;
    v.resize(n);
    return true;
}
template <typename T> static inline bool usp_vec_fill(std::vector<T> &v, size_t n, const T &val)
{
    if (!tt::try_vec_grow(v, n)) return false;
    v.assign(n, val);
    return true;
}

/* UAX #9 levels (ICU) at the caller's base level, and which characters an override forces */
bool bidi_levels(const WCHAR *s, int n, const SCRIPT_STATE_ *st, bool override, std::vector<BYTE> &levels, std::vector<BYTE> &overrides)
{
    if (!usp_vec_fill(levels, (size_t)n, (BYTE)0) || !usp_vec_fill(overrides, (size_t)n, (BYTE)0)) return false;
    UBiDiLevel base = (UBiDiLevel)std::min<int>(st->uBidiLevel, UBIDI_MAX_EXPLICIT_LEVEL);
    UErrorCode err = U_ZERO_ERROR;
    UBiDi *b = ubidi_openSized(n, 0, &err);
    if (U_FAILURE(err) || !b) return false;
    std::vector<UBiDiLevel> emb;
    if (override && !usp_vec_fill(emb, (size_t)n, (UBiDiLevel)(base | UBIDI_LEVEL_OVERRIDE))) { ubidi_close(b); return false; }
    ubidi_setPara(b, (const UChar *)s, n, base, override ? emb.data() : nullptr, &err);
    const UBiDiLevel *lv = U_SUCCESS(err) ? ubidi_getLevels(b, &err) : nullptr;
    if (!lv || U_FAILURE(err)) { ubidi_close(b); return false; }
    for (int i = 0; i < n; i++) levels[i] = lv[i];
    /* ICU takes text without strong RTL characters or neutrals as all LTR; UAX #9 rule I1 still
     * raises Arabic numbers there by two levels */
    if (!override && ubidi_getDirection(b) == UBIDI_LTR)
        for (int i = 0; i < n; i++) if (u_charDirection(s[i]) == U_ARABIC_NUMBER) levels[i] = (BYTE)(levels[i] + 2);
    ubidi_close(b);
    /* explicit LRO/RLO ... PDF ranges, or the whole text */
    std::vector<uint8_t> stack;
    for (int i = 0; i < n; i++) {
        WCHAR c = s[i];
        if (c == 0x202A || c == 0x202B) { if (!tt::try_vec_grow(stack, stack.size() + 1)) return false; stack.push_back(0); }
        else if (c == 0x202D || c == 0x202E) { if (!tt::try_vec_grow(stack, stack.size() + 1)) return false; stack.push_back(1); }
        else if (c == 0x202C && !stack.empty()) stack.pop_back();
        overrides[i] = override || (!stack.empty() && stack.back() != 0);
    }
    return true;
}

WCHAR native_zero(int lang);
static WINAPI __attribute__((noinline)) HRESULT itemize(const WCHAR *s, int n, int max, const SCRIPT_CONTROL_ *ctl, const SCRIPT_STATE_ *st, SCRIPT_ITEM_ *items, ULONG *tags, int *count)
{
    if (!s || n <= 0 || !items || max < 2) return E_INVALIDARG;
    size_t sbytes = 0;
    if (!tt::checked_mul((size_t)n, sizeof(WCHAR), &sbytes) || !tt_mem_readable(s, sbytes)) return E_INVALIDARG;
    if ((ctl && !tt_mem_readable(ctl, sizeof(*ctl))) || (st && !tt_mem_readable(st, sizeof(*st)))) return E_INVALIDARG;
    if (count && !tt_mem_writable(count, sizeof(*count))) return E_INVALIDARG;
    if (!tt_mem_writable(items, 2 * sizeof(*items))) return E_INVALIDARG;
    if (tags && !tt_mem_writable(tags, sizeof(*tags))) return E_INVALIDARG;
    SCRIPT_CONTROL_ ctl_snap = {};
    SCRIPT_STATE_ st_snap = {};
    if (ctl) { tt_read_once(ctl_snap, ctl); ctl = &ctl_snap; }
    if (st) { tt_read_once(st_snap, st); st = &st_snap; }
    const WCHAR ZWSP = 0x200B, ZWNJ = 0x200C, ZWJ = 0x200D, SPACE = 0x20;
    auto joiner = [&](WCHAR c) { return c == ZWJ || c == ZWNJ || c == ZWSP; };
    std::vector<BYTE> sc;
    if (!usp_vec_resize(sc, (size_t)n)) return E_OUTOFMEMORY;
    int last_indic = SC_UNDEF;
    bool force = false;
    for (int i = 0, used = 0; i < n; i++) {
        if (used > 0) { sc[i] = sc[i - 1]; used--; }
        else { int u; sc[i] = (BYTE)char_script(s, i, n, &u); used = u - 1; }
        if ((s[i] == 0x964 || s[i] == 0x965) && last_indic != SC_UNDEF) sc[i] = (BYTE)last_indic;
        else if (sc_indic(sc[i])) last_indic = sc_indic_base(sc[i]);
        if ((s[i] >= 0x180B && s[i] <= 0x180E) || (s[i] >= 0x200B && s[i] <= 0x200F) ||
            (s[i] >= 0x202A && s[i] <= 0x202E) || (s[i] >= 0x2066 && s[i] <= 0x2069)) force = true;
        /* combining marks join the preceding text */
        if (sc[i] == SC_DIACRITICAL && i > 0) {
            if (tags) sc[i] = sc[i - 1];
            else {
                int first = sc[i - 1], j;
                bool asian = false;
                for (j = i - 1; j >= 0 && sc[j] == first && s[j] != SPACE; j--) {
                    int orig = sc[j];
                    if (orig == SC_IDEOGRAPH || orig == SC_KANA || orig == SC_YI || orig == SC_CJK || orig == SC_BOPOMOFO) { asian = true; break; }
                    if (orig != SC_MATHALPHA && sc_complex(orig)) break;
                    sc[j] = sc[i];
                    if (orig == SC_PUNCT2) break;
                }
                if (j >= 0 && (sc_complex(sc[j]) || asian)) sc[i] = sc[j];
            }
        }
    }
    /* digit substitution: European digits take the numeric class of the substitution language
     * (with fContextDigits only after text of that language) */
    if (st && ctl && st->fDigitSubstitute && native_zero(ctl->uDefaultLanguage)) {
        int num = -1;
        for (int k = 0; k < SC_COUNT; k++) if (sc_numeric(k) && scripts[k].langid == ctl->uDefaultLanguage && scripts[k].tag) { num = k; break; }
        int context = -1;
        for (int i = 0; i < n && num >= 0; i++) {
            if (sc[i] == SC_NUMERIC && s[i] >= '0' && s[i] <= '9') {
                if (!ctl->fContextDigits || (context >= 0 && scripts[context].langid == ctl->uDefaultLanguage)) sc[i] = (BYTE)num;
            } else if (strength_of(s[i]) == STRENGTH_STRONG) context = sc[i];
        }
    }
    /* digits that may be substituted take part in the bidi levels (Windows lays them out at level 2) */
    if (st && st->fDigitSubstitute)
        for (int i = 0; i < n && !force; i++) force = sc_numeric(sc[i]);
    /* joiners belong to the text after them (next: the first later character that is neither a
     * joiner nor a space; one backward pass, so runs of joiners stay linear) */
    {
        std::vector<int> next;
        if (!usp_vec_fill(next, (size_t)n, -1)) return E_OUTOFMEMORY;
        for (int i = n - 2; i >= 0; i--) next[i] = !joiner(s[i + 1]) && s[i + 1] != SPACE ? i + 1 : next[i + 1];
        for (int i = 1; i < n; i++) {
            if (!joiner(s[i])) continue;
            if (i + 1 == n) sc[i] = sc[i - 1];
            else if (next[i] >= 0) sc[i] = sc[next[i]];
        }
    }

    std::vector<BYTE> levels, overrides, layout, strength;
    bool have_levels = false;
    int base = 0, base_layout = 0;
    if (ctl && st) {
        if (st->fOverrideDirection) {
            if (!force) {
                SCRIPT_STATE_ plain = *st; plain.fOverrideDirection = 0;
                std::vector<BYTE> ov;
                if (!bidi_levels(s, n, &plain, false, layout, ov)) return E_OUTOFMEMORY;
                if (layout[0] & 1) force = true;
                else for (int i = 0; i < n; i++) if (layout[i] != layout[0]) { force = true; break; }
            }
            if (!bidi_levels(s, n, st, true, levels, overrides)) return E_OUTOFMEMORY;
            if (layout.empty()) { std::vector<BYTE> ov; SCRIPT_STATE_ plain = *st; plain.fOverrideDirection = 0; if (!bidi_levels(s, n, &plain, false, layout, ov)) return E_OUTOFMEMORY; }
        } else {
            if (!bidi_levels(s, n, st, false, levels, overrides)) return E_OUTOFMEMORY;
            if (!tt::try_vec_grow(layout, levels.size())) return E_OUTOFMEMORY;
            layout = levels;
        }
        base = levels[0]; base_layout = layout[0];
        int i = 0;
        while (i < n && levels[i] == levels[0]) i++;
        if (i >= n && !(base & 1) && !(st->uBidiLevel & 1) && !force) {
            /* one even level: no bidi information in the items (the override flag stays) */
        } else {
            have_levels = true;
            if (!usp_vec_resize(strength, (size_t)n)) return E_OUTOFMEMORY;
            for (int k = 0; k < n; k++) strength[k] = (BYTE)strength_of(s[k]);
            /* leading combining marks (only those: the loop used to test sc[0] and took the whole text) */
            if (sc[0] == SC_DIACRITICAL)
                for (int k = 0; k < n && sc[k] == SC_DIACRITICAL; k++) { levels[k] = (levels[k] & 1) ? levels[k] + 1 : levels[k]; strength[k] = STRENGTH_STRONG; }
            /* number separators between digits become part of the number */
            for (int k = 1; k < n; k++) {
                if (!sc_numeric(sc[k - 1]) || !in_set(u"#$%+,-./:\u2212\u2044\u00a0", s[k])) continue;
                if (k + 1 < n && sc_numeric(sc[k + 1])) { sc[k] = sc[k + 1]; levels[k] = levels[k - 1]; strength[k] = strength[k - 1]; k++; }
                else if (in_set(u"#$%+-/\u2212\u2044", s[k])) {
                    for (int j = k + 1; j < n; j++) {
                        if (sc_numeric(sc[j])) { for (; k < j; k++) { sc[k] = sc[j]; levels[k] = levels[k - 1]; strength[k] = strength[k - 1]; } }
                        else if (s[k] != s[j]) break;
                    }
                    /* UAX #9 W5: a terminator right after a number ("12.5%") is part of it */
                    if (!sc_numeric(sc[k]) && u_charDirection(s[k]) == U_EUROPEAN_NUMBER_TERMINATOR) { sc[k] = sc[k - 1]; levels[k] = levels[k - 1]; strength[k] = strength[k - 1]; }
                }
            }
            {
                /* the levels as they are before this pass (it only raises numbers at k as it goes):
                 * run_end[i] is the first index after i with another level, next[i] the first later
                 * character that is neither a joiner nor a space */
                std::vector<int> run_end, next;
                if (!usp_vec_fill(run_end, (size_t)n + 1, n) || !usp_vec_fill(next, (size_t)n, -1)) return E_OUTOFMEMORY;
                for (int i = n - 2; i >= 0; i--) {
                    run_end[i] = levels[i + 1] == levels[i] ? run_end[i + 1] : i + 1;
                    next[i] = !joiner(s[i + 1]) && s[i + 1] != SPACE ? i + 1 : next[i + 1];
                }
                for (int k = 0; k < n; k++) {
                    /* numbers at level 0 (or right after an odd base) are laid out at level 2 */
                    if (!overrides[k] && (levels[k] == 0 || ((st->uBidiLevel & 1) && levels[k] == st->uBidiLevel + 1)) && sc_numeric(sc[k])) levels[k] = 2;
                    if (k > 0 && joiner(s[k])) {
                        /* the strength of the next real character inside the same level run */
                        if (k + 1 == n && levels[k - 1] == levels[k]) strength[k] = strength[k - 1];
                        else if (k + 1 < n && levels[k + 1] == levels[k] && next[k] >= 0 && next[k] < run_end[k + 1]) strength[k] = strength[next[k]];
                    }
                }
            }
            if (ctl->fMergeNeutralItems) {
                /* a neutral (or weak) character takes the script of the nearest strong one (for a
                 * neutral one also weak) in its level run, before it (index 1 on) and then after it.
                 * Before: the strengths already merged; after: the original ones. Linear passes. */
                std::vector<int> next_strong, next_any;
                if (!usp_vec_fill(next_strong, (size_t)n, -1) || !usp_vec_fill(next_any, (size_t)n, -1)) return E_OUTOFMEMORY;
                for (int i = n - 2; i >= 0; i--) {
                    if (levels[i + 1] != levels[i]) continue;
                    next_strong[i] = strength[i + 1] == STRENGTH_STRONG ? i + 1 : next_strong[i + 1];
                    next_any[i] = strength[i + 1] != STRENGTH_NEUTRAL ? i + 1 : next_any[i + 1];
                }
                int last_strong = -1, last_any = -1;   /* in the current level run, index >= 1 */
                for (int k = 0; k < n; k++) {
                    if (k > 0 && levels[k] != levels[k - 1]) last_strong = last_any = -1;
                    if (strength[k] == STRENGTH_NEUTRAL || strength[k] == STRENGTH_WEAK) {
                        int j = strength[k] == STRENGTH_NEUTRAL ? last_any : last_strong;
                        if (j >= 0) { sc[k] = sc[j]; strength[k] = strength[j]; }
                        if (strength[k] == STRENGTH_NEUTRAL || strength[k] == STRENGTH_WEAK) {
                            j = strength[k] == STRENGTH_NEUTRAL ? next_any[k] : next_strong[k];
                            if (j >= 0) { sc[k] = sc[j]; strength[k] = strength[j]; }
                        }
                    }
                    if (k >= 1 && strength[k] == STRENGTH_STRONG) last_strong = k;
                    if (k >= 1 && strength[k] != STRENGTH_NEUTRAL) last_any = k;
                }
            }
        }
    }

    if (!have_levels && ctl && ctl->fMergeNeutralItems) {
        /* one level: neutral and weak characters ("d-e") join the strong text before them, else
         * after them; numbers keep their script, control characters stay items and end the run */
        auto strong = [&](int k) { return strength_of(s[k]) == STRENGTH_STRONG; };
        auto merges = [&](int k) { return sc[k] != SC_CONTROL && !sc_numeric(sc[k]) && !strong(k); };
        for (int k = n - 1, next = -1; k >= 0; k--) {
            if (sc[k] == SC_CONTROL) next = -1;
            else if (strong(k)) next = k;
            else if (merges(k) && next >= 0) sc[k] = sc[next];
        }
        for (int k = 0, prev = -1; k < n; k++) {
            if (sc[k] == SC_CONTROL) prev = -1;
            else if (strong(k)) prev = k;
            else if (merges(k) && prev >= 0) sc[k] = sc[prev];
        }
    }
    int idx = 0, cnt = 0, str = 0, layout_rtl = 0;
    std::vector<int> space_end;
    if (have_levels && !usp_vec_fill(space_end, (size_t)n, -1)) return E_OUTOFMEMORY;
    std::vector<SCRIPT_ITEM_> out_items(1);
    std::vector<ULONG> out_tags(tags ? 1u : 0u);
    /* leading spaces take the script of what follows */
    while ((!have_levels || (cnt + 1 < n && levels[cnt + 1] == levels[0])) && cnt < n && s[cnt] == SPACE) cnt++;
    if (cnt == n) cnt = 0;
    int new_script = sc[cnt];
    auto set_item = [&](int at, int script) {
        SCRIPT_ITEM_ &it = out_items[(size_t)idx];
        it.iCharPos = at;
        memset(&it.a, 0, sizeof it.a);
        it.a.eScript = (WORD)script;
        it.a.fRTL = scripts[script].dir & 1;
        it.a.fLayoutRTL = (scripts[script].dir >> 1) & 1;
        it.a.s.uBidiLevel = (WORD)level_of(script);
        if (st) {   /* the caller's shaping options travel with every item */
            it.a.s.fInhibitSymSwap = st->fInhibitSymSwap; it.a.s.fCharShape = st->fCharShape; it.a.s.fDigitSubstitute = st->fDigitSubstitute;
            it.a.s.fInhibitLigate = st->fInhibitLigate; it.a.s.fDisplayZWG = st->fDisplayZWG; it.a.s.fArabicNumContext = st->fArabicNumContext;
            it.a.s.fGcpClusters = st->fGcpClusters;
        }
        if (tags) out_tags[(size_t)idx] = scripts[script].tag;
    };
    auto no_levels = [&](SCRIPT_ITEM_ &it) {
        if (!it.a.s.uBidiLevel || (!overrides.empty() && overrides[it.iCharPos])) {
            if (it.a.s.uBidiLevel != base) it.a.s.fOverrideDirection = 1;
            it.a.s.uBidiLevel = (WORD)base;
            it.a.fRTL = base & 1;
            it.a.fLayoutRTL = sc_numeric(it.a.eScript) ? (layout_rtl & 1) : it.a.fRTL;
        }
    };
    set_item(0, sc[cnt]);
    if (have_levels) str = strength[cnt] == STRENGTH_STRONG ? (int)STRENGTH_STRONG : (int)strength[0];
    cnt = 0;
    if (have_levels) {
        layout_rtl = strength[0] == STRENGTH_STRONG ? (layout[0] & 1) : (st->uBidiLevel || (layout[0] & 1));
        out_items[0].a.s.fOverrideDirection = overrides[0] != 0;
        out_items[0].a.fRTL = levels[0] & 1;
        out_items[0].a.fLayoutRTL = sc_numeric(out_items[0].a.eScript) ? layout_rtl : out_items[0].a.fRTL;
        out_items[0].a.s.uBidiLevel = levels[0];
    } else {
        layout_rtl = base_layout & 1;
        no_levels(out_items[0]);
    }
    for (cnt = 1; cnt < n; cnt++) {
        if (s[cnt] != SPACE) new_script = sc[cnt];
        else if (have_levels) {
            if (space_end[cnt] < 0)   /* the end of this run of spaces at one level, once per run */
                for (int e = cnt + 1, k = cnt; ; k = e, e++) {
                    if (!(e < n - 1 && s[e] == SPACE && levels[cnt] == levels[e])) { for (int q = cnt; q <= k; q++) space_end[q] = e; break; }
                }
            int at = space_end[cnt];
            new_script = at < n && levels[cnt] == levels[at] ? sc[at] : sc[cnt];
        }
        SCRIPT_ITEM_ &cur = out_items[(size_t)idx];
        bool split = false;
        if (have_levels && strength[cnt] == STRENGTH_STRONG && str != STRENGTH_STRONG && new_script == cur.a.eScript) str = STRENGTH_STRONG;
        if (have_levels && strength[cnt] == STRENGTH_NEUTRAL && str == STRENGTH_STRONG && s[cnt] != SPACE && new_script == cur.a.eScript) str = STRENGTH_NEUTRAL;
        if (have_levels && levels[cnt] != cur.a.s.uBidiLevel) split = true;
        else if (have_levels && s[cnt] != SPACE && str != strength[cnt]) split = true;
        else if ((s[cnt] != SPACE && new_script != cur.a.eScript) || new_script == SC_CONTROL) split = true;
        if (!split && have_levels && str == STRENGTH_STRONG) {
            layout_rtl = layout[cnt] & 1;
            if (sc_numeric(cur.a.eScript)) cur.a.fLayoutRTL = layout_rtl;
        }
        if (!split) continue;
        if (++idx + 1 > max) return E_OUTOFMEMORY;
        if (!usp_vec_resize(out_items, (size_t)idx + 1) || (tags && !usp_vec_resize(out_tags, (size_t)idx + 1))) return E_OUTOFMEMORY;
        if (have_levels) str = strength[cnt];
        set_item(cnt, new_script);
        SCRIPT_ITEM_ &it = out_items[(size_t)idx];
        if (have_levels) {
            it.a.s.fOverrideDirection = overrides[cnt] != 0;
            layout_rtl = layout[cnt] == 0 ? 0 : (layout_rtl || (layout[cnt] & 1) || (!overrides[cnt] && u_charDirection(s[cnt]) == U_ARABIC_NUMBER));
            it.a.fRTL = levels[cnt] & 1;
            it.a.fLayoutRTL = sc_numeric(it.a.eScript) ? layout_rtl : it.a.fRTL;
            it.a.s.uBidiLevel = levels[cnt];
        } else no_levels(it);
    }
    if (++idx + 1 > max) return E_OUTOFMEMORY;
    if (!usp_vec_resize(out_items, (size_t)idx + 1)) return E_OUTOFMEMORY;
    out_items[(size_t)idx].iCharPos = n;
    memset(&out_items[(size_t)idx].a, 0, sizeof out_items[(size_t)idx].a);
    if (!tt_mem_writable(items, out_items.size() * sizeof(*items))) return E_INVALIDARG;
    if (tags && !tt_mem_writable(tags, (size_t)idx * sizeof(*tags))) return E_INVALIDARG;
    memcpy(items, out_items.data(), out_items.size() * sizeof(*items));
    if (tags) memcpy(tags, out_tags.data(), (size_t)idx * sizeof(*tags));
    if (count) *count = idx;
    return S_OK;
}
}

static WINAPI TT_NOSP HRESULT tt_ScriptItemizeOpenType(const WCHAR *s, int n, int max, const SCRIPT_CONTROL_ *ctl, const SCRIPT_STATE_ *st,
                                                       SCRIPT_ITEM_ *items, ULONG *tags, int *count)
{
    if (!tags) return E_INVALIDARG;
    HRESULT hr = itemize(s, n, max, ctl, st, items, tags, count);
    if (hr == E_OUTOFMEMORY && count && usp_peek_writable(count, sizeof *count)) *count = 0;   /* Windows: the count is only reset on a full buffer */
    return hr;
}
static WINAPI TT_NOSP HRESULT tt_ScriptItemize(const WCHAR *s, int n, int max, const SCRIPT_CONTROL_ *ctl, const SCRIPT_STATE_ *st, SCRIPT_ITEM_ *items, int *count)
{
    HRESULT hr = itemize(s, n, max, ctl, st, items, nullptr, count);
    if (hr < 0 && count && usp_peek_writable(count, sizeof *count)) *count = 0;   /* Windows resets the count on every failure */
    return hr;
}

/* UAX #9 rule L2: reverse every run at or above each level, from the highest to the lowest odd one */
static WINAPI __attribute__((noinline)) HRESULT script_layout_ms(int runs, const BYTE *levels, int *v2l, int *l2v)
{
    if (!tt_mem_readable(levels, (size_t)runs)) return E_INVALIDARG;
    size_t obytes = 0;
    if (!tt::checked_mul((size_t)runs, sizeof(int), &obytes)) return E_INVALIDARG;
    if (v2l && !tt_mem_writable(v2l, obytes)) return E_INVALIDARG;
    if (l2v && !tt_mem_writable(l2v, obytes)) return E_INVALIDARG;
    std::vector<int> order;
    if (!usp_vec_resize(order, (size_t)runs)) return E_OUTOFMEMORY;
    int top = 0, low = 255;
    for (int i = 0; i < runs; i++) { order[i] = i; top = std::max<int>(top, levels[i]); low = std::min<int>(low, levels[i]); }
    if (!(low & 1)) low++;
    for (int lv = top; lv >= low; lv--)
        for (int i = 0; i < runs; ) {
            if (levels[order[i]] < lv) { i++; continue; }
            int j = i;
            while (j < runs && levels[order[j]] >= lv) j++;
            std::reverse(order.begin() + i, order.begin() + j);
            i = j;
        }
    /* levels index logical positions; the reversal above works on visual slots */
    for (int i = 0; i < runs; i++) {
        if (v2l) v2l[i] = order[i];
        if (l2v) l2v[order[i]] = i;
    }
    tt_set_last_error(0);
    return S_OK;
}
static WINAPI TT_NOSP HRESULT tt_ScriptLayout(int runs, const BYTE *levels, int *v2l, int *l2v)
{
    if (!levels || (!v2l && !l2v) || runs == 0) return E_INVALIDARG;
    if (runs < 0) { tt_set_last_error(0); return S_OK; }
    return script_layout_ms(runs, levels, v2l, l2v);
}

namespace {
bool usp_buf_r(const void *p, int n, size_t elem);
bool usp_buf_w(void *p, int n, size_t elem);
}

static WINAPI TT_NOSP HRESULT tt_ScriptGetProperties(const SCRIPT_PROPERTIES_ ***props, int *num)
{
    if (!props && !num) return E_INVALIDARG;
    if ((props && !usp_peek_writable(props, sizeof(*props))) || (num && !usp_peek_writable(num, sizeof(*num))))
        return E_INVALIDARG;
    if (__builtin_expect(!__atomic_load_n(&props_ready, __ATOMIC_ACQUIRE), 0))
        TT_COLD_CALL(props_init_cold, 0, 0);
    if (num) *num = SC_COUNT;
    if (props) *props = props_ptrs;
    return S_OK;
}

static WINAPI __attribute__((noinline)) HRESULT script_is_complex_slow(const WCHAR *s, int i, int n, DWORD flags)
{
    for (; i < n; i++) {
        WCHAR c = s[i];
        if ((flags & 2 /* SIC_ASCIIDIGIT */) && c >= '0' && c <= '9') return S_OK;
        if (flags & 4 /* SIC_NEUTRAL */) {
            UCharDirection dir = u_charDirection(c);
            if (dir == U_WHITE_SPACE_NEUTRAL || dir == U_OTHER_NEUTRAL || dir == U_COMMON_NUMBER_SEPARATOR ||
                dir == U_EUROPEAN_NUMBER_SEPARATOR || dir == U_EUROPEAN_NUMBER_TERMINATOR ||
                dir == U_SEGMENT_SEPARATOR || dir == U_BLOCK_SEPARATOR)
                return S_OK;
        }
        if (!(flags & 1 /* SIC_COMPLEX */)) continue;
        if ((c >= 0x200C && c <= 0x200F) || (c >= 0x202A && c <= 0x202E) || (c >= 0x2066 && c <= 0x2069)) return S_OK;
        int used;   /* control characters too: Windows' control script has fComplex set */
        int sc = char_script(s, i, n, &used);
        if (sc_complex(sc)) return S_OK;
        i += used - 1;
    }
    return S_FALSE;
}
static WINAPI TT_NOSP HRESULT tt_ScriptIsComplex(const WCHAR *s, int n, DWORD flags)
{
    if (!s || n < 0) return E_INVALIDARG;
    if (n > 0) {
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)n, sizeof(WCHAR), &bytes) || !usp_peek_readable(s, bytes))
            return E_INVALIDARG;
    }
    tt_set_last_error(0);
    /* Exact ICU U_WHITE_SPACE_NEUTRAL|OTHER_NEUTRAL|COMMON_NUMBER_SEPARATOR|EUROPEAN_NUMBER_SEP/TERM|SEG/BLOCK_SEP bitmask for ASCII 0..127 */
    constexpr uint64_t ASCII_NEUT_LO = 0xfc00fffff0003e00ULL;
    constexpr uint64_t ASCII_NEUT_HI = 0x78000001f8000001ULL;
    for (int i = 0; i < n; i++) {
        WCHAR c = s[i];
        if (__builtin_expect(c < 0x80u, 1)) {
            if ((flags & 2 /* SIC_ASCIIDIGIT */) && c >= '0' && c <= '9') return S_OK;
            if ((flags & 4 /* SIC_NEUTRAL */) &&
                (((c < 64u) ? (ASCII_NEUT_LO >> c) : (ASCII_NEUT_HI >> (c - 64u))) & 1u))
                return S_OK;
            /* 0x20..0x7E and 0x0C (SC_CR) are never complex; other C0 controls and 0x7F are SC_CONTROL (fComplex=1) */
            if ((flags & 1 /* SIC_COMPLEX */) && ((c < 0x20u && c != 0x0Cu) || c == 0x7Fu))
                return S_OK;
            continue;
        }
        return script_is_complex_slow(s, i, n, flags);
    }
    return S_FALSE;
}

/* ---- digit substitution */
typedef int (WINAPI *GetLocaleInfoW_t)(DWORD, DWORD, WCHAR *, int);
static WINAPI __attribute__((noinline)) HRESULT script_record_digit_sub_ms(DWORD lcid, SCRIPT_DIGITSUBSTITUTE_ *sds)
{
    if (!tt_mem_writable(sds, sizeof(*sds))) return E_INVALIDARG;
    auto gli = (GetLocaleInfoW_t)TT_CACHED_FN("kernel32", "GetLocaleInfoW");
    typedef DWORD (WINAPI *lcid_t)(void);
    if (lcid == 0x400 /* LOCALE_USER_DEFAULT */ || lcid == 0x800 /* LOCALE_SYSTEM_DEFAULT */ || !lcid) {
        lcid_t f = (lcid_t)(lcid == 0x800 ? TT_CACHED_FN("kernel32", "GetSystemDefaultLCID")
                                          : TT_CACHED_FN("kernel32", "GetUserDefaultLCID"));
        lcid = f ? f() : 0x409;
    }
    WCHAR buf[8] = {};
    DWORD value = 1;
    if (!gli || !gli(lcid, 0x1014 /* LOCALE_IDIGITSUBSTITUTION */, buf, 8)) {
        /* locales without the value: digits as they are */
        if (!gli || !gli(lcid, 0x2 /* LOCALE_SLANGUAGE */, buf, 8)) { tt_set_last_error(0); return E_INVALIDARG; }
    } else value = buf[0] >= '0' && buf[0] <= '2' ? buf[0] - '0' : 1;
    WORD lang = (WORD)(lcid & 0x3FF);
    sds->NationalDigitLanguage = lang;
    sds->TraditionalDigitLanguage = lang;
    sds->DigitSubstitute = value == 0 ? 0 /* CONTEXT */ : value == 2 ? 2 /* NATIONAL */ : 1 /* NONE */;
    sds->dwReserved = 0;
    tt_set_last_error(0);
    return S_OK;
}
static WINAPI TT_NOSP HRESULT tt_ScriptRecordDigitSubstitution(DWORD lcid, SCRIPT_DIGITSUBSTITUTE_ *sds)
{
    if (!sds) return E_INVALIDARG;
    return script_record_digit_sub_ms(lcid, sds);
}
static WINAPI TT_NOSP HRESULT tt_ScriptApplyDigitSubstitution(const SCRIPT_DIGITSUBSTITUTE_ *sds, SCRIPT_CONTROL_ *ctl, SCRIPT_STATE_ *st)
{
    SCRIPT_DIGITSUBSTITUTE_ def;
    if (!ctl || !st || !usp_peek_writable(ctl, sizeof(*ctl)) || !usp_peek_writable(st, sizeof(*st))) return E_INVALIDARG;
    if (sds) {
        if (!usp_peek_readable(sds, sizeof(*sds))) return E_INVALIDARG;
        def = *sds;
        sds = &def;
    } else {
        if (tt_ScriptRecordDigitSubstitution(0x400, &def) != S_OK) return E_INVALIDARG;
        sds = &def;
    }
    ctl->uDefaultLanguage = sds->NationalDigitLanguage;
    switch (sds->DigitSubstitute) {
    case 0: ctl->fContextDigits = 1; st->fDigitSubstitute = 1; tt_set_last_error(0); return S_OK;
    case 1: ctl->fContextDigits = 0; st->fDigitSubstitute = 0; tt_set_last_error(0); return S_OK;
    case 2: ctl->fContextDigits = 0; st->fDigitSubstitute = 1; tt_set_last_error(0); return S_OK;
    case 3: ctl->uDefaultLanguage = sds->TraditionalDigitLanguage; ctl->fContextDigits = 0; st->fDigitSubstitute = 1; tt_set_last_error(0); return S_OK;
    default: return E_INVALIDARG;
    }
}
namespace {
/* the native digit zero for a language's digit substitution (0: European digits) */
WCHAR native_zero(int lang)
{
    switch (lang) {
    case 0x01: return 0x660;   /* Arabic */
    case 0x29: case 0x20: case 0x8c: return 0x6F0;   /* Persian, Urdu, Dari */
    case 0x39: case 0x4e: case 0x57: case 0x4f: case 0x61: return 0x966;   /* Hindi, Marathi, Konkani, Sanskrit, Nepali */
    case 0x45: case 0x4d: return 0x9E6;   /* Bengali, Assamese */
    case 0x46: return 0xA66;   /* Punjabi */
    case 0x47: return 0xAE6;   /* Gujarati */
    case 0x48: return 0xB66;   /* Oriya */
    case 0x49: return 0xBE6;   /* Tamil */
    case 0x4a: return 0xC66;   /* Telugu */
    case 0x4b: return 0xCE6;   /* Kannada */
    case 0x4c: return 0xD66;   /* Malayalam */
    case 0x1e: return 0xE50;   /* Thai */
    case 0x54: return 0xED0;   /* Lao */
    case 0x51: return 0xF20;   /* Tibetan */
    case 0x55: return 0x1040;  /* Myanmar */
    case 0x53: return 0x17E0;  /* Khmer */
    case 0x50: return 0x1810;  /* Mongolian */
    }
    return 0;
}
}

/* ---- HarfBuzz, loaded at run time (the host may not have it for this architecture) */
#ifdef USP_HB
namespace {
const tt_hb_api *hbp;
pthread_once_t hb_once = PTHREAD_ONCE_INIT;
/* the shared loader (src/harfbuzz.cpp); TITANIA_USP10_NO_HARFBUZZ: tests of the fallback shaper */
void hb_load() { if (!getenv("TITANIA_USP10_NO_HARFBUZZ")) hbp = tt_harfbuzz(); }
bool have_hb() { pthread_once(&hb_once, hb_load); return hbp; }
#define hb (*hbp)
}
#endif

/* ---- SCRIPT_CACHE: one per realized font, shared and reference counted */
namespace {
struct LOGFONT_RAW { BYTE b[92]; };
struct place_run { std::vector<WORD> glyphs; std::vector<int> dadv, du, dv; bool rtl = false; };   /* font units */
inline uint64_t run_key(const WORD *g, int n, bool rtl)
{
    uint64_t h = TT_FNV1A_64_OFFSET ^ (uint64_t)rtl;
    for (int i = 0; i < n; i++) { h ^= g[i]; h *= TT_FNV1A_64_PRIME; }
    return h ^ (uint64_t)n << 1;
}
struct usp_cache {
    int refs = 1;
    LOGFONT_RAW lf;
    TEXTMETRICW_ tm;
    DWORD font_id = 0;                 /* head.checkSumAdjustment: an idle cache never serves another font file */
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    std::unordered_map<ULONG, std::vector<uint8_t>> tables;   /* by GetFontData tag */
    bool sfnt = false;                 /* a cmap: glyph indices without a DC */
    size_t cmap_sub = 0; int cmap_fmt = 0; bool symbol = false;
    /* widths by glyph (and by character for fNoGlyphIndex runs). `life` counts the times an idle
     * cache was taken again: a width from an earlier life serves a call with a DC (the font is the
     * same), but a NULL hdc gets E_PENDING as with a new cache on Windows. */
    struct abc_entry { ABC_ abc; unsigned life; };
    std::unordered_map<WORD, abc_entry> abc, abc_old;
    std::unordered_map<WCHAR, abc_entry> char_abc, char_abc_old;
    unsigned life = 0;
    std::unordered_map<uint32_t, WORD> gdi_glyph, gdi_glyph_old;   /* fonts without a cmap table */
    int upem = 0, ppem = 0;
    SCRIPT_FONTPROPERTIES_ fp = {};
    WORD space_glyph = 0;
    /* GPOS results of shaped runs for ScriptPlace, by glyph string and direction: two generations,
     * the older one dropped when the newer fills up (so a paragraph's shaped runs all stay) */
    std::unordered_map<uint64_t, place_run> runs, runs_old;
    size_t runs_glyphs = 0;
#ifdef USP_HB
    hb_face_t *face = nullptr;
    hb_font_t *font = nullptr;
#endif
};
pthread_mutex_t caches_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_set<usp_cache *> caches;   /* every live cache, referenced or idle */
constexpr size_t IDLE_MAX = 16;
usp_cache *idle[IDLE_MAX];                /* caches nobody references, least recently released first (zero-alloc teardown) */
size_t idle_n = 0;

/* 64-stripe live cache table + lock-free per-stripe seqlock cache so hot get_cache(*psc != NULL)
 * avoids the global caches_lock mutex completely (zero artificial cache limit).
 * Lock order: caches_lock -> g_usp_live[s].lock (never reversed). */
static constexpr unsigned USP_LIVE_STRIPES = 64u;
static constexpr unsigned USP_LIVE_SLOTS = 16u;
struct UspLiveSlot {
    uint32_t seq;
    uintptr_t ptr;
};
struct alignas(64) UspLiveStripe {
    pthread_rwlock_t lock = PTHREAD_RWLOCK_INITIALIZER;
    std::unordered_set<usp_cache *> *set = nullptr;
    alignas(64) UspLiveSlot cache[USP_LIVE_SLOTS] = {};
};
static UspLiveStripe g_usp_live[USP_LIVE_STRIPES];

static inline unsigned usp_live_hash(const void *p)
{
#if TT_64
    uint64_t h = ((uint64_t)(uintptr_t)p >> 3) * 0x9e3779b97f4a7c15ull;
    return (unsigned)(h >> 54);
#else
    uint32_t h = ((uint32_t)(uintptr_t)p >> 2) * 0x9e3779b9u;
    return (unsigned)(h >> 22);
#endif
}
static inline void usp_slot_write(UspLiveSlot &cs, uintptr_t val)
{
    uint32_t s = __atomic_load_n(&cs.seq, __ATOMIC_RELAXED);
    __atomic_store_n(&cs.seq, s + 1u, __ATOMIC_RELAXED);
    __atomic_thread_fence(__ATOMIC_RELEASE);
    __atomic_store_n(&cs.ptr, val, __ATOMIC_RELAXED);
    __atomic_store_n(&cs.seq, s + 2u, __ATOMIC_RELEASE);
}

static bool usp_live_reg(usp_cache *c)
{
    unsigned h = usp_live_hash(c);
    UspLiveStripe &st = g_usp_live[h & (USP_LIVE_STRIPES - 1u)];
    UspLiveSlot &cs = st.cache[(h >> 6) & (USP_LIVE_SLOTS - 1u)];
    tt::SysvScopedWrLock l(st.lock);
    if (!st.set) {
        st.set = new (std::nothrow) std::unordered_set<usp_cache *>();
        if (!st.set) return false;
    }
    if (!tt::try_hash_insert_probe(*st.set)) return false;
    st.set->insert(c);
    usp_slot_write(cs, (uintptr_t)c);
    return true;
}
static void usp_live_publish(usp_cache *c)
{
    unsigned h = usp_live_hash(c);
    UspLiveStripe &st = g_usp_live[h & (USP_LIVE_STRIPES - 1u)];
    UspLiveSlot &cs = st.cache[(h >> 6) & (USP_LIVE_SLOTS - 1u)];
    tt::SysvScopedWrLock l(st.lock);
    usp_slot_write(cs, (uintptr_t)c);
}
static void usp_live_unpublish(usp_cache *c)
{
    unsigned h = usp_live_hash(c);
    UspLiveStripe &st = g_usp_live[h & (USP_LIVE_STRIPES - 1u)];
    UspLiveSlot &cs = st.cache[(h >> 6) & (USP_LIVE_SLOTS - 1u)];
    tt::SysvScopedWrLock l(st.lock);
    if (__atomic_load_n(&cs.ptr, __ATOMIC_RELAXED) == (uintptr_t)c)
        usp_slot_write(cs, (uintptr_t)0);
}
static void usp_live_unreg(usp_cache *c)
{
    unsigned h = usp_live_hash(c);
    UspLiveStripe &st = g_usp_live[h & (USP_LIVE_STRIPES - 1u)];
    UspLiveSlot &cs = st.cache[(h >> 6) & (USP_LIVE_SLOTS - 1u)];
    tt::SysvScopedWrLock l(st.lock);
    if (st.set) st.set->erase(c);
    if (__atomic_load_n(&cs.ptr, __ATOMIC_RELAXED) == (uintptr_t)c)
        usp_slot_write(cs, (uintptr_t)0);
}
static WINAPI __attribute__((noinline, cold)) bool usp_live_valid_slow(usp_cache *c)
{
    unsigned h = usp_live_hash(c);
    UspLiveStripe &st = g_usp_live[h & (USP_LIVE_STRIPES - 1u)];
    tt::ScopedRdLock l(st.lock);
    if (!st.set) return false;
    auto it = st.set->find(c);
    return it != st.set->end() && __atomic_load_n(&(*it)->refs, __ATOMIC_ACQUIRE) > 0;
}
static inline __attribute__((always_inline)) bool usp_live_valid_fast(usp_cache *c)
{
    unsigned h = usp_live_hash(c);
    const UspLiveStripe &st = g_usp_live[h & (USP_LIVE_STRIPES - 1u)];
    const UspLiveSlot &cs = st.cache[(h >> 6) & (USP_LIVE_SLOTS - 1u)];
    uint32_t s1 = __atomic_load_n(&cs.seq, __ATOMIC_ACQUIRE);
    if (__builtin_expect((s1 & 1u) == 0u, 1)) {
        uintptr_t cp = __atomic_load_n(&cs.ptr, __ATOMIC_RELAXED);
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        uint32_t s2 = __atomic_load_n(&cs.seq, __ATOMIC_RELAXED);
        if (__builtin_expect(s1 == s2 && cp == (uintptr_t)c, 1))
            return true;
    }
    return usp_live_valid_slow(c);
}

/* Stack-SBO buffer with OOM-guarded heap spill via tt::try_vec_grow (zero artificial cap). */
template <class T, size_t N>
struct UspSmallBuf {
    T sbuf_[N];
    std::vector<T> heap_;
    size_t len_ = 0;
    bool on_heap_ = false;
    T *data() { return on_heap_ ? heap_.data() : sbuf_; }
    const T *data() const { return on_heap_ ? heap_.data() : sbuf_; }
    size_t size() const { return on_heap_ ? heap_.size() : len_; }
    bool empty() const { return size() == 0; }
    T &operator[](size_t i) { return data()[i]; }
    const T &operator[](size_t i) const { return data()[i]; }
    T &back() { return data()[size() - 1]; }
    T *begin() { return data(); }
    T *end() { return data() + size(); }
    const T *begin() const { return data(); }
    const T *end() const { return data() + size(); }
    bool ensure_cap(size_t total)
    {
        if (!on_heap_) {
            if (total <= N) return true;
            if (!tt::try_vec_grow(heap_, total)) return false;
            if (len_ > 0 && len_ <= N) heap_.assign(sbuf_, sbuf_ + len_);
            on_heap_ = true;
            return true;
        }
        return total <= heap_.capacity() || tt::try_vec_grow(heap_, total);
    }
    bool resize(size_t n)
    {
        if (!on_heap_ && len_ == 0 && n > N) {
            if (!tt::try_vec_grow(heap_, n)) return false;
            heap_.resize(n);
            on_heap_ = true;
            return true;
        }
        if (!ensure_cap(n)) return false;
        if (on_heap_) heap_.resize(n);
        else len_ = n;
        return true;
    }
    bool fill(size_t n, const T &val)
    {
        if (!resize(n)) return false;
        std::fill(data(), data() + n, val);
        return true;
    }
    bool push_back(const T &v)
    {
        if (!on_heap_) {
            if (len_ < N) { sbuf_[len_++] = v; return true; }
            if (!ensure_cap(len_ + 1)) return false;
        } else if (heap_.size() == heap_.capacity()) {
            if (!tt::try_vec_grow(heap_, heap_.size() + 1)) return false;
        }
        heap_.push_back(v);
        return true;
    }
    void clear()
    {
        if (on_heap_) heap_.clear();
        else len_ = 0;
    }
};

typedef HANDLE (WINAPI *GetCurrentObject_t)(HDC, UINT);
typedef int (WINAPI *GetObjectW_t)(HANDLE, int, void *);
typedef BOOL (WINAPI *GetTextMetricsW_t)(HDC, TEXTMETRICW_ *);
typedef DWORD (WINAPI *GetFontData_t)(HDC, DWORD, DWORD, void *, DWORD);
typedef DWORD (WINAPI *GetGlyphIndicesW_t)(HDC, const WCHAR *, int, WORD *, DWORD);
typedef BOOL (WINAPI *GetCharABCWidthsI_t)(HDC, UINT, UINT, const WORD *, ABC_ *);
typedef BOOL (WINAPI *GetCharWidthI_t)(HDC, UINT, UINT, const WORD *, int *);
typedef BOOL (WINAPI *GetCharABCWidthsW_t)(HDC, UINT, UINT, ABC_ *);
typedef BOOL (WINAPI *ExtTextOutW_t)(HDC, int, int, UINT, const RECT *, const WCHAR *, UINT, const int *);
struct gdi_api {
    GetCurrentObject_t GetCurrentObject; GetObjectW_t GetObjectW; GetTextMetricsW_t GetTextMetricsW; GetFontData_t GetFontData;
    GetGlyphIndicesW_t GetGlyphIndicesW; GetCharABCWidthsI_t GetCharABCWidthsI; GetCharWidthI_t GetCharWidthI;
    GetCharABCWidthsW_t GetCharABCWidthsW; ExtTextOutW_t ExtTextOutW;
};
gdi_api gdi;
pthread_once_t gdi_once = PTHREAD_ONCE_INIT;
void gdi_load()
{
    gdi.GetCurrentObject = (GetCurrentObject_t)TT_CACHED_FN("gdi32", "GetCurrentObject");
    gdi.GetObjectW = (GetObjectW_t)TT_CACHED_FN("gdi32", "GetObjectW");
    gdi.GetTextMetricsW = (GetTextMetricsW_t)TT_CACHED_FN("gdi32", "GetTextMetricsW");
    gdi.GetFontData = (GetFontData_t)TT_CACHED_FN("gdi32", "GetFontData");
    gdi.GetGlyphIndicesW = (GetGlyphIndicesW_t)TT_CACHED_FN("gdi32", "GetGlyphIndicesW");
    gdi.GetCharABCWidthsI = (GetCharABCWidthsI_t)TT_CACHED_FN("gdi32", "GetCharABCWidthsI");
    gdi.GetCharWidthI = (GetCharWidthI_t)TT_CACHED_FN("gdi32", "GetCharWidthI");
    gdi.GetCharABCWidthsW = (GetCharABCWidthsW_t)TT_CACHED_FN("gdi32", "GetCharABCWidthsW");
    gdi.ExtTextOutW = (ExtTextOutW_t)TT_CACHED_FN("gdi32", "ExtTextOutW");
}

/* bounds checks that cannot wrap with a 32-bit size_t (offsets from the font reach 2^32) */
inline bool in_table(const std::vector<uint8_t> &t, size_t o, size_t n) { return o <= t.size() && t.size() - o >= n; }
inline unsigned be16(const std::vector<uint8_t> &t, size_t o) { return in_table(t, o, 2) ? (unsigned)t[o] << 8 | t[o + 1] : 0; }
inline uint32_t be32(const std::vector<uint8_t> &t, size_t o) { return in_table(t, o, 4) ? (uint32_t)t[o] << 24 | (uint32_t)t[o + 1] << 16 | (uint32_t)t[o + 2] << 8 | t[o + 3] : 0; }
/* an offset sum from font data, saturated so that it fails every bounds check instead of wrapping */
inline size_t off_add(size_t a, size_t b) { return a > SIZE_MAX - b ? SIZE_MAX : a + b; }

/* the cmap subtable GDI's FreeType face would use: Unicode full repertoire, BMP, then symbol */
void pick_cmap(usp_cache *c)
{
    auto it = c->tables.find(TAG('c','m','a','p'));
    if (it == c->tables.end()) return;
    const std::vector<uint8_t> &t = it->second;
    size_t best = 0; int rank = 0;
    for (unsigned i = 0, n = be16(t, 2); i < n && in_table(t, 4 + (size_t)i * 8, 8); i++) {
        unsigned plat = be16(t, 4 + i * 8), enc = be16(t, 6 + i * 8);
        size_t off = be32(t, 8 + i * 8);
        if (!in_table(t, off, 8)) continue;   /* a subtable outside the table */
        unsigned fmt = be16(t, off);
        int r = 0;
        if (fmt == 12 && ((plat == 3 && enc == 10) || plat == 0)) r = 4;
        else if (fmt == 4 && ((plat == 3 && enc == 1) || plat == 0)) r = 3;
        else if (fmt == 4 && plat == 3 && enc == 0) r = 2;
        if (r > rank) { rank = r; best = off; c->symbol = r == 2; }
    }
    if (rank) { c->cmap_sub = best; c->cmap_fmt = be16(t, best); c->sfnt = true; }
}
WORD cmap_raw(usp_cache *c, uint32_t ch)
{
    auto it = c->tables.find(TAG('c','m','a','p'));
    if (it == c->tables.end()) return 0;
    const std::vector<uint8_t> &t = it->second;
    size_t s = c->cmap_sub;
    if (c->cmap_fmt == 12) {
        uint32_t n = be32(t, s + 12), lo = 0;
        if (!in_table(t, s, 16)) return 0;
        n = (uint32_t)std::min<size_t>(n, (t.size() - s - 16) / 12);   /* groups the table really has */
        uint32_t hi = n;
        while (lo < hi) {
            uint32_t mid = (lo + hi) / 2; size_t g = s + 16 + (size_t)mid * 12;
            uint32_t a = be32(t, g), b = be32(t, g + 4);
            if (ch < a) hi = mid; else if (ch > b) lo = mid + 1;
            else { uint32_t gid = be32(t, g + 8) + (ch - a); return gid < 0x10000 ? (WORD)gid : 0; }
        }
        return 0;
    }
    if (c->cmap_fmt != 4) return 0;
    if (ch > 0xFFFF) return 0;
    unsigned segs = be16(t, s + 6) / 2;
    size_t ends = s + 14, starts = ends + segs * 2 + 2, deltas = starts + segs * 2, offs = deltas + segs * 2;
    unsigned lo = 0, hi = segs;
    while (lo < hi) {
        unsigned mid = (lo + hi) / 2;
        if (ch > be16(t, ends + mid * 2)) lo = mid + 1; else hi = mid;
    }
    if (lo >= segs || ch < be16(t, starts + lo * 2)) return 0;
    unsigned delta = be16(t, deltas + lo * 2), ro = be16(t, offs + lo * 2);
    if (!ro) return (WORD)(ch + delta);
    size_t at = offs + lo * 2 + ro + (ch - be16(t, starts + lo * 2)) * 2;
    unsigned g = be16(t, at);
    return g ? (WORD)(g + delta) : 0;
}
/* symbol fonts map their characters at U+F0xx; GDI finds 0x20..0xFF there too */
WORD cmap_lookup(usp_cache *c, uint32_t ch)
{
    WORD g = cmap_raw(c, ch);
    if (!g && c->symbol && ch < 0x100) g = cmap_raw(c, ch | 0xF000);
    return g;
}

inline ULONG tag_at(const std::vector<uint8_t> &t, size_t o) { return __builtin_bswap32(be32(t, o)); }
size_t ot_script(const std::vector<uint8_t> &t, ULONG tag)
{
    size_t sl = be16(t, 4);
    if (!sl) return 0;
    for (unsigned i = 0, n = be16(t, sl); i < n; i++)
        if (tag_at(t, sl + 2 + i * 6) == tag) { size_t o = be16(t, sl + 2 + i * 6 + 4); return o ? sl + o : 0; }
    return 0;
}
size_t ot_langsys(const std::vector<uint8_t> &t, size_t script, ULONG lang)
{
    if (!lang) { size_t d = be16(t, script); return d ? script + d : 0; }
    for (unsigned i = 0, n = be16(t, script + 2); i < n; i++)
        if (tag_at(t, script + 4 + i * 6) == lang) { size_t o = be16(t, script + 4 + i * 6 + 4); return o ? script + o : 0; }
    return 0;
}
void add_tag(std::vector<ULONG> &v, ULONG t) { if (std::find(v.begin(), v.end(), t) == v.end()) v.push_back(t); }
const std::vector<uint8_t> *layout_tables(usp_cache *c, int i)
{
    auto it = c->tables.find(i ? TAG('G','P','O','S') : TAG('G','S','U','B'));
    return it == c->tables.end() || it->second.size() < 10 ? nullptr : &it->second;
}
/* a glyph's coverage index (-1: not covered); binary search, formats 1 and 2, counts bounded by the table */
int coverage_index(const std::vector<uint8_t> &t, size_t cov, unsigned g)
{
    unsigned fmt = be16(t, cov), n = be16(t, off_add(cov, 2));
    size_t room = in_table(t, cov, 4) ? t.size() - cov - 4 : 0;
    if (fmt == 1) {
        unsigned lo = 0, hi = (unsigned)std::min<size_t>(n, room / 2);
        while (lo < hi) {
            unsigned mid = (lo + hi) / 2, v = be16(t, cov + 4 + (size_t)mid * 2);
            if (g < v) hi = mid; else if (g > v) lo = mid + 1; else return (int)mid;
        }
    } else if (fmt == 2) {
        unsigned lo = 0, hi = (unsigned)std::min<size_t>(n, room / 6);
        while (lo < hi) {
            unsigned mid = (lo + hi) / 2;
            size_t r = cov + 4 + (size_t)mid * 6;
            unsigned a = be16(t, r), b = be16(t, r + 2);
            if (g < a) hi = mid; else if (g > b) lo = mid + 1; else return (int)(be16(t, r + 4) + g - a);
        }
    }
    return -1;
}
/* the GSUB lookups (in lookup-list order) of the features `want` for a script and language;
 * with fallback a script the font lacks uses DFLT, then latn */
void gsub_lookups(const std::vector<uint8_t> &t, ULONG script, ULONG lang, bool fallback, const ULONG *want, int nwant, std::vector<unsigned> &out)
{
    out.clear();
    size_t so = script ? ot_script(t, script) : 0;
    if (!so && fallback) so = ot_script(t, TAG('D','F','L','T'));
    if (!so && fallback) so = ot_script(t, TAG('l','a','t','n'));
    size_t ls = so ? ot_langsys(t, so, lang) : 0, fl = be16(t, 6);
    if (!ls || !fl) return;
    unsigned nfeat = be16(t, fl);
    auto add = [&](unsigned fi) {
        if (fi >= nfeat) return;
        ULONG tag = tag_at(t, fl + 2 + (size_t)fi * 6);
        if (std::find(want, want + nwant, tag) == want + nwant) return;
        size_t fo = fl + be16(t, fl + 2 + (size_t)fi * 6 + 4);
        for (unsigned j = 0, nl = be16(t, fo + 2); j < nl && in_table(t, fo + 4 + (size_t)j * 2, 2); j++) out.push_back(be16(t, fo + 4 + (size_t)j * 2));
    };
    unsigned req = be16(t, ls + 2);
    if (req != 0xFFFF) add(req);
    for (unsigned i = 0, n = be16(t, ls + 4); i < n && in_table(t, ls + 6 + (size_t)i * 2, 2); i++) add(be16(t, ls + 6 + (size_t)i * 2));
    std::sort(out.begin(), out.end()); out.erase(std::unique(out.begin(), out.end()), out.end());
}
/* f(subtable offset) for the subtables of GSUB lookup li that have `type` (extensions resolved) */
template <class F> void gsub_subtables(const std::vector<uint8_t> &t, unsigned li, unsigned type, F f)
{
    size_t ll = be16(t, 8);
    if (!ll || li >= be16(t, ll)) return;
    size_t lo = ll + be16(t, ll + 2 + (size_t)li * 2);
    unsigned lt = be16(t, lo);
    for (unsigned s = 0, ns = be16(t, lo + 4); s < ns && in_table(t, lo + 6 + (size_t)s * 2, 2); s++) {
        size_t st = lo + be16(t, lo + 6 + (size_t)s * 2);
        unsigned ty = lt;
        if (ty == 7) { ty = be16(t, st + 2); st = off_add(st, be32(t, st + 4)); }   /* extension */
        if (ty == type && in_table(t, st, 6) && !f(st)) return;
    }
}

#ifdef USP_HB
hb_blob_t *ref_table(hb_face_t *, hb_tag_t tag, void *user)
{
    usp_cache *c = (usp_cache *)user;
    auto it = c->tables.find(__builtin_bswap32(tag));
    if (it == c->tables.end() || it->second.empty()) return nullptr;
    return hb.blob_create((const char *)it->second.data(), (unsigned)it->second.size(), HB_MEMORY_MODE_READONLY, nullptr, nullptr);
}
#endif

/* glyph ABC widths: 2-generation hot/warm cache; missing ones come from the DC (E_PENDING without one) */
HRESULT glyph_abcs(HDC hdc, usp_cache *c, const WORD *g, int n, ABC_ *out)
{
    std::vector<WORD> miss;
    std::vector<int> miss_at;
    for (int i = 0; i < n; i++) {
        usp_cache::abc_entry *hit = nullptr;
        if (auto it = c->abc.find(g[i]); it != c->abc.end()) hit = &it->second;
        else if (auto it2 = c->abc_old.find(g[i]); it2 != c->abc_old.end()) hit = &it2->second;
        if (hit && (hit->life == c->life || hdc)) { out[i] = hit->abc; hit->life = c->life; }
        else { miss.push_back(g[i]); miss_at.push_back(i); }
    }
    if (miss.empty()) return S_OK;
    if (!hdc) return E_PENDING_;
    std::sort(miss.begin(), miss.end()); miss.erase(std::unique(miss.begin(), miss.end()), miss.end());
    std::vector<ABC_> got(miss.size());
    if (c->tm.tmPitchAndFamily & 4 /* TMPF_TRUETYPE */) {
        if (!gdi.GetCharABCWidthsI || !gdi.GetCharABCWidthsI(hdc, 0, (UINT)miss.size(), miss.data(), got.data())) return E_FAIL_;
    } else {
        std::vector<int> widths(miss.size());
        if (!gdi.GetCharWidthI || !gdi.GetCharWidthI(hdc, 0, (UINT)miss.size(), miss.data(), widths.data())) return E_FAIL_;
        for (size_t i = 0; i < miss.size(); i++) got[i] = { 0, widths[i] > 0 ? (UINT)widths[i] : 0u, 0 };
    }
    if (c->abc.size() >= 16384) { c->abc_old.swap(c->abc); c->abc.clear(); }
    for (size_t i = 0; i < miss.size(); i++) c->abc[miss[i]] = { got[i], c->life };
    /* miss is sorted & deduplicated, so map each miss_at position back via c->abc */
    for (int idx : miss_at) {
        auto it = c->abc.find(g[idx]);
        if (it != c->abc.end()) out[idx] = it->second.abc;
    }
    return S_OK;
}
HRESULT char_abc(HDC hdc, usp_cache *c, WCHAR ch, ABC_ *out)
{
    usp_cache::abc_entry *hit = nullptr;
    if (auto it = c->char_abc.find(ch); it != c->char_abc.end()) hit = &it->second;
    else if (auto it2 = c->char_abc_old.find(ch); it2 != c->char_abc_old.end()) hit = &it2->second;
    if (hit && (hit->life == c->life || hdc)) { *out = hit->abc; hit->life = c->life; return S_OK; }
    if (!hdc) return E_PENDING_;
    if (!gdi.GetCharABCWidthsW || !gdi.GetCharABCWidthsW(hdc, ch, ch, out)) return E_FAIL_;
    if (c->char_abc.size() >= 8192) { c->char_abc_old.swap(c->char_abc); c->char_abc.clear(); }
    c->char_abc[ch] = { *out, c->life };
    return S_OK;
}
HRESULT gdi_glyph_lookup(HDC hdc, usp_cache *c, uint32_t ch, WORD *out)
{
    if (auto it = c->gdi_glyph.find(ch); it != c->gdi_glyph.end()) { *out = it->second; return S_OK; }
    if (auto it = c->gdi_glyph_old.find(ch); it != c->gdi_glyph_old.end()) { *out = it->second; return S_OK; }
    if (!hdc) return E_PENDING_;
    WCHAR w = (WCHAR)ch;
    WORD g = 0;
    if (ch < 0x10000) gdi.GetGlyphIndicesW(hdc, &w, 1, &g, 0);
    if (c->gdi_glyph.size() >= 8192) { c->gdi_glyph_old.swap(c->gdi_glyph); c->gdi_glyph.clear(); }
    c->gdi_glyph[ch] = g;
    *out = g;
    return S_OK;
}

usp_cache *create_cache(HDC hdc, const LOGFONT_RAW &lf, const TEXTMETRICW_ &tm)
{
    usp_cache *c = new (std::nothrow) usp_cache();
    if (!c) return nullptr;
    c->lf = lf; c->tm = tm;
    c->ppem = tm.tmHeight - tm.tmInternalLeading;
    static const ULONG want[] = { TAG('c','m','a','p'), TAG('h','e','a','d'), TAG('h','h','e','a'), TAG('h','m','t','x'), TAG('m','a','x','p'),
        TAG('O','S','/','2'), TAG('G','S','U','B'), TAG('G','P','O','S'), TAG('G','D','E','F'), TAG('k','e','r','n'), TAG('p','o','s','t'),
        TAG('v','h','e','a'), TAG('v','m','t','x'), TAG('m','o','r','x'), TAG('k','e','r','x') };
    for (ULONG tag : want) {
        DWORD len = gdi.GetFontData ? gdi.GetFontData(hdc, tag, 0, nullptr, 0) : 0xFFFFFFFF;
        if (len == 0xFFFFFFFF || !len) continue;
        std::vector<uint8_t> t;
        if (!tt::try_vec_grow(t, len)) continue;
        t.resize(len);
        if (gdi.GetFontData(hdc, tag, 0, t.data(), len) == len && tt::try_hash_insert_probe(c->tables))
            c->tables.emplace(tag, std::move(t));
    }
    pick_cmap(c);
    auto head = c->tables.find(TAG('h','e','a','d'));
    c->upem = head != c->tables.end() ? (int)be16(head->second, 18) : 0;
    if (c->upem < 16 || c->upem > 16384) c->upem = 2048;
#ifdef USP_HB
    if (c->sfnt && have_hb()) {
        c->face = hb.face_create_for_tables(ref_table, c, nullptr);
        hb.face_set_upem(c->face, (unsigned)c->upem);
        c->font = hb.font_create(c->face);
        hb.font_set_scale(c->font, c->upem, c->upem);
    }
#endif
    /* SCRIPT_FONTPROPERTIES: blank, default, invalid and kashida glyphs */
    auto glyph = [&](WCHAR ch, bool mark) -> WORD {
        if (c->sfnt) { WORD g = cmap_lookup(c, ch); return g || !mark ? g : 0xFFFF; }
        WORD g = 0;
        if (gdi.GetGlyphIndicesW) gdi.GetGlyphIndicesW(hdc, &ch, 1, &g, mark ? 1 : 0);
        return g;
    };
    SCRIPT_FONTPROPERTIES_ &fp = c->fp;
    fp.cBytes = sizeof fp;
    c->space_glyph = fp.wgBlank = glyph(0x20, false);
    fp.wgDefault = c->sfnt ? 0 : tm.tmDefaultChar;
    WORD inv = glyph(0xF71B, true);
    if (inv == 0xFFFF) inv = glyph(0x200B, true);
    if (inv == 0xFFFF) inv = glyph(0x20, true);
    fp.wgInvalid = inv == 0xFFFF ? 0 : inv;
    fp.wgKashida = glyph(0x640, true);
    fp.iKashidaWidth = 0;
    if (fp.wgKashida != 0xFFFF) { ABC_ a; if (glyph_abcs(hdc, c, &fp.wgKashida, 1, &a) == S_OK) fp.iKashidaWidth = a.abcA + (int)a.abcB + a.abcC; }
    return c;
}
void destroy_cache(usp_cache *c)
{
#ifdef USP_HB
    if (c->font) hb.font_destroy(c->font);
    if (c->face) hb.face_destroy(c->face);
#endif
    delete c;
}

static WINAPI __attribute__((noinline)) void release_cache(usp_cache *c);

/* *psc, or the shared cache of the DC's font (created and referenced into *psc) */
static WINAPI __attribute__((noinline)) HRESULT get_cache(HDC hdc, void **psc, usp_cache **out)
{
    if (!psc || !tt_mem_writable(psc, sizeof(*psc))) return E_INVALIDARG;
    void *sc_val = nullptr;
    if (!tt_peek_ptr(psc, &sc_val)) return E_INVALIDARG;
    if (sc_val) {
        usp_cache *c = (usp_cache *)sc_val;
        if (__builtin_expect(!usp_live_valid_fast(c), 0)) { tt_set_last_error(0); return E_FAIL_; }
        *out = c;
        return S_OK;
    }
    if (!hdc) return E_PENDING_;
    pthread_once(&gdi_once, gdi_load);
    LOGFONT_RAW lf = {};
    TEXTMETRICW_ tm = {};
    HANDLE font = gdi.GetCurrentObject ? gdi.GetCurrentObject(hdc, 6 /* OBJ_FONT */) : nullptr;
    if (!font || !gdi.GetObjectW(font, sizeof lf.b, lf.b) || !gdi.GetTextMetricsW(hdc, &tm)) { tt_set_last_error(0); return E_FAIL_; }
    DWORD font_id = 0;
    if (gdi.GetFontData && gdi.GetFontData(hdc, TAG('h','e','a','d'), 8, &font_id, 4) != 4) font_id = 0;
    auto same = [&](const usp_cache *c) {
        return c->font_id == font_id && !memcmp(&c->lf, &lf, sizeof lf) && c->tm.tmHeight == tm.tmHeight && c->tm.tmAscent == tm.tmAscent && c->tm.tmAveCharWidth == tm.tmAveCharWidth
            && c->tm.tmMaxCharWidth == tm.tmMaxCharWidth && c->tm.tmWeight == tm.tmWeight && c->tm.tmInternalLeading == tm.tmInternalLeading;
    };
    auto take = [&](usp_cache *c) {   /* under caches_lock */
        int prev = c->refs;
        __atomic_store_n(&c->refs, prev + 1, __ATOMIC_RELEASE);
        if (!prev) {
            for (size_t i = 0; i < idle_n; i++) {
                if (idle[i] == c) {
                    if (i + 1 < idle_n) memmove(&idle[i], &idle[i + 1], (idle_n - i - 1) * sizeof(idle[0]));
                    idle_n--;
                    break;
                }
            }
            c->life++;
            usp_live_publish(c);
        }
    };
    usp_cache *picked = nullptr;
    {
        tt::SysvScopedLock l(caches_lock);
        for (usp_cache *c : caches) if (same(c)) { take(c); picked = c; break; }
    }
    if (!picked) {
        /* a new font's tables are read without the global lock: other threads keep using their fonts */
        usp_cache *c = create_cache(hdc, lf, tm);
        if (!c) return E_OUTOFMEMORY;
        c->font_id = font_id;
        bool insert_oom = false;
        {
            tt::SysvScopedLock l(caches_lock);
            for (usp_cache *o : caches)
                if (same(o)) {   /* another thread made it meanwhile */
                    take(o);
                    picked = o;
                    break;
                }
            if (!picked) {
                if (!usp_live_reg(c)) {
                    insert_oom = true;
                } else if (!tt::try_hash_insert_probe(caches)) {
                    usp_live_unreg(c);
                    insert_oom = true;
                } else {
                    caches.insert(c);
                    picked = c;
                }
            }
        }
        if (insert_oom) { destroy_cache(c); return E_OUTOFMEMORY; }
        if (picked != c) destroy_cache(c);
    }
    if (!tt_poke(psc, (void *)picked)) {
        release_cache(picked);
        return E_INVALIDARG;
    }
    *out = picked;
    return S_OK;
}
/* the last reference keeps the cache on a small idle list (ScriptString* and stack-local
 * SCRIPT_CACHEs free theirs after every use); the oldest idle one goes when the list is full */
static WINAPI __attribute__((noinline)) void release_cache(usp_cache *c)
{
    tt::SysvScopedLock l(caches_lock);
    auto it = caches.find(c);
    if (it == caches.end() || c->refs <= 0) return;
    int next = c->refs - 1;
    __atomic_store_n(&c->refs, next, __ATOMIC_RELEASE);
    if (next) return;
    usp_live_unpublish(c);
    if (idle_n < IDLE_MAX) {
        idle[idle_n++] = c;
        return;
    }
    usp_cache *victim = idle[0];
    memmove(&idle[0], &idle[1], (IDLE_MAX - 1) * sizeof(idle[0]));
    idle[IDLE_MAX - 1] = c;
    caches.erase(victim);
    usp_live_unreg(victim);
    l.unlock();
    destroy_cache(victim);
}

/* characters drawn as an invisible blank: controls, joiners, bidi and other format controls */
inline bool zero_width_char(uint32_t c)
{
    if (c < 0x20 || (c >= 0x7F && c < 0xA0)) return true;
    return (c >= 0x200B && c <= 0x200F) || (c >= 0x202A && c <= 0x202E) || (c >= 0x2060 && c <= 0x2069) || c == 0xFEFF;
}
inline bool is_mark(uint32_t c) { int t = u_charType((UChar32)c); return t == U_NON_SPACING_MARK || t == U_ENCLOSING_MARK || t == U_COMBINING_SPACING_MARK; }

/* one shaped glyph before the output conversion: logical order, cluster = first character */
struct sglyph { WORD gid; int cluster; bool mark; int adv, du, dv, dadv; };
using SglyphBuf = UspSmallBuf<sglyph, 256>;

/* the shaping result -> Uniscribe's arrays (glyphs in visual order for RTL runs) */
HRESULT emit(usp_cache *c, const SCRIPT_ANALYSIS_ *psa, const WCHAR *chars, int n, SglyphBuf &gl, int max,
             WORD *out, WORD *logclust, SCRIPT_VISATTR_ *va, int *count)
{
    int ng = (int)gl.size();
    if (ng > max) return E_OUTOFMEMORY;
    if (ng > 65536) return E_OUTOFMEMORY;   /* pwLogClust is a WORD: such a run cannot be described (no wrap) */
    bool rtl = psa->fRTL && !psa->fLogicalOrder;
    if (rtl) std::reverse(gl.begin(), gl.end());
    /* each character's cluster start, then the cluster's glyph range */
    UspSmallBuf<int, 256> start;
    if (!start.fill((size_t)n, 0)) return E_OUTOFMEMORY;
    {
        UspSmallBuf<char, 256> is_start;
        if (!is_start.fill((size_t)n, (char)0)) return E_OUTOFMEMORY;
        for (auto &g : gl) if (g.cluster >= 0 && g.cluster < n) is_start[g.cluster] = 1;
        int cur = 0;
        for (int i = 0; i < n; i++) { if (is_start[i]) cur = i; start[i] = cur; }
    }
    UspSmallBuf<int, 256> lo_of, hi_of;
    if (!lo_of.fill((size_t)n, -1) || !hi_of.fill((size_t)n, -1)) return E_OUTOFMEMORY;
    for (int k = 0; k < ng; k++) {
        int cs = gl[k].cluster;
        if (cs < 0 || cs >= n) continue;
        if (lo_of[cs] < 0) lo_of[cs] = k;
        hi_of[cs] = k;
    }
    for (int i = 0; i < n; i++) {
        int lo = lo_of[start[i]], hi = hi_of[start[i]];
        if (lo < 0) lo = hi = 0;
        logclust[i] = (WORD)(rtl ? hi : lo);
    }
    bool arabic = psa->eScript == SC_ARABIC || psa->eScript == 9 /* Syriac */ || psa->eScript == 65 /* NKo */;
    for (int k = 0; k < ng; k++) {
        const sglyph &g = gl[k];
        SCRIPT_VISATTR_ &v = va[k];
        memset(&v, 0, sizeof v);
        int ci = std::min(std::max(g.cluster, 0), n - 1);
        uint32_t ch = chars[ci];
        bool first = (int)logclust[ci] == k;
        v.fClusterStart = first;
        v.fDiacritic = g.mark;
        v.fZeroWidth = g.mark;
        if (g.mark) v.uJustification = SCRIPT_JUSTIFY_NONE;
        else if (ch == 0x20 || ch == 0xA0 || ch == 0x3000) v.uJustification = arabic ? SCRIPT_JUSTIFY_ARABIC_BLANK : SCRIPT_JUSTIFY_BLANK;
        else v.uJustification = arabic ? SCRIPT_JUSTIFY_ARABIC_NORMAL : SCRIPT_JUSTIFY_CHARACTER;
        out[k] = g.gid;
    }
    /* invisible characters: a zero-width blank (Windows shows them only with fDisplayZWG) */
    for (int i = 0; i < n; i++) {
        /* in a control item every control; elsewhere only the joiners and ZWSP */
        bool joiner = chars[i] >= 0x200B && chars[i] <= 0x200D;
        if (psa->s.fDisplayZWG || !(joiner || (psa->eScript == SC_CONTROL && zero_width_char(chars[i])))) continue;
        int k = logclust[i];
        if (k >= ng) continue;
        bool alone = (i == 0 || logclust[i - 1] != k) && (i + 1 == n || logclust[i + 1] != k);
        if (!alone) continue;
        out[k] = psa->fNoGlyphIndex ? (chars[i] >= 0x200B && chars[i] <= 0x200D ? 0x20 : out[k]) : c->space_glyph;
        if (!psa->fNoGlyphIndex || (chars[i] >= 0x200B && chars[i] <= 0x200D)) va[k].fZeroWidth = 1;
        va[k].uJustification = SCRIPT_JUSTIFY_NONE;
    }
    *count = ng;
    return S_OK;
}
}

namespace {
constexpr int USP_MAX_CHARS = INT_MAX;
constexpr int USP_MAX_RANGES = INT_MAX;
constexpr int USP_MAX_FEATURES = INT_MAX;
struct range_features { int start, end; std::vector<OPENTYPE_FEATURE_RECORD_> recs; };

/* the run's characters as they are shaped: digit substitution, mirroring (fallback shaper only) */
bool prepare_chars(const SCRIPT_ANALYSIS_ *psa, const WCHAR *in, int n, UspSmallBuf<WCHAR, 256> &buf, const WCHAR *&out_ptr)
{
    WCHAR zero = (psa->s.fDigitSubstitute && sc_numeric(psa->eScript)) ? native_zero(scripts[psa->eScript].langid) : 0;
    if (!zero) { out_ptr = in; return true; }
    if (!buf.resize((size_t)n)) return false;
    WCHAR *p = buf.data();
    for (int i = 0; i < n; i++) {
        WCHAR ch = in[i];
        p[i] = (ch >= '0' && ch <= '9') ? (WCHAR)(zero + (ch - '0')) : ch;
    }
    out_ptr = p;
    return true;
}

/* without HarfBuzz: the cmap, mirrored glyphs in RTL runs, Arabic presentation forms (ICU),
 * clusters for surrogate pairs and combining marks */
HRESULT shape_simple(HDC hdc, usp_cache *c, const SCRIPT_ANALYSIS_ *psa, const WCHAR *s, int n, SglyphBuf &gl)
{
    int sc = psa->eScript;
    bool arabic = (sc == SC_ARABIC || sc == SC_PERSIAN || sc == SC_ARABIC_NUM) && !psa->s.fCharShape;
    /* Visual-LTR Arabic (!fRTL): reverse into logical order for ICU shaping, then reverse glyphs back (matches HarfBuzz). */
    bool rev_arabic = arabic && !psa->fRTL && n > 1;
    UspSmallBuf<WCHAR, 256> src;
    if (!src.resize((size_t)n)) return E_OUTOFMEMORY;
    if (n) memcpy(src.data(), s, (size_t)n * sizeof(WCHAR));
    if (rev_arabic) {
        std::reverse(src.begin(), src.end());
        for (int j = 0; j + 1 < n; j++)
            if (is_low(src[j]) && is_high(src[j + 1])) { std::swap(src[j], src[j + 1]); j++; }
    }
    UspSmallBuf<WCHAR, 256> shaped;
    if (!shaped.resize((size_t)n)) return E_OUTOFMEMORY;
    if (n) memcpy(shaped.data(), src.data(), (size_t)n * sizeof(WCHAR));
    if (arabic) {
        UErrorCode err = U_ZERO_ERROR;
        UspSmallBuf<UChar, 256> tmp;
        if (!tmp.resize((size_t)n)) return E_OUTOFMEMORY;
        int r = u_shapeArabic((const UChar *)src.data(), n, tmp.data(), n, U_SHAPE_LETTERS_SHAPE | U_SHAPE_LENGTH_FIXED_SPACES_NEAR | U_SHAPE_TEXT_DIRECTION_LOGICAL, &err);
        if (U_SUCCESS(err) && r == n) for (int i = 0; i < n; i++) shaped[i] = (WCHAR)tmp[i];
    }
    if (!gl.ensure_cap((size_t)n)) return E_OUTOFMEMORY;
    auto extend_tail_cluster = [&](int cl) {
        int base_cl = gl.back().cluster;
        for (size_t k = gl.size(); k > 0 && gl[k - 1].cluster == base_cl; k--) gl[k - 1].cluster = cl;
    };
    for (int i = 0; i < n; ) {
        uint32_t ch = pair_at(src.data(), i, n);
        int used = ch ? 2 : 1;
        if (!ch) ch = shaped[i];
        if (psa->fRTL && !psa->s.fInhibitSymSwap) ch = (uint32_t)u_charMirror((UChar32)ch);
        /* an alef the lam-alef ligature absorbed */
        if (shaped[i] == 0x20 && src[i] != 0x20 && !gl.empty()) {
            if (rev_arabic) extend_tail_cluster((n - 1) - (i + used - 1));
            i += used;
            continue;
        }
        bool mark = is_mark(ch) && !gl.empty();
        WORD g;
        if (c->sfnt) {
            g = cmap_lookup(c, ch);
            if (!g && shaped[i] != src[i]) g = cmap_lookup(c, src[i]);   /* the font lacks the presentation form */
        } else {
            HRESULT hr = gdi_glyph_lookup(hdc, c, ch, &g);
            if (hr != S_OK) return hr;
        }
        int cl = rev_arabic ? (n - 1) - (i + used - 1) : i;
        sglyph sg = { g, cl, mark, 0, 0, 0, 0 };
        if (mark) {
            if (rev_arabic) extend_tail_cluster(cl);
            else sg.cluster = gl.back().cluster;
        }
        if (!gl.push_back(sg)) return E_OUTOFMEMORY;
        i += used;
    }
    if (rev_arabic) std::reverse(gl.begin(), gl.end());
    return S_OK;
}

/* the fallback shaper's standard ligatures (GSUB 'liga' and 'clig', ligature substitutions) for
 * scripts without complex shaping, as HarfBuzz and Uniscribe apply them: x86 without HarfBuzz lays
 * out Latin text like x86-64. The ligature keeps the first character's cluster. */
void gsub_ligate(usp_cache *c, ULONG script, SglyphBuf &gl)
{
    const std::vector<uint8_t> *tp = layout_tables(c, 0);
    if (!tp || gl.size() < 2) return;
    const std::vector<uint8_t> &t = *tp;
    static const ULONG want[] = { TAG('l','i','g','a'), TAG('c','l','i','g') };
    std::vector<unsigned> lookups;
    gsub_lookups(t, script, 0, true, want, 2, lookups);
    int budget = 1 << 20;   /* ligature candidates tried: bounded for hostile fonts */
    for (unsigned li : lookups)
        gsub_subtables(t, li, 4, [&](size_t st) {
            if (be16(t, st) != 1) return true;
            size_t cov = off_add(st, be16(t, st + 2));
            unsigned nsets = be16(t, st + 4);
            SglyphBuf out;
            if (!out.ensure_cap(gl.size())) return false;
            for (size_t i = 0; i < gl.size(); ) {
                int ci = gl[i].mark ? -1 : coverage_index(t, cov, gl[i].gid);
                bool done = false;
                if (ci >= 0 && (unsigned)ci < nsets) {
                    size_t set = st + be16(t, st + 6 + (size_t)ci * 2);
                    for (unsigned k = 0, nl = be16(t, set); k < nl && !done && budget > 0 && in_table(t, set + 2 + (size_t)k * 2, 2); k++) {
                        size_t lig = set + be16(t, set + 2 + (size_t)k * 2);
                        unsigned comps = be16(t, lig + 2);
                        budget--;
                        if (comps < 2 || i + comps > gl.size() || !in_table(t, lig + 4, (size_t)(comps - 1) * 2)) continue;
                        unsigned m = 1;
                        while (m < comps && !gl[i + m].mark && gl[i + m].gid == be16(t, lig + 4 + (size_t)(m - 1) * 2)) m++;
                        if (m < comps) continue;
                        sglyph g = gl[i];
                        g.gid = (WORD)be16(t, lig);
                        if (!out.push_back(g)) return false;
                        i += comps; done = true;
                    }
                }
                if (!done) { if (!out.push_back(gl[i++])) return false; }
            }
            if (!gl.resize(out.size())) return false;
            if (!out.empty()) memcpy(gl.data(), out.data(), out.size() * sizeof(sglyph));
            return budget > 0;
        });
}

#ifdef USP_HB
pthread_key_t usp_hb_buf_key;
bool usp_hb_buf_key_ok = false;
pthread_once_t usp_hb_buf_key_once = PTHREAD_ONCE_INIT;
void usp_hb_buf_dtor(void *p)
{
    if (p && hbp) hb.buffer_destroy((hb_buffer_t *)p);
}
void usp_hb_buf_key_init(void)
{
    usp_hb_buf_key_ok = (pthread_key_create(&usp_hb_buf_key, usp_hb_buf_dtor) == 0);
}
inline hb_tag_t hbtag(ULONG t) { return __builtin_bswap32(t); }
bool shape_hb(usp_cache *c, const SCRIPT_ANALYSIS_ *psa, ULONG script_tag, ULONG lang_tag, const WCHAR *s, int n,
              const std::vector<range_features> &ranges, bool plain, SglyphBuf &gl)
{
    pthread_once(&usp_hb_buf_key_once, usp_hb_buf_key_init);
    hb_buffer_t *b = nullptr;
    if (usp_hb_buf_key_ok) {
        b = (hb_buffer_t *)pthread_getspecific(usp_hb_buf_key);
        if (b) {
            pthread_setspecific(usp_hb_buf_key, nullptr);   /* clear TLS ptr before use/destroy */
            hb.buffer_reset(b);
        }
    }
    if (!b) {
        b = hb.buffer_create();
        if (!b) return false;
    }
    struct HbBufGuard {
        hb_buffer_t *b;
        bool cacheable;
        ~HbBufGuard()
        {
            if (!b) return;
            if (cacheable && usp_hb_buf_key_ok && !pthread_getspecific(usp_hb_buf_key)) {
                if (pthread_setspecific(usp_hb_buf_key, b) == 0) return;
            }
            hb.buffer_destroy(b);
        }
    } bg{ b, n <= 4096 };
    hb.buffer_add_utf16(b, (const uint16_t *)s, n, 0, n);
    hb.buffer_set_cluster_level(b, HB_BUFFER_CLUSTER_LEVEL_MONOTONE_CHARACTERS);
    if (!script_tag) script_tag = scripts[psa->eScript].tag;
    if (script_tag) hb.buffer_set_script(b, hb.ot_tag_to_script(hbtag(script_tag)));
    if (lang_tag) hb.buffer_set_language(b, hb.ot_tag_to_language(hbtag(lang_tag)));
    hb.buffer_guess_segment_properties(b);
    hb.buffer_set_direction(b, psa->fRTL ? HB_DIRECTION_RTL : HB_DIRECTION_LTR);
    UspSmallBuf<hb_feature_t, 32> feats;
    if (psa->s.fInhibitLigate) {
        if (!feats.push_back({ HB_TAG('l','i','g','a'), 0, 0, (unsigned)-1 }) ||
            !feats.push_back({ HB_TAG('c','l','i','g'), 0, 0, (unsigned)-1 })) return false;
    }
    if (plain) {
        /* scripts without complex shaping: Uniscribe's standard ligatures, but no kerning or
         * contextual alternates, so the advances are GDI's (GetTextExtentPoint) */
        if (!feats.push_back({ HB_TAG('k','e','r','n'), 0, 0, (unsigned)-1 }) ||
            !feats.push_back({ HB_TAG('c','a','l','t'), 0, 0, (unsigned)-1 }) ||
            !feats.push_back({ HB_TAG('r','c','l','t'), 0, 0, (unsigned)-1 })) return false;
    }
    for (const range_features &r : ranges)
        for (const OPENTYPE_FEATURE_RECORD_ &rec : r.recs) {
            if (!feats.push_back({ hbtag(rec.tagFeature), (uint32_t)rec.lParameter, (unsigned)r.start, (unsigned)r.end }))
                return false;
        }
    hb.shape(c->font, b, feats.empty() ? nullptr : feats.data(), (unsigned)feats.size());
    unsigned cnt = 0, pcnt = 0;
    hb_glyph_info_t *info = hb.buffer_get_glyph_infos(b, &cnt);
    hb_glyph_position_t *pos = hb.buffer_get_glyph_positions(b, &pcnt);
    if (cnt > 4096u) bg.cacheable = false;
    if (!gl.ensure_cap(cnt)) return false;
    for (unsigned k = 0; k < cnt; k++) {
        sglyph g;
        g.gid = (WORD)info[k].codepoint;
        g.cluster = (int)info[k].cluster;
        g.mark = hb.ot_layout_get_glyph_class(c->face, info[k].codepoint) == HB_OT_LAYOUT_GLYPH_CLASS_MARK;
        g.adv = pos[k].x_advance; g.du = pos[k].x_offset; g.dv = pos[k].y_offset;
        g.dadv = pos[k].x_advance - hb.font_get_glyph_h_advance(c->font, info[k].codepoint);
        /* format controls in a text item: the font's own glyph, as GDI maps them */
        uint32_t ch = g.cluster >= 0 && g.cluster < n ? s[g.cluster] : 0;
        if (ch >= 0x200E && zero_width_char(ch) && psa->eScript != SC_CONTROL) { g.gid = cmap_lookup(c, ch); g.adv = g.du = g.dv = g.dadv = 0; }
        if (!gl.push_back(g)) return false;
    }
    /* HarfBuzz returns RTL runs in visual order: back to logical, emit() reverses again */
    if (psa->fRTL) std::reverse(gl.begin(), gl.end());
    /* combining marks and the second half of a pair belong to the preceding cluster */
    for (size_t k = 1; k < gl.size(); k++) {
        int ci = gl[k].cluster;
        if (ci > 0 && ci < n && ci != gl[k - 1].cluster && (is_mark(s[ci]) || is_low(s[ci]))) {
            int to = gl[k - 1].cluster;
            for (size_t q = k; q < gl.size() && gl[q].cluster == ci; q++) gl[q].cluster = to;
        }
    }
    return true;
}
#endif

bool usp_buf_r(const void *p, int n, size_t elem)
{
    if (n == 0) return true;
    if (!p || n < 0 || (size_t)n > SIZE_MAX / elem) return false;
    return tt_mem_readable(p, (size_t)n * elem);
}
bool usp_buf_w(void *p, int n, size_t elem)
{
    if (n == 0) return true;
    if (!p || n < 0 || (size_t)n > SIZE_MAX / elem) return false;
    return tt_mem_writable(p, (size_t)n * elem);
}

/* the common part of ScriptShape and ScriptShapeOpenType (guest I/O stays off c->lock) */
HRESULT shape(HDC hdc, void **psc, SCRIPT_ANALYSIS_ *psa, ULONG script_tag, ULONG lang_tag, const std::vector<range_features> &ranges,
              const WCHAR *chars_local, int n, int max, WORD *out, WORD *logclust, SCRIPT_VISATTR_ *va_guest,
              std::vector<SCRIPT_VISATTR_> *va_local_out, int *count, void *gp_guest = nullptr, size_t gp_elem = 0)
{
    usp_cache *c;
    HRESULT hr = get_cache(hdc, psc, &c);
    if (hr != S_OK) return hr;
    if (n > max) return E_OUTOFMEMORY;
    SCRIPT_ANALYSIS_ sa_local = {};
    if (!tt_peek_copy(&sa_local, psa, sizeof(sa_local))) return E_INVALIDARG;
    sa_local.eScript = (WORD)sc_clamp(sa_local.eScript);
    UspSmallBuf<WORD, 256> local_out, local_logclust;
    UspSmallBuf<SCRIPT_VISATTR_, 256> local_va;
    int ng = 0;
    {
        tt::SysvScopedLock l(c->lock);
        if (!c->sfnt && !sa_local.fNoGlyphIndex && !gdi.GetGlyphIndicesW) sa_local.fNoGlyphIndex = 1;
        UspSmallBuf<WCHAR, 256> s_buf;
        const WCHAR *s = chars_local;
        if (!prepare_chars(&sa_local, chars_local, n, s_buf, s)) { l.unlock(); (void)tt_poke_copy(psa, &sa_local, sizeof(sa_local)); return E_OUTOFMEMORY; }
        SglyphBuf gl;
        if (sa_local.fNoGlyphIndex) {
            if (!gl.ensure_cap((size_t)n)) { l.unlock(); (void)tt_poke_copy(psa, &sa_local, sizeof(sa_local)); return E_OUTOFMEMORY; }
            for (int i = 0; i < n; i++) {
                WCHAR ch = s[i];
                if (sa_local.fRTL && !sa_local.s.fInhibitSymSwap) ch = (WCHAR)u_charMirror(ch);
                if (!gl.push_back({ ch, i, false, 0, 0, 0, 0 })) { l.unlock(); (void)tt_poke_copy(psa, &sa_local, sizeof(sa_local)); return E_OUTOFMEMORY; }
            }
        } else {
            /* Latin, Greek, Cyrillic, CJK...: no kerning (HarfBuzz) and the same ligatures without HarfBuzz */
            bool plain = !sc_complex(sa_local.eScript);
#ifdef USP_HB
            if (c->font) {
                if (!shape_hb(c, &sa_local, script_tag, lang_tag, s, n, ranges, plain, gl)) { l.unlock(); (void)tt_poke_copy(psa, &sa_local, sizeof(sa_local)); return E_OUTOFMEMORY; }
            } else
#endif
            {
                if ((hr = shape_simple(hdc, c, &sa_local, s, n, gl)) != S_OK) { l.unlock(); (void)tt_poke_copy(psa, &sa_local, sizeof(sa_local)); return hr; }
                if (plain && c->sfnt && !sa_local.s.fInhibitLigate) gsub_ligate(c, script_tag ? script_tag : scripts[sa_local.eScript].tag, gl);
            }
            /* a complex script the font has no glyphs for: the caller falls back to another font */
            if (sc_complex(sa_local.eScript) && sa_local.eScript != SC_CONTROL && sa_local.eScript != SC_SURROGATES) {
                bool any = false, real = false;
                for (auto &g : gl) {
                    uint32_t ch = s[std::min(std::max(g.cluster, 0), n - 1)];
                    if (zero_width_char(ch) || ch == 0x20) continue;
                    real = true;
                    if (g.gid) { any = true; break; }
                }
                if (real && !any) { l.unlock(); (void)tt_poke_copy(psa, &sa_local, sizeof(sa_local)); return USP_E_SCRIPT_NOT_IN_FONT; }
            }
        }
        /* Win11 ABI: pwLogClust elements are 16-bit WORD glyph indices (0..65535); runs >65536 cannot be represented (tests/usp10.c). */
        if (gl.size() > 65536 || (int)gl.size() > max) { l.unlock(); (void)tt_poke_copy(psa, &sa_local, sizeof(sa_local)); return E_OUTOFMEMORY; }
        if (!local_out.resize(gl.size()) || !local_logclust.resize((size_t)n) || !local_va.resize(gl.size())) {
            l.unlock(); (void)tt_poke_copy(psa, &sa_local, sizeof(sa_local)); return E_OUTOFMEMORY;
        }
        hr = emit(c, &sa_local, s, n, gl, max, local_out.data(), local_logclust.data(), local_va.data(), &ng);
        if (hr != S_OK) { l.unlock(); (void)tt_poke_copy(psa, &sa_local, sizeof(sa_local)); return hr; }
        /* remember the GPOS adjustments for ScriptPlace on these glyphs */
        bool pos = false;
        for (auto &g : gl) if (g.dadv || g.du || g.dv) { pos = true; break; }
        if (pos && !sa_local.fNoGlyphIndex) {
            if (c->runs.size() >= 4096 || c->runs_glyphs >= (1u << 20)) { c->runs_old.swap(c->runs); c->runs.clear(); c->runs_glyphs = 0; }
            uint64_t key = run_key(local_out.data(), ng, sa_local.fRTL);
            c->runs_old.erase(key);
            auto it_run = c->runs.find(key);
            if (it_run != c->runs.end()) {
                place_run &r = it_run->second;
                if (tt::try_vec_grow(r.glyphs, (size_t)ng) &&
                    tt::try_vec_grow(r.dadv, gl.size()) &&
                    tt::try_vec_grow(r.du, gl.size()) &&
                    tt::try_vec_grow(r.dv, gl.size())) {
                    c->runs_glyphs += (size_t)ng;
                    r.glyphs.assign(local_out.data(), local_out.data() + ng);
                    r.dadv.resize(gl.size()); r.du.resize(gl.size()); r.dv.resize(gl.size());
                    for (size_t k = 0; k < gl.size(); k++) { r.dadv[k] = gl[k].dadv; r.du[k] = gl[k].du; r.dv[k] = gl[k].dv; }
                    r.rtl = sa_local.fRTL;
                } else {
                    c->runs.erase(it_run);
                }
            } else {
                place_run fresh;
                if (tt::try_vec_grow(fresh.glyphs, (size_t)ng) &&
                    tt::try_vec_grow(fresh.dadv, gl.size()) &&
                    tt::try_vec_grow(fresh.du, gl.size()) &&
                    tt::try_vec_grow(fresh.dv, gl.size())) {
                    fresh.glyphs.assign(local_out.data(), local_out.data() + ng);
                    fresh.dadv.resize(gl.size()); fresh.du.resize(gl.size()); fresh.dv.resize(gl.size());
                    for (size_t k = 0; k < gl.size(); k++) { fresh.dadv[k] = gl[k].dadv; fresh.du[k] = gl[k].du; fresh.dv[k] = gl[k].dv; }
                    fresh.rtl = sa_local.fRTL;
                    if (tt::try_hash_insert_probe(c->runs)) {
                        c->runs.emplace(key, std::move(fresh));
                        c->runs_glyphs += (size_t)ng;
                    }
                }
            }
        } else if (!sa_local.fNoGlyphIndex && (!c->runs.empty() || !c->runs_old.empty())) {
            /* the same glyphs shaped again without adjustments (other features): no stale ones */
            uint64_t key = run_key(local_out.data(), ng, sa_local.fRTL);
            c->runs.erase(key); c->runs_old.erase(key);
        }
    }
    if (!usp_buf_w(out, ng, sizeof(WORD)) || !usp_buf_w(logclust, n, sizeof(WORD)) ||
        (va_guest && !usp_buf_w(va_guest, ng, sizeof(*va_guest))) ||
        (gp_guest && !usp_buf_w(gp_guest, ng, gp_elem)))
        return E_INVALIDARG;
    if (!tt_poke_copy(psa, &sa_local, sizeof(sa_local)) ||
        (ng && !tt_poke_copy(out, local_out.data(), (size_t)ng * sizeof(WORD))) ||
        (n && !tt_poke_copy(logclust, local_logclust.data(), (size_t)n * sizeof(WORD))) ||
        (va_guest && ng && !tt_poke_copy(va_guest, local_va.data(), (size_t)ng * sizeof(*va_guest))))
        return E_INVALIDARG;
    if (va_local_out) {
        if (!usp_vec_resize(*va_local_out, (size_t)ng)) return E_OUTOFMEMORY;
        if (ng) memcpy(va_local_out->data(), local_va.data(), (size_t)ng * sizeof(*va_guest));
    }
    if (!tt_poke_copy(count, &ng, sizeof(ng))) return E_INVALIDARG;
    return S_OK;
}

HRESULT place(HDC hdc, void **psc, const WORD *glyphs, int n, const SCRIPT_VISATTR_ *va, size_t va_stride, SCRIPT_ANALYSIS_ *psa,
              int *adv, GOFFSET_ *off, ABC_ *abc_out)
{
    if (n > USP_MAX_CHARS) return E_OUTOFMEMORY;
    usp_cache *c;
    HRESULT hr = get_cache(hdc, psc, &c);
    if (hr != S_OK) return hr;
    SCRIPT_ANALYSIS_ sa_local = {};
    tt_read_once(sa_local, psa);
    tt::guest_array<WORD, 64> gl_local((size_t)n);
    tt::guest_array<uint8_t, 64> zw_local((size_t)n);
    tt::guest_array<ABC_, 64> abc((size_t)n);
    tt::guest_array<int, 64> adv_local((size_t)n);
    tt::guest_array<GOFFSET_, 64> off_local((size_t)n);
    if (n && (!gl_local.p || !zw_local.p || !abc.p || !adv_local.p || !off_local.p)) return E_OUTOFMEMORY;
    if (n) {
        memcpy(gl_local.p, glyphs, (size_t)n * sizeof(WORD));
        for (int i = 0; i < n; i++) {
            const SCRIPT_VISATTR_ *v = (const SCRIPT_VISATTR_ *)((const BYTE *)va + (size_t)i * va_stride);
            zw_local.p[i] = v->fZeroWidth ? 1 : 0;
        }
    }
    ABC_ total = {};
    {
        tt::SysvScopedLock l(c->lock);
        if (sa_local.fNoGlyphIndex) {
            for (int i = 0; i < n; i++) if ((hr = char_abc(hdc, c, gl_local.p[i], &abc.p[i])) != S_OK) return hr;
        } else if (n && (hr = glyph_abcs(hdc, c, gl_local.p, n, abc.p)) != S_OK) return hr;
        const place_run *run = nullptr;
        if (n && !sa_local.fNoGlyphIndex) {
            uint64_t key = run_key(gl_local.p, n, sa_local.fRTL);
            for (auto *m : { &c->runs, &c->runs_old }) {
                auto it = m->find(key);
                if (it != m->end() && (int)it->second.glyphs.size() == n && !memcmp(it->second.glyphs.data(), gl_local.p, (size_t)n * sizeof(WORD))) { run = &it->second; break; }
            }
        }
        double scale = c->upem ? (double)c->ppem / c->upem : 0;
        for (int i = 0; i < n; i++) {
            int a = abc.p[i].abcA + (int)abc.p[i].abcB + abc.p[i].abcC;
            off_local.p[i].du = off_local.p[i].dv = 0;
            if (run) {
                a += (int)lround(run->dadv[i] * scale);
                off_local.p[i].du = lround(run->du[i] * scale);
                off_local.p[i].dv = lround(run->dv[i] * scale);
            }
            if (zw_local.p[i]) { a = 0; abc.p[i] = {}; }
            adv_local.p[i] = a;
            if (abc_out) { total.abcA += abc.p[i].abcA; total.abcB += abc.p[i].abcB; total.abcC += abc.p[i].abcC; }
        }
    }
    if (n) {
        memcpy(adv, adv_local.p, (size_t)n * sizeof(int));
        memcpy(off, off_local.p, (size_t)n * sizeof(GOFFSET_));
    }
    if (abc_out) *abc_out = total;
    return S_OK;
}
}

static WINAPI __attribute__((noinline)) HRESULT script_shape_ms(HDC hdc, void **psc, const WCHAR *chars, int n, int max, SCRIPT_ANALYSIS_ *psa, WORD *out, WORD *logclust,
                                                                SCRIPT_VISATTR_ *va, int *count)
{
    if (!tt_mem_writable(psc, sizeof(*psc)) || !tt_mem_writable(psa, sizeof(*psa)) || !tt_mem_writable(count, sizeof(*count))) return E_INVALIDARG;
    if (!usp_buf_r(chars, n, sizeof(WCHAR))) return E_INVALIDARG;
    if (!logclust) { usp_cache *c; HRESULT hr = get_cache(hdc, psc, &c); return hr != S_OK ? hr : E_FAIL_; }
    int min_out = std::min(max, n);
    if (!usp_buf_w(logclust, n, sizeof(WORD)) || !usp_buf_w(out, min_out, sizeof(WORD)) || !usp_buf_w(va, min_out, sizeof(*va))) return E_INVALIDARG;
    if (n > USP_MAX_CHARS) return E_OUTOFMEMORY;
    tt::guest_array<WCHAR, 256> in_chars((size_t)n);
    if (!in_chars.p) return E_OUTOFMEMORY;
    memcpy(in_chars.p, chars, (size_t)n * sizeof(WCHAR));
    return shape(hdc, psc, psa, 0, 0, {}, in_chars.p, n, max, out, logclust, va, nullptr, count);
}
static WINAPI TT_NOSP HRESULT tt_ScriptShape(HDC hdc, void **psc, const WCHAR *chars, int n, int max, SCRIPT_ANALYSIS_ *psa, WORD *out, WORD *logclust,
                                             SCRIPT_VISATTR_ *va, int *count)
{
    if (!psc || !psa || !chars || n <= 0 || max < 0 || !out || !va || !count) return E_INVALIDARG;
    return script_shape_ms(hdc, psc, chars, n, max, psa, out, logclust, va, count);
}
static WINAPI __attribute__((noinline)) HRESULT script_shape_ot_ms(HDC hdc, void **psc, SCRIPT_ANALYSIS_ *psa, ULONG tag_script, ULONG tag_lang, int *range_chars,
                                                                   TEXTRANGE_PROPERTIES_ **range_props, int nranges, const WCHAR *chars, int n, int max, WORD *logclust,
                                                                   SCRIPT_CHARPROP_ *char_props, WORD *out, SCRIPT_GLYPHPROP_ *glyph_props, int *count)
{
    if (!tt_mem_writable(psc, sizeof(*psc))) return E_INVALIDARG;
    if (!psa || !chars || n <= 0 || max < 0 || !out || !char_props || !glyph_props || !count || nranges < 0) { tt_set_last_error(0); return E_INVALIDARG; }
    if (!tt_mem_writable(psa, sizeof(*psa)) || !tt_mem_writable(count, sizeof(*count)) || !usp_buf_r(chars, n, sizeof(WCHAR)) || !usp_buf_w(char_props, n, sizeof(*char_props))) { tt_set_last_error(0); return E_INVALIDARG; }
    if (!logclust) { usp_cache *c; HRESULT hr = get_cache(hdc, psc, &c); return hr != S_OK ? hr : E_FAIL_; }
    int min_out = std::min(max, n);
    if (!usp_buf_w(logclust, n, sizeof(WORD)) || !usp_buf_w(out, min_out, sizeof(WORD)) || !usp_buf_w(glyph_props, min_out, sizeof(*glyph_props))) { tt_set_last_error(0); return E_INVALIDARG; }
    if (nranges && (!usp_buf_r(range_chars, nranges, sizeof(int)) || !usp_buf_r(range_props, nranges, sizeof(*range_props)))) { tt_set_last_error(0); return E_INVALIDARG; }
    if (n > USP_MAX_CHARS || nranges > USP_MAX_RANGES) return E_OUTOFMEMORY;
    std::vector<range_features> ranges;
    int total_feats = 0;
    for (int i = 0, at = 0; i < nranges; i++) {
        int len = 0;
        tt_read_once(len, range_chars + i);
        if (len < 0 || len > INT_MAX - at) return E_INVALIDARG;
        TEXTRANGE_PROPERTIES_ *rp_ptr = nullptr;
        tt_read_once(rp_ptr, range_props + i);
        if (rp_ptr) {
            if (!tt_mem_readable(rp_ptr, sizeof(*rp_ptr))) return E_INVALIDARG;
            TEXTRANGE_PROPERTIES_ rp = {};
            tt_read_once(rp, rp_ptr);
            if (rp.cotfRecords > 0 && rp.potfRecords) {
                if (!usp_buf_r(rp.potfRecords, rp.cotfRecords, sizeof(*rp.potfRecords))) return E_INVALIDARG;
                if (rp.cotfRecords > USP_MAX_FEATURES - total_feats) return E_OUTOFMEMORY;
                range_features rf;
                rf.start = at;
                rf.end = at + len;
                if (!tt::try_vec_grow(rf.recs, (size_t)rp.cotfRecords) || !tt::try_vec_grow(ranges, ranges.size() + 1)) return E_OUTOFMEMORY;
                rf.recs.resize((size_t)rp.cotfRecords);
                if (!tt_peek_copy(rf.recs.data(), rp.potfRecords, (size_t)rp.cotfRecords * sizeof(*rp.potfRecords))) return E_INVALIDARG;
                total_feats += rp.cotfRecords;
                ranges.push_back(std::move(rf));
            }
        }
        at += len;
    }
    tt::guest_array<WCHAR, 256> in_chars((size_t)n);
    if (!in_chars.p) return E_OUTOFMEMORY;
    if (!tt_peek_copy(in_chars.p, chars, (size_t)n * sizeof(WCHAR))) return E_INVALIDARG;
    std::vector<SCRIPT_VISATTR_> va;
    int ng = 0;
    HRESULT hr = shape(hdc, psc, psa, tag_script, tag_lang, ranges, in_chars.p, n, max, out, logclust, nullptr, &va, &ng, glyph_props, sizeof(*glyph_props));
    if (hr != S_OK) return hr;
    for (int k = 0; k < ng; k++) { glyph_props[k].sva = va[(size_t)k]; glyph_props[k].reserved = 0; }
    /* Windows marks the spaces of complex scripts (outside Arabic) as able to stand alone */
    SCRIPT_ANALYSIS_ sa_cur = {};
    tt_read_once(sa_cur, psa);
    for (int i = 0; i < n; i++) {
        char_props[i].fCanGlyphAlone = in_chars.p[i] == 0x20 && sc_complex(sa_cur.eScript) && sa_cur.eScript != SC_ARABIC && sa_cur.eScript != SC_CONTROL;
        char_props[i].reserved = 0;
    }
    *count = ng;
    return S_OK;
}
static WINAPI TT_NOSP HRESULT tt_ScriptShapeOpenType(HDC hdc, void **psc, SCRIPT_ANALYSIS_ *psa, ULONG tag_script, ULONG tag_lang, int *range_chars,
                                                     TEXTRANGE_PROPERTIES_ **range_props, int nranges, const WCHAR *chars, int n, int max, WORD *logclust,
                                                     SCRIPT_CHARPROP_ *char_props, WORD *out, SCRIPT_GLYPHPROP_ *glyph_props, int *count)
{
    if (!psc) return E_INVALIDARG;
    return script_shape_ot_ms(hdc, psc, psa, tag_script, tag_lang, range_chars, range_props, nranges,
                              chars, n, max, logclust, char_props, out, glyph_props, count);
}
static WINAPI __attribute__((noinline)) HRESULT script_place_ms(HDC hdc, void **psc, const WORD *glyphs, int n, const SCRIPT_VISATTR_ *va, SCRIPT_ANALYSIS_ *psa,
                                                                int *adv, GOFFSET_ *off, ABC_ *abc)
{
    if (!tt_mem_writable(psc, sizeof(*psc)) || !tt_mem_readable(psa, sizeof(*psa)) || !usp_buf_r(glyphs, n, sizeof(WORD)) ||
        !usp_buf_r(va, n, sizeof(*va)) || !usp_buf_w(adv, n, sizeof(int)) || !usp_buf_w(off, n, sizeof(*off)) ||
        (abc && !tt_mem_writable(abc, sizeof(*abc))))
        return E_INVALIDARG;
    if (n > USP_MAX_CHARS) return E_OUTOFMEMORY;
    return place(hdc, psc, glyphs, n, va, sizeof *va, psa, adv, off, abc);
}
static WINAPI TT_NOSP HRESULT tt_ScriptPlace(HDC hdc, void **psc, const WORD *glyphs, int n, const SCRIPT_VISATTR_ *va, SCRIPT_ANALYSIS_ *psa,
                                             int *adv, GOFFSET_ *off, ABC_ *abc)
{
    if (!psc || !psa || !va || !adv || !off || n < 0 || (n && !glyphs)) return E_INVALIDARG;
    return script_place_ms(hdc, psc, glyphs, n, va, psa, adv, off, abc);
}
static WINAPI __attribute__((noinline)) HRESULT script_place_ot_ms(HDC hdc, void **psc, SCRIPT_ANALYSIS_ *psa, ULONG tag_script, ULONG tag_lang, int *range_chars,
                                                                   TEXTRANGE_PROPERTIES_ **range_props, int nranges, const WCHAR *chars, WORD *logclust,
                                                                   SCRIPT_CHARPROP_ *char_props, int nchars, const WORD *glyphs, const SCRIPT_GLYPHPROP_ *glyph_props,
                                                                   int n, int *adv, GOFFSET_ *off, ABC_ *abc)
{
    if (!tt_mem_writable(psc, sizeof(*psc))) return E_INVALIDARG;
    if (!psa || !glyph_props || !adv || !off || n < 0 || (n && !glyphs)) { tt_set_last_error(0); return E_INVALIDARG; }
    if (!tt_mem_readable(psa, sizeof(*psa)) || !usp_buf_r(glyphs, n, sizeof(WORD)) || !usp_buf_r(glyph_props, n, sizeof(*glyph_props)) ||
        !usp_buf_w(adv, n, sizeof(int)) || !usp_buf_w(off, n, sizeof(*off)) || (abc && !tt_mem_writable(abc, sizeof(*abc)))) {
        tt_set_last_error(0);
        return E_INVALIDARG;
    }
    if (n > USP_MAX_CHARS) return E_OUTOFMEMORY;
    return place(hdc, psc, glyphs, n, &glyph_props[0].sva, sizeof *glyph_props, psa, adv, off, abc);
}
static WINAPI TT_NOSP HRESULT tt_ScriptPlaceOpenType(HDC hdc, void **psc, SCRIPT_ANALYSIS_ *psa, ULONG tag_script, ULONG tag_lang, int *range_chars,
                                                     TEXTRANGE_PROPERTIES_ **range_props, int nranges, const WCHAR *chars, WORD *logclust,
                                                     SCRIPT_CHARPROP_ *char_props, int nchars, const WORD *glyphs, const SCRIPT_GLYPHPROP_ *glyph_props,
                                                     int n, int *adv, GOFFSET_ *off, ABC_ *abc)
{
    if (!psc) return E_INVALIDARG;
    return script_place_ot_ms(hdc, psc, psa, tag_script, tag_lang, range_chars, range_props, nranges,
                              chars, logclust, char_props, nchars, glyphs, glyph_props, n, adv, off, abc);
}

static WINAPI TT_NOSP HRESULT tt_ScriptFreeCache(void **psc)
{
    if (!psc || !usp_peek_writable(psc, sizeof(*psc))) return E_INVALIDARG;
    void *cur = nullptr;
    if (!tt_peek_ptr(psc, &cur)) return E_INVALIDARG;
    if (cur) release_cache((usp_cache *)cur);
    *psc = nullptr;
    return S_OK;
}
static WINAPI TT_NOSP HRESULT tt_ScriptCacheGetHeight(HDC hdc, void **psc, LONG *height)
{
    if (!psc || !height) return E_INVALIDARG;
    usp_cache *c;
    HRESULT hr = get_cache(hdc, psc, &c);
    if (hr != S_OK) return hr;
    LONG h = c->tm.tmHeight;
    usp_guest_write(height, &h, sizeof h);
    return S_OK;
}
static WINAPI TT_NOSP HRESULT tt_ScriptGetFontProperties(HDC hdc, void **psc, SCRIPT_FONTPROPERTIES_ *fp)
{
    if (!psc || !fp) return E_INVALIDARG;
    usp_cache *c;
    HRESULT hr = get_cache(hdc, psc, &c);
    if (hr != S_OK) return hr;
    int cb = 0;
    usp_guest_read(&cb, &fp->cBytes, sizeof cb);
    if (cb != (int)sizeof *fp) return E_INVALIDARG;
    usp_guest_write(fp, &c->fp, sizeof *fp);
    return S_OK;
}
static WINAPI __attribute__((noinline)) HRESULT script_get_glyph_abc_ms(HDC hdc, void **psc, WORD glyph, ABC_ *abc)
{
    usp_cache *c;
    HRESULT hr = get_cache(hdc, psc, &c);
    if (hr != S_OK) return hr;
    ABC_ got;   /* the program's memory only without the lock */
    { tt::SysvScopedLock l(c->lock); hr = glyph_abcs(hdc, c, &glyph, 1, &got); }
    if (hr == S_OK) tt_guest_write(abc, &got, sizeof got);
    return hr;
}
static WINAPI TT_NOSP HRESULT tt_ScriptGetGlyphABCWidth(HDC hdc, void **psc, WORD glyph, ABC_ *abc)
{
    if (!psc || !abc) return E_INVALIDARG;
    return script_get_glyph_abc_ms(hdc, psc, glyph, abc);
}
/* the font's own mapping, no shaping and no special cases for control characters */
static WINAPI __attribute__((noinline)) HRESULT script_get_cmap_ms(HDC hdc, void **psc, const WCHAR *chars, int n, DWORD flags, WORD *out)
{
    size_t bytes = 0;
    if (n > 0) {
        if (!tt::checked_mul((size_t)n, sizeof(WCHAR), &bytes) ||
            !tt_mem_readable(chars, bytes) || !tt_mem_writable(out, bytes))
            return E_INVALIDARG;
    }
    tt::guest_array<WCHAR, 256> in_chars((size_t)n);
    tt::guest_array<WORD, 256> glyphs((size_t)n);
    if (n > 0) {
        if (!in_chars.p || !glyphs.p) return E_OUTOFMEMORY;
        if (!in_chars.read(chars, (size_t)n)) return E_INVALIDARG;
    }
    usp_cache *c;
    HRESULT hr = get_cache(hdc, psc, &c);
    if (hr != S_OK) return hr;
    {
        tt::SysvScopedLock l(c->lock);
        hr = S_OK;
        for (int i = 0; i < n; i++) {
            uint32_t ch = pair_at(in_chars.p, i, n);
            bool pair = ch != 0;
            if (!pair) ch = in_chars.p[i];
            if (flags & 1 /* SGCM_RTL */) ch = (uint32_t)u_charMirror((UChar32)ch);
            WORD g = 0;
            if (c->sfnt) g = cmap_lookup(c, ch);
            else {
                HRESULT lhr = gdi_glyph_lookup(hdc, c, ch, &g);
                if (lhr != S_OK) return lhr;
            }
            glyphs.p[i] = g;
            if (!g) hr = S_FALSE;
            if (pair) glyphs.p[++i] = 0;
        }
    }
    if (n > 0 && !glyphs.write(out, (size_t)n)) return E_INVALIDARG;
    return hr;
}
static WINAPI TT_NOSP HRESULT tt_ScriptGetCMap(HDC hdc, void **psc, const WCHAR *chars, int n, DWORD flags, WORD *out)
{
    if (!psc || !chars || !out || n < 0) return E_INVALIDARG;
    return script_get_cmap_ms(hdc, psc, chars, n, flags, out);
}

static WINAPI __attribute__((noinline)) HRESULT script_text_out_ms(HDC hdc, void **psc, int x, int y, UINT opts, const RECT *rc, const SCRIPT_ANALYSIS_ *psa,
                                                                   const WCHAR *reserved, int ireserved, const WORD *glyphs, int n, const int *adv, const int *justify,
                                                                   const GOFFSET_ *off)
{
    if (!tt_mem_writable(psc, sizeof(*psc)) || !tt_mem_readable(psa, sizeof(*psa))) return E_INVALIDARG;
    SCRIPT_ANALYSIS_ sa = *psa;
    if (n > 0) {
        const int *src_adv = justify ? justify : adv;
        if (!usp_buf_r(glyphs, n, sizeof(WORD)) || !usp_buf_r(src_adv, n, sizeof(int)) ||
            (off && !usp_buf_r(off, n, sizeof(*off))))
            return E_INVALIDARG;
    }
    usp_cache *c;
    HRESULT hr = get_cache(hdc, psc, &c);
    if (hr != S_OK) return hr;
    if (!gdi.ExtTextOutW) return E_FAIL_;
    opts &= 4 /* ETO_CLIPPED */ | 2 /* ETO_OPAQUE */;
    if (!sa.fNoGlyphIndex) opts |= 0x10 /* ETO_GLYPH_INDEX */;
    if (!n) return gdi.ExtTextOutW(hdc, x, y, opts, rc, nullptr, 0, nullptr) ? S_OK : E_FAIL_;
    /* one ExtTextOut call (the DC's alignment and TA_UPDATECP apply to the whole run) with
     * ETO_PDY: (dx, dy) pairs carry the GOFFSET moves; dy counts upwards like GOFFSET.dv.
     * An RTL run in logical order is drawn reversed. */
    bool rev = sa.fRTL && sa.fLogicalOrder;
    tt::guest_array<WORD, 128> vg(rev ? (size_t)n : 0);
    tt::guest_array<int, 128> adv_snap((size_t)n);
    tt::guest_array<GOFFSET_, 128> off_snap(off ? (size_t)n : 0);
    if ((rev && !vg.p) || !adv_snap.p || (off && !off_snap.p)) return E_OUTOFMEMORY;
    if (rev) {
        if (!vg.read(glyphs, (size_t)n)) return E_INVALIDARG;
        std::reverse(vg.p, vg.p + n);
    }
    if (!adv_snap.read(justify ? justify : adv, (size_t)n)) return E_INVALIDARG;
    if (off && !off_snap.read(off, (size_t)n)) return E_INVALIDARG;
    auto at = [&](int i) { return rev ? n - 1 - i : i; };
    bool offsets = false;
    if (off) {
        for (int i = 0; i < n; i++) if (off_snap.p[i].du || off_snap.p[i].dv) { offsets = true; break; }
    }
    tt::guest_array<int, 256> dx((size_t)n * (offsets ? 2u : 1u));
    if (!dx.p) return E_OUTOFMEMORY;
    for (int i = 0; i < n; i++) {
        int k = at(i);
        int a = adv_snap.p[k];
        if (!offsets) { dx.p[i] = a; continue; }
        const GOFFSET_ &o = off_snap.p[k];
        const GOFFSET_ *nx = i + 1 < n ? &off_snap.p[at(i + 1)] : nullptr;
        dx.p[i * 2] = a - o.du + (nx ? nx->du : 0);
        dx.p[i * 2 + 1] = (nx ? nx->dv : 0) - o.dv;
    }
    if (offsets) {
        opts |= 0x2000 /* ETO_PDY */;
        x += off_snap.p[at(0)].du; y -= off_snap.p[at(0)].dv;
    }
    return gdi.ExtTextOutW(hdc, x, y, opts, rc, (const WCHAR *)(rev ? vg.p : glyphs), (UINT)n, dx.p) ? S_OK : E_FAIL_;
}
static WINAPI TT_NOSP HRESULT tt_ScriptTextOut(HDC hdc, void **psc, int x, int y, UINT opts, const RECT *rc, const SCRIPT_ANALYSIS_ *psa,
                                               const WCHAR *reserved, int ireserved, const WORD *glyphs, int n, const int *adv, const int *justify,
                                               const GOFFSET_ *off)
{
    if (!hdc || !psc || !psa || !adv || n < 0 || (n && !glyphs)) return E_INVALIDARG;
    return script_text_out_ms(hdc, psc, x, y, opts, rc, psa, reserved, ireserved, glyphs, n, adv, justify, off);
}

/* ---- clusters, carets and hit testing.
 * A cluster's glyphs: LTR from its pwLogClust value up to the next cluster's; RTL (visual order)
 * from the next cluster's value + 1 up to its own. Characters share their cluster's width evenly,
 * except in scripts that need caret information, where carets only stop at cluster edges. */
namespace {
struct cluster { int first, count, lo, hi, ga, gb; };   /* characters [first, first+count), x range [lo, hi), glyphs [ga, gb) */
void clusters(int nch, int ngl, const WORD *lc, const int *adv, bool rtl, std::vector<cluster> &out, int *total)
{
    out.clear();
    std::vector<int> gx((size_t)ngl + 1, 0);
    for (int g = 0; g < ngl; g++) gx[g + 1] = gx[g] + adv[g];
    *total = gx[ngl];
    for (int i = 0; i < nch; ) {
        int j = i + 1;
        while (j < nch && lc[j] == lc[i]) j++;
        int v = std::min<int>(lc[i], ngl > 0 ? ngl - 1 : 0), a, b;
        if (!rtl) { int nxt = j < nch ? std::min<int>(lc[j], ngl) : ngl; a = v; b = std::max(nxt, v); }
        else { int nxt = j < nch ? lc[j] : -1; a = std::min(nxt + 1, v); b = v + 1; }
        if (ngl <= 0) a = b = 0;
        a = std::max(0, std::min(a, ngl)); b = std::max(0, std::min(b, ngl));
        out.push_back({ i, j - i, gx[a], gx[b], a, b });
        i = j;
    }
}
/* leading x of every character and of the end (index nch) */
void char_edges(const std::vector<cluster> &cl, int nch, bool rtl, bool caret, std::vector<int> &lead, std::vector<int> &trail)
{
    lead.assign((size_t)nch, 0); trail.assign((size_t)nch, 0);
    for (const cluster &c : cl) {
        int w = c.hi - c.lo;
        for (int j = 0; j < c.count; j++) {
            int i = c.first + j;
            if (caret) { lead[i] = rtl ? c.hi : c.lo; trail[i] = rtl ? c.lo : c.hi; continue; }
            if (!rtl) { lead[i] = c.lo + w * j / c.count; trail[i] = c.lo + w * (j + 1) / c.count; }
            else { lead[i] = c.lo + w * (c.count - j) / c.count; trail[i] = c.lo + w * (c.count - j - 1) / c.count; }
        }
    }
}
}

static WINAPI __attribute__((noinline)) HRESULT script_cp_to_x_ms(int cp, BOOL trailing, int nch, int ngl, const WORD *lc, const SCRIPT_VISATTR_ *va, const int *adv,
                                                                  const SCRIPT_ANALYSIS_ *psa, int *x)
{
    if (!tt_mem_readable(psa, sizeof(*psa)) || !tt_mem_writable(x, sizeof(*x)) ||
        !usp_buf_r(lc, nch, sizeof(WORD)) || !usp_buf_r(adv, ngl, sizeof(int)))
        return E_INVALIDARG;
    bool rtl = psa->fRTL && !psa->fLogicalOrder;
    std::vector<cluster> cl; int total;
    clusters(nch, ngl, lc, adv, rtl, cl, &total);
    std::vector<int> lead, trail;
    char_edges(cl, nch, rtl, sc_caret(sc_clamp(psa->eScript)), lead, trail);
    int start = rtl ? (cl.empty() ? 0 : lead[0]) : 0, end = rtl ? 0 : (cl.empty() ? 0 : cl.back().hi);
    if (cp < 0) *x = start;
    else if (cp >= nch) *x = end;
    else *x = trailing ? trail[cp] : lead[cp];
    return S_OK;
}
static WINAPI TT_NOSP HRESULT tt_ScriptCPtoX(int cp, BOOL trailing, int nch, int ngl, const WORD *lc, const SCRIPT_VISATTR_ *va, const int *adv,
                                             const SCRIPT_ANALYSIS_ *psa, int *x)
{
    if (!lc || !adv || !psa || !x) return E_INVALIDARG;
    tt_set_last_error(0);
    if (nch <= 0 || ngl < 0) return E_INVALIDARG;
    return script_cp_to_x_ms(cp, trailing, nch, ngl, lc, va, adv, psa, x);
}

static WINAPI __attribute__((noinline)) HRESULT script_x_to_cp_ms(int x, int nch, int ngl, const WORD *lc, const SCRIPT_VISATTR_ *va, const int *adv, const SCRIPT_ANALYSIS_ *psa,
                                                                  int *cp, int *trailing)
{
    if (!tt_mem_readable(psa, sizeof(*psa)) || !tt_mem_writable(cp, sizeof(*cp)) || !tt_mem_writable(trailing, sizeof(*trailing)) ||
        !usp_buf_r(lc, nch, sizeof(WORD)) || !usp_buf_r(adv, ngl, sizeof(int)))
        return E_INVALIDARG;
    bool rtl = psa->fRTL && !psa->fLogicalOrder;
    bool caret = sc_caret(sc_clamp(psa->eScript));
    std::vector<cluster> cl; int total;
    clusters(nch, ngl, lc, adv, rtl, cl, &total);
    std::vector<int> lead, trail;
    char_edges(cl, nch, rtl, caret, lead, trail);
    if (x < 0) { *cp = -1; *trailing = 1; return S_OK; }
    if (!rtl) {
        if (x >= trail[nch - 1] && x >= lead[nch - 1]) { *cp = nch; *trailing = 0; return S_OK; }
        for (const cluster &c : cl) {
            if (x < c.lo || x >= c.hi) continue;
            if (caret) { bool t = (x - c.lo) * 2 >= c.hi - c.lo; *cp = c.first; *trailing = t ? c.count : 0; return S_OK; }
            for (int j = 0; j < c.count; j++) {
                int i = c.first + j, lo = lead[i], hi = trail[i];
                if (x < lo || x >= hi) continue;
                *cp = i; *trailing = (x - lo) * 2 >= hi - lo; return S_OK;
            }
        }
        *cp = nch; *trailing = 0;
        return S_OK;
    }
    int right = lead[0];
    if (x > right) { *cp = -1; *trailing = 1; return S_OK; }
    for (const cluster &c : cl) {
        bool in = (x > c.lo && x <= c.hi) || (x == 0 && c.lo == 0 && c.hi > 0);
        if (!in) continue;
        if (caret) { bool t = (c.hi - x) * 2 >= c.hi - c.lo; *cp = c.first; *trailing = t ? c.count : 0; return S_OK; }
        for (int j = 0; j < c.count; j++) {
            int i = c.first + j, lo = trail[i], hi = lead[i];
            if (!((x > lo && x <= hi) || (x == 0 && lo == 0 && hi > 0))) continue;
            *cp = i; *trailing = (hi - x) * 2 >= hi - lo; return S_OK;
        }
    }
    *cp = nch - 1; *trailing = 1;
    return S_OK;
}
static WINAPI TT_NOSP HRESULT tt_ScriptXtoCP(int x, int nch, int ngl, const WORD *lc, const SCRIPT_VISATTR_ *va, const int *adv, const SCRIPT_ANALYSIS_ *psa,
                                             int *cp, int *trailing)
{
    if (!lc || !adv || !psa || !cp || !trailing) return E_INVALIDARG;
    tt_set_last_error(0);
    if (nch <= 0 || ngl < 0) return E_INVALIDARG;
    return script_x_to_cp_ms(x, nch, ngl, lc, va, adv, psa, cp, trailing);
}

static WINAPI __attribute__((noinline)) HRESULT script_get_logical_widths_ms(const SCRIPT_ANALYSIS_ *psa, int nch, int ngl, const int *adv, const WORD *lc,
                                                                             const SCRIPT_VISATTR_ *va, int *dx)
{
    if (!tt_mem_readable(psa, sizeof(*psa)) || !usp_buf_r(lc, nch, sizeof(WORD)) ||
        !usp_buf_w(dx, nch, sizeof(int)) || !usp_buf_r(adv, ngl, sizeof(int)) ||
        (va && !usp_buf_r(va, ngl, sizeof(*va))))
        return E_INVALIDARG;
    bool rtl = psa->fRTL && !psa->fLogicalOrder;
    std::vector<cluster> cl; int total;
    clusters(nch, ngl, lc, adv, rtl, cl, &total);
    if (va && !rtl) {
        /* a character's glyphs run up to the next glyph that starts a cluster */
        std::vector<int> gx((size_t)ngl + 1, 0);
        for (int g = 0; g < ngl; g++) gx[g + 1] = gx[g] + adv[g];
        for (cluster &c : cl) {
            int v = std::min<int>(lc[c.first], ngl), e = v + 1;
            while (e < ngl && !va[e].fClusterStart) e++;
            if (v < ngl) { c.lo = gx[v]; c.hi = gx[std::min(e, ngl)]; }
        }
    }
    for (const cluster &c : cl) {
        int w = c.hi - c.lo, each = w / c.count;
        for (int j = 0; j < c.count; j++) dx[c.first + j] = j + 1 == c.count ? w - each * (c.count - 1) : each;
    }
    return S_OK;
}
static WINAPI TT_NOSP HRESULT tt_ScriptGetLogicalWidths(const SCRIPT_ANALYSIS_ *psa, int nch, int ngl, const int *adv, const WORD *lc,
                                                        const SCRIPT_VISATTR_ *va, int *dx)
{
    if (!psa || !adv || !lc || !dx || nch <= 0 || ngl < 0) return E_INVALIDARG;
    return script_get_logical_widths_ms(psa, nch, ngl, adv, lc, va, dx);
}

/* glyph advances that give the characters the logical widths piDx asks for */
static WINAPI __attribute__((noinline)) HRESULT script_apply_logical_width_ms(const int *dx, int nch, int ngl, const WORD *lc, const SCRIPT_VISATTR_ *va, const int *adv,
                                                                              const SCRIPT_ANALYSIS_ *psa, ABC_ *abc, int *justify)
{
    if (!tt_mem_readable(psa, sizeof(*psa)) || !usp_buf_r(dx, nch, sizeof(int)) || !usp_buf_r(lc, nch, sizeof(WORD)) ||
        !usp_buf_r(va, ngl, sizeof(*va)) || !usp_buf_r(adv, ngl, sizeof(int)) || !usp_buf_w(justify, ngl, sizeof(int)) ||
        (abc && !tt_mem_writable(abc, sizeof(*abc))))
        return E_INVALIDARG;
    bool rtl = psa->fRTL && !psa->fLogicalOrder;
    for (int g = 0; g < ngl; g++) justify[g] = adv[g];
    std::vector<cluster> cl; int total;
    clusters(nch, ngl, lc, adv, rtl, cl, &total);
    int sum = 0;
    for (const cluster &c : cl) {
        int want = 0;
        for (int j = 0; j < c.count; j++) want += dx[c.first + j];
        sum += want;
        /* the cluster's last visual glyph with a width takes the difference */
        int target = -1;
        for (int g = c.ga; g < c.gb; g++) if (adv[g]) target = g;
        if (target >= 0) justify[target] += want - (c.hi - c.lo);
    }
    if (abc) { abc->abcA = 0; abc->abcB = (UINT)sum; abc->abcC = 0; }
    return S_OK;
}
static WINAPI TT_NOSP HRESULT tt_ScriptApplyLogicalWidth(const int *dx, int nch, int ngl, const WORD *lc, const SCRIPT_VISATTR_ *va, const int *adv,
                                                         const SCRIPT_ANALYSIS_ *psa, ABC_ *abc, int *justify)
{
    if (!dx || !lc || !va || !adv || !psa || !justify || nch <= 0 || ngl <= 0) return E_INVALIDARG;
    if (nch > USP_MAX_CHARS || ngl > USP_MAX_CHARS) return E_OUTOFMEMORY;
    return script_apply_logical_width_ms(dx, nch, ngl, lc, va, adv, psa, abc, justify);
}

/* spread iDx over the blanks, else between the characters */
static WINAPI __attribute__((noinline)) HRESULT script_justify_ms(const SCRIPT_VISATTR_ *va, const int *adv, int n, int dx, int min_kashida, int *justify)
{
    if (!usp_buf_r(va, n, sizeof(*va)) || !usp_buf_r(adv, n, sizeof(int)) || !usp_buf_w(justify, n, sizeof(int))) return E_INVALIDARG;
    int64_t sum = 0;
    for (int i = 0; i < n; i++) { justify[i] = adv[i]; sum += (int64_t)adv[i]; }
    int64_t extra = (int64_t)dx - sum;
    if (!extra) { tt_set_last_error(0); return S_OK; }
    std::vector<int> slots;
    for (int i = 0; i < n; i++) if (va[i].uJustification == SCRIPT_JUSTIFY_BLANK || va[i].uJustification == SCRIPT_JUSTIFY_ARABIC_BLANK) slots.push_back(i);
    if (slots.empty())
        for (int i = 0; i < n - 1; i++) if (va[i].uJustification != SCRIPT_JUSTIFY_NONE && !va[i].fZeroWidth) slots.push_back(i);
    if (slots.empty()) slots.push_back(n - 1);
    int k = (int)slots.size();
    for (int j = 0; j < k; j++) {
        int64_t add = extra / (int64_t)(k - j);
        int64_t base = (int64_t)justify[slots[j]];
        if (base + add < 0) add = -base;
        int64_t next = base + add;
        if (next > INT_MAX) { add = (int64_t)INT_MAX - base; next = INT_MAX; }
        else if (next < INT_MIN) { add = (int64_t)INT_MIN - base; next = INT_MIN; }
        justify[slots[j]] = (int)next;
        extra -= add;
    }
    tt_set_last_error(0);
    return S_OK;
}
static WINAPI TT_NOSP HRESULT tt_ScriptJustify(const SCRIPT_VISATTR_ *va, const int *adv, int n, int dx, int min_kashida, int *justify)
{
    if (!va || !adv || !justify || n <= 0) return E_INVALIDARG;
    return script_justify_ms(va, adv, n, dx, min_kashida, justify);
}

/* ---- ScriptBreak: ICU character, word and line boundaries (iterators kept per thread) */
namespace {
struct break_its { UBreakIterator *ch = nullptr, *word = nullptr, *line = nullptr; };
__thread break_its *tls_breaks;
/* a thread's iterators are closed when it exits (pthread key destructor) */
pthread_key_t breaks_key;
pthread_once_t breaks_once = PTHREAD_ONCE_INIT;
void free_breaks(void *p)
{
    break_its *b = (break_its *)p;
    if (b->ch) ubrk_close(b->ch);
    if (b->word) ubrk_close(b->word);
    if (b->line) ubrk_close(b->line);
    delete b;
}
void breaks_key_init() { pthread_key_create(&breaks_key, free_breaks); }
break_its *thread_breaks()
{
    if (!tls_breaks) {
        pthread_once(&breaks_once, breaks_key_init);
        tls_breaks = new (std::nothrow) break_its();
        if (!tls_breaks) return nullptr;
        pthread_setspecific(breaks_key, tls_breaks);
    }
    return tls_breaks;
}
UBreakIterator *break_it(UBreakIteratorType type, UBreakIterator **slot, const UChar *s, int n)
{
    UErrorCode err = U_ZERO_ERROR;
    if (!*slot) *slot = ubrk_open(type, "", nullptr, 0, &err);
    if (!*slot || U_FAILURE(err)) { *slot = nullptr; return nullptr; }
    ubrk_setText(*slot, s, n, &err);
    return U_SUCCESS(err) ? *slot : nullptr;
}
}
static WINAPI __attribute__((noinline)) HRESULT script_break_ms(const WCHAR *chars, int n, const SCRIPT_ANALYSIS_ *psa, SCRIPT_LOGATTR_ *la)
{
    if (!tt_mem_readable(psa, sizeof(*psa)) || !usp_buf_r(chars, n, sizeof(WCHAR)) || !usp_buf_w(la, n, sizeof(*la))) return E_INVALIDARG;
    bool plain_ascii_words = true, printable_ascii = true;
    for (int i = 0; i < n; i++) {
        WCHAR c = chars[i];
        if (c == 0x20 || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) continue;
        plain_ascii_words = false;
        if (c < 0x20 || c >= 0x7F) { printable_ascii = false; break; }
    }
    /* Pure [A-Za-z0-9 ] has exact locale-invariant UAX #14/#29 boundaries: skip all 3 ICU iterators. */
    if (plain_ascii_words) {
        const WORD script = psa->eScript;
        bool prev_sp = false;
        for (int i = 0; i < n; i++) {
            bool sp = chars[i] == 0x20;
            SCRIPT_LOGATTR_ a = {};
            a.fCharStop = 1;
            if (sp) {
                a.fWhiteSpace = 1;
            } else if (prev_sp) {
                a.fSoftBreak = 1;
                a.fWordStop = 1;
            } else if (i == 0 && script == SC_ARABIC) {
                a.fSoftBreak = 1;
            }
            la[i] = a;
            prev_sp = sp;
        }
        tt_set_last_error(0);
        return S_OK;
    }
    break_its *tb = thread_breaks();
    const UChar *u = (const UChar *)chars;
    memset(la, 0, (size_t)n);
    /* Printable ASCII (0x20..0x7E) never combines into multi-unit graphemes: skip UBRK_CHARACTER + N ubrk_isBoundary calls. */
    UBreakIterator *ci = (!printable_ascii && tb) ? break_it(UBRK_CHARACTER, &tb->ch, u, n) : nullptr;
    UBreakIterator *wi = tb ? break_it(UBRK_WORD, &tb->word, u, n) : nullptr;
    UBreakIterator *li = tb ? break_it(UBRK_LINE, &tb->line, u, n) : nullptr;
    if (printable_ascii) {
        for (int i = 0; i < n; i++) {
            la[i].fWhiteSpace = chars[i] == 0x20;
            la[i].fCharStop = 1;
        }
    } else {
        for (int i = 0; i < n; i++) {
            WCHAR c = chars[i];
            la[i].fWhiteSpace = c == 0x20 || c == 0xA0 || c == 0x3000 || (c >= 0x2000 && c <= 0x200A) || c == 0x202F || c == 0x205F;
            la[i].fCharStop = ci ? (bool)ubrk_isBoundary(ci, i) : !is_low(c);
        }
    }
    if (wi) {
        /* a word starts at a boundary whose segment is a word (letters, numbers, ideographs) */
        int b = ubrk_first(wi);
        for (int nb; (nb = ubrk_next(wi)) != UBRK_DONE; b = nb)
            if (b > 0 && b < n && ubrk_getRuleStatus(wi) >= UBRK_WORD_NUMBER) la[b].fWordStop = 1;
    }
    if (li)
        for (int b = ubrk_first(li); (b = ubrk_next(li)) != UBRK_DONE; )
            if (b > 0 && b < n && !la[b].fWhiteSpace && ubrk_getRuleStatus(li) < UBRK_LINE_HARD) la[b].fSoftBreak = 1;
    /* Windows' Arabic break engine also offers a break before the run's first character */
    if (psa->eScript == SC_ARABIC && !la[0].fWhiteSpace) la[0].fSoftBreak = 1;
    /* control characters and a lone second half of a pair are not caret stops in complex runs */
    if (!printable_ascii)
        for (int i = 0; i < n; i++) if (is_low(chars[i]) && i > 0 && is_high(chars[i - 1])) la[i].fCharStop = 0;
    tt_set_last_error(0);
    return S_OK;
}
static WINAPI TT_NOSP HRESULT tt_ScriptBreak(const WCHAR *chars, int n, const SCRIPT_ANALYSIS_ *psa, SCRIPT_LOGATTR_ *la)
{
    if (n < 0 || !chars || !psa || !la) return E_INVALIDARG;
    if (!n) return E_FAIL_;
    return script_break_ms(chars, n, psa, la);
}

/* ---- OpenType script, language and feature lists (GSUB and GPOS) */
namespace {
HRESULT give_tags(const std::vector<ULONG> &v, int max, ULONG *out, int *count)
{
    if ((int)v.size() > max) { *count = 0; return E_OUTOFMEMORY; }
    for (size_t i = 0; i < v.size(); i++) out[i] = v[i];
    *count = (int)v.size();
    return S_OK;
}
}

static WINAPI __attribute__((noinline)) HRESULT script_get_font_script_tags_ms(HDC hdc, void **psc, SCRIPT_ANALYSIS_ *psa, int max, ULONG *tags, int *count)
{
    if ((psa && !tt_mem_readable(psa, sizeof(*psa))) || !usp_buf_w(tags, max, sizeof(ULONG)) || !tt_mem_writable(count, sizeof(*count)))
        return E_INVALIDARG;
    usp_cache *c;
    HRESULT hr = get_cache(hdc, psc, &c);
    if (hr != S_OK) return hr;
    std::vector<ULONG> v;
    for (int k = 0; k < 2; k++)
        if (const std::vector<uint8_t> *t = layout_tables(c, k)) {
            size_t sl = be16(*t, 4);
            for (unsigned i = 0, n = sl ? be16(*t, sl) : 0; i < n; i++) add_tag(v, tag_at(*t, sl + 2 + i * 6));
        }
    if (psa) {
        ULONG want = scripts[sc_clamp(psa->eScript)].tag;
        if (std::find(v.begin(), v.end(), want) == v.end()) { *count = 0; return USP_E_SCRIPT_NOT_IN_FONT; }
        v.assign(1, want);
    }
    return give_tags(v, max, tags, count);
}
static WINAPI TT_NOSP HRESULT tt_ScriptGetFontScriptTags(HDC hdc, void **psc, SCRIPT_ANALYSIS_ *psa, int max, ULONG *tags, int *count)
{
    if (!psc || !tags || !count || max <= 0) return E_INVALIDARG;
    return script_get_font_script_tags_ms(hdc, psc, psa, max, tags, count);
}
static WINAPI __attribute__((noinline)) HRESULT script_get_font_lang_tags_ms(HDC hdc, void **psc, SCRIPT_ANALYSIS_ *psa, ULONG script, int max, ULONG *tags, int *count)
{
    if ((psa && !tt_mem_readable(psa, sizeof(*psa))) || !usp_buf_w(tags, max, sizeof(ULONG)) || !tt_mem_writable(count, sizeof(*count)))
        return E_INVALIDARG;
    usp_cache *c;
    HRESULT hr = get_cache(hdc, psc, &c);
    if (hr != S_OK) return hr;
    if (psa) script = scripts[sc_clamp(psa->eScript)].tag;
    std::vector<ULONG> v;
    for (int k = 0; k < 2; k++)
        if (const std::vector<uint8_t> *t = layout_tables(c, k))
            if (size_t so = ot_script(*t, script))
                for (unsigned i = 0, n = be16(*t, so + 2); i < n; i++) add_tag(v, tag_at(*t, so + 4 + i * 6));
    return give_tags(v, max, tags, count);
}
static WINAPI TT_NOSP HRESULT tt_ScriptGetFontLanguageTags(HDC hdc, void **psc, SCRIPT_ANALYSIS_ *psa, ULONG script, int max, ULONG *tags, int *count)
{
    if (!psc || !tags || !count || max <= 0 || (psa && script)) return E_INVALIDARG;
    return script_get_font_lang_tags_ms(hdc, psc, psa, script, max, tags, count);
}
static WINAPI __attribute__((noinline)) HRESULT script_get_font_feat_tags_ms(HDC hdc, void **psc, SCRIPT_ANALYSIS_ *psa, ULONG script, ULONG lang, int max, ULONG *tags, int *count)
{
    if ((psa && !tt_mem_readable(psa, sizeof(*psa))) || !usp_buf_w(tags, max, sizeof(ULONG)) || !tt_mem_writable(count, sizeof(*count)))
        return E_INVALIDARG;
    usp_cache *c;
    HRESULT hr = get_cache(hdc, psc, &c);
    if (hr != S_OK) return hr;
    if (psa) script = scripts[sc_clamp(psa->eScript)].tag;
    std::vector<ULONG> v;
    for (int k = 0; k < 2; k++) {
        const std::vector<uint8_t> *t = layout_tables(c, k);
        if (!t) continue;
        size_t so = ot_script(*t, script), ls = so ? ot_langsys(*t, so, lang) : 0, fl = be16(*t, 6);
        if (!ls || !fl) continue;
        unsigned nfeat = be16(*t, fl);
        auto add = [&](unsigned idx) { if (idx < nfeat) add_tag(v, tag_at(*t, fl + 2 + idx * 6)); };
        unsigned req = be16(*t, ls + 2);
        if (req != 0xFFFF) add(req);
        for (unsigned i = 0, n = be16(*t, ls + 4); i < n; i++) add(be16(*t, ls + 6 + i * 2));
    }
    return give_tags(v, max, tags, count);
}
static WINAPI TT_NOSP HRESULT tt_ScriptGetFontFeatureTags(HDC hdc, void **psc, SCRIPT_ANALYSIS_ *psa, ULONG script, ULONG lang, int max, ULONG *tags, int *count)
{
    if (!psc || !tags || !count || max <= 0 || (psa && script)) return E_INVALIDARG;
    return script_get_font_feat_tags_ms(hdc, psc, psa, script, lang, max, tags, count);
}
/* alternates of a glyph under a feature: GSUB single (format 1/2) and alternate substitutions */
static WINAPI __attribute__((noinline)) HRESULT script_get_font_alt_glyphs_ms(HDC hdc, void **psc, SCRIPT_ANALYSIS_ *psa, ULONG script, ULONG lang, ULONG feature,
                                                                              WORD glyph, int max, WORD *alts, int *count)
{
    if ((psa && !tt_mem_readable(psa, sizeof(*psa))) || !usp_buf_w(alts, max, sizeof(WORD)) || !tt_mem_writable(count, sizeof(*count)))
        return E_INVALIDARG;
    usp_cache *c;
    HRESULT hr = get_cache(hdc, psc, &c);
    if (hr != S_OK) return hr;
    if (psa) script = scripts[sc_clamp(psa->eScript)].tag;
    std::vector<WORD> v(1, glyph);
    if (const std::vector<uint8_t> *tp = layout_tables(c, 0)) {
        const std::vector<uint8_t> &t = *tp;
        std::vector<unsigned> lookups;
        gsub_lookups(t, script, lang, false, &feature, 1, lookups);
        auto add = [&](WORD g) { if (std::find(v.begin(), v.end(), g) == v.end()) v.push_back(g); };
        int budget = 4096;   /* subtables looked at: a hostile font's counts cannot make this loop for minutes */
        for (unsigned li : lookups)
            for (unsigned type : { 1u, 3u })
                gsub_subtables(t, li, type, [&](size_t st) {
                    if (--budget < 0) return false;
                    int ci = coverage_index(t, off_add(st, be16(t, st + 2)), glyph);
                    if (ci < 0) return true;
                    unsigned fmt = be16(t, st);
                    if (type == 1 && fmt == 1) add((WORD)(glyph + be16(t, st + 4)));
                    else if (type == 1 && fmt == 2 && (unsigned)ci < be16(t, st + 4)) add((WORD)be16(t, st + 6 + (size_t)ci * 2));
                    else if (type == 3 && fmt == 1 && (unsigned)ci < be16(t, st + 4)) {
                        size_t set = st + be16(t, st + 6 + (size_t)ci * 2);
                        for (unsigned a = 0, na = be16(t, set); a < na && in_table(t, set + 2 + (size_t)a * 2, 2); a++) add((WORD)be16(t, set + 2 + (size_t)a * 2));
                    }
                    return true;
                });
    }
    if ((int)v.size() > max) { *count = 0; return E_OUTOFMEMORY; }
    std::copy(v.begin(), v.end(), alts);
    *count = (int)v.size();
    return S_OK;
}
static WINAPI TT_NOSP HRESULT tt_ScriptGetFontAlternateGlyphs(HDC hdc, void **psc, SCRIPT_ANALYSIS_ *psa, ULONG script, ULONG lang, ULONG feature,
                                                              WORD glyph, int max, WORD *alts, int *count)
{
    if (!psc || !alts || !count || max <= 0 || (psa && script)) return E_INVALIDARG;
    return script_get_font_alt_glyphs_ms(hdc, psc, psa, script, lang, feature, glyph, max, alts, count);
}
static WINAPI __attribute__((noinline)) HRESULT script_sub_single_glyph_ms(HDC hdc, void **psc, SCRIPT_ANALYSIS_ *psa, ULONG script, ULONG lang, ULONG feature,
                                                                           LONG param, WORD glyph, WORD *out)
{
    if ((psa && !tt_mem_readable(psa, sizeof(*psa))) || !tt_mem_writable(out, sizeof(*out))) return E_INVALIDARG;
    std::vector<WORD> alts(65536); int n = 0;   /* every alternate a glyph can have */
    HRESULT hr = tt_ScriptGetFontAlternateGlyphs(hdc, psc, psa, script, lang, feature, glyph, (int)alts.size(), alts.data(), &n);
    if (hr != S_OK) return hr;
    *out = param <= 0 || n <= 1 ? glyph : alts[std::min<LONG>(param, n - 1)];
    return S_OK;
}
static WINAPI TT_NOSP HRESULT tt_ScriptSubstituteSingleGlyph(HDC hdc, void **psc, SCRIPT_ANALYSIS_ *psa, ULONG script, ULONG lang, ULONG feature,
                                                             LONG param, WORD glyph, WORD *out)
{
    if (!psc || !out) return E_INVALIDARG;
    return script_sub_single_glyph_ms(hdc, psc, psa, script, lang, feature, param, glyph, out);
}
static WINAPI TT_NOSP HRESULT tt_ScriptPositionSingleGlyph(HDC hdc, void **psc, SCRIPT_ANALYSIS_ *psa, ULONG script, ULONG lang, ULONG feature,
                                                           LONG param, WORD glyph, int adv, GOFFSET_ off, int *out_adv, GOFFSET_ *out_off)
{
    if (!psc || !out_adv || !out_off || (psa && !usp_peek_readable(psa, sizeof(*psa))) ||
        !usp_peek_writable(out_adv, sizeof(*out_adv)) || !usp_peek_writable(out_off, sizeof(*out_off)))
        return E_INVALIDARG;
    usp_cache *c;
    HRESULT hr = get_cache(hdc, psc, &c);
    if (hr != S_OK) return hr;
    /* single-glyph GPOS adjustments are not applied: the glyph keeps its position */
    *out_adv = adv; *out_off = off;
    return S_OK;
}

/* ---- ScriptString*: a whole line itemized, shaped, placed and laid out */
namespace {
struct ssa_item {
    int first, len;
    SCRIPT_ANALYSIS_ a;
    std::vector<WORD> glyphs, logclust;
    std::vector<SCRIPT_VISATTR_> va;
    std::vector<int> adv;
    std::vector<GOFFSET_> off;
    int width = 0, x = 0;   /* x: visual position in the line */
};
struct ssa_data {
    HDC hdc;
    DWORD flags;
    std::vector<WCHAR> text;
    std::vector<ssa_item> items;
    std::vector<int> visual;          /* items in visual order */
    std::vector<SCRIPT_LOGATTR_> logattr;
    SIZE size = {};
    int out_chars = 0;
    void *sc = nullptr;
    bool invalid = false;
};
int item_of(ssa_data *d, int cp)
{
    for (size_t i = 0; i < d->items.size(); i++) if (cp >= d->items[i].first && cp < d->items[i].first + d->items[i].len) return (int)i;
    return -1;
}
}

static pthread_mutex_t g_usp_ssa_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_set<void *> g_usp_ssa_live;

static WINAPI __attribute__((noinline)) HRESULT script_string_analyse_ms(HDC hdc, const void *str, int n, int nglyphs, int charset, DWORD flags, int req_width,
                                                                         SCRIPT_CONTROL_ *ctl, SCRIPT_STATE_ *st, const int *dx, SCRIPT_TABDEF_ *tabs, const BYTE *in_class,
                                                                         void **pssa)
{
    if (n <= 0 || !tt_mem_writable(pssa, sizeof(*pssa))) { tt_set_last_error(0); return E_INVALIDARG; }
    if (charset != -1) {
        pthread_once(&gdi_once, gdi_load);
        if (charset < -1 || charset > 255 || !hdc || !gdi.GetCurrentObject || !gdi.GetCurrentObject(hdc, 6 /* OBJ_FONT */)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return E_INVALIDARG;
        }
    }
    size_t elem = (charset != -1) ? 1u : sizeof(WCHAR);
    size_t need = 0;
    if (flags & SSA_PASSWORD) need = elem;
    else if (!tt::checked_mul((size_t)n, elem, &need)) return E_INVALIDARG;
    if (!tt_mem_readable(str, need)) return E_INVALIDARG;
    if ((ctl && !tt_mem_readable(ctl, sizeof(*ctl))) || (st && !tt_mem_readable(st, sizeof(*st)))) return E_INVALIDARG;
    SCRIPT_CONTROL_ ctl_copy = {};
    SCRIPT_STATE_ st_copy = {};
    if (ctl) tt_read_once(ctl_copy, ctl);
    if (st) tt_read_once(st_copy, st);
    std::vector<int> tab_stops;
    if ((flags & SSA_TAB) && (flags & SSA_GLYPHS) && tabs) {
        if (!tt_mem_readable(tabs, sizeof(*tabs))) return E_INVALIDARG;
        SCRIPT_TABDEF_ tab_copy = {};
        tt_read_once(tab_copy, tabs);
        if (tab_copy.cTabStops > 0 && tab_copy.pTabStops) {
            if (!usp_buf_r(tab_copy.pTabStops, tab_copy.cTabStops, sizeof(int))) return E_INVALIDARG;
            if (!tt::try_vec_grow(tab_stops, (size_t)tab_copy.cTabStops)) return E_OUTOFMEMORY;
            tab_stops.resize((size_t)tab_copy.cTabStops);
            if (!tt_peek_copy(tab_stops.data(), tab_copy.pTabStops, (size_t)tab_copy.cTabStops * sizeof(int))) return E_INVALIDARG;
        }
    }
    if ((flags & SSA_GLYPHS) && !hdc) return E_PENDING_;
    ssa_data *d = new (std::nothrow) ssa_data();
    if (!d) { *pssa = nullptr; return E_OUTOFMEMORY; }
    d->hdc = hdc; d->flags = flags;
    if (flags & SSA_PASSWORD) {
        /* pString holds one character (the password character), shown cString times */
        WCHAR pw = 0;
        if (charset != -1) {
            const char *a = (const char *)str;
            char abuf[2] = {};
            if (!tt_peek_copy(abuf, a, 1)) { delete d; return E_INVALIDARG; }
            int len = 1;
            if (n > 1 && tt_acp_lead((unsigned char)abuf[0]) && tt_mem_readable(a, 2) && tt_peek_copy(abuf + 1, a + 1, 1)) len = 2;
            WCHAR w[2] = {};
            if (tt_acp_to_utf16(abuf, len, w, 2) > 0) pw = w[0];
        } else {
            if (!tt_peek_copy(&pw, str, sizeof(WCHAR))) { delete d; return E_INVALIDARG; }
        }
        if (!usp_vec_fill(d->text, (size_t)n, pw)) { delete d; return E_OUTOFMEMORY; }
    } else if (charset != -1) {
        std::string asnap;
        if (!tt::try_str_reset_resize(asnap, (size_t)n)) { delete d; return E_OUTOFMEMORY; }
        if (!tt_peek_copy(&asnap[0], str, (size_t)n)) { delete d; return E_INVALIDARG; }
        if (!usp_vec_resize(d->text, (size_t)n)) { delete d; return E_OUTOFMEMORY; }
        int w = tt_acp_to_utf16(asnap.data(), n, d->text.data(), n);
        d->text.resize((size_t)std::max(w, 0));
    } else {
        if (!tt::try_vec_grow(d->text, (size_t)n)) { delete d; return E_OUTOFMEMORY; }
        d->text.resize((size_t)n);
        if (!tt_peek_copy(d->text.data(), str, (size_t)n * sizeof(WCHAR))) { delete d; return E_INVALIDARG; }
    }
    n = (int)d->text.size();
    if (!n) { delete d; return E_INVALIDARG; }
    if (dx && (flags & SSA_GLYPHS) && !usp_buf_r(dx, n, sizeof(int))) { delete d; return E_INVALIDARG; }
    const WCHAR *s = d->text.data();
    /* items */
    SCRIPT_CONTROL_ c0 = {}; SCRIPT_STATE_ s0 = {};
    if (flags & SSA_RTL) s0.uBidiLevel = 1;
    size_t init_items = 0;
    std::vector<SCRIPT_ITEM_> items;
    if (!tt::checked_add((size_t)n, (size_t)2, &init_items) || !usp_vec_resize(items, init_items)) { delete d; return E_OUTOFMEMORY; }
    size_t max_items = 0;
    if (!tt::checked_mul((size_t)n, (size_t)4, &max_items) || !tt::checked_add(max_items, (size_t)16, &max_items)) max_items = SIZE_MAX;
    int count = 0;
    HRESULT hr;
    for (;;) {
        hr = itemize(s, n, (int)std::min<size_t>(items.size(), (size_t)INT_MAX), ctl ? &ctl_copy : ((flags & SSA_RTL) ? &c0 : nullptr), st ? &st_copy : ((flags & SSA_RTL) ? &s0 : nullptr),
                     items.data(), nullptr, &count);
        if (hr != E_OUTOFMEMORY || items.size() > max_items) break;
        size_t next_items = 0;
        if (!tt::checked_mul(items.size(), (size_t)2, &next_items) || !usp_vec_resize(items, next_items)) { hr = E_OUTOFMEMORY; break; }
    }
    if (hr != S_OK) { delete d; return hr; }
    if (!tt::try_vec_grow(d->items, (size_t)count)) { delete d; return E_OUTOFMEMORY; }
    for (int i = 0; i < count; i++) {
        ssa_item it;
        it.first = items[i].iCharPos; it.len = items[i + 1].iCharPos - items[i].iCharPos; it.a = items[i].a;
        d->items.push_back(it);
    }
    /* shape and place each item */
    if (flags & SSA_GLYPHS) {
        int item_x0 = 0;
        for (ssa_item &it : d->items) {
            int max = (int)std::min<size_t>((size_t)it.len + (size_t)(it.len / 2) + 16u, (size_t)INT_MAX), ng = 0;
            for (;;) {
                if (!usp_vec_resize(it.glyphs, (size_t)max) || !usp_vec_resize(it.logclust, (size_t)it.len) || !usp_vec_resize(it.va, (size_t)max)) {
                    tt_ScriptFreeCache(&d->sc); delete d; return E_OUTOFMEMORY;
                }
                hr = tt_ScriptShape(hdc, &d->sc, s + it.first, it.len, max, &it.a, it.glyphs.data(), it.logclust.data(), it.va.data(), &ng);
                if (hr == E_OUTOFMEMORY && max <= 65536 && max < it.len * 8 + 64) { max = std::min(max * 2, 65537); continue; }
                if (hr == USP_E_SCRIPT_NOT_IN_FONT) {
                    /* SSA_FALLBACK: GDI's font fallback draws the characters; else the font's default glyphs */
                    if (flags & SSA_FALLBACK) it.a.fNoGlyphIndex = 1; else it.a.eScript = SC_UNDEF;
                    continue;
                }
                break;
            }
            if (hr != S_OK) { tt_ScriptFreeCache(&d->sc); delete d; return hr; }
            it.glyphs.resize((size_t)ng); it.va.resize((size_t)ng);
            if (!usp_vec_resize(it.adv, (size_t)ng) || !usp_vec_resize(it.off, (size_t)ng)) { tt_ScriptFreeCache(&d->sc); delete d; return E_OUTOFMEMORY; }
            hr = tt_ScriptPlace(hdc, &d->sc, it.glyphs.data(), ng, it.va.data(), &it.a, it.adv.data(), it.off.data(), nullptr);
            if (hr != S_OK) { tt_ScriptFreeCache(&d->sc); delete d; return hr; }
            /* tabs: to the next tab stop (O(N) running prefix sum instead of O(N^2)) */
            if (flags & SSA_TAB) {
                usp_cache *c = (usp_cache *)d->sc;
                int def = 8 * std::max<int>(1, c->tm.tmAveCharWidth);
                int pos = item_x0, prev_g = 0;
                for (int k = 0; k < it.len; k++) {
                    if (s[it.first + k] != '\t') continue;
                    int g = it.logclust[k];
                    if (g < prev_g) {
                        pos = item_x0;
                        prev_g = 0;
                    }
                    while (prev_g < g) pos += it.adv[prev_g++];
                    int stop = 0;
                    if (!tab_stops.empty()) {
                        for (int ts : tab_stops) if (ts > pos) { stop = ts; break; }
                        if (!stop) { int last = tab_stops.back(), step = tab_stops.size() == 1 ? std::max(1, last) : def; stop = (pos / step + 1) * step; }
                    } else stop = (pos / def + 1) * def;
                    it.adv[g] = stop - pos;
                }
            }
            for (int a : it.adv) it.width += a;
            item_x0 += it.width;
        }
        /* logical widths the caller asked for */
        if (dx) {
            for (ssa_item &it : d->items) {
                std::vector<int> j;
                if (!usp_vec_resize(j, it.glyphs.size())) { tt_ScriptFreeCache(&d->sc); delete d; return E_OUTOFMEMORY; }
                if (tt_ScriptApplyLogicalWidth(dx + it.first, it.len, (int)it.glyphs.size(), it.logclust.data(), it.va.data(), it.adv.data(), &it.a, nullptr, j.data()) == S_OK) {
                    it.adv = std::move(j); it.width = 0;
                    for (int a : it.adv) it.width += a;
                }
            }
        }
    }
    /* SSA_BREAK: line break attributes */
    if (flags & (SSA_BREAK | SSA_CLIP)) {
        if (!usp_vec_resize(d->logattr, (size_t)n)) { tt_ScriptFreeCache(&d->sc); delete d; return E_OUTOFMEMORY; }
        for (ssa_item &it : d->items) tt_ScriptBreak(s + it.first, it.len, &it.a, d->logattr.data() + it.first);
    }
    /* SSA_CLIP: the characters that fit in iReqWidth (whole clusters) */
    d->out_chars = (flags & SSA_GLYPHS) ? n : 0;   /* Windows counts output characters only for glyphs */
    if ((flags & SSA_CLIP) && (flags & SSA_GLYPHS) && req_width > 0) {
        int x = 0, keep = 0;
        bool done = false;
        for (ssa_item &it : d->items) {
            if (done) break;
            std::vector<int> w;
            if (!usp_vec_resize(w, (size_t)it.len)) { tt_ScriptFreeCache(&d->sc); delete d; return E_OUTOFMEMORY; }
            tt_ScriptGetLogicalWidths(&it.a, it.len, (int)it.glyphs.size(), it.adv.data(), it.logclust.data(), it.va.data(), w.data());
            for (int k = 0; k < it.len; k++) {
                if (x + w[k] > req_width) { done = true; break; }
                x += w[k]; keep = it.first + k + 1;
            }
        }
        while (keep > 0 && keep < n && !d->logattr[keep].fCharStop) keep--;
        d->out_chars = keep;
        /* drop the glyphs past the clip */
        for (ssa_item &it : d->items) {
            if (it.first >= keep) { it.len = 0; it.glyphs.clear(); it.va.clear(); it.adv.clear(); it.off.clear(); it.logclust.clear(); it.width = 0; continue; }
            if (it.first + it.len <= keep) continue;
            int nl = keep - it.first;
            bool rtl = it.a.fRTL && !it.a.fLogicalOrder;
            std::vector<cluster> cl; int total;
            clusters(it.len, (int)it.glyphs.size(), it.logclust.data(), it.adv.data(), rtl, cl, &total);
            /* zero the advances of the dropped clusters */
            for (const cluster &c : cl)
                if (c.first >= nl)
                    for (int g = c.ga; g < c.gb; g++) it.adv[g] = 0;
            it.len = nl; it.logclust.resize((size_t)nl);
            it.width = 0;
            for (int a : it.adv) it.width += a;
        }
        while (!d->items.empty() && !d->items.back().len) d->items.pop_back();
    }
    /* visual order of the items */
    std::vector<BYTE> lv;
    std::vector<int> l2v;
    if (!usp_vec_resize(lv, d->items.size()) || !usp_vec_resize(d->visual, d->items.size()) || !usp_vec_resize(l2v, d->items.size())) {
        tt_ScriptFreeCache(&d->sc); delete d; return E_OUTOFMEMORY;
    }
    for (size_t i = 0; i < d->items.size(); i++) lv[i] = (BYTE)d->items[i].a.s.uBidiLevel;
    if (!d->items.empty()) tt_ScriptLayout((int)lv.size(), lv.data(), d->visual.data(), l2v.data());
    int x = 0;
    for (int v : d->visual) { d->items[v].x = x; x += d->items[v].width; }
    d->size.cx = x;
    if (d->sc) d->size.cy = ((usp_cache *)d->sc)->tm.tmHeight;
    else if (hdc) { pthread_once(&gdi_once, gdi_load); TEXTMETRICW_ tm = {}; if (gdi.GetTextMetricsW(hdc, &tm)) d->size.cy = tm.tmHeight; }
    {
        tt::SysvScopedLock l(g_usp_ssa_lock);
        if (!tt::try_hash_insert_probe(g_usp_ssa_live)) {
            l.unlock();
            tt_ScriptFreeCache(&d->sc);
            delete d;
            return E_OUTOFMEMORY;
        }
        g_usp_ssa_live.insert(d);
    }
    if (!tt_poke(pssa, (void *)d)) {
        bool owned = false;
        {
            tt::SysvScopedLock l(g_usp_ssa_lock);
            owned = g_usp_ssa_live.erase(d) != 0;
        }
        if (owned) {
            tt_ScriptFreeCache(&d->sc);
            delete d;
        }
        return E_INVALIDARG;
    }
    return S_OK;
}
static WINAPI TT_NOSP HRESULT tt_ScriptStringAnalyse(HDC hdc, const void *str, int n, int nglyphs, int charset, DWORD flags, int req_width,
                                                     SCRIPT_CONTROL_ *ctl, SCRIPT_STATE_ *st, const int *dx, SCRIPT_TABDEF_ *tabs, const BYTE *in_class,
                                                     void **pssa)
{
    if (!str || !pssa) return E_INVALIDARG;
    return script_string_analyse_ms(hdc, str, n, nglyphs, charset, flags, req_width, ctl, st, dx, tabs, in_class, pssa);
}
static WINAPI __attribute__((noinline)) HRESULT script_string_free_ms(void **pssa)
{
    void *p = nullptr;
    if (!tt_mem_writable(pssa, sizeof(*pssa)) || !tt_peek_ptr(pssa, &p) || !p) return E_INVALIDARG;
    bool tracked = false;
    {
        tt::SysvScopedLock l(g_usp_ssa_lock);
        tracked = g_usp_ssa_live.erase(p) > 0;
    }
    if (!tracked) return E_INVALIDARG;
    ssa_data *d = (ssa_data *)p;
    if (d->sc) tt_ScriptFreeCache(&d->sc);
    delete d;
    (void)tt_poke(pssa, (void *)nullptr);
    return S_OK;
}
static WINAPI TT_NOSP HRESULT tt_ScriptStringFree(void **pssa)
{
    if (!pssa) return E_INVALIDARG;
    return script_string_free_ms(pssa);
}
static WINAPI __attribute__((noinline)) const SIZE *script_string_psize_ms(void *ssa)
{
    ssa_data *d = (ssa_data *)ssa;
    /* Win11 returns &ssa->size without dereferencing invalid/unmapped handles; honor SSA_GLYPHS for live handles under lock. */
    tt::ScopedLock l(g_usp_ssa_lock);
    return (g_usp_ssa_live.find(d) != g_usp_ssa_live.end()) ? ((d->flags & SSA_GLYPHS) ? &d->size : nullptr) : &d->size;
}
static WINAPI TT_NOSP const SIZE *tt_ScriptString_pSize(void *ssa)
{
    if (!ssa) return nullptr;
    return script_string_psize_ms(ssa);
}
static WINAPI TT_NOSP const int *tt_ScriptString_pcOutChars(void *ssa) { ssa_data *d = (ssa_data *)ssa; return d ? &d->out_chars : nullptr; }
static WINAPI __attribute__((noinline)) const SCRIPT_LOGATTR_ *script_string_plogattr_ms(void *ssa)
{
    ssa_data *d = (ssa_data *)ssa;
    tt::ScopedLock l(g_usp_ssa_lock);
    return (g_usp_ssa_live.find(d) != g_usp_ssa_live.end() && (d->flags & SSA_BREAK)) ? d->logattr.data() : nullptr;
}
static WINAPI TT_NOSP const SCRIPT_LOGATTR_ *tt_ScriptString_pLogAttr(void *ssa)
{
    if (!ssa) return nullptr;
    return script_string_plogattr_ms(ssa);
}

static WINAPI __attribute__((noinline)) bool ssa_is_live(void *ssa)
{
    if (!ssa) return false;
    tt::ScopedLock l(g_usp_ssa_lock);
    return g_usp_ssa_live.find(ssa) != g_usp_ssa_live.end();
}

static WINAPI TT_NOSP HRESULT tt_ScriptStringCPtoX(void *ssa, int cp, BOOL trailing, int *x)
{
    if (!x || !usp_peek_writable(x, sizeof(*x)) || !ssa_is_live(ssa)) return E_INVALIDARG;
    ssa_data *d = (ssa_data *)ssa;
    if (!(d->flags & SSA_GLYPHS)) return E_INVALIDARG;
    int n = (int)d->text.size();
    if (cp < 0 || cp > n) { d->invalid = true; return E_INVALIDARG; }
    int i = item_of(d, cp);
    if (i < 0) {
        /* the end of the line: the logical end of the last item */
        if (d->items.empty()) { *x = 0; return S_OK; }
        ssa_item &it = d->items.back();
        bool rtl = it.a.fRTL && !it.a.fLogicalOrder;
        *x = rtl ? it.x : it.x + it.width;
        return S_OK;
    }
    ssa_item &it = d->items[i];
    int ix = 0;
    HRESULT hr = tt_ScriptCPtoX(cp - it.first, trailing, it.len, (int)it.glyphs.size(), it.logclust.data(), it.va.data(), it.adv.data(), &it.a, &ix);
    if (hr != S_OK) return hr;
    *x = it.x + ix;
    return S_OK;
}
static WINAPI TT_NOSP HRESULT tt_ScriptStringXtoCP(void *ssa, int x, int *cp, int *trailing)
{
    if (!cp || !trailing || !usp_peek_writable(cp, sizeof(*cp)) || !usp_peek_writable(trailing, sizeof(*trailing)) || !ssa_is_live(ssa)) return E_INVALIDARG;
    ssa_data *d = (ssa_data *)ssa;
    if (!(d->flags & SSA_GLYPHS)) return E_INVALIDARG;
    int n = (int)d->text.size();
    if (d->items.empty()) { *cp = x < 0 ? -1 : n; *trailing = x < 0; return S_OK; }
    if (x < 0) {
        ssa_item &first = d->items[d->visual.front()];
        if (first.a.fRTL && !first.a.fLogicalOrder) { *cp = first.first + first.len; *trailing = 0; }
        else { *cp = -1; *trailing = 1; }
        return S_OK;
    }
    if (x >= d->size.cx) { *cp = n; *trailing = 0; return S_OK; }
    for (int v : d->visual) {
        ssa_item &it = d->items[v];
        if (x < it.x || x >= it.x + it.width) continue;
        int icp = 0, tr = 0;
        HRESULT hr = tt_ScriptXtoCP(x - it.x, it.len, (int)it.glyphs.size(), it.logclust.data(), it.va.data(), it.adv.data(), &it.a, &icp, &tr);
        if (hr != S_OK) return hr;
        if (icp < 0) { icp = 0; tr = 0; }
        else if (icp >= it.len) { icp = it.len - 1; tr = 1; }
        *cp = it.first + icp; *trailing = tr;
        return S_OK;
    }
    *cp = n; *trailing = 0;
    return S_OK;
}
static WINAPI TT_NOSP HRESULT tt_ScriptStringGetLogicalWidths(void *ssa, int *dx)
{
    if (!dx || !ssa_is_live(ssa)) return E_INVALIDARG;
    ssa_data *d = (ssa_data *)ssa;
    if (!(d->flags & SSA_GLYPHS)) return E_INVALIDARG;
    if (!d->text.empty() && !usp_peek_writable(dx, d->text.size() * sizeof(int))) return E_INVALIDARG;
    for (ssa_item &it : d->items) {
        if (!it.len) continue;
        HRESULT hr = tt_ScriptGetLogicalWidths(&it.a, it.len, (int)it.glyphs.size(), it.adv.data(), it.logclust.data(), it.va.data(), dx + it.first);
        if (hr != S_OK) return hr;
    }
    return S_OK;
}
/* per character: the position of its first glyph in the line's visual glyph order */
static WINAPI __attribute__((noinline)) HRESULT script_string_get_order_ms(void *ssa, UINT *order)
{
    if (!ssa_is_live(ssa)) return E_INVALIDARG;
    ssa_data *d = (ssa_data *)ssa;
    if (!(d->flags & SSA_GLYPHS)) return E_INVALIDARG;
    if (!d->text.empty() && !tt_mem_writable(order, d->text.size() * sizeof(UINT))) return E_INVALIDARG;
    std::vector<int> base(d->items.size());
    int g = 0;
    for (int v : d->visual) { base[v] = g; g += (int)d->items[v].glyphs.size(); }
    for (size_t i = 0; i < d->items.size(); i++)
        for (int k = 0; k < d->items[i].len; k++) order[d->items[i].first + k] = (UINT)(base[i] + d->items[i].logclust[k]);
    return S_OK;
}
static WINAPI TT_NOSP HRESULT tt_ScriptStringGetOrder(void *ssa, UINT *order)
{
    if (!order || !ssa) return E_INVALIDARG;
    return script_string_get_order_ms(ssa, order);
}
static WINAPI TT_NOSP HRESULT tt_ScriptStringValidate(void *ssa)
{
    if (!ssa || !ssa_is_live(ssa)) return E_INVALIDARG;
    ssa_data *d = (ssa_data *)ssa;
    for (const SCRIPT_LOGATTR_ &l : d->logattr) if (l.fInvalid) return S_FALSE;
    return S_OK;
}
static WINAPI __attribute__((noinline)) HRESULT script_string_out_ms(void *ssa, int x, int y, UINT opts, const RECT *rc, int min_sel, int max_sel, BOOL disabled)
{
    if (!ssa_is_live(ssa)) return E_INVALIDARG;
    ssa_data *d = (ssa_data *)ssa;
    if (!(d->flags & SSA_GLYPHS)) { tt_set_last_error(0); return E_INVALIDARG; }
    RECT rc_snap = {};
    if (rc) {
        if (!tt_mem_readable(rc, sizeof(*rc))) return E_INVALIDARG;
        tt_read_once(rc_snap, rc);
        rc = &rc_snap;
    }
    opts &= 4 /* ETO_CLIPPED */ | 2 /* ETO_OPAQUE */;
    HDC hdc = d->hdc;
    for (int v : d->visual) {
        ssa_item &it = d->items[v];
        if (it.glyphs.empty()) continue;
        HRESULT hr = tt_ScriptTextOut(hdc, &d->sc, x + it.x, y, opts, rc, &it.a, nullptr, 0, it.glyphs.data(), (int)it.glyphs.size(), it.adv.data(), nullptr, it.off.data());
        if (hr != S_OK) return hr;
        opts &= ~2u;   /* the background once */
    }
    /* the selection: highlight colours, clipped to the selected characters */
    int n = (int)d->text.size();
    min_sel = std::max(min_sel, 0); max_sel = std::min(max_sel, n);
    if (min_sel >= max_sel || disabled) return S_OK;
    auto SetTextColor_ = (DWORD (WINAPI *)(HDC, DWORD))TT_CACHED_FN("gdi32", "SetTextColor");
    auto SetBkColor_ = (DWORD (WINAPI *)(HDC, DWORD))TT_CACHED_FN("gdi32", "SetBkColor");
    auto SetBkMode_ = (int (WINAPI *)(HDC, int))TT_CACHED_FN("gdi32", "SetBkMode");
    auto GetSysColor_ = (DWORD (WINAPI *)(int))TT_CACHED_FN("user32", "GetSysColor");
    DWORD old_text = SetTextColor_(hdc, GetSysColor_(14 /* COLOR_HIGHLIGHTTEXT */));
    DWORD old_bk = SetBkColor_(hdc, GetSysColor_(13 /* COLOR_HIGHLIGHT */));
    int old_mode = SetBkMode_(hdc, 2 /* OPAQUE */);
    usp_cache *c = (usp_cache *)d->sc;
    int height = c ? c->tm.tmHeight : d->size.cy;
    /* each item once, clipped to its selected characters (one x range: an item has one direction) */
    for (ssa_item &it : d->items) {
        int a0 = std::max(min_sel, it.first) - it.first, b0 = std::min(max_sel, it.first + it.len) - it.first;
        if (a0 >= b0 || it.glyphs.empty()) continue;
        bool rtl = it.a.fRTL && !it.a.fLogicalOrder;
        std::vector<cluster> cl; int total;
        clusters(it.len, (int)it.glyphs.size(), it.logclust.data(), it.adv.data(), rtl, cl, &total);
        std::vector<int> lead, trail;
        char_edges(cl, it.len, rtl, sc_caret(sc_clamp(it.a.eScript)), lead, trail);
        int lo = INT_MAX, hi = INT_MIN;
        for (int k = a0; k < b0; k++) { lo = std::min({ lo, lead[k], trail[k] }); hi = std::max({ hi, lead[k], trail[k] }); }
        if (lo >= hi) continue;
        RECT sel = { x + it.x + lo, y, x + it.x + hi, y + height };
        if (rc && (opts & 4)) { sel.left = std::max(sel.left, rc->left); sel.top = std::max(sel.top, rc->top); sel.right = std::min(sel.right, rc->right); sel.bottom = std::min(sel.bottom, rc->bottom); }
        if (sel.left >= sel.right || sel.top >= sel.bottom) continue;
        tt_ScriptTextOut(hdc, &d->sc, x + it.x, y, 4 | 2, &sel, &it.a, nullptr, 0, it.glyphs.data(), (int)it.glyphs.size(), it.adv.data(), nullptr, it.off.data());
    }
    SetTextColor_(hdc, old_text); SetBkColor_(hdc, old_bk); SetBkMode_(hdc, old_mode);
    return S_OK;
}
static WINAPI TT_NOSP HRESULT tt_ScriptStringOut(void *ssa, int x, int y, UINT opts, const RECT *rc, int min_sel, int max_sel, BOOL disabled)
{
    if (!ssa) return E_INVALIDARG;
    return script_string_out_ms(ssa, x, y, opts, rc, min_sel, max_sel, disabled);
}

/* undocumented helpers of the Windows XP era LPK and Uniscribe memory allocators */
static pthread_mutex_t g_usp_alloc_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_set<void *> g_usp_allocs;

static WINAPI TT_NOSP BOOL tt_LpkPresent(void) { return FALSE; }
static WINAPI __attribute__((noinline)) HRESULT usp_alloc_ms(int size, void **ptr)
{
    if (!tt_mem_writable(ptr, sizeof(*ptr)) || !tt_poke(ptr, (void *)nullptr)) return (HRESULT)0x80070057; /* E_INVALIDARG */
    if (size < 0) return (HRESULT)0x80070057;
    void *p = calloc(1, size > 0 ? (size_t)size : 1u);
    if (!p) return (HRESULT)0x8007000E; /* E_OUTOFMEMORY */
    {
        tt::SysvScopedLock l(g_usp_alloc_lock);
        if (!tt::try_hash_insert_probe(g_usp_allocs)) {
            l.unlock();
            free(p);
            return (HRESULT)0x8007000E; /* E_OUTOFMEMORY */
        }
        g_usp_allocs.insert(p);
    }
    if (!tt_poke(ptr, p)) {
        bool owned = false;
        {
            tt::SysvScopedLock l(g_usp_alloc_lock);
            owned = g_usp_allocs.erase(p) != 0;
        }
        if (owned) free(p);
        return (HRESULT)0x80070057; /* E_INVALIDARG */
    }
    return S_OK;
}
static WINAPI TT_NOSP HRESULT tt_UspAllocCache(int size, void **ptr)
{
    if (!ptr) return (HRESULT)0x80070057;
    return usp_alloc_ms(size, ptr);
}
static WINAPI TT_NOSP HRESULT tt_UspAllocTemp(int size, void **ptr)
{
    if (!ptr) return (HRESULT)0x80070057;
    return usp_alloc_ms(size, ptr);
}
static WINAPI __attribute__((noinline)) HRESULT usp_free_mem_ms(void *ptr)
{
    bool tracked = false;
    {
        tt::SysvScopedLock l(g_usp_alloc_lock);
        tracked = g_usp_allocs.erase(ptr) > 0;
    }
    if (!tracked) return (HRESULT)0x80070057;
    free(ptr);
    return S_OK;
}
static WINAPI TT_NOSP HRESULT tt_UspFreeMem(void *ptr)
{
    if (!ptr) return (HRESULT)0x80070057;
    return usp_free_mem_ms(ptr);
}

TT_EXPORTS("usp10", usp10,
    TT_X(ScriptApplyDigitSubstitution), TT_X(ScriptApplyLogicalWidth), TT_X(ScriptBreak), TT_X(ScriptCPtoX), TT_X(ScriptCacheGetHeight),
    TT_X(ScriptFreeCache), TT_X(ScriptGetCMap), TT_X(ScriptGetFontAlternateGlyphs), TT_X(ScriptGetFontFeatureTags), TT_X(ScriptGetFontLanguageTags),
    TT_X(ScriptGetFontProperties), TT_X(ScriptGetFontScriptTags), TT_X(ScriptGetGlyphABCWidth), TT_X(ScriptGetLogicalWidths), TT_X(ScriptGetProperties),
    TT_X(ScriptIsComplex), TT_X(ScriptItemize), TT_X(ScriptItemizeOpenType), TT_X(ScriptJustify), TT_X(ScriptLayout), TT_X(ScriptPlace),
    TT_X(ScriptPlaceOpenType), TT_X(ScriptPositionSingleGlyph), TT_X(ScriptRecordDigitSubstitution), TT_X(ScriptShape), TT_X(ScriptShapeOpenType),
    TT_X(ScriptStringAnalyse), TT_X(ScriptStringCPtoX), TT_X(ScriptStringFree), TT_X(ScriptStringGetLogicalWidths), TT_X(ScriptStringGetOrder),
    TT_X(ScriptStringOut), TT_X(ScriptStringValidate), TT_X(ScriptStringXtoCP), TT_X(ScriptString_pLogAttr), TT_X(ScriptString_pSize),
    TT_X(ScriptString_pcOutChars), TT_X(ScriptSubstituteSingleGlyph), TT_X(ScriptTextOut), TT_X(ScriptXtoCP), TT_X(LpkPresent),
    TT_X(UspAllocCache), TT_X(UspAllocTemp), TT_X(UspFreeMem))
TT_EXPORTS("gdi32", gdi32_usp,
    TT_X(UspAllocCache), TT_X(UspAllocTemp), TT_X(UspFreeMem))
