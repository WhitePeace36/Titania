/*
 * DirectWrite text analysis: IDWriteTextAnalyzer, IDWriteNumberSubstitution, IDWriteTypography.
 *
 *  - AnalyzeScript: script runs from ICU's script property (UAX #24): Common and Inherited characters
 *    join the surrounding run, paired brackets take the script of their opening bracket, characters
 *    whose Script_Extensions include the run's script stay in it. Controls and line/paragraph
 *    separators are runs of their own with DWRITE_SCRIPT_SHAPES_NO_VISUAL. The script value is
 *    ICU's UScriptCode (opaque to callers; GetGlyphs maps it to the OpenType script), except that
 *    runs of only weak characters are 0 and no-visual runs 1: Windows' Unknown (Zzzz) and Common (Zyyy).
 *  - AnalyzeBidi: resolved levels from ICU's UAX #9 implementation, explicit levels from the
 *    embedding/override/isolate controls (rules X1-X8).
 *  - AnalyzeLineBreakpoints: ICU's line break iterator (UAX #14, with the locale's tailoring); range
 *    edges next to more text are NEUTRAL (Windows takes no context from outside the range).
 *  - AnalyzeNumberSubstitution: only the ASCII digit runs the source's substitution changes (as Windows).
 *  - GetGlyphs/GetGlyphPlacements: HarfBuzz when the host has it (loaded at run time like usp10's,
 *    so Arabic joining, Indic reordering, ligatures, marks, kerning and the caller's features work);
 *    without it (or for a face the program implements) the font's cmap with mirroring for RTL runs,
 *    one glyph per code point and clusters on ICU's grapheme boundaries. Glyphs are in logical
 *    order for RTL runs too, the cluster map points to the first glyph of each cluster. Placements
 *    reuse the GPOS result GetGlyphs computed for the same glyphs (a small cache, else shaped again).
 *    Sideways runs (vertical text) shape top to bottom: HarfBuzz's TTB direction (vert/vrt2, vertical GPOS),
 *    else the font's vertical glyph variants; they advance by the vertical metrics (vmtx, else the em box of
 *    ascent and descent), offsets along the run and towards the glyphs' right side.
 *  - Number substitution replaces ASCII digits with the locale's native digits (ICU numbering
 *    systems): NATIONAL/TRADITIONAL always, CONTEXTUAL/FROM_CULTURE inside runs of the digits'
 *    script.
 * IDWriteTextAnalyzer1/2: src/dwrite_analysis.cpp.
 */
#include "dwrite.h"
#include "util/box_vec.h"
#include "util/com_publish.h"
#include "util/guest_array.h"
#include "util/sysv_lock.h"
#include "util/try_alloc.h"
#include "util/try_shared.h"
#include "util/guest_probe.h"
#include "util/read_once.h"

#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
#include "util/unwind_undo.h"
#include FT_TRUETYPE_TABLES_H
#include <dlfcn.h>
#include <math.h>
#include <string>
#include <algorithm>
#include <atomic>
#include <new>
#define U_SHOW_CPLUSPLUS_API 0
#define U_HIDE_OBSOLETE_UTF_OLD_H 1
#include <unicode/uchar.h>
#include <unicode/uscript.h>
#include <unicode/ubidi.h>
#include <unicode/ubrk.h>
#include <unicode/uloc.h>
#include <unicode/unumsys.h>
#include <unicode/unorm2.h>
#include <unicode/utf16.h>
#include "harfbuzz.h"
#include "util/fnv1a.h"
#include "util/unwind_lock.h"
#ifdef TT_HAVE_HARFBUZZ
#define DW_HB 1
#endif

TT_GUID(IID_IDWriteTextAnalyzer, 0xb7e6163e, 0x7f46, 0x43b4, 0x84, 0xb3, 0xe4, 0xe6, 0x24, 0x9c, 0x36, 0x5d);
TT_GUID(IID_IDWriteTextAnalyzer1, 0x80dad800, 0xe21f, 0x4e83, 0x96, 0xce, 0xbf, 0xcc, 0xe5, 0x00, 0xdb, 0x7c);
TT_GUID(IID_IDWriteTextAnalyzer2, 0x553a9ff3, 0x5693, 0x4df7, 0xb5, 0x2b, 0x74, 0x80, 0x6f, 0x7f, 0x2e, 0xb9);
TT_GUID(IID_IDWriteNumberSubstitution, 0x14885cc9, 0xbab0, 0x4f90, 0xb6, 0xed, 0x5c, 0x36, 0x6a, 0x2c, 0xd0, 0x3d);
TT_GUID(IID_IDWriteTypography, 0x55f1112b, 0x1dc2, 0x4b3c, 0x95, 0x41, 0xf4, 0x68, 0x94, 0xed, 0x85, 0xb6);

namespace {

typedef std::u16string ws;
void u16_to_utf8_into(const std::u16string &u, std::string &out)
{
    out.clear();
    if (u.empty()) return;
    bool ascii = true;
    for (char16_t c : u) {
        if (c >= 0x80u) { ascii = false; break; }
    }
    if (ascii) {
        if (!tt::try_str_reserve(out, u.size())) return;
        out.resize(u.size());
        for (size_t i = 0; i < u.size(); i++) out[i] = (char)u[i];
        return;
    }
    char *p = tt_w2u((const WCHAR *)u.c_str(), (int)u.size());
    if (p) {
        size_t n = strlen(p);
        if (tt::try_str_reserve(out, n)) out.assign(p, n);
        free(p);
    }
}
bool copy_text_reuse(std::u16string &t, const WCHAR *p, size_t n, bool *faulted = nullptr)
{
    if (faulted) *faulted = false;
    t.clear();
    if (!n) return true;
    size_t cb = 0;
    if (!tt::checked_mul(n, sizeof(char16_t), &cb) || !tt::try_str_reserve(t, n)) return false;
    t.resize(n);
    if (!tt_probe_peek_copy(&t[0], p, cb)) { t.clear(); if (faulted) *faulted = true; return false; }
    return true;
}
std::string utf8(const WCHAR *s)
{
    if (!s) return std::string();
    std::u16string u;
    if (!tt_read_guest_wstr(s, u, 256) || u.empty()) return std::string();
    std::string r;
    u16_to_utf8_into(u, r);
    return r;
}
inline uint32_t tag_ot(UINT32 dw) { return __builtin_bswap32(dw); }   /* DWRITE_MAKE_OPENTYPE_TAG is little-endian */

/* ================================================================== HarfBuzz (optional, dlopen) */
#ifdef DW_HB
const tt_hb_api *hbp;
decltype(&hb_buffer_reset) hb_buf_reset;
pthread_once_t hb_once = PTHREAD_ONCE_INIT;
/* the shared loader (src/harfbuzz.cpp); TITANIA_DWRITE_NO_HARFBUZZ: tests of the fallback shaper */
void hb_load()
{
    if (getenv("TITANIA_DWRITE_NO_HARFBUZZ")) return;
    hbp = tt_harfbuzz();
    if (hbp) {
        if (void *h = dlopen("libharfbuzz.so.0", RTLD_LAZY | RTLD_NOLOAD)) {
            hb_buf_reset = (decltype(&hb_buffer_reset))dlsym(h, "hb_buffer_reset");
            dlclose(h);
        }
    }
}
bool have_hb() { pthread_once(&hb_once, hb_load); return hbp; }
#define hb (*hbp)

/* the face's tables for HarfBuzz, read through FreeType (under the face lock) */
hb_blob_t *hb_table(hb_face_t *, hb_tag_t tag, void *user)
{
    FaceData *d = (FaceData *)user;
    if (!tag) return NULL;
    tt::SysvScopedLock l(d->lock);
    FT_ULong len = 0;
    if (FT_Load_Sfnt_Table(d->face, tag, 0, NULL, &len) || !len) return NULL;
    uint8_t *buf = (uint8_t *)malloc(len);
    if (!buf) return NULL;
    if (FT_Load_Sfnt_Table(d->face, tag, 0, buf, &len)) { free(buf); return NULL; }
    return hb.blob_create((const char *)buf, (unsigned)len, HB_MEMORY_MODE_READONLY, buf, free);
}
void hb_free_font(void *f) { hb.font_destroy((hb_font_t *)f); }
/* the face's HarfBuzz font, scaled to design units; created once per FaceData */
hb_font_t *hb_font_of(FaceData *d)
{
    if (void *f = d->shaper.load(std::memory_order_acquire)) return (hb_font_t *)f;
    unsigned upem;
    { tt::SysvScopedLock l(d->lock); upem = d->face->units_per_EM ? d->face->units_per_EM : 2048; d->shaper_free = hb_free_font; }
    hb_face_t *face = hb.face_create_for_tables(hb_table, d, NULL);
    hb.face_set_upem(face, upem);
    hb_font_t *font = hb.font_create(face);
    hb.face_destroy(face);
    hb.font_set_scale(font, (int)upem, (int)upem);
    void *expected = nullptr;
    if (!d->shaper.compare_exchange_strong(expected, font, std::memory_order_acq_rel)) { hb.font_destroy(font); return (hb_font_t *)expected; }
    return font;
}
#endif

/* ================================================================== text from the source */

} // namespace
HRESULT dwrite_fetch_text(IDWriteTextAnalysisSource *src, UINT32 pos, UINT32 len, tt::TryBuf &out)
{
    if (!src || !tt_probe_com_iface(src, 8, true)) return E_INVALIDARG;
    out.drop_front(out.size());
    size_t fetched = 0;
    while (fetched < len) {
        UINT32 cur_pos;
        if (__builtin_add_overflow(pos, (UINT32)fetched, &cur_pos)) break;
        const WCHAR *p = NULL; UINT32 n = 0;
        HRESULT hr;
        { tt::CallOut app; hr = src->GetTextAtPosition(cur_pos, &p, &n); }
        if (FAILED(hr) || !p || !n) break;
        size_t take = std::min<size_t>(n, (size_t)len - fetched);
        size_t cb = 0, old_sz = out.size(), new_sz = 0;
        if (!tt::checked_mul(take, sizeof(char16_t), &cb) || !tt::checked_add(old_sz, cb, &new_sz)) return E_OUTOFMEMORY;
        if (!tt_mem_readable(p, cb)) return E_INVALIDARG;
        if (!out.resize(new_sz)) return E_OUTOFMEMORY;
        if (!tt_peek_copy(out.data() + old_sz, p, cb)) { out.resize(old_sz); return E_INVALIDARG; }
        fetched += take;
    }
    return S_OK;
}
HRESULT dwrite_fetch_text_sbo(IDWriteTextAnalysisSource *src, UINT32 pos, UINT32 len, char16_t *sbuf, UINT32 sbo_cap, UINT32 *out_n)
{
    size_t fetched = 0;
    while (fetched < len) {
        UINT32 cur_pos;
        if (__builtin_add_overflow(pos, (UINT32)fetched, &cur_pos)) break;
        const WCHAR *p = NULL; UINT32 n = 0;
        HRESULT hr;
        { tt::CallOut app; hr = src->GetTextAtPosition(cur_pos, &p, &n); }
        if (FAILED(hr) || !p || !n) break;
        size_t take = std::min<size_t>(n, (size_t)len - fetched);
        size_t cb = take * sizeof(char16_t);
        if (fetched + take > sbo_cap || !tt_mem_readable(p, cb) || !tt_peek_copy(sbuf + fetched, p, cb)) return E_INVALIDARG;
        fetched += take;
    }
    *out_n = (UINT32)fetched;
    return S_OK;
}
namespace {
/* Read guest BCP-47 locale tag at pos into stack buffer `out[cap]` via single-pass probe. */
size_t locale_tag_at(IDWriteTextAnalysisSource *src, UINT32 pos, char *out, size_t cap)
{
    if (!cap) return 0;
    out[0] = 0;
    const WCHAR *l = NULL; UINT32 n = 0;
    HRESULT hr;
    { tt::CallOut app; hr = src->GetLocaleName(pos, &n, &l); }
    if (hr || !l) return 0;
    std::u16string u;
    if (tt_peek_cstr_u16(l, u, cap, false) != TT_PROBE_STR_OK || u.empty()) return 0;
    size_t o = 0;
    for (size_t i = 0; i < u.size(); i++) {
        if (u[i] >= 0x80) {
            std::string r;
            u16_to_utf8_into(u, r);
            if (r.size() >= cap) return 0;
            memcpy(out, r.data(), r.size() + 1);
            return r.size();
        }
        out[o++] = (char)u[i];
    }
    out[o] = 0;
    return o;
}
/* ICU's form of a locale name ("en-US" -> "en_US") */
std::string icu_locale(const std::string &tag)
{
    if (tag.empty()) return std::string();
    char out[ULOC_FULLNAME_CAPACITY]; UErrorCode err = U_ZERO_ERROR; int32_t parsed = 0;
    uloc_forLanguageTag(tag.c_str(), out, sizeof out, &parsed, &err);
    return U_SUCCESS(err) ? std::string(out) : std::string();
}

/* ================================================================== script itemization */

bool no_visual(UChar32 c)
{
    int t = u_charType(c);
    if (t == U_CONTROL_CHAR || t == U_LINE_SEPARATOR || t == U_PARAGRAPH_SEPARATOR) return true;
    if (t == U_FORMAT_CHAR) {
        if (c == 0x00AD || c == 0x200C || c == 0x200D) return false;
        if ((c >= 0x0600 && c <= 0x0605) || c == 0x06DD || c == 0x070F || c == 0x0890 || c == 0x0891 || c == 0x08E2) return false;
        return true;
    }
    return false;
}
bool weak_script(int sc) { return sc == USCRIPT_COMMON || sc == USCRIPT_INHERITED || sc == USCRIPT_UNKNOWN; }

struct ScriptRun { UINT32 start, len; int script; bool novisual; };
bool script_runs_into(const char16_t *s, UINT32 n, ScriptRun *sbo, size_t sbo_cap, size_t *out_n, std::vector<ScriptRun> **heap_out)
{
    *out_n = 0;
    *heap_out = nullptr;
    size_t rn = 0;
    std::vector<ScriptRun> *heap = nullptr;
    auto push_run = [&](UINT32 at, int sc, bool nv) -> bool {
        ScriptRun r{ at, 0, sc, nv };
        if (!heap && rn < sbo_cap) { sbo[rn++] = r; return true; }
        if (!heap) {
            heap = new (std::nothrow) std::vector<ScriptRun>();
            if (!heap) return false;
            size_t cap = sbo_cap * 2;
            if (!tt::try_vec_grow(*heap, cap)) { delete heap; heap = nullptr; return false; }
            heap->assign(sbo, sbo + rn);
        } else if (heap->size() == heap->capacity()) {
            size_t next = 0;
            if (!tt::checked_add(heap->size(), (size_t)1, &next) || !tt::try_vec_grow(*heap, next)) {
                delete heap;
                heap = nullptr;
                return false;
            }
        }
        heap->push_back(r);
        return true;
    };
    auto empty_runs = [&]() { return heap ? heap->empty() : rn == 0; };
    auto back_run = [&]() -> ScriptRun & { return heap ? heap->back() : sbo[rn - 1]; };
    UINT32 i = 0;
    while (i < n) {
        UINT32 at = i; UChar32 c;
        U16_NEXT(s, i, n, c);
        if (no_visual(c)) {
            if (empty_runs() || !back_run().novisual) { if (!push_run(at, USCRIPT_INHERITED, true)) return false; }
            back_run().len = i - back_run().start;
            continue;
        }
        UErrorCode err = U_ZERO_ERROR;
        int sc = uscript_getScript(c, &err);
        if (U_FAILURE(err)) sc = USCRIPT_UNKNOWN;
        if (empty_runs() || back_run().novisual) { if (!push_run(at, weak_script(sc) ? USCRIPT_COMMON : sc, false)) return false; }
        ScriptRun &r = back_run();
        if (!weak_script(sc) && sc != r.script) {
            if (weak_script(r.script)) {
                r.script = sc;   /* leading Common characters take the first real script */
            } else {
                UScriptCode ext[32]; err = U_ZERO_ERROR;
                int ne = uscript_getScriptExtensions(c, ext, 32, &err);
                bool shared = false;
                for (int k = 0; U_SUCCESS(err) && k < ne; k++) if (ext[k] == r.script) shared = true;
                if (!shared && !push_run(at, sc, false)) return false;
            }
        }
        back_run().len = i - back_run().start;
    }
    *out_n = heap ? heap->size() : rn;
    *heap_out = heap;
    return true;
}

/* ================================================================== bidi */

/* explicit embedding levels (DirectWrite UBA 5.2 X1-X8: LRE/RLE/LRO/RLO take the new pushed level; PDF takes the popped level) */
void explicit_levels(const char16_t *s, UINT32 n, UBiDiLevel para, UINT8 *out)
{
    memset(out, para, n);
    UBiDiLevel stack[128]; int depth = 0;
    stack[0] = para;
    int overflow_embeddings = 0;
    for (UINT32 i = 0; i < n;) {
        UINT32 at = i; UChar32 c;
        U16_NEXT(s, i, n, c);
        UCharDirection d = u_charDirection(c);
        if (d == U_RIGHT_TO_LEFT_EMBEDDING || d == U_RIGHT_TO_LEFT_OVERRIDE || d == U_LEFT_TO_RIGHT_EMBEDDING || d == U_LEFT_TO_RIGHT_OVERRIDE) {
            bool rtl = d == U_RIGHT_TO_LEFT_EMBEDDING || d == U_RIGHT_TO_LEFT_OVERRIDE;
            UBiDiLevel cur = stack[depth];
            int next = rtl ? (cur + 1) | 1 : (cur + 2) & ~1;
            if (next <= 61 && !overflow_embeddings && depth < 127) stack[++depth] = (UBiDiLevel)next;
            else overflow_embeddings++;
            for (UINT32 k = at; k < i; k++) out[k] = stack[depth];
        } else if (d == U_POP_DIRECTIONAL_FORMAT) {
            UBiDiLevel cur = stack[depth];
            for (UINT32 k = at; k < i; k++) out[k] = cur;
            if (overflow_embeddings) overflow_embeddings--;
            else if (depth > 0) depth--;
        } else if (d == U_BLOCK_SEPARATOR) {
            depth = 0; overflow_embeddings = 0;
            for (UINT32 k = at; k < i; k++) out[k] = para;
        } else {
            UBiDiLevel cur = stack[depth];
            for (UINT32 k = at; k < i; k++) out[k] = cur;
        }
    }
}

/* ================================================================== number substitution */

struct NumberSubst final : tt::LiveCom<NumberSubst, IDWriteNumberSubstitution> {
    int method = 0; std::string locale; BOOL ignore = FALSE;
    char16_t cached_zero = 0;
    int cached_script = USCRIPT_INVALID_CODE;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDWriteNumberSubstitution }); }
    void init_zero()
    {
        cached_zero = 0;
        cached_script = USCRIPT_INVALID_CODE;
        if (method == 2 /* NONE */) return;
        std::string loc = icu_locale(locale);
        if (loc.empty()) return;
        loc += method == 4 ? "@numbers=traditional" : "@numbers=native";
        UErrorCode err = U_ZERO_ERROR;
        UNumberingSystem *ns = unumsys_open(loc.c_str(), &err);
        if (U_FAILURE(err) || !ns) return;
        if (!unumsys_isAlgorithmic(ns) && unumsys_getRadix(ns) == 10) {
            UChar desc[16]; err = U_ZERO_ERROR;
            int32_t len = unumsys_getDescription(ns, desc, 16, &err);
            if (U_SUCCESS(err) && len >= 10 && !U16_IS_SURROGATE(desc[0]) && desc[0] != u'0') {
                cached_zero = desc[0];
                err = U_ZERO_ERROR;
                cached_script = uscript_getScript(cached_zero, &err);
            }
        }
        unumsys_close(ns);
    }
    /* the locale's native zero for this method (0: none) and whether it applies only in runs of its script */
    char16_t zero(bool *contextual) const
    {
        *contextual = method == 0 /* FROM_CULTURE */ || method == 1 /* CONTEXTUAL */;
        return cached_zero;
    }
};
tt::ComPtr<NumberSubst> our_subst(IDWriteNumberSubstitution *s)
{
    return NumberSubst::live().acquire(s);
}

/* ================================================================== typography */

struct Typography final : tt::Com<Typography, IDWriteTypography> {
    std::vector<DWRITE_FONT_FEATURE_> features;
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    ~Typography() { pthread_mutex_destroy(&lock); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDWriteTypography }); }
    HRESULT WINAPI AddFontFeature(DWRITE_FONT_FEATURE_ f) override
    {
        tt::SysvScopedLock l(lock);
        if (!tt::try_vec_grow(features, features.size() + 1u)) return E_OUTOFMEMORY;
        features.push_back(f);
        return S_OK;
    }
    UINT32 WINAPI GetFontFeatureCount() override { tt::ScopedLock l(lock); return (UINT32)features.size(); }
    HRESULT WINAPI TT_NOSP GetFontFeature(UINT32 i, DWRITE_FONT_FEATURE_ *f) override
    {
        if (!f || !tt_mem_writable(f, sizeof *f)) return E_INVALIDARG;
        DWRITE_FONT_FEATURE_ tmp{};
        {
            tt::ScopedLock l(lock);
            if (i >= features.size()) return E_INVALIDARG;
            tmp = features[i];
        }
        return tt_poke_copy(f, &tmp, sizeof tmp) ? S_OK : E_INVALIDARG;
    }
};

/* ================================================================== shaping */

struct Shaped {
    std::vector<UINT16> glyphs;        /* logical order */
    std::vector<UINT32> cluster;       /* first character of the glyph's cluster */
    std::vector<int32_t> adv, dx, dy;  /* design units; dx along the advance, dy up (sideways: towards the glyph's right) */
    std::vector<uint8_t> mark, unsafe; /* GDEF mark class; HarfBuzz unsafe-to-break */
    bool positioned = false;           /* adv/dx/dy hold GPOS results (sideways: adv is GPOS' change of the vertical advance) */
};
struct ShapeFeat { UINT32 tag, param, start, end; };
struct ShapeArgs {
    const char16_t *text; UINT32 len; bool rtl; int script; std::string lang;
    const ShapeFeat *feats; size_t feat_count; uint64_t feat_hash;
    bool sideways;
};

struct GlyphsState {
    tt::TryBuf feat_buf;
    std::u16string loc;
    ws t;
    ShapeArgs a{};
    std::shared_ptr<Shaped> sp;
    std::shared_ptr<FaceData> d;
};

struct PlaceState {
    tt::TryBuf feat_buf;
    std::u16string loc;
    std::vector<int32_t> adv, dx, dy;
    std::vector<uint8_t> zws;
    ShapeArgs a{};
    std::shared_ptr<const Shaped> hit;
    Shaped s;
    std::shared_ptr<FaceData> d;
    ws sub;
    ws text_snap;
    std::vector<UINT16> glyphs_snap;
};

/* Per-thread cache of recently shaped runs (GetGlyphs -> GetGlyphPlacements) and reusable scratch
 * objects (HarfBuzz buffer, ICU UBiDi, GlyphsState/PlaceState), heap-allocated via pthread_key_t so
 * static TLS grows by 0 bytes, threads never contend, and thread exit frees everything cleanly. */
struct CacheEntry {
    FaceData *face = nullptr;
    uint64_t key = 0;
    uint64_t feat_hash = 0;
    int script = 0;
    char16_t zero = 0;
    bool rtl = false;
    bool sideways = false;
    ws text;
    std::string lang;
    std::vector<ShapeFeat> feats;
    std::shared_ptr<FaceData> keep;
    std::shared_ptr<const Shaped> s;
};
struct DigitMemo { uint64_t key = 0; char16_t zero = 0; };
struct LineBreakSlot {
    char tag[128] = {};
    uint8_t tag_len = 0;
    UBreakIterator *bi = nullptr;
};
struct ThreadShapeCache {
    static constexpr unsigned kShapeSlots = 32;
    static constexpr unsigned kDigitSlots = 64;
    static constexpr unsigned kLineBreakSlots = 4;
    CacheEntry entries[kShapeSlots];
    unsigned next = 0;
    DigitMemo digits[kDigitSlots];
    unsigned digit_next = 0;
#ifdef DW_HB
    hb_buffer_t *hb_buf = nullptr;
#endif
    UBiDi *bidi = nullptr;
    LineBreakSlot line_bi[kLineBreakSlots];
    unsigned line_bi_next = 0;
    GlyphsState *gs_scratch = nullptr;
    PlaceState *ps_scratch = nullptr;
    ~ThreadShapeCache()
    {
#ifdef DW_HB
        if (hb_buf && hbp) hb.buffer_destroy(hb_buf);
#endif
        if (bidi) ubidi_close(bidi);
        for (LineBreakSlot &s : line_bi) if (s.bi) ubrk_close(s.bi);
        delete gs_scratch;
        delete ps_scratch;
    }
};
pthread_key_t shape_cache_key;
bool shape_cache_key_ok = false;
pthread_once_t shape_cache_once = PTHREAD_ONCE_INIT;
void shape_cache_dtor(void *p) { delete static_cast<ThreadShapeCache *>(p); }
void shape_cache_key_init(void) { shape_cache_key_ok = (pthread_key_create(&shape_cache_key, shape_cache_dtor) == 0); }
ThreadShapeCache *thread_shape_cache()
{
    pthread_once(&shape_cache_once, shape_cache_key_init);
    if (!shape_cache_key_ok) return nullptr;
    auto *tc = static_cast<ThreadShapeCache *>(pthread_getspecific(shape_cache_key));
    if (!tc) {
        tc = new (std::nothrow) ThreadShapeCache();
        if (!tc) return nullptr;
        if (pthread_setspecific(shape_cache_key, tc) != 0) { delete tc; return nullptr; }
    }
    return tc;
}

int ot_script_of(int script)
{
    if (script < 0 || script >= USCRIPT_CODE_LIMIT || weak_script(script)) return 0;
    const char *n = uscript_getShortName((UScriptCode)script);
    return n && strlen(n) == 4 ? (int)((uint32_t)n[0] << 24 | (uint32_t)n[1] << 16 | (uint32_t)n[2] << 8 | (uint32_t)n[3]) : 0;
}

#ifdef DW_HB
bool hb_shape_run(FaceData *d, const ShapeArgs &a, Shaped &out)
{
    if (a.len > (UINT32)INT_MAX) return false;
    hb_font_t *font = hb_font_of(d);
    ThreadShapeCache *tc = thread_shape_cache();
    hb_buffer_t *b = (tc && hb_buf_reset) ? tc->hb_buf : nullptr;
    if (b) {
        tc->hb_buf = nullptr;
        hb_buf_reset(b);
    } else {
        b = hb.buffer_create();
        if (!b) return false;
    }
    struct HbBufGuard {
        ThreadShapeCache *tc;
        hb_buffer_t *b;
        bool cacheable;
        ~HbBufGuard()
        {
            if (b) {
                if (cacheable && tc && hb_buf_reset && !tc->hb_buf) tc->hb_buf = b;
                else hb.buffer_destroy(b);
            }
        }
    } bg{ tc, b, a.len <= 4096u };
    hb.buffer_add_utf16(b, (const uint16_t *)a.text, (int)a.len, 0, (int)a.len);
    bool rev = a.rtl && !a.sideways;   /* HarfBuzz's RTL output is in visual order; TTB's is logical */
    hb.buffer_set_direction(b, a.sideways ? HB_DIRECTION_TTB : a.rtl ? HB_DIRECTION_RTL : HB_DIRECTION_LTR);
    hb.buffer_set_flags(b, (hb_buffer_flags_t)(HB_BUFFER_FLAG_BOT | HB_BUFFER_FLAG_EOT | HB_BUFFER_FLAG_PRESERVE_DEFAULT_IGNORABLES));
    hb.buffer_set_cluster_level(b, HB_BUFFER_CLUSTER_LEVEL_MONOTONE_GRAPHEMES);
    if (int tag = ot_script_of(a.script)) hb.buffer_set_script(b, hb.script_from_iso15924_tag((hb_tag_t)tag));
    else if (a.script < 0 || a.script >= USCRIPT_CODE_LIMIT) hb.buffer_set_script(b, HB_SCRIPT_UNKNOWN);
    if (!a.lang.empty()) hb.buffer_set_language(b, hb.language_from_string(a.lang.c_str(), -1));
    hb.buffer_guess_segment_properties(b);
    tt::guest_array<hb_feature_t, 32> feats(a.feat_count);
    if (a.feat_count && !feats.p) return false;
    for (size_t k = 0; k < a.feat_count; k++) {
        const ShapeFeat &sf = a.feats[k];
        feats.p[k] = { tag_ot(sf.tag), sf.param, sf.start, sf.end };
    }
    hb.shape(font, b, a.feat_count ? feats.p : nullptr, (unsigned)a.feat_count);
    unsigned n = 0;
    hb_glyph_info_t *gi = hb.buffer_get_glyph_infos(b, &n);
    if (n > 4096u) bg.cacheable = false;
    hb_glyph_position_t *gp = hb.buffer_get_glyph_positions(b, NULL);
    hb_face_t *face = hb.font_get_face(font);
    bool gdef = hb.ot_layout_has_glyph_classes(face);
    if (!tt::try_vec_grow(out.glyphs, n) || !tt::try_vec_grow(out.cluster, n) ||
        !tt::try_vec_grow(out.adv, n) || !tt::try_vec_grow(out.dx, n) || !tt::try_vec_grow(out.dy, n) ||
        !tt::try_vec_grow(out.mark, n) || !tt::try_vec_grow(out.unsafe, n))
        return false;
    out.glyphs.resize(n); out.cluster.resize(n); out.adv.resize(n); out.dx.resize(n); out.dy.resize(n); out.mark.resize(n); out.unsafe.resize(n);
    for (unsigned k = 0; k < n; k++) {
        unsigned v = rev ? n - 1 - k : k;
        out.glyphs[k] = (UINT16)gi[v].codepoint;
        out.cluster[k] = gi[v].cluster;
        if (a.sideways) {
            /* HarfBuzz (y up) places the horizontal origin relative to the vertical one: add that back to get GPOS'
             * own offsets; the advance keeps only GPOS' change, place() adds the font's vertical advance */
            hb_position_t ox = 0, oy = 0;
            hb.font_get_glyph_v_origin(font, gi[v].codepoint, &ox, &oy);
            out.adv[k] = hb.font_get_glyph_v_advance(font, gi[v].codepoint) - gp[v].y_advance;
            out.dx[k] = -(gp[v].y_offset + oy);
            out.dy[k] = gp[v].x_offset + ox;
        } else {
            out.adv[k] = gp[v].x_advance;
            out.dx[k] = a.rtl ? -gp[v].x_offset : gp[v].x_offset;
            out.dy[k] = gp[v].y_offset;
        }
        out.mark[k] = gdef && hb.ot_layout_get_glyph_class(face, gi[v].codepoint) == HB_OT_LAYOUT_GLYPH_CLASS_MARK;
        out.unsafe[k] = (gi[v].mask & HB_GLYPH_FLAG_UNSAFE_TO_BREAK) != 0;
    }
    out.positioned = true;
    return true;
}
#endif

} // namespace

/* ICU's grapheme iterator over s, kept per thread (opening one costs microseconds; closed at thread exit) */
namespace {
__thread UBreakIterator *tls_char_breaks;
pthread_key_t char_breaks_key;
pthread_once_t char_breaks_once = PTHREAD_ONCE_INIT;
void char_breaks_key_init() { pthread_key_create(&char_breaks_key, [](void *p) { ubrk_close((UBreakIterator *)p); }); }
} // namespace
UBreakIterator *dwrite_char_breaks(const WCHAR *s, UINT32 n)
{
    if (n > (UINT32)INT32_MAX) return nullptr;
    UErrorCode err = U_ZERO_ERROR;
    if (!tls_char_breaks) {
        pthread_once(&char_breaks_once, char_breaks_key_init);
        tls_char_breaks = ubrk_open(UBRK_CHARACTER, "", nullptr, 0, &err);
        if (!tls_char_breaks || U_FAILURE(err)) { tls_char_breaks = nullptr; return nullptr; }
        pthread_setspecific(char_breaks_key, tls_char_breaks);
    }
    ubrk_setText(tls_char_breaks, (const UChar *)s, (int32_t)n, &err);
    return U_SUCCESS(err) ? tls_char_breaks : nullptr;
}
namespace {

/* without HarfBuzz: the cmap, one glyph per code point, mirrored in RTL runs, grapheme clusters */
/* (the face may be the program's, and a layout calls this under its lock: a tt::CallOut for each call, where a thread that
 * was ended does not go on) */
HRESULT simple_shape(IDWriteFontFace *face, const ShapeArgs &a, Shaped &out)
{
    static std::atomic<const UNormalizer2 *> s_nfc{nullptr};
    const UNormalizer2 *nfc = s_nfc.load(std::memory_order_acquire);
    if (!nfc) {
        UErrorCode nerr = U_ZERO_ERROR;
        const UNormalizer2 *inst = unorm2_getNFCInstance(&nerr);
        if (U_SUCCESS(nerr) && inst) {
            s_nfc.store(inst, std::memory_order_release);
            nfc = inst;
        }
    }
    tt::BoxVec<UINT32> cps_b, at_b;
    if (!cps_b.v || !at_b.v) return E_OUTOFMEMORY;
    std::vector<UINT32> &cps = *cps_b.v;
    std::vector<UINT32> &at = *at_b.v;
    for (UINT32 i = 0; i < a.len;) {
        UINT32 s = i; UChar32 c;
        U16_NEXT(a.text, i, a.len, c);
        if (a.rtl && u_isMirrored(c)) c = u_charMirror(c);
        if (nfc && c >= 0x0300 && !cps.empty() && u_getCombiningClass(c) != 0) {
            UChar32 comp = unorm2_composePair(nfc, (UChar32)cps.back(), c);
            if (comp >= 0) {
                UINT32 ucomp = (UINT32)comp;
                UINT16 gid = 0;
                HRESULT ghr;
                { tt::CallOut app; ghr = face->GetGlyphIndices(&ucomp, 1, &gid); }
                if (ghr == S_OK && gid != 0) {
                    cps.back() = ucomp;
                    continue;
                }
            }
        }
        if (!tt::try_vec_grow(cps, cps.size() + 1u) || !tt::try_vec_grow(at, at.size() + 1u))
            return E_OUTOFMEMORY;
        cps.push_back((UINT32)c); at.push_back(s);
    }
    if (!tt::try_vec_grow(out.glyphs, cps.size())) return E_OUTOFMEMORY;
    out.glyphs.resize(cps.size());
    if (!cps.empty()) {
        size_t cnt = cps.size(), cbytes = 0, gbytes = 0;
        if (!tt::checked_mul(cnt, sizeof(UINT32), &cbytes) ||
            !tt::checked_mul(cnt, sizeof(UINT16), &gbytes)) return E_OUTOFMEMORY;
        auto *g_cps = (UINT32 *)tt_heap_alloc(cbytes, false);
        if (!g_cps) return E_OUTOFMEMORY;
        tt::UnwindUndo cps_undo(g_cps, tt_heap_free);
        auto *g_glyphs = (UINT16 *)tt_heap_alloc(gbytes, true);
        if (!g_glyphs) { cps_undo.end(); tt_heap_free(g_cps); return E_OUTOFMEMORY; }
        tt::UnwindUndo g_undo(g_glyphs, tt_heap_free);
        memcpy(g_cps, cps.data(), cbytes);
        HRESULT hr;
        { tt::CallOut app; hr = face->GetGlyphIndices(g_cps, (UINT32)cnt, g_glyphs); }
        cps_undo.end();
        tt_heap_free(g_cps);
        if (hr) { g_undo.end(); tt_heap_free(g_glyphs); return hr; }
        if (a.sideways) {   /* the font's vertical forms (vert/vrt2), when it is an IDWriteFontFace1 */
            void *p = NULL; HRESULT qhr;
            { GUID iid_f1 = IID_IDWriteFontFace1; tt::CallOut app; qhr = face->QueryInterface(iid_f1, &p); }
            if (qhr == S_OK && p) {
                tt::UnwindUndo p_undo(p, [](void *q) {
                    if (tt_probe_com_iface(q, 3, true)) { tt::CallOut app; static_cast<tt::IUnknown *>(q)->Release(); }
                });
                if (tt_probe_com_iface(p, 30, true)) {
                    auto *f1 = static_cast<IDWriteFontFace1 *>(p);
                    { tt::CallOut app; f1->GetVerticalGlyphVariants((UINT32)cnt, g_glyphs, g_glyphs); }
                }
                p_undo.end();
                if (tt_probe_com_iface(p, 3, true)) { tt::CallOut app; static_cast<tt::IUnknown *>(p)->Release(); }
            }
        }
        memcpy(out.glyphs.data(), g_glyphs, gbytes);
        g_undo.end();
        tt_heap_free(g_glyphs);
    }
    /* grapheme clusters */
    tt::BoxVec<UINT32> cluster_b;
    if (!cluster_b.v || !tt::try_vec_grow(*cluster_b.v, a.len)) return E_OUTOFMEMORY;
    std::vector<UINT32> &cluster_of = *cluster_b.v;
    cluster_of.assign(a.len, 0);
    if (UBreakIterator *bi = dwrite_char_breaks((const WCHAR *)a.text, a.len)) {
        int32_t prev = 0;
        for (int32_t b = ubrk_next(bi); b != UBRK_DONE; b = ubrk_next(bi)) { for (int32_t k = prev; k < b; k++) cluster_of[k] = (UINT32)prev; prev = b; }
    } else {
        for (UINT32 k = 0; k < a.len; k++) cluster_of[k] = k;
    }
    size_t n = cps.size();
    if (!tt::try_vec_grow(out.cluster, n) || !tt::try_vec_grow(out.adv, n) ||
        !tt::try_vec_grow(out.dx, n) || !tt::try_vec_grow(out.dy, n) ||
        !tt::try_vec_grow(out.mark, n) || !tt::try_vec_grow(out.unsafe, n))
        return E_OUTOFMEMORY;
    out.cluster.resize(n); out.adv.assign(n, 0); out.dx.assign(n, 0); out.dy.assign(n, 0); out.mark.resize(n); out.unsafe.assign(n, 0);
    /* Check OpenType GDEF GlyphClassDef when available (matches HarfBuzz path on i386 builds without libharfbuzz). */
    const uint8_t *gdef = nullptr; UINT32 gdef_sz = 0; void *gdef_ctx = nullptr; BOOL gdef_ok = FALSE;
    UINT32 cd_off = 0; HRESULT thr;
    { tt::CallOut app; thr = face->TryGetFontTable(0x46454447u /* 'GDEF' */, (const void **)&gdef, &gdef_sz, &gdef_ctx, &gdef_ok); }
    if (!FAILED(thr) && gdef_ok && gdef && gdef_sz >= 12 && tt_mem_readable(gdef, gdef_sz)) {
        cd_off = ((UINT32)gdef[4] << 8) | gdef[5];
        if (cd_off == 0 || cd_off + 4 > gdef_sz) cd_off = 0;
    }
    auto gdef_class = [&](UINT16 gid) -> UINT16 {
        if (!cd_off) return 0;
        const uint8_t *p = gdef + cd_off;
        UINT32 rem = gdef_sz - cd_off;
        UINT16 fmt = (UINT16)(((UINT16)p[0] << 8) | p[1]);
        if (fmt == 1 && rem >= 6) {
            UINT16 start = (UINT16)(((UINT16)p[2] << 8) | p[3]);
            UINT16 cnt = (UINT16)(((UINT16)p[4] << 8) | p[5]);
            if (gid >= start && (UINT32)(gid - start) < cnt && 6u + ((UINT32)(gid - start) + 1u) * 2u <= rem) {
                UINT32 off = 6u + (UINT32)(gid - start) * 2u;
                return (UINT16)(((UINT16)p[off] << 8) | p[off + 1]);
            }
        } else if (fmt == 2 && rem >= 4) {
            UINT16 nrec = (UINT16)(((UINT16)p[2] << 8) | p[3]);
            if (4u + (UINT32)nrec * 6u <= rem) {
                UINT32 lo = 0, hi = nrec;
                while (lo < hi) {
                    UINT32 mid = lo + (hi - lo) / 2;
                    const uint8_t *r = p + 4u + mid * 6u;
                    UINT16 s = (UINT16)(((UINT16)r[0] << 8) | r[1]);
                    UINT16 e = (UINT16)(((UINT16)r[2] << 8) | r[3]);
                    if (gid < s) hi = mid;
                    else if (gid > e) lo = mid + 1;
                    else return (UINT16)(((UINT16)r[4] << 8) | r[5]);
                }
            }
        }
        return 0;
    };
    for (size_t k = 0; k < n; k++) {
        out.cluster[k] = cluster_of[at[k]];
        if (cd_off) {
            out.mark[k] = gdef_class(out.glyphs[k]) == 3 /* GDEF_CLASS_MARK */;
        } else {
            int t = u_charType((UChar32)cps[k]);
            out.mark[k] = t == U_NON_SPACING_MARK || t == U_ENCLOSING_MARK;
        }
    }
    if (gdef_ctx) { tt::CallOut app; face->ReleaseFontTable(gdef_ctx); }
    out.positioned = false;
    return S_OK;
}

uint64_t shape_key(const ShapeArgs &a)
{
    uint64_t h = TT_FNV1A_64_OFFSET;
    auto mix = [&](uint64_t v) { h ^= v; h *= TT_FNV1A_64_PRIME; };
    for (UINT32 i = 0; i < a.len; i++) mix(a.text[i]);
    mix(a.len); mix(a.rtl); mix((uint64_t)a.script); mix(a.sideways);
    for (char c : a.lang) mix((uint8_t)c);
    mix(a.feat_hash);
    return h;
}
/* the digits GetGlyphs substituted, by its cache key: GetGlyphPlacements gets the text as given and no
 * substitution, so on a cache miss it reshapes with these (review 139 L4: else the glyphs differ and the
 * run loses its GPOS positions). The latest shape of a key wins: zero 0 clears the entry. */
void digits_put(ThreadShapeCache &tc, uint64_t key, char16_t zero)
{
    for (DigitMemo &m : tc.digits) if (m.zero && m.key == key) { m.zero = zero; return; }
    if (zero) tc.digits[tc.digit_next++ % ThreadShapeCache::kDigitSlots] = { key, zero };
}
void cache_put(const std::shared_ptr<FaceData> &d, uint64_t key, const ShapeArgs &a, std::shared_ptr<const Shaped> s, char16_t zero)
{
    ThreadShapeCache *tc = thread_shape_cache();
    if (!tc) return;
    digits_put(*tc, key, zero);
    CacheEntry &e = tc->entries[tc->next++ % ThreadShapeCache::kShapeSlots];
    e.face = nullptr;
    e.s.reset();
    e.keep.reset();
    if (!tt::try_str_reserve(e.text, a.len) || !tt::try_str_reserve(e.lang, a.lang.size()) ||
        (a.feat_count && !tt::try_vec_grow(e.feats, a.feat_count)))
        return;
    e.text.assign(a.text, a.len);
    e.lang.assign(a.lang);
    if (a.feat_count) e.feats.assign(a.feats, a.feats + a.feat_count);
    else e.feats.clear();
    e.face = d.get();
    e.keep = d;
    e.key = key;
    e.feat_hash = a.feat_hash;
    e.script = a.script;
    e.zero = zero;
    e.rtl = a.rtl;
    e.sideways = a.sideways;
    e.s = std::move(s);
}
std::shared_ptr<const Shaped> cache_get_exact(FaceData *d, uint64_t key, const ShapeArgs &a, char16_t zero)
{
    ThreadShapeCache *tc = thread_shape_cache();
    if (!tc) return nullptr;
    for (CacheEntry &e : tc->entries) {
        if (e.face == d && e.key == key && e.s && e.zero == zero &&
            e.rtl == a.rtl && e.sideways == a.sideways && e.script == a.script &&
            e.feat_hash == a.feat_hash && e.text.size() == a.len &&
            e.lang == a.lang && e.feats.size() == a.feat_count &&
            (!a.len || memcmp(e.text.data(), a.text, (size_t)a.len * sizeof(char16_t)) == 0) &&
            (!a.feat_count || memcmp(e.feats.data(), a.feats, a.feat_count * sizeof(ShapeFeat)) == 0)) {
            digits_put(*tc, key, zero);
            return e.s;
        }
    }
    return nullptr;
}
std::shared_ptr<const Shaped> cache_get(FaceData *d, uint64_t key, const UINT16 *glyphs, UINT32 n)
{
    ThreadShapeCache *tc = thread_shape_cache();
    if (!tc) return nullptr;
    for (CacheEntry &e : tc->entries)
        if (e.face == d && e.key == key && e.s && e.s->glyphs.size() == n &&
            std::equal(glyphs, glyphs + n, e.s->glyphs.begin()))
            return e.s;
    return nullptr;
}
char16_t digits_get(uint64_t key)
{
    ThreadShapeCache *tc = thread_shape_cache();
    if (!tc) return 0;
    for (const DigitMemo &m : tc->digits) if (m.zero && m.key == key) return m.zero;
    return 0;
}

/* shape a run: HarfBuzz for our faces when available, else the simple path */
HRESULT shape(IDWriteFontFace *face, const ShapeArgs &a, Shaped &out, std::shared_ptr<FaceData> *data_out)
{
    {
        std::shared_ptr<FaceData> d = dwrite_face_data(face, NULL);
        if (data_out) *data_out = d;
#ifdef DW_HB
        if (d && have_hb() && hb_shape_run(d.get(), a, out)) return S_OK;
#endif
    }
    return simple_shape(face, a, out);
}

HRESULT snapshot_features(const DWRITE_TYPOGRAPHIC_FEATURES_ *const *features, const UINT32 *lens, UINT32 ranges,
    UINT32 text_len, tt::TryBuf &out_feats, uint64_t *feat_hash)
{
    uint64_t h = TT_FNV1A_64_OFFSET;
    auto mix = [&](uint64_t v) { h ^= v; h *= TT_FNV1A_64_PRIME; };
    if (!ranges) { *feat_hash = h; return S_OK; }
    if (!features || !lens) return E_INVALIDARG;
    size_t fcb = 0, lcb = 0;
    if (!tt::checked_mul((size_t)ranges, sizeof *features, &fcb) || !tt_mem_readable(features, fcb) ||
        !tt::checked_mul((size_t)ranges, sizeof *lens, &lcb) || !tt_mem_readable(lens, lcb))
        return E_INVALIDARG;
    UINT32 start = 0;
    for (UINT32 r = 0; r < ranges; r++) {
        UINT32 rlen = 0;
        if (!tt_peek_copy(&rlen, lens + r, sizeof rlen)) return E_INVALIDARG;
        mix((uint64_t)rlen | (1ull << 40));
        UINT32 end = rlen > text_len - start ? text_len : start + rlen;
        const DWRITE_TYPOGRAPHIC_FEATURES_ *fp = nullptr;
        if (!tt_peek_copy(&fp, features + r, sizeof fp)) return E_INVALIDARG;
        if (fp) {
            DWRITE_TYPOGRAPHIC_FEATURES_ tf{};
            if (!tt_peek_copy(&tf, fp, sizeof tf)) return E_INVALIDARG;
            if (tf.featureCount) {
                size_t arr_cb = 0;
                if (!tf.features || !tt::checked_mul((size_t)tf.featureCount, sizeof(DWRITE_FONT_FEATURE_), &arr_cb) ||
                    !tt_mem_readable(tf.features, arr_cb))
                    return E_INVALIDARG;
                for (UINT32 k = 0; k < tf.featureCount; k++) {
                    DWRITE_FONT_FEATURE_ ff{};
                    if (!tt_peek_copy(&ff, tf.features + k, sizeof ff)) return E_INVALIDARG;
                    mix(((uint64_t)ff.nameTag << 32) | ff.parameter);
                    ShapeFeat sf = { ff.nameTag, ff.parameter, start, end };
                    if (!out_feats.append(&sf, sizeof sf)) return E_OUTOFMEMORY;
                }
            }
        }
        start = end;
    }
    *feat_hash = h;
    return S_OK;
}

/* the native zero that replaces ASCII digits in a run of this script, 0 for none */
char16_t subst_zero(IDWriteNumberSubstitution *subst, int script)
{
    auto ns = our_subst(subst);
    if (!ns) return 0;
    bool contextual = false;
    char16_t zero = ns->zero(&contextual);
    if (!zero) return 0;
    if (contextual && ns->cached_script != script) return 0;
    return zero;
}
/* replace ASCII digits with the substitution's native digits; the native zero when any was replaced */
char16_t substitute_digits(ws &text, IDWriteNumberSubstitution *subst, int script)
{
    char16_t zero = subst_zero(subst, script);
    if (!zero) return 0;
    bool any = false;
    for (char16_t &c : text) if (c >= u'0' && c <= u'9') { c = (char16_t)(zero + (c - u'0')); any = true; }
    return any ? zero : 0;
}
void substitute_digits(ws &text, char16_t zero)
{
    for (char16_t &c : text) if (c >= u'0' && c <= u'9') c = (char16_t)(zero + (c - u'0'));
}

bool is_blank(UChar32 c) { return c == '\t' || u_charType(c) == U_SPACE_SEPARATOR; }

/* ================================================================== the analyzer */

/* IDWriteTextAnalyzer1/2's methods are in src/dwrite_analysis.cpp */
struct TextAnalyzer final : tt::Com<TextAnalyzer, DWriteTextAnalyzer2> {
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    { return qi(iid, out, { &IID_IDWriteTextAnalyzer, &IID_IDWriteTextAnalyzer1, &IID_IDWriteTextAnalyzer2 }); }

    HRESULT WINAPI AnalyzeScript(IDWriteTextAnalysisSource *src, UINT32 pos, UINT32 len, IDWriteTextAnalysisSink *sink) override
    {
        if (!src || !sink || !tt_probe_com_iface(src, 8, true) || !tt_probe_com_iface(sink, 7, true)) return E_INVALIDARG;
        if (!len) return S_OK;
        constexpr UINT32 kScriptSbo = 256;
        constexpr size_t kRunsSbo = 16;
        ScriptRun sbo_runs[kRunsSbo];
        size_t rn = 0;
        std::vector<ScriptRun> *heap_runs = nullptr;
        HRESULT hr = S_OK;
        if (len <= kScriptSbo) {
            char16_t sbuf[kScriptSbo];
            UINT32 tn = 0;
            hr = dwrite_fetch_text_sbo(src, pos, len, sbuf, kScriptSbo, &tn);
            if (FAILED(hr)) return hr;
            if (!tn) return S_OK;
            if (!script_runs_into(sbuf, tn, sbo_runs, kRunsSbo, &rn, &heap_runs)) return E_OUTOFMEMORY;
        } else {
            auto *tb = new (std::nothrow) tt::TryBuf();
            if (!tb) return E_OUTOFMEMORY;
            tt::UnwindUndo tb_undo(tb, [](void *p) { delete static_cast<tt::TryBuf *>(p); });
            hr = dwrite_fetch_text(src, pos, len, *tb);
            if (FAILED(hr)) { tb_undo.end(); delete tb; return hr; }
            bool ok = script_runs_into((const char16_t *)tb->data(), (UINT32)(tb->size() / sizeof(char16_t)), sbo_runs, kRunsSbo, &rn, &heap_runs);
            tb_undo.end();
            delete tb;
            if (!ok) return E_OUTOFMEMORY;
        }
        const ScriptRun *rp = heap_runs ? heap_runs->data() : sbo_runs;
        if (!heap_runs) {
            for (size_t i = 0; i < rn; i++) {
                DWRITE_SCRIPT_ANALYSIS_ sa = { (UINT16)rp[i].script, rp[i].novisual ? 1 : 0 };
                { tt::CallOut app; hr = sink->SetScriptAnalysis(pos + rp[i].start, rp[i].len, &sa); }
                if (FAILED(hr)) break;
            }
            return FAILED(hr) ? hr : S_OK;
        }
        tt::UnwindUndo runs_undo(heap_runs, [](void *p) { delete static_cast<std::vector<ScriptRun> *>(p); });
        for (size_t i = 0; i < rn; i++) {
            DWRITE_SCRIPT_ANALYSIS_ sa = { (UINT16)rp[i].script, rp[i].novisual ? 1 : 0 };
            { tt::CallOut app; hr = sink->SetScriptAnalysis(pos + rp[i].start, rp[i].len, &sa); }
            if (FAILED(hr)) break;
        }
        runs_undo.end();
        delete heap_runs;
        return FAILED(hr) ? hr : S_OK;
    }

    static HRESULT run_bidi_compute(const char16_t *t, UINT32 n, UBiDiLevel para, UINT8 *expl, UINT8 *res)
    {
        if (n > (UINT32)INT32_MAX) return E_OUTOFMEMORY;
        constexpr UINT32 kSbo = 256;
        char16_t bt_s[kSbo];
        char16_t *bt_heap = nullptr;
        char16_t *bt = bt_s;
        size_t bt_bytes = 0;
        if (!tt::checked_mul((size_t)n, sizeof(char16_t), &bt_bytes)) return E_OUTOFMEMORY;
        if (n > kSbo) {
            bt_heap = (char16_t *)malloc(bt_bytes);
            if (!bt_heap) return E_OUTOFMEMORY;
            bt = bt_heap;
        }
        memset(res, para, n);
        explicit_levels(t, n, para, expl);
        UErrorCode err = U_ZERO_ERROR;
        /* DirectWrite AnalyzeBidi uses UBA 5.2 (no UBA 6.3 isolates); neutralize LRI/RLI/FSI/PDI for ICU. */
        memcpy(bt, t, bt_bytes);
        for (UINT32 i = 0; i < n; i++) if (bt[i] >= 0x2066 && bt[i] <= 0x2069) bt[i] = 0x200B;
        ThreadShapeCache *tc = thread_shape_cache();
        UBiDi *bidi = tc ? tc->bidi : nullptr;
        if (bidi) tc->bidi = nullptr;
        else bidi = ubidi_open();
        if (!bidi) { free(bt_heap); return E_OUTOFMEMORY; }
        ubidi_setPara(bidi, (const UChar *)bt, (int32_t)n, para, NULL, &err);
        const UBiDiLevel *lv = U_SUCCESS(err) ? ubidi_getLevels(bidi, &err) : NULL;
        if (U_SUCCESS(err) && lv) memcpy(res, lv, n);
        if (U_SUCCESS(err) && tc && !tc->bidi && n <= 4096u) tc->bidi = bidi;
        else ubidi_close(bidi);
        free(bt_heap);
        if (U_FAILURE(err)) return E_FAIL;
        /* DirectWrite resolves leading boundary-neutral chars (ZWNJ, LRE/PDF) to paragraph level rather than following run. */
        for (UINT32 i = 0; i < n; i++) {
            UCharDirection d = u_charDirection((UChar32)t[i]);
            if (d == U_BOUNDARY_NEUTRAL || d == U_LEFT_TO_RIGHT_EMBEDDING || d == U_RIGHT_TO_LEFT_EMBEDDING ||
                d == U_LEFT_TO_RIGHT_OVERRIDE || d == U_RIGHT_TO_LEFT_OVERRIDE || d == U_POP_DIRECTIONAL_FORMAT) {
                res[i] = para;
            } else break;
        }
        /* ICU's all-LTR fast path leaves res==0 inside even explicit embeddings (e.g. LRE "ab" PDF). */
        for (UINT32 i = 0; i < n; i++) {
            if (expl[i] > para && res[i] < expl[i]) {
                UCharDirection d = u_charDirection((UChar32)t[i]);
                if (d != U_LEFT_TO_RIGHT_EMBEDDING && d != U_RIGHT_TO_LEFT_EMBEDDING &&
                    d != U_LEFT_TO_RIGHT_OVERRIDE && d != U_RIGHT_TO_LEFT_OVERRIDE) {
                    if (d == U_POP_DIRECTIONAL_FORMAT) {
                        if (i > 0 && res[i - 1] >= expl[i]) res[i] = expl[i];
                    } else if (!(expl[i] & 1)) {
                        res[i] = expl[i];
                    }
                }
            }
        }
        return S_OK;
    }

    static bool is_pure_ltr_u16(const char16_t *t, UINT32 n)
    {
        for (UINT32 i = 0; i < n; i++)
            if (t[i] >= 0x0590u) return false;
        return true;
    }

    HRESULT WINAPI AnalyzeBidi(IDWriteTextAnalysisSource *src, UINT32 pos, UINT32 len, IDWriteTextAnalysisSink *sink) override
    {
        if (!src || !sink || !tt_probe_com_iface(src, 8, true) || !tt_probe_com_iface(sink, 7, true)) return E_INVALIDARG;
        if (!len) return S_OK;
        constexpr UINT32 kBidiSbo = 256;
        if (len <= kBidiSbo) {
            char16_t sbuf[kBidiSbo];
            size_t fetched = 0;
            HRESULT hr = S_OK;
            while (fetched < len) {
                UINT32 cur_pos;
                if (__builtin_add_overflow(pos, (UINT32)fetched, &cur_pos)) break;
                const WCHAR *p = NULL; UINT32 got = 0;
                { tt::CallOut app; hr = src->GetTextAtPosition(cur_pos, &p, &got); }
                if (FAILED(hr) || !p || !got) break;
                size_t take = std::min<size_t>(got, (size_t)len - fetched);
                size_t cb = take * sizeof(char16_t);
                if (!tt_mem_readable(p, cb) || !tt_peek_copy(sbuf + fetched, p, cb)) return E_INVALIDARG;
                fetched += take;
            }
            if (FAILED(hr)) return hr;
            UINT32 n = (UINT32)fetched;
            if (!n) return S_OK;
            /* RIGHT_TO_LEFT and BOTTOM_TO_TOP (1, 3) give an RTL paragraph (Win11 26100: explicit 1, Latin resolved 2) */
            UBiDiLevel para;
            { tt::CallOut app; para = src->GetParagraphReadingDirection() & 1; }
            if (para == 0 && is_pure_ltr_u16(sbuf, n)) {
                { tt::CallOut app; hr = sink->SetBidiLevel(pos, n, 0, 0); }
                return FAILED(hr) ? hr : S_OK;
            }
            UINT8 expl[kBidiSbo], res[kBidiSbo];
            hr = run_bidi_compute(sbuf, n, para, expl, res);
            if (FAILED(hr)) return hr;
            for (UINT32 i = 0; i < n;) {
                UINT32 j = i + 1;
                while (j < n && expl[j] == expl[i] && res[j] == res[i]) j++;
                { tt::CallOut app; hr = sink->SetBidiLevel(pos + i, j - i, expl[i], res[i]); }
                if (FAILED(hr)) break;
                i = j;
            }
            return FAILED(hr) ? hr : S_OK;
        }
        auto *tb = new (std::nothrow) tt::TryBuf();
        if (!tb) return E_OUTOFMEMORY;
        tt::UnwindUndo tb_undo(tb, [](void *p) { delete static_cast<tt::TryBuf *>(p); });
        HRESULT hr = dwrite_fetch_text(src, pos, len, *tb);
        if (FAILED(hr)) { tb_undo.end(); delete tb; return hr; }
        const char16_t *t = (const char16_t *)tb->data();
        UINT32 n = (UINT32)(tb->size() / sizeof(char16_t));
        if (!n) { tb_undo.end(); delete tb; return S_OK; }
        if (n > (UINT32)INT32_MAX) { tb_undo.end(); delete tb; return E_OUTOFMEMORY; }
        /* RIGHT_TO_LEFT and BOTTOM_TO_TOP (1, 3) give an RTL paragraph (Win11 26100: explicit 1, Latin resolved 2) */
        UBiDiLevel para;
        { tt::CallOut app; para = src->GetParagraphReadingDirection() & 1; }
        if (para == 0 && is_pure_ltr_u16(t, n)) {
            tb_undo.end();
            delete tb;
            { tt::CallOut app; hr = sink->SetBidiLevel(pos, n, 0, 0); }
            return FAILED(hr) ? hr : S_OK;
        }
        size_t lv_bytes = 0;
        if (!tt::checked_mul((size_t)n, 2u, &lv_bytes)) {
            tb_undo.end(); delete tb; return E_OUTOFMEMORY;
        }
        UINT8 *lv_buf = (UINT8 *)malloc(lv_bytes);
        if (!lv_buf) { tb_undo.end(); delete tb; return E_OUTOFMEMORY; }
        UINT8 *expl = lv_buf;
        UINT8 *res = lv_buf + n;
        hr = run_bidi_compute(t, n, para, expl, res);
        tb_undo.end();
        delete tb;
        if (FAILED(hr)) { free(lv_buf); return hr; }
        tt::UnwindUndo lv_undo(lv_buf, free);
        hr = S_OK;
        for (UINT32 i = 0; i < n;) {
            UINT32 j = i + 1;
            while (j < n && expl[j] == expl[i] && res[j] == res[i]) j++;
            { tt::CallOut app; hr = sink->SetBidiLevel(pos + i, j - i, expl[i], res[i]); }
            if (FAILED(hr)) break;
            i = j;
        }
        lv_undo.end();
        free(lv_buf);
        return FAILED(hr) ? hr : S_OK;
    }

    HRESULT WINAPI AnalyzeNumberSubstitution(IDWriteTextAnalysisSource *src, UINT32 pos, UINT32 len, IDWriteTextAnalysisSink *sink) override
    {
        if (!src || !sink || !tt_probe_com_iface(src, 8, true) || !tt_probe_com_iface(sink, 7, true)) return E_INVALIDARG;
        if (!len) return S_OK;
        /* Windows reports only the ASCII digit runs whose digits the substitution replaces (as GetGlyphs would) */
        constexpr UINT32 kNumSbo = 256;
        constexpr size_t kRunsSbo = 16;
        char16_t sbuf[kNumSbo];
        tt::TryBuf *tb = nullptr;
        const char16_t *t = nullptr;
        UINT32 tn = 0;
        HRESULT hr = S_OK;
        if (len <= kNumSbo) {
            hr = dwrite_fetch_text_sbo(src, pos, len, sbuf, kNumSbo, &tn);
            if (FAILED(hr)) return hr;
            t = sbuf;
        } else {
            tb = new (std::nothrow) tt::TryBuf();
            if (!tb) return E_OUTOFMEMORY;
            tt::UnwindUndo tb_fetch_undo(tb, [](void *p) { delete static_cast<tt::TryBuf *>(p); });
            hr = dwrite_fetch_text(src, pos, len, *tb);
            tb_fetch_undo.end();
            if (FAILED(hr)) { delete tb; return hr; }
            t = (const char16_t *)tb->data();
            tn = (UINT32)(tb->size() / sizeof(char16_t));
        }
        bool has_digit = false;
        for (UINT32 i = 0; i < tn; i++) {
            if (t[i] >= u'0' && t[i] <= u'9') { has_digit = true; break; }
        }
        if (!has_digit) { delete tb; return S_OK; }
        ScriptRun sbo_runs[kRunsSbo];
        size_t rn = 0;
        std::vector<ScriptRun> *heap_runs = nullptr;
        if (!script_runs_into(t, tn, sbo_runs, kRunsSbo, &rn, &heap_runs)) { delete tb; return E_OUTOFMEMORY; }
        auto run_loop = [&]() -> HRESULT {
            const ScriptRun *rp = heap_runs ? heap_runs->data() : sbo_runs;
            HRESULT lhr = S_OK;
            for (size_t ri = 0; ri < rn; ri++) {
                const ScriptRun &r = rp[ri];
                for (UINT32 i = r.start, end = r.start + r.len; i < end;) {
                    if (t[i] < u'0' || t[i] > u'9') { i++; continue; }
                    UINT32 n = 0; IDWriteNumberSubstitution *s = NULL;
                    { tt::CallOut app; lhr = src->GetNumberSubstitution(pos + i, &n, &s); }
                    if (FAILED(lhr)) return lhr;
                    if (s && !tt_probe_com_iface(s, 3, true)) return E_INVALIDARG;
                    UINT32 j = i + 1;
                    while (j < end && j - i < n && t[j] >= u'0' && t[j] <= u'9') j++;
                    if (s) {
                        tt::UnwindUndo s_undo(s, [](void *q) { tt::CallOut app; static_cast<IDWriteNumberSubstitution *>(q)->Release(); });
                        if (subst_zero(s, r.script)) { tt::CallOut app; lhr = sink->SetNumberSubstitution(pos + i, j - i, s); }
                        s_undo.end();
                        { tt::CallOut app; s->Release(); }
                    }
                    if (FAILED(lhr)) return lhr;
                    i = j;
                }
            }
            return S_OK;
        };
        if (!tb && !heap_runs) return run_loop();
        tt::UnwindUndo tb_undo(tb, [](void *p) { delete static_cast<tt::TryBuf *>(p); });
        tt::UnwindUndo runs_undo(heap_runs, [](void *p) { delete static_cast<std::vector<ScriptRun> *>(p); });
        hr = run_loop();
        runs_undo.end();
        delete heap_runs;
        tb_undo.end();
        delete tb;
        return FAILED(hr) ? hr : S_OK;
    }

    static bool compute_line_breakpoints(const char16_t *t, UINT32 n, const char *tag, size_t tag_len, DWRITE_LINE_BREAKPOINT_ *bp)
    {
        bool plain_ascii_words = true;
        for (UINT32 i = 0; i < n; i++) {
            char16_t u = t[i];
            bp[i] = {};
            bp[i].breakConditionBefore = DWRITE_BREAK_MAY_NOT;   /* the first character too, as on Windows */
            bp[i].breakConditionAfter = DWRITE_BREAK_MAY_NOT;
            if (u < 0x80) {
                if (u == u' ') {
                    bp[i].isWhitespace = 1;
                } else if ((u >= u'A' && u <= u'Z') || (u >= u'a' && u <= u'z') || (u >= u'0' && u <= u'9')) {
                    /* plain ASCII word char */
                } else {
                    bp[i].isWhitespace = (u >= 0x09 && u <= 0x0D);
                    plain_ascii_words = false;
                }
            } else {
                plain_ascii_words = false;
                UChar32 c = u;
                if (U16_IS_LEAD(u) && i + 1 < n && U16_IS_TRAIL(t[i + 1])) c = U16_GET_SUPPLEMENTARY(u, t[i + 1]);
                else if (U16_IS_TRAIL(u) && i && U16_IS_LEAD(t[i - 1])) c = U16_GET_SUPPLEMENTARY(t[i - 1], u);
                bp[i].isWhitespace = u_hasBinaryProperty(c, UCHAR_WHITE_SPACE);   /* no-break spaces too (Win11) */
                bp[i].isSoftHyphen = (c == 0xAD);
            }
        }
        /* Pure [A-Za-z0-9 ] has locale-invariant UAX #14 breaks: SP ÷ alnum, X x SP, and CAN at end of text. */
        if (plain_ascii_words) {
            for (UINT32 i = 0; i + 1 < n; i++) {
                if (t[i] == u' ' && t[i + 1] != u' ') {
                    bp[i].breakConditionAfter = DWRITE_BREAK_CAN;
                    bp[i + 1].breakConditionBefore = DWRITE_BREAK_CAN;
                }
            }
            bp[n - 1].breakConditionAfter = DWRITE_BREAK_CAN;
            return true;
        }
        ThreadShapeCache *tc = thread_shape_cache();
        LineBreakSlot *hit_slot = nullptr;
        UBreakIterator *bi = nullptr;
        UErrorCode err = U_ZERO_ERROR;
        bool cacheable = tc && tag_len < sizeof(LineBreakSlot::tag);
        if (cacheable) {
            for (LineBreakSlot &s : tc->line_bi) {
                if (s.bi && s.tag_len == tag_len && (tag_len == 0 || memcmp(s.tag, tag, tag_len) == 0)) {
                    hit_slot = &s;
                    bi = s.bi;
                    break;
                }
            }
        }
        if (n > (UINT32)INT32_MAX) return false;
        if (bi) {
            ubrk_setText(bi, (const UChar *)t, (int32_t)n, &err);
            if (U_FAILURE(err)) {
                ubrk_close(bi);
                hit_slot->bi = nullptr;
                return false;
            }
        } else {
            char icu_buf[ULOC_FULLNAME_CAPACITY];
            const char *icu_loc = "";
            if (tag_len) {
                UErrorCode lerr = U_ZERO_ERROR;
                int32_t parsed = 0;
                uloc_forLanguageTag(tag, icu_buf, sizeof icu_buf, &parsed, &lerr);
                if (U_SUCCESS(lerr)) icu_loc = icu_buf;
            }
            bi = ubrk_open(UBRK_LINE, icu_loc, (const UChar *)t, (int32_t)n, &err);
            if (U_FAILURE(err) || !bi) {
                if (bi) ubrk_close(bi);
                return false;
            }
        }
        for (int32_t b = ubrk_next(bi); b != UBRK_DONE; b = ubrk_next(bi)) {
            int cond = ubrk_getRuleStatus(bi) >= UBRK_LINE_HARD ? DWRITE_BREAK_MUST : DWRITE_BREAK_CAN;
            bp[b - 1].breakConditionAfter = cond;
            if ((UINT32)b < n) bp[b].breakConditionBefore = cond;
        }
        if (!hit_slot) {
            if (cacheable) {
                LineBreakSlot *dst = nullptr;
                for (LineBreakSlot &s : tc->line_bi) {
                    if (!s.bi) { dst = &s; break; }
                }
                if (!dst) {
                    dst = &tc->line_bi[tc->line_bi_next++ % ThreadShapeCache::kLineBreakSlots];
                    if (dst->bi) { ubrk_close(dst->bi); dst->bi = nullptr; }
                }
                if (tag_len) memcpy(dst->tag, tag, tag_len);
                dst->tag[tag_len] = 0;
                dst->tag_len = (uint8_t)tag_len;
                dst->bi = bi;
            } else {
                ubrk_close(bi);
            }
        }
        /* Win11 DirectWrite uses pre-Unicode-13 LB30: (AL | HL | NU) x OP including East Asian OP (e.g. U+300C). */
        for (UINT32 i = 0; i + 1 < n; i++) {
            if (bp[i].breakConditionAfter != DWRITE_BREAK_CAN) continue;
            char16_t c1 = t[i + 1];
            if (c1 < 0x80) {
                if (c1 != u'(' && c1 != u'[' && c1 != u'{') continue;
            } else if (u_getIntPropertyValue((UChar32)c1, UCHAR_LINE_BREAK) != U_LB_OPEN_PUNCTUATION) {
                continue;
            }
            char16_t c0 = t[i];
            if (c0 == u' ' || c0 == u'\t' || c0 == u'-' || c0 == u'/') continue;
            bool is_al_hl_nu = (c0 >= u'0' && c0 <= u'9') || (c0 >= u'A' && c0 <= u'Z') || (c0 >= u'a' && c0 <= u'z');
            if (!is_al_hl_nu) {
                int lb0 = u_getIntPropertyValue((UChar32)c0, UCHAR_LINE_BREAK);
                is_al_hl_nu = (lb0 == U_LB_ALPHABETIC || lb0 == U_LB_HEBREW_LETTER || lb0 == U_LB_NUMERIC);
            }
            if (is_al_hl_nu) {
                bp[i].breakConditionAfter = DWRITE_BREAK_MAY_NOT;
                bp[i + 1].breakConditionBefore = DWRITE_BREAK_MAY_NOT;
            }
        }
        return true;
    }

    HRESULT WINAPI AnalyzeLineBreakpoints(IDWriteTextAnalysisSource *src, UINT32 pos, UINT32 len, IDWriteTextAnalysisSink *sink) override
    {
        if (!src || !sink || !tt_probe_com_iface(src, 8, true) || !tt_probe_com_iface(sink, 7, true)) return E_INVALIDARG;
        if (!len) return S_OK;
        constexpr UINT32 kLineSbo = 256;
        if (len <= kLineSbo) {
            char16_t sbuf[kLineSbo];
            size_t fetched = 0;
            while (fetched < len) {
                UINT32 cur_pos;
                if (__builtin_add_overflow(pos, (UINT32)fetched, &cur_pos)) break;
                const WCHAR *p = NULL; UINT32 got = 0;
                HRESULT fhr;
                { tt::CallOut app; fhr = src->GetTextAtPosition(cur_pos, &p, &got); }
                if (FAILED(fhr) || !p || !got) break;
                size_t take = std::min<size_t>(got, (size_t)len - fetched);
                size_t cb = take * sizeof(char16_t);
                if (!tt_mem_readable(p, cb) || !tt_peek_copy(sbuf + fetched, p, cb)) return E_INVALIDARG;
                fetched += take;
            }
            UINT32 n = (UINT32)fetched;
            if (!n) return S_OK;
            DWRITE_LINE_BREAKPOINT_ bp[kLineSbo];
            {
                char tag[128];
                size_t tag_len = locale_tag_at(src, pos, tag, sizeof tag);
                if (!compute_line_breakpoints(sbuf, n, tag, tag_len, bp)) return E_FAIL;
            }
            /* Windows: an edge of the range with more text beyond it has no condition of its own */
            if (pos) bp[0].breakConditionBefore = DWRITE_BREAK_NEUTRAL;
            const WCHAR *more = NULL; UINT32 more_n = 0;
            if (n == len && pos + n > pos) {
                HRESULT mhr;
                { tt::CallOut app; mhr = src->GetTextAtPosition(pos + n, &more, &more_n); }
                if (!FAILED(mhr) && more && more_n) bp[n - 1].breakConditionAfter = DWRITE_BREAK_NEUTRAL;
            }
            HRESULT hr;
            { tt::CallOut app; hr = sink->SetLineBreakpoints(pos, n, bp); }
            return hr;
        }
        auto *tb = new (std::nothrow) tt::TryBuf();
        if (!tb) return E_OUTOFMEMORY;
        tt::UnwindUndo tb_undo(tb, [](void *p) { delete static_cast<tt::TryBuf *>(p); });
        HRESULT hr = dwrite_fetch_text(src, pos, len, *tb);
        if (FAILED(hr)) { tb_undo.end(); delete tb; return hr; }
        const char16_t *t = (const char16_t *)tb->data();
        UINT32 n = (UINT32)(tb->size() / sizeof(char16_t));
        if (!n) { tb_undo.end(); delete tb; return S_OK; }
        if (n > (UINT32)INT32_MAX) { tb_undo.end(); delete tb; return E_OUTOFMEMORY; }
        size_t bp_bytes = 0;
        if (!tt::checked_mul((size_t)n, sizeof(DWRITE_LINE_BREAKPOINT_), &bp_bytes)) {
            tb_undo.end(); delete tb; return E_OUTOFMEMORY;
        }
        DWRITE_LINE_BREAKPOINT_ bp_sbo[kLineSbo];
        DWRITE_LINE_BREAKPOINT_ *bp_heap = nullptr;
        DWRITE_LINE_BREAKPOINT_ *bp = bp_sbo;
        if (n > kLineSbo) {
            bp_heap = (DWRITE_LINE_BREAKPOINT_ *)tt_heap_alloc(bp_bytes, true);
            if (!bp_heap) { tb_undo.end(); delete tb; return E_OUTOFMEMORY; }
            bp = bp_heap;
        }
        tt::UnwindUndo bp_undo(bp_heap, [](void *p) { if (p) tt_heap_free(p); });
        {
            char tag[128];
            size_t tag_len = locale_tag_at(src, pos, tag, sizeof tag);
            if (!compute_line_breakpoints(t, n, tag, tag_len, bp)) {
                bp_undo.end(); if (bp_heap) tt_heap_free(bp_heap);
                tb_undo.end(); delete tb;
                return E_FAIL;
            }
        }
        tb_undo.end();
        delete tb;
        /* Windows: an edge of the range with more text beyond it has no condition of its own */
        if (pos) bp[0].breakConditionBefore = DWRITE_BREAK_NEUTRAL;
        const WCHAR *more = NULL; UINT32 more_n = 0;
        if (n == len && pos + n > pos) {
            HRESULT mhr;
            { tt::CallOut app; mhr = src->GetTextAtPosition(pos + n, &more, &more_n); }
            if (!FAILED(mhr) && more && more_n) bp[n - 1].breakConditionAfter = DWRITE_BREAK_NEUTRAL;
        }
        { tt::CallOut app; hr = sink->SetLineBreakpoints(pos, n, bp); }
        bp_undo.end();
        if (bp_heap) tt_heap_free(bp_heap);
        return hr;
    }

    static GlyphsState *take_glyphs_state(ThreadShapeCache *tc)
    {
        if (tc && tc->gs_scratch) {
            GlyphsState *gs = tc->gs_scratch;
            tc->gs_scratch = nullptr;
            gs->feat_buf.drop_front(gs->feat_buf.size());
            gs->loc.clear();
            gs->t.clear();
            gs->a.lang.clear();
            gs->sp.reset();
            gs->d.reset();
            return gs;
        }
        return new (std::nothrow) GlyphsState();
    }

    static void release_glyphs_state(ThreadShapeCache *tc, GlyphsState *gs)
    {
        if (!gs) return;
        gs->sp.reset();
        gs->d.reset();
        if (tc && !tc->gs_scratch && gs->t.capacity() <= 4096u && gs->feat_buf.size() <= 4096u) {
            gs->feat_buf.drop_front(gs->feat_buf.size());
            gs->loc.clear();
            gs->t.clear();
            gs->a.lang.clear();
            tc->gs_scratch = gs;
        } else {
            delete gs;
        }
    }

    static PlaceState *take_place_state(ThreadShapeCache *tc)
    {
        if (tc && tc->ps_scratch) {
            PlaceState *ps = tc->ps_scratch;
            tc->ps_scratch = nullptr;
            ps->feat_buf.drop_front(ps->feat_buf.size());
            ps->loc.clear();
            ps->adv.clear(); ps->dx.clear(); ps->dy.clear();
            ps->zws.clear();
            ps->a.lang.clear();
            ps->hit.reset();
            ps->d.reset();
            ps->sub.clear();
            ps->text_snap.clear();
            ps->glyphs_snap.clear();
            return ps;
        }
        return new (std::nothrow) PlaceState();
    }

    static void release_place_state(ThreadShapeCache *tc, PlaceState *ps)
    {
        if (!ps) return;
        ps->hit.reset();
        ps->d.reset();
        if (tc && !tc->ps_scratch && ps->adv.capacity() <= 4096u && ps->zws.capacity() <= 4096u &&
            ps->sub.capacity() <= 4096u && ps->text_snap.capacity() <= 4096u && ps->glyphs_snap.capacity() <= 4096u &&
            ps->s.glyphs.capacity() <= 4096u && ps->feat_buf.size() <= 4096u) {
            ps->feat_buf.drop_front(ps->feat_buf.size());
            ps->loc.clear();
            ps->adv.clear(); ps->dx.clear(); ps->dy.clear();
            ps->zws.clear();
            ps->a.lang.clear();
            ps->sub.clear();
            ps->text_snap.clear();
            ps->glyphs_snap.clear();
            tc->ps_scratch = ps;
        } else {
            delete ps;
        }
    }

    static bool snapshot_zws(const DWRITE_SHAPING_GLYPH_PROPERTIES_ *props, UINT32 n, std::vector<uint8_t> &zws, HRESULT *err_out)
    {
        if (!n) return true;
        if (!tt::try_vec_grow(zws, n)) { *err_out = E_OUTOFMEMORY; return false; }
        zws.resize(n);
        constexpr UINT32 CHUNK = 64;
        DWRITE_SHAPING_GLYPH_PROPERTIES_ tmp[CHUNK];
        for (UINT32 off = 0; off < n; ) {
            UINT32 k = std::min(CHUNK, n - off);
            if (!tt_peek_copy(tmp, props + off, (size_t)k * sizeof(DWRITE_SHAPING_GLYPH_PROPERTIES_))) {
                *err_out = E_INVALIDARG;
                return false;
            }
            for (UINT32 i = 0; i < k; i++) zws[off + i] = tmp[i].isZeroWidthSpace ? 1u : 0u;
            off += k;
        }
        return true;
    }

    HRESULT WINAPI GetGlyphs(const WCHAR *text, UINT32 len, IDWriteFontFace *face, BOOL sideways, BOOL rtl, const DWRITE_SCRIPT_ANALYSIS_ *sa,
        const WCHAR *locale, IDWriteNumberSubstitution *subst, const DWRITE_TYPOGRAPHIC_FEATURES_ **features, const UINT32 *feature_lens,
        UINT32 feature_ranges, UINT32 max_glyphs, UINT16 *clusters, DWRITE_SHAPING_TEXT_PROPERTIES_ *text_props, UINT16 *glyphs,
        DWRITE_SHAPING_GLYPH_PROPERTIES_ *glyph_props, UINT32 *glyph_count) override
    {
        if (!text || !len || !face || !tt_probe_com_iface(face, 18, true) || !sa || !clusters || !text_props || !glyphs || !glyph_props || !glyph_count)
            return E_INVALIDARG;
        DWRITE_SCRIPT_ANALYSIS_ sa_snap{};
        size_t tcb = 0, clcb = 0, tpcb = 0;
        /* the text copy below: one that cannot be allocated is E_OUTOFMEMORY, before the program's buffers are looked at */
        if (!tt::checked_mul((size_t)len, sizeof(WCHAR), &tcb) || !tt::can_alloc_hw(tcb)) return E_OUTOFMEMORY;
        if (!tt_peek_copy(&sa_snap, sa, sizeof sa_snap) || !tt_mem_writable(glyph_count, sizeof *glyph_count) ||
            !tt_mem_readable(text, tcb) ||
            !tt::checked_mul((size_t)len, sizeof(UINT16), &clcb) || !tt_mem_writable(clusters, clcb) ||
            !tt::checked_mul((size_t)len, sizeof(DWRITE_SHAPING_TEXT_PROPERTIES_), &tpcb) || !tt_mem_writable(text_props, tpcb))
            return E_INVALIDARG;
        ThreadShapeCache *tc = thread_shape_cache();
        GlyphsState *gs = take_glyphs_state(tc);
        if (!gs) return E_OUTOFMEMORY;
        tt::UnwindUndo gs_undo(gs, [](void *x) { delete static_cast<GlyphsState *>(x); });
        HRESULT hr = S_OK;
        uint64_t feat_hash = 0;
        if (HRESULT fhr = snapshot_features(features, feature_lens, feature_ranges, len, gs->feat_buf, &feat_hash)) {
            hr = fhr; goto done;
        }
        if (!tt_read_guest_wstr(locale, gs->loc, 256, true)) { hr = E_INVALIDARG; goto done; }
        {
            bool text_fault = false;
            if (!copy_text_reuse(gs->t, text, len, &text_fault)) { hr = text_fault ? E_INVALIDARG : E_OUTOFMEMORY; goto done; }
        }
        gs->a.text = gs->t.data();
        gs->a.len = len;
        gs->a.rtl = rtl != 0;
        gs->a.script = sa_snap.script;
        u16_to_utf8_into(gs->loc, gs->a.lang);
        gs->a.feats = (const ShapeFeat *)gs->feat_buf.data();
        gs->a.feat_count = gs->feat_buf.size() / sizeof(ShapeFeat);
        gs->a.feat_hash = feat_hash;
        gs->a.sideways = sideways != 0;
        {
            uint64_t key = shape_key(gs->a);   /* of the text as given: GetGlyphPlacements gets that text */
            char16_t zero = substitute_digits(gs->t, subst, sa_snap.script);
            std::shared_ptr<const Shaped> hit;
            bool cache_eligible = !(sa_snap.shapes & 1 /* NO_VISUAL */) && sa_snap.script < USCRIPT_CODE_LIMIT;
            if (cache_eligible) {
                gs->d = dwrite_face_data(face, NULL);
                if (gs->d) hit = cache_get_exact(gs->d.get(), key, gs->a, zero);
            }
            const Shaped *sp = hit.get();
            if (!sp) {
                gs->sp = tt::try_make_shared<Shaped>();
                if (!gs->sp) { hr = E_OUTOFMEMORY; goto done; }
                Shaped &ms = *gs->sp;
                if (!cache_eligible) {
                    hr = simple_shape(face, gs->a, ms);
                } else {
                    hr = shape(face, gs->a, ms, &gs->d);
                }
                if (hr) goto done;
                sp = gs->sp.get();
            }
            const Shaped &s = *sp;
            UINT32 n = (UINT32)s.glyphs.size();
            if (n > max_glyphs) { hr = E_NOT_SUFFICIENT_BUFFER_; goto done; }
            if (n > 0xFFFF) { hr = E_INVALIDARG; goto done; }   /* the cluster map holds 16-bit glyph indices */
            size_t gcb = 0, gpcb = 0;
            if (n) {
                if (!tt::checked_mul((size_t)n, sizeof(UINT16), &gcb) || !tt_mem_writable(glyphs, gcb) ||
                    !tt::checked_mul((size_t)n, sizeof(DWRITE_SHAPING_GLYPH_PROPERTIES_), &gpcb) || !tt_mem_writable(glyph_props, gpcb)) {
                    hr = E_INVALIDARG; goto done;
                }
            }
            if (!hit && gs->d && s.positioned) {
                cache_put(gs->d, key, gs->a, gs->sp, zero);   /* shared: s stays ours while other threads evict it */
            }
            tt::guest_array<UINT16, 64> out_clusters(len);
            tt::guest_array<DWRITE_SHAPING_TEXT_PROPERTIES_, 64> out_tprops(len);
            tt::guest_array<DWRITE_SHAPING_GLYPH_PROPERTIES_, 64> out_gprops(n);
            if (!out_clusters.p || !out_tprops.p || (n && !out_gprops.p)) { hr = E_OUTOFMEMORY; goto done; }
            /* cluster map: every character points to the first glyph of its cluster */
            UINT32 cc = 0;
            for (UINT32 g = 0; g < n; g++) {
                if (g && s.cluster[g] == s.cluster[g - 1]) continue;
                UINT32 next = n;
                for (UINT32 k = g + 1; k < n; k++) if (s.cluster[k] != s.cluster[g]) { next = k; break; }
                UINT32 cend = next < n ? s.cluster[next] : len;
                for (; cc < cend && cc < len; cc++) out_clusters.p[cc] = (UINT16)g;
            }
            for (; cc < len; cc++) out_clusters.p[cc] = n ? (UINT16)(n - 1) : 0;
            bool has_armenian = false;
            if (sa_snap.script == USCRIPT_ARMENIAN /* 3: collides with Win DirectWrite Script_Arabic */) {
                for (UINT32 ci = 0; ci < len;) {
                    UChar32 cp; U16_NEXT(gs->t.data(), ci, len, cp);
                    UErrorCode serr = U_ZERO_ERROR;
                    if (uscript_getScript(cp, &serr) == USCRIPT_ARMENIAN) { has_armenian = true; break; }
                }
            }
            bool arabic = sa_snap.script == USCRIPT_ARABIC || sa_snap.script == USCRIPT_SYRIAC || (sa_snap.script == 3 && !has_armenian);
            auto ar_join = [](UChar32 c) -> int {
                if (c == 0x0640) return 3; /* CAUSAL/KASHIDA (dual) */
                int jt = u_getIntPropertyValue(c, UCHAR_JOINING_TYPE);
                if (jt == U_JT_DUAL_JOINING || jt == U_JT_JOIN_CAUSING) return 2;
                if (jt == U_JT_RIGHT_JOINING) return 1;
                return 0;
            };
            UINT32 c1 = len;
            for (UINT32 g = 0; g < n; g++) {
                DWRITE_SHAPING_GLYPH_PROPERTIES_ &p = out_gprops.p[g];
                p = {};
                bool start = !g || s.cluster[g] != s.cluster[g - 1];
                UINT32 c0 = s.cluster[g];
                if (start) {
                    c1 = len;
                    for (UINT32 k = g + 1; k < n; k++) if (s.cluster[k] != c0) { c1 = s.cluster[k]; break; }
                }
                UChar32 ch = 0; UINT32 i = c0;
                if (i < len) U16_NEXT(gs->t.data(), i, len, ch);
                bool single = i >= c1;
                p.isClusterStart = start;
                p.isDiacritic = s.mark[g];
                p.isZeroWidthSpace = p.isDiacritic || (single && ch == 0x200B) || u_charType(ch) == U_CONTROL_CHAR;
                if (single && is_blank(ch)) p.justification = arabic ? 1 /* ARABIC_BLANK */ : 4 /* BLANK */;
                else if (p.isDiacritic) p.justification = 5 /* DIACRITIC */;
                else if (start && arabic) {
                    int jcur = ar_join(ch);
                    bool prev_dual = c0 > 0 && ar_join(gs->t[c0 - 1]) >= 2;
                    bool next_joins = c1 < len && ar_join(gs->t[c1]) >= 1;
                    if (ch == 0x0640) p.justification = 8 /* ARABIC_KASHIDA */;
                    else if (!jcur) p.justification = 0 /* NONE */;
                    else if (ch == 0x0622 || ch == 0x0623 || ch == 0x0625 || ch == 0x0627) p.justification = prev_dual ? 9 /* ARABIC_ALEF */ : 0;
                    else if (ch == 0x0647) p.justification = prev_dual ? 10 /* ARABIC_HA */ : 0;
                    else if (ch == 0x0631 || ch == 0x0632) p.justification = prev_dual ? 13 /* ARABIC_BARA */ : 0;
                    else if (ch >= 0x0633 && ch <= 0x0636) p.justification = prev_dual ? (next_joins ? 15 /* ARABIC_SEEN_M */ : 14 /* ARABIC_SEEN */) : (next_joins ? 14 /* ARABIC_SEEN */ : 0);
                    else if (prev_dual) p.justification = 7 /* ARABIC_NORMAL */;
                    else p.justification = 0 /* NONE */;
                } else if (start) p.justification = 2 /* CHARACTER */;
            }
            for (UINT32 c = 0; c < len; c++) {
                out_tprops.p[c] = {};
                UINT16 next_g = c + 1 < len ? out_clusters.p[c + 1] : 0;
                bool boundary = c + 1 == len || next_g != out_clusters.p[c];
                out_tprops.p[c].canBreakShapingAfter = boundary && (c + 1 == len || (next_g < n && next_g < s.unsafe.size() && !s.unsafe[next_g]));
            }
            if (!tt_mem_writable(clusters, clcb) || !tt_mem_writable(text_props, tpcb) ||
                !tt_mem_writable(glyph_count, sizeof *glyph_count) ||
                (n && (!tt_mem_writable(glyphs, gcb) || !tt_mem_writable(glyph_props, gpcb))) ||
                !tt_poke_copy(clusters, out_clusters.p, clcb) ||
                !tt_poke_copy(text_props, out_tprops.p, tpcb) ||
                (n && (!tt_poke_copy(glyphs, s.glyphs.data(), gcb) || !tt_poke_copy(glyph_props, out_gprops.p, gpcb))) ||
                !tt::com_poke_u32_ms(glyph_count, n)) {
                hr = E_INVALIDARG;
                goto done;
            }
        }
    done:
        gs_undo.end();
        release_glyphs_state(tc, gs);
        return hr;
    }

    /* placements in design units (advances along the run, offsets) */
    HRESULT place(const WCHAR *text, UINT32 len, const UINT16 *glyphs, UINT32 n, IDWriteFontFace *face,
        BOOL sideways, BOOL rtl, const DWRITE_SCRIPT_ANALYSIS_ &sa, const std::u16string &loc, const ShapeFeat *feats, size_t feat_count, uint64_t feat_hash,
        PlaceState &ps, UINT32 *upem)
    {
        DWRITE_FONT_METRICS_ fm; { tt::CallOut app; face->GetMetrics(&fm); }
        *upem = fm.designUnitsPerEm ? fm.designUnitsPerEm : 2048;
        if (!n) return S_OK;
        if (!tt::try_vec_grow(ps.adv, n) || !tt::try_vec_grow(ps.dx, n) || !tt::try_vec_grow(ps.dy, n))
            return E_OUTOFMEMORY;
        ps.adv.assign(n, 0);
        ps.dx.assign(n, 0);
        ps.dy.assign(n, 0);
        ps.a.text = (const char16_t *)text;
        ps.a.len = len;
        ps.a.rtl = rtl != 0;
        ps.a.script = sa.script;
        u16_to_utf8_into(loc, ps.a.lang);
        ps.a.feats = feats;
        ps.a.feat_count = feat_count;
        ps.a.feat_hash = feat_hash;
        ps.a.sideways = sideways != 0;
        const Shaped *use = nullptr;
        ps.d = dwrite_face_data(face, NULL);
        if (ps.d && !(sa.shapes & 1)) {
            uint64_t key = shape_key(ps.a);
            if ((ps.hit = cache_get(ps.d.get(), key, glyphs, n))) use = ps.hit.get();
#ifdef DW_HB
            /* not cached: shape the text as GetGlyphs did (with the digits it substituted) */
            if (char16_t zero = use ? 0 : digits_get(key)) {
                if (!copy_text_reuse(ps.sub, text, len)) return E_OUTOFMEMORY;
                substitute_digits(ps.sub, zero);
                ps.a.text = ps.sub.data();
            }
            if (!use && have_hb() && hb_shape_run(ps.d.get(), ps.a, ps.s) && ps.s.glyphs.size() == n && std::equal(glyphs, glyphs + n, ps.s.glyphs.begin())) use = &ps.s;
#endif
        }
        if (use && use->positioned && use->adv.size() == n && use->dx.size() == n && use->dy.size() == n) {
            memcpy(ps.adv.data(), use->adv.data(), (size_t)n * sizeof(int32_t));
            memcpy(ps.dx.data(), use->dx.data(), (size_t)n * sizeof(int32_t));
            memcpy(ps.dy.data(), use->dy.data(), (size_t)n * sizeof(int32_t));
        }
        if (!(use && use->positioned) || sideways) {   /* sideways: the vertical advance, plus GPOS' change of it */
            constexpr UINT32 CHUNK = 64;
            DWRITE_GLYPH_METRICS_ gm[CHUNK];
            for (UINT32 off = 0; off < n; ) {
                UINT32 k = std::min(CHUNK, n - off);
                { tt::CallOut app; if (HRESULT hr = face->GetDesignGlyphMetrics(glyphs + off, k, gm, sideways)) return hr; }
                for (UINT32 i = 0; i < k; i++) ps.adv[off + i] += (int32_t)(sideways ? gm[i].advanceHeight : gm[i].advanceWidth);
                off += k;
            }
        }
        for (UINT32 g = 0; g < n; g++) if (ps.zws[g]) ps.adv[g] = 0;
        return S_OK;
    }

    HRESULT WINAPI GetGlyphPlacements(const WCHAR *text, const UINT16 *clusters, DWRITE_SHAPING_TEXT_PROPERTIES_ *text_props, UINT32 len,
        const UINT16 *glyphs, const DWRITE_SHAPING_GLYPH_PROPERTIES_ *glyph_props, UINT32 glyph_count, IDWriteFontFace *face, FLOAT em,
        BOOL sideways, BOOL rtl, const DWRITE_SCRIPT_ANALYSIS_ *sa, const WCHAR *locale, const DWRITE_TYPOGRAPHIC_FEATURES_ **features,
        const UINT32 *feature_lens, UINT32 feature_ranges, FLOAT *advances, DWRITE_GLYPH_OFFSET_ *offsets) override
    {
        (void)clusters; (void)text_props;
        if (!text || !glyphs || !glyph_props || !face || !tt_probe_com_iface(face, 18, true) || !sa || !advances || !offsets)
            return E_INVALIDARG;
        DWRITE_SCRIPT_ANALYSIS_ sa_snap{};
        size_t tcb = 0, gcb = 0, gpcb = 0, acb = 0, ocb = 0;
        if (!tt_peek_copy(&sa_snap, sa, sizeof sa_snap) ||
            (len && (!tt::checked_mul((size_t)len, sizeof(WCHAR), &tcb) || !tt_mem_readable(text, tcb))) ||
            (glyph_count && (!tt::checked_mul((size_t)glyph_count, sizeof(UINT16), &gcb) || !tt_mem_readable(glyphs, gcb) ||
                             !tt::checked_mul((size_t)glyph_count, sizeof(DWRITE_SHAPING_GLYPH_PROPERTIES_), &gpcb) || !tt_mem_readable(glyph_props, gpcb) ||
                             !tt::checked_mul((size_t)glyph_count, sizeof(FLOAT), &acb) || !tt_mem_writable(advances, acb) ||
                             !tt::checked_mul((size_t)glyph_count, sizeof(DWRITE_GLYPH_OFFSET_), &ocb) || !tt_mem_writable(offsets, ocb))))
            return E_INVALIDARG;
        ThreadShapeCache *tc = thread_shape_cache();
        PlaceState *ps = take_place_state(tc);
        if (!ps) return E_OUTOFMEMORY;
        tt::UnwindUndo ps_undo(ps, [](void *x) { delete static_cast<PlaceState *>(x); });
        HRESULT hr = S_OK;
        uint64_t feat_hash = 0;
        if (HRESULT fhr = snapshot_features(features, feature_lens, feature_ranges, len, ps->feat_buf, &feat_hash)) {
            hr = fhr; goto done;
        }
        if (!tt_read_guest_wstr(locale, ps->loc, 256, true)) { hr = E_INVALIDARG; goto done; }
        {
            bool text_fault = false;
            if (!copy_text_reuse(ps->text_snap, text, len, &text_fault)) { hr = text_fault ? E_INVALIDARG : E_OUTOFMEMORY; goto done; }
        }
        if (!snapshot_zws(glyph_props, glyph_count, ps->zws, &hr)) goto done;
        if (glyph_count) {
            if (!tt::try_vec_grow(ps->glyphs_snap, glyph_count)) { hr = E_OUTOFMEMORY; goto done; }
            ps->glyphs_snap.resize(glyph_count);
            if (!tt_peek_copy(ps->glyphs_snap.data(), glyphs, gcb)) { hr = E_INVALIDARG; goto done; }
        }
        {
            UINT32 upem = 2048;
            hr = place((const WCHAR *)ps->text_snap.data(), len, ps->glyphs_snap.data(), glyph_count, face, sideways, rtl, sa_snap, ps->loc,
                (const ShapeFeat *)ps->feat_buf.data(), ps->feat_buf.size() / sizeof(ShapeFeat), feat_hash, *ps, &upem);
            if (hr) goto done;
            tt::guest_array<FLOAT, 64> out_adv(glyph_count);
            tt::guest_array<DWRITE_GLYPH_OFFSET_, 64> out_off(glyph_count);
            if (glyph_count && (!out_adv.p || !out_off.p)) { hr = E_OUTOFMEMORY; goto done; }
            FLOAT scale = em / upem;
            for (UINT32 g = 0; g < glyph_count; g++) {
                out_adv.p[g] = ps->adv[g] * scale;
                out_off.p[g] = { ps->dx[g] * scale, ps->dy[g] * scale };
            }
            if (glyph_count && (!tt_mem_writable(advances, acb) || !tt_mem_writable(offsets, ocb) ||
                !tt_poke_copy(advances, out_adv.p, acb) || !tt_poke_copy(offsets, out_off.p, ocb))) {
                hr = E_INVALIDARG;
                goto done;
            }
        }
    done:
        ps_undo.end();
        release_place_state(tc, ps);
        return hr;
    }

    HRESULT WINAPI GetGdiCompatibleGlyphPlacements(const WCHAR *text, const UINT16 *clusters, DWRITE_SHAPING_TEXT_PROPERTIES_ *text_props,
        UINT32 len, const UINT16 *glyphs, const DWRITE_SHAPING_GLYPH_PROPERTIES_ *glyph_props, UINT32 glyph_count, IDWriteFontFace *face,
        FLOAT em, FLOAT ppd, const DWRITE_MATRIX_ *transform, BOOL natural, BOOL sideways, BOOL rtl, const DWRITE_SCRIPT_ANALYSIS_ *sa,
        const WCHAR *locale, const DWRITE_TYPOGRAPHIC_FEATURES_ **features, const UINT32 *feature_lens, UINT32 feature_ranges,
        FLOAT *advances, DWRITE_GLYPH_OFFSET_ *offsets) override
    {
        (void)clusters; (void)text_props;
        if (!text || !glyphs || !glyph_props || !face || !tt_probe_com_iface(face, 18, true) || !sa || !advances || !offsets)
            return E_INVALIDARG;
        DWRITE_SCRIPT_ANALYSIS_ sa_snap{};
        DWRITE_MATRIX_ xform_snap{};
        size_t tcb = 0, gcb = 0, gpcb = 0, acb = 0, ocb = 0;
        if (!tt_peek_copy(&sa_snap, sa, sizeof sa_snap) ||
            (transform && !tt_peek_copy(&xform_snap, transform, sizeof xform_snap)) ||
            (len && (!tt::checked_mul((size_t)len, sizeof(WCHAR), &tcb) || !tt_mem_readable(text, tcb))) ||
            (glyph_count && (!tt::checked_mul((size_t)glyph_count, sizeof(UINT16), &gcb) || !tt_mem_readable(glyphs, gcb) ||
                             !tt::checked_mul((size_t)glyph_count, sizeof(DWRITE_SHAPING_GLYPH_PROPERTIES_), &gpcb) || !tt_mem_readable(glyph_props, gpcb) ||
                             !tt::checked_mul((size_t)glyph_count, sizeof(FLOAT), &acb) || !tt_mem_writable(advances, acb) ||
                             !tt::checked_mul((size_t)glyph_count, sizeof(DWRITE_GLYPH_OFFSET_), &ocb) || !tt_mem_writable(offsets, ocb))))
            return E_INVALIDARG;
        ThreadShapeCache *tc = thread_shape_cache();
        PlaceState *ps = take_place_state(tc);
        if (!ps) return E_OUTOFMEMORY;
        tt::UnwindUndo ps_undo(ps, [](void *x) { delete static_cast<PlaceState *>(x); });
        HRESULT hr = S_OK;
        uint64_t feat_hash = 0;
        if (HRESULT fhr = snapshot_features(features, feature_lens, feature_ranges, len, ps->feat_buf, &feat_hash)) {
            hr = fhr; goto done;
        }
        if (!tt_read_guest_wstr(locale, ps->loc, 256, true)) { hr = E_INVALIDARG; goto done; }
        {
            bool text_fault = false;
            if (!copy_text_reuse(ps->text_snap, text, len, &text_fault)) { hr = text_fault ? E_INVALIDARG : E_OUTOFMEMORY; goto done; }
        }
        if (!snapshot_zws(glyph_props, glyph_count, ps->zws, &hr)) goto done;
        if (glyph_count) {
            if (!tt::try_vec_grow(ps->glyphs_snap, glyph_count)) { hr = E_OUTOFMEMORY; goto done; }
            ps->glyphs_snap.resize(glyph_count);
            if (!tt_peek_copy(ps->glyphs_snap.data(), glyphs, gcb)) { hr = E_INVALIDARG; goto done; }
        }
        {
            UINT32 upem = 2048;
            hr = place((const WCHAR *)ps->text_snap.data(), len, ps->glyphs_snap.data(), glyph_count, face, sideways, rtl, sa_snap, ps->loc,
                (const ShapeFeat *)ps->feat_buf.data(), ps->feat_buf.size() / sizeof(ShapeFeat), feat_hash, *ps, &upem);
            if (hr) goto done;
            tt::guest_array<FLOAT, 64> out_adv(glyph_count);
            tt::guest_array<DWRITE_GLYPH_OFFSET_, 64> out_off(glyph_count);
            if (glyph_count && (!out_adv.p || !out_off.p)) { hr = E_OUTOFMEMORY; goto done; }
            /* device pixels per DIP along the baseline */
            double s = ppd;
            if (transform) { double m = sqrt((double)xform_snap.m11 * xform_snap.m11 + (double)xform_snap.m12 * xform_snap.m12); if (m > 0) s *= m; }
            if (!(s > 0) || !(em > 0)) {   /* degenerate: the ideal placements */
                for (UINT32 g = 0; g < glyph_count; g++) {
                    out_adv.p[g] = ps->adv[g] * em / upem;
                    out_off.p[g] = { ps->dx[g] * em / upem, ps->dy[g] * em / upem };
                }
            } else {
                /* GDI classic: whole-pixel ppem, every advance rounded; natural: the advances at the exact size rounded */
                double ppem = natural ? em * s : std::max(1.0, floor(em * s + 0.5));
                for (UINT32 g = 0; g < glyph_count; g++) {
                    double px = floor(ps->adv[g] * ppem / upem + 0.5);
                    out_adv.p[g] = (FLOAT)(px / s);
                    out_off.p[g] = { (FLOAT)(floor(ps->dx[g] * ppem / upem + 0.5) / s), (FLOAT)(floor(ps->dy[g] * ppem / upem + 0.5) / s) };
                }
            }
            if (glyph_count && (!tt_mem_writable(advances, acb) || !tt_mem_writable(offsets, ocb) ||
                !tt_poke_copy(advances, out_adv.p, acb) || !tt_poke_copy(offsets, out_off.p, ocb))) {
                hr = E_INVALIDARG;
                goto done;
            }
        }
    done:
        ps_undo.end();
        release_place_state(tc, ps);
        return hr;
    }
};

} // namespace

HRESULT dwrite_create_text_analyzer(void **out)
{
    if (!tt::com_clear(out)) return E_INVALIDARG;
    auto *ta = new (std::nothrow) TextAnalyzer();
    if (!ta) return E_OUTOFMEMORY;
    if (!tt::com_poke_ptr_ms(out, static_cast<IDWriteTextAnalyzer *>(ta))) { ta->Release(); return E_INVALIDARG; }
    return S_OK;
}

/* DWRITE_NUMBER_SUBSTITUTION_METHOD: FROM_CULTURE, CONTEXTUAL, NONE, NATIONAL, TRADITIONAL */
HRESULT dwrite_create_number_substitution(int method, const WCHAR *locale, BOOL ignore, void **out)
{
    if (!tt::com_clear(out)) return E_INVALIDARG;
    if (method < 0 || method > 4) return E_INVALIDARG;
    if (method != 2 /* NONE */ && !locale) return E_INVALIDARG;
    std::u16string loc;
    if (!tt_read_guest_wstr(locale, loc, 256, true)) return E_INVALIDARG;
    /* NONE ignores the locale (NULL and unknown tags are valid on Windows) */
    if (method != 2 /* NONE */ && !loc.empty()) {
        typedef BOOL (WINAPI *ivln_t)(const WCHAR *);
        static void *s_ivln = nullptr;
        auto ivln = (ivln_t)tt_cached_builtin(&s_ivln, "kernel32", "IsValidLocaleName");
        if (ivln && !ivln((const WCHAR *)loc.c_str())) return E_INVALIDARG;
    }
    std::string tag = loc.empty() ? std::string() : utf8((const WCHAR *)loc.c_str());
    auto *s = new (std::nothrow) NumberSubst();
    if (!s) return E_OUTOFMEMORY;
    s->method = method; s->locale = tag; s->ignore = ignore;
    s->init_zero();
    s->publish();
    if (!tt::com_poke_ptr_ms(out, static_cast<IDWriteNumberSubstitution *>(s))) {
        s->Release();
        return E_INVALIDARG;
    }
    return S_OK;
}

HRESULT dwrite_create_typography(void **out)
{
    if (!tt::com_clear(out)) return E_INVALIDARG;
    auto *ty = new (std::nothrow) Typography();
    if (!ty) return E_OUTOFMEMORY;
    if (!tt::com_poke_ptr_ms(out, static_cast<IDWriteTypography *>(ty))) { ty->Release(); return E_INVALIDARG; }
    return S_OK;
}
