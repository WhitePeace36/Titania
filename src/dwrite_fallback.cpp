/*
 * DirectWrite font fallback: IDWriteFontFallback (the system's and custom ones) and its builder.
 *
 * MapCharacters returns the font for the start of a text and how far it goes. The unit is a grapheme
 * cluster, so a base character and its marks, joiners and variation selectors get one font. A cluster
 * goes to the base family when that shows it, else to the first mapping (in the order they were added)
 * whose range, locale and base family fit and one of whose families shows it; the system fallback is a
 * mapping of everything to fontconfig's list for the base family and locale (dwrite_fallback_index).
 * Controls and default-ignorable characters on their own stay with the text before them; at the start
 * they go to the base font (ignorable ones only if it has them, variation selectors never: Windows maps
 * those to no font). Text nobody shows is mapped to no font, as on Windows.
 */
#include "dwrite.h"
#include "util/call_refs.h"
#include "util/com_slots.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/peek_len.h"
#include "util/try_alloc.h"
#include "util/read_once.h"
#include "util/try_shared.h"
#include "util/unwind_lock.h"
#include "util/unwind_undo.h"
#include <algorithm>
#define U_SHOW_CPLUSPLUS_API 0
#define U_HIDE_OBSOLETE_UTF_OLD_H 1
#include <unicode/uchar.h>
#include <unicode/ubrk.h>
#include <unicode/utf16.h>
#include <new>

namespace tt_dwrite_fallback {
typedef std::u16string ws;
ws W(const WCHAR *s) { return s ? ws((const char16_t *)s) : ws(); }
bool ieq(const char16_t *a, const char16_t *b, size_t n)
{
    for (size_t i = 0; i < n; i++) if (u_tolower(a[i]) != u_tolower(b[i])) return false;
    return true;
}
/* a mapping for "zh-Hant" also serves "zh-Hant-TW" */
bool locale_fits(const char16_t *map_p, size_t n, const ws &text)
{
    return n <= text.size() && ieq(map_p, text.data(), n) && (n == text.size() || text[n] == u'-');
}
/* Non-COMDAT helper so tt_peek_table relocations stay in .text when called from COMDAT class methods. */
static __attribute__((noinline, noipa, used, section(".text"))) bool dwrite_peek_wlen(const WCHAR *s, size_t *len)
{
    return tt_peek_len(s, len);
}
struct U16Buf {
    std::unique_ptr<char16_t[]> p;
    size_t n = 0;
    bool empty() const { return n == 0; }
    size_t size() const { return n; }
    const char16_t *data() const { return p.get(); }
    const WCHAR *wstr() const { return p ? (const WCHAR *)p.get() : (const WCHAR *)u""; }
    bool peek_from(const WCHAR *src, size_t len, bool *bad_mem)
    {
        *bad_mem = false;
        if (!len) { p.reset(); n = 0; return true; }
        size_t bytes = 0;
        if (!tt::checked_mul(len, sizeof(char16_t), &bytes) || len == SIZE_MAX) return false;
        auto buf = tt::try_make_unique<char16_t[]>(len + 1);
        if (!buf) return false;
        if (!tt_probe_peek_copy(buf.get(), src, bytes)) { *bad_mem = true; return false; }
        buf[len] = 0;
        p = std::move(buf);
        n = len;
        return true;
    }
};

struct CollPtr {
    IDWriteFontCollection *p_ = nullptr;
    CollPtr() = default;
    explicit CollPtr(IDWriteFontCollection *p) : p_(p) {}   /* adopts the reference */
    CollPtr(const CollPtr &) = delete;
    CollPtr &operator=(const CollPtr &) = delete;
    CollPtr(CollPtr &&o) noexcept : p_(o.p_) { o.p_ = nullptr; }
    CollPtr &operator=(CollPtr &&o) noexcept { std::swap(p_, o.p_); return *this; }
    ~CollPtr()
    {
        if (IDWriteFontCollection *p = p_) {
            p_ = nullptr;
            if (tt_probe_com_slots(p, { 2 }, false)) { tt::CallOut app; p->Release(); }
        }
    }
    IDWriteFontCollection *get() const { return p_; }
};

struct Mapping {
    bool system = false;              /* the system fallback; the rest is unused then */
    std::unique_ptr<DWRITE_UNICODE_RANGE_[]> ranges;
    UINT32 range_count = 0;
    std::unique_ptr<U16Buf[]> families;
    UINT32 family_count = 0;
    CollPtr coll;                     /* null: the system collection */
    U16Buf locale, base_family;       /* empty: any */
    FLOAT scale = 1;
    bool covers(UINT32 cp) const
    {
        for (UINT32 i = 0; i < range_count; i++) if (cp >= ranges[i].first && cp <= ranges[i].last) return true;
        return false;
    }
};
/* shared, so that copying the list under the builder's lock calls nothing of the program's collections */
typedef std::vector<std::shared_ptr<const Mapping>> Mappings;

static void com_release_app(void *p) { tt::AppCall app; ((tt::IUnknown *)p)->Release(); }
template <class T> struct SelfPin {
    T *p;
    tt::UnwindUndo undo;
    __attribute__((always_inline)) explicit SelfPin(T *x)
        : p(x), undo(nullptr, [](void *v) { static_cast<T *>(v)->Release(); })
    {
        p->AddRef();
        undo.held(p);
    }
    __attribute__((always_inline)) ~SelfPin() { undo.end(); p->Release(); }
    SelfPin(const SelfPin &) = delete;
    SelfPin &operator=(const SelfPin &) = delete;
};

IDWriteFont *family_font(IDWriteFontCollection *c, const WCHAR *family, int weight, int style, int stretch, tt::CallRefs &refs)
{
    UINT32 i = 0; BOOL exists = FALSE;
    IDWriteFontFamily *fam = nullptr; IDWriteFont *font = nullptr;
    if (!c) c = dwrite_system_collection();
    else if (!tt_probe_com_slots(c, { 4, 5 })) return nullptr;
    size_t flen = family ? std::char_traits<char16_t>::length((const char16_t *)family) : 0;
    WCHAR *gfam = (WCHAR *)tt_heap_alloc((flen + 1) * sizeof(WCHAR), false);
    if (!gfam) return nullptr;
    if (flen) memcpy(gfam, family, flen * sizeof(WCHAR));
    gfam[flen] = 0;
    tt::UnwindUndo gfam_undo(gfam, tt_heap_free);
    HRESULT hr;
    { tt::AppCall app; hr = c->FindFamilyName(gfam, &i, &exists); }
    gfam_undo.end();
    tt_heap_free(gfam);
    if (FAILED(hr) || !exists) return nullptr;
    { tt::AppCall app; hr = c->GetFontFamily(i, &fam); }
    if (FAILED(hr) || !fam) return nullptr;
    if (!tt_probe_com_slots(fam, { 7 })) {
        if (tt_probe_com_iface(fam, 3, true)) com_release_app(fam);
        return nullptr;
    }
    refs.hold(fam, com_release_app);
    { tt::AppCall app; hr = fam->GetFirstMatchingFont(weight, stretch, style, &font); }
    refs.undo(fam);
    if (FAILED(hr) || !font) return nullptr;
    if (!tt_probe_com_slots(font, { 13 })) {
        if (tt_probe_com_iface(font, 3, true)) com_release_app(font);
        return nullptr;
    }
    refs.hold(font, com_release_app);
    return font;
}

/* a grapheme cluster: the characters a font must have for it */
struct ClusterText {
    std::vector<UINT32> cps;   /* without the default-ignorable ones and controls; empty: nothing to show */
    bool control = false;
    UINT32 ignorable = 0;      /* the first default-ignorable character that is no variation selector */
    ClusterText() = default;
    void reset(const char16_t *t, int32_t n)
    {
        cps.clear();
        control = false;
        ignorable = 0;
        for (int32_t i = 0; i < n;) {
            UChar32 c; U16_NEXT(t, i, n, c);
            int type = u_charType(c);
            if (type == U_CONTROL_CHAR || type == U_LINE_SEPARATOR || type == U_PARAGRAPH_SEPARATOR) control = true;
            else if (!u_hasBinaryProperty(c, UCHAR_DEFAULT_IGNORABLE_CODE_POINT)) cps.push_back((UINT32)c);
            else if (!ignorable && !u_hasBinaryProperty(c, UCHAR_VARIATION_SELECTOR)) ignorable = (UINT32)c;
        }
    }
};
/* a font and its face, owned by the MapCharacters CallRefs; both null: the family is not there or does not open */
struct OpenFont {
    IDWriteFont *font = nullptr;
    IDWriteFontFace *face = nullptr;
    OpenFont() = default;
    OpenFont(IDWriteFont *f, tt::CallRefs &refs)
    {
        if (!f || !tt_probe_com_slots(f, { 13 })) return;
        IDWriteFontFace *p = nullptr;
        HRESULT hr;
        { tt::AppCall app; hr = f->CreateFontFace(&p); }
        if (FAILED(hr) || !p) return;
        if (!tt_probe_com_slots(p, { 11 })) {
            if (tt_probe_com_iface(p, 3, true)) com_release_app(p);
            return;
        }
        refs.hold(p, com_release_app);
        face = p;
        font = f;
    }
};
bool shows(const OpenFont &f, const ClusterText &c, bool whole)
{
    if (!f.face) return false;
    size_t n = whole ? c.cps.size() : 1;
    size_t cp_bytes = 0, g_bytes = 0, total = 0;
    if (!n || !tt::checked_mul(n, sizeof(UINT32), &cp_bytes) ||
        !tt::checked_mul(n, sizeof(UINT16), &g_bytes) ||
        !tt::checked_add(cp_bytes, g_bytes, &total))
        return false;
    uint8_t *gbuf = (uint8_t *)tt_heap_alloc(total, true);
    if (!gbuf) return false;
    auto *gcps = (UINT32 *)gbuf;
    auto *gg = (UINT16 *)(gbuf + cp_bytes);
    memcpy(gcps, c.cps.data(), cp_bytes);
    tt::UnwindUndo g_undo(gbuf, tt_heap_free);
    HRESULT hr;
    { tt::AppCall app; hr = f.face->GetGlyphIndices(gcps, (UINT32)n, gg); }
    g_undo.end();
    bool ok = !hr && std::find(gg, gg + n, (UINT16)0) == gg + n;
    tt_heap_free(gbuf);
    return ok;
}

/* which font a cluster goes to: the base font, family b of mapping a, or the system font a */
struct Choice {
    enum Kind { NONE, BASE, MAPPED, SYSTEM } kind = NONE;
    int a = 0, b = 0;
    bool operator==(const Choice &) const = default;
};

struct FontFallback final : tt::LiveCom<FontFallback, IDWriteFontFallback1> {
    const Mappings maps;   /* never changes: no lock */
    tt::ComPtr<tt::IUnknown> owner_factory;
    explicit FontFallback(Mappings m, tt::IUnknown *owner = nullptr) : maps(std::move(m))
    {
        if (owner) { owner->AddRef(); owner_factory = tt::ComPtr<tt::IUnknown>(owner); }
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_IDWriteFontFallback, &IID_IDWriteFontFallback1 });
    }
    HRESULT WINAPI MapCharacters(IDWriteTextAnalysisSource *src, UINT32 pos, UINT32 len, IDWriteFontCollection *base_coll, const WCHAR *base_family,
        int weight, int style, int stretch, UINT32 *mapped_len, IDWriteFont **mapped_font, FLOAT *scale) override;
    HRESULT WINAPI MapCharacters(IDWriteTextAnalysisSource *src, UINT32 pos, UINT32 len, IDWriteFontCollection *base_coll, const WCHAR *family_name,
        const DWRITE_FONT_AXIS_VALUE_ *axis_values, UINT32 num_values, UINT32 *mapped_len, FLOAT *scale, IDWriteFontFace5 **fontface) override;
};

/* one MapCharacters call: its arguments and the fonts it opened */
struct Mapper {
    const Mappings &maps;
    ws base_family, locale;
    int weight, style, stretch;
    tt::CallRefs &refs;
    OpenFont base;
    std::vector<std::pair<Choice, OpenFont>> opened;   /* mapped and system fonts */

    const OpenFont &open(const Choice &c)   /* MAPPED or SYSTEM; valid until the next call */
    {
        for (auto &o : opened) if (o.first == c) return o.second;
        IDWriteFont *f = nullptr;
        if (c.kind == Choice::SYSTEM) {
            f = dwrite_system_font(c.a, weight, style);
            if (f) refs.hold(f, com_release_app);
        } else {
            f = family_font(maps[c.a]->coll.get(), maps[c.a]->families[c.b].wstr(), weight, style, stretch, refs);
        }
        opened.emplace_back(c, OpenFont(f, refs));
        return opened.back().second;
    }
    /* whole: fonts with every character of the cluster, else the ones with its first */
    Choice choose(const ClusterText &c, bool whole)
    {
        if (shows(base, c, whole)) return { Choice::BASE };
        UINT32 cp = c.cps[0];
        for (size_t m = 0; m < maps.size(); m++) {
            const Mapping &map = *maps[m];
            if (map.system) {
                int i = dwrite_fallback_index((const WCHAR *)base_family.c_str(), (const WCHAR *)locale.c_str(), cp, weight, style);
                if (i < 0) continue;
                if (!whole || c.cps.size() == 1) return { Choice::SYSTEM, i };
                if (shows(open({ Choice::SYSTEM, i }), c, true)) return { Choice::SYSTEM, i };
                continue;
            }
            if (!map.covers(cp) || (!map.locale.empty() && !locale_fits(map.locale.data(), map.locale.size(), locale)) ||
                (!map.base_family.empty() && (map.base_family.size() != base_family.size() || !ieq(map.base_family.data(), base_family.data(), base_family.size()))))
                continue;
            for (UINT32 f = 0; f < map.family_count; f++) {
                Choice now{ Choice::MAPPED, (int)m, (int)f };
                if (shows(open(now), c, whole)) return now;
            }
        }
        return whole && c.cps.size() > 1 ? choose(c, false) : Choice{};
    }
};

HRESULT WINAPI FontFallback::MapCharacters(IDWriteTextAnalysisSource *src, UINT32 pos, UINT32 len, IDWriteFontCollection *base_coll, const WCHAR *base_family,
    int weight, int style, int stretch, UINT32 *mapped_len, IDWriteFont **mapped_font, FLOAT *scale)
{
    if (mapped_len && !tt_mem_writable(mapped_len, sizeof(*mapped_len))) return E_INVALIDARG;
    if (mapped_font && !tt_mem_writable(mapped_font, sizeof(*mapped_font))) return E_INVALIDARG;
    if (scale && !tt_mem_writable(scale, sizeof(*scale))) return E_INVALIDARG;
    if (mapped_len) *mapped_len = 0;
    if (mapped_font) *mapped_font = nullptr;
    if (scale) *scale = 1;
    if (!src || !mapped_len || !mapped_font || !scale || !tt_probe_com_slots(src, { 3, 6 })) return E_INVALIDARG;
    ws base_fam;
    if (base_family) {
        size_t blen = 0, bbytes = 0;
        if (!tt_peek_len(base_family, &blen) || !tt::checked_mul(blen, sizeof(char16_t), &bbytes)) return E_INVALIDARG;
        if (blen) {
            auto btmp = tt::try_make_unique<char16_t[]>(blen);
            if (!btmp) return E_OUTOFMEMORY;
            if (!tt_peek_copy(btmp.get(), base_family, bbytes)) return E_INVALIDARG;
            base_fam.assign(btmp.get(), blen);
        }
    }
    if (!len) return S_OK;

    SelfPin<FontFallback> self_pin(this);
    tt::CallRefs refs;
    struct MapWork {
        Mapper m;
        tt::TryBuf tb;
        std::vector<int32_t> ends;
        ClusterText c;
    };
    auto *wk = new (std::nothrow) MapWork{ { maps, std::move(base_fam), {}, weight, style, stretch, refs, {}, {} }, {}, {}, {} };
    if (!wk) return E_OUTOFMEMORY;
    std::unique_ptr<MapWork> wk_own(wk);
    tt::UnwindUndo wk_undo(wk, [](void *p) { delete static_cast<MapWork *>(p); });
    Mapper &m = wk->m;
    const WCHAR *l = nullptr; UINT32 ln = 0;
    HRESULT lhr;
    { tt::AppCall app; lhr = src->GetLocaleName(pos, &ln, &l); }
    if (!lhr && l) {
        size_t lglen = 0, lgbytes = 0;
        if (tt_peek_len(l, &lglen) && tt::checked_mul(lglen, sizeof(char16_t), &lgbytes)) {
            if (lglen) {
                auto ltmp = tt::try_make_unique<char16_t[]>(lglen);
                if (ltmp && tt_peek_copy(ltmp.get(), l, lgbytes)) m.locale.assign(ltmp.get(), lglen);
            } else {
                m.locale.clear();
            }
        }
    }
    if (!m.base_family.empty()) m.base = OpenFont(family_font(base_coll, (const WCHAR *)m.base_family.c_str(), weight, style, stretch, refs), refs);

    /* Read in growing pieces: most runs are short. A piece ends with a whole cluster and the next one starts after
     * it, so the result is the same as for the text in one piece. Only a cluster that does not fit makes a piece
     * larger than PIECE, and one longer than MAX_CLUSTER is cut: a text of marks cannot exhaust memory. */
    constexpr UINT32 PIECE = 4096, MAX_CLUSTER = 65536;
    Choice run;
    UINT32 start = 0;
    bool first = true, done = false;
    for (UINT32 piece = 64; !done;) {
        UINT32 want = std::min(len - start, piece);
        wk->tb.drop_front(wk->tb.size());
        HRESULT fhr = dwrite_fetch_text(src, pos + start, want, wk->tb);
        if (FAILED(fhr)) return fhr;
        const char16_t *tdata = (const char16_t *)wk->tb.data();
        UINT32 tlen = (UINT32)(wk->tb.size() / sizeof(char16_t));
        bool cut = tlen == want && want < len - start;
        if (cut && tlen && U16_IS_LEAD(tdata[tlen - 1])) tlen--;   /* half a character would end the cluster before it */
        if (!tlen) break;
        UBreakIterator *bi = dwrite_char_breaks((const WCHAR *)tdata, tlen);
        wk->ends.clear();   /* kept: the program's collections may use the thread's iterator too */
        if (bi) for (int32_t b = ubrk_next(bi); b != UBRK_DONE; b = ubrk_next(bi)) wk->ends.push_back(b);
        if (wk->ends.empty()) wk->ends.push_back((int32_t)tlen);
        if (cut && (wk->ends.size() > 1 || piece < MAX_CLUSTER)) wk->ends.pop_back();   /* the last cluster may go on after the piece */
        int32_t at = 0;
        for (int32_t end : wk->ends) {
            wk->c.reset(tdata + at, end - at);
            if (!wk->c.cps.empty()) {
                Choice now = m.choose(wk->c, true);
                if (first) run = now;
                else if (!(now == run)) { done = true; break; }
            } else if (first && m.base.face) {
                UINT16 g = 0;
                HRESULT ghr = S_OK;
                if (!wk->c.control && wk->c.ignorable) {
                    struct IgnBuf { UINT32 cp; UINT16 g; };
                    auto *ib = (IgnBuf *)tt_heap_alloc(sizeof(IgnBuf), true);
                    if (ib) {
                        ib->cp = wk->c.ignorable;
                        tt::UnwindUndo ib_undo(ib, tt_heap_free);
                        { tt::AppCall app; ghr = m.base.face->GetGlyphIndices(&ib->cp, 1, &ib->g); }
                        g = ib->g;
                        ib_undo.end();
                        tt_heap_free(ib);
                    } else ghr = E_OUTOFMEMORY;
                }
                if (wk->c.control || (wk->c.ignorable && !ghr && g)) run = { Choice::BASE };
            }
            first = false;
            at = end;
        }
        start += (UINT32)at;
        piece = at ? std::min(piece * 2, PIECE) : piece * 2;
        if (!cut) done = true;
    }
    if (!start) return E_INVALIDARG;   /* the source has no such position */
    IDWriteFont *chosen = nullptr;
    FLOAT out_scale = 1;
    switch (run.kind) {
    case Choice::NONE: break;
    case Choice::BASE: chosen = m.base.font; break;
    case Choice::MAPPED: out_scale = maps[run.a]->scale; [[fallthrough]];
    case Choice::SYSTEM: chosen = m.open(run).font; break;
    }
    if (chosen) {
        if (!tt_probe_com_slots(chosen, { 1 }, false)) return E_INVALIDARG;
        tt::AppCall app;
        chosen->AddRef();
    }
    if (!tt_poke(mapped_len, start) || !tt_poke(scale, out_scale) || !tt_poke(mapped_font, chosen)) {
        if (chosen && tt_probe_com_slots(chosen, { 2 }, false)) com_release_app(chosen);
        return E_INVALIDARG;
    }
    return S_OK;
}

HRESULT WINAPI FontFallback::MapCharacters(IDWriteTextAnalysisSource *src, UINT32 pos, UINT32 len, IDWriteFontCollection *base_coll, const WCHAR *family_name,
    const DWRITE_FONT_AXIS_VALUE_ *axis_values, UINT32 num_values, UINT32 *mapped_len, FLOAT *scale, IDWriteFontFace5 **fontface)
{
    if (mapped_len && !tt_mem_writable(mapped_len, sizeof(*mapped_len))) return E_INVALIDARG;
    if (scale && !tt_mem_writable(scale, sizeof(*scale))) return E_INVALIDARG;
    if (fontface && !tt_mem_writable(fontface, sizeof(*fontface))) return E_INVALIDARG;
    if (mapped_len) *mapped_len = 0;
    if (scale) *scale = 1.0f;
    if (fontface) *fontface = nullptr;
    size_t cb = 0;
    if (!src || !mapped_len || !scale || !fontface ||
        (num_values && (!axis_values || !tt::checked_mul((size_t)num_values, sizeof(DWRITE_FONT_AXIS_VALUE_), &cb) || !tt_mem_readable(axis_values, cb))))
        return E_INVALIDARG;
    int weight = 400, stretch = 5, style = 0;
    dwrite_axes_to_wss(axis_values, num_values, &weight, &stretch, &style);
    SelfPin<FontFallback> self_pin(this);
    tt::CallRefs refs;
    IDWriteFont *font = nullptr;
    HRESULT hr = MapCharacters(src, pos, len, base_coll, family_name, weight, style, stretch, mapped_len, &font, scale);
    if (FAILED(hr) || !font) return hr;
    refs.hold(font, com_release_app);
    if (!tt_probe_com_slots(font, { 13 })) return E_INVALIDARG;
    IDWriteFontFace *face = nullptr;
    { tt::AppCall app; hr = font->CreateFontFace(&face); }
    if (FAILED(hr) || !face) return hr ? hr : E_FAIL;
    if (!tt_probe_com_iface(face, 3, true)) return E_INVALIDARG;
    refs.hold(face, com_release_app);
    void *p = nullptr;
    GUID iid5 = IID_IDWriteFontFace5;
    { tt::AppCall app; hr = face->QueryInterface(iid5, &p); }
    if (FAILED(hr)) return hr;
    auto *ff5 = static_cast<IDWriteFontFace5 *>(p);
    if (!tt_poke(fontface, ff5)) {
        if (ff5 && tt_probe_com_slots(ff5, { 2 }, false)) com_release_app(ff5);
        return E_INVALIDARG;
    }
    return S_OK;
}

struct FallbackBuilder final : tt::Com<FallbackBuilder, IDWriteFontFallbackBuilder> {
    Mappings maps;
    size_t total_ranges = 0;
    tt::ComPtr<tt::IUnknown> owner_factory;
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    explicit FallbackBuilder(tt::IUnknown *owner = nullptr)
    {
        if (owner) { owner->AddRef(); owner_factory = tt::ComPtr<tt::IUnknown>(owner); }
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDWriteFontFallbackBuilder }); }
    HRESULT WINAPI AddMapping(const DWRITE_UNICODE_RANGE_ *ranges, UINT32 range_count, const WCHAR **families, UINT32 family_count,
        IDWriteFontCollection *coll, const WCHAR *locale, const WCHAR *base_family, FLOAT scale) override
    {
        constexpr UINT32 MAX_RANGES = 0x110000;   /* more than there are Unicode code points */
        if (!ranges || !range_count || !families || !family_count || !(scale >= 0)) return E_INVALIDARG;
        if (range_count > MAX_RANGES) return E_OUTOFMEMORY;
        size_t rcb = 0, fcb = 0;
        if (!tt::checked_mul((size_t)range_count, sizeof *ranges, &rcb) || !tt_mem_readable(ranges, rcb) ||
            !tt::checked_mul((size_t)family_count, sizeof *families, &fcb) || !tt_mem_readable(families, fcb))
            return E_INVALIDARG;
        size_t loc_len = 0, base_len = 0;
        if (locale && !dwrite_peek_wlen(locale, &loc_len)) return E_INVALIDARG;
        if (base_family && !dwrite_peek_wlen(base_family, &base_len)) return E_INVALIDARG;
        Mapping *raw = new (std::nothrow) Mapping();
        if (!raw) return E_OUTOFMEMORY;
        std::unique_ptr<Mapping> guard(raw);
        Mapping &m = *raw;
        m.families = tt::try_make_unique<U16Buf[]>(family_count);
        if (!m.families) return E_OUTOFMEMORY;
        m.family_count = family_count;
        for (UINT32 i = 0; i < family_count; i++) {
            const WCHAR *fam = nullptr;
            tt_read_once(fam, families + i);
            size_t flen = 0;
            if (!fam || !dwrite_peek_wlen(fam, &flen)) return E_INVALIDARG;
            bool bad_mem = false;
            if (!m.families[i].peek_from(fam, flen, &bad_mem)) return bad_mem ? E_INVALIDARG : E_OUTOFMEMORY;
        }
        m.ranges.reset(new (std::nothrow) DWRITE_UNICODE_RANGE_[range_count]);
        if (!m.ranges) return E_OUTOFMEMORY;
        memcpy(m.ranges.get(), ranges, rcb);   /* one that ends before it starts covers nothing */
        m.range_count = range_count;
        if (locale && loc_len) {
            bool bad_mem = false;
            if (!m.locale.peek_from(locale, loc_len, &bad_mem)) return bad_mem ? E_INVALIDARG : E_OUTOFMEMORY;
        }
        if (base_family && base_len) {
            bool bad_mem = false;
            if (!m.base_family.peek_from(base_family, base_len, &bad_mem)) return bad_mem ? E_INVALIDARG : E_OUTOFMEMORY;
        }
        m.scale = scale;
        SelfPin<FallbackBuilder> self_pin(this);
        if (coll) {
            if (!tt_probe_com_slots(coll, { 2, 4, 5 })) return E_INVALIDARG;
            tt::UnwindUndo raw_undo(raw, [](void *p) { delete (Mapping *)p; });
            { tt::CallOut app; coll->AddRef(); }
            raw_undo.end();
            m.coll = CollPtr(coll);
        }
        auto added = tt::try_wrap_shared<const Mapping>(guard.release());
        if (!added) return E_OUTOFMEMORY;
        bool full = false;
        {
            tt::ScopedLock l(lock);
            if (range_count > MAX_RANGES - total_ranges) full = true;
            else {
                total_ranges += range_count;
                maps.push_back(std::move(added));
            }
        }
        return full ? E_OUTOFMEMORY : S_OK;
    }
    HRESULT WINAPI AddMappings(IDWriteFontFallback *fallback) override
    {
        constexpr size_t MAX_RANGES = 0x110000;
        auto fb = FontFallback::live().acquire(fallback);
        if (!fb) return E_INVALIDARG;
        const Mappings &add = fb->maps;
        size_t add_ranges = 0;
        for (const auto &mp : add) {
            if (mp->range_count > MAX_RANGES - add_ranges) return E_OUTOFMEMORY;
            add_ranges += mp->range_count;
        }
        tt::ScopedLock l(lock);
        if (add_ranges > MAX_RANGES - total_ranges) return E_OUTOFMEMORY;
        total_ranges += add_ranges;
        maps.insert(maps.end(), add.begin(), add.end());
        return S_OK;
    }
    HRESULT WINAPI CreateFontFallback(IDWriteFontFallback **fallback) override
    {
        if (!fallback || !tt_mem_writable(fallback, sizeof *fallback)) return E_INVALIDARG;
        Mappings copy;
        { tt::ScopedLock l(lock); copy = maps; }
        auto *res = new (std::nothrow) FontFallback(std::move(copy), owner_factory.get());
        if (res) res->publish();
        *fallback = res;
        return res ? S_OK : E_OUTOFMEMORY;
    }
    ~FallbackBuilder() { pthread_mutex_destroy(&lock); }
};
} // namespace tt_dwrite_fallback

HRESULT dwrite_system_fallback(IDWriteFontFallback **out)
{
    if (!out) return E_INVALIDARG;
    static tt_dwrite_fallback::FontFallback *system = []() -> tt_dwrite_fallback::FontFallback * {
        auto m = tt::try_make_shared<tt_dwrite_fallback::Mapping>();
        if (!m) return nullptr;
        m->system = true;
        auto *fb = new (std::nothrow) tt_dwrite_fallback::FontFallback({ std::move(m) });
        if (!fb) return nullptr;
        fb->publish();
        return fb;
    }();
    if (!system) return E_OUTOFMEMORY;
    system->AddRef();
    *out = system;
    return S_OK;
}
HRESULT dwrite_create_fallback_builder(IDWriteFontFallbackBuilder **out, tt::IUnknown *owner_factory)
{
    if (!out) return E_INVALIDARG;
    *out = new (std::nothrow) tt_dwrite_fallback::FallbackBuilder(owner_factory);
    return *out ? S_OK : E_OUTOFMEMORY;
}
