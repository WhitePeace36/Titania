/*
 * DirectWrite font fallback: IDWriteFontFallback (the system's and custom ones) and its builder.
 *
 * MapCharacters returns the font for the start of a text and how far it goes. The unit is a grapheme
 * cluster, so a base character and its marks, joiners and variation selectors get one font. A cluster
 * goes to the base family when that shows it, else to the first mapping (in the order they were added)
 * whose range, locale and base family fit and one of whose families shows it; the system fallback is a
 * mapping of everything to fontconfig's list for the base family and locale (dwrite_fallback_index).
 * Controls and default-ignorable characters on their own stay with the text before them. Text nobody
 * shows is mapped to no font, as on Windows.
 */
#include "dwrite.h"
#include <algorithm>
#define U_SHOW_CPLUSPLUS_API 0
#define U_HIDE_OBSOLETE_UTF_OLD_H 1
#include <unicode/uchar.h>
#include <unicode/ubrk.h>
#include <unicode/utf16.h>

namespace {
typedef std::u16string ws;
ws W(const WCHAR *s) { return s ? ws((const char16_t *)s) : ws(); }
bool ieq(const char16_t *a, const char16_t *b, size_t n)
{
    for (size_t i = 0; i < n; i++) if (u_tolower(a[i]) != u_tolower(b[i])) return false;
    return true;
}
/* a mapping for "zh-Hant" also serves "zh-Hant-TW" */
bool locale_fits(const ws &mapping, const ws &text)
{
    size_t n = mapping.size();
    return n <= text.size() && ieq(mapping.data(), text.data(), n) && (n == text.size() || text[n] == u'-');
}

struct Mapping {
    bool system = false;              /* the system fallback; the rest is unused then */
    std::vector<DWRITE_UNICODE_RANGE_> ranges;
    std::vector<ws> families;
    tt::ComPtr<IDWriteFontCollection> coll;   /* null: the system collection */
    ws locale, base_family;           /* empty: any */
    FLOAT scale = 1;
    bool covers(UINT32 cp) const
    {
        for (const DWRITE_UNICODE_RANGE_ &r : ranges) if (cp >= r.first && cp <= r.last) return true;
        return false;
    }
};
/* shared, so that copying the list under the builder's lock calls nothing of the program's collections */
typedef std::vector<std::shared_ptr<const Mapping>> Mappings;

tt::ComPtr<IDWriteFont> family_font(IDWriteFontCollection *c, const WCHAR *family, int weight, int style, int stretch)
{
    UINT32 i = 0; BOOL exists = FALSE;
    IDWriteFontFamily *fam = nullptr; IDWriteFont *font = nullptr;
    if (!c) c = dwrite_system_collection();
    if (c->FindFamilyName(family, &i, &exists) || !exists || c->GetFontFamily(i, &fam) || !fam) return {};
    if (fam->GetFirstMatchingFont(weight, stretch, style, &font)) font = nullptr;
    fam->Release();
    return tt::ComPtr<IDWriteFont>(font);
}

/* a grapheme cluster: the characters a font must have for it */
struct ClusterText {
    std::vector<UINT32> cps;   /* without the default-ignorable ones and controls; empty: nothing to show */
    bool control = false;
    ClusterText(const char16_t *t, int32_t n)
    {
        for (int32_t i = 0; i < n;) {
            UChar32 c; U16_NEXT(t, i, n, c);
            int type = u_charType(c);
            if (type == U_CONTROL_CHAR || type == U_LINE_SEPARATOR || type == U_PARAGRAPH_SEPARATOR) control = true;
            else if (!u_hasBinaryProperty(c, UCHAR_DEFAULT_IGNORABLE_CODE_POINT)) cps.push_back((UINT32)c);
        }
    }
};
bool shows(IDWriteFont *font, const ClusterText &c, bool whole)
{
    for (size_t i = 0; i < (whole ? c.cps.size() : 1); i++) {
        BOOL has = FALSE;
        if (font->HasCharacter(c.cps[i], &has) || !has) return false;
    }
    return true;
}

/* which font a cluster goes to: the base font, family b of mapping a, or the system font a */
struct Choice {
    enum Kind { NONE, BASE, MAPPED, SYSTEM } kind = NONE;
    int a = 0, b = 0;
    bool operator==(const Choice &) const = default;
};

/* private: answers with the FontFallback itself, so AddMappings tells ours from the program's */
TT_GUID(IID_TitaniaFontFallback, 0x7469746e, 0x6662, 0x6163, 0x6b, 0x00, 0x64, 0x77, 0x72, 0x69, 0x74, 0x65);
std::atomic<const void *> fallback_vtable{ nullptr };
struct FontFallback final : tt::Com<FontFallback, IDWriteFontFallback> {
    const Mappings maps;   /* never changes: no lock */
    explicit FontFallback(Mappings m) : maps(std::move(m)) { fallback_vtable.store(*(void *const *)static_cast<IDWriteFontFallback *>(this), std::memory_order_relaxed); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDWriteFontFallback, &IID_TitaniaFontFallback }); }
    HRESULT WINAPI MapCharacters(IDWriteTextAnalysisSource *src, UINT32 pos, UINT32 len, IDWriteFontCollection *base_coll, const WCHAR *base_family,
        int weight, int style, int stretch, UINT32 *mapped_len, IDWriteFont **mapped_font, FLOAT *scale) override;
};

/* one MapCharacters call: its arguments and the fonts it opened */
struct Mapper {
    const Mappings &maps;
    ws base_family, locale;
    int weight, style, stretch;
    tt::ComPtr<IDWriteFont> base;
    std::vector<std::pair<Choice, tt::ComPtr<IDWriteFont>>> opened;   /* mapped families, null: not in the collection */

    IDWriteFont *mapped(int m, int f)
    {
        Choice key{ Choice::MAPPED, m, f };
        for (auto &o : opened) if (o.first == key) return o.second.get();
        opened.emplace_back(key, family_font(maps[m]->coll.get(), (const WCHAR *)maps[m]->families[f].c_str(), weight, style, stretch));
        return opened.back().second.get();
    }
    /* whole: fonts with every character of the cluster, else the ones with its first */
    Choice choose(const ClusterText &c, bool whole)
    {
        if (base && shows(base.get(), c, whole)) return { Choice::BASE };
        UINT32 cp = c.cps[0];
        for (size_t m = 0; m < maps.size(); m++) {
            const Mapping &map = *maps[m];
            if (map.system) {
                int i = dwrite_fallback_index((const WCHAR *)base_family.c_str(), (const WCHAR *)locale.c_str(), cp, weight, style);
                if (i < 0) continue;
                if (!whole || c.cps.size() == 1) return { Choice::SYSTEM, i };
                tt::ComPtr<IDWriteFont> f(dwrite_system_font(i, weight, style));
                if (shows(f.get(), c, true)) return { Choice::SYSTEM, i };
                continue;
            }
            if (!map.covers(cp) || (!map.locale.empty() && !locale_fits(map.locale, locale)) ||
                (!map.base_family.empty() && (map.base_family.size() != base_family.size() || !ieq(map.base_family.data(), base_family.data(), base_family.size()))))
                continue;
            for (size_t f = 0; f < map.families.size(); f++) {
                IDWriteFont *font = mapped((int)m, (int)f);
                if (font && shows(font, c, whole)) return { Choice::MAPPED, (int)m, (int)f };
            }
        }
        return whole && c.cps.size() > 1 ? choose(c, false) : Choice{};
    }
};

HRESULT WINAPI FontFallback::MapCharacters(IDWriteTextAnalysisSource *src, UINT32 pos, UINT32 len, IDWriteFontCollection *base_coll, const WCHAR *base_family,
    int weight, int style, int stretch, UINT32 *mapped_len, IDWriteFont **mapped_font, FLOAT *scale)
{
    if (mapped_len) *mapped_len = 0;
    if (mapped_font) *mapped_font = nullptr;
    if (scale) *scale = 1;
    if (!src || !mapped_len || !mapped_font || !scale) return E_INVALIDARG;
    if (!len) return S_OK;

    /* the caller asks again for the rest, so a long text is mapped in pieces instead of copied every time */
    constexpr UINT32 PIECE = 4096;
    ws text = dwrite_fetch_text(src, pos, std::min(len, PIECE));
    if (text.empty()) return E_INVALIDARG;   /* the source has no such position */
    bool cut = text.size() == PIECE && len > PIECE;

    Mapper m{ maps, W(base_family), {}, weight, style, stretch, {}, {} };
    const WCHAR *l = nullptr; UINT32 ln = 0;
    if (!src->GetLocaleName(pos, &ln, &l)) m.locale = W(l);
    if (!m.base_family.empty()) m.base = family_font(base_coll, base_family, weight, style, stretch);

    UBreakIterator *bi = dwrite_char_breaks((const WCHAR *)text.data(), (UINT32)text.size());
    std::vector<int32_t> ends;   /* kept: the program's collections may use the thread's iterator too */
    if (bi) for (int32_t b = ubrk_next(bi); b != UBRK_DONE; b = ubrk_next(bi)) ends.push_back(b);
    if (ends.empty()) ends.push_back((int32_t)text.size());
    if (cut && ends.size() > 1) ends.pop_back();   /* the last cluster may go on after the piece */

    Choice run;
    int32_t start = 0;
    bool first = true;
    for (int32_t end : ends) {
        ClusterText c(text.data() + start, end - start);
        if (!c.cps.empty()) {
            Choice now = m.choose(c, true);
            if (first) run = now;
            else if (!(now == run)) break;
        } else if (first && c.control && m.base) {
            run = { Choice::BASE };
        }
        first = false;
        start = end;
    }
    *mapped_len = (UINT32)start;
    switch (run.kind) {
    case Choice::NONE: break;
    case Choice::BASE: *mapped_font = m.base.get(); (*mapped_font)->AddRef(); break;
    case Choice::MAPPED: *mapped_font = m.mapped(run.a, run.b); (*mapped_font)->AddRef(); *scale = maps[run.a]->scale; break;
    case Choice::SYSTEM: *mapped_font = dwrite_system_font(run.a, weight, style); break;
    }
    return S_OK;
}

struct FallbackBuilder final : tt::Com<FallbackBuilder, IDWriteFontFallbackBuilder> {
    Mappings maps;
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDWriteFontFallbackBuilder }); }
    HRESULT WINAPI AddMapping(const DWRITE_UNICODE_RANGE_ *ranges, UINT32 range_count, const WCHAR **families, UINT32 family_count,
        IDWriteFontCollection *coll, const WCHAR *locale, const WCHAR *base_family, FLOAT scale) override
    {
        if (!ranges || !range_count || !families || !family_count || !(scale >= 0)) return E_INVALIDARG;
        if (range_count > 0x110000) return E_OUTOFMEMORY;   /* more than there are characters */
        auto added = std::make_shared<Mapping>();
        Mapping &m = *added;
        for (UINT32 i = 0; i < family_count; i++) {
            if (!families[i]) return E_INVALIDARG;
            m.families.push_back(W(families[i]));
        }
        m.ranges.assign(ranges, ranges + range_count);   /* one that ends before it starts covers nothing */
        if (coll) { coll->AddRef(); m.coll = tt::ComPtr<IDWriteFontCollection>(coll); }
        m.locale = W(locale); m.base_family = W(base_family); m.scale = scale;
        tt::ScopedLock l(lock);
        maps.push_back(std::move(added));
        return S_OK;
    }
    HRESULT WINAPI AddMappings(IDWriteFontFallback *fallback) override
    {
        void *p = nullptr;
        if (!fallback || fallback->QueryInterface(IID_TitaniaFontFallback, &p) || !p) return E_INVALIDARG;
        tt::ComPtr<tt::IUnknown> held(static_cast<tt::IUnknown *>(p));
        if (*(void *const *)p != fallback_vtable.load(std::memory_order_relaxed)) return E_INVALIDARG;   /* the program's own object */
        const Mappings &add = static_cast<FontFallback *>((IDWriteFontFallback *)p)->maps;
        tt::ScopedLock l(lock);
        maps.insert(maps.end(), add.begin(), add.end());
        return S_OK;
    }
    HRESULT WINAPI CreateFontFallback(IDWriteFontFallback **fallback) override
    {
        if (!fallback) return E_INVALIDARG;
        tt::ScopedLock l(lock);
        *fallback = new FontFallback(maps);
        return S_OK;
    }
    ~FallbackBuilder() { pthread_mutex_destroy(&lock); }
};
} // namespace

HRESULT dwrite_system_fallback(IDWriteFontFallback **out)
{
    if (!out) return E_INVALIDARG;
    static FontFallback *system = [] { auto m = std::make_shared<Mapping>(); m->system = true; return new FontFallback({ m }); }();
    system->AddRef();
    *out = system;
    return S_OK;
}
HRESULT dwrite_create_fallback_builder(IDWriteFontFallbackBuilder **out)
{
    if (!out) return E_INVALIDARG;
    *out = new FallbackBuilder();
    return S_OK;
}
