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
#include "util/com_box.h"
#include "util/com_publish.h"
#include "util/com_slots.h"
#include "util/guest_array.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/peek_len.h"
#include "util/sysv_lock.h"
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

extern bool tt_process_is_shutting_down(void);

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
static inline __attribute__((always_inline)) bool fb_poke_f32(FLOAT *dst, FLOAT val)
{
    uint32_t bits = 0;
    memcpy(&bits, &val, sizeof(bits));
    return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(dst), bits);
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
    ~CollPtr() = default;
    IDWriteFontCollection *get() const { return p_; }
    IDWriteFontCollection *detach() { return std::exchange(p_, nullptr); }
};

struct Mapping {
    mutable LONG refs = 1;
    bool system = false;              /* the system fallback; the rest is unused then */
    std::unique_ptr<DWRITE_UNICODE_RANGE_[]> ranges;
    UINT32 range_count = 0;
    std::unique_ptr<U16Buf[]> families;
    UINT32 family_count = 0;
    CollPtr coll;                     /* null: the system collection */
    U16Buf locale, base_family;       /* empty: any */
    FLOAT scale = 1;
    void addref() const { __atomic_add_fetch(&refs, 1, __ATOMIC_RELAXED); }
    static void release(const Mapping *m)
    {
        if (!m) return;
        if (__atomic_sub_fetch(&m->refs, 1, __ATOMIC_ACQ_REL) == 0) {
            IDWriteFontCollection *c = const_cast<Mapping *>(m)->coll.detach();
            delete m;
            if (c && !tt_unwind_ending && tt_probe_com_slots(c, { 2 }, false)) {
                tt::CallOut app;
                c->Release();
            }
        }
    }
    bool covers(UINT32 cp) const
    {
        for (UINT32 i = 0; i < range_count; i++) if (cp >= ranges[i].first && cp <= ranges[i].last) return true;
        return false;
    }
};
/* shared, so that copying the list under the builder's lock calls nothing of the program's collections */
typedef std::vector<const Mapping *> Mappings;

static void release_mappings(Mappings &v)
{
    while (!v.empty()) {
        const Mapping *m = v.back();
        v.pop_back();
        Mapping::release(m);
    }
}

static void com_release_app(void *p) { tt::AppCall app; ((tt::IUnknown *)p)->Release(); }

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
    bool native = false;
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
        native = dwrite_face_data(p, nullptr) != nullptr;
    }
};
/* Reusable <2 GiB guest buffer for custom guest IDWriteFontFace::GetGlyphIndices calls (owned by MapWork / wk_undo). */
struct GuestGlyphScratch {
    static constexpr size_t kChunk = 256;
    uint8_t *buf = nullptr;
    ~GuestGlyphScratch() { if (buf) tt_heap_free(buf); }
    uint8_t *ensure()
    {
        if (!buf) buf = (uint8_t *)tt_heap_alloc(kChunk * (sizeof(UINT32) + sizeof(UINT16)), false);
        return buf;
    }
};
bool get_glyphs(const OpenFont &f, GuestGlyphScratch &scratch, const UINT32 *cps, size_t n, UINT16 *out)
{
    if (!f.face || !n) return false;
    if (f.native) {
        for (size_t off = 0; off < n;) {
            UINT32 k = (UINT32)std::min(GuestGlyphScratch::kChunk, n - off);
            if (f.face->GetGlyphIndices(cps + off, k, out + off) != S_OK) return false;
            off += k;
        }
        return true;
    }
    uint8_t *gbuf = scratch.ensure();
    if (!gbuf) return false;
    auto *gcps = (UINT32 *)gbuf;
    auto *gg = (UINT16 *)(gbuf + GuestGlyphScratch::kChunk * sizeof(UINT32));
    for (size_t off = 0; off < n;) {
        size_t k = std::min(GuestGlyphScratch::kChunk, n - off);
        memcpy(gcps, cps + off, k * sizeof(UINT32));
        memset(gg, 0, k * sizeof(UINT16));
        HRESULT hr;
        { tt::AppCall app; hr = f.face->GetGlyphIndices(gcps, (UINT32)k, gg); }
        if (hr) return false;
        memcpy(out + off, gg, k * sizeof(UINT16));
        off += k;
    }
    return true;
}
bool shows(const OpenFont &f, GuestGlyphScratch &scratch, const ClusterText &c, bool whole)
{
    if (!f.face) return false;
    size_t n = whole ? c.cps.size() : 1;
    if (!n) return false;
    UINT16 gg[GuestGlyphScratch::kChunk];
    for (size_t off = 0; off < n;) {
        size_t k = std::min(GuestGlyphScratch::kChunk, n - off);
        if (!get_glyphs(f, scratch, c.cps.data() + off, k, gg)) return false;
        if (std::find(gg, gg + k, (UINT16)0) != gg + k) return false;
        off += k;
    }
    return true;
}

/* which font a cluster goes to: the base font, family b of mapping a, or the system font a */
struct Choice {
    enum Kind { NONE, BASE, MAPPED, SYSTEM } kind = NONE;
    int a = 0, b = 0;
    bool operator==(const Choice &) const = default;
};

struct FontFallback final : tt::LiveCom<FontFallback, IDWriteFontFallback1> {
    Mappings maps;   /* never changes after construction: no lock */
    tt::ComPtr<tt::IUnknown> owner_factory;
    LONG fb_refs_ = 1;
    explicit FontFallback(Mappings m, tt::IUnknown *owner = nullptr) : maps(std::move(m))
    {
        if (owner) { owner->AddRef(); owner_factory = tt::ComPtr<tt::IUnknown>(owner); }
    }
    bool try_addref()
    {
        LONG cur = __atomic_load_n(&fb_refs_, __ATOMIC_ACQUIRE);
        while (cur > 0) {
            if (__atomic_compare_exchange_n(&fb_refs_, &cur, cur + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return true;
        }
        return false;
    }
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return (ULONG)__atomic_add_fetch(&fb_refs_, 1, __ATOMIC_ACQ_REL); }
    static TT_COLD_FN uintptr_t release_cold(uintptr_t self_ptr, uintptr_t)
    {
        auto *self = reinterpret_cast<FontFallback *>(self_ptr);
        self->unreg();
        Mappings ms = std::move(self->maps);
        delete self;
        release_mappings(ms);
        return 0;
    }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&fb_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) return (ULONG)TT_COLD_CALL(release_cold, this, 0);
        return (ULONG)r;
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
    const Mappings *maps = nullptr;
    ws base_family, locale;
    int weight = 0, style = 0, stretch = 0;
    tt::CallRefs *refs = nullptr;
    GuestGlyphScratch *scratch = nullptr;
    OpenFont base;
    std::vector<std::pair<Choice, OpenFont>> opened;   /* mapped and system fonts */

    const OpenFont &open(const Choice &c)   /* MAPPED or SYSTEM; valid until the next call */
    {
        for (auto &o : opened) if (o.first == c) return o.second;
        IDWriteFont *f = nullptr;
        if (c.kind == Choice::SYSTEM) {
            f = dwrite_system_font(c.a, weight, style);
            if (f) refs->hold(f, com_release_app);
        } else {
            f = family_font((*maps)[c.a]->coll.get(), (*maps)[c.a]->families[c.b].wstr(), weight, style, stretch, *refs);
        }
        opened.emplace_back(c, OpenFont(f, *refs));
        return opened.back().second;
    }
    /* whole: fonts with every character of the cluster, else the ones with its first */
    Choice choose(const ClusterText &c, bool whole, bool base_known = false, bool base_has_first = false)
    {
        if (!base_known) {
            if (shows(base, *scratch, c, whole)) return { Choice::BASE };
        } else if (!whole && base_has_first) {
            return { Choice::BASE };
        }
        UINT32 cp = c.cps[0];
        for (size_t m = 0; m < maps->size(); m++) {
            const Mapping &map = *(*maps)[m];
            if (map.system) {
                int i = dwrite_fallback_index((const WCHAR *)base_family.c_str(), (const WCHAR *)locale.c_str(), cp, weight, style);
                if (i < 0) continue;
                if (!whole || c.cps.size() == 1) return { Choice::SYSTEM, i };
                if (shows(open({ Choice::SYSTEM, i }), *scratch, c, true)) return { Choice::SYSTEM, i };
                continue;
            }
            if (!map.covers(cp) || (!map.locale.empty() && !locale_fits(map.locale.data(), map.locale.size(), locale)) ||
                (!map.base_family.empty() && (map.base_family.size() != base_family.size() || !ieq(map.base_family.data(), base_family.data(), base_family.size()))))
                continue;
            for (UINT32 f = 0; f < map.family_count; f++) {
                Choice now{ Choice::MAPPED, (int)m, (int)f };
                if (shows(open(now), *scratch, c, whole)) return now;
            }
        }
        return whole && c.cps.size() > 1 ? choose(c, false, base_known, base_has_first) : Choice{};
    }
};

struct BatchCluster {
    int32_t end;
    uint16_t cp_off, cp_cnt;
    UINT32 ignorable;
    bool control;
};
struct MapWork {
    GuestGlyphScratch scratch;
    Mapper m;
    tt::TryBuf tb;
    std::vector<int32_t> ends;
    ClusterText c;
    BatchCluster bc[GuestGlyphScratch::kChunk];
    UINT32 batch_cps[GuestGlyphScratch::kChunk];
    UINT16 batch_g[GuestGlyphScratch::kChunk];
    void init(const Mappings &ms, ws &&bf, int w, int st, int str, tt::CallRefs &r)
    {
        m.maps = &ms;
        m.base_family = std::move(bf);
        m.locale.clear();
        m.weight = w;
        m.style = st;
        m.stretch = str;
        m.refs = &r;
        m.scratch = &scratch;
        m.base = {};
        m.opened.clear();
        tb.clear();
        ends.clear();
        c.cps.clear();
        c.control = false;
        c.ignorable = 0;
    }
    /* Allocator-free reset safe under tt::NoStop / at_end unwind. */
    void reset_for_pool()
    {
        m.maps = nullptr;
        m.base_family.clear();
        m.locale.clear();
        m.weight = m.style = m.stretch = 0;
        m.refs = nullptr;
        m.scratch = nullptr;
        m.base = {};
        m.opened.clear();
        tb.clear();
        ends.clear();
        c.cps.clear();
        c.control = false;
        c.ignorable = 0;
    }
    /* Release oversized retained buffers outside NoStop before returning to pool. */
    void trim_oversized()
    {
        if (tb.capacity() > 16384) tb.reset();
        if (ends.capacity() > 4096) std::vector<int32_t>().swap(ends);
        if (c.cps.capacity() > 256) std::vector<UINT32>().swap(c.cps);
        if (m.opened.capacity() > 64) std::vector<std::pair<Choice, OpenFont>>().swap(m.opened);
        if (m.base_family.capacity() > 256) ws().swap(m.base_family);
        if (m.locale.capacity() > 256) ws().swap(m.locale);
    }
};

constexpr unsigned MAP_WORK_POOL_CAP = 16;
MapWork *g_map_work_pool[MAP_WORK_POOL_CAP] = {};
int32_t g_map_work_pool_n = 0;
uint32_t g_map_work_pool_hint = 0;

MapWork *map_work_pool_try_pop()
{
    if (__atomic_load_n(&g_map_work_pool_n, __ATOMIC_ACQUIRE) <= 0) return nullptr;
    unsigned start = __atomic_load_n(&g_map_work_pool_hint, __ATOMIC_RELAXED);
    for (unsigned i = 0; i < MAP_WORK_POOL_CAP; i++) {
        unsigned idx = (start + i) & (MAP_WORK_POOL_CAP - 1u);
        if (!__atomic_load_n(&g_map_work_pool[idx], __ATOMIC_RELAXED)) continue;
        tt::NoStop ns;
        if (MapWork *w = __atomic_exchange_n(&g_map_work_pool[idx], (MapWork *)nullptr, __ATOMIC_ACQ_REL)) {
            __atomic_sub_fetch(&g_map_work_pool_n, 1, __ATOMIC_RELEASE);
            __atomic_store_n(&g_map_work_pool_hint, idx, __ATOMIC_RELAXED);
            return w;
        }
    }
    return nullptr;
}

bool map_work_pool_try_push(MapWork *w)
{
    if (!w || tt_process_is_shutting_down()) return false;
    if (__atomic_load_n(&g_map_work_pool_n, __ATOMIC_RELAXED) >= (int32_t)MAP_WORK_POOL_CAP) return false;
    w->reset_for_pool();
    unsigned start = __atomic_load_n(&g_map_work_pool_hint, __ATOMIC_RELAXED);
    for (unsigned i = 0; i < MAP_WORK_POOL_CAP; i++) {
        unsigned idx = (start + i) & (MAP_WORK_POOL_CAP - 1u);
        if (__atomic_load_n(&g_map_work_pool[idx], __ATOMIC_RELAXED) != nullptr) continue;
        MapWork *exp = nullptr;
        tt::NoStop ns;
        if (__atomic_compare_exchange_n(&g_map_work_pool[idx], &exp, w, false, __ATOMIC_RELEASE, __ATOMIC_RELAXED)) {
            __atomic_add_fetch(&g_map_work_pool_n, 1, __ATOMIC_RELEASE);
            __atomic_store_n(&g_map_work_pool_hint, idx, __ATOMIC_RELAXED);
            return true;
        }
    }
    return false;
}

void map_work_release(void *p)
{
    auto *w = static_cast<MapWork *>(p);
    if (!w || tt_unwind_ending) return;
    w->trim_oversized();
    bool pushed = false;
    {
        tt::NoStop ns;
        pushed = map_work_pool_try_push(w);
    }
    if (!pushed) delete w;
}

HRESULT WINAPI FontFallback::MapCharacters(IDWriteTextAnalysisSource *src, UINT32 pos, UINT32 len, IDWriteFontCollection *base_coll, const WCHAR *base_family,
    int weight, int style, int stretch, UINT32 *mapped_len, IDWriteFont **mapped_font, FLOAT *scale)
{
    if (mapped_len && !tt_mem_writable(mapped_len, sizeof(*mapped_len))) return E_INVALIDARG;
    if (mapped_font && !tt_mem_writable(mapped_font, sizeof(*mapped_font))) return E_INVALIDARG;
    if (scale && !tt_mem_writable(scale, sizeof(*scale))) return E_INVALIDARG;
    if (mapped_len && !tt::com_poke_u32_ms(mapped_len, 0)) return E_INVALIDARG;
    if (mapped_font && !tt::com_clear(mapped_font)) return E_INVALIDARG;
    if (scale && !fb_poke_f32(scale, 1.0f)) return E_INVALIDARG;
    if (!src || !mapped_len || !mapped_font || !scale || !tt_probe_com_slots(src, { 3, 6 })) return E_INVALIDARG;
    ws base_fam;
    if (base_family) {
        size_t blen = 0, bbytes = 0;
        if (!dwrite_peek_wlen(base_family, &blen) || !tt::checked_mul(blen, sizeof(char16_t), &bbytes)) return E_INVALIDARG;
        if (blen) {
            auto btmp = tt::try_make_unique<char16_t[]>(blen);
            if (!btmp) return E_OUTOFMEMORY;
            if (!tt_peek_copy(btmp.get(), base_family, bbytes)) return E_INVALIDARG;
            base_fam.assign(btmp.get(), blen);
        }
    }
    if (!len) return S_OK;

    tt::SelfPin<FontFallback> self_pin(this);
    tt::CallRefs refs;
    tt::UnwindUndo wk_undo(nullptr, map_work_release);
    MapWork *wk = nullptr;
    {
        tt::NoStop ns;
        wk = map_work_pool_try_pop();
        if (!wk) wk = new (std::nothrow) MapWork();
        if (wk) wk_undo.held(wk);
    }
    if (!wk) return E_OUTOFMEMORY;
    struct MapWorkGuard {
        MapWork *w;
        tt::UnwindUndo &u;
        ~MapWorkGuard()
        {
            w->trim_oversized();
            bool pushed;
            {
                tt::NoStop ns;
                u.end();
                pushed = map_work_pool_try_push(w);
            }
            if (!pushed) delete w;
        }
    } wk_guard{ wk, wk_undo };
    wk->init(maps, std::move(base_fam), weight, style, stretch, refs);
    Mapper &m = wk->m;
    const WCHAR *l = nullptr; UINT32 ln = 0;
    HRESULT lhr;
    { tt::AppCall app; lhr = src->GetLocaleName(pos, &ln, &l); }
    if (!lhr && l) {
        size_t lglen = 0, lgbytes = 0;
        if (dwrite_peek_wlen(l, &lglen) && tt::checked_mul(lglen, sizeof(char16_t), &lgbytes)) {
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
        for (size_t ei = 0, ne = wk->ends.size(); ei < ne && !done;) {
            size_t b_clusters = 0, b_cps = 0;
            int32_t scan_at = at;
            while (ei + b_clusters < ne && b_clusters < GuestGlyphScratch::kChunk) {
                int32_t end = wk->ends[ei + b_clusters];
                int32_t clen = end - scan_at;
                const char16_t *ct = tdata + scan_at;
                size_t cp_start = b_cps;
                bool control = false;
                UINT32 ignorable = 0;
                bool overflow = false;
                for (int32_t k = 0; k < clen;) {
                    UChar32 ch; U16_NEXT(ct, k, clen, ch);
                    int type = u_charType(ch);
                    if (type == U_CONTROL_CHAR || type == U_LINE_SEPARATOR || type == U_PARAGRAPH_SEPARATOR) control = true;
                    else if (!u_hasBinaryProperty(ch, UCHAR_DEFAULT_IGNORABLE_CODE_POINT)) {
                        if (b_cps >= GuestGlyphScratch::kChunk) { overflow = true; break; }
                        wk->batch_cps[b_cps++] = (UINT32)ch;
                    } else if (!ignorable && !u_hasBinaryProperty(ch, UCHAR_VARIATION_SELECTOR)) {
                        ignorable = (UINT32)ch;
                    }
                }
                if (overflow) {
                    b_cps = cp_start;
                    break;
                }
                wk->bc[b_clusters++] = { end, (uint16_t)cp_start, (uint16_t)(b_cps - cp_start), ignorable, control };
                scan_at = end;
            }
            if (!b_clusters) {
                /* Single cluster with >256 non-ignorable codepoints: handle directly without artificial caps. */
                int32_t end = wk->ends[ei++];
                wk->c.reset(tdata + at, end - at);
                if (!wk->c.cps.empty()) {
                    Choice now = m.choose(wk->c, true);
                    if (first) run = now;
                    else if (!(now == run)) { done = true; break; }
                } else if (first && m.base.face) {
                    UINT16 g = 0;
                    bool has_ign = !wk->c.control && wk->c.ignorable && get_glyphs(m.base, wk->scratch, &wk->c.ignorable, 1, &g) && g;
                    if (wk->c.control || has_ign) run = { Choice::BASE };
                }
                first = false;
                at = end;
                continue;
            }
            bool base_batch_ok = b_cps > 0 && m.base.face && get_glyphs(m.base, wk->scratch, wk->batch_cps, b_cps, wk->batch_g);
            for (size_t k = 0; k < b_clusters; k++) {
                const BatchCluster &bc = wk->bc[k];
                if (bc.cp_cnt) {
                    Choice now;
                    if (base_batch_ok) {
                        const UINT16 *bg = wk->batch_g + bc.cp_off;
                        bool all_hit = true;
                        for (uint16_t j = 0; j < bc.cp_cnt; j++) {
                            if (!bg[j]) { all_hit = false; break; }
                        }
                        if (all_hit) {
                            now = { Choice::BASE };
                        } else {
                            if (!tt::try_vec_grow(wk->c.cps, bc.cp_cnt)) return E_OUTOFMEMORY;
                            wk->c.cps.assign(wk->batch_cps + bc.cp_off, wk->batch_cps + bc.cp_off + bc.cp_cnt);
                            now = m.choose(wk->c, true, true, bg[0] != 0);
                        }
                    } else {
                        if (!tt::try_vec_grow(wk->c.cps, bc.cp_cnt)) return E_OUTOFMEMORY;
                        wk->c.cps.assign(wk->batch_cps + bc.cp_off, wk->batch_cps + bc.cp_off + bc.cp_cnt);
                        now = m.choose(wk->c, true);
                    }
                    if (first) run = now;
                    else if (!(now == run)) { done = true; break; }
                } else if (first && m.base.face) {
                    UINT16 g = 0;
                    bool has_ign = !bc.control && bc.ignorable && get_glyphs(m.base, wk->scratch, &bc.ignorable, 1, &g) && g;
                    if (bc.control || has_ign) run = { Choice::BASE };
                }
                first = false;
                at = bc.end;
            }
            ei += b_clusters;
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
    if (!tt_mem_writable(mapped_len, sizeof(*mapped_len)) ||
        !tt_mem_writable(scale, sizeof(*scale)) ||
        !tt_mem_writable(mapped_font, sizeof(*mapped_font)))
        return E_INVALIDARG;
    if (chosen) {
        if (!tt_probe_com_slots(chosen, { 1 }, false)) return E_INVALIDARG;
        tt::AppCall app;
        chosen->AddRef();
    }
    if (!tt::com_poke_u32_ms(mapped_len, start) || !fb_poke_f32(scale, out_scale) ||
        !tt::com_poke_ptr_ms(reinterpret_cast<void **>(mapped_font), chosen)) {
        (void)tt::com_poke_u32_ms(mapped_len, 0);
        (void)fb_poke_f32(scale, 1.0f);
        (void)tt::com_clear(mapped_font);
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
    if (mapped_len && !tt::com_poke_u32_ms(mapped_len, 0)) return E_INVALIDARG;
    if (scale && !fb_poke_f32(scale, 1.0f)) return E_INVALIDARG;
    if (fontface && !tt::com_clear(fontface)) return E_INVALIDARG;
    size_t cb = 0;
    if (!src || !mapped_len || !scale || !fontface ||
        (num_values && (!axis_values || !tt::checked_mul((size_t)num_values, sizeof(DWRITE_FONT_AXIS_VALUE_), &cb) || !tt_mem_readable(axis_values, cb))))
        return E_INVALIDARG;
    int weight = 400, stretch = 5, style = 0;
    if (num_values) {
        tt::guest_array<DWRITE_FONT_AXIS_VALUE_, 16> av(num_values);
        if (!av.p) return E_OUTOFMEMORY;
        if (!tt_peek_copy(av.p, axis_values, cb)) return E_INVALIDARG;
        dwrite_axes_to_wss(av.p, num_values, &weight, &stretch, &style);
    }
    tt::SelfPin<FontFallback> self_pin(this);
    tt::CallRefs refs;
    UINT32 out_len = 0;
    FLOAT out_scale = 1.0f;
    IDWriteFont *font = nullptr;
    HRESULT hr = MapCharacters(src, pos, len, base_coll, family_name, weight, style, stretch, &out_len, &font, &out_scale);
    if (FAILED(hr)) return hr;
    IDWriteFontFace5 *ff5 = nullptr;
    if (font) {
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
        ff5 = static_cast<IDWriteFontFace5 *>(p);
    }
    if (!tt_mem_writable(mapped_len, sizeof(*mapped_len)) ||
        !tt_mem_writable(scale, sizeof(*scale)) ||
        !tt_mem_writable(fontface, sizeof(*fontface)) ||
        !tt::com_poke_u32_ms(mapped_len, out_len) ||
        !fb_poke_f32(scale, out_scale) ||
        !tt::com_poke_ptr_ms(reinterpret_cast<void **>(fontface), ff5)) {
        (void)tt::com_poke_u32_ms(mapped_len, 0);
        (void)fb_poke_f32(scale, 1.0f);
        (void)tt::com_clear(fontface);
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
    LONG b_refs_ = 1;
    explicit FallbackBuilder(tt::IUnknown *owner = nullptr)
    {
        if (owner) { owner->AddRef(); owner_factory = tt::ComPtr<tt::IUnknown>(owner); }
    }
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return (ULONG)__atomic_add_fetch(&b_refs_, 1, __ATOMIC_ACQ_REL); }
    static TT_COLD_FN uintptr_t release_cold(uintptr_t self_ptr, uintptr_t)
    {
        auto *self = reinterpret_cast<FallbackBuilder *>(self_ptr);
        Mappings ms = std::move(self->maps);
        delete self;
        release_mappings(ms);
        return 0;
    }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&b_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) return (ULONG)TT_COLD_CALL(release_cold, this, 0);
        return (ULONG)r;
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
            if (!tt_peek_copy(&fam, families + i, sizeof fam)) return E_INVALIDARG;
            size_t flen = 0;
            if (!fam || !dwrite_peek_wlen(fam, &flen)) return E_INVALIDARG;
            bool bad_mem = false;
            if (!m.families[i].peek_from(fam, flen, &bad_mem)) return bad_mem ? E_INVALIDARG : E_OUTOFMEMORY;
        }
        m.ranges.reset(new (std::nothrow) DWRITE_UNICODE_RANGE_[range_count]);
        if (!m.ranges) return E_OUTOFMEMORY;
        if (!tt_peek_copy(m.ranges.get(), ranges, rcb)) return E_INVALIDARG;   /* one that ends before it starts covers nothing */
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
        tt::SelfPin<FallbackBuilder> self_pin(this);
        if (coll) {
            if (!tt_probe_com_slots(coll, { 2, 4, 5 })) return E_INVALIDARG;
            tt::UnwindUndo raw_undo(raw, [](void *p) { delete (Mapping *)p; });
            { tt::CallOut app; coll->AddRef(); }
            raw_undo.end();
            m.coll = CollPtr(coll);
        }
        const Mapping *added = guard.release();
        bool full = false;
        {
            tt::SysvScopedLock l(lock);
            if (range_count > MAX_RANGES - total_ranges || !tt::try_vec_grow(maps, maps.size() + 1)) full = true;
            else {
                total_ranges += range_count;
                maps.push_back(added);
            }
        }
        if (full) {
            Mapping::release(added);
            return E_OUTOFMEMORY;
        }
        return S_OK;
    }
    HRESULT WINAPI AddMappings(IDWriteFontFallback *fallback) override
    {
        constexpr size_t MAX_RANGES = 0x110000;
        auto fb = FontFallback::live().acquire(fallback);
        if (!fb) return E_INVALIDARG;
        const Mappings &add = fb->maps;
        size_t add_ranges = 0;
        for (const Mapping *mp : add) {
            if (mp->range_count > MAX_RANGES - add_ranges) return E_OUTOFMEMORY;
            add_ranges += mp->range_count;
        }
        tt::SysvScopedLock l(lock);
        size_t want = 0;
        if (add_ranges > MAX_RANGES - total_ranges ||
            !tt::checked_add(maps.size(), add.size(), &want) ||
            !tt::try_vec_grow(maps, want))
            return E_OUTOFMEMORY;
        total_ranges += add_ranges;
        for (const Mapping *mp : add) {
            mp->addref();
            maps.push_back(mp);
        }
        return S_OK;
    }
    HRESULT WINAPI CreateFontFallback(IDWriteFontFallback **fallback) override
    {
        if (!tt::com_clear(fallback)) return E_INVALIDARG;
        Mappings copy;
        {
            tt::SysvScopedLock l(lock);
            if (!tt::try_vec_grow(copy, maps.size())) return E_OUTOFMEMORY;
            for (const Mapping *mp : maps) {
                mp->addref();
                copy.push_back(mp);
            }
        }
        auto *res = new (std::nothrow) FontFallback(std::move(copy), owner_factory.get());
        if (!res) {
            release_mappings(copy);
            return E_OUTOFMEMORY;
        }
        res->publish();
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(fallback), static_cast<IDWriteFontFallback *>(res))) {
            res->Release();
            return E_INVALIDARG;
        }
        return S_OK;
    }
    ~FallbackBuilder() { pthread_mutex_destroy(&lock); }
};
} // namespace tt_dwrite_fallback

HRESULT dwrite_system_fallback(IDWriteFontFallback **out)
{
    if (!tt::com_clear(out)) return E_INVALIDARG;
    static tt_dwrite_fallback::FontFallback *system = []() -> tt_dwrite_fallback::FontFallback * {
        auto *m = new (std::nothrow) tt_dwrite_fallback::Mapping();
        if (!m) return nullptr;
        m->system = true;
        tt_dwrite_fallback::Mappings ms;
        if (!tt::try_vec_grow(ms, ms.size() + 1)) { delete m; return nullptr; }
        ms.push_back(m);
        auto *fb = new (std::nothrow) tt_dwrite_fallback::FontFallback(std::move(ms));
        if (!fb) { tt_dwrite_fallback::release_mappings(ms); return nullptr; }
        fb->publish();
        return fb;
    }();
    if (!system) return E_OUTOFMEMORY;
    system->AddRef();
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), static_cast<IDWriteFontFallback *>(system))) {
        system->Release();
        return E_INVALIDARG;
    }
    return S_OK;
}
HRESULT dwrite_create_fallback_builder(IDWriteFontFallbackBuilder **out, tt::IUnknown *owner_factory)
{
    if (!tt::com_clear(out)) return E_INVALIDARG;
    auto *fb = new (std::nothrow) tt_dwrite_fallback::FallbackBuilder(owner_factory);
    if (!fb) return E_OUTOFMEMORY;
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), static_cast<IDWriteFontFallbackBuilder *>(fb))) {
        fb->Release();
        return E_INVALIDARG;
    }
    return S_OK;
}
