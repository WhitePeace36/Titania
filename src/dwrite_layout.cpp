/*
 * DirectWrite text formats and layouts: IDWriteTextFormat, IDWriteTextLayout (also the GDI-compatible
 * one) and the ellipsis trimming sign.
 *
 * A layout keeps its formatting as ranges over [0, ~0u) (past the end too, as Windows reports them).
 * Its analysis runs on first use after a text or formatting change: the text analyzer's script runs,
 * bidi levels and line breakpoints; fonts per character (the range's family, else a fallback face
 * the layout already uses, else fontconfig's for the character); shaped runs of at most 4k
 * characters (GetGlyphs and the natural or GDI-compatible placements); clusters. A change of the
 * box, alignment, wrapping, trimming or line spacing keeps those and redoes only the lines: greedy breaking at the
 * analyzer's opportunities (WRAP and EMERGENCY_BREAK also break inside a word that does not fit,
 * WHOLE_WORD never, CHARACTER at any cluster), whitespace hanging at line ends, mandatory breaks at
 * newlines, line heights from the fonts on the line (or the uniform/proportional spacing), bidi
 * reordering of a line's runs (UAX #9 L1 for trailing whitespace, L2), alignment (leading,
 * trailing, center, justified on whitespace) and paragraph alignment. Trimming cuts a line that
 * is wider than the box, or the last line that fits its height, at a cluster or word boundary and
 * draws the sign after it. Draw hands glyph runs, underlines, strikethroughs and inline objects to
 * the renderer in visual order; hit testing and metrics work on the same clusters.
 * Not yet: vertical reading/flow directions (laid out as horizontal), trimming delimiters,
 * IDWriteTextLayout1+.
 */
#include "dwrite.h"
#include <math.h>
#include <string>
#include <algorithm>
#include <unicode/ubrk.h>

TT_GUID(IID_IDWriteTextFormat, 0x9c906818, 0x31d7, 0x4fd3, 0xa1, 0x51, 0x7c, 0x5e, 0x22, 0x5d, 0xb5, 0x5a);
TT_GUID(IID_IDWriteTextLayout, 0x53737037, 0x6d14, 0x410b, 0x9b, 0xfe, 0x0b, 0x18, 0x2b, 0xb7, 0x09, 0x61);
TT_GUID(IID_IDWriteInlineObject, 0x8339fde3, 0x106f, 0x47ab, 0x83, 0x73, 0x1c, 0x62, 0x95, 0xeb, 0x10, 0xb3);

namespace {

typedef std::u16string ws;
ws W(const WCHAR *s) { return s ? ws((const char16_t *)s) : ws(); }
ws lower_locale(const WCHAR *s)
{
    ws r = W(s);
    for (char16_t &c : r) if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
    return r;
}
HRESULT copy_out(const ws &s, WCHAR *buf, UINT32 size)
{
    if (!buf || size < s.size() + 1) { if (buf && size) buf[0] = 0; return E_NOT_SUFFICIENT_BUFFER_; }
    memcpy(buf, s.c_str(), (s.size() + 1) * 2);
    return S_OK;
}
template <class T> tt::ComPtr<T> ref(T *p) { if (p) p->AddRef(); return tt::ComPtr<T>(p); }

bool valid_weight(int w) { return w >= 1 && w <= 999; }
bool valid_style(int s) { return s >= 0 && s <= 2; }
bool valid_stretch(int s) { return s >= 1 && s <= 9; }

/* ================================================================== format */

struct FormatData {
    tt::ComPtr<IDWriteFontCollection> coll;   /* null: the system collection */
    ws family, locale;
    int weight = 400, style = 0, stretch = 5;
    FLOAT size = 12;
    int align = 0, palign = 0, wrap = 0, reading = 0, flow = 0;
    FLOAT tab = 48;
    DWRITE_TRIMMING_ trim = { 0, 0, 0 };
    tt::ComPtr<IDWriteInlineObject> sign;
    int spacing_method = 0; FLOAT spacing = 0, baseline = 0;
};

/* a format's or layout's lock (review 139 L5): recursive, since the analysis calls the program (inline
 * objects, the trimming sign) and that may call the layout again; not a pthread mutex, so an uncontended
 * lock is one compare-and-swap and the getters cost what they did */
__thread char lock_token;   /* its address names the thread */
struct LayoutLock {
    std::atomic<uint32_t> state{0};   /* 0 free, 1 held, 2 held with waiters (futex word) */
    std::atomic<uintptr_t> owner{0};
    unsigned depth = 0;
    void lock()
    {
        uintptr_t self = (uintptr_t)&lock_token;
        if (owner.load(std::memory_order_relaxed) == self) { depth++; return; }
        uint32_t c = 0;
        if (!state.compare_exchange_strong(c, 1, std::memory_order_acquire)) {
            if (c != 2) c = state.exchange(2, std::memory_order_acquire);
            while (c) { tt_futex_wait((uint32_t *)&state, 2, NULL); c = state.exchange(2, std::memory_order_acquire); }
        }
        owner.store(self, std::memory_order_relaxed);
        depth = 1;
    }
    void unlock()
    {
        if (--depth) return;
        owner.store(0, std::memory_order_relaxed);
        if (state.exchange(0, std::memory_order_release) == 2) tt_futex_wake((uint32_t *)&state, 1);
    }
};
struct LockGuard {
    LayoutLock &l;
    explicit LockGuard(LayoutLock &x) : l(x) { l.lock(); }
    ~LockGuard() { l.unlock(); }
    LockGuard(const LockGuard &) = delete;
    LockGuard &operator=(const LockGuard &) = delete;
};

/* the IDWriteTextFormat methods, for the format and the layout */
template <class I> struct FormatImpl : I {
    FormatData fd;
    bool dirty = true;      /* the layout's analysis is out of date */
    bool relayout = true;   /* its lines are */
    LayoutLock mu;          /* guards fd, the flags and a layout's state */
    HRESULT WINAPI SetTextAlignment(int a) override { LockGuard g(mu); if (a < 0 || a > 3) return E_INVALIDARG; fd.align = a; relayout = true; return S_OK; }
    HRESULT WINAPI SetParagraphAlignment(int a) override { LockGuard g(mu); if (a < 0 || a > 2) return E_INVALIDARG; fd.palign = a; relayout = true; return S_OK; }
    HRESULT WINAPI SetWordWrapping(int w) override { LockGuard g(mu); if (w < 0 || w > 4) return E_INVALIDARG; fd.wrap = w; relayout = true; return S_OK; }
    HRESULT WINAPI SetReadingDirection(int d) override { LockGuard g(mu); if (d < 0 || d > 3) return E_INVALIDARG; fd.reading = d; dirty = true; return S_OK; }
    HRESULT WINAPI SetFlowDirection(int d) override { LockGuard g(mu); if (d < 0 || d > 3) return E_INVALIDARG; fd.flow = d; dirty = true; return S_OK; }
    HRESULT WINAPI SetIncrementalTabStop(FLOAT t) override { LockGuard g(mu); if (!(t > 0)) return E_INVALIDARG; fd.tab = t; relayout = true; return S_OK; }
    HRESULT WINAPI SetTrimming(const DWRITE_TRIMMING_ *t, IDWriteInlineObject *sign) override
    { LockGuard g(mu);
        if (!t || t->granularity < 0 || t->granularity > 2) return E_INVALIDARG;
        fd.trim = *t; fd.sign = ref(sign); relayout = true;
        return S_OK;
    }
    HRESULT WINAPI SetLineSpacing(int method, FLOAT spacing, FLOAT baseline) override
    { LockGuard g(mu);
        if (method < 0 || method > 2 || !(spacing >= 0) || isnan(baseline)) return E_INVALIDARG;
        fd.spacing_method = method; fd.spacing = spacing; fd.baseline = baseline; relayout = true;
        return S_OK;
    }
    int WINAPI GetTextAlignment() override { LockGuard g(mu); return fd.align; }
    int WINAPI GetParagraphAlignment() override { LockGuard g(mu); return fd.palign; }
    int WINAPI GetWordWrapping() override { LockGuard g(mu); return fd.wrap; }
    int WINAPI GetReadingDirection() override { LockGuard g(mu); return fd.reading; }
    int WINAPI GetFlowDirection() override { LockGuard g(mu); return fd.flow; }
    FLOAT WINAPI GetIncrementalTabStop() override { LockGuard g(mu); return fd.tab; }
    HRESULT WINAPI GetTrimming(DWRITE_TRIMMING_ *t, IDWriteInlineObject **sign) override
    { LockGuard g(mu);
        if (!t || !sign) return E_INVALIDARG;
        *t = fd.trim; *sign = fd.sign.get();
        if (*sign) (*sign)->AddRef();
        return S_OK;
    }
    HRESULT WINAPI GetLineSpacing(int *method, FLOAT *spacing, FLOAT *baseline) override
    { LockGuard g(mu);
        if (!method || !spacing || !baseline) return E_INVALIDARG;
        *method = fd.spacing_method; *spacing = fd.spacing; *baseline = fd.baseline;
        return S_OK;
    }
    HRESULT WINAPI GetFontCollection(IDWriteFontCollection **c) override
    { LockGuard g(mu);
        if (!c) return E_INVALIDARG;
        *c = fd.coll ? fd.coll.get() : dwrite_system_collection();
        (*c)->AddRef();
        return S_OK;
    }
    UINT32 WINAPI GetFontFamilyNameLength() override { LockGuard g(mu); return (UINT32)fd.family.size(); }
    HRESULT WINAPI GetFontFamilyName(WCHAR *name, UINT32 size) override { LockGuard g(mu); return copy_out(fd.family, name, size); }
    int WINAPI GetFontWeight() override { LockGuard g(mu); return fd.weight; }
    int WINAPI GetFontStyle() override { LockGuard g(mu); return fd.style; }
    int WINAPI GetFontStretch() override { LockGuard g(mu); return fd.stretch; }
    FLOAT WINAPI GetFontSize() override { LockGuard g(mu); return fd.size; }
    UINT32 WINAPI GetLocaleNameLength() override { LockGuard g(mu); return (UINT32)fd.locale.size(); }
    HRESULT WINAPI GetLocaleName(WCHAR *name, UINT32 size) override { LockGuard g(mu); return copy_out(fd.locale, name, size); }
};

struct TextFormat final : tt::Com<TextFormat, FormatImpl<IDWriteTextFormat>> {
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDWriteTextFormat }); }
};

/* the format of any IDWriteTextFormat (ours, or a layout used as a format) */
bool read_format(IDWriteTextFormat *f, FormatData &d)
{
    IDWriteFontCollection *c = NULL;
    if (f->GetFontCollection(&c) || !c) return false;
    d.coll = tt::ComPtr<IDWriteFontCollection>(c);
    std::vector<WCHAR> buf(f->GetFontFamilyNameLength() + 1);
    if (f->GetFontFamilyName(buf.data(), (UINT32)buf.size())) return false;
    d.family = W(buf.data());
    buf.assign(f->GetLocaleNameLength() + 1, 0);
    if (f->GetLocaleName(buf.data(), (UINT32)buf.size())) return false;
    d.locale = W(buf.data());
    d.weight = f->GetFontWeight(); d.style = f->GetFontStyle(); d.stretch = f->GetFontStretch(); d.size = f->GetFontSize();
    d.align = f->GetTextAlignment(); d.palign = f->GetParagraphAlignment(); d.wrap = f->GetWordWrapping();
    d.reading = f->GetReadingDirection(); d.flow = f->GetFlowDirection(); d.tab = f->GetIncrementalTabStop();
    IDWriteInlineObject *sign = NULL;
    f->GetTrimming(&d.trim, &sign);
    d.sign = tt::ComPtr<IDWriteInlineObject>(sign);
    f->GetLineSpacing(&d.spacing_method, &d.spacing, &d.baseline);
    return true;
}

/* the first font of a family in a collection matching weight/style/stretch */
IDWriteFont *find_font(IDWriteFontCollection *c, const ws &family, int weight, int style, int stretch)
{
    UINT32 i = 0; BOOL ex = FALSE;
    if (!c || c->FindFamilyName((const WCHAR *)family.c_str(), &i, &ex) || !ex) return NULL;
    IDWriteFontFamily *fam = NULL; IDWriteFont *font = NULL;
    if (c->GetFontFamily(i, &fam) || !fam) return NULL;
    fam->GetFirstMatchingFont(weight, stretch, style, &font);
    fam->Release();
    return font;
}
/* a face that shows cp in the requested family, else fontconfig's fallback for it */
IDWriteFontFace *face_for(IDWriteFontCollection *c, const ws &family, int weight, int style, int stretch, UINT32 cp, const ws &locale = ws())
{
    IDWriteFont *font = find_font(c, family, weight, style, stretch);
    BOOL has = FALSE;
    if (font && cp && (font->HasCharacter(cp, &has) || !has)) { font->Release(); font = NULL; }
    if (!font && dwrite_fallback_font((const WCHAR *)family.c_str(), (const WCHAR *)locale.c_str(), cp ? cp : 'a', weight, style, stretch, &font)) font = NULL;
    if (!font) font = find_font(c, family, weight, style, stretch);
    if (!font) return NULL;
    IDWriteFontFace *face = NULL;
    font->CreateFontFace(&face);
    font->Release();
    return face;
}

/* ================================================================== ellipsis trimming sign */

struct EllipsisSign final : tt::Com<EllipsisSign, IDWriteInlineObject> {
    tt::ComPtr<IDWriteFontFace> face; FLOAT size = 12; UINT16 glyph = 0; FLOAT advance = 0, ascent = 0, descent = 0; int reading = 0;
    ws locale;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDWriteInlineObject }); }
    HRESULT WINAPI Draw(void *ctx, IDWriteTextRenderer *r, FLOAT x, FLOAT y, BOOL sideways, BOOL rtl, tt::IUnknown *effect) override
    {
        if (!r) return E_INVALIDARG;
        if (!face) return S_OK;
        DWRITE_GLYPH_OFFSET_ off = { 0, 0 };
        DWRITE_GLYPH_RUN_ run = { face.get(), size, 1, &glyph, &advance, &off, sideways, rtl ? 1u : 0u };
        static const WCHAR ell[] = { 0x2026, 0 };
        UINT16 cluster = 0;
        DWRITE_GLYPH_RUN_DESCRIPTION_ desc = { (const WCHAR *)locale.c_str(), ell, 1, &cluster, 0 };
        return r->DrawGlyphRun(ctx, rtl ? x + advance : x, y + ascent, 0 /* NATURAL */, &run, &desc, effect);
    }
    HRESULT WINAPI GetMetrics(DWRITE_INLINE_OBJECT_METRICS_ *m) override
    {
        if (!m) return E_INVALIDARG;
        *m = { advance, ascent + descent, ascent, FALSE };
        return S_OK;
    }
    HRESULT WINAPI GetOverhangMetrics(DWRITE_OVERHANG_METRICS_ *m) override { if (!m) return E_INVALIDARG; *m = { 0, 0, 0, 0 }; return S_OK; }
    HRESULT WINAPI GetBreakConditions(int *before, int *after) override
    {
        if (!before || !after) return E_INVALIDARG;
        *before = *after = DWRITE_BREAK_NEUTRAL;
        return S_OK;
    }
};

/* ================================================================== layout */

struct Props {
    tt::ComPtr<IDWriteFontCollection> coll;
    ws family, locale;
    int weight, style, stretch;
    FLOAT size;
    BOOL underline = FALSE, strike = FALSE;
    tt::ComPtr<tt::IUnknown> effect;
    tt::ComPtr<IDWriteInlineObject> inl;
    tt::ComPtr<IDWriteTypography> typo;
    bool same_font(const Props &o) const
    {
        return coll.get() == o.coll.get() && family == o.family && locale == o.locale && weight == o.weight && style == o.style &&
               stretch == o.stretch && size == o.size && underline == o.underline && strike == o.strike && effect.get() == o.effect.get() &&
               inl.get() == o.inl.get() && typo.get() == o.typo.get();
    }
};
struct Span { UINT32 start; Props p; };   /* formatting from start to the next span */

/* a shaped run (logical) */
struct Run {
    UINT32 start, len;
    int props;                                /* index into the spans */
    tt::ComPtr<IDWriteFontFace> face;
    DWRITE_SCRIPT_ANALYSIS_ sa;
    UINT8 level;
    std::vector<UINT16> clusters, glyphs;     /* clusters: per character, relative to the run */
    std::vector<FLOAT> adv;
    std::vector<DWRITE_GLYPH_OFFSET_> off;
    std::vector<DWRITE_SHAPING_GLYPH_PROPERTIES_> gprops;
    FLOAT ascent = 0, descent = 0, gap = 0, cap_height = 0;   /* DIPs */
    FLOAT ul_pos = 0, ul_thick = 0, st_pos = 0, st_thick = 0;
    bool inline_obj = false;
    FLOAT obj_width = 0, obj_baseline = 0;
};
struct Cluster {
    UINT32 start, len, run, g0, g1;   /* g0..g1: glyphs in the run */
    FLOAT width, natural;             /* width as laid out (tabs, justification), shaped width */
    bool can_wrap, ws, newline, soft_hyphen, rtl;
    UINT8 level;
    /* placement */
    UINT32 line = 0; FLOAT x = 0; bool visible = true;
};
struct Seg { UINT32 run, c0, c1; UINT8 level; FLOAT x, width; };   /* a line's visual piece: clusters c0..c1 of one run */
struct Line {
    UINT32 c0, c1;                    /* clusters (c1 exclusive) */
    UINT32 start, len, trailing_ws, newline_len;
    FLOAT width, width_ws, height, baseline, top, x;
    bool trimmed = false, hidden = false, sign = false;
    bool adjusted = false;            /* a cluster's width is not its shaped width (tabs, justification) */
    UINT32 visible_end;               /* clusters drawn (trimming) */
    FLOAT sign_x = 0;
    std::vector<Seg> segs;
};

/* the analyzer's source and sink over the layout's text */
struct Analysis final : IDWriteTextAnalysisSource {
    const ws *text; UINT32 para_dir; const ws *locale;
    std::vector<DWRITE_SCRIPT_ANALYSIS_> script;
    std::vector<UINT8> level;
    std::vector<DWRITE_LINE_BREAKPOINT_> breaks;
    HRESULT WINAPI QueryInterface(const GUID &, void **out) override { if (!out) return E_POINTER; *out = NULL; return E_NOINTERFACE; }
    ULONG WINAPI AddRef() override { return 1; }
    ULONG WINAPI Release() override { return 1; }
    HRESULT WINAPI GetTextAtPosition(UINT32 pos, const WCHAR **t, UINT32 *n) override
    { if (pos >= text->size()) { *t = NULL; *n = 0; } else { *t = (const WCHAR *)text->data() + pos; *n = (UINT32)text->size() - pos; } return S_OK; }
    HRESULT WINAPI GetTextBeforePosition(UINT32 pos, const WCHAR **t, UINT32 *n) override
    { if (!pos || pos > text->size()) { *t = NULL; *n = 0; } else { *t = (const WCHAR *)text->data(); *n = pos; } return S_OK; }
    int WINAPI GetParagraphReadingDirection() override { return (int)para_dir; }
    HRESULT WINAPI GetLocaleName(UINT32 pos, UINT32 *n, const WCHAR **l) override { *n = (UINT32)text->size() - std::min<UINT32>(pos, (UINT32)text->size()); *l = (const WCHAR *)locale->c_str(); return S_OK; }
    HRESULT WINAPI GetNumberSubstitution(UINT32 pos, UINT32 *n, IDWriteNumberSubstitution **s) override { *n = (UINT32)text->size() - std::min<UINT32>(pos, (UINT32)text->size()); *s = NULL; return S_OK; }
};
struct AnalysisSink final : IDWriteTextAnalysisSink {
    Analysis *a;
    HRESULT WINAPI QueryInterface(const GUID &, void **out) override { if (!out) return E_POINTER; *out = NULL; return E_NOINTERFACE; }
    ULONG WINAPI AddRef() override { return 1; }
    ULONG WINAPI Release() override { return 1; }
    HRESULT WINAPI SetScriptAnalysis(UINT32 pos, UINT32 len, const DWRITE_SCRIPT_ANALYSIS_ *sa) override { for (UINT32 i = 0; i < len; i++) a->script[pos + i] = *sa; return S_OK; }
    HRESULT WINAPI SetLineBreakpoints(UINT32 pos, UINT32 len, const DWRITE_LINE_BREAKPOINT_ *bp) override { if (len && bp && pos < a->breaks.size()) memcpy(a->breaks.data() + pos, bp, std::min<size_t>(len, a->breaks.size() - pos)); return S_OK; }
    HRESULT WINAPI SetBidiLevel(UINT32 pos, UINT32 len, UINT8, UINT8 r) override { for (UINT32 i = 0; i < len; i++) a->level[pos + i] = r; return S_OK; }
    HRESULT WINAPI SetNumberSubstitution(UINT32, UINT32, IDWriteNumberSubstitution *) override { return S_OK; }
};

UINT32 cp_at(const ws &t, UINT32 i)
{
    char16_t c = t[i];
    if (c >= 0xD800 && c < 0xDC00 && i + 1 < t.size() && t[i + 1] >= 0xDC00 && t[i + 1] < 0xE000) return 0x10000 + ((c - 0xD800) << 10) + (t[i + 1] - 0xDC00);
    return c;
}
/* break conditions between two neighbours: MUST wins, then MAY_NOT, then CAN; two NEUTRALs can break */
int combine(int after, int before)
{
    if (after == DWRITE_BREAK_MUST || before == DWRITE_BREAK_MUST) return DWRITE_BREAK_MUST;
    if (after == DWRITE_BREAK_MAY_NOT || before == DWRITE_BREAK_MAY_NOT) return DWRITE_BREAK_MAY_NOT;
    return DWRITE_BREAK_CAN;
}

/* a layout's analysis: what Draw, the metrics and hit testing read. Draw holds a reference and runs
 * without the layout's lock, so the program's renderer (or another thread) may change and re-analyse
 * the layout meanwhile: the analysis is then redone in a new one (copy on write), never in the one
 * being drawn. */
struct LaidData {
    std::vector<Span> spans;           /* the formatting the runs were made from (Run::props) */
    std::vector<Run> runs;
    std::vector<Cluster> cl;
    std::vector<Line> lines;
    FLOAT top = 0, height = 0;
    UINT32 max_level = 0;
    int reading = 0, flow = 0;         /* the format's, when the lines were made */
    tt::ComPtr<IDWriteInlineObject> sign;
    DWRITE_TEXT_METRICS_ tm = {};
};
struct Laid : LaidData {
    std::atomic<int> refs{1};
    Laid() = default;
    explicit Laid(const LaidData &d) : LaidData(d) {}
};
class LaidRef {
    Laid *p_;
public:
    LaidRef() : p_(new Laid()) {}
    explicit LaidRef(Laid *p) : p_(p) {}
    LaidRef(const LaidRef &o) : p_(o.p_) { p_->refs.fetch_add(1, std::memory_order_relaxed); }
    LaidRef &operator=(const LaidRef &) = delete;
    ~LaidRef() { if (p_->refs.fetch_sub(1, std::memory_order_acq_rel) == 1) delete p_; }
    Laid *operator->() const { return p_; }
    Laid *get() const { return p_; }
    void reset(Laid *p) { Laid *o = p_; p_ = p; if (o->refs.fetch_sub(1, std::memory_order_acq_rel) == 1) delete o; }
    bool shared() const { return p_->refs.load(std::memory_order_acquire) > 1; }
};

struct TextLayout final : tt::Com<TextLayout, FormatImpl<IDWriteTextLayout>> {
    ws text;                           /* never changes */
    FLOAT maxw = 0, maxh = 0;
    int mode = 0; FLOAT ppd = 1; DWRITE_MATRIX_ xform = { 1, 0, 0, 1, 0, 0 }; bool has_xform = false;
    std::vector<Span> spans;
    LaidRef L;                         /* the analysis (under mu) */
    bool analyzing = false;

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDWriteTextFormat, &IID_IDWriteTextLayout }); }

    /* ---------------- ranges */
    UINT32 len() const { return (UINT32)text.size(); }
    size_t span_at(UINT32 pos) const
    {
        size_t i = spans.size() - 1;
        while (i > 0 && spans[i].start > pos) i--;
        return i;
    }
    void split(UINT32 pos)
    {
        if (pos == UINT32_MAX) return;
        size_t i = span_at(pos);
        if (spans[i].start == pos) return;
        Span s = spans[i]; s.start = pos;
        spans.insert(spans.begin() + (long)i + 1, s);
    }
    void merge()
    {
        for (size_t i = 1; i < spans.size();)
            if (spans[i].p.same_font(spans[i - 1].p)) spans.erase(spans.begin() + (long)i); else i++;
    }
    /* the spans cover [0, ~0u): formatting set past the end of the text is kept (the getters return it),
     * the rest of that is the format's */
    template <class F> HRESULT set_range(DWRITE_TEXT_RANGE_ r, F apply)
    {
        LockGuard g(mu);
        if (r.length > UINT32_MAX - r.startPosition) return E_INVALIDARG;
        if (!r.length) return S_OK;
        UINT32 end = r.startPosition + r.length;
        split(r.startPosition); split(end);
        for (Span &s : spans) if (s.start >= r.startPosition && s.start < end) apply(s.p);
        merge();
        if (r.startPosition < len()) dirty = true;
        return S_OK;
    }
    /* the value at pos and the range over which it is the same (to ~0u when it runs to the end, as on Windows) */
    template <class Eq> const Props &get_range(UINT32 pos, DWRITE_TEXT_RANGE_ *r, Eq eq)
    {
        size_t i = span_at(pos), a = i, b = i;
        while (a > 0 && eq(spans[a - 1].p, spans[i].p)) a--;
        while (b + 1 < spans.size() && eq(spans[b + 1].p, spans[i].p)) b++;
        if (r) *r = { spans[a].start, (b + 1 < spans.size() ? spans[b + 1].start : UINT32_MAX) - spans[a].start };
        return spans[i].p;
    }

    /* ---------------- IDWriteTextLayout: formatting */
    HRESULT WINAPI SetMaxWidth(FLOAT w) override { LockGuard g(mu); if (!(w >= 0)) return E_INVALIDARG; maxw = w; relayout = true; return S_OK; }
    HRESULT WINAPI SetMaxHeight(FLOAT h) override { LockGuard g(mu); if (!(h >= 0)) return E_INVALIDARG; maxh = h; relayout = true; return S_OK; }
    HRESULT WINAPI SetFontCollection(IDWriteFontCollection *c, DWRITE_TEXT_RANGE_ r) override { return set_range(r, [&](Props &p) { p.coll = ref(c); }); }
    HRESULT WINAPI SetFontFamilyName(const WCHAR *name, DWRITE_TEXT_RANGE_ r) override { if (!name) return E_INVALIDARG; return set_range(r, [&](Props &p) { p.family = W(name); }); }
    HRESULT WINAPI SetFontWeight(int w, DWRITE_TEXT_RANGE_ r) override { if (!valid_weight(w)) return E_INVALIDARG; return set_range(r, [&](Props &p) { p.weight = w; }); }
    HRESULT WINAPI SetFontStyle(int s, DWRITE_TEXT_RANGE_ r) override { if (!valid_style(s)) return E_INVALIDARG; return set_range(r, [&](Props &p) { p.style = s; }); }
    HRESULT WINAPI SetFontStretch(int s, DWRITE_TEXT_RANGE_ r) override { if (!valid_stretch(s)) return E_INVALIDARG; return set_range(r, [&](Props &p) { p.stretch = s; }); }
    HRESULT WINAPI SetFontSize(FLOAT s, DWRITE_TEXT_RANGE_ r) override { if (!(s > 0)) return E_INVALIDARG; return set_range(r, [&](Props &p) { p.size = s; }); }
    HRESULT WINAPI SetUnderline(BOOL u, DWRITE_TEXT_RANGE_ r) override { return set_range(r, [&](Props &p) { p.underline = u != 0; }); }
    HRESULT WINAPI SetStrikethrough(BOOL s, DWRITE_TEXT_RANGE_ r) override { return set_range(r, [&](Props &p) { p.strike = s != 0; }); }
    HRESULT WINAPI SetDrawingEffect(tt::IUnknown *e, DWRITE_TEXT_RANGE_ r) override { return set_range(r, [&](Props &p) { p.effect = ref(e); }); }
    HRESULT WINAPI SetInlineObject(IDWriteInlineObject *o, DWRITE_TEXT_RANGE_ r) override { return set_range(r, [&](Props &p) { p.inl = ref(o); }); }
    HRESULT WINAPI SetTypography(IDWriteTypography *t, DWRITE_TEXT_RANGE_ r) override { return set_range(r, [&](Props &p) { p.typo = ref(t); }); }
    HRESULT WINAPI SetLocaleName(const WCHAR *name, DWRITE_TEXT_RANGE_ r) override { if (!name) return E_INVALIDARG; return set_range(r, [&](Props &p) { p.locale = lower_locale(name); }); }
    FLOAT WINAPI GetMaxWidth() override { LockGuard g(mu); return maxw; }
    FLOAT WINAPI GetMaxHeight() override { LockGuard g(mu); return maxh; }
    HRESULT WINAPI GetFontCollection(UINT32 pos, IDWriteFontCollection **c, DWRITE_TEXT_RANGE_ *r) override
    { LockGuard g(mu);
        if (!c) return E_INVALIDARG;
        const Props &p = get_range(pos, r, [](const Props &a, const Props &b) { return a.coll.get() == b.coll.get(); });
        *c = p.coll ? p.coll.get() : dwrite_system_collection();
        (*c)->AddRef();
        return S_OK;
    }
    HRESULT WINAPI GetFontFamilyNameLength(UINT32 pos, UINT32 *n, DWRITE_TEXT_RANGE_ *r) override
    { LockGuard g(mu);
        if (!n) return E_INVALIDARG;
        *n = (UINT32)get_range(pos, r, [](const Props &a, const Props &b) { return a.family == b.family; }).family.size();
        return S_OK;
    }
    HRESULT WINAPI GetFontFamilyName(UINT32 pos, WCHAR *name, UINT32 size, DWRITE_TEXT_RANGE_ *r) override
    { LockGuard g(mu); return copy_out(get_range(pos, r, [](const Props &a, const Props &b) { return a.family == b.family; }).family, name, size); }
    HRESULT WINAPI GetFontWeight(UINT32 pos, int *w, DWRITE_TEXT_RANGE_ *r) override
    { LockGuard g(mu); if (!w) return E_INVALIDARG; *w = get_range(pos, r, [](const Props &a, const Props &b) { return a.weight == b.weight; }).weight; return S_OK; }
    HRESULT WINAPI GetFontStyle(UINT32 pos, int *s, DWRITE_TEXT_RANGE_ *r) override
    { LockGuard g(mu); if (!s) return E_INVALIDARG; *s = get_range(pos, r, [](const Props &a, const Props &b) { return a.style == b.style; }).style; return S_OK; }
    HRESULT WINAPI GetFontStretch(UINT32 pos, int *s, DWRITE_TEXT_RANGE_ *r) override
    { LockGuard g(mu); if (!s) return E_INVALIDARG; *s = get_range(pos, r, [](const Props &a, const Props &b) { return a.stretch == b.stretch; }).stretch; return S_OK; }
    HRESULT WINAPI GetFontSize(UINT32 pos, FLOAT *s, DWRITE_TEXT_RANGE_ *r) override
    { LockGuard g(mu); if (!s) return E_INVALIDARG; *s = get_range(pos, r, [](const Props &a, const Props &b) { return a.size == b.size; }).size; return S_OK; }
    HRESULT WINAPI GetUnderline(UINT32 pos, BOOL *u, DWRITE_TEXT_RANGE_ *r) override
    { LockGuard g(mu); if (!u) return E_INVALIDARG; *u = get_range(pos, r, [](const Props &a, const Props &b) { return a.underline == b.underline; }).underline; return S_OK; }
    HRESULT WINAPI GetStrikethrough(UINT32 pos, BOOL *s, DWRITE_TEXT_RANGE_ *r) override
    { LockGuard g(mu); if (!s) return E_INVALIDARG; *s = get_range(pos, r, [](const Props &a, const Props &b) { return a.strike == b.strike; }).strike; return S_OK; }
    HRESULT WINAPI GetDrawingEffect(UINT32 pos, tt::IUnknown **e, DWRITE_TEXT_RANGE_ *r) override
    { LockGuard g(mu);
        if (!e) return E_INVALIDARG;
        *e = get_range(pos, r, [](const Props &a, const Props &b) { return a.effect.get() == b.effect.get(); }).effect.get();
        if (*e) (*e)->AddRef();
        return S_OK;
    }
    HRESULT WINAPI GetInlineObject(UINT32 pos, IDWriteInlineObject **o, DWRITE_TEXT_RANGE_ *r) override
    { LockGuard g(mu);
        if (!o) return E_INVALIDARG;
        *o = get_range(pos, r, [](const Props &a, const Props &b) { return a.inl.get() == b.inl.get(); }).inl.get();
        if (*o) (*o)->AddRef();
        return S_OK;
    }
    HRESULT WINAPI GetTypography(UINT32 pos, IDWriteTypography **t, DWRITE_TEXT_RANGE_ *r) override
    { LockGuard g(mu);
        if (!t) return E_INVALIDARG;
        *t = get_range(pos, r, [](const Props &a, const Props &b) { return a.typo.get() == b.typo.get(); }).typo.get();
        if (*t) (*t)->AddRef();
        return S_OK;
    }
    HRESULT WINAPI GetLocaleNameLength(UINT32 pos, UINT32 *n, DWRITE_TEXT_RANGE_ *r) override
    { LockGuard g(mu);
        if (!n) return E_INVALIDARG;
        *n = (UINT32)get_range(pos, r, [](const Props &a, const Props &b) { return a.locale == b.locale; }).locale.size();
        return S_OK;
    }
    HRESULT WINAPI GetLocaleName(UINT32 pos, WCHAR *name, UINT32 size, DWRITE_TEXT_RANGE_ *r) override
    { LockGuard g(mu); return copy_out(get_range(pos, r, [](const Props &a, const Props &b) { return a.locale == b.locale; }).locale, name, size); }

    /* ---------------- analysis */
    bool rtl_para() const { return fd.reading == 1; }
    void font_metrics(Run &r, FLOAT size)
    {
        DWRITE_FONT_METRICS_ m; r.face->GetMetrics(&m);
        FLOAT s = size / (m.designUnitsPerEm ? m.designUnitsPerEm : 2048);
        r.ascent = m.ascent * s; r.descent = m.descent * s; r.gap = m.lineGap * s; r.cap_height = m.capHeight * s;
        r.ul_pos = -m.underlinePosition * s; r.ul_thick = m.underlineThickness * s;
        r.st_pos = -m.strikethroughPosition * s; r.st_thick = m.strikethroughThickness * s;
    }
    HRESULT shape_run(Run &r, IDWriteTextAnalyzer *an)
    {
        const Props &p = L->spans[r.props].p;
        if (p.inl) {
            DWRITE_INLINE_OBJECT_METRICS_ m = {};
            p.inl->GetMetrics(&m);
            r.inline_obj = true; r.obj_width = m.width; r.obj_baseline = m.baseline;
            r.ascent = m.baseline; r.descent = m.height - m.baseline;
            return S_OK;
        }
        font_metrics(r, p.size);
        const WCHAR *s = (const WCHAR *)text.data() + r.start;
        std::vector<DWRITE_FONT_FEATURE_> feats;
        DWRITE_TYPOGRAPHIC_FEATURES_ tf = { NULL, 0 }; const DWRITE_TYPOGRAPHIC_FEATURES_ *tfp = &tf; UINT32 tlen = r.len;
        if (p.typo) {
            for (UINT32 i = 0, n = p.typo->GetFontFeatureCount(); i < n; i++) { DWRITE_FONT_FEATURE_ f; if (!p.typo->GetFontFeature(i, &f)) feats.push_back(f); }
            tf = { feats.data(), (UINT32)feats.size() };
        }
        UINT32 nf = feats.empty() ? 0 : 1;
        UINT32 max = r.len * 3 / 2 + 16, count = 0;
        std::vector<DWRITE_SHAPING_TEXT_PROPERTIES_> tprops(r.len);
        r.clusters.resize(r.len);
        HRESULT hr;
        for (;;) {
            r.glyphs.resize(max); r.gprops.resize(max);
            hr = an->GetGlyphs(s, r.len, r.face.get(), FALSE, r.level & 1, &r.sa, (const WCHAR *)p.locale.c_str(), NULL, nf ? &tfp : NULL, nf ? &tlen : NULL, nf,
                               max, r.clusters.data(), tprops.data(), r.glyphs.data(), r.gprops.data(), &count);
            if (hr != E_NOT_SUFFICIENT_BUFFER_ || max > 0x10000) break;
            max *= 2;
        }
        if (hr) return hr;
        r.glyphs.resize(count); r.gprops.resize(count); r.adv.resize(count); r.off.resize(count);
        if (mode == 0)
            hr = an->GetGlyphPlacements(s, r.clusters.data(), tprops.data(), r.len, r.glyphs.data(), r.gprops.data(), count, r.face.get(), p.size, FALSE, r.level & 1,
                                        &r.sa, (const WCHAR *)p.locale.c_str(), nf ? &tfp : NULL, nf ? &tlen : NULL, nf, r.adv.data(), r.off.data());
        else
            hr = an->GetGdiCompatibleGlyphPlacements(s, r.clusters.data(), tprops.data(), r.len, r.glyphs.data(), r.gprops.data(), count, r.face.get(), p.size, ppd,
                                                     has_xform ? &xform : NULL, mode == 2, FALSE, r.level & 1, &r.sa, (const WCHAR *)p.locale.c_str(),
                                                     nf ? &tfp : NULL, nf ? &tlen : NULL, nf, r.adv.data(), r.off.data());
        return hr;
    }
    /* runs are shaped at most 4k characters at a time (GetGlyphs' cluster map holds 16-bit glyph indices):
     * a longer one is split at its last line break opportunity in the second half of that, else at a
     * grapheme boundary (never inside a surrogate pair) */
    void split_long_runs(const std::vector<DWRITE_LINE_BREAKPOINT_> &breaks)
    {
        const UINT32 max = 4096;
        for (size_t ri = 0; ri < L->runs.size(); ri++) {
            if (L->runs[ri].len <= max || L->spans[L->runs[ri].props].p.inl) continue;
            const Run &r = L->runs[ri];
            UINT32 cut = 0;
            for (UINT32 k = max; k > max / 2 && !cut; k--)
                if (breaks[r.start + k - 1].breakConditionAfter == DWRITE_BREAK_CAN || breaks[r.start + k - 1].breakConditionAfter == DWRITE_BREAK_MUST) cut = k;
            if (!cut) {
                if (UBreakIterator *bi = dwrite_char_breaks((const WCHAR *)text.data() + r.start, r.len)) { int32_t b = ubrk_preceding(bi, (int32_t)max + 1); if (b > 0) cut = (UINT32)b; }
            }
            if (!cut) cut = max - (text[r.start + max] >= 0xDC00 && text[r.start + max] < 0xE000 ? 1 : 0);   /* one huge grapheme */
            Run tail; tail.start = r.start + cut; tail.len = r.len - cut; tail.props = r.props; tail.face = r.face; tail.sa = r.sa; tail.level = r.level;
            L->runs[ri].len = cut;
            L->runs.insert(L->runs.begin() + (long)ri + 1, std::move(tail));
        }
    }
    void relayout_lines()
    {
        if (L.shared()) L.reset(new Laid(static_cast<const LaidData &>(*L.get())));   /* being drawn: lay out a copy */
        L->reading = fd.reading; L->flow = fd.flow; L->sign = fd.sign;
        L->lines.clear();
        for (Cluster &c : L->cl) c.width = c.natural;   /* tabs and justification change widths in place */
        break_lines();
        place_lines();
    }
    /* text and formatting changes redo everything; the box, alignment, wrapping, trimming and line
     * spacing only the lines (runs and clusters are kept) */
    /* under mu. A call from the program while the analysis runs (an inline object's or the trimming
     * sign's GetMetrics asking the layout) fails rather than read a half-made analysis; changes made
     * meanwhile mark it out of date again. */
    HRESULT analyze()
    {
        if (analyzing) return E_NOT_VALID_STATE_;
        if (!dirty && !relayout) return S_OK;
        bool all = dirty;
        dirty = relayout = false;
        analyzing = true;
        HRESULT hr = S_OK;
        if (all) hr = analyze_all();
        else relayout_lines();
        analyzing = false;
        if (hr) dirty = true;
        return hr;
    }
    HRESULT analyze_all()
    {
        if (L.shared()) L.reset(new Laid());   /* being drawn: analyse into a new one */
        L->runs.clear(); L->cl.clear(); L->lines.clear(); L->max_level = 0;
        L->spans = spans;
        UINT32 n = len();
        Analysis a; AnalysisSink sink; sink.a = &a;
        a.text = &text; a.para_dir = rtl_para() ? 1 : 0; a.locale = &fd.locale;
        a.script.assign(n, { 0, 0 }); a.level.assign(n, rtl_para() ? 1 : 0); a.breaks.assign(n, {});
        IDWriteTextAnalyzer *an = NULL;
        dwrite_create_text_analyzer((void **)&an);
        tt::ComPtr<IDWriteTextAnalyzer> an_ref(an);
        if (n) {
            an->AnalyzeScript(&a, 0, n, &sink);
            an->AnalyzeBidi(&a, 0, n, &sink);
            an->AnalyzeLineBreakpoints(&a, 0, n, &sink);
        }
        for (UINT32 l : a.level) L->max_level = std::max<UINT32>(L->max_level, l);
        /* runs: script, level, formatting and font changes */
        struct Pick { const Props *p; tt::ComPtr<IDWriteFontFace> face; };
        std::vector<Pick> prim, mru;   /* primary faces per request; fallback faces used last, most recent first */
        std::vector<UINT32> missing;   /* characters no font has */
        auto same_req = [](const Props &x, const Props &y) {
            return x.coll.get() == y.coll.get() && x.family == y.family && x.locale == y.locale && x.weight == y.weight && x.style == y.style && x.stretch == y.stretch;
        };
        for (size_t si = 0; si < L->spans.size() && L->spans[si].start < n; si++) {
            UINT32 s0 = L->spans[si].start, s1 = si + 1 < L->spans.size() ? std::min(L->spans[si + 1].start, n) : n;
            const Props &p = L->spans[si].p;
            if (p.inl) {   /* an inline object replaces its range */
                Run r; r.start = s0; r.len = s1 - s0; r.props = (int)si; r.sa = { 0, 0 }; r.level = a.level[s0];
                L->runs.push_back(std::move(r));
                continue;
            }
            IDWriteFontCollection *coll = p.coll ? p.coll.get() : dwrite_system_collection();
            tt::ComPtr<IDWriteFontFace> primary;
            for (const Pick &k : prim) if (same_req(*k.p, p)) { primary = k.face; break; }
            if (!primary) { primary = tt::ComPtr<IDWriteFontFace>(face_for(coll, p.family, p.weight, p.style, p.stretch, 0)); prim.push_back({ &p, primary }); }
            for (UINT32 i = s0; i < s1;) {
                /* the face for the character at i (marks and joiners stay with their base) */
                UINT32 cp = cp_at(text, i);
                tt::ComPtr<IDWriteFontFace> face = primary;
                UINT16 g = 0;
                if (primary) primary->GetGlyphIndices(&cp, 1, &g);
                bool control = cp < 0x20 || (cp >= 0x7F && cp < 0xA0) || cp == 0x2028 || cp == 0x2029;
                if (!g && !control && !(cp >= 0x200B && cp <= 0x200F) && !(cp >= 0xFE00 && cp <= 0xFE0F) &&
                    std::find(missing.begin(), missing.end(), cp) == missing.end()) {
                    face = tt::ComPtr<IDWriteFontFace>();
                    for (size_t k = 0; k < mru.size(); k++) {   /* a fallback face this layout already uses */
                        UINT16 g2 = 0;
                        if (!same_req(*mru[k].p, p) || mru[k].face->GetGlyphIndices(&cp, 1, &g2) || !g2) continue;
                        face = mru[k].face;
                        std::rotate(mru.begin(), mru.begin() + (long)k, mru.begin() + (long)k + 1);
                        break;
                    }
                    if (!face) {
                        tt::ComPtr<IDWriteFontFace> f(face_for(coll, p.family, p.weight, p.style, p.stretch, cp, p.locale));
                        UINT16 g2 = 0;
                        if (f && !f->GetGlyphIndices(&cp, 1, &g2) && g2) {
                            face = f;
                            mru.insert(mru.begin(), { &p, f });
                            if (mru.size() > 8) mru.pop_back();
                        } else if (missing.size() < 64) missing.push_back(cp);
                    }
                    if (!face) face = primary;
                }
                /* a range that splits a surrogate pair takes its halves apart */
                UINT32 step = cp > 0xFFFF && i + 2 <= s1 ? 2 : 1;
                Run *last = L->runs.empty() ? NULL : &L->runs.back();
                bool joins = last && last->start + last->len == i && last->props == (int)si && last->sa.script == a.script[i].script &&
                             last->sa.shapes == a.script[i].shapes && last->level == a.level[i] &&
                             (last->face.get() == face.get() || (control && last->face));
                /* combining marks and joiners keep their base's face */
                if (!joins && last && last->start + last->len == i && last->props == (int)si && last->sa.script == a.script[i].script &&
                    last->level == a.level[i] && last->sa.shapes == a.script[i].shapes && (cp == 0x200D || cp == 0x200C || (cp >= 0x300 && cp < 0x370) || (cp >= 0xFE00 && cp <= 0xFE0F)))
                    joins = true;
                if (joins) last->len += step;
                else {
                    Run r; r.start = i; r.len = step; r.props = (int)si; r.face = face; r.sa = a.script[i]; r.level = a.level[i];
                    L->runs.push_back(std::move(r));
                }
                i += step;
            }
        }
        split_long_runs(a.breaks);
        for (Run &r : L->runs) {
            if (!r.inline_obj && !L->spans[r.props].p.inl && !r.face) return E_FAIL;
            HRESULT hr = shape_run(r, an);
            if (hr) return hr;
        }
        /* clusters */
        for (UINT32 ri = 0; ri < L->runs.size(); ri++) {
            Run &r = L->runs[ri];
            if (r.inline_obj) {
                int before = 0, after = 0;
                L->spans[r.props].p.inl->GetBreakConditions(&before, &after);
                if (!L->cl.empty()) L->cl.back().can_wrap = combine(L->cl.back().can_wrap ? DWRITE_BREAK_CAN : DWRITE_BREAK_MAY_NOT, before) != DWRITE_BREAK_MAY_NOT;
                Cluster c = { r.start, r.len, ri, 0, 0, r.obj_width, r.obj_width, after != DWRITE_BREAK_MAY_NOT, false, false, false, (r.level & 1) != 0, r.level };
                L->cl.push_back(c);
                continue;
            }
            for (UINT32 i = 0; i < r.len;) {
                UINT32 g0 = r.clusters[i], j = i + 1;
                while (j < r.len && r.clusters[j] == g0) j++;
                UINT32 g1 = j < r.len ? r.clusters[j] : (UINT32)r.glyphs.size();
                Cluster c = {};
                c.start = r.start + i; c.len = j - i; c.run = ri; c.g0 = g0; c.g1 = g1;
                for (UINT32 g = g0; g < g1; g++) c.width += r.adv[g];
                c.natural = c.width;
                const DWRITE_LINE_BREAKPOINT_ &last = a.breaks[c.start + c.len - 1];
                c.can_wrap = last.breakConditionAfter == DWRITE_BREAK_CAN || last.breakConditionAfter == DWRITE_BREAK_MUST;
                c.newline = last.breakConditionAfter == DWRITE_BREAK_MUST;
                c.ws = true;
                for (UINT32 k = c.start; k < c.start + c.len; k++) if (!a.breaks[k].isWhitespace) c.ws = false;
                c.soft_hyphen = a.breaks[c.start].isSoftHyphen;
                c.rtl = r.level & 1; c.level = r.level;
                if (c.newline) c.width = c.natural = 0;
                L->cl.push_back(c);
                i = j;
            }
        }
        relayout_lines();
        return S_OK;
    }

    /* the default line height: the face of the format (for empty lines) */
    void empty_line_metrics(FLOAT *asc, FLOAT *desc, FLOAT *gap)
    {
        *asc = *desc = *gap = 0;
        const Props &p = spans[span_at(len() ? len() - 1 : 0)].p;
        IDWriteFontCollection *coll = p.coll ? p.coll.get() : dwrite_system_collection();
        IDWriteFontFace *f = face_for(coll, p.family, p.weight, p.style, p.stretch, 0);
        if (!f) return;
        Run r; r.face = tt::ComPtr<IDWriteFontFace>(f);
        font_metrics(r, p.size);
        *asc = r.ascent; *desc = r.descent; *gap = r.gap;
    }

    void break_lines()
    {
        auto &runs = L->runs;
        auto &cl = L->cl;
        auto &lines = L->lines;
        UINT32 n = (UINT32)cl.size();
        bool wrap = fd.wrap != 1 /* NO_WRAP */;
        const FLOAT eps = 1e-3f;
        UINT32 i = 0;
        while (i < n) {
            UINT32 start = i, end = n;   /* exclusive */
            FLOAT w = 0;
            int last_break = -1;
            for (UINT32 j = i; j < n; j++) {
                Cluster &c = cl[j];
                if (c.start < len() && text[c.start] == u'\t' && !runs[c.run].inline_obj) {   /* tabs: to the next stop */
                    FLOAT stop = fd.tab > 0 ? fd.tab : 1;
                    FLOAT next = (floorf(w / stop + eps) + 1) * stop;
                    c.width = next - w;
                }
                if (c.newline) { end = j + 1; break; }
                if (wrap && !c.ws && j > start && w + c.width > maxw + eps) {
                    if (fd.wrap == 4 /* CHARACTER */) end = j;
                    else if (last_break >= (int)start) end = (UINT32)last_break + 1;
                    else if (fd.wrap == 3 /* WHOLE_WORD */) {
                        UINT32 k = j;
                        while (k < n && !cl[k].can_wrap && !cl[k].newline) k++;
                        end = k < n ? k + 1 : n;
                        if (k < n && cl[k].newline) end = k + 1;
                    } else end = j;   /* WRAP, EMERGENCY_BREAK: inside the word */
                    /* whitespace after the break hangs on this line */
                    while (end < n && cl[end].ws && !cl[end].newline) end++;
                    if (end < n && cl[end].newline && cl[end - 1].ws) end++;
                    break;
                }
                w += c.width;
                if (c.can_wrap) last_break = (int)j;
            }
            Line l = {};
            l.c0 = start; l.c1 = end;
            lines.push_back(l);
            i = end;
        }
        /* a final empty line after a trailing newline, or for no text */
        if (lines.empty() || cl[lines.back().c1 - 1].newline) { Line l = {}; l.c0 = l.c1 = n; lines.push_back(l); }
    }

    void place_lines()
    {
        auto &runs = L->runs;
        auto &cl = L->cl;
        auto &lines = L->lines;
        FLOAT &top = L->top;
        FLOAT &height = L->height;
        FLOAT y = 0;
        for (UINT32 li = 0; li < lines.size(); li++) {
            Line &l = lines[li];
            /* text range, trailing whitespace and newline */
            l.start = l.c0 < cl.size() ? cl[l.c0].start : len();
            l.len = 0; l.trailing_ws = 0; l.newline_len = 0;
            for (UINT32 k = l.c0; k < l.c1; k++) l.len += cl[k].len;
            for (UINT32 k = l.c1; k > l.c0; k--) {
                const Cluster &c = cl[k - 1];
                if (c.newline) { l.newline_len += c.len; l.trailing_ws += c.len; continue; }
                if (!c.ws) break;
                l.trailing_ws += c.len;
            }
            /* widths */
            l.width = l.width_ws = 0;
            UINT32 content_end = l.c0;
            for (UINT32 k = l.c0; k < l.c1; k++) { l.width_ws += cl[k].width; if (!cl[k].ws && !cl[k].newline) content_end = k + 1; }
            for (UINT32 k = l.c0; k < content_end; k++) l.width += cl[k].width;
            /* height */
            FLOAT asc = 0, desc = 0, gap = 0;
            for (UINT32 k = l.c0; k < l.c1; k++) { const Run &r = runs[cl[k].run]; asc = std::max(asc, r.ascent); desc = std::max(desc, r.descent); gap = std::max(gap, r.gap); }
            if (l.c0 == l.c1) {
                if (!cl.empty() && l.c0 == cl.size()) { const Run &r = runs[cl.back().run]; asc = r.ascent; desc = r.descent; gap = r.gap; }
                else empty_line_metrics(&asc, &desc, &gap);
            }
            if (fd.spacing_method == 1) { l.height = fd.spacing; l.baseline = fd.baseline; }
            else if (fd.spacing_method == 2) { l.height = (asc + desc + gap) * fd.spacing; l.baseline = (asc + gap) * fd.baseline; }
            else { l.height = asc + desc + gap; l.baseline = asc + gap; }
            l.top = y;
            y += l.height;
            l.visible_end = l.c1;
        }
        height = y;
        top = fd.palign == 1 ? maxh - height : fd.palign == 2 ? (maxh - height) / 2 : 0;
        trim();
        for (UINT32 li = 0; li < lines.size(); li++) order_line(li);
        text_metrics();
    }

    /* GetMetrics' answer, made with the lines */
    void text_metrics()
    {
        auto &cl = L->cl;
        FLOAT sw = 0; bool have_sw = false;   /* the sign's width, asked only when a line is trimmed (an app callback) */
        FLOAT left = 0, width = 0, width_ws = 0; bool first = true;
        for (const Line &l : L->lines) {
            FLOAT content = l.trimmed ? 0 : l.width, lx = l.x;
            if (l.trimmed) { for (UINT32 k = l.c0; k < l.visible_end; k++) content += cl[k].width; if (l.sign) { if (!have_sw) sw = sign_width(), have_sw = true; content += sw; } }
            if (rtl_para() && !l.trimmed) lx += l.width_ws - l.width;   /* trailing whitespace is on the left */
            if (first || lx < left) left = lx;
            first = false;
            width = std::max(width, content);
            width_ws = std::max(width_ws, l.trimmed ? content : l.width_ws);
        }
        L->tm = { left, L->top, width, width_ws, L->height, maxw, maxh, L->max_level + 1, (UINT32)L->lines.size() };
    }
    /* the trimming sign's width */
    FLOAT sign_width()
    {
        tt::ComPtr<IDWriteInlineObject> s = fd.sign;   /* its GetMetrics may call SetTrimming and drop fd.sign */
        if (!s) return 0;
        DWRITE_INLINE_OBJECT_METRICS_ m = {};
        s->GetMetrics(&m);
        return m.width;
    }
    void trim_line(Line &l, bool more)
    {
        auto &cl = L->cl;
        FLOAT avail = maxw - sign_width();
        UINT32 end = l.c1;
        /* drop trailing whitespace and newlines, then clusters until the rest fits */
        FLOAT w = 0;
        for (UINT32 k = l.c0; k < end; k++) w += cl[k].width;
        while (end > l.c0 && (cl[end - 1].ws || cl[end - 1].newline)) w -= cl[--end].width;
        if (w <= maxw + 1e-3f && !more) return;
        while (end > l.c0 && w > avail + 1e-3f) w -= cl[--end].width;
        if (fd.trim.granularity == 2 /* WORD */) {
            UINT32 k = end;
            while (k > l.c0 && !cl[k - 1].can_wrap) k--;
            if (k > l.c0) end = k;
            while (end > l.c0 && cl[end - 1].ws) end--;
        }
        l.visible_end = end; l.trimmed = true; l.sign = (bool)fd.sign;
    }
    void trim()
    {
        auto &cl = L->cl;
        auto &lines = L->lines;
        FLOAT &height = L->height;
        if (!fd.trim.granularity) return;
        /* lines past the box's height: the last line that fits shows the sign */
        if (height > maxh + 1e-3f && lines.size() > 1) {
            UINT32 keep = 0;
            while (keep + 1 < lines.size() && lines[keep + 1].top + lines[keep + 1].height <= maxh + 1e-3f) keep++;
            for (UINT32 li = keep + 1; li < lines.size(); li++) { lines[li].hidden = true; lines[li].visible_end = lines[li].c0; }
            trim_line(lines[keep], lines[keep].c1 < cl.size());
        }
        for (Line &l : lines) if (!l.hidden && !l.trimmed && l.width > maxw + 1e-3f) trim_line(l, false);
    }

    /* visual order and positions of a line's clusters */
    void order_line(UINT32 li)
    {
        auto &cl = L->cl;
        auto &lines = L->lines;
        Line &l = lines[li];
        l.segs.clear();
        UINT8 para = rtl_para() ? 1 : 0;
        /* trailing whitespace takes the paragraph level (UAX #9 L1) */
        std::vector<UINT8> lv(l.c1 - l.c0);
        for (UINT32 k = l.c0; k < l.c1; k++) lv[k - l.c0] = cl[k].level;
        for (UINT32 k = l.c1; k > l.c0 && (cl[k - 1].ws || cl[k - 1].newline); k--) lv[k - 1 - l.c0] = para;
        UINT32 vend = l.visible_end;
        for (UINT32 k = l.c0; k < l.c1; k++) cl[k].visible = k < vend && !l.hidden;
        for (UINT32 k = l.c0; k < vend;) {
            UINT32 j = k + 1;
            while (j < vend && cl[j].run == cl[k].run && lv[j - l.c0] == lv[k - l.c0]) j++;
            Seg s = { cl[k].run, k, j, lv[k - l.c0], 0, 0 };
            for (UINT32 m = k; m < j; m++) s.width += cl[m].width;
            l.segs.push_back(s);
            k = j;
        }
        /* L2: reverse every sequence at or above each odd level, from the highest down */
        UINT8 hi = 0, lo_odd = 255;
        for (const Seg &s : l.segs) { hi = std::max(hi, s.level); if (s.level & 1) lo_odd = std::min(lo_odd, s.level); }
        for (int lev = hi; lev >= (int)lo_odd && lev > 0; lev--)
            for (size_t k = 0; k < l.segs.size();) {
                if (l.segs[k].level < lev) { k++; continue; }
                size_t j = k;
                while (j < l.segs.size() && l.segs[j].level >= lev) j++;
                std::reverse(l.segs.begin() + (long)k, l.segs.begin() + (long)j);
                k = j;
            }
        /* alignment */
        FLOAT sw = l.sign ? sign_width() : 0;
        FLOAT total = 0;
        for (UINT32 k = l.c0; k < vend; k++) total += cl[k].width;
        FLOAT content = l.trimmed ? total + sw : l.width;
        FLOAT trailing = l.trimmed ? 0 : l.width_ws - l.width;
        bool rtl = rtl_para();
        FLOAT x0;
        int align = fd.align;
        bool last_of_para = li + 1 == lines.size() || l.newline_len;
        if (align == 3 /* JUSTIFIED */ && !last_of_para && !l.trimmed && maxw > l.width) {
            /* spread the free space over the whitespace inside the line */
            UINT32 slots = 0, content_end = l.c0;
            for (UINT32 k = l.c0; k < l.c1; k++) if (!cl[k].ws && !cl[k].newline) content_end = k + 1;
            for (UINT32 k = l.c0; k < content_end; k++) if (cl[k].ws) slots++;
            if (slots) {
                FLOAT extra = (maxw - l.width) / slots;
                for (UINT32 k = l.c0; k < content_end; k++) if (cl[k].ws) cl[k].width += extra;
                for (Seg &s : l.segs) { s.width = 0; for (UINT32 m = s.c0; m < s.c1; m++) s.width += cl[m].width; }
                content = maxw;
            }
            align = 0;
        } else if (align == 3) align = 0;
        if (align == 0) x0 = rtl ? maxw - content - trailing : 0;
        else if (align == 1) x0 = rtl ? -trailing : maxw - content;
        else x0 = (maxw - content) / 2 - (rtl ? trailing : 0);
        if (rtl && l.sign) x0 += sw;   /* the sign is on the left */
        l.x = x0;
        FLOAT x = x0;
        for (Seg &s : l.segs) {
            s.x = x;
            if (s.level & 1) {
                FLOAT cx = x + s.width;
                for (UINT32 m = s.c0; m < s.c1; m++) { cx -= cl[m].width; cl[m].x = cx; cl[m].line = li; }
            } else {
                FLOAT cx = x;
                for (UINT32 m = s.c0; m < s.c1; m++) { cl[m].x = cx; cl[m].line = li; cx += cl[m].width; }
            }
            x += s.width;
        }
        l.sign_x = rtl ? x0 - sw : x;
        /* hidden clusters: at the sign, or at the line's end */
        for (UINT32 k = vend; k < l.c1; k++) { cl[k].line = li; cl[k].x = l.sign ? l.sign_x : x; cl[k].visible = false; }
        if (l.hidden) for (UINT32 k = l.c0; k < l.c1; k++) cl[k].x = x0;
        l.adjusted = false;
        for (UINT32 k = l.c0; k < l.c1; k++) if (cl[k].width != cl[k].natural) { l.adjusted = true; break; }
    }

    /* ---------------- drawing */
    /* draws a reference to the analysis, without the lock: the renderer may use the layout */
    HRESULT WINAPI Draw(void *ctx, IDWriteTextRenderer *r, FLOAT ox, FLOAT oy) override
    {
        if (!r) return E_INVALIDARG;
        HRESULT hr;
        Laid *held;
        {
            LockGuard g(mu);
            hr = analyze();
            if (hr) return hr;
            held = L.get();
            held->refs.fetch_add(1, std::memory_order_relaxed);
        }
        LaidRef L(held);   /* this call's: shadows the layout's */
        auto &runs = L->runs;
        auto &cl = L->cl;
        auto &lines = L->lines;
        FLOAT &top = L->top;
        auto &spans = L->spans;
        BOOL nosnap = FALSE;
        r->IsPixelSnappingDisabled(ctx, &nosnap);
        DWRITE_MATRIX_ m = { 1, 0, 0, 1, 0, 0 }; FLOAT dpp = 1;
        if (!nosnap) { r->GetCurrentTransform(ctx, &m); r->GetPixelsPerDip(ctx, &dpp); if (!(dpp > 0)) dpp = 1; }
        /* whole device pixels for baselines (diagonal or anti-diagonal transforms, matching Windows) */
        auto snap = [&](FLOAT y) -> FLOAT {
            if (nosnap || !(dpp > 0.0f)) return y;
            if ((m.m11 * m.m22 != 0.0f && (m.m12 != 0.0f || m.m21 != 0.0f)) ||
                (m.m12 * m.m21 != 0.0f && (m.m11 != 0.0f || m.m22 != 0.0f)))
                return y;
            FLOAT det = m.m11 * m.m22 - m.m12 * m.m21;
            if (fabsf(det) > 1e-10f) {
                FLOAT v1 = y * dpp;
                FLOAT p0 = floorf(m.m21 * v1 + m.dx + 0.5f);
                FLOAT p1 = floorf(m.m22 * v1 + m.dy + 0.5f);
                return ((-m.m12 * p0 + m.m11 * p1 - (m.m11 * m.dy - m.m12 * m.dx)) / det) / dpp;
            }
            return y;
        };
        auto lower_loc = [](const ws &loc) -> ws {
            ws out = loc;
            for (char16_t &c : out) if (c >= u'A' && c <= u'Z') c = (char16_t)(c + (u'a' - u'A'));
            return out;
        };
        int reading = L->reading, flow = L->flow;
        for (const Line &l : lines) {
            if (l.hidden) continue;
            FLOAT ly = oy + top + l.top, by = snap(ly + l.baseline);
            for (const Seg &s : l.segs) {
                const Run &run = runs[s.run];
                const Props &p = spans[run.props].p;
                FLOAT sx = ox + s.x;
                if (run.inline_obj) {
                    hr = r->DrawInlineObject(ctx, sx, by - run.obj_baseline, p.inl.get(), FALSE, s.level & 1, p.effect.get());
                    if (FAILED(hr)) return hr;
                    continue;
                }
                UINT32 g0 = cl[s.c0].g0, g1 = cl[s.c1 - 1].g1;
                UINT32 t0 = cl[s.c0].start, t1 = cl[s.c1 - 1].start + cl[s.c1 - 1].len;
                bool rtl = s.level & 1;
                /* justified whitespace: the extra width goes to the cluster's last glyph */
                std::vector<FLOAT> adv(run.adv.begin() + g0, run.adv.begin() + g1);
                if (l.adjusted)
                    for (UINT32 c = s.c0; c < s.c1; c++)
                        if (cl[c].width != cl[c].natural && cl[c].g1 > cl[c].g0) adv[cl[c].g1 - 1 - g0] += cl[c].width - cl[c].natural;
                std::vector<UINT16> cmap(t1 - t0);
                for (UINT32 t = t0; t < t1; t++) cmap[t - t0] = (UINT16)(run.clusters[t - run.start] - g0);
                if (g1 > g0) {
                    ws lloc = lower_loc(p.locale);
                    DWRITE_GLYPH_RUN_ gr = { run.face.get(), p.size, g1 - g0, run.glyphs.data() + g0, adv.data(), run.off.data() + g0, FALSE, s.level };
                    DWRITE_GLYPH_RUN_DESCRIPTION_ desc = { (const WCHAR *)lloc.c_str(), (const WCHAR *)text.data() + t0, t1 - t0, cmap.data(), t0 };
                    hr = r->DrawGlyphRun(ctx, rtl ? sx + s.width : sx, by, mode, &gr, &desc, p.effect.get());
                    if (FAILED(hr)) return hr;
                }
            }
            for (size_t si = 0; si < l.segs.size(); ) {
                const Seg &s = l.segs[si];
                const Run &run = runs[s.run];
                if (run.inline_obj || !spans[run.props].p.underline) { si++; continue; }
                const Props &p = spans[run.props].p;
                bool rtl = s.level & 1;
                ws lloc = lower_loc(p.locale);
                FLOAT sx0 = ox + s.x, w = s.width;
                size_t sj = si + 1;
                while (sj < l.segs.size()) {
                    const Seg &ns = l.segs[sj];
                    const Run &nr = runs[ns.run];
                    if (nr.inline_obj) break;
                    const Props &np = spans[nr.props].p;
                    if (!np.underline || ((ns.level & 1) != rtl) || np.effect.get() != p.effect.get() || lower_loc(np.locale) != lloc) break;
                    w += ns.width;
                    sj++;
                }
                DWRITE_UNDERLINE_ u = { w, run.ul_thick, run.ul_pos, run.cap_height, rtl ? 1 : 0, flow, (const WCHAR *)lloc.c_str(), mode };
                hr = r->DrawUnderline(ctx, rtl ? sx0 + w : sx0, by, &u, p.effect.get());
                if (FAILED(hr)) return hr;
                si = sj;
            }
            for (size_t si = 0; si < l.segs.size(); ) {
                const Seg &s = l.segs[si];
                const Run &run = runs[s.run];
                if (run.inline_obj || !spans[run.props].p.strike) { si++; continue; }
                const Props &p = spans[run.props].p;
                bool rtl = s.level & 1;
                ws lloc = lower_loc(p.locale);
                FLOAT sx0 = ox + s.x, w = s.width;
                size_t sj = si + 1;
                while (sj < l.segs.size()) {
                    const Seg &ns = l.segs[sj];
                    const Run &nr = runs[ns.run];
                    if (nr.inline_obj) break;
                    const Props &np = spans[nr.props].p;
                    if (!np.strike || ((ns.level & 1) != rtl) || np.effect.get() != p.effect.get() || lower_loc(np.locale) != lloc) break;
                    w += ns.width;
                    sj++;
                }
                DWRITE_STRIKETHROUGH_ st = { w, run.st_thick, run.st_pos, rtl ? 1 : 0, flow, (const WCHAR *)lloc.c_str(), mode };
                hr = r->DrawStrikethrough(ctx, rtl ? sx0 + w : sx0, by, &st, p.effect.get());
                if (FAILED(hr)) return hr;
                si = sj;
            }
            if (l.sign && L->sign) {
                DWRITE_INLINE_OBJECT_METRICS_ sm = {};
                L->sign->GetMetrics(&sm);
                hr = r->DrawInlineObject(ctx, ox + l.sign_x, by - sm.baseline, L->sign.get(), FALSE, reading == 1, NULL);
                if (FAILED(hr)) return hr;
            }
        }
        return S_OK;
    }

    /* ---------------- metrics */
    HRESULT WINAPI GetLineMetrics(DWRITE_LINE_METRICS_ *m, UINT32 max, UINT32 *count) override
    { LockGuard g(mu);
        if (!count) return E_INVALIDARG;
        HRESULT hr = analyze();
        if (hr) return hr;
        auto &lines = L->lines;
        *count = (UINT32)lines.size();
        if (max < lines.size() || !m) return E_NOT_SUFFICIENT_BUFFER_;
        for (size_t i = 0; i < lines.size(); i++) {
            const Line &l = lines[i];
            m[i] = { l.len, l.trailing_ws, l.newline_len, l.height, l.baseline, l.trimmed };
        }
        return S_OK;
    }
    HRESULT WINAPI GetMetrics(DWRITE_TEXT_METRICS_ *m) override
    { LockGuard g(mu);
        if (!m) return E_INVALIDARG;
        HRESULT hr = analyze();
        if (hr) return hr;
        *m = L->tm;
        return S_OK;
    }
    HRESULT WINAPI GetOverhangMetrics(DWRITE_OVERHANG_METRICS_ *m) override
    { LockGuard g(mu);
        if (!m) return E_INVALIDARG;
        DWRITE_TEXT_METRICS_ tm;
        HRESULT hr = GetMetrics(&tm);
        if (hr) return hr;
        /* the lines' boxes against the layout box (no ink bounds) */
        *m = { -tm.left, -tm.top, tm.left + tm.width - maxw, tm.top + tm.height - maxh };
        return S_OK;
    }
    HRESULT WINAPI GetClusterMetrics(DWRITE_CLUSTER_METRICS_ *m, UINT32 max, UINT32 *count) override
    { LockGuard g(mu);
        if (!count) return E_INVALIDARG;
        HRESULT hr = analyze();
        if (hr) return hr;
        auto &cl = L->cl;
        *count = (UINT32)cl.size();
        if (max < cl.size() || (!m && !cl.empty())) return E_NOT_SUFFICIENT_BUFFER_;
        for (size_t i = 0; i < cl.size(); i++) {
            const Cluster &c = cl[i];
            m[i] = {};
            m[i].width = c.width; m[i].length = (UINT16)c.len;
            m[i].canWrapLineAfter = c.can_wrap; m[i].isWhitespace = c.ws; m[i].isNewline = c.newline; m[i].isSoftHyphen = c.soft_hyphen; m[i].isRightToLeft = c.rtl;
        }
        return S_OK;
    }
    HRESULT WINAPI DetermineMinWidth(FLOAT *w) override
    { LockGuard g(mu);
        if (!w) return E_INVALIDARG;
        HRESULT hr = analyze();
        if (hr) return hr;
        auto &cl = L->cl;
        /* the widest word: clusters between wrap opportunities, trailing whitespace excluded */
        FLOAT best = 0, cur = 0, ws_run = 0;
        for (const Cluster &c : cl) {
            if (c.ws || c.newline) ws_run += c.natural;
            else { cur += ws_run + c.natural; ws_run = 0; }
            best = std::max(best, cur);
            if (c.can_wrap || c.newline) { cur = 0; ws_run = 0; }
        }
        *w = best;
        return S_OK;
    }

    /* ---------------- hit testing */
    void cluster_metrics(UINT32 k, DWRITE_HIT_TEST_METRICS_ *m)
    {
        auto &runs = L->runs;
        auto &cl = L->cl;
        auto &lines = L->lines;
        FLOAT &top = L->top;
        const Cluster &c = cl[k];
        const Line &l = lines[c.line];
        *m = { c.start, c.len, c.x, top + l.top, c.visible ? c.width : 0, l.height, c.level, !runs[c.run].inline_obj, !c.visible };
    }
    UINT32 cluster_of(UINT32 pos) const
    {
        UINT32 lo = 0, hi = (UINT32)L->cl.size();
        while (hi - lo > 1) { UINT32 mid = (lo + hi) / 2; if (L->cl[mid].start <= pos) lo = mid; else hi = mid; }
        return lo;
    }
    HRESULT WINAPI HitTestTextPosition(UINT32 pos, BOOL trailing, FLOAT *x, FLOAT *y, DWRITE_HIT_TEST_METRICS_ *m) override
    { LockGuard g(mu);
        if (!x || !y || !m) return E_INVALIDARG;
        HRESULT hr = analyze();
        if (hr) return hr;
        auto &cl = L->cl;
        auto &lines = L->lines;
        FLOAT &top = L->top;
        if (cl.empty() || pos >= len()) {
            /* past the text: the end of the last line */
            const Line &l = lines.back();
            FLOAT ex = l.x;   /* an empty last line: where its text would start */
            if (l.c0 < l.c1) { const Cluster &c = cl[l.c1 - 1]; ex = c.rtl ? c.x : c.x + (c.visible ? c.width : 0); }
            *x = ex; *y = top + l.top;
            *m = { len(), 0, ex, top + l.top, 0, l.height, rtl_para() ? 1u : 0u, TRUE, FALSE };
            return S_OK;
        }
        UINT32 k = cluster_of(pos);
        cluster_metrics(k, m);
        const Cluster &c = cl[k];
        bool right = (trailing != 0) != c.rtl;
        *x = right ? c.x + m->width : c.x;
        *y = m->top;
        return S_OK;
    }
    HRESULT WINAPI HitTestPoint(FLOAT x, FLOAT y, BOOL *trailing, BOOL *inside, DWRITE_HIT_TEST_METRICS_ *m) override
    { LockGuard g(mu);
        if (!trailing || !inside || !m) return E_INVALIDARG;
        HRESULT hr = analyze();
        if (hr) return hr;
        auto &cl = L->cl;
        auto &lines = L->lines;
        FLOAT &top = L->top;
        bool in = true;
        /* the line */
        UINT32 li = 0;
        FLOAT ly = y - top;
        if (ly < 0) in = false;
        while (li + 1 < lines.size() && (lines[li + 1].hidden ? false : ly >= lines[li + 1].top)) li++;
        if (ly >= lines[li].top + lines[li].height) in = false;
        const Line &l = lines[li];
        /* the line's clusters in visual order */
        std::vector<UINT32> vis;
        for (const Seg &s : l.segs) {
            if (s.level & 1) for (UINT32 k = s.c1; k > s.c0; k--) vis.push_back(k - 1);
            else for (UINT32 k = s.c0; k < s.c1; k++) vis.push_back(k);
        }
        if (vis.empty()) {
            if (l.c0 < l.c1) vis.push_back(l.c0);
            else {   /* an empty line */
                *trailing = FALSE; *inside = FALSE;
                *m = { l.start, 0, l.x, top + l.top, 0, l.height, rtl_para() ? 1u : 0u, FALSE, FALSE };
                return S_OK;
            }
        }
        UINT32 k = vis[0];
        bool trail = false;
        const Cluster &first = cl[vis[0]], &last = cl[vis.back()];
        if (x < first.x) { k = vis[0]; trail = first.rtl; in = false; }
        else if (x >= last.x + last.width) { k = vis.back(); trail = !last.rtl; in = false; }
        else {
            for (UINT32 v : vis) if (x >= cl[v].x && x < cl[v].x + cl[v].width) { k = v; break; }
            trail = (x >= cl[k].x + cl[k].width / 2) != cl[k].rtl;
        }
        cluster_metrics(k, m);
        *trailing = trail; *inside = in;
        return S_OK;
    }
    HRESULT WINAPI HitTestTextRange(UINT32 pos, UINT32 n, FLOAT ox, FLOAT oy, DWRITE_HIT_TEST_METRICS_ *m, UINT32 max, UINT32 *count) override
    { LockGuard g(mu);
        if (!count) return E_INVALIDARG;
        *count = 0;
        HRESULT hr = analyze();
        if (hr) return hr;
        auto &runs = L->runs;
        auto &cl = L->cl;
        auto &lines = L->lines;
        FLOAT &top = L->top;
        std::vector<DWRITE_HIT_TEST_METRICS_> out;
        if (!n || cl.empty() || pos >= len()) {
            FLOAT x, y; DWRITE_HIT_TEST_METRICS_ h;
            HitTestTextPosition(pos, FALSE, &x, &y, &h);
            h.width = 0; h.left = x;
            out.push_back(h);
        } else {
            UINT32 end = n > len() - pos ? len() : pos + n;
            for (const Line &l : lines) {
                if (l.hidden) continue;
                /* visible clusters of the range in visual order, merged when adjacent */
                bool open = false; DWRITE_HIT_TEST_METRICS_ cur = {};
                auto flush = [&]() { if (open) out.push_back(cur); open = false; };
                for (const Seg &s : l.segs) {
                    bool rtl = s.level & 1;
                    for (UINT32 i = 0; i < s.c1 - s.c0; i++) {
                        UINT32 k = rtl ? s.c1 - 1 - i : s.c0 + i;
                        const Cluster &c = cl[k];
                        if (c.start + c.len <= pos || c.start >= end) { flush(); continue; }
                        if (open && cur.bidiLevel == c.level && fabsf(cur.left + cur.width - c.x) < 1e-3f) {
                            cur.width += c.width; cur.length += c.len; cur.textPosition = std::min(cur.textPosition, c.start);
                        } else {
                            flush();
                            cur = { c.start, c.len, c.x, top + l.top, c.width, l.height, c.level, !runs[c.run].inline_obj, FALSE };
                            open = true;
                        }
                    }
                }
                flush();
            }
        }
        for (auto &h : out) { h.left += ox; h.top += oy; }
        *count = (UINT32)out.size();
        if (max < out.size() || !m) return E_NOT_SUFFICIENT_BUFFER_;
        std::copy(out.begin(), out.end(), m);
        return S_OK;
    }
};

} // namespace

HRESULT dwrite_create_text_format(const WCHAR *family, IDWriteFontCollection *c, int weight, int style, int stretch, FLOAT size, const WCHAR *locale, void **out)
{
    if (!out) return E_INVALIDARG;
    *out = NULL;
    if (!family || !locale || !(size > 0) || !valid_weight(weight) || !valid_style(style) || !valid_stretch(stretch)) return E_INVALIDARG;
    auto *f = new TextFormat();
    f->fd.coll = ref(c); f->fd.family = W(family); f->fd.locale = lower_locale(locale);
    f->fd.weight = weight; f->fd.style = style; f->fd.stretch = stretch; f->fd.size = size; f->fd.tab = size * 4;
    *out = static_cast<IDWriteTextFormat *>(f);
    return S_OK;
}

HRESULT dwrite_create_text_layout(const WCHAR *s, UINT32 len, void *format, FLOAT w, FLOAT h, int mode, FLOAT ppd, const DWRITE_MATRIX_ *t, void **out)
{
    if (!out) return E_INVALIDARG;
    *out = NULL;
    if (!format || !s || !(w >= 0) || !(h >= 0)) return E_INVALIDARG;
    auto *l = new TextLayout();
    if (!read_format((IDWriteTextFormat *)format, l->fd)) { l->Release(); return E_INVALIDARG; }
    if (len && !dwrite_copy_text(l->text, s, len)) { l->Release(); return E_OUTOFMEMORY; }
    l->maxw = w; l->maxh = h; l->mode = mode; l->ppd = ppd > 0 ? ppd : 1;
    if (t) { l->xform = *t; l->has_xform = true; }
    Props p;
    p.coll = l->fd.coll; p.family = l->fd.family; p.locale = l->fd.locale;
    p.weight = l->fd.weight; p.style = l->fd.style; p.stretch = l->fd.stretch; p.size = l->fd.size;
    l->spans.push_back({ 0, p });
    *out = static_cast<IDWriteTextLayout *>(l);
    return S_OK;
}

HRESULT dwrite_create_ellipsis_sign(void *format, void **out)
{
    if (!out) return E_INVALIDARG;
    *out = NULL;
    if (!format) return E_INVALIDARG;
    FormatData d;
    if (!read_format((IDWriteTextFormat *)format, d)) return E_INVALIDARG;
    auto *e = new (std::nothrow) EllipsisSign();
    if (!e) return E_OUTOFMEMORY;
    e->size = d.size; e->reading = d.reading; e->locale = d.locale;
    e->face = tt::ComPtr<IDWriteFontFace>(face_for(d.coll.get(), d.family, d.weight, d.style, d.stretch, 0x2026, d.locale));
    if (e->face) {
        UINT32 cp = 0x2026;
        e->face->GetGlyphIndices(&cp, 1, &e->glyph);
        DWRITE_FONT_METRICS_ fm; e->face->GetMetrics(&fm);
        DWRITE_GLYPH_METRICS_ gm = {};
        e->face->GetDesignGlyphMetrics(&e->glyph, 1, &gm, FALSE);
        FLOAT sc = d.size / (fm.designUnitsPerEm ? fm.designUnitsPerEm : 2048);
        e->advance = gm.advanceWidth * sc; e->ascent = fm.ascent * sc; e->descent = fm.descent * sc;
    }
    *out = static_cast<IDWriteInlineObject *>(e);
    return S_OK;
}
