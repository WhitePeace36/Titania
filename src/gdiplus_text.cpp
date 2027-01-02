/*
 * GDI+ fonts and text beyond src/gdiplus_draw.cpp: font collections (the installed fonts, private collections from files
 * and memory), family metrics, LOGFONTA, string format tab stops / digit substitution / measurable character ranges,
 * GdipMeasureCharacterRanges, GdipMeasureDriverString and text as path outlines (GdipAddPathString).
 *
 * Fonts come from GDI (src/gdi_text.cpp): private fonts are added with FR_PRIVATE / AddFontMemResourceEx, so GDI text
 * drawing finds them by family name. Layout here breaks lines the way the drawing does (words at spaces, a word wider
 * than the line at characters, '\n' always) and pads each side by 1/6 em unless the format is typographic.
 */
#include "gdiplus_draw.h"
#include "util/sysv_lock.h"
#include "util/endian.h"
#include "util/guest_array.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/rwlock.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include <limits.h>
#include <algorithm>
#include <map>
#include <memory>
#include <string>
#include <unordered_map>
#include <new>
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif

void tt_gdi_family_names(std::vector<std::u16string> &out);   /* gdi_text.cpp */
using namespace gp;

namespace {
struct RECT_ { LONG left, top, right, bottom; };
struct LOGFONTW_ { LONG lfHeight, lfWidth, lfEscapement, lfOrientation, lfWeight; BYTE lfItalic, lfUnderline, lfStrikeOut,
                   lfCharSet, lfOutPrecision, lfClipPrecision, lfQuality, lfPitchAndFamily; WCHAR lfFaceName[32]; };
struct LOGFONTA_ { LONG lfHeight, lfWidth, lfEscapement, lfOrientation, lfWeight; BYTE lfItalic, lfUnderline, lfStrikeOut,
                   lfCharSet, lfOutPrecision, lfClipPrecision, lfQuality, lfPitchAndFamily; char lfFaceName[32]; };
struct TEXTMETRICW_ { LONG tmHeight, tmAscent, tmDescent, tmInternalLeading, tmExternalLeading, tmAveCharWidth, tmMaxCharWidth,
                      tmWeight, tmOverhang, tmDigitizedAspectX, tmDigitizedAspectY; WCHAR tmFirstChar, tmLastChar, tmDefaultChar,
                      tmBreakChar; BYTE tmItalic, tmUnderlined, tmStruckOut, tmPitchAndFamily, tmCharSet; };
struct SIZE_ { LONG cx, cy; };
struct GLYPHMETRICS_ { UINT gmBlackBoxX, gmBlackBoxY; GpPoint gmptGlyphOrigin; short gmCellIncX, gmCellIncY; };
struct MAT2_ { DWORD eM11, eM12, eM21, eM22; };

struct Gdi {
    HDC (WINAPI *CreateCompatibleDC)(HDC);
    BOOL (WINAPI *DeleteDC)(HDC);
    HANDLE (WINAPI *CreateFontIndirectW)(const LOGFONTW_ *);
    HANDLE (WINAPI *SelectObject)(HDC, HANDLE);
    BOOL (WINAPI *DeleteObject)(HANDLE);
    BOOL (WINAPI *GetTextMetricsW)(HDC, TEXTMETRICW_ *);
    UINT (WINAPI *GetOutlineTextMetricsW)(HDC, UINT, void *);
    BOOL (WINAPI *GetTextExtentExPointW)(HDC, const WCHAR *, int, int, int *, int *, SIZE_ *);
    BOOL (WINAPI *GetTextExtentExPointI)(HDC, const WORD *, int, int, int *, int *, SIZE_ *);
    DWORD (WINAPI *GetGlyphOutlineW)(HDC, UINT, UINT, GLYPHMETRICS_ *, DWORD, void *, const MAT2_ *);
    int (WINAPI *AddFontResourceExW)(const WCHAR *, DWORD, void *);
    BOOL (WINAPI *RemoveFontResourceExW)(const WCHAR *, DWORD, void *);
    HANDLE (WINAPI *AddFontMemResourceEx)(void *, DWORD, void *, DWORD *);
    BOOL (WINAPI *RemoveFontMemResourceEx)(HANDLE);
    int (WINAPI *GetDeviceCaps)(HDC, int);
    int (WINAPI *WideCharToMultiByte)(UINT, DWORD, const WCHAR *, int, char *, int, const char *, BOOL *);
    HANDLE (WINAPI *CreateFileW)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
    BOOL (WINAPI *ReadFile)(HANDLE, void *, DWORD, DWORD *, void *);
    BOOL (WINAPI *GetFileSizeEx)(HANDLE, int64_t *);
    BOOL (WINAPI *CloseHandle)(HANDLE);
};
/* the GDI/kernel32 entry points, resolved once (gp_api: the builtin export tables) */
Gdi load_gdi()
{
    Gdi G;
#define L(dll, n) G.n = (decltype(G.n))gp_api(dll, #n)
    L("gdi32", CreateCompatibleDC); L("gdi32", DeleteDC); L("gdi32", CreateFontIndirectW); L("gdi32", SelectObject);
    L("gdi32", DeleteObject); L("gdi32", GetTextMetricsW); L("gdi32", GetOutlineTextMetricsW); L("gdi32", GetTextExtentExPointW);
    L("gdi32", GetTextExtentExPointI); L("gdi32", GetGlyphOutlineW); L("gdi32", AddFontResourceExW);
    L("gdi32", RemoveFontResourceExW); L("gdi32", AddFontMemResourceEx); L("gdi32", RemoveFontMemResourceEx);
    L("gdi32", GetDeviceCaps); L("kernel32", WideCharToMultiByte); L("kernel32", CreateFileW); L("kernel32", ReadFile);
    L("kernel32", GetFileSizeEx); L("kernel32", CloseHandle);
#undef L
    return G;
}
static const Gdi *g_gdi_table = nullptr;
static WINAPI __attribute__((noinline, cold)) const Gdi *gdi_init()
{
    static const Gdi G = load_gdi();   /* two racing first calls compute the same table */
    __atomic_store_n(&g_gdi_table, &G, __ATOMIC_RELEASE);
    return &G;
}
static inline const Gdi &gdi()
{
    const Gdi *p = __atomic_load_n(&g_gdi_table, __ATOMIC_ACQUIRE);
    return __builtin_expect(p != nullptr, 1) ? *p : *gdi_init();
}
std::u16string lower(const WCHAR *s, size_t n = (size_t)-1)
{
    std::u16string r;
    for (size_t i = 0; i < n && s[i]; i++) r += (char16_t)(s[i] >= 'A' && s[i] <= 'Z' ? s[i] + 32 : s[i]);
    return r;
}
template <class T, size_t N>
struct GuestStage {
    T sbuf[N];
    T *heap = nullptr;
    T *p = nullptr;
    bool alloc(size_t n) {
        if (n <= N) { p = sbuf; return true; }
        size_t bytes = 0;
        if (!tt::checked_mul(n, sizeof(T), &bytes)) return false;
        heap = static_cast<T *>(tt_heap_alloc(bytes, false));
        p = heap;
        return heap != nullptr;
    }
    ~GuestStage() { if (heap) tt_heap_free(heap); }
    GuestStage() = default;
    GuestStage(const GuestStage &) = delete;
    GuestStage &operator=(const GuestStage &) = delete;
};
}
extern "C" unsigned tt_gdi_font_generation(void);
extern __thread bool tt_unwind_ending;
namespace gp {
struct ScratchFontKey {
    LONG height;
    BYTE style;
    BYTE quality;
    WCHAR face[32];
    bool operator==(const ScratchFontKey &o) const {
        return height == o.height && style == o.style && quality == o.quality &&
               memcmp(face, o.face, sizeof face) == 0;
    }
};
struct ScratchFontDC {
    static constexpr int MRU = 8;
    HDC dc = nullptr;
    HANDLE default_font = nullptr;
    HANDLE cur_font = nullptr;
    unsigned font_gen = 0;
    int mru_n = 0;
    ScratchFontKey keys[MRU] = {};
    HANDLE fonts[MRU] = {};
    ScratchFontDC *next = nullptr;
};
static pthread_mutex_t g_scratch_dc_mu = PTHREAD_MUTEX_INITIALIZER;
static ScratchFontDC *g_scratch_dc_free = nullptr;
static int g_scratch_dc_cnt = 0;
static ScratchFontDC *g_scratch_dc_retired = nullptr;

static void destroy_scratch_dc(ScratchFontDC *s)
{
    if (!s) return;
    const Gdi &g = gdi();
    if (s->dc && s->default_font) g.SelectObject(s->dc, s->default_font);
    for (int i = 0; i < s->mru_n; i++) if (s->fonts[i]) g.DeleteObject(s->fonts[i]);
    if (s->dc) g.DeleteDC(s->dc);
    delete s;
}
static WINAPI __attribute__((noinline, cold)) void drain_retired_scratch_dcs_slow(void);
static inline void drain_retired_scratch_dcs(void)
{
    if (__builtin_expect(__atomic_load_n(&g_scratch_dc_retired, __ATOMIC_ACQUIRE) != nullptr, 0))
        drain_retired_scratch_dcs_slow();
}
static void gp_font_dc_retire_list(ScratchFontDC *list)
{
    if (!list) return;
    ScratchFontDC *tail = list;
    while (tail->next) tail = tail->next;
    ScratchFontDC *head = __atomic_load_n(&g_scratch_dc_retired, __ATOMIC_RELAXED);
    do { tail->next = head; }
    while (!__atomic_compare_exchange_n(&g_scratch_dc_retired, &head, list, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
}
static WINAPI __attribute__((noinline, cold)) void drain_retired_scratch_dcs_slow(void)
{
    if (__builtin_expect(!__atomic_load_n(&g_scratch_dc_retired, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0))
        return;
    tt::UnwindUndo repush(nullptr, [](void *p) { gp_font_dc_retire_list(static_cast<ScratchFontDC *>(p)); }, /*at_end=*/true);
    ScratchFontDC *list = nullptr;
    {
        tt::NoStop ns;
        list = __atomic_exchange_n(&g_scratch_dc_retired, (ScratchFontDC *)nullptr, __ATOMIC_ACQ_REL);
        repush.held(list);
    }
    while (list) {
        ScratchFontDC *s = list;
        {
            tt::NoStop ns;
            list = s->next;
            repush.held(list);
            s->next = nullptr;
        }
        destroy_scratch_dc(s);
    }
    repush.end();
}
void gp_font_dc_retire(void *tok)
{
    auto *s = static_cast<ScratchFontDC *>(tok);
    if (!s) return;
    ScratchFontDC *head = __atomic_load_n(&g_scratch_dc_retired, __ATOMIC_RELAXED);
    do { s->next = head; }
    while (!__atomic_compare_exchange_n(&g_scratch_dc_retired, &head, s, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
}

static bool scratch_dc_select(ScratchFontDC *s, const WCHAR *face, REAL em, INT style, BYTE quality)
{
    const Gdi &g = gdi();
    unsigned gen = tt_gdi_font_generation();
    if (__builtin_expect(s->font_gen != gen, 0)) {
        if (s->default_font && s->cur_font != s->default_font) g.SelectObject(s->dc, s->default_font);
        for (int i = 0; i < s->mru_n; i++) if (s->fonts[i]) g.DeleteObject(s->fonts[i]);
        s->mru_n = 0;
        s->cur_font = s->default_font;
        s->font_gen = gen;
    }
    ScratchFontKey k{};
    REAL clamped = !(em > 1.f) ? 1.f : em > 1e8f ? 1e8f : em;
    k.height = -(LONG)lrintf(clamped);
    k.style = (BYTE)(style & 15);
    k.quality = quality;
    for (int i = 0; i < 31 && face[i]; i++) k.face[i] = face[i];
    for (int i = 0; i < s->mru_n; i++) {
        if (s->keys[i] == k) {
            HANDLE hf = s->fonts[i];
            if (i > 0) {
                for (int j = i; j > 0; j--) { s->keys[j] = s->keys[j - 1]; s->fonts[j] = s->fonts[j - 1]; }
                s->keys[0] = k;
                s->fonts[0] = hf;
            }
            if (s->cur_font != hf) {
                g.SelectObject(s->dc, hf);
                s->cur_font = hf;
            }
            return true;
        }
    }
    LOGFONTW_ lf = {};
    lf.lfHeight = k.height;
    lf.lfWeight = (k.style & 1) ? 700 : 400;
    lf.lfItalic = (k.style & 2) != 0;
    lf.lfUnderline = (k.style & 4) != 0;
    lf.lfStrikeOut = (k.style & 8) != 0;
    lf.lfCharSet = 1 /* DEFAULT_CHARSET */;
    lf.lfQuality = quality;
    memcpy(lf.lfFaceName, k.face, sizeof lf.lfFaceName);
    HANDLE hf = g.CreateFontIndirectW(&lf);
    if (!hf) return false;
    HANDLE prev = g.SelectObject(s->dc, hf);
    if (!s->default_font) s->default_font = prev;
    s->cur_font = hf;
    if (s->mru_n == ScratchFontDC::MRU) {
        g.DeleteObject(s->fonts[ScratchFontDC::MRU - 1]);
        s->mru_n--;
    }
    for (int j = s->mru_n; j > 0; j--) { s->keys[j] = s->keys[j - 1]; s->fonts[j] = s->fonts[j - 1]; }
    s->keys[0] = k;
    s->fonts[0] = hf;
    s->mru_n++;
    return true;
}
void gp_font_dc_release(void *tok, tt::UnwindUndo *u)
{
    auto *s = static_cast<ScratchFontDC *>(tok);
    if (!s) return;
    {
        tt::NoStop ns;
        bool pooled = false;
        {
            tt::SysvScopedLock l(g_scratch_dc_mu);
            if (g_scratch_dc_cnt < 64) {
                s->next = g_scratch_dc_free;
                g_scratch_dc_free = s;
                g_scratch_dc_cnt++;
                pooled = true;
            }
        }
        if (!pooled) gp_font_dc_retire(s);
        if (u) u->end();
    }
    drain_retired_scratch_dcs();
}
HDC gp_font_dc_acquire(const WCHAR *face, REAL em, INT style, BYTE quality, void **tok, tt::UnwindUndo *u)
{
    drain_retired_scratch_dcs();
    *tok = nullptr;
    ScratchFontDC *s = nullptr;
    {
        tt::NoStop ns;
        {
            tt::SysvScopedLock l(g_scratch_dc_mu);
            if (g_scratch_dc_free) {
                s = g_scratch_dc_free;
                g_scratch_dc_free = s->next;
                s->next = nullptr;
                g_scratch_dc_cnt--;
            }
        }
        if (s && u) u->held(s);
    }
    if (!s) {
        s = new (std::nothrow) ScratchFontDC();
        if (s) {
            if (u) {
                tt::NoStop ns;
                u->held(s);
            }
            s->dc = gdi().CreateCompatibleDC(nullptr);
            if (!s->dc) {
                {
                    tt::NoStop ns;
                    gp_font_dc_retire(s);
                    if (u) u->end();
                }
                drain_retired_scratch_dcs();
                s = nullptr;
            }
        }
    }
    if (!s) return nullptr;
    if (!scratch_dc_select(s, face, em, style, quality)) {
        gp_font_dc_release(s, u);
        return nullptr;
    }
    *tok = s;
    return s->dc;
}
}
namespace {
/* a pooled scratch DC with the family's font at em pixels (style: FontStyle bits) */
struct FontDC {
    HDC dc = nullptr;
    void *tok = nullptr;
    tt::UnwindUndo undo_;
    __attribute__((always_inline)) FontDC(const WCHAR *face, REAL em, INT style, BYTE quality = 0)
        : undo_(nullptr, gp::gp_font_dc_retire, /*at_end=*/true)
    {
        dc = gp::gp_font_dc_acquire(face, em, style, quality, &tok, &undo_);
    }
    __attribute__((always_inline)) ~FontDC() { if (tok) gp::gp_font_dc_release(tok, &undo_); }
    bool ok() const { return dc != nullptr; }
    FontDC(const FontDC &) = delete;
    FontDC &operator=(const FontDC &) = delete;
};
}

/* ================================================================== font collections */
struct GpFontCollection {
    bool installed = false;
    std::map<std::u16string, std::u16string> families;   /* lowercase name -> display name (mu) */
    std::vector<GpFontFamily> listed;       /* the installed collection's families, sorted by lowercase name: never changes */
    std::vector<HANDLE> mem;                /* AddFontMemResourceEx handles */
    std::vector<std::u16string> files;      /* AddFontResourceExW(FR_PRIVATE) files */
    std::unordered_map<std::u16string, GpFontFamily *> objs;   /* by lowercase name: the other family objects handed out, freed with the collection */
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    ~GpFontCollection() { pthread_mutex_destroy(&mu); }
};

namespace {
void add_family(GpFontCollection *c, const std::u16string &name)
{
    if (name.empty() || name[0] == u'@') return;
    c->families.try_emplace(lower((const WCHAR *)name.c_str()), name);
}
inline uint16_t be16(const BYTE *p) { return tt_rd16_be(p); }
inline uint32_t be32(const BYTE *p) { return tt_rd32_be(p); }
/* the family names (name ID 1, Windows English preferred) of a TrueType/OpenType font or collection */
bool font_families(const BYTE *p, size_t n, std::vector<std::u16string> &out)
{
    std::vector<size_t> faces;
    if (n >= 12 && !memcmp(p, "ttcf", 4)) {
        uint32_t cnt = be32(p + 8);
        size_t max_faces = std::min<size_t>(cnt, (n - 12) / 4);
        for (size_t i = 0; i < max_faces; i++) faces.push_back(be32(p + 12 + 4 * i));
    } else faces.push_back(0);
    bool any = false;
    for (size_t off : faces) {
        if (off > n || n - off < 12) continue;
        uint32_t tag = be32(p + off);
        if (tag != 0x00010000 && tag != 0x4f54544f /* OTTO */ && tag != 0x74727565 /* true */) continue;
        uint16_t nt = be16(p + off + 4);
        size_t max_nt = std::min<size_t>(nt, (n - off - 12) / 16);
        for (size_t t = 0; t < max_nt; t++) {
            const BYTE *e = p + off + 12 + 16 * t;
            if (memcmp(e, "name", 4)) continue;
            size_t no = be32(e + 8), nl = be32(e + 12);
            if (no > n || nl > n - no || nl < 6) break;
            const BYTE *nm = p + no;
            uint16_t count = be16(nm + 2), so = be16(nm + 4);
            std::u16string best;
            int rank = -1;
            size_t max_rec = std::min<size_t>(count, (nl - 6) / 12);
            for (size_t i = 0; i < max_rec; i++) {
                const BYTE *r = nm + 6 + 12 * i;
                uint16_t plat = be16(r), enc = be16(r + 2), lang = be16(r + 4), id = be16(r + 6), len = be16(r + 8), o = be16(r + 10);
                if (id != 1 || (uint64_t)so + o + len > nl) continue;
                const BYTE *s = nm + (size_t)so + o;
                int rk = plat == 3 && (enc == 1 || enc == 0) ? (lang == 0x409 ? 3 : 2) : plat == 1 && enc == 0 ? 1 : -1;
                if (rk <= rank) continue;
                std::u16string v;
                if (plat == 3) for (size_t k = 0; k + 1 < len; k += 2) v += (char16_t)be16(s + k);
                else for (size_t k = 0; k < len; k++) v += (char16_t)s[k];
                best = v; rank = rk;
            }
            if (!best.empty()) { out.push_back(best); any = true; }
            break;
        }
    }
    return any;
}
const GpFontFamily *listed_begin, *listed_end;   /* the installed collection's array, for gp_family_* */
/* the installed families, listed once (Windows: the installed collection is one shared object) */
GpFontCollection *make_installed()
{
    GpFontCollection *n = new (std::nothrow) GpFontCollection();
    if (!n) return nullptr;
    n->installed = true;
    std::vector<std::u16string> names;
    tt_gdi_family_names(names);
    for (auto &f : names) add_family(n, f);
    n->listed.resize(n->families.size());
    size_t k = 0;
    for (auto &e : n->families) {
        GpFontFamily &f = n->listed[k++];
        for (size_t i = 0; i < 31 && i < e.second.size(); i++) f.name[i] = e.second[i];
        f.owner = n;
        gp_obj_reg(&f, GP_KIND_FAMILY);
    }
    listed_end = n->listed.data() + k;
    __atomic_store_n(&listed_begin, n->listed.data(), __ATOMIC_RELEASE);
    return n;
}
static GpFontCollection *g_installed_coll = nullptr;
static WINAPI __attribute__((noinline, cold)) GpFontCollection *installed_init()
{
    static GpFontCollection *const c = make_installed();
    if (c) __atomic_store_n(&g_installed_coll, c, __ATOMIC_RELEASE);
    return c;
}
GpFontCollection *installed()
{
    GpFontCollection *c = __atomic_load_n(&g_installed_coll, __ATOMIC_ACQUIRE);
    return __builtin_expect(c != nullptr, 1) ? c : installed_init();
}
/* the installed collection's own object for a name; no lock, the array never changes */
GpFontFamily *listed_family(GpFontCollection *inst, const WCHAR *name)
{
    auto low = [](WCHAR c) { return c >= 'A' && c <= 'Z' ? (WCHAR)(c + 32) : c; };
    auto cmp = [&](const WCHAR *a, const WCHAR *b) { while (*a && low(*a) == low(*b)) { a++; b++; } return (int)low(*a) - (int)low(*b); };
    auto it = std::lower_bound(inst->listed.begin(), inst->listed.end(), name, [&](const GpFontFamily &f, const WCHAR *n) { return cmp(f.name, n) < 0; });
    return it != inst->listed.end() && !cmp(it->name, name) ? &*it : nullptr;
}
bool is_listed(const GpFontFamily *f)
{
    const GpFontFamily *b = __atomic_load_n(&listed_begin, __ATOMIC_ACQUIRE);
    return b && f >= b && f < listed_end;
}
}

/* the collection holds the family (case-insensitive); the installed collection asks GDI */
bool gp_collection_has(const GpFontCollection *c, const WCHAR *name, WCHAR canon[32])
{
    std::u16string l = lower(name);
    tt::SysvScopedLock lk(const_cast<GpFontCollection *>(c)->mu);
    auto it = c->families.find(l);
    if (it == c->families.end()) return false;
    const std::u16string &f = it->second;
    if (canon) { size_t i = 0; for (; i < 31 && i < f.size(); i++) canon[i] = f[i]; canon[i] = 0; }
    return true;
}
bool gp_collection_private(const GpFontCollection *c) { return c && !c->installed; }
/* Family objects are shared per collection and name: Windows hands out the same GpFontFamily from
 * GdipCreateFontFamilyFromName, GdipCloneFontFamily, GdipGetFamily and the family list. Each hand-out counts; one of a
 * deleted private collection lives on until its last GdipDeleteFontFamily (Wine gdiplus:font), the installed
 * collection's stay (its listed ones are not even counted: no lock). family_mu guards refs, owner, every collection's objs and live_private (a leaf lock). */
static pthread_mutex_t family_mu = PTHREAD_MUTEX_INITIALIZER;
using LivePrivateVec = std::vector<const GpFontCollection *>;
static LivePrivateVec *g_live_private = nullptr;
static WINAPI __attribute__((noinline, cold)) LivePrivateVec *live_private_init()
{
    alignas(LivePrivateVec) static unsigned char storage[sizeof(LivePrivateVec)];
    static auto *const v = new (storage) LivePrivateVec();
    __atomic_store_n(&g_live_private, v, __ATOMIC_RELEASE);
    return v;
}
static LivePrivateVec &live_private()
{
    LivePrivateVec *v = __atomic_load_n(&g_live_private, __ATOMIC_ACQUIRE);
    return __builtin_expect(v != nullptr, 1) ? *v : *live_private_init();
}
/* null or a deleted private collection (a font's copy can outlive it): the installed one */
GpFontFamily *gp_collection_family(const GpFontCollection *cc, const WCHAR *name)
{
    if (!cc) {
        if (GpFontCollection *inst = installed())
            if (GpFontFamily *f = listed_family(inst, name)) return f;
    }
    std::u16string l = lower(name, 31);
    tt::SysvScopedLock lk(family_mu);
    const auto &live = live_private();
    GpFontCollection *c = cc && std::find(live.begin(), live.end(), cc) != live.end() ? const_cast<GpFontCollection *>(cc) : installed();
    if (!c) return nullptr;
    if (cc && c->installed)
        if (GpFontFamily *f = listed_family(c, name)) return f;
    if (auto it = c->objs.find(l); it != c->objs.end()) { it->second->refs++; return it->second; }
    GpFontFamily *f = new (std::nothrow) GpFontFamily();
    if (!f) return nullptr;
    for (size_t i = 0; i < 31 && name[i]; i++) f->name[i] = name[i];
    f->coll = c->installed ? nullptr : c;
    f->owner = c;
    f->refs = 1;
    if (!tt::try_hash_insert_probe(c->objs)) { delete f; return nullptr; }
    c->objs.emplace(std::move(l), f);
    gp_obj_reg(f, GP_KIND_FAMILY);
    return f;
}
void gp_family_addref(GpFontFamily *f)
{
    if (!f || is_listed(f)) return;
    tt::SysvScopedLock lk(family_mu);
    if (!gp_obj_valid(f, GP_KIND_FAMILY)) return;
    f->refs++;
}
bool gp_family_release(GpFontFamily *f)   /* false: not a family object */
{
    if (is_listed(f)) return true;
    tt::SysvScopedLock lk(family_mu);
    if (!gp_obj_valid(f, GP_KIND_FAMILY)) return false;
    if (f->refs > 0 && !--f->refs && !f->owner) { gp_obj_unreg(f, GP_KIND_FAMILY); delete f; }   /* an extra delete of a listed family changes nothing */
    return true;
}

static WINAPI GpStatus tt_GdipNewInstalledFontCollection(GpFontCollection **out)
{
    gp::drain_retired_scratch_dcs();
    if (!out || !tt_mem_writable(out, sizeof(*out))) return InvalidParameter;
    if (!gp_initialized()) return GdiplusNotInitialized;
    GpFontCollection *c = installed();
    if (!c) return OutOfMemory;
    *out = c;
    return Ok;
}
static WINAPI GpStatus tt_GdipNewPrivateFontCollection(GpFontCollection **out)
{
    gp::drain_retired_scratch_dcs();
    if (!gp_initialized()) return GdiplusNotInitialized;
    GpFontCollection *null_col = nullptr;
    if (!out || !tt_probe_poke_copy(out, &null_col, sizeof null_col)) return InvalidParameter;
    GpFontCollection *col = new (std::nothrow) GpFontCollection();
    if (!col) return OutOfMemory;
    {
        tt::SysvScopedLock lk(family_mu);
        auto &live = live_private();
        if (!tt::try_vec_grow(live, live.size() + 1)) {
            lk.unlock();
            delete col;
            return OutOfMemory;
        }
        live.push_back(col);
    }
    if (!tt_probe_poke_copy(out, &col, sizeof col)) {
        bool owned = false;
        {
            tt::SysvScopedLock lk(family_mu);
            auto &live = live_private();
            auto it = std::find(live.begin(), live.end(), col);
            if (it != live.end()) {
                live.erase(it);
                owned = true;
            }
        }
        if (owned) delete col;
        return InvalidParameter;
    }
    return Ok;
}
static WINAPI GpStatus tt_GdipDeletePrivateFontCollection(GpFontCollection **c)
{
    gp::drain_retired_scratch_dcs();
    if (!gp_initialized()) return GdiplusNotInitialized;
    if (!c || !tt_mem_writable(c, sizeof(*c))) return InvalidParameter;
    GpFontCollection *col = *c;
    if (!col) return InvalidParameter;
    {
        tt::SysvScopedLock lk(family_mu);
        auto &live = live_private();
        auto it = std::find(live.begin(), live.end(), col);
        if (it == live.end()) return InvalidParameter;
        live.erase(it);
        for (auto &[name, f] : col->objs) {   /* families still handed out outlive their collection */
            if (!f->refs) { gp_obj_unreg(f, GP_KIND_FAMILY); delete f; }
            else { f->owner = nullptr; f->coll = nullptr; }
        }
    }
    const Gdi &g = gdi();
    for (HANDLE h : col->mem) g.RemoveFontMemResourceEx(h);
    for (auto &f : col->files) {
        GuestStage<WCHAR, 512> path;
        if (path.alloc(f.size() + 1)) {
            if (!f.empty()) memcpy(path.p, f.data(), f.size() * sizeof(WCHAR));
            path.p[f.size()] = 0;
            g.RemoveFontResourceExW(path.p, 0x10 /* FR_PRIVATE */, nullptr);
        }
    }
    delete col;
    *c = nullptr;
    return Ok;
}
static bool prep_family_pairs(const std::vector<std::u16string> &names,
                              std::vector<std::pair<std::u16string, std::u16string>> &pairs)
{
    if (!tt::try_vec_grow(pairs, names.size())) return false;
    for (const auto &f : names) {
        if (f.empty() || f[0] == u'@') continue;
        pairs.emplace_back(lower((const WCHAR *)f.c_str()), f);
    }
    return true;
}
static GpStatus add_font_bytes(GpFontCollection *c, const BYTE *p, size_t n, const WCHAR *file_opt)
{
    std::vector<std::u16string> names;
    if (!font_families(p, n, names)) return FileNotFound;   /* Windows: not a font it can load */
    std::vector<std::pair<std::u16string, std::u16string>> pairs;
    if (!prep_family_pairs(names, pairs)) return OutOfMemory;
    std::u16string fcopy;
    if (file_opt) {
        bool oom = false;
        if (!tt_peek_guest_wstr(file_opt, fcopy, false, &oom))
            return oom ? OutOfMemory : InvalidParameter;
    }
    size_t map_probe = 0;
    if (!tt::checked_mul(pairs.size(), (size_t)256, &map_probe)) return OutOfMemory;
    tt::SysvScopedLock lk(c->mu);
    if (file_opt) {
        size_t need = 0;
        if (!tt::checked_add(c->files.size(), (size_t)1, &need) || !tt::try_vec_grow(c->files, need)) return OutOfMemory;
    }
    if (map_probe && !tt::try_alloc_probe(map_probe)) return OutOfMemory;
    if (file_opt) c->files.push_back(std::move(fcopy));
    for (auto &pr : pairs) c->families.try_emplace(std::move(pr.first), std::move(pr.second));
    return Ok;
}
static WINAPI GpStatus tt_GdipPrivateAddFontFile(GpFontCollection *c, const WCHAR *file)
{
    if (!c || !file || c->installed) return InvalidParameter;
    const Gdi &g = gdi();
    HANDLE h = g.CreateFileW(file, 0x80000000, 1, nullptr, 3 /* OPEN_EXISTING */, 0, nullptr);
    if (h == (HANDLE)(intptr_t)-1) return FileNotFound;
    int64_t size = 0;
    if (!g.GetFileSizeEx(h, &size) || size <= 0) { g.CloseHandle(h); return FileNotFound; }
    if ((uint64_t)size > (uint64_t)SIZE_MAX) { g.CloseHandle(h); return OutOfMemory; }
    size_t total = (size_t)size;
    std::vector<BYTE> data;
    if (!tt::try_vec_grow(data, total)) { g.CloseHandle(h); return OutOfMemory; }
    data.resize(total);
    size_t csz = std::min<size_t>(total, 65536u);
    GuestStage<BYTE, 2048> chunk;
    if (!chunk.alloc(csz)) { g.CloseHandle(h); return OutOfMemory; }
    size_t off = 0;
    bool ok = true;
    while (off < total) {
        DWORD want = (DWORD)std::min<size_t>(csz, total - off);
        DWORD got = 0;
        if (!g.ReadFile(h, chunk.p, want, &got, nullptr) || got == 0 || got > want) { ok = false; break; }
        memcpy(data.data() + off, chunk.p, got);
        off += got;
    }
    g.CloseHandle(h);
    if (!ok) return FileNotFound;
    if (!g.AddFontResourceExW(file, 0x10 /* FR_PRIVATE */, nullptr)) return FileNotFound;
    GpStatus st = add_font_bytes(c, data.data(), total, file);
    if (st != Ok) { g.RemoveFontResourceExW(file, 0x10, nullptr); return st; }
    return Ok;
}
static WINAPI GpStatus tt_GdipPrivateAddMemoryFont(GpFontCollection *c, const void *mem, INT len)
{
    if (!c || !mem || len <= 0 || c->installed || !tt_mem_readable(mem, (size_t)len)) return InvalidParameter;
    GuestStage<BYTE, 2048> copy;
    if (!copy.alloc((size_t)len)) return OutOfMemory;
    if (!tt_peek_copy(copy.p, mem, (size_t)len)) return InvalidParameter;
    std::vector<std::u16string> names;
    if (!font_families(copy.p, (size_t)len, names)) return FileNotFound;
    std::vector<std::pair<std::u16string, std::u16string>> pairs;
    if (!prep_family_pairs(names, pairs)) return OutOfMemory;
    size_t map_probe = 0;
    if (!tt::checked_mul(pairs.size(), (size_t)256, &map_probe)) return OutOfMemory;
    DWORD n = 0;
    HANDLE h = gdi().AddFontMemResourceEx(copy.p, (DWORD)len, nullptr, &n);
    if (!h) return FileNotFound;
    bool oom = false;
    {
        tt::SysvScopedLock lk(c->mu);
        size_t need = 0;
        if (!tt::checked_add(c->mem.size(), (size_t)1, &need) || !tt::try_vec_grow(c->mem, need) ||
            (map_probe && !tt::try_alloc_probe(map_probe))) {
            oom = true;
        } else {
            for (auto &pr : pairs) c->families.try_emplace(std::move(pr.first), std::move(pr.second));
            c->mem.push_back(h);
        }
    }
    if (oom) { gdi().RemoveFontMemResourceEx(h); return OutOfMemory; }
    return Ok;
}
static WINAPI GpStatus tt_GdipGetFontCollectionFamilyCount(GpFontCollection *c, INT *n)
{
    if (!c || !n || !tt_mem_writable(n, sizeof *n)) return InvalidParameter;
    INT cnt = 0;
    { tt::ScopedLock lk(c->mu); cnt = (INT)c->families.size(); }
    *n = cnt;
    return Ok;
}
static WINAPI GpStatus tt_GdipGetFontCollectionFamilyList(GpFontCollection *c, INT want, GpFontFamily **list, INT *found)
{
    if (!c || !list || !found || want < 0 || !tt_mem_writable(found, sizeof(*found))) return InvalidParameter;
    if (c->installed) {
        INT n = std::min(want, (INT)c->listed.size());
        size_t cb = 0, probe_n = (size_t)(n > 0 ? n : (want > 0 ? 1 : 0));
        if (probe_n && (!tt::checked_mul(probe_n, sizeof(*list), &cb) || !tt_mem_writable(list, cb))) return InvalidParameter;
        GpFontFamily *batch[64];
        for (INT off = 0; off < n; off += 64) {
            INT k = std::min<INT>(64, n - off);
            for (INT i = 0; i < k; i++) batch[i] = &c->listed[(size_t)(off + i)];
            if (!tt_poke_copy(list + off, batch, (size_t)k * sizeof(*list))) return InvalidParameter;
        }
        return tt_poke(found, n) ? Ok : InvalidParameter;
    }
    struct Name32 { WCHAR name[32]; };
    std::vector<Name32> names;
    bool oom = false;
    {
        tt::SysvScopedLock lk(c->mu);
        size_t lim = std::min<size_t>((size_t)want, c->families.size());
        if (lim && !tt::try_vec_grow(names, lim)) {
            oom = true;
        } else {
            for (auto &e : c->families) {
                if (names.size() >= lim) break;
                Name32 nm{};
                for (size_t k = 0; k < 31 && k < e.second.size(); k++) nm.name[k] = e.second[k];
                names.push_back(nm);
            }
        }
    }
    if (oom) {
        tt_poke(found, (INT)0);
        return OutOfMemory;
    }
    INT n = (INT)names.size();
    size_t cb = 0, probe_n = (size_t)(n > 0 ? n : (want > 0 ? 1 : 0));
    if (probe_n && (!tt::checked_mul(probe_n, sizeof(*list), &cb) || !tt_mem_writable(list, cb))) return InvalidParameter;
    std::vector<GpFontFamily *> out;
    if (n) {
        if (!tt::try_vec_grow(out, (size_t)n)) {
            tt_poke(found, (INT)0);
            return OutOfMemory;
        }
        out.resize((size_t)n);
    }
    for (INT i = 0; i < n; i++) {
        if (!(out[(size_t)i] = gp_collection_family(c, names[(size_t)i].name))) {
            for (INT j = 0; j < i; j++) gp_family_release(out[(size_t)j]);
            tt_poke(found, (INT)0);
            return OutOfMemory;
        }
    }
    if ((n && !tt_poke_copy(list, out.data(), (size_t)n * sizeof(*list))) || !tt_poke(found, n)) {
        for (INT j = 0; j < n; j++) gp_family_release(out[(size_t)j]);
        return InvalidParameter;
    }
    return Ok;
}

/* ================================================================== family and font metrics */
namespace {
struct DmKey {
    WCHAR fam[32];
    INT style;
    bool operator==(const DmKey &o) const { return style == o.style && memcmp(fam, o.fam, sizeof fam) == 0; }
};
struct DmKeyHash {
    size_t operator()(const DmKey &k) const {
        size_t h = 2166136261u ^ ((size_t)(unsigned)k.style * 2654435761u);
        for (int i = 0; i < 32 && k.fam[i]; i++) { h ^= (size_t)k.fam[i]; h *= 16777619u; }
        return h;
    }
};
struct DmVal { UINT m[4]; };
pthread_rwlock_t g_dm_rw = PTHREAD_RWLOCK_INITIALIZER;
unsigned g_dm_gen = 0;
std::unordered_map<DmKey, DmVal, DmKeyHash> g_dm_cache;
}
namespace gp {
/* the design metrics: em square, ascent, descent, line spacing in font units (cached per font generation) */
WINAPI bool gp_design_metrics(const GpFontFamily *fam, INT style, UINT m[4])
{
    drain_retired_scratch_dcs();
    unsigned gen = tt_gdi_font_generation();
    DmKey key{};
    key.style = style & 15;
    for (int i = 0; i < 31 && fam->name[i]; i++) {
        WCHAR c = fam->name[i];
        key.fam[i] = (c >= 'A' && c <= 'Z') ? (WCHAR)(c + 32) : c;
    }
    {
        tt::SysvScopedRdLock rl(g_dm_rw);
        if (g_dm_gen == gen) {
            auto it = g_dm_cache.find(key);
            if (it != g_dm_cache.end()) {
                memcpy(m, it->second.m, sizeof(UINT) * 4);
                return true;
            }
        }
    }
    bool ok = false;
    DmVal val{};
    {
        FontDC probe(fam->name, 16, style);
        if (probe.ok()) {
            BYTE buf[1024];
            UINT sz = gdi().GetOutlineTextMetricsW(probe.dc, sizeof buf, buf);
            UINT em = 2048;
            if (sz >= 100) memcpy(&em, buf + 96, 4);   /* OUTLINETEXTMETRICW.otmEMSquare (the same offset in both ABIs) */
            if (!em || em > 16384) em = 2048;
            TEXTMETRICW_ tm = {};
            if (scratch_dc_select(static_cast<ScratchFontDC *>(probe.tok), fam->name, (REAL)em, style, 0) &&
                gdi().GetTextMetricsW(probe.dc, &tm)) {
                ok = true;
                val.m[0] = em;
                val.m[1] = (UINT)tm.tmAscent;
                val.m[2] = (UINT)tm.tmDescent;
                val.m[3] = (UINT)(tm.tmHeight + tm.tmExternalLeading);
            }
        }
    }
    if (ok) {
        {
            tt::SysvScopedWrLock wl(g_dm_rw);
            unsigned cur = tt_gdi_font_generation();
            if (g_dm_gen != cur) { g_dm_cache.clear(); g_dm_gen = cur; }
            if (cur == gen && tt::try_hash_insert_probe(g_dm_cache))
                g_dm_cache[key] = val;
        }
        memcpy(m, val.m, sizeof(UINT) * 4);
    }
    return ok;
}
}
namespace {
GpStatus metric(const GpFontFamily *f, INT style, int which, WORD *out)
{
    if (!f || !out) return InvalidParameter;
    UINT m[4];
    if (!gp_design_metrics(f, style, m)) return FontStyleNotFound;
    WORD val = (WORD)m[which];
    return tt_probe_poke_copy(out, &val, sizeof(val)) ? Ok : InvalidParameter;
}
}
static WINAPI TT_NOSP GpStatus tt_GdipGetEmHeight(const GpFontFamily *f, INT style, WORD *h) { return metric(f, style, 0, h); }
static WINAPI GpStatus tt_GdipGetCellAscent(const GpFontFamily *f, INT style, WORD *h) { return metric(f, style, 1, h); }
static WINAPI GpStatus tt_GdipGetCellDescent(const GpFontFamily *f, INT style, WORD *h) { return metric(f, style, 2, h); }
static WINAPI GpStatus tt_GdipGetLineSpacing(const GpFontFamily *f, INT style, WORD *h) { return metric(f, style, 3, h); }
static WINAPI TT_NOSP GpStatus tt_GdipIsStyleAvailable(const GpFontFamily *f, INT style, BOOL *avail)
{
    if (!f || !avail) return InvalidParameter;
    /* GDI synthesises bold and italic for every TrueType family */
    UINT m[4];
    BOOL v = gp_design_metrics(f, style, m);
    return tt_poke(avail, v) ? Ok : InvalidParameter;
}
static WINAPI TT_NOSP GpStatus tt_GdipGetFontHeightGivenDPI(const GpFont *font, REAL dpi, REAL *h)
{
    if (!font || !h) return InvalidParameter;
    UINT m[4];
    if (!gp_design_metrics(&font->family, font->style, m)) return GenericError;
    REAL px = font->size * unit_px(font->unit, dpi);
    REAL val = px * m[3] / m[0];
    return tt_probe_poke_copy(h, &val, sizeof(val)) ? Ok : InvalidParameter;
}
static WINAPI TT_NOSP GpStatus tt_GdipGetLogFontA(GpFont *font, GpGraphics *g, LOGFONTA_ *lf)
{
    if (!font || !g || !lf || !gp_obj_valid(font, GP_KIND_FONT) || !gp_obj_valid(g, GP_KIND_GRAPHICS) ||
        !tt_mem_writable(lf, sizeof(*lf))) return InvalidParameter;
    LOGFONTW_ w;
    GpStatus st = ((GpStatus (WINAPI *)(GpFont *, GpGraphics *, LOGFONTW_ *))GP_API("gdiplus", "GdipGetLogFontW"))(font, g, &w);
    if (st != Ok) return st;
    LOGFONTA_ out = {};
    memcpy(&out, &w, offsetof(LOGFONTW_, lfFaceName));
    gdi().WideCharToMultiByte(0 /* CP_ACP */, 0, w.lfFaceName, -1, out.lfFaceName, 32, nullptr, nullptr);
    out.lfFaceName[31] = 0;
    if (!tt_poke_copy(lf, &out, sizeof(out))) return InvalidParameter;
    return Ok;
}

/* ================================================================== string formats */
static WINAPI GpStatus tt_GdipSetStringFormatDigitSubstitution(GpStringFormat *f, WORD lang, INT sub)
{
    if (!f) return InvalidParameter;
    f->digit_lang = lang; f->digit_sub = sub;
    return Ok;
}
static WINAPI GpStatus tt_GdipGetStringFormatDigitSubstitution(const GpStringFormat *f, WORD *lang, INT *sub)
{
    if (!f || (lang && !tt_mem_writable(lang, sizeof(*lang))) || (sub && !tt_mem_writable(sub, sizeof(*sub)))) return InvalidParameter;
    if (lang && !tt_poke_copy(lang, &f->digit_lang, sizeof(*lang))) return InvalidParameter;
    if (sub && !tt_poke(sub, f->digit_sub)) return InvalidParameter;
    return Ok;
}
static WINAPI GpStatus tt_GdipSetStringFormatTabStops(GpStringFormat *f, REAL first, INT n, const REAL *tabs)
{
    if (!f || !tabs) return InvalidParameter;
    if (n > 0) {
        if (first < 0) return NotImplemented;   /* Windows */
        size_t bytes = 0;
        if ((uint64_t)(UINT)n * sizeof(*tabs) > UINT32_MAX ||
            !tt::checked_mul((size_t)n, sizeof(*tabs), &bytes) ||
            (size_t)n > f->tabs.max_size())
            return OutOfMemory;
        if (!tt_mem_readable(tabs, bytes)) return InvalidParameter;
        if (!tt::try_alloc_probe(bytes)) return OutOfMemory;
        std::vector<REAL> tmp((size_t)n);
        if (!tt_peek_copy(tmp.data(), tabs, bytes)) return InvalidParameter;
        f->tab_first = first;
        f->tabs.swap(tmp);
    }
    return Ok;
}
static WINAPI GpStatus tt_GdipGetStringFormatTabStopCount(const GpStringFormat *f, INT *n) { if (!f || !n) return InvalidParameter; return tt_poke(n, (INT)f->tabs.size()) ? Ok : InvalidParameter; }
static WINAPI GpStatus tt_GdipGetStringFormatTabStops(const GpStringFormat *f, INT n, REAL *first, REAL *tabs)
{
    if (!f || !first || !tabs || n < 0) return InvalidParameter;
    if (!tt_mem_writable(first, sizeof(*first)) || (n && !tt_probe_write_array(tabs, (size_t)n, sizeof(*tabs))))
        return InvalidParameter;
    size_t copy_n = std::min((size_t)n, f->tabs.size());
    if (copy_n && !tt_poke_copy(tabs, f->tabs.data(), copy_n * sizeof(REAL))) return InvalidParameter;
    if ((size_t)n > copy_n && !tt_poke_zero(tabs + copy_n, ((size_t)n - copy_n) * sizeof(REAL))) return InvalidParameter;
    if (!tt_poke_copy(first, &f->tab_first, sizeof(*first))) return InvalidParameter;
    return Ok;
}
static WINAPI GpStatus tt_GdipSetStringFormatMeasurableCharacterRanges(GpStringFormat *f, INT n, const INT *ranges)
{
    if (!f || !ranges || n < 0) return InvalidParameter;
    if (n > 32) return ValueOverflow;   /* Windows' limit */
    INT tmp[64];
    if (n && !tt_probe_peek_copy(tmp, ranges, (size_t)n * 2 * sizeof(INT))) return InvalidParameter;
    f->ranges.clear();
    for (INT i = 0; i < n; i++) f->ranges.push_back({ tmp[2 * i], tmp[2 * i + 1] });
    return Ok;
}
static WINAPI GpStatus tt_GdipGetStringFormatMeasurableCharacterRangeCount(const GpStringFormat *f, INT *n)
{
    if (!f || !n) return InvalidParameter;
    return tt_poke(n, (INT)f->ranges.size()) ? Ok : InvalidParameter;
}

/* ================================================================== layout */
namespace {
struct Line { INT start, len; REAL width; };
/* breaks s into lines no wider than maxw pixels (0: no wrapping); adv[i]: the advance up to and including character i */
void break_lines(HDC dc, const WCHAR *s, INT n, REAL maxw, bool wrap, std::vector<Line> &out, int *adv)
{
    memset(adv, 0, (size_t)(n ? n : 1) * sizeof(int));
    SIZE_ sz;
    int fit = 0;
    INT i = 0;
    while (i < n) {
        INT e = i;
        while (e < n && s[e] != '\n') e++;   /* the paragraph [i, e) */
        INT p = i;
        do {
            INT len = e - p;
            if (len > 0) gdi().GetTextExtentExPointW(dc, s + p, len, 0, &fit, adv + p, &sz);
            INT take = len;
            if (wrap && maxw > 0 && len > 0 && adv[p + len - 1] > maxw) {
                INT k = 0;
                while (k < len && adv[p + k] <= maxw) k++;   /* the characters that fit */
                INT br = k;
                while (br > 0 && s[p + br] != ' ') br--;
                take = br > 0 ? br + 1 : std::max(k, 1);   /* after the last space, else mid-word */
            }
            REAL w = 0;
            INT vis = take;
            while (vis > 0 && s[p + vis - 1] == ' ') vis--;   /* trailing spaces do not count */
            if (vis > 0) w = (REAL)adv[p + vis - 1];
            out.push_back(Line{ p, take, w });
            p += take;
        } while (p < e);
        if (e == i) out.push_back(Line{ i, 0, 0 });
        i = e + 1;
        if (e < n && i == n) out.push_back(Line{ n, 0, 0 });
    }
    if (!n) out.push_back(Line{ 0, 0, 0 });
}
/* the em size in device pixels and the device scale of the Graphics */
REAL em_px(const GpGraphics *g, const GpFont *f, REAL *sx, REAL *sy)
{
    GpMatrix dm = device_matrix(g);
    *sx = fabsf(dm.m[0]) > 0 ? fabsf(dm.m[0]) : 1; *sy = fabsf(dm.m[3]) > 0 ? fabsf(dm.m[3]) : 1;
    if (f->unit == UnitWorld) return f->size * *sy;
    REAL page = sqrtf(g->st.world.m[2] * g->st.world.m[2] + g->st.world.m[3] * g->st.world.m[3]);
    return f->size * unit_px(f->unit, g->dpiy) * (page > 0 ? page : 1);
}
}

static WINAPI GpStatus tt_GdipMeasureCharacterRanges(GpGraphics *g, const WCHAR *s, INT n, const GpFont *font, const GpRectF *rect,
                                                     const GpStringFormat *fmt, INT count, GpRegion **regions)
{
    if (!g || !s || !font || !rect || !fmt || !regions) return InvalidParameter;
    GpRectF r_snap{};
    if (!tt_peek_copy(&r_snap, rect, sizeof(r_snap))) return InvalidParameter;
    if (n == -1) {
        size_t slen = 0;
        if (!tt_safe_wcsnlen(s, (size_t)INT_MAX, &slen) || slen >= (size_t)INT_MAX) return InvalidParameter;
        n = (INT)slen;
    }
    if (n < 0) return InvalidParameter;
    size_t sbytes = 0;
    if (n && !tt::checked_mul((size_t)n, sizeof(WCHAR), &sbytes)) return InvalidParameter;
    GuestStage<WCHAR, 1024> sbuf;
    if (n) {
        if (!sbuf.alloc((size_t)n)) return OutOfMemory;
        if (!tt_peek_copy(sbuf.p, s, sbytes)) return InvalidParameter;
    }
    WCHAR empty_w[1] = { 0 };
    const WCHAR *sp = n ? sbuf.p : empty_w;
    GP_LOCK(g);
    if (!gp_obj_valid(font, GP_KIND_FONT) || !gp_obj_valid(fmt, GP_KIND_STRFMT)) return InvalidParameter;
    const size_t nranges = fmt->ranges.size();
    if (count < (INT)nranges) return InvalidParameter;
    std::vector<GpRegion *> reg_ptrs;
    if (nranges) {
        size_t rbytes = 0;
        if (!tt::checked_mul(nranges, sizeof(*regions), &rbytes)) return InvalidParameter;
        if (!tt::try_vec_grow(reg_ptrs, nranges)) return OutOfMemory;
        reg_ptrs.resize(nranges);
        if (!tt_peek_copy(reg_ptrs.data(), regions, rbytes)) return InvalidParameter;
        for (GpRegion *rp : reg_ptrs)
            if (rp && !gp_obj_valid(rp, GP_KIND_REGION)) return InvalidParameter;
    }
    bool noclip = (fmt->flags & 0x4000) != 0;
    bool vert = (fmt->flags & 0x2) != 0;
    if (r_snap.Width < 0) return Ok;   /* Win11: negative width leaves output regions unchanged */
    /* Pre-validate all character ranges before mutating any output region */
    for (size_t r = 0; r < nranges; r++) {
        int64_t f = fmt->ranges[r].first, l = fmt->ranges[r].second;
        if (l < 0) { f += l; l = -l; }
        if (f < 0 || f > (int64_t)n || l > (int64_t)n - f) return InvalidParameter;
    }
    if (!noclip && (r_snap.Height < 0 || (r_snap.Width == 0 && r_snap.Height == 0))) {
        for (size_t r = 0; r < nranges; r++) {
            if (reg_ptrs[r]) reg_ptrs[r]->t = rn_empty();
        }
        return Ok;
    }
    REAL sx, sy, em = em_px(g, font, &sx, &sy);
    FontDC fd(font->family.name, em, font->style);
    if (!fd.ok()) return OutOfMemory;
    UINT dm_m[4];
    REAL lineh;
    if (gp_design_metrics(&font->family, font->style, dm_m)) {
        lineh = em * dm_m[3] / dm_m[0];
    } else {
        TEXTMETRICW_ tm = {};
        gdi().GetTextMetricsW(fd.dc, &tm);
        lineh = (REAL)tm.tmHeight;
    }
    REAL pad = fmt->typographic ? 0 : em / 6;
    REAL lx = (vert ? r_snap.Y : r_snap.X) * sx, ly = (vert ? r_snap.X : r_snap.Y) * sy;
    REAL lw = (vert ? r_snap.Height : r_snap.Width) * sx, lh = (vert ? r_snap.Width : r_snap.Height) * sy;
    bool wrap = lw > 0 && !(fmt->flags & 0x1000 /* NoWrap */);
    std::vector<Line> lines;
    GuestStage<int, 512> adv;
    if (!adv.alloc((size_t)(n ? n : 1))) return OutOfMemory;
    break_lines(fd.dc, sp, n, std::max(lw - 2 * pad, 1.f), wrap, lines, adv.p);
    REAL perp_pad = (vert && !fmt->typographic) ? em / 8 : 0;
    REAL total = lineh * lines.size() + perp_pad;
    REAL y0 = lh > 0 ? ly + (fmt->line_align == 1 ? (lh - total) / 2 : fmt->line_align == 2 ? lh - total : 0)
                     : ly - (fmt->line_align == 1 ? total / 2 : fmt->line_align == 2 ? total : 0);
    for (size_t r = 0; r < nranges; r++) {
        int64_t f = fmt->ranges[r].first, l = fmt->ranges[r].second;
        if (l < 0) { f += l; l = -l; }
        INT first = (INT)f, len = (INT)l;
        RTree t = rn_empty();
        for (size_t li = 0; li < lines.size() && len > 0; li++) {
            const Line &L = lines[li];
            INT line_end = L.start + L.len;
            if (!wrap && lw > 0 && L.len > 0) {
                REAL inner = lw - 2 * pad;
                INT k = 0;
                while (k < L.len && (REAL)adv.p[L.start + k] <= inner + 0.005f * sx) k++;
                line_end = L.start + std::max(k, 1);
            }
            INT a = std::max(first, L.start), b = std::min(first + len, line_end);
            if (a >= b) continue;
            REAL top = y0 + perp_pad + lineh * li, bot = top + lineh;
            if (!noclip && lh > 0 && top >= ly + lh - 1e-3f) continue;
            if (!noclip && lh > 0 && bot > ly + lh) bot = ly + lh;
            if (bot <= top) continue;
            /* adv[] counts from the start of each line */
            REAL xa = a > L.start ? (REAL)adv.p[a - 1] : 0, xb = (REAL)adv.p[b - 1];
            REAL bw = lw > 0 ? lw : L.width + 2 * pad;
            REAL far_pad = vert ? pad : 0;
            REAL off = lw > 0 ? (fmt->align == 1 ? (bw - L.width) / 2 - pad : fmt->align == 2 ? bw - L.width - pad - far_pad : 0)
                              : (fmt->align == 1 ? -bw / 2 : fmt->align == 2 ? -L.width - pad - far_pad : 0);
            REAL x = lx + pad + off;
            GpRectF rr = vert ? GpRectF{ top / sy, (x + xa) / sx, (bot - top) / sy, (xb - xa) / sx }
                              : GpRectF{ (x + xa) / sx, top / sy, (xb - xa) / sx, (bot - top) / sy };
            t = rn_combine(t, rn_rect(rr.X, rr.Y, rr.Width, rr.Height), CombineModeUnion);
        }
        if (reg_ptrs[r]) reg_ptrs[r]->t = t;
    }
    return Ok;
}

/* ================================================================== driver strings */
enum { DriverStringOptionsCmapLookup = 1, DriverStringOptionsVertical = 2, DriverStringOptionsRealizedAdvance = 4 };
static WINAPI GpStatus tt_GdipMeasureDriverString(GpGraphics *g, const WORD *text, INT n, const GpFont *font, const GpPointF *pos,
                                                  INT flags, const GpMatrix *m, GpRectF *box)
{
    if (!g || !text || !font || !pos || !box || !tt_mem_writable(box, sizeof(*box))) return InvalidParameter;
    if (!gp_obj_valid(font, GP_KIND_FONT)) return InvalidParameter;
    if (n == -1) {
        size_t slen = 0;
        if (!tt_safe_wcsnlen((const WCHAR *)text, (size_t)INT_MAX, &slen) || slen >= (size_t)INT_MAX) return InvalidParameter;
        n = (INT)slen;
    }
    if (n < 0) return InvalidParameter;   /* Windows ignores unknown option bits (0x10, 0x100) */
    if (n) {
        size_t text_bytes = 0, pos_bytes = 0;
        if (!tt::checked_mul((size_t)n, sizeof(WORD), &text_bytes) || !tt_mem_readable(text, text_bytes)) return InvalidParameter;
        if (flags & DriverStringOptionsRealizedAdvance) pos_bytes = sizeof(GpPointF);
        else if (!tt::checked_mul((size_t)n, sizeof(GpPointF), &pos_bytes)) return InvalidParameter;
        if (!tt_mem_readable(pos, pos_bytes)) return InvalidParameter;
    }
    GpRectF r{};
    {
        GP_LOCK(g);
        if (n) {
            bool vert = (flags & DriverStringOptionsVertical) != 0;
            REAL page_px = unit_px(g->st.page_unit, g->dpiy) * (g->st.page_scale > 0 ? g->st.page_scale : 1.f);
            REAL em_world = (font->unit == UnitWorld) ? font->size : (font->size * unit_px(font->unit, g->dpiy) / (page_px > 0 ? page_px : 1.f));
            UINT dm_m[4];
            bool have_dm = gp_design_metrics(&font->family, font->style, dm_m);
            REAL ref_em = have_dm ? (REAL)dm_m[0] : (em_world > 1.f ? em_world : 1.f);
            FontDC fd(font->family.name, ref_em, font->style);
            if (!fd.ok()) return OutOfMemory;
            REAL ascent = em_world, descent = em_world * 0.2f;
            if (have_dm) {
                ascent = em_world * dm_m[1] / dm_m[0];
                descent = em_world * dm_m[2] / dm_m[0];
            } else {
                TEXTMETRICW_ tm = {};
                gdi().GetTextMetricsW(fd.dc, &tm);
                ascent = (REAL)tm.tmAscent * em_world / ref_em; descent = (REAL)tm.tmDescent * em_world / ref_em;
            }
            REAL adv_scale = em_world / ref_em;
            REAL minx = 1e30f, maxx = -1e30f, miny = 1e30f, maxy = -1e30f;
            REAL x = pos[0].X, y = pos[0].Y;
            bool cmap = (flags & DriverStringOptionsCmapLookup) != 0;
            bool has_surr = false;
            if (cmap) {
                for (INT i = 0; i < n; i++) if (text[i] >= 0xD800 && text[i] <= 0xDFFF) { has_surr = true; break; }
            }
            GuestStage<int, 256> dx;
            bool batched = false;
            if (!has_surr && dx.alloc((size_t)n)) {
                SIZE_ sz{};
                batched = cmap ? (gdi().GetTextExtentExPointW(fd.dc, (const WCHAR *)text, n, 0, nullptr, dx.p, &sz) != FALSE)
                               : (gdi().GetTextExtentExPointI(fd.dc, text, n, 0, nullptr, dx.p, &sz) != FALSE);
            }
            for (INT i = 0; i < n; i++) {
                int adv_px = 0;
                if (batched) {
                    adv_px = dx.p[i] - (i ? dx.p[i - 1] : 0);
                } else {
                    SIZE_ sz{};
                    int fit = 0, a = 0;
                    if (cmap) gdi().GetTextExtentExPointW(fd.dc, (const WCHAR *)text + i, 1, 0, &fit, &a, &sz);
                    else gdi().GetTextExtentExPointI(fd.dc, text + i, 1, 0, &fit, &a, &sz);
                    adv_px = (int)sz.cx;
                }
                REAL adv = (REAL)adv_px * adv_scale;
                if (!(flags & DriverStringOptionsRealizedAdvance) || i == 0) { x = pos[i].X; y = pos[i].Y; }
                if (vert) {
                    minx = std::min(minx, x - ascent); maxx = std::max(maxx, x + descent);
                    miny = std::min(miny, y); maxy = std::max(maxy, y + adv);
                    y += adv;
                } else {
                    minx = std::min(minx, x); maxx = std::max(maxx, x + adv);
                    miny = std::min(miny, y - ascent); maxy = std::max(maxy, y + descent);
                    x += adv;
                }
            }
            r = GpRectF{ minx, miny, maxx - minx, maxy - miny };
            if (m && !is_identity(*m)) {
                GpPointF c[4] = { xf(*m, r.X, r.Y), xf(*m, r.X + r.Width, r.Y), xf(*m, r.X, r.Y + r.Height), xf(*m, r.X + r.Width, r.Y + r.Height) };
                REAL x0 = std::min({ c[0].X, c[1].X, c[2].X, c[3].X }), x1 = std::max({ c[0].X, c[1].X, c[2].X, c[3].X });
                REAL y0 = std::min({ c[0].Y, c[1].Y, c[2].Y, c[3].Y }), y1 = std::max({ c[0].Y, c[1].Y, c[2].Y, c[3].Y });
                r = GpRectF{ x0, y0, x1 - x0, y1 - y0 };
            }
        }
    }
    if (!tt_poke_copy(box, &r, sizeof(r))) return InvalidParameter;
    return Ok;
}

/* ================================================================== text outlines */
namespace {
/* a glyph's outline (GGO_NATIVE at the reference size) appended to the path at (ox, baseline oy), scaled by k */
bool glyph_path(HDC dc, UINT ch, REAL ox, REAL oy, REAL k, GpPath &p)
{
    const Gdi &f = gdi();
    if (!f.GetGlyphOutlineW) return true;
    MAT2_ id = { 0x10000, 0, 0, 0x10000 };
    asm volatile("" : "+m"(id));
    GLYPHMETRICS_ gm = {};
    DWORD sz = f.GetGlyphOutlineW(dc, ch, 2u /* GGO_NATIVE */ | 0x100u /* GGO_UNHINTED */, &gm, 0, nullptr, &id);
    if (sz == 0xffffffffu || !sz) return true;
    GuestStage<BYTE, 2048> buf;
    if (!buf.alloc(sz)) return false;
    if (f.GetGlyphOutlineW(dc, ch, 2u | 0x100u, &gm, sz, buf.p, &id) == 0xffffffffu) return true;
    auto fx = [](const BYTE *q) { int32_t v; memcpy(&v, q, 4); return v / 65536.f; };
    auto pt = [&](const BYTE *q) { return GpPointF{ ox + fx(q) * k, oy - fx(q + 4) * k }; };
    size_t max_pts = (size_t)(sz / 8u + 2u) * 3u;
    size_t need_p = 0, need_t = 0;
    if (!tt::checked_add(p.pts.size(), max_pts, &need_t) ||
        !tt::checked_mul(need_t, sizeof(GpPointF) + sizeof(BYTE), &need_p) ||
        !tt::try_alloc_probe(need_p))
        return false;
    p.pts.reserve(need_t);
    p.types.reserve(need_t);
    size_t o = 0;
    while (o + 16 <= sz) {   /* TTPOLYGONHEADER: cb, dwType, pfxStart */
        DWORD cb; memcpy(&cb, buf.p + o, 4);
        if (cb < 16 || cb > sz - o) break;
        size_t end = o + cb;
        GpPointF start = pt(buf.p + o + 8);
        p.pts.push_back(start); p.types.push_back(PathPointTypeStart);
        GpPointF cur = start;
        size_t c = o + 16;
        while (c + 4 <= end) {
            WORD type, cpfx; memcpy(&type, buf.p + c, 2); memcpy(&cpfx, buf.p + c + 2, 2);
            const BYTE *q = buf.p + c + 4;
            if ((size_t)cpfx > (end - c - 4) / 8u) break;
            if (type == 1 /* TT_PRIM_LINE */) {
                for (WORD i = 0; i < cpfx; i++) { cur = pt(q + 8 * i); p.pts.push_back(cur); p.types.push_back(PathPointTypeLine); }
            } else if (type == 2 /* TT_PRIM_QSPLINE */) {
                for (WORD i = 0; i + 1 < cpfx; i++) {
                    GpPointF ctl = pt(q + 8 * i), nxt = pt(q + 8 * (i + 1));
                    GpPointF end_pt = i + 2 < cpfx ? GpPointF{ (ctl.X + nxt.X) / 2, (ctl.Y + nxt.Y) / 2 } : nxt;
                    /* a quadratic as a cubic */
                    p.pts.push_back(GpPointF{ cur.X + 2.f / 3 * (ctl.X - cur.X), cur.Y + 2.f / 3 * (ctl.Y - cur.Y) });
                    p.pts.push_back(GpPointF{ end_pt.X + 2.f / 3 * (ctl.X - end_pt.X), end_pt.Y + 2.f / 3 * (ctl.Y - end_pt.Y) });
                    p.pts.push_back(end_pt);
                    for (int k3 = 0; k3 < 3; k3++) p.types.push_back(PathPointTypeBezier);
                    cur = end_pt;
                }
            } else if (type == 3 /* TT_PRIM_CSPLINE */) {
                for (WORD i = 0; i + 2 < cpfx; i += 3) {
                    for (int k3 = 0; k3 < 3; k3++) { p.pts.push_back(pt(q + 8 * (i + k3))); p.types.push_back(PathPointTypeBezier); }
                    cur = p.pts.back();
                }
            }
            c += 4 + 8 * (size_t)cpfx;
        }
        p.types.back() |= PathPointTypeCloseSubpath;
        o += cb;
    }
    return true;
}
}
static WINAPI GpStatus tt_GdipAddPathString(GpPath *path, const WCHAR *s, INT n, const GpFontFamily *fam, INT style, REAL em,
                                            const GpRectF *rect, const GpStringFormat *fmt)
{
    if (!path || !s || !fam || !rect) return InvalidParameter;
    if (!gp_obj_valid(path, GP_KIND_PATH) || !gp_obj_valid(fam, GP_KIND_FAMILY) ||
        (fmt && !gp_obj_valid(fmt, GP_KIND_STRFMT))) return InvalidParameter;
    GpRectF r_snap{};
    if (!tt_peek_copy(&r_snap, rect, sizeof(r_snap))) return InvalidParameter;
    if (n == -1) {
        size_t slen = 0;
        if (!tt_safe_wcsnlen(s, (size_t)INT_MAX, &slen) || slen >= (size_t)INT_MAX) return InvalidParameter;
        n = (INT)slen;
    }
    if (n < 0) return InvalidParameter;
    size_t sbytes = 0;
    if (n && !tt::checked_mul((size_t)n, sizeof(WCHAR), &sbytes)) return InvalidParameter;
    GuestStage<WCHAR, 1024> sbuf;
    if (n) {
        if (!sbuf.alloc((size_t)n)) return OutOfMemory;
        if (!tt_peek_copy(sbuf.p, s, sbytes)) return InvalidParameter;
    }
    if (!n || r_snap.Width < 0 || em == 0) return Ok;   /* Win11: a zero em size adds nothing */
    const REAL ref = 1024;   /* outlines at a 1024 pixel em, scaled to em world units */
    FontDC fd(fam->name, ref, style);
    if (!fd.ok()) return OutOfMemory;
    TEXTMETRICW_ tm = {};
    gdi().GetTextMetricsW(fd.dc, &tm);
    REAL k = em / ref, pad = fmt && fmt->typographic ? 0 : em / 6;
    std::vector<Line> lines;
    GuestStage<int, 512> adv;
    if (!adv.alloc((size_t)n)) return OutOfMemory;
    REAL avail = r_snap.Width > 0 ? (r_snap.Width - 2 * pad) / k : 0;
    break_lines(fd.dc, sbuf.p, n, std::max(avail, 1.f), r_snap.Width > 0 && !(fmt && (fmt->flags & 0x1000)), lines, adv.p);
    REAL lineh = tm.tmHeight * k, total = lineh * lines.size();
    INT la = fmt ? fmt->line_align : 0, al = fmt ? fmt->align : 0;
    REAL y0 = r_snap.Height > 0 ? r_snap.Y + (la == 1 ? (r_snap.Height - total) / 2 : la == 2 ? r_snap.Height - total : 0) : r_snap.Y;
    const size_t orig_pts = path->pts.size(), orig_types = path->types.size();
    const bool orig_newfig = path->newfig;
    path->newfig = true;
    for (size_t li = 0; li < lines.size(); li++) {
        const Line &L = lines[li];
        REAL lwid = L.width * k;
        REAL x = r_snap.X + pad + (r_snap.Width > 0 ? (al == 1 ? (r_snap.Width - 2 * pad - lwid) / 2 : al == 2 ? r_snap.Width - 2 * pad - lwid : 0) : 0);
        REAL base = y0 + lineh * li + tm.tmAscent * k;
        for (INT i = L.start; i < L.start + L.len; i++) {
            REAL cx = x + (i > L.start ? adv.p[i - 1] : 0) * k;
            if (sbuf.p[i] != ' ' && sbuf.p[i] != '\t' && sbuf.p[i] != '\n' && !glyph_path(fd.dc, sbuf.p[i], cx, base, k, *path)) {
                path->pts.resize(orig_pts);
                path->types.resize(orig_types);
                path->newfig = orig_newfig;
                return OutOfMemory;
            }
        }
    }
    path->newfig = true;
    return Ok;
}
static WINAPI TT_NOSP GpStatus tt_GdipAddPathStringI(GpPath *path, const WCHAR *s, INT n, const GpFontFamily *fam, INT style, REAL em,
                                             const GpRect *rect, const GpStringFormat *fmt)
{
    if (!rect) return InvalidParameter;
    GpRect gr{};
    if (!tt_peek_copy(&gr, rect, sizeof(gr))) return InvalidParameter;
    GpRectF r{ (REAL)gr.X, (REAL)gr.Y, (REAL)gr.Width, (REAL)gr.Height };
    return tt_GdipAddPathString(path, s, n, fam, style, em, &r, fmt);
}

TT_EXPORTS("gdiplus", gdiplus_text,
    TT_X(GdipNewInstalledFontCollection), TT_X(GdipNewPrivateFontCollection), TT_X(GdipDeletePrivateFontCollection),
    TT_X(GdipPrivateAddFontFile), TT_X(GdipPrivateAddMemoryFont), TT_X(GdipGetFontCollectionFamilyCount),
    TT_X(GdipGetFontCollectionFamilyList), TT_X(GdipGetEmHeight), TT_X(GdipGetCellAscent), TT_X(GdipGetCellDescent),
    TT_X(GdipGetLineSpacing), TT_X(GdipIsStyleAvailable), TT_X(GdipGetFontHeightGivenDPI), TT_X(GdipGetLogFontA),
    TT_X(GdipSetStringFormatDigitSubstitution), TT_X(GdipGetStringFormatDigitSubstitution), TT_X(GdipSetStringFormatTabStops),
    TT_X(GdipGetStringFormatTabStopCount), TT_X(GdipGetStringFormatTabStops), TT_X(GdipSetStringFormatMeasurableCharacterRanges),
    TT_X(GdipGetStringFormatMeasurableCharacterRangeCount), TT_X(GdipMeasureCharacterRanges), TT_X(GdipMeasureDriverString),
    TT_X(GdipAddPathString), TT_X(GdipAddPathStringI))
