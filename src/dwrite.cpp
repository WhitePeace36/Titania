/*
 * DirectWrite on fontconfig + FreeType.
 *
 * What is provided (what Chromium/Skia, Electron, Godot and Paint.NET's stack ask for):
 *   - IDWriteFactory: the system font collection, custom collections from collection loaders,
 *     font files (local and custom-loaded), font faces, rendering params, GDI interop, glyph run
 *     analysis (rasterization)
 *   - families, fonts, faces: names, weight/stretch/style matching, metrics, glyph indices,
 *     design glyph metrics, raw OpenType tables, glyph run outlines (quadratic curves as cubics)
 *   - their DirectWrite 1, 2 and 3 versions: src/dwrite_tables.cpp, src/dwrite_fallback.cpp, src/dwrite_fontset.cpp
 *   - local font file loader (keys hold a FILETIME and the Windows path, like Windows)
 *   - font fallback for text layouts (fontconfig's sorted list for a family and language, kept,
 *     searched per character)
 * Text analysis is in dwrite_text.cpp, text formats and layouts in dwrite_layout.cpp.
 * Not yet: variable font axes (IDWriteFontFace5/6/7, IDWriteFontSet1+) and remote font downloads.
 * Absent interfaces are absent from QueryInterface; callers such as Skia fall back.
 *
 * The system collection lists fontconfig's families. Well-known Windows families that are not
 * installed (Segoe UI, Arial, Times New Roman, Consolas, ...) are aliases of fontconfig's best
 * match for them, so programs asking for them get a reasonable font, as Wine's substitutes do.
 */
#include "dwrite.h"
#include "util/ascii.h"
#include "util/call_refs.h"
#include "util/com_box.h"
#include "util/com_publish.h"
#include "util/com_slots.h"
#include "util/east_asian_fonts.h"
#include "util/endian.h"
#include "util/fd_io.h"
#include "util/open_eintr.h"
#include "util/filetime.h"
#include "util/guest_array.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/guest_raise.h"
#include "util/str_conv.h"
#include "util/try_alloc.h"
#include "util/try_shared.h"
#include "util/read_once.h"
#include "util/reg_internal.h"
#include "util/rwlock.h"
#include "util/sysv_lock.h"
#include "util/unwind_lock.h"
#include "util/unwind_undo.h"
#include <fontconfig/fontconfig.h>
#include <ft2build.h>
#include FT_FREETYPE_H
#include FT_TRUETYPE_TABLES_H
#include FT_OUTLINE_H
#include FT_SYNTHESIS_H
#include FT_FONT_FORMATS_H
#include FT_ADVANCES_H
#include FT_MULTIPLE_MASTERS_H
#include FT_LCD_FILTER_H
#include <zlib.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <math.h>
#include <string>
#include <vector>
#include <list>
#include <memory>
#include <unordered_map>
#include <unordered_set>
#include <algorithm>
#include <atomic>
#include <limits>

void gdi_text_init(void);   /* gdi_text.cpp: FreeType + fontconfig with Titania's own fonts */
int tt_host_pixel_geometry(void);   /* 0=FLAT, 1=RGB, 2=BGR from host Fontconfig FC_RGBA */


/* ================================================================== font data */

#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif

/* Shared rwlock read-cache per FaceData so concurrent TryGetFontTable / GetGlyphIndices /
 * GetDesignGlyphMetrics / GetGlyphCount scale without serializing on FreeType's exclusive FaceData::lock.
 * Lock order: never nest FaceReadCache::rw and FaceData::lock. */
namespace {
/* Non-COMDAT WINAPI page-wise memory probes so hot WINAPI COM methods avoid SysV XMM6-15 spills
 * and COMDAT callers never emit tt_peek_table relocations. */
WINAPI __attribute__((noinline)) bool dwrite_mem_writable_ms(void *p, size_t n)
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
static inline __attribute__((always_inline)) bool dwrite_writable_small(void *p, size_t n)
{
    if (!p) return false;
    if (!n) return true;
    uintptr_t a = (uintptr_t)p, last = a + n - 1;
    if (last < a) return false;
    if (!tt_touch_write_byte((void *)a)) return false;
    if (((a ^ last) >> 12) && !tt_touch_write_byte((void *)last)) return false;
    return true;
}
static inline __attribute__((always_inline)) bool dwrite_poke_u16(UINT16 *p, UINT16 v)
{
    __asm__ goto("1: movw %1, (%0)\n"
                 ".pushsection tt_peek_table,\"aR\"\n.balign 4\n.long 1b - .\n.long %l[fault] - .\n.popsection\n"
                 : : "r"(p), "r"(v) : "memory" : fault);
    return true;
fault:
    return false;
}
template <class T> static inline HRESULT dwrite_publish_com(T **out, T *obj)
{
    if (!obj) return E_OUTOFMEMORY;
    if (!tt_poke_copy(out, &obj, sizeof(obj))) { obj->Release(); return E_INVALIDARG; }
    return S_OK;
}
static inline HRESULT dwrite_publish_info_strings(IDWriteLocalizedStrings **out, BOOL *exists, IDWriteLocalizedStrings *ls)
{
    if (!ls) return E_OUTOFMEMORY;
    BOOL yes = TRUE;
    if (!tt_poke_copy(exists, &yes, sizeof(yes))) { ls->Release(); return E_INVALIDARG; }
    if (!tt_poke_copy(out, &ls, sizeof(ls))) {
        (void)tt_poke_zero(exists, sizeof(*exists));
        ls->Release();
        return E_INVALIDARG;
    }
    return S_OK;
}
static TT_COLD_FN uintptr_t dwrite_raise_fault_cold(uintptr_t write, uintptr_t)
{
    tt_raise_guest_fault(write != 0);
    return 0;
}
static TT_COLD_FN uintptr_t dwrite_raise_av_write_cold(uintptr_t addr, uintptr_t)
{
    tt_raise_av(true, (const void *)addr);
    return 0;
}
template <class T, int Tag = 0>
struct ColdSingleton {
    static inline T *ptr = nullptr;
    static WINAPI __attribute__((noinline, cold)) T *init_slow()
    {
        alignas(T) static unsigned char storage[sizeof(T)];
        static T *s = new (storage) T();
        __atomic_store_n(&ptr, s, __ATOMIC_RELEASE);
        return s;
    }
    static inline __attribute__((always_inline)) T &get()
    {
        T *p = __atomic_load_n(&ptr, __ATOMIC_ACQUIRE);
        return __builtin_expect(p != nullptr, 1) ? *p : *init_slow();
    }
    static inline __attribute__((always_inline)) T *try_get()
    {
        return __atomic_load_n(&ptr, __ATOMIC_ACQUIRE);
    }
};
static WINAPI __attribute__((noinline)) void dwrite_guest_read(void *dst, const void *src, size_t n)
{
    while (__builtin_expect(!tt_peek_copy(dst, src, n), 0)) TT_COLD_CALL(dwrite_raise_fault_cold, 0, 0);
}
static WINAPI __attribute__((noinline)) void dwrite_guest_write(void *dst, const void *src, size_t n)
{
    while (__builtin_expect(!tt_poke_copy(dst, src, n), 0)) TT_COLD_CALL(dwrite_raise_fault_cold, 1, 0);
}
struct FaceReadCache {
    tt::FastRwLock rw;
    std::unordered_map<UINT32, std::pair<const void *, UINT32>> tables;
    std::unordered_map<UINT32, UINT16> cmap;
    std::unordered_map<UINT16, DWRITE_GLYPH_METRICS_> dmetrics;
    std::unordered_map<UINT16, INT32> hadv;
    std::unordered_map<UINT16, INT32> vadv;
    std::atomic<uint32_t> glyph_count{ UINT32_MAX };
    std::atomic<int8_t> is_symbol{ -1 };
    std::atomic<int8_t> is_monospaced{ -1 };
    std::atomic<int8_t> has_kerning{ -1 };
    std::atomic<int8_t> has_vertical{ -1 };
    std::atomic<int8_t> is_color{ -1 };
    std::atomic<int32_t> image_formats{ -1 };
    std::atomic<uint32_t> style_props{ UINT32_MAX }; /* w | (st << 16) | (sl << 24) */
    std::atomic<bool> have_palette_size{ false };
    UINT32 palette_count = 0;
    UINT32 palette_entry_count = 0;
    std::atomic<bool> have_metrics{ false };
    DWRITE_FONT_METRICS_ metrics{};
    std::atomic<bool> have_metrics1{ false };
    DWRITE_FONT_METRICS1_ metrics1{};
    std::atomic<int32_t> ascii_cmap[128];
    std::atomic<int64_t> fast_hadv[256];
    FaceReadCache()
    {
        for (auto &e : ascii_cmap) e.store(-1, std::memory_order_relaxed);
        for (auto &e : fast_hadv) e.store(INT64_MIN, std::memory_order_relaxed);
    }
};
tt::FastRwLock face_rcache_lock;
using FaceReadCacheMap = std::unordered_map<const FaceData *, std::shared_ptr<FaceReadCache>>;
static inline __attribute__((always_inline)) FaceReadCacheMap &face_rcache_map()
{
    return ColdSingleton<FaceReadCacheMap>::get();
}
std::shared_ptr<FaceReadCache> face_read_cache_get(const FaceData *d)
{
    if (!d) return nullptr;
    {
        tt::ScopedFastRdLock l(face_rcache_lock);
        auto &m = face_rcache_map();
        auto it = m.find(d);
        if (it != m.end()) return it->second;
    }
    auto created = tt::try_make_shared<FaceReadCache>();
    if (!created) return nullptr;
    tt::ScopedFastWrLock l(face_rcache_lock);
    auto &m = face_rcache_map();
    auto it = m.find(d);
    if (it != m.end()) return it->second;
    if (!tt::try_hash_insert_probe(m)) return nullptr;
    m.emplace(d, created);
    return created;
}
void face_read_cache_drop(const FaceData *d)
{
    auto *mp = ColdSingleton<FaceReadCacheMap>::try_get();
    if (!mp) return;
    std::shared_ptr<FaceReadCache> old;
    {
        tt::ScopedFastWrLock l(face_rcache_lock);
        auto it = mp->find(d);
        if (it != mp->end()) { old = std::move(it->second); mp->erase(it); }
    }
}
} // namespace

FaceData::~FaceData()
{
    face_read_cache_drop(this);
    if (shaper_free && shaper) shaper_free(shaper);
    if (face) FT_Done_Face(face);
    if (lib) FT_Done_FreeType(lib);
    free(memory);
    pthread_mutex_destroy(&lock);
}

namespace {
typedef std::u16string ws;
ws W(const char *s) { return tt_utf8_to_u16(s); }
std::u16string_view WV(const WCHAR *s) { return s ? std::u16string_view(reinterpret_cast<const char16_t *>(s)) : std::u16string_view(); }
bool ieq(std::u16string_view a, std::u16string_view b) { return tt_u16_ieq(a, b); }
HRESULT WINAPI TT_NOSP copy_out(const ws &s, WCHAR *buf, UINT32 size)
{
    if (!buf || size < s.size() + 1) {
        if (buf && size) {
            if (!dwrite_writable_small(buf, sizeof(WCHAR))) return E_INVALIDARG;
            buf[0] = 0;
        }
        return E_NOT_SUFFICIENT_BUFFER_;
    }
    size_t n = s.size() + 1;
    size_t cb = n * sizeof(WCHAR);
    if (!dwrite_mem_writable_ms(buf, cb)) return E_INVALIDARG;
    const char16_t *src = s.c_str();
    for (size_t i = 0; i < n; i++) buf[i] = (WCHAR)src[i];
    return S_OK;
}

ws lower_ascii_ws(const ws &s) { return tt_u16_ascii_lower(s); }
constexpr size_t FACE_LRU_CAP = 64;
struct FaceKey {
    std::string path;
    int index = 0;
    bool operator==(const FaceKey &o) const { return index == o.index && path == o.path; }
};
struct FaceKeyHash {
    size_t operator()(const FaceKey &k) const
    {
        return std::hash<std::string>{}(k.path) ^ (std::hash<int>{}(k.index) * (size_t)2654435761u);
    }
};
struct FaceLruNode { FaceKey key; std::shared_ptr<FaceData> face; };
using FaceLruList = std::list<FaceLruNode>;
struct FaceLiveEntry {
    std::weak_ptr<FaceData> weak;
    bool in_lru = false;
    FaceLruList::iterator lru_it;
};
tt::FastRwLock face_cache_lock;
std::unordered_map<FaceKey, FaceLiveEntry, FaceKeyHash> *face_live;
size_t face_live_next_prune = 256;
FaceLruList *face_lru;

void face_lru_touch_locked(std::unordered_map<FaceKey, FaceLiveEntry, FaceKeyHash>::iterator it,
                           const std::shared_ptr<FaceData> &d, std::shared_ptr<FaceData> &evicted)
{
    if (!face_lru) { face_lru = new (std::nothrow) FaceLruList(); if (!face_lru) return; }
    if (it->second.in_lru) {
        it->second.lru_it->face = d;
        face_lru->splice(face_lru->begin(), *face_lru, it->second.lru_it);
        return;
    }
    if (face_lru->size() >= FACE_LRU_CAP) {
        auto last = std::prev(face_lru->end());
        auto oit = face_live->find(last->key);
        if (oit != face_live->end()) oit->second.in_lru = false;
        evicted = std::move(last->face);
        face_lru->erase(last);
    }
    face_lru->push_front({ it->first, d });
    it->second.lru_it = face_lru->begin();
    it->second.in_lru = true;
}

/* Each FaceData owns its own FT_Library so distinct faces never share mutable FreeType state. */
std::shared_ptr<FaceData> open_face_file(const std::string &path, int index)
{
    if (index < 0) return nullptr;
    FaceKey k{ path, index };
    std::shared_ptr<FaceData> evicted;
    std::shared_ptr<FaceData> hit;
    bool need_lru_promote = false;
    {
        tt::ScopedFastRdLock cl(face_cache_lock);
        if (face_live) {
            auto it = face_live->find(k);
            if (it != face_live->end()) {
                if (auto s = it->second.weak.lock()) {
                    if (it->second.in_lru) return s;
                    hit = std::move(s);
                    need_lru_promote = true;
                }
            }
        }
    }
    if (need_lru_promote) {
        tt::ScopedFastWrLock cl(face_cache_lock);
        if (face_live) {
            auto it = face_live->find(k);
            if (it != face_live->end()) face_lru_touch_locked(it, hit, evicted);
        }
        return hit;
    }
    /* Open outside cache_lock so disk I/O and FreeType init never block cache lookups. */
    auto d = tt::try_make_shared<FaceData>();
    if (!d) return nullptr;
    if (FT_Init_FreeType(&d->lib) || FT_New_Face(d->lib, path.c_str(), index, &d->face)) {
        d->face = NULL;
        return nullptr;
    }
    FT_Library_SetLcdFilter(d->lib, FT_LCD_FILTER_LIGHT);
    {
        tt::ScopedFastWrLock cl(face_cache_lock);
        if (!face_live) face_live = new (std::nothrow) std::unordered_map<FaceKey, FaceLiveEntry, FaceKeyHash>();
        if (!face_live) return d;
        auto it = face_live->find(k);
        if (it != face_live->end()) {
            if (auto s = it->second.weak.lock()) {
                face_lru_touch_locked(it, s, evicted);
                return s;
            }
        }
        if (face_live->size() >= face_live_next_prune) {
            for (auto p = face_live->begin(); p != face_live->end(); )
                p = (!p->second.in_lru && p->second.weak.expired()) ? face_live->erase(p) : std::next(p);
            size_t sz = face_live->size();
            face_live_next_prune = std::max<size_t>(256, sz < SIZE_MAX / 2 ? sz * 2 : SIZE_MAX);
        }
        auto ins = face_live->emplace(std::move(k), FaceLiveEntry{});
        ins.first->second.weak = d;
        face_lru_touch_locked(ins.first, d, evicted);
    }
    return d;
}
/* fault-safe AddRef/Release for guest COM objects reached under layout locks too (tt::CallOut) */
template <class T> bool dwrite_addref_safe(T *p)
{
    if (!tt_probe_com_slots(p, { 1 }, false)) return false;
    tt::CallOut app;
    p->AddRef();
    return true;
}
template <class T> void dwrite_release_safe(T *p)
{
    if (!tt_probe_com_slots(p, { 2 }, false)) return;
    tt::CallOut app;
    p->Release();
}
template <class T> class CallOutPtr {
    T *p_ = nullptr;
public:
    CallOutPtr() = default;
    explicit CallOutPtr(T *p) : p_(p) {}   /* adopts the reference */
    CallOutPtr(const CallOutPtr &o) : p_(dwrite_addref_safe(o.p_) ? o.p_ : nullptr) {}
    CallOutPtr(CallOutPtr &&o) noexcept : p_(o.p_) { o.p_ = nullptr; }
    CallOutPtr &operator=(CallOutPtr o) noexcept { std::swap(p_, o.p_); return *this; }
    ~CallOutPtr() { if (T *p = p_) { p_ = nullptr; dwrite_release_safe(p); } }
    T *operator->() const { return p_; }
    T *get() const { return p_; }
    explicit operator bool() const { return p_ != nullptr; }
};

static HRESULT dwrite_params_modes(IDWriteRenderingParams *params, bool try_v3, int *mode, int *grid_fit)
{
    if (!params) return S_OK;
    if (!tt_probe_com_slots(params, { 7 }, true)) return E_INVALIDARG;
    if (try_v3) {
        void *p3 = NULL;
        HRESULT qhr;
        GUID iid3 = IID_IDWriteRenderingParams3;
        { tt::CallOut app; qhr = params->QueryInterface(iid3, &p3); }
        if (!FAILED(qhr) && p3) {
            if (!tt_probe_com_slots(p3, { 9, 10 }, true)) {
                dwrite_release_safe(static_cast<tt::IUnknown *>(p3));
                return E_INVALIDARG;
            }
            CallOutPtr<IDWriteRenderingParams3> r3(static_cast<IDWriteRenderingParams3 *>(p3));
            tt::UnwindUndo r3_undo(p3, [](void *p) { dwrite_release_safe(static_cast<IDWriteRenderingParams3 *>(p)); });
            {
                tt::CallOut app;
                *mode = (int)r3->GetRenderingMode1();
                *grid_fit = r3->GetGridFitMode();
            }
            r3_undo.end();
            return S_OK;
        }
    }
    { tt::CallOut app; *mode = params->GetRenderingMode(); }
    void *p2 = NULL;
    HRESULT qhr;
    GUID iid2 = IID_IDWriteRenderingParams2;
    { tt::CallOut app; qhr = params->QueryInterface(iid2, &p2); }
    if (!FAILED(qhr) && p2) {
        if (!tt_probe_com_slots(p2, { 9 }, true)) {
            dwrite_release_safe(static_cast<tt::IUnknown *>(p2));
            return E_INVALIDARG;
        }
        CallOutPtr<IDWriteRenderingParams2> r2(static_cast<IDWriteRenderingParams2 *>(p2));
        tt::UnwindUndo r2_undo(p2, [](void *p) { dwrite_release_safe(static_cast<IDWriteRenderingParams2 *>(p)); });
        { tt::CallOut app; *grid_fit = r2->GetGridFitMode(); }
        r2_undo.end();
    }
    return S_OK;
}
/* copies the n bytes at p (a program's stream, GDI font data); n comes from the program (up to 2 GiB), so the copy is a
 * checked malloc: a vector would abort the process on OOM under -fno-exceptions */
std::shared_ptr<FaceData> open_face_memory(const void *p, size_t n, int index, HRESULT *out_hr = nullptr)
{
    if (index < 0 || !p || !n) return nullptr;
    if (!tt_mem_readable(p, n)) {
        if (out_hr) *out_hr = E_INVALIDARG;
        return nullptr;
    }
    auto d = tt::try_make_shared<FaceData>();
    if (!d) {
        if (out_hr) *out_hr = E_OUTOFMEMORY;
        return nullptr;
    }
    if (!(d->memory = (uint8_t *)malloc(n))) {
        if (out_hr) *out_hr = E_OUTOFMEMORY;
        return nullptr;
    }
    if (!tt_peek_copy(d->memory, p, n)) {
        if (out_hr) *out_hr = E_INVALIDARG;
        return nullptr;
    }
    if (FT_Init_FreeType(&d->lib) || FT_New_Memory_Face(d->lib, d->memory, (FT_Long)n, index, &d->face)) {
        d->face = NULL;
        return nullptr;
    }
    FT_Library_SetLcdFilter(d->lib, FT_LCD_FILTER_LIGHT);
    return d;
}
UINT16 face_glyph_index(FaceData *d, UINT32 cp, FaceReadCache *rc = nullptr)
{
    std::shared_ptr<FaceReadCache> hold;
    if (!rc) { hold = face_read_cache_get(d); rc = hold.get(); }
    if (rc) {
        if (cp < 128u) {
            int32_t g = rc->ascii_cmap[cp].load(std::memory_order_acquire);
            if (g >= 0) return (UINT16)g;
        }
        tt::ScopedFastRdLock rl(rc->rw);
        auto it = rc->cmap.find(cp);
        if (it != rc->cmap.end()) {
            if (cp < 128u) rc->ascii_cmap[cp].store((int32_t)it->second, std::memory_order_release);
            return it->second;
        }
    }
    UINT16 out = 0;
    {
        tt::SysvScopedLock l(d->lock);
        FT_Face f = d->face;
        bool symbol = dwrite_select_charmap(f);
        FT_UInt g = FT_Get_Char_Index(f, cp);
        if (!g && symbol && cp < 0x100) g = FT_Get_Char_Index(f, cp + 0xF000);
        out = (UINT16)g;
    }
    if (rc) {
        if (cp < 128u) rc->ascii_cmap[cp].store((int32_t)out, std::memory_order_release);
        tt::ScopedFastWrLock wl(rc->rw);
        if (rc->cmap.find(cp) == rc->cmap.end() && tt::try_hash_insert_probe(rc->cmap))
            rc->cmap.emplace(cp, out);
    }
    return out;
}
BOOL face_is_symbol(FaceData *d, FaceReadCache *rc = nullptr)
{
    std::shared_ptr<FaceReadCache> hold;
    if (!rc) { hold = face_read_cache_get(d); rc = hold.get(); }
    if (rc) {
        int8_t s = rc->is_symbol.load(std::memory_order_acquire);
        if (s >= 0) return s ? TRUE : FALSE;
    }
    bool sym = false;
    {
        tt::SysvScopedLock l(d->lock);
        for (int i = 0; i < d->face->num_charmaps; i++)
            if (d->face->charmaps[i]->encoding == FT_ENCODING_MS_SYMBOL) { sym = true; break; }
    }
    if (rc) rc->is_symbol.store(sym ? 1 : 0, std::memory_order_release);
    return sym ? TRUE : FALSE;
}
void face_metrics_compute(FaceData *d, DWRITE_FONT_METRICS_ *out, FaceReadCache *rc = nullptr)
{
    std::shared_ptr<FaceReadCache> hold;
    if (!rc) { hold = face_read_cache_get(d); rc = hold.get(); }
    if (rc && rc->have_metrics.load(std::memory_order_acquire)) {
        *out = rc->metrics;
        return;
    }
    DWRITE_FONT_METRICS_ tmp = {};
    {
        tt::SysvScopedLock l(d->lock);
        FT_Face f = d->face;
        tmp.designUnitsPerEm = f->units_per_EM ? f->units_per_EM : 2048;
        TT_OS2 *os2 = (TT_OS2 *)FT_Get_Sfnt_Table(f, FT_SFNT_OS2);
        TT_HoriHeader *hh = (TT_HoriHeader *)FT_Get_Sfnt_Table(f, FT_SFNT_HHEA);
        if (os2 && os2->version != 0xFFFF) {
            if (os2->fsSelection & 0x80) {   /* USE_TYPO_METRICS */
                tmp.ascent = (UINT16)os2->sTypoAscender; tmp.descent = (UINT16)-os2->sTypoDescender; tmp.lineGap = os2->sTypoLineGap;
            } else {
                tmp.ascent = os2->usWinAscent; tmp.descent = os2->usWinDescent;
                int gap = hh ? hh->Ascender - hh->Descender + hh->Line_Gap - (os2->usWinAscent + os2->usWinDescent) : 0;
                tmp.lineGap = (INT16)(gap > 0 ? gap : 0);
            }
            tmp.capHeight = os2->version >= 2 && os2->sCapHeight ? (UINT16)os2->sCapHeight : (UINT16)(tmp.designUnitsPerEm * 7 / 10);
            tmp.xHeight = os2->version >= 2 && os2->sxHeight ? (UINT16)os2->sxHeight : (UINT16)(tmp.designUnitsPerEm / 2);
            tmp.strikethroughPosition = os2->yStrikeoutPosition; tmp.strikethroughThickness = (UINT16)os2->yStrikeoutSize;
        } else {
            tmp.ascent = (UINT16)f->ascender; tmp.descent = (UINT16)-f->descender;
            tmp.lineGap = (INT16)(f->height - (f->ascender - f->descender));
            tmp.capHeight = (UINT16)(tmp.designUnitsPerEm * 7 / 10); tmp.xHeight = (UINT16)(tmp.designUnitsPerEm / 2);
            tmp.strikethroughPosition = (INT16)(tmp.designUnitsPerEm / 4); tmp.strikethroughThickness = (UINT16)(tmp.designUnitsPerEm / 20);
        }
        TT_Postscript *post = (TT_Postscript *)FT_Get_Sfnt_Table(f, FT_SFNT_POST);
        if (post) {
            tmp.underlinePosition = post->underlinePosition;
            tmp.underlineThickness = (UINT16)post->underlineThickness;
        } else {
            tmp.underlinePosition = f->underline_position;
            tmp.underlineThickness = (UINT16)f->underline_thickness;
        }
        if (!tmp.underlineThickness) tmp.underlineThickness = (UINT16)((tmp.designUnitsPerEm + 7) / 14);
        if (!tmp.strikethroughThickness) tmp.strikethroughThickness = tmp.underlineThickness;
    }
    if (rc) {
        tt::ScopedFastWrLock wl(rc->rw);
        if (!rc->have_metrics.load(std::memory_order_relaxed)) {
            rc->metrics = tmp;
            rc->have_metrics.store(true, std::memory_order_release);
        }
    }
    *out = tmp;
}
void face_metrics(FaceData *d, DWRITE_FONT_METRICS_ *m, FaceReadCache *rc = nullptr)
{
    if (!m) return;
    DWRITE_FONT_METRICS_ out = {};
    face_metrics_compute(d, &out, rc);
    tt_poke_struct(m, out);
}
static TT_COLD_FN uintptr_t face_is_symbol_cold(uintptr_t d_ptr, uintptr_t rc_ptr)
{
    return (uintptr_t)face_is_symbol((FaceData *)d_ptr, (FaceReadCache *)rc_ptr);
}
static TT_COLD_FN uintptr_t face_glyph_count_cold(uintptr_t d_ptr, uintptr_t rc_ptr)
{
    FaceData *d = (FaceData *)d_ptr;
    FaceReadCache *rc = (FaceReadCache *)rc_ptr;
    UINT16 count = 0;
    {
        tt::ScopedLock l(d->lock);
        count = (UINT16)d->face->num_glyphs;
    }
    if (rc) rc->glyph_count.store((uint32_t)count, std::memory_order_release);
    return (uintptr_t)count;
}
static uint32_t face_style_props_packed(FaceData *d, FaceReadCache *rc = nullptr)
{
    std::shared_ptr<FaceReadCache> hold;
    if (!rc) { hold = face_read_cache_get(d); rc = hold.get(); }
    if (rc) {
        uint32_t v = rc->style_props.load(std::memory_order_acquire);
        if (v != UINT32_MAX) return v;
    }
    int w = 400, st = 5, sl = 0;
    dwrite_face_style_props(d, &w, &st, &sl);
    uint32_t packed = ((uint32_t)w & 0xFFFFu) | (((uint32_t)st & 0xFFu) << 16) | (((uint32_t)sl & 0xFFu) << 24);
    if (rc) rc->style_props.store(packed, std::memory_order_release);
    return packed;
}
static void face_style_props_cached(FaceData *d, int *weight, int *stretch, int *style, FaceReadCache *rc = nullptr)
{
    uint32_t packed = face_style_props_packed(d, rc);
    if (weight) *weight = (int)(packed & 0xFFFFu);
    if (stretch) *stretch = (int)((packed >> 16) & 0xFFu);
    if (style) *style = (int)((packed >> 24) & 0xFFu);
}
static TT_COLD_FN uintptr_t face_style_props_cold(uintptr_t d_ptr, uintptr_t rc_ptr)
{
    return (uintptr_t)face_style_props_packed((FaceData *)d_ptr, (FaceReadCache *)rc_ptr);
}
static BOOL face_is_monospaced_cached(FaceData *d, FaceReadCache *rc = nullptr)
{
    std::shared_ptr<FaceReadCache> hold;
    if (!rc) { hold = face_read_cache_get(d); rc = hold.get(); }
    if (rc) {
        int8_t v = rc->is_monospaced.load(std::memory_order_acquire);
        if (v >= 0) return v ? TRUE : FALSE;
    }
    BOOL r = dwrite_is_monospaced(d);
    if (rc) rc->is_monospaced.store(r ? 1 : 0, std::memory_order_release);
    return r;
}
static TT_COLD_FN uintptr_t face_is_monospaced_cold(uintptr_t d_ptr, uintptr_t rc_ptr)
{
    return (uintptr_t)face_is_monospaced_cached((FaceData *)d_ptr, (FaceReadCache *)rc_ptr);
}
static TT_COLD_FN uintptr_t face_has_kerning_cold(uintptr_t d_ptr, uintptr_t rc_ptr)
{
    FaceData *d = (FaceData *)d_ptr;
    FaceReadCache *rc = (FaceReadCache *)rc_ptr;
    BOOL r = dwrite_has_kerning(d);
    if (rc) rc->has_kerning.store(r ? 1 : 0, std::memory_order_release);
    return (uintptr_t)r;
}
static TT_COLD_FN uintptr_t face_has_vertical_cold(uintptr_t d_ptr, uintptr_t rc_ptr)
{
    FaceData *d = (FaceData *)d_ptr;
    FaceReadCache *rc = (FaceReadCache *)rc_ptr;
    BOOL r = dwrite_has_vertical_glyphs(d);
    if (rc) rc->has_vertical.store(r ? 1 : 0, std::memory_order_release);
    return (uintptr_t)r;
}
static BOOL face_is_color_cached(FaceData *d, FaceReadCache *rc = nullptr)
{
    std::shared_ptr<FaceReadCache> hold;
    if (!rc) { hold = face_read_cache_get(d); rc = hold.get(); }
    if (rc) {
        int8_t v = rc->is_color.load(std::memory_order_acquire);
        if (v >= 0) return v ? TRUE : FALSE;
    }
    BOOL r = dwrite_is_color_font(d);
    if (rc) rc->is_color.store(r ? 1 : 0, std::memory_order_release);
    return r;
}
static TT_COLD_FN uintptr_t face_is_color_cold(uintptr_t d_ptr, uintptr_t rc_ptr)
{
    return (uintptr_t)face_is_color_cached((FaceData *)d_ptr, (FaceReadCache *)rc_ptr);
}
static TT_COLD_FN uintptr_t face_image_formats_cold(uintptr_t d_ptr, uintptr_t rc_ptr)
{
    FaceData *d = (FaceData *)d_ptr;
    FaceReadCache *rc = (FaceReadCache *)rc_ptr;
    DWRITE_GLYPH_IMAGE_FORMATS_ fmt = dwrite_face_image_formats(d);
    if (rc) rc->image_formats.store((int32_t)fmt, std::memory_order_release);
    return (uintptr_t)fmt;
}
static TT_COLD_FN uintptr_t face_palette_size_cold(uintptr_t d_ptr, uintptr_t rc_and_which)
{
    FaceData *d = (FaceData *)d_ptr;
    bool want_entries = (rc_and_which & 1u) != 0;
    FaceReadCache *rc = (FaceReadCache *)(rc_and_which & ~(uintptr_t)1u);
    UINT32 p = 0, e = 0;
    dwrite_palette_size(d, &p, &e);
    if (rc) {
        tt::ScopedFastWrLock wl(rc->rw);
        if (!rc->have_palette_size.load(std::memory_order_relaxed)) {
            rc->palette_count = p;
            rc->palette_entry_count = e;
            rc->have_palette_size.store(true, std::memory_order_release);
        }
    }
    return (uintptr_t)(want_entries ? e : p);
}

/* one font of a collection */
struct FontEntry {
    std::string path;                   /* unix path (system and local files) */
    CallOutPtr<IDWriteFontFile> file;   /* set for custom-loaded files */
    int index = 0;
    int sims = 0;
    int weight = 400, stretch = 5, style = 0;
    ws family, face_name, full_name, postscript;
    int family_idx = 0;
    mutable uint32_t resolved_style_props = UINT32_MAX; /* cached w | (st << 16) | (sl << 24) */
    mutable int8_t cached_symbol = -1;
    mutable int8_t cached_mono = -1;
    mutable int8_t cached_color = -1;
    mutable std::weak_ptr<FaceData> live;   /* custom-loaded files: the opened face while a font or face uses it (custom_face_lock) */
};
tt::FastRwLock custom_face_lock;
struct FamilyEntry { ws name; std::vector<int> fonts; };
struct CollectionData {
    std::vector<FontEntry> fonts;
    std::vector<FamilyEntry> families;
    static inline size_t hash_u16_ci(std::u16string_view s) noexcept
    {
        size_t h = (sizeof(size_t) == 8) ? (size_t)14695981039346656037ULL : (size_t)2166136261u;
        constexpr size_t prime = (sizeof(size_t) == 8) ? (size_t)1099511628211ULL : (size_t)16777619u;
        for (char16_t c : s) {
            if (c >= u'A' && c <= u'Z') c = (char16_t)(c + (u'a' - u'A'));
            h ^= (size_t)c;
            h *= prime;
        }
        return h;
    }
    static inline bool eq_u16_ci(std::u16string_view a, std::u16string_view b) noexcept
    {
        if (a.size() != b.size()) return false;
        const char16_t *pa = a.data(), *pb = b.data();
        for (size_t i = 0, n = a.size(); i < n; i++) {
            char16_t ca = pa[i], cb = pb[i];
            if (ca >= u'A' && ca <= u'Z') ca = (char16_t)(ca + (u'a' - u'A'));
            if (cb >= u'A' && cb <= u'Z') cb = (char16_t)(cb + (u'a' - u'A'));
            if (ca != cb) return false;
        }
        return true;
    }
    struct FamilySlot { ws key; size_t hash = 0; int idx = -1; };
    std::vector<FamilySlot> family_slots;
    size_t family_used = 0;
    std::unordered_map<FaceKey, int, FaceKeyHash> file_map;
    void family_insert(ws lf, int fi)
    {
        if (family_slots.empty() || (family_used + 1) * 2 > family_slots.size()) {
            size_t ncap = family_slots.empty() ? 64u : family_slots.size() * 2u;
            std::vector<FamilySlot> ns;
            if (!tt::try_vec_grow(ns, ncap)) return;
            ns.resize(ncap);
            size_t mask = ncap - 1u;
            for (auto &s : family_slots) {
                if (s.idx < 0) continue;
                size_t pos = s.hash & mask;
                while (ns[pos].idx >= 0) pos = (pos + 1u) & mask;
                ns[pos] = std::move(s);
            }
            family_slots.swap(ns);
        }
        size_t h = hash_u16_ci(lf);
        size_t mask = family_slots.size() - 1u;
        size_t pos = h & mask;
        while (family_slots[pos].idx >= 0) {
            if (family_slots[pos].hash == h && eq_u16_ci(family_slots[pos].key, lf)) return;
            pos = (pos + 1u) & mask;
        }
        family_slots[pos].key = std::move(lf);
        family_slots[pos].hash = h;
        family_slots[pos].idx = fi;
        family_used++;
    }
    void group(void)
    {
        family_slots.clear();
        family_used = 0;
        file_map.clear();
        file_map.reserve(fonts.size() * 2 + 8);
        for (size_t i = 0; i < fonts.size(); i++) {
            ws lf = lower_ascii_ws(fonts[i].family);
            int fi = find_family_lower(lf);
            if (fi < 0) {
                fi = (int)families.size();
                families.push_back({ fonts[i].family, {} });
                family_insert(std::move(lf), fi);
            }
            families[(size_t)fi].fonts.push_back((int)i);
            fonts[i].family_idx = fi;
            if (!fonts[i].path.empty()) file_map.emplace(FaceKey{ fonts[i].path, fonts[i].index }, (int)i);
        }
    }
    int find_family_lower(std::u16string_view n) const noexcept
    {
        const size_t cap = family_slots.size();
        if (__builtin_expect(!cap, 0)) return -1;
        const FamilySlot *slots = family_slots.data();
        const size_t h = hash_u16_ci(n);
        const size_t mask = cap - 1u;
        size_t pos = h & mask;
        for (;;) {
            const FamilySlot &s = slots[pos];
            if (s.idx < 0) return -1;
            if (s.hash == h && eq_u16_ci(s.key, n)) return s.idx;
            pos = (pos + 1u) & mask;
        }
    }
    [[gnu::noinline, gnu::cold]] static WINAPI int find_family_ea_ms(const CollectionData *self, const char16_t *p, size_t len)
    {
        const char *en = tt_ea_english(std::u16string_view(p, len));
        if (!en) return -1;
        char16_t ebuf[64];
        size_t elen = strlen(en);
        if (elen <= sizeof(ebuf) / sizeof(ebuf[0])) {
            bool ascii = true;
            for (size_t i = 0; i < elen; i++) {
                unsigned char c = (unsigned char)en[i];
                if (c >= 0x80u) { ascii = false; break; }
                ebuf[i] = (char16_t)c;
            }
            if (ascii) return self->find_family_lower(std::u16string_view(ebuf, elen));
        }
        return self->find_family_lower(W(en));
    }
    int find_family(std::u16string_view n) const
    {
        int fi = find_family_lower(n);
        if (__builtin_expect(fi < 0, 0)) fi = find_family_ea_ms(this, n.data(), n.size());
        return fi;
    }
};

int fc_weight_to_dw(int w) { return (int)lround(FcWeightToOpenTypeDouble(w)); }
int fc_width_to_dw(int w)
{
    static const int widths[] = { 50, 63, 75, 87, 100, 113, 125, 150, 200 };
    int best = 5, bd = 1000;
    for (int i = 0; i < 9; i++) { int d = abs(widths[i] - w); if (d < bd) { bd = d; best = i + 1; } }
    return best;
}
int fc_slant_to_dw(int s) { return s >= 110 ? 1 /* OBLIQUE */ : s >= 100 ? 2 /* ITALIC */ : 0; }
std::string fc_string(FcPattern *p, const char *obj) { FcChar8 *s = NULL; return FcPatternGetString(p, obj, 0, &s) == FcResultMatch && s ? std::string((const char *)s) : std::string(); }

/* the system collection: fontconfig's scalable fonts, plus aliases for common Windows families */
CollectionData *system_data;
pthread_once_t system_once = PTHREAD_ONCE_INIT;
void build_system(void)
{
    CollectionData *c = new (std::nothrow) CollectionData();
    if (!c) return;
    gdi_text_init();   /* FcInit with Titania's own fonts added (gdi_text.cpp) */
    FcPattern *pat = FcPatternCreate();
    FcPatternAddBool(pat, FC_SCALABLE, FcTrue);
    FcObjectSet *os = FcObjectSetBuild(FC_FAMILY, FC_STYLE, FC_FILE, FC_INDEX, FC_WEIGHT, FC_WIDTH, FC_SLANT, FC_FULLNAME, FC_POSTSCRIPT_NAME, (char *)0);
    FcFontSet *set = FcFontList(NULL, pat, os);
    /* Deduplicate identical faces when Titania's bundled fonts overlap host-installed copies (e.g. Liberation). */
    struct FaceDedupKey {
        ws family, face_name;
        int weight, stretch, style;
        bool operator==(const FaceDedupKey &o) const
        {
            return weight == o.weight && stretch == o.stretch && style == o.style &&
                   family == o.family && face_name == o.face_name;
        }
    };
    struct FaceDedupHash {
        size_t operator()(const FaceDedupKey &k) const
        {
            size_t h = std::hash<ws>{}(k.family) ^ (std::hash<ws>{}(k.face_name) * (size_t)2654435761u);
            return h ^ ((size_t)k.weight * 1315423911u) ^ ((size_t)k.stretch * 2654435761u) ^ (size_t)k.style;
        }
    };
    std::unordered_set<FaceDedupKey, FaceDedupHash> seen_faces;
    for (int i = 0; set && i < set->nfont; i++) {
        FcPattern *p = set->fonts[i];
        FontEntry e;
        e.path = fc_string(p, FC_FILE);
        std::string fam = fc_string(p, FC_FAMILY);
        if (e.path.empty() || fam.empty()) continue;
        int v;
        e.index = FcPatternGetInteger(p, FC_INDEX, 0, &v) == FcResultMatch ? (v & 0xFFFF) : 0;
        e.weight = FcPatternGetInteger(p, FC_WEIGHT, 0, &v) == FcResultMatch ? fc_weight_to_dw(v) : 400;
        e.stretch = FcPatternGetInteger(p, FC_WIDTH, 0, &v) == FcResultMatch ? fc_width_to_dw(v) : 5;
        e.style = FcPatternGetInteger(p, FC_SLANT, 0, &v) == FcResultMatch ? fc_slant_to_dw(v) : 0;
        e.family = W(fam.c_str());
        std::string st = fc_string(p, FC_STYLE);
        e.face_name = W(st.empty() ? "Regular" : st.c_str());
        if (!seen_faces.emplace(FaceDedupKey{ lower_ascii_ws(e.family), lower_ascii_ws(e.face_name), e.weight, e.stretch, e.style }).second)
            continue;
        e.full_name = W(fc_string(p, FC_FULLNAME).c_str());
        e.postscript = W(fc_string(p, FC_POSTSCRIPT_NAME).c_str());
        c->fonts.push_back(std::move(e));
    }
    if (set) FcFontSetDestroy(set);
    FcObjectSetDestroy(os); FcPatternDestroy(pat);
    c->group();
    /* Aliases for well-known Windows families that are not installed: match gdi_text.cpp's metric-compatible
     * preference lists before falling back to fontconfig's substitution chain. Tahoma (hhea lineGap=0,
     * USE_TYPO_METRICS=0, <=20 OT features) and Segoe UI Symbol (U+25A0..U+27BF) prefer DejaVu Sans. */
    static const char *const dw_sans[] = { "liberation sans", "arimo", nullptr };
    static const char *const dw_serif[] = { "liberation serif", "tinos", nullptr };
    static const char *const dw_mono[] = { "liberation mono", "cousine", nullptr };
    static const char *const dw_calibri[] = { "carlito", nullptr };
    static const char *const dw_cambria[] = { "caladea", nullptr };
    static const char *const dw_segoe[] = { "selawik", "carlito", "adwaita sans", "liberation sans", "dejavu sans", nullptr };
    static const char *const dw_georgia[] = { "gelasio", nullptr };
    static const char *const dw_dejavu[] = { "dejavu sans", nullptr };
    static const char *const dw_ar[] = { "noto naskh arabic", "noto sans arabic", "amiri", "dejavu sans", nullptr };
    static const char *const dw_he[] = { "noto sans hebrew", "noto serif hebrew", "noto rashi hebrew", "liberation sans", "dejavu sans", nullptr };
    struct wanted { const char *name, *lang = nullptr; const char *const *hosts = nullptr; };
    std::vector<wanted> windows_families = {
        { "Segoe UI", nullptr, dw_segoe }, { "Arial", nullptr, dw_sans }, { "Times New Roman", nullptr, dw_serif },
        { "Courier New", nullptr, dw_mono }, { "Tahoma", nullptr, dw_dejavu }, { "Verdana", nullptr, dw_dejavu },
        { "Calibri", nullptr, dw_calibri }, { "Cambria", nullptr, dw_cambria }, { "Consolas" },
        { "Georgia", nullptr, dw_georgia }, { "Trebuchet MS" }, { "Microsoft Sans Serif", nullptr, dw_sans },
        { "Segoe UI Emoji" }, { "Segoe UI Symbol", nullptr, dw_dejavu }, { "Lucida Console" },
        { "Arabic Typesetting", "ar", dw_ar }, { "David", "he", dw_he },
        { "Arial Black" }, { "Comic Sans MS" }, { "Impact" },
        { "Segoe UI Variable", nullptr, dw_segoe }, { "Segoe UI Semibold", nullptr, dw_segoe },
        { "Segoe Print" }, { "Palatino Linotype" }, { "Book Antiqua" }, { "Garamond" } };
    for (const tt_ea_font &f : tt_ea_fonts) windows_families.push_back({ f.name, f.lang, f.hosts });
    std::unordered_map<const char *const *, int> stand_ins;   /* hosts -> the family found for them */
    std::unordered_map<std::string, int> installed;   /* ASCII family names, lowercased -> index */
    for (size_t i = 0; i < c->families.size(); i++) {
        std::string n; bool ascii = true;
        for (char16_t ch : c->families[i].name) { if (ch >= 0x80) ascii = false; n += (char)tt_ascii_tolower((uint32_t)(ch & 0x7F)); }
        if (ascii) installed.emplace(n, (int)i);
    }
    for (const wanted &want : windows_families) {
        const char *const wf = want.name;
        if (c->find_family(W(wf)) >= 0) continue;
        int target = -1;
        const char *const alias_lang = want.lang;
        if (want.hosts) {
            if (auto it = stand_ins.find(want.hosts); it != stand_ins.end()) target = it->second;
            for (const char *const *p = want.hosts; target < 0 && *p; p++) target = c->find_family(W(*p));
            if (target >= 0) stand_ins[want.hosts] = target;
        }
        /* the first installed family of fontconfig's substitution list: what FcFontMatch picks for
         * the family, without scoring every font (30 matches cost ~13 ms of every start) */
        if (target < 0) {
            FcPattern *q = FcNameParse((const FcChar8 *)wf);
            if (alias_lang) FcPatternAddString(q, FC_LANG, (const FcChar8 *)alias_lang);
            FcConfigSubstitute(NULL, q, FcMatchPattern); FcDefaultSubstitute(q);
            FcChar8 *fam = NULL;
            for (int k = 0; target < 0 && FcPatternGetString(q, FC_FAMILY, k, &fam) == FcResultMatch; k++) {
                std::string lf = (const char *)fam;
                bool ascii = true;
                for (char &ch : lf) { if ((unsigned char)ch >= 0x80) ascii = false; ch = (char)tt_ascii_tolower((unsigned char)ch); }
                if (!ascii) { target = c->find_family(W((const char *)fam)); continue; }
                auto it = installed.find(lf);
                if (it != installed.end()) target = it->second;
            }
            FcPatternDestroy(q);
        }
        if (target < 0) continue;
        /* Only alias "Segoe UI Emoji" when the target font actually has an OpenType CPAL color table */
        if (!strcmp(wf, "Segoe UI Emoji")) {
            bool has_cpal = false;
            for (int fi : c->families[target].fonts) {
                int fd = tt_open_regular_ro(c->fonts[fi].path.c_str());
                if (fd < 0) continue;
                uint8_t hdr[12];
                if (tt_pread_all(fd, hdr, 12, 0)) {
                    uint64_t off = 0;
                    if (!memcmp(hdr, "ttcf", 4)) {
                        uint8_t o4[4];
                        if (tt_pread_all(fd, o4, 4, 12)) off = ((uint64_t)o4[0] << 24) | ((uint64_t)o4[1] << 16) | ((uint64_t)o4[2] << 8) | o4[3];
                        if (!off || !tt_pread_all(fd, hdr, 12, off)) off = UINT64_MAX;
                    }
                    if (off != UINT64_MAX) {
                        uint16_t nt = (uint16_t)((hdr[4] << 8) | hdr[5]);
                        uint8_t chunk[512];
                        uint64_t pos = off + 12u;
                        for (uint32_t ti = 0; ti < nt; ) {
                            uint32_t batch = nt - ti;
                            if (batch > sizeof(chunk) / 16u) batch = sizeof(chunk) / 16u;
                            ssize_t got = tt_pread_some(fd, chunk, (size_t)batch * 16u, pos);
                            if (got < 16) break;
                            uint32_t recs = (uint32_t)(got / 16);
                            for (uint32_t ri = 0; ri < recs; ri++) {
                                if (!memcmp(chunk + ri * 16u, "CPAL", 4)) { has_cpal = true; break; }
                            }
                            if (has_cpal || recs < batch) break;
                            ti += recs;
                            pos += (uint64_t)recs * 16u;
                        }
                    }
                }
                close(fd);
                if (has_cpal) break;
            }
            if (!has_cpal) continue;
        }
        FamilyEntry alias{ W(wf), {} };
        int fam_idx = (int)c->families.size();
        bool reg_bold_only = !strcmp(wf, "Tahoma") || alias_lang != nullptr;
        auto add_alias_faces = [&](bool filter_weights) {
            for (int fi : std::vector<int>(c->families[target].fonts)) {
                FontEntry e = c->fonts[fi];
                if (filter_weights && (e.style != 0 || (e.weight != 400 && e.weight != 700))) continue;
                e.family = W(wf); e.family_idx = fam_idx;
                e.full_name = (e.weight == 400 && e.style == 0 && e.stretch == 5) ? e.family : (e.family + u" " + e.face_name);
                alias.fonts.push_back((int)c->fonts.size());
                c->fonts.push_back(e);
            }
        };
        add_alias_faces(reg_bold_only);
        if (alias.fonts.empty() && reg_bold_only) add_alias_faces(false);
        if (alias.fonts.empty()) continue;
        c->family_insert(lower_ascii_ws(alias.name), fam_idx);
        c->families.push_back(alias);
    }
    system_data = c;
    TT_TRACE("dwrite: %zu fonts in %zu families\n", c->fonts.size(), c->families.size());
}
CollectionData *system_collection(void) { pthread_once(&system_once, build_system); return system_data; }

/* DirectWrite's matching: closest stretch, then style (italic and oblique stand in for each other),
 * then weight (CSS rules: lighter first below 400, heavier first above 500) */
int match_font(const CollectionData *c, const FamilyEntry &f, int weight, int stretch, int style)
{
    int best = -1; int64_t best_score = 0;
    for (int fi : f.fonts) {
        const FontEntry &e = c->fonts[fi];
        int64_t s = llabs((int64_t)e.stretch - (int64_t)stretch) * 100000;
        if (e.style != style) s += (style == 0 || e.style == 0) ? 20000 : 10000;
        int64_t wd = (int64_t)e.weight - (int64_t)weight;
        if (weight < 400) s += wd <= 0 ? -wd : 1000 + wd;
        else if (weight > 500) s += wd >= 0 ? wd : 1000 - wd;
        else s += (e.weight >= weight && e.weight <= 500) ? wd : 2000 + llabs(wd);
        if (best < 0 || s < best_score) { best = fi; best_score = s; }
    }
    return best;
}
} // namespace

/* ================================================================== COM objects */

namespace {

struct LocalizedStrings final : tt::Com<LocalizedStrings, IDWriteLocalizedStrings> {
    std::vector<std::pair<ws, ws>> items;   /* locale, string */
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDWriteLocalizedStrings }); }
    UINT32 WINAPI GetCount() override { return (UINT32)items.size(); }
    HRESULT WINAPI FindLocaleName(const WCHAR *locale, UINT32 *index, BOOL *exists) override
    {
        if (!index || !exists) return E_INVALIDARG;
        *exists = FALSE; *index = 0xFFFFFFFF;
        std::u16string_view l = WV(locale);
        for (size_t i = 0; i < items.size(); i++) if (ieq(items[i].first, l)) { *index = (UINT32)i; *exists = TRUE; break; }
        return S_OK;
    }
    HRESULT WINAPI GetLocaleNameLength(UINT32 i, UINT32 *len) override
    {
        if (!len) return E_INVALIDARG;
        if (i >= items.size()) { *len = ~0u; return E_FAIL; }
        *len = (UINT32)items[i].first.size();
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetLocaleName(UINT32 i, WCHAR *buf, UINT32 size) override
    {
        if (i >= items.size()) { if (buf && size) buf[0] = 0; return E_FAIL; }
        return copy_out(items[i].first, buf, size);
    }
    HRESULT WINAPI GetStringLength(UINT32 i, UINT32 *len) override
    {
        if (!len) return E_INVALIDARG;
        if (i >= items.size()) { *len = ~0u; return E_FAIL; }
        *len = (UINT32)items[i].second.size();
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetString(UINT32 i, WCHAR *buf, UINT32 size) override
    {
        if (i >= items.size()) { if (buf && size) buf[0] = 0; return E_FAIL; }
        return copy_out(items[i].second, buf, size);
    }
};
IDWriteLocalizedStrings *strings_of(const ws &s)
{
    auto *l = new (std::nothrow) LocalizedStrings();
    if (!l) return nullptr;
    l->items.push_back({ u"en-us", s });
    return l;
}

struct MappedStream;
tt::FastRwLock local_stream_cache_lock;
using LocalStreamCacheMap = std::unordered_map<std::string, MappedStream *>;
static inline __attribute__((always_inline)) LocalStreamCacheMap &local_stream_cache()
{
    return ColdSingleton<LocalStreamCacheMap>::get();
}

/* local font files: key = { FILETIME last write; WCHAR windows_path[] } */
struct MappedStream final : tt::Com<MappedStream, IDWriteFontFileStream> {
    void *map = MAP_FAILED; size_t size = 0; int64_t mtime = 0;
    std::string cache_key;
    LONG m_refs = 1;
    bool try_addref()
    {
        LONG cur = __atomic_load_n(&m_refs, __ATOMIC_RELAXED);
        while (cur > 0) {
            if (__atomic_compare_exchange_n(&m_refs, &cur, cur + 1, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) return true;
        }
        return false;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&m_refs, 1, __ATOMIC_RELAXED); }
    static TT_COLD_FN uintptr_t release_cold(uintptr_t self_ptr, uintptr_t)
    {
        auto *self = (MappedStream *)self_ptr;
        if (!self->cache_key.empty()) {
            tt::ScopedFastWrLock l(local_stream_cache_lock);
            auto &m = local_stream_cache();
            auto it = m.find(self->cache_key);
            if (it != m.end() && it->second == self) m.erase(it);
        }
        delete self;
        return 0;
    }
    ULONG WINAPI TT_NOSP Release() override
    {
        LONG r = __atomic_sub_fetch(&m_refs, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COLD_CALL(release_cold, this, 0);
        return (ULONG)r;
    }
    ~MappedStream() { if (map != MAP_FAILED) munmap(map, size); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDWriteFontFileStream }); }
    HRESULT WINAPI ReadFileFragment(const void **start, UINT64 off, UINT64 n, void **ctx) override
    {
        if (!start || !ctx) return E_INVALIDARG;
        *ctx = NULL;
        if (off > size || n > size - off) { *start = NULL; return E_FAIL; }
        *start = (const uint8_t *)map + off;
        return S_OK;
    }
    void WINAPI ReleaseFileFragment(void *) override {}
    HRESULT WINAPI GetFileSize(UINT64 *s) override { if (!s) return E_INVALIDARG; *s = size; return S_OK; }
    HRESULT WINAPI GetLastWriteTime(UINT64 *t) override { if (!t) return E_INVALIDARG; *t = (UINT64)mtime; return S_OK; }
};
/* the host path of a local file by the Windows path in its key: converting that back can fail (a folder "R.E.M." loses its last
 * dot, a ':' in a name is another path). Under local_stream_cache_lock */
using LocalPathsMap = std::unordered_map<ws, std::string>;
static inline __attribute__((always_inline)) LocalPathsMap &local_paths() { return ColdSingleton<LocalPathsMap>::get(); }
int64_t file_time(const struct stat &st) { return (int64_t)tt_unix_timespec_to_ft100(st.st_mtim); }
std::string key_to_unix(const void *key, UINT32 size)
{
    if (!key || size < 8 + 2) return std::string();
    const WCHAR *p = (const WCHAR *)((const uint8_t *)key + 8);
    size_t max_w = (size_t)(size - 8) / 2;
    size_t wlen = 0;
    while (wlen < max_w && p[wlen]) wlen++;
    {
        size_t wbytes = 0;
        if (!tt::checked_mul(wlen + 1, sizeof(char16_t), &wbytes) || !tt::try_alloc_probe(wbytes))
            return std::string();
        ws w(wlen, 0);
        if (wlen) memcpy(w.data(), p, wlen * sizeof(char16_t));
        tt::ScopedFastRdLock l(local_stream_cache_lock);
        auto it = local_paths().find(w);
        if (it != local_paths().end() && !access(it->second.c_str(), F_OK)) return it->second;
    }
    if (wlen > (size_t)INT_MAX) return std::string();
    int ulen = (wlen == max_w && max_w > 0) ? (int)(max_w - 1) : (int)wlen;
    char *u = tt_w2u(p, ulen), *x = tt_win_to_unix(u); free(u);
    std::string r;
    if (x) {
        size_t xl = strlen(x), probe = 0;
        if (tt::checked_add(xl, (size_t)1, &probe) && tt::try_alloc_probe(probe))
            r.assign(x, xl);
        free(x);
    }
    return r;
}
struct LocalLoader final : tt::Com<LocalLoader, IDWriteLocalFontFileLoader> {
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDWriteFontFileLoader, &IID_IDWriteLocalFontFileLoader }); }
    ULONG WINAPI AddRef() override { return 2; }   /* one per process */
    ULONG WINAPI Release() override { return 1; }
    HRESULT WINAPI CreateStreamFromKey(const void *key, UINT32 size, IDWriteFontFileStream **stream) override
    {
        if (!stream || !tt_mem_writable(stream, sizeof *stream)) return E_INVALIDARG;
        *stream = NULL;
        if (key && size && !tt_mem_readable(key, size)) return E_INVALIDARG;
        std::string ckey;
        if (key && size) {
            size_t probe = 0;
            if (!tt::checked_add((size_t)size, (size_t)1, &probe) || !tt::try_alloc_probe(probe))
                return E_OUTOFMEMORY;
            ckey.assign((const char *)key, (size_t)size);
        }
        if (!ckey.empty()) {
            MappedStream *cached = nullptr;
            {
                tt::ScopedFastRdLock l(local_stream_cache_lock);
                auto &m = local_stream_cache();
                auto it = m.find(ckey);
                if (it != m.end() && it->second->try_addref()) cached = it->second;
            }
            if (cached) {
                if (!tt_poke(stream, static_cast<IDWriteFontFileStream *>(cached))) { cached->Release(); return E_INVALIDARG; }
                return S_OK;
            }
        }
        std::string path = key_to_unix(ckey.data(), (UINT32)ckey.size());
        int fd = path.empty() ? -1 : tt_open_eintr(path.c_str(), O_RDONLY | O_NONBLOCK | O_CLOEXEC);
        if (fd < 0) return DWRITE_E_FILENOTFOUND;
        struct stat st{};
        if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0 || (uint64_t)st.st_size > (uint64_t)SIZE_MAX) {
            close(fd);
            return DWRITE_E_FILENOTFOUND;
        }
        auto *s = new (std::nothrow) MappedStream();
        if (!s) { close(fd); return E_OUTOFMEMORY; }
        s->size = (size_t)st.st_size; s->mtime = file_time(st);
        s->map = s->size ? tt_vm_mmap_user(s->size, PROT_READ, MAP_PRIVATE, fd, 0) : MAP_FAILED;
        close(fd);
        if (s->size && s->map == MAP_FAILED) { s->Release(); return E_FAIL; }
        if (!ckey.empty()) {
            MappedStream *existing = nullptr;
            bool cache_oom = false;
            {
                tt::ScopedFastWrLock l(local_stream_cache_lock);
                auto &m = local_stream_cache();
                auto it = m.find(ckey);
                if (it != m.end() && it->second->try_addref()) {
                    existing = it->second;
                } else {
                    size_t key_b = 0;
                    if (it == m.end() &&
                        (!tt::checked_add(ckey.size(), (size_t)1u, &key_b) ||
                         !tt::try_hash_insert_probe(m, key_b))) {
                        cache_oom = true;
                    } else {
                        s->cache_key = std::move(ckey);
                        if (it != m.end()) it->second = s;
                        else m.emplace(s->cache_key, s);
                    }
                }
            }
            if (cache_oom) { delete s; return E_OUTOFMEMORY; }
            if (existing) {
                delete s;
                if (!tt_poke(stream, static_cast<IDWriteFontFileStream *>(existing))) { existing->Release(); return E_INVALIDARG; }
                return S_OK;
            }
        }
        if (!tt_poke(stream, static_cast<IDWriteFontFileStream *>(s))) { s->Release(); return E_INVALIDARG; }
        return S_OK;
    }
    /* the characters of a key's path: a key of the program may have no NUL */
    static UINT32 path_length(const void *key, UINT32 size)
    {
        const WCHAR *p = (const WCHAR *)((const uint8_t *)key + 8);
        UINT32 n = 0;
        while (n < (size - 8) / 2 && p[n]) n++;
        return n;
    }
    HRESULT WINAPI GetFilePathLengthFromKey(const void *key, UINT32 size, UINT32 *len) override
    {
        if (!key || size < 10 || !len) return E_INVALIDARG;
        *len = path_length(key, size);
        return S_OK;
    }
    HRESULT WINAPI GetFilePathFromKey(const void *key, UINT32 size, WCHAR *path, UINT32 len) override
    {
        if (!key || size < 10) return E_INVALIDARG;
        return copy_out(ws((const char16_t *)((const uint8_t *)key + 8), path_length(key, size)), path, len);
    }
    HRESULT WINAPI GetLastWriteTimeFromKey(const void *key, UINT32 size, int64_t *t) override
    {
        if (!key || size < 8 || !t) return E_INVALIDARG;
        memcpy(t, key, 8);
        return S_OK;
    }
};
LocalLoader local_loader;

/* built-in memory loader for GDI AddFontMemResourceEx fonts opened via CreateFontFaceFromHdc */
struct MemBlob {   /* tt_heap_alloc: guest-accessible <2 GiB on non-LAA i386 */
    uint8_t *p = nullptr;
    size_t n = 0;
    MemBlob() = default;
    MemBlob(const MemBlob &) = delete;
    MemBlob &operator=(const MemBlob &) = delete;
    ~MemBlob() { if (p) tt_heap_free(p); }
    uint8_t *data() const { return p; }
    size_t size() const { return n; }
};
struct GdiMemStream final : tt::Com<GdiMemStream, IDWriteFontFileStream> {
    std::shared_ptr<MemBlob> bytes;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDWriteFontFileStream }); }
    HRESULT WINAPI ReadFileFragment(const void **start, UINT64 off, UINT64 n, void **ctx) override
    {
        if (!start || !ctx) return E_INVALIDARG;
        *ctx = NULL;
        if (!bytes || off > bytes->size() || n > bytes->size() - off) { *start = NULL; return E_FAIL; }
        *start = bytes->data() + off;
        *ctx = (void *)*start;
        return S_OK;
    }
    void WINAPI ReleaseFileFragment(void *) override {}
    HRESULT WINAPI GetFileSize(UINT64 *s) override { if (!s) return E_INVALIDARG; *s = bytes ? bytes->size() : 0; return S_OK; }
    HRESULT WINAPI GetLastWriteTime(UINT64 *t) override { if (!t) return E_INVALIDARG; return E_NOTIMPL; }
};
struct GdiMemLoader final : tt::Com<GdiMemLoader, IDWriteFontFileLoader> {
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    uint32_t next_id = 1;
    size_t next_prune_at = 64;
    std::unordered_map<uint32_t, std::weak_ptr<MemBlob>> entries;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDWriteFontFileLoader }); }
    ULONG WINAPI AddRef() override { return 2; }
    ULONG WINAPI Release() override { return 1; }
    uint32_t add(const std::shared_ptr<MemBlob> &data, uint32_t preferred_id = 0)
    {
        tt::SysvScopedLock l(lock);
        if (entries.size() >= next_prune_at) {
            for (auto it = entries.begin(); it != entries.end(); )
                it = it->second.expired() ? entries.erase(it) : std::next(it);
            size_t sz = entries.size();
            next_prune_at = std::max<size_t>(64, sz < SIZE_MAX / 2 ? sz * 2 : SIZE_MAX);
        }
        uint32_t id = preferred_id;
        if (!id) {
            id = next_id++;
            if (!id) id = next_id++;
        }
        if (entries.find(id) == entries.end() && !tt::try_hash_insert_probe(entries))
            return 0;
        entries[id] = data;
        return id;
    }
    HRESULT WINAPI TT_NOSP CreateStreamFromKey(const void *key, UINT32 size, IDWriteFontFileStream **stream) override
    {
        if (!stream || !tt_poke(stream, (IDWriteFontFileStream *)NULL)) return E_INVALIDARG;
        uint32_t id = 0;
        if (!key || size != sizeof(uint32_t) || !tt_peek_copy(&id, key, sizeof id)) return E_INVALIDARG;
        std::shared_ptr<MemBlob> data;
        {
            tt::SysvScopedLock l(lock);
            auto it = entries.find(id);
            if (it != entries.end()) data = it->second.lock();
        }
        auto *s = new (std::nothrow) GdiMemStream();
        if (!s) return E_OUTOFMEMORY;
        s->bytes = std::move(data);
        if (!tt_poke(stream, static_cast<IDWriteFontFileStream *>(s))) { s->Release(); return E_INVALIDARG; }
        return S_OK;
    }
};
GdiMemLoader gdi_mem_loader;

tt::FastRwLock custom_stream_face_lock;
size_t custom_stream_faces_next_prune = 128;
struct CustomFaceKey {
    IDWriteFontFileLoader *loader;
    std::string key;
    int index;
    bool operator==(const CustomFaceKey &o) const { return loader == o.loader && index == o.index && key == o.key; }
};
struct CustomFaceKeyHash {
    size_t operator()(const CustomFaceKey &k) const
    {
        return std::hash<void *>()(k.loader) ^ std::hash<std::string>()(k.key) ^ ((size_t)k.index * 2654435761u);
    }
};
using CustomStreamFaceMap = std::unordered_map<CustomFaceKey, std::weak_ptr<FaceData>, CustomFaceKeyHash>;
static inline __attribute__((always_inline)) CustomStreamFaceMap &custom_stream_faces()
{
    return ColdSingleton<CustomStreamFaceMap>::get();
}
std::shared_ptr<FaceData> open_custom_stream_face(IDWriteFontFileLoader *ldr, const void *key, UINT32 key_size, int index, HRESULT *out_hr)
{
    if (!tt_probe_com_iface(ldr, 4, true)) {
        if (out_hr) *out_hr = E_INVALIDARG;
        return nullptr;
    }
    std::string key_snap;
    if (key && key_size) {
        if (!tt_mem_readable(key, key_size)) {
            if (out_hr) *out_hr = E_INVALIDARG;
            return nullptr;
        }
        if (!tt::try_str_reserve(key_snap, key_size)) {
            if (out_hr) *out_hr = E_OUTOFMEMORY;
            return nullptr;
        }
        key_snap.resize(key_size);
        if (!tt_peek_copy(&key_snap[0], key, key_size)) {
            if (out_hr) *out_hr = E_INVALIDARG;
            return nullptr;
        }
    }
    struct StreamFaceHold { CustomFaceKey ck; std::shared_ptr<FaceData> d; };
    auto *hold = new (std::nothrow) StreamFaceHold{ { ldr, std::move(key_snap), index }, {} };
    if (!hold) {
        if (out_hr) *out_hr = E_OUTOFMEMORY;
        return nullptr;
    }
    std::unique_ptr<StreamFaceHold> hold_own(hold);
    tt::UnwindUndo hold_undo(hold, [](void *hp) { delete static_cast<StreamFaceHold *>(hp); });
    {
        tt::ScopedFastRdLock l(custom_stream_face_lock);
        auto &m = custom_stream_faces();
        auto it = m.find(hold->ck);
        if (it != m.end()) {
            if (auto sp = it->second.lock()) return sp;
        }
    }
    IDWriteFontFileStream *s = NULL;
    HRESULT hr;   /* (the program's loader and stream, reached from a text layout under its lock too: a tt::CallOut for each call) */
    {
        void *gkey = nullptr;
        if (!hold->ck.key.empty()) {
            gkey = tt_heap_alloc(hold->ck.key.size(), false);
            if (!gkey) { if (out_hr) *out_hr = E_OUTOFMEMORY; return nullptr; }
            memcpy(gkey, hold->ck.key.data(), hold->ck.key.size());
        }
        tt::UnwindUndo gkey_undo(gkey, [](void *kp) { if (kp) tt_heap_free(kp); });
        { tt::CallOut app; hr = ldr->CreateStreamFromKey(gkey, key_size, &s); }
        gkey_undo.end();
        if (gkey) tt_heap_free(gkey);
    }
    if (FAILED(hr) || !s) {
        if (s) dwrite_release_safe(s);
        if (out_hr) *out_hr = FAILED(hr) ? hr : DWRITE_E_FILENOTFOUND;
        return nullptr;
    }
    if (!tt_probe_com_iface(s, 7, true)) {
        dwrite_release_safe(s);
        if (out_hr) *out_hr = E_INVALIDARG;
        return nullptr;
    }
    UINT64 size = 0; const void *p = NULL; void *ctx = NULL;
    {
        tt::UnwindUndo s_undo(s, [](void *sp) { dwrite_release_safe((IDWriteFontFileStream *)sp); });
        { tt::CallOut app; if (s->GetFileSize(&size)) size = 0; }
        if (size && size <= (UINT64)INT32_MAX) { tt::CallOut app; if (s->ReadFileFragment(&p, 0, size, &ctx)) p = NULL; }
        if (p) {
            hold->d = open_face_memory(p, (size_t)size, index, out_hr);
            tt::CallOut app;
            s->ReleaseFileFragment(ctx);
        }
        s_undo.end();
    }
    dwrite_release_safe(s);
    if (hold->d) {
        tt::ScopedFastWrLock l(custom_stream_face_lock);
        auto &m = custom_stream_faces();
        if (m.size() >= custom_stream_faces_next_prune) {
            for (auto it = m.begin(); it != m.end(); )
                it = it->second.expired() ? m.erase(it) : std::next(it);
            size_t sz = m.size();
            custom_stream_faces_next_prune = std::max<size_t>(128, sz < SIZE_MAX / 2 ? sz * 2 : SIZE_MAX);
        }
        auto it = m.find(hold->ck);
        if (it != m.end()) {
            if (auto sp = it->second.lock()) return sp;
        }
        m[std::move(hold->ck)] = hold->d;
    }
    return std::move(hold->d);
}

struct FontKey {
    uint8_t *p = nullptr;
    size_t n = 0;
    FontKey() = default;
    FontKey(const FontKey &) = delete;
    FontKey &operator=(const FontKey &) = delete;
    FontKey(FontKey &&o) noexcept : p(o.p), n(o.n) { o.p = nullptr; o.n = 0; }
    FontKey &operator=(FontKey &&o) noexcept
    {
        if (this != &o) { if (p) tt_heap_free(p); p = o.p; n = o.n; o.p = nullptr; o.n = 0; }
        return *this;
    }
    ~FontKey() { if (p) tt_heap_free(p); }
    const uint8_t *data() const { return p; }
    uint8_t *mut_data() { return p; }
    size_t size() const { return n; }
    bool empty() const { return n == 0; }
    bool alloc(size_t sz)
    {
        if (!sz) { if (p) tt_heap_free(p); p = nullptr; n = 0; return true; }
        auto *b = (uint8_t *)tt_heap_alloc(sz, false);
        if (!b) return false;
        if (p) tt_heap_free(p);
        p = b;
        n = sz;
        return true;
    }
    bool copy_from(const void *src, size_t sz)
    {
        if (!alloc(sz)) return false;
        if (sz) memcpy(p, src, sz);
        return true;
    }
    bool peek_from(const void *src, size_t sz, bool *bad_mem)
    {
        *bad_mem = false;
        if (!alloc(sz)) return false;
        if (sz && !tt_peek_copy(p, src, sz)) { tt_heap_free(p); p = nullptr; n = 0; *bad_mem = true; return false; }
        return true;
    }
};

struct FontFile final : tt::LiveCom<FontFile, IDWriteFontFile> {
    FontKey key;
    CallOutPtr<IDWriteFontFileLoader> loader;    /* null: the local loader */
    std::string unix_path;                       /* local files */
    std::shared_ptr<MemBlob> mem_pin; /* keeps GdiMemLoader entry alive */
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDWriteFontFile }); }
    HRESULT WINAPI GetReferenceKey(const void **k, UINT32 *size) override { if (!k || !size) return E_INVALIDARG; *k = key.data(); *size = (UINT32)key.size(); return S_OK; }
    HRESULT WINAPI GetLoader(IDWriteFontFileLoader **l) override
    {
        if (!l || !tt_mem_writable(l, sizeof *l)) return E_INVALIDARG;
        *l = NULL;
        tt::SelfPin<FontFile> self_pin(this);
        IDWriteFontFileLoader *p = loader ? loader.get() : (IDWriteFontFileLoader *)&local_loader;
        if (!dwrite_addref_safe(p)) return E_INVALIDARG;
        if (!tt_poke(l, p)) { dwrite_release_safe(p); return E_INVALIDARG; }
        return S_OK;
    }
    /* the face for index i: local files open directly, others are read through their stream */
    std::shared_ptr<FaceData> face(int index, HRESULT *out_hr = nullptr)
    {
        if (out_hr) *out_hr = S_OK;
        if (!unix_path.empty()) return open_face_file(unix_path, index);
        IDWriteFontFileLoader *ldr = loader ? loader.get() : (IDWriteFontFileLoader *)&local_loader;
        return open_custom_stream_face(ldr, key.data(), (UINT32)key.size(), index, out_hr);
    }
    HRESULT WINAPI Analyze(BOOL *supported, int *file_type, int *face_type, UINT32 *faces) override
    {
        if (!supported || !file_type || !face_type || !faces ||
            !tt_mem_writable(supported, sizeof *supported) || !tt_mem_writable(file_type, sizeof *file_type) ||
            !tt_mem_writable(face_type, sizeof *face_type) || !tt_mem_writable(faces, sizeof *faces))
            return E_INVALIDARG;
        *supported = FALSE; *file_type = 0; *face_type = 6 /* DWRITE_FONT_FACE_TYPE_UNKNOWN */; *faces = 0;
        tt::SelfPin<FontFile> self_pin(this);
        HRESULT shr = S_OK;
        auto d = face(0, &shr);
        if (!d) return FAILED(shr) ? shr : S_OK;
        BOOL sup = FALSE; int ft = 0, facet = 6; UINT32 nf = 0;
        {
            tt::SysvScopedLock l(d->lock);
            bool collection = d->face->num_faces > 1;
            sup = (d->face->face_flags & FT_FACE_FLAG_SFNT) != 0;
            if (sup) {
                const char *fmt = FT_Get_Font_Format(d->face);
                bool is_cff = fmt && !strcmp(fmt, "CFF");
                ft = collection ? 4 /* TRUETYPE_COLLECTION */ : is_cff ? 1 /* CFF */ : 2 /* TRUETYPE */;
                facet = collection ? 2 /* TRUETYPE_COLLECTION */ : is_cff ? 0 /* CFF */ : 1 /* TRUETYPE */;
                nf = (UINT32)d->face->num_faces;
            }
        }
        if (!tt_poke(supported, sup)) return E_INVALIDARG;
        if (!sup) return S_OK;
        if (!tt_poke(file_type, ft) || !tt_poke(face_type, facet) || !tt_poke(faces, nf)) return E_INVALIDARG;
        return S_OK;
    }
};
tt::ComPtr<FontFile> as_font_file(IDWriteFontFile *f)
{
    return FontFile::live().acquire(f);
}
std::shared_ptr<FaceData> open_font_file_face(IDWriteFontFile *file, int index, HRESULT *out_hr = nullptr)
{
    if (out_hr) *out_hr = S_OK;
    if (!file) return nullptr;
    if (auto ff = as_font_file(file)) return ff->face(index, out_hr);
    if (!tt_probe_com_iface(file, 6, true)) return nullptr;
    const void *key = NULL; UINT32 key_size = 0;
    HRESULT hr;
    { tt::CallOut app; hr = file->GetReferenceKey(&key, &key_size); }
    if (FAILED(hr) || (key_size && !key)) return nullptr;
    IDWriteFontFileLoader *loader = NULL;
    { tt::CallOut app; hr = file->GetLoader(&loader); }
    if (FAILED(hr) || !loader) { if (loader) dwrite_release_safe(loader); return nullptr; }
    std::shared_ptr<FaceData> d;
    {
        tt::UnwindUndo ldr_undo(loader, [](void *lp) { dwrite_release_safe((IDWriteFontFileLoader *)lp); });
        d = open_custom_stream_face(loader, key, key_size, index, out_hr);
        ldr_undo.end();
    }
    dwrite_release_safe(loader);
    return d;
}
IDWriteFontFile *local_file(const std::string &unix_path)
{
    struct stat st;
    if (stat(unix_path.c_str(), &st)) return NULL;
    auto *f = new (std::nothrow) FontFile();
    if (!f) return NULL;
    f->unix_path = unix_path;
    char *w = tt_unix_to_win(unix_path.c_str());
    ws wp = W(w); free(w);
    if (!f->key.alloc(8 + (wp.size() + 1) * 2)) { f->Release(); return NULL; }
    int64_t t = file_time(st);
    memcpy(f->key.mut_data(), &t, 8);
    memcpy(f->key.mut_data() + 8, wp.c_str(), (wp.size() + 1) * 2);
    { tt::ScopedFastWrLock l(local_stream_cache_lock); local_paths()[wp] = unix_path; }
    f->publish();
    return f;
}

int host_fc_rgba_val = -1;
pthread_once_t host_fc_rgba_once = PTHREAD_ONCE_INIT;
void init_host_fc_rgba()
{
    gdi_text_init();
    int rgba = FC_RGBA_UNKNOWN;
    if (FcPattern *pat = FcPatternCreate()) {
        FcConfigSubstitute(NULL, pat, FcMatchPattern);
        FcDefaultSubstitute(pat);
        FcConfigSubstitute(NULL, pat, FcMatchFont);
        int v = FC_RGBA_UNKNOWN;
        if (FcPatternGetInteger(pat, FC_RGBA, 0, &v) == FcResultMatch) rgba = v;
        FcPatternDestroy(pat);
    }
    host_fc_rgba_val = rgba;
}

struct RenderingParams final : tt::Com<RenderingParams, IDWriteRenderingParams3> {
    FLOAT gamma = 1.8f, contrast = 0.5f, gray_contrast = 1.0f, cleartype = 1.0f; int geometry = 1 /* RGB */, mode = 0, grid_fit = 0 /* DEFAULT: the face recommends one */;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDWriteRenderingParams, &IID_IDWriteRenderingParams1, &IID_IDWriteRenderingParams2, &IID_IDWriteRenderingParams3 }); }
    FLOAT WINAPI GetGamma() override { return gamma; }
    FLOAT WINAPI GetEnhancedContrast() override { return contrast; }
    FLOAT WINAPI GetClearTypeLevel() override { return cleartype; }
    int WINAPI GetPixelGeometry() override { return geometry; }
    int WINAPI GetRenderingMode() override { return mode == 7 ? 5 /* NATURAL_SYMMETRIC */ : mode; }
    FLOAT WINAPI GetGrayscaleEnhancedContrast() override { return gray_contrast; }
    int WINAPI GetGridFitMode() override { return grid_fit; }
    DWRITE_RENDERING_MODE1_ WINAPI GetRenderingMode1() override { return (DWRITE_RENDERING_MODE1_)mode; }
};

void face_metrics(FaceData *d, DWRITE_FONT_METRICS1_ *m, FaceReadCache *rc = nullptr)
{
    if (!m) return;
    std::shared_ptr<FaceReadCache> hold;
    if (!rc) { hold = face_read_cache_get(d); rc = hold.get(); }
    if (rc && rc->have_metrics1.load(std::memory_order_acquire)) {
        tt_poke_struct(m, rc->metrics1);
        return;
    }
    DWRITE_FONT_METRICS1_ out = {};
    face_metrics_compute(d, &out.base, rc);
    dwrite_metrics1(d, &out);
    if (rc) {
        tt::ScopedFastWrLock wl(rc->rw);
        if (!rc->have_metrics1.load(std::memory_order_relaxed)) {
            rc->metrics1 = out;
            rc->have_metrics1.store(true, std::memory_order_release);
        }
    }
    tt_poke_struct(m, out);
}
/* device pixels per DIP along the axis a transform turns into (dx, dy) */
double axis_scale(FLOAT ppd, FLOAT dx, FLOAT dy) { double m = hypot(dx, dy); return m > 0 ? ppd * m : ppd; }
static HRESULT WINAPI __attribute__((noinline)) dwrite_recommended_mode_slow(
    FaceData *d, FLOAT em, FLOAT dpi_x, FLOAT dpi_y, const DWRITE_MATRIX_ *t, int threshold, int measuring,
    IDWriteRenderingParams *params, bool try_v3, int *mode, int *grid_fit)
{
    if (params && FAILED(dwrite_params_modes(params, try_v3, mode, grid_fit))) return E_INVALIDARG;
    double ppem = (double)em * std::max(dpi_x, dpi_y) / 96;
    if (t) ppem *= std::max(axis_scale(1, t->m11, t->m12), axis_scale(1, t->m21, t->m22));
    dwrite_recommended_mode(d, ppem, threshold == 1, measuring, mode, grid_fit);
    return S_OK;
}
/* advances as GetGdiCompatibleGlyphPlacements gives them (whole pixels), in design units; 0 at size 0 */
struct GdiWidth {
    double exact, ppem, upem;
    bool init(IDWriteFontFace *face, FLOAT em, FLOAT ppd, const DWRITE_MATRIX_ *t, BOOL natural)
    {
        exact = em * (t ? axis_scale(ppd, t->m11, t->m12) : ppd);
        if (!(em >= 0) || !(ppd > 0) || !isfinite(exact)) return false;
        ppem = natural ? exact : std::max(1.0, floor(exact + 0.5));
        DWRITE_FONT_METRICS_ m; face->GetMetrics(&m);
        upem = m.designUnitsPerEm;
        return true;
    }
    INT32 fit(INT32 v) const
    {
        return exact > 0 ? (INT32)std::clamp(floor(floor(v * ppem / upem + 0.5) * upem / exact + 0.5), (double)INT32_MIN, (double)INT32_MAX) : 0;
    }
};

/* a loaded glyph's vertical metrics in design units: the font's vmtx (FreeType's), else the em box of the
 * ascent and descent with the origin at the ascent, as Windows synthesises them. vorg_y is y-up from the baseline. */
struct VMetrics { INT32 advance, tsb, vorg_y; };
VMetrics vertical_metrics(FT_Face f, const DWRITE_FONT_METRICS_ &fm)
{
    const FT_Glyph_Metrics &gm = f->glyph->metrics;
    if (FT_HAS_VERTICAL(f)) return { (INT32)gm.vertAdvance, (INT32)gm.vertBearingY, (INT32)(gm.vertBearingY + gm.horiBearingY) };
    return { (INT32)(fm.ascent + fm.descent), (INT32)(fm.ascent - gm.horiBearingY), (INT32)fm.ascent };
}

/* ---- font faces ---- */
struct FontFace;
using FontFaceLiveSet = tt::LiveSet<FontFace, IDWriteFontFace>;
static inline __attribute__((always_inline)) FontFaceLiveSet &font_face_live()
{
    return ColdSingleton<FontFaceLiveSet>::get();
}
tt::FastRwLock font_face_cache_lock;
struct FaceCacheKey {
    FaceData *data;
    int sims;
    ws win32_family;
    bool operator==(const FaceCacheKey &o) const { return data == o.data && sims == o.sims && win32_family == o.win32_family; }
};
struct FaceCacheKeyHash {
    size_t operator()(const FaceCacheKey &k) const
    {
        return std::hash<void *>()(k.data) ^ ((size_t)k.sims * 2654435761u) ^ (std::hash<ws>()(k.win32_family) * 1099511628211ull);
    }
};
using FontFaceCacheMap = std::unordered_map<FaceCacheKey, FontFace *, FaceCacheKeyHash>;
static inline __attribute__((always_inline)) FontFaceCacheMap &font_face_cache()
{
    return ColdSingleton<FontFaceCacheMap>::get();
}
pthread_mutex_t g_glyph_img_ctx_lock = PTHREAD_MUTEX_INITIALIZER;

struct FontFace final : tt::Com<FontFace, IDWriteFontFace7> {
    std::shared_ptr<FaceData> data;
    std::shared_ptr<FaceReadCache> rcache;
    std::vector<CallOutPtr<IDWriteFontFile>> files;
    UINT32 index = 0; int sims = 0, type = 1;
    std::string unix_path;   /* identity for GetFontFromFontFace (local files) */
    ws win32_family;         /* Win32 family name when created from an alias Font */
    std::vector<DWRITE_FONT_AXIS_VALUE_> axis_values;
    std::vector<DWRITE_FONT_AXIS_VALUE_> ref_axis_values;
    bool has_variations = false;
    bool cached = false;
    LONG f_refs = 1;
    bool try_addref()
    {
        LONG cur = __atomic_load_n(&f_refs, __ATOMIC_ACQUIRE);
        while (cur > 0) {
            if (__atomic_compare_exchange_n(&f_refs, &cur, cur + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) return true;
        }
        return false;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&f_refs, 1, __ATOMIC_ACQ_REL); }
    static TT_COLD_FN uintptr_t release_cold(uintptr_t self_ptr, uintptr_t)
    {
        auto *self = (FontFace *)self_ptr;
        font_face_live().remove(self);
        delete self;
        return 0;
    }
    ULONG WINAPI TT_NOSP Release() override
    {
        LONG n = __atomic_sub_fetch(&f_refs, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(n == 0, 0)) TT_COLD_CALL(release_cold, this, 0);
        return (ULONG)n;
    }
    FontFace()
    {
        face_ref_.p = this;
    }
    ~FontFace()
    {
        font_face_live().remove(this);
        if (cached && data) {
            tt::ScopedFastWrLock l(font_face_cache_lock);
            auto &m = font_face_cache();
            auto it = m.find({ data.get(), sims, win32_family });
            if (it != m.end() && it->second == this) m.erase(it);
        }
    }
    struct FaceRefTearOff final : IDWriteFontFaceReference1 {
        FontFace *p = nullptr;
        HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override { return p->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return p->AddRef(); }
        ULONG WINAPI TT_NOSP Release() override { return p->Release(); }
        HRESULT WINAPI TT_NOSP CreateFontFace(IDWriteFontFace3 **fontface) override
        {
            if (!fontface) return E_INVALIDARG;
            return tt::com_publish(fontface, static_cast<IDWriteFontFace3 *>(p), p);
        }
        HRESULT WINAPI TT_NOSP CreateFontFaceWithSimulations(int simulations, IDWriteFontFace3 **fontface) override
        {
            if (!tt::com_clear(fontface)) return fontface ? E_POINTER : E_INVALIDARG;
            if ((simulations & ~3) != 0) return E_INVALIDARG;
            if (simulations == p->sims) return tt::com_publish(fontface, static_cast<IDWriteFontFace3 *>(p), p);
            return dwrite_create_face_from_file(p->files.empty() ? nullptr : p->files[0].get(), p->unix_path, p->index, simulations, fontface);
        }
        void std_axes(DWRITE_FONT_AXIS_VALUE_ out[4]) const
        {
            out[0] = { DWRITE_FONT_AXIS_TAG_WEIGHT_, (FLOAT)p->GetWeight() };
            out[1] = { DWRITE_FONT_AXIS_TAG_WIDTH_, dwrite_stretch_to_width(p->GetStretch()) };
            out[2] = { DWRITE_FONT_AXIS_TAG_ITALIC_, p->GetStyle() == 2 ? 1.0f : 0.0f };
            out[3] = { DWRITE_FONT_AXIS_TAG_SLANT_, p->GetStyle() == 1 ? -20.0f : 0.0f };
        }
        BOOL WINAPI Equals(IDWriteFontFaceReference *other) override
        {
            if (!other) return FALSE;
            if (other == this) return TRUE;
            DWRITE_FONT_AXIS_VALUE_ def[4];
            const DWRITE_FONT_AXIS_VALUE_ *ax = p->ref_axis_values.empty() ? def : p->ref_axis_values.data();
            UINT32 nax = p->ref_axis_values.empty() ? (std_axes(def), 4u) : (UINT32)p->ref_axis_values.size();
            IDWriteFontFaceReference1 *tmp = NULL;
            if (FAILED(dwrite_create_font_face_ref1(p->files.empty() ? nullptr : p->files[0].get(), p->unix_path, p->index, p->sims,
                ax, nax, &tmp)) || !tmp)
                return FALSE;
            tt::UnwindUndo tmp_undo(tmp, [](void *x) { static_cast<IDWriteFontFaceReference1 *>(x)->Release(); });
            BOOL eq = tmp->Equals(other);
            tmp_undo.end();
            tmp->Release();
            return eq;
        }
        UINT32 WINAPI GetFontFaceIndex() override { return p->index; }
        int WINAPI GetSimulations() override { return p->sims; }
        HRESULT WINAPI GetFontFile(IDWriteFontFile **fontfile) override
        {
            if (!fontfile || !tt_mem_writable(fontfile, sizeof *fontfile)) return E_INVALIDARG;
            *fontfile = NULL;
            if (!p->files.empty() && p->files[0]) {
                if (!dwrite_addref_safe(p->files[0].get())) return E_INVALIDARG;
                *fontfile = p->files[0].get();
                return S_OK;
            }
            IDWriteFontFile *lf = dwrite_local_file(p->unix_path);
            if (!lf) return DWRITE_E_FILENOTFOUND;
            *fontfile = lf;
            return S_OK;
        }
        UINT64 WINAPI GetLocalFileSize() override { return GetFileSize(); }
        UINT64 WINAPI GetFileSize() override
        {
            IDWriteFontFaceReference *tmp = NULL;
            if (FAILED(dwrite_create_font_face_ref(p->files.empty() ? nullptr : p->files[0].get(), p->unix_path, p->index, p->sims, &tmp)) || !tmp)
                return 0;
            tt::UnwindUndo tmp_undo(tmp, [](void *x) { static_cast<IDWriteFontFaceReference *>(x)->Release(); });
            UINT64 sz = tmp->GetFileSize();
            tmp_undo.end();
            tmp->Release();
            return sz;
        }
        HRESULT WINAPI GetFileTime(FILETIME *wt) override
        {
            if (!wt || !tt_mem_writable(wt, sizeof *wt)) return E_INVALIDARG;
            IDWriteFontFaceReference *tmp = NULL;
            if (FAILED(dwrite_create_font_face_ref(p->files.empty() ? nullptr : p->files[0].get(), p->unix_path, p->index, p->sims, &tmp)) || !tmp)
                return E_FAIL;
            tt::UnwindUndo tmp_undo(tmp, [](void *x) { static_cast<IDWriteFontFaceReference *>(x)->Release(); });
            HRESULT hr = tmp->GetFileTime(wt);
            tmp_undo.end();
            tmp->Release();
            return hr;
        }
        int WINAPI GetLocality() override { return 2 /* DWRITE_LOCALITY_LOCAL */; }
        HRESULT WINAPI EnqueueFontDownloadRequest() override { return S_OK; }
        HRESULT WINAPI EnqueueCharacterDownloadRequest(const WCHAR *, UINT32) override { return S_OK; }
        HRESULT WINAPI EnqueueGlyphDownloadRequest(const UINT16 *, UINT32) override { return S_OK; }
        HRESULT WINAPI EnqueueFileFragmentDownloadRequest(UINT64, UINT64) override { return S_OK; }
        /* ---- IDWriteFontFaceReference1 */
        HRESULT WINAPI CreateFontFace(IDWriteFontFace5 **fontface) override
        {
            if (!fontface) return E_INVALIDARG;
            *fontface = static_cast<IDWriteFontFace5 *>(p);
            p->AddRef();
            return S_OK;
        }
        UINT32 WINAPI GetFontAxisValueCount() override { return p->ref_axis_values.empty() ? 4u : (UINT32)p->ref_axis_values.size(); }
        HRESULT WINAPI GetFontAxisValues(DWRITE_FONT_AXIS_VALUE_ *values, UINT32 num_values) override
        {
            if (num_values && !values) return E_INVALIDARG;
            DWRITE_FONT_AXIS_VALUE_ def[4];
            const DWRITE_FONT_AXIS_VALUE_ *src = p->ref_axis_values.empty() ? (std_axes(def), def) : p->ref_axis_values.data();
            size_t count = p->ref_axis_values.empty() ? 4u : p->ref_axis_values.size();
            if (num_values < count) return (HRESULT)0x8007007A;   /* E_NOT_SUFFICIENT_BUFFER */
            size_t cb = 0;
            if (count) {
                if (!tt::checked_mul(count, sizeof(DWRITE_FONT_AXIS_VALUE_), &cb) || !tt_poke_copy(values, src, cb)) return E_INVALIDARG;
            }
            return S_OK;
        }
    };
    FaceRefTearOff face_ref_;

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
        if (g == IID_IDWriteFontFaceReference || g == IID_IDWriteFontFaceReference1) {
            AddRef();
            return tt_com_qi_publish_ref(out, static_cast<IDWriteFontFaceReference1 *>(&face_ref_), static_cast<IDWriteFontFace *>(this));
        }
        return qi(g, out, { &IID_IDWriteFontFace, &IID_IDWriteFontFace1, &IID_IDWriteFontFace2, &IID_IDWriteFontFace3,
            &IID_IDWriteFontFace4, &IID_IDWriteFontFace5, &IID_IDWriteFontFace6, &IID_IDWriteFontFace7 });
    }
    int WINAPI GetType() override { return type; }
    HRESULT WINAPI GetFiles(UINT32 *n, IDWriteFontFile **out) override
    {
        UINT32 cap = 0;
        if (!n || !tt_peek_u32(n, &cap) || !tt_mem_writable(n, sizeof *n)) return E_INVALIDARG;
        if (out) {
            if (cap < files.size()) return E_INVALIDARG;
            if (!files.empty()) {
                size_t ob = files.size() * sizeof(*out);
                if (!tt_poke_zero(out, ob)) return E_INVALIDARG;
                tt::CallRefs held;
                std::vector<IDWriteFontFile *> tmp;
                tmp.reserve(files.size());
                for (size_t i = 0; i < files.size(); i++) {
                    IDWriteFontFile *fp = files[i].get();
                    if (!dwrite_addref_safe(fp)) return E_INVALIDARG;
                    held.hold(fp, [](void *q) { dwrite_release_safe((IDWriteFontFile *)q); });
                    tmp.push_back(fp);
                }
                if (!tt_mem_writable(out, ob) || !tt_mem_writable(n, sizeof *n) ||
                    !tt_poke_copy(out, tmp.data(), ob) || !tt_poke(n, (UINT32)files.size()))
                    return E_INVALIDARG;
                for (size_t i = 0; i < tmp.size(); i++) held.give(tmp[i]);
                return S_OK;
            }
        }
        if (!tt_poke(n, (UINT32)files.size())) return E_INVALIDARG;
        return S_OK;
    }
    UINT32 WINAPI GetIndex() override { return index; }
    int WINAPI GetSimulations() override { return sims; }
    static TT_COLD_FN uintptr_t get_metrics_cold(uintptr_t ff_ptr, uintptr_t m_ptr)
    {
        auto *ff = (FontFace *)ff_ptr;
        face_metrics(ff->data.get(), (DWRITE_FONT_METRICS_ *)m_ptr, ff->rcache.get());
        return 0;
    }
    static TT_COLD_FN uintptr_t get_metrics1_cold(uintptr_t ff_ptr, uintptr_t m_ptr)
    {
        auto *ff = (FontFace *)ff_ptr;
        face_metrics(ff->data.get(), (DWRITE_FONT_METRICS1_ *)m_ptr, ff->rcache.get());
        return 0;
    }
    BOOL WINAPI __attribute__((no_stack_protector)) IsSymbolFont() override
    {
        if (FaceReadCache *rc = rcache.get()) {
            int8_t s = rc->is_symbol.load(std::memory_order_acquire);
            if (__builtin_expect(s >= 0, 1)) return s ? TRUE : FALSE;
        }
        return (BOOL)TT_COLD_CALL(face_is_symbol_cold, data.get(), rcache.get());
    }
    void WINAPI __attribute__((no_stack_protector)) GetMetrics(DWRITE_FONT_METRICS_ *m) override
    {
        if (__builtin_expect(!m, 0)) return;
        if (FaceReadCache *rc = rcache.get(); __builtin_expect(rc && rc->have_metrics.load(std::memory_order_acquire), 1)) {
            tt_poke_struct(m, rc->metrics);
            return;
        }
        TT_COLD_CALL(get_metrics_cold, this, m);
    }
    UINT16 WINAPI __attribute__((no_stack_protector)) GetGlyphCount() override
    {
        if (FaceReadCache *rc = rcache.get()) {
            uint32_t gc = rc->glyph_count.load(std::memory_order_acquire);
            if (__builtin_expect(gc != UINT32_MAX, 1)) return (UINT16)gc;
        }
        return (UINT16)TT_COLD_CALL(face_glyph_count_cold, data.get(), rcache.get());
    }
    static inline bool dwrite_need_array(const void *p, UINT32 n, size_t elem)
    {
        size_t cb = 0;
        if (!tt::checked_mul((size_t)n, elem, &cb)) return false;
        if (cb) tt_guest_need(p, cb);
        return true;
    }
    static inline bool dwrite_touch_array(void *p, UINT32 n, size_t elem)
    {
        size_t cb = 0;
        if (!tt::checked_mul((size_t)n, elem, &cb)) return false;
        if (cb) tt_guest_touch(p, cb);
        return true;
    }
    template <UINT32 CHUNK>
    HRESULT __attribute__((noinline)) get_design_glyph_metrics_chunked_sysv(const UINT16 *glyphs, UINT32 n, DWRITE_GLYPH_METRICS_ *m)
    {
        if (!dwrite_need_array(glyphs, n, sizeof(UINT16)) || !dwrite_touch_array(m, n, sizeof(DWRITE_GLYPH_METRICS_))) return E_INVALIDARG;
        DWRITE_FONT_METRICS_ fm{};
        bool have_fm = false;
        UINT16 gin[CHUNK];
        DWRITE_GLYPH_METRICS_ mout[CHUNK];
        bool hit[CHUNK];
        for (UINT32 off = 0, k = 0; off < n; off += k) {
            k = std::min(CHUNK, n - off);
            dwrite_guest_read(gin, glyphs + off, (size_t)k * sizeof(UINT16));
            bool any_miss = false;
            if (rcache) {
                tt::ScopedFastRdLock rl(rcache->rw);
                for (UINT32 i = 0; i < k; i++) {
                    auto it = rcache->dmetrics.find(gin[i]);
                    if (it != rcache->dmetrics.end()) {
                        mout[i] = it->second;
                        hit[i] = true;
                    } else {
                        hit[i] = false;
                        any_miss = true;
                    }
                }
            } else {
                memset(hit, 0, k);
                any_miss = true;
            }
            if (any_miss) {
                if (!have_fm) { GetMetrics(&fm); have_fm = true; }
                {
                    tt::SysvScopedLock l(data->lock);
                    FT_Face f = data->face;
                    for (UINT32 i = 0; i < k; i++) {
                        if (hit[i]) continue;
                        memset(&mout[i], 0, sizeof mout[i]);
                        if (FT_Load_Glyph(f, gin[i], FT_LOAD_NO_SCALE | FT_LOAD_NO_HINTING | FT_LOAD_IGNORE_TRANSFORM)) continue;
                        FT_Glyph_Metrics &gm = f->glyph->metrics;
                        mout[i].leftSideBearing = (INT32)gm.horiBearingX;
                        mout[i].advanceWidth = (UINT32)gm.horiAdvance;
                        mout[i].rightSideBearing = (INT32)(gm.horiAdvance - gm.horiBearingX - gm.width);
                        VMetrics v = vertical_metrics(f, fm);
                        mout[i].verticalOriginY = v.vorg_y;
                        mout[i].advanceHeight = (UINT32)v.advance;
                        mout[i].topSideBearing = v.tsb;
                        mout[i].bottomSideBearing = (INT32)(mout[i].advanceHeight - mout[i].topSideBearing - gm.height);
                    }
                }
                if (rcache) {
                    tt::ScopedFastWrLock wl(rcache->rw);
                    for (UINT32 i = 0; i < k; i++) {
                        if (hit[i]) continue;
                        if (rcache->dmetrics.find(gin[i]) == rcache->dmetrics.end()) {
                            if (!tt::try_hash_insert_probe(rcache->dmetrics)) break;
                            rcache->dmetrics.emplace(gin[i], mout[i]);
                        }
                    }
                }
            }
            dwrite_guest_write(m + off, mout, (size_t)k * sizeof(DWRITE_GLYPH_METRICS_));
        }
        return S_OK;
    }
    template <UINT32 CHUNK>
    HRESULT WINAPI __attribute__((noinline)) get_design_glyph_metrics_chunked(const UINT16 *glyphs, UINT32 n, DWRITE_GLYPH_METRICS_ *m)
    {
        return get_design_glyph_metrics_chunked_sysv<CHUNK>(glyphs, n, m);
    }
    HRESULT WINAPI TT_NOSP GetDesignGlyphMetrics(const UINT16 *glyphs, UINT32 n, DWRITE_GLYPH_METRICS_ *m, BOOL sideways) override
    {
        (void)sideways;   /* the vertical fields are always filled; sideways only matters to oblique simulation */
        if (!glyphs || !m) return E_INVALIDARG;
        if (!n) return S_OK;
        return n <= 16u ? get_design_glyph_metrics_chunked<16>(glyphs, n, m) : get_design_glyph_metrics_chunked<128>(glyphs, n, m);
    }
    static TT_COLD_FN uintptr_t zero_glyphs_cold(uintptr_t g_ptr, uintptr_t n_val)
    {
        size_t cb = 0;
        if (tt::checked_mul((size_t)n_val, sizeof(UINT16), &cb) && cb)
            tt_poke_zero((void *)g_ptr, cb);
        return 0;
    }
    template <UINT32 CHUNK>
    HRESULT WINAPI __attribute__((noinline)) get_glyph_indices_chunked(const UINT32 *cps, UINT32 n, UINT16 *glyphs)
    {
        if (!dwrite_need_array(cps, n, sizeof(UINT32)) || !dwrite_touch_array(glyphs, n, sizeof(UINT16))) return E_INVALIDARG;
        UINT32 cpin[CHUNK];
        UINT16 gout[CHUNK];
        bool hit[CHUNK];
        for (UINT32 off = 0, k = 0; off < n; off += k) {
            k = std::min(CHUNK, n - off);
            dwrite_guest_read(cpin, cps + off, (size_t)k * sizeof(UINT32));
            bool any_miss = false;
            if (rcache) {
                tt::ScopedFastRdLock rl(rcache->rw);
                for (UINT32 i = 0; i < k; i++) {
                    auto it = rcache->cmap.find(cpin[i]);
                    if (it != rcache->cmap.end()) {
                        gout[i] = it->second;
                        hit[i] = true;
                        if (cpin[i] < 128u) rcache->ascii_cmap[cpin[i]].store((int32_t)gout[i], std::memory_order_release);
                    } else {
                        hit[i] = false;
                        any_miss = true;
                    }
                }
            } else {
                memset(hit, 0, k);
                any_miss = true;
            }
            if (any_miss) {
                {
                    tt::SysvScopedLock l(data->lock);
                    FT_Face f = data->face;
                    bool symbol = dwrite_select_charmap(f);
                    for (UINT32 i = 0; i < k; i++) {
                        if (hit[i]) continue;
                        FT_UInt g = FT_Get_Char_Index(f, cpin[i]);
                        if (!g && symbol && cpin[i] < 0x100) g = FT_Get_Char_Index(f, cpin[i] + 0xF000);
                        gout[i] = (UINT16)g;
                    }
                }
                if (rcache) {
                    for (UINT32 i = 0; i < k; i++) {
                        if (!hit[i] && cpin[i] < 128u)
                            rcache->ascii_cmap[cpin[i]].store((int32_t)gout[i], std::memory_order_release);
                    }
                    tt::ScopedFastWrLock wl(rcache->rw);
                    for (UINT32 i = 0; i < k; i++) {
                        if (hit[i]) continue;
                        if (rcache->cmap.find(cpin[i]) == rcache->cmap.end()) {
                            if (!tt::try_hash_insert_probe(rcache->cmap)) break;
                            rcache->cmap.emplace(cpin[i], gout[i]);
                        }
                    }
                }
            }
            dwrite_guest_write(glyphs + off, gout, (size_t)k * sizeof(UINT16));
        }
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetGlyphIndices(const UINT32 *cps, UINT32 n, UINT16 *glyphs) override
    {
        if (__builtin_expect(!glyphs, 0)) return E_INVALIDARG;
        if (__builtin_expect(!cps, 0)) {
            if (n > 0) TT_COLD_CALL(zero_glyphs_cold, glyphs, n);
            return E_INVALIDARG;
        }
        if (__builtin_expect(!n, 0)) return S_OK;
        if (__builtin_expect(n <= 16u, 1)) {
            if (FaceReadCache *rc = rcache.get(); __builtin_expect(rc != nullptr, 1)) {
                UINT16 gout[16];
                bool all_hit = true;
                for (UINT32 i = 0; i < n; i++) {
                    UINT32 cp = 0;
                    while (__builtin_expect(!tt_peek_u32(cps + i, &cp), 0)) TT_COLD_CALL(dwrite_raise_fault_cold, 0, 0);
                    if (cp >= 128u) { all_hit = false; break; }
                    int32_t g = rc->ascii_cmap[cp].load(std::memory_order_acquire);
                    if (g < 0) { all_hit = false; break; }
                    gout[i] = (UINT16)g;
                }
                if (__builtin_expect(all_hit, 1)) {
                    uint8_t *g0 = (uint8_t *)glyphs;
                    uint8_t *g1 = g0 + (size_t)n * sizeof(UINT16) - 1;
                    while (__builtin_expect(!tt_touch_write_byte(g0), 0)) TT_COLD_CALL(dwrite_raise_fault_cold, 1, 0);
                    if (__builtin_expect((((uintptr_t)g0 ^ (uintptr_t)g1) >> 12) != 0, 0))
                        while (__builtin_expect(!tt_touch_write_byte(g1), 0)) TT_COLD_CALL(dwrite_raise_fault_cold, 1, 0);
                    for (UINT32 i = 0; i < n; i++)
                        while (__builtin_expect(!dwrite_poke_u16(glyphs + i, gout[i]), 0)) TT_COLD_CALL(dwrite_raise_fault_cold, 1, 0);
                    return S_OK;
                }
            }
            return get_glyph_indices_chunked<16>(cps, n, glyphs);
        }
        return get_glyph_indices_chunked<256>(cps, n, glyphs);
    }
    HRESULT WINAPI __attribute__((noinline)) try_get_font_table_impl(UINT32 tag, const void **out, UINT32 *size, void **ctx, BOOL *exists)
    {
        FT_ULong ft_tag = ((tag & 0xFF) << 24) | ((tag & 0xFF00) << 8) | ((tag >> 8) & 0xFF00) | (tag >> 24);   /* DWRITE_MAKE_OPENTYPE_TAG is little-endian */
        const void *tbl_data = NULL;
        UINT32 tbl_size = 0;
        bool found = false;
        bool cached_hit = false;
        if (rcache) {
            tt::ScopedFastRdLock rl(rcache->rw);
            auto it = rcache->tables.find(tag);
            if (it != rcache->tables.end()) {
                tbl_data = it->second.first;
                tbl_size = it->second.second;
                found = (tbl_data != NULL);
                cached_hit = true;
            }
        }
        if (!cached_hit) {
            bool oom = false;
            {
                tt::SysvScopedLock l(data->lock);
                auto it = data->tables.find(tag);
                if (it == data->tables.end()) {
                    FT_ULong len = 0;
                    if (!FT_Load_Sfnt_Table(data->face, ft_tag, 0, NULL, &len) && len && len <= (FT_ULong)UINT32_MAX) {
                        uint8_t *buf = (uint8_t *)tt_heap_alloc((size_t)len, false);
                        if (!buf) {
                            oom = true;
                        } else if (FT_Load_Sfnt_Table(data->face, ft_tag, 0, buf, &len)) {
                            tt_heap_free(buf);
                        } else if (!tt::try_hash_insert_probe(data->tables)) {
                            tt_heap_free(buf);
                            oom = true;
                        } else {
                            it = data->tables.emplace(tag, FaceData::TableBuf(buf, (UINT32)len)).first;
                        }
                    }
                }
                if (!oom && it != data->tables.end()) {
                    tbl_data = it->second.data;
                    tbl_size = it->second.size;
                    found = true;
                }
            }
            if (oom) return E_OUTOFMEMORY;
            if (rcache) {
                tt::ScopedFastWrLock wl(rcache->rw);
                if (rcache->tables.find(tag) == rcache->tables.end() && tt::try_hash_insert_probe(rcache->tables))
                    rcache->tables.emplace(tag, std::make_pair(found ? tbl_data : (const void *)NULL, found ? tbl_size : 0u));
            }
        }
        if (found) {
            if (!tt_poke(out, tbl_data) || !tt_poke(size, tbl_size) ||
                !tt_poke(ctx, (void *)NULL) || !tt_poke(exists, (BOOL)TRUE))
                return E_INVALIDARG;
        }
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP TryGetFontTable(UINT32 tag, const void **out, UINT32 *size, void **ctx, BOOL *exists) override
    {
        if (!dwrite_writable_small(out, sizeof *out) || !dwrite_writable_small(size, sizeof *size) ||
            !dwrite_writable_small(ctx, sizeof *ctx) || !dwrite_writable_small(exists, sizeof *exists))
            return E_INVALIDARG;
        *out = NULL; *size = 0; *ctx = NULL; *exists = FALSE;
        if (!tag) return S_OK;   /* FreeType's tag 0 is the whole file, not a table */
        return try_get_font_table_impl(tag, out, size, ctx, exists);
    }
    void WINAPI ReleaseFontTable(void *) override {}
    HRESULT WINAPI GetGlyphRunOutline(FLOAT em, const UINT16 *glyphs, const FLOAT *adv, const DWRITE_GLYPH_OFFSET_ *offs, UINT32 n, BOOL sideways, BOOL rtl, IDWriteGeometrySink *sink) override;
    HRESULT WINAPI TT_NOSP GetRecommendedRenderingMode(FLOAT em, FLOAT ppd, int measuring, IDWriteRenderingParams *params, int *mode) override
    {
        if (!mode) return E_INVALIDARG;
        *mode = 0;
        if (!params) return E_INVALIDARG;
        int grid_fit;
        return GetRecommendedRenderingMode(em, ppd * 96, ppd * 96, NULL, FALSE, 0 /* ANTIALIASED */, measuring, params, mode, &grid_fit);
    }
    HRESULT WINAPI TT_NOSP GetRecommendedRenderingMode(FLOAT em, FLOAT dpi_x, FLOAT dpi_y, const DWRITE_MATRIX_ *t, BOOL sideways, int threshold, int measuring, int *mode) override
    {
        int grid_fit;
        return GetRecommendedRenderingMode(em, dpi_x, dpi_y, t, sideways, threshold, measuring, NULL, mode, &grid_fit);
    }
    HRESULT WINAPI __attribute__((noinline)) GetRecommendedRenderingMode(FLOAT em, FLOAT dpi_x, FLOAT dpi_y, const DWRITE_MATRIX_ *t, BOOL sideways, int threshold, int measuring,
        IDWriteRenderingParams *params, int *mode, int *grid_fit) override
    {
        (void)sideways;   /* the larger of both axes counts */
        if (!mode || !grid_fit) return E_INVALIDARG;
        *mode = *grid_fit = 0;
        if (threshold < 0 || threshold > 1 || measuring < 0 || measuring > 2) return E_INVALIDARG;
        return dwrite_recommended_mode_slow(data.get(), em, dpi_x, dpi_y, t, threshold, measuring, params, false, mode, grid_fit);
    }
    HRESULT WINAPI TT_NOSP GetGdiCompatibleMetrics(FLOAT em, FLOAT ppd, const DWRITE_MATRIX_ *t, DWRITE_FONT_METRICS_ *m) override
    {
        if (!dwrite_writable_small(m, sizeof *m)) return E_INVALIDARG;
        DWRITE_FONT_METRICS1_ m1;
        HRESULT hr = GetGdiCompatibleMetrics(em, ppd, t, &m1);
        if (!tt_poke_copy(m, &m1.base, sizeof m1.base)) return E_INVALIDARG;
        return hr;
    }
    /* GDI's metrics are whole pixels at this size; in design units */
    HRESULT WINAPI __attribute__((noinline)) GetGdiCompatibleMetrics(FLOAT em, FLOAT ppd, const DWRITE_MATRIX_ *t, DWRITE_FONT_METRICS1_ *m) override
    {
        if (!m || !tt_poke_zero(m, sizeof *m)) return E_INVALIDARG;
        DWRITE_MATRIX_ tm{};
        if (t && !tt_peek_copy(&tm, t, sizeof tm)) return E_INVALIDARG;
        double ppem = em * (t ? axis_scale(ppd, tm.m21, tm.m22) : ppd);
        if (!(em > 0) || !(ppd > 0) || !isfinite(ppem)) return E_INVALIDARG;
        DWRITE_FONT_METRICS1_ out_m{};
        GetMetrics(&out_m);
        float scale = (float)ppem / (float)out_m.base.designUnitsPerEm;
        if (!(scale > 0.0f) || !isfinite(scale)) return E_INVALIDARG;
        auto fit = [scale](auto &v) {
            typedef std::remove_reference_t<decltype(v)> T;
            float px = (float)floor((double)((float)v * scale) + 0.5);
            double r = floor((double)(px / scale) + 0.5);
            if (!isfinite(r)) r = 0.0;
            v = (T)std::clamp(r, (double)std::numeric_limits<T>::min(), (double)std::numeric_limits<T>::max());
        };
        fit(out_m.base.ascent); fit(out_m.base.descent); fit(out_m.base.lineGap); fit(out_m.base.capHeight); fit(out_m.base.xHeight);
        fit(out_m.base.underlinePosition); fit(out_m.base.underlineThickness); fit(out_m.base.strikethroughPosition); fit(out_m.base.strikethroughThickness);
        fit(out_m.glyphBoxLeft); fit(out_m.glyphBoxTop); fit(out_m.glyphBoxRight); fit(out_m.glyphBoxBottom);
        fit(out_m.subscriptPositionX); fit(out_m.subscriptPositionY); fit(out_m.subscriptSizeX); fit(out_m.subscriptSizeY);
        fit(out_m.superscriptPositionX); fit(out_m.superscriptPositionY); fit(out_m.superscriptSizeX); fit(out_m.superscriptSizeY);
        return tt_poke_copy(m, &out_m, sizeof out_m) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI GetGdiCompatibleGlyphMetrics(FLOAT em, FLOAT ppd, const DWRITE_MATRIX_ *t, BOOL natural, const UINT16 *glyphs, UINT32 n, DWRITE_GLYPH_METRICS_ *m, BOOL sideways) override
    {
        GdiWidth gdi;   /* Win11: em 0 fails here (GetGdiCompatibleGlyphAdvances accepts it) */
        if (!(em > 0) || !gdi.init(this, em, ppd, t, natural)) return E_INVALIDARG;
        if (!glyphs || !m) return E_INVALIDARG;
        if (!n) return S_OK;
        HRESULT hr = n <= 16u ? get_design_glyph_metrics_chunked_sysv<16>(glyphs, n, m) : get_design_glyph_metrics_chunked_sysv<128>(glyphs, n, m);
        if (hr) return hr;
        for (UINT32 i = 0; i < n; i++) {   /* GetGdiCompatibleGlyphAdvances' advance; the black box keeps its size and place */
            UINT32 &advance = sideways ? m[i].advanceHeight : m[i].advanceWidth;
            INT32 &after = sideways ? m[i].bottomSideBearing : m[i].rightSideBearing;
            UINT32 fitted = (UINT32)gdi.fit((INT32)advance);
            after = (INT32)((UINT32)after + fitted - advance);
            advance = fitted;
        }
        return S_OK;
    }

    /* ---- IDWriteFontFace1 */
    void WINAPI __attribute__((no_stack_protector)) GetMetrics(DWRITE_FONT_METRICS1_ *m) override
    {
        if (__builtin_expect(!m, 0)) return;
        if (FaceReadCache *rc = rcache.get(); __builtin_expect(rc && rc->have_metrics1.load(std::memory_order_acquire), 1)) {
            tt_poke_struct(m, rc->metrics1);
            return;
        }
        TT_COLD_CALL(get_metrics1_cold, this, m);
    }
    void WINAPI GetCaretMetrics(DWRITE_CARET_METRICS_ *m) override { if (m) dwrite_caret_metrics(data.get(), sims, m); }
    HRESULT WINAPI GetUnicodeRanges(UINT32 max, DWRITE_UNICODE_RANGE_ *ranges, UINT32 *count) override { return dwrite_unicode_ranges(data.get(), max, ranges, count); }
    BOOL WINAPI TT_NOSP IsMonospacedFont() override
    {
        if (FaceReadCache *rc = rcache.get()) {
            int8_t v = rc->is_monospaced.load(std::memory_order_acquire);
            if (__builtin_expect(v >= 0, 1)) return v ? TRUE : FALSE;
        }
        return (BOOL)TT_COLD_CALL(face_is_monospaced_cold, data.get(), rcache.get());
    }
    template <UINT32 CHUNK>
    HRESULT __attribute__((noinline)) get_design_glyph_advances_chunked_sysv(UINT32 n, const UINT16 *glyphs, INT32 *advances, BOOL sideways)
    {
        if (!dwrite_need_array(glyphs, n, sizeof(UINT16)) || !dwrite_touch_array(advances, n, sizeof(INT32))) return E_INVALIDARG;
        DWRITE_FONT_METRICS_ fm{};
        bool have_fm = false;
        UINT16 gin[CHUNK];
        INT32 aout[CHUNK];
        bool hit[CHUNK];
        for (UINT32 off = 0, k = 0; off < n; off += k) {
            k = std::min(CHUNK, n - off);
            dwrite_guest_read(gin, glyphs + off, (size_t)k * sizeof(UINT16));
            bool any_miss = false;
            bool need_map_rd = false;
            if (rcache && !sideways) {
                for (UINT32 i = 0; i < k; i++) {
                    if (gin[i] < 256u) {
                        int64_t v = rcache->fast_hadv[gin[i]].load(std::memory_order_acquire);
                        if (v != INT64_MIN) { aout[i] = (INT32)v; hit[i] = true; continue; }
                        hit[i] = false;
                        any_miss = true;
                    } else {
                        hit[i] = false;
                        need_map_rd = true;
                    }
                }
                if (need_map_rd) {
                    tt::ScopedFastRdLock rl(rcache->rw);
                    for (UINT32 i = 0; i < k; i++) {
                        if (hit[i] || gin[i] < 256u) continue;
                        auto it = rcache->hadv.find(gin[i]);
                        if (it != rcache->hadv.end()) { aout[i] = it->second; hit[i] = true; }
                        else any_miss = true;
                    }
                }
            } else if (rcache && sideways) {
                tt::ScopedFastRdLock rl(rcache->rw);
                for (UINT32 i = 0; i < k; i++) {
                    auto it = rcache->vadv.find(gin[i]);
                    if (it != rcache->vadv.end()) { aout[i] = it->second; hit[i] = true; }
                    else { hit[i] = false; any_miss = true; }
                }
            } else {
                memset(hit, 0, k);
                any_miss = true;
            }
            if (any_miss) {
                if (sideways && !have_fm) { GetMetrics(&fm); have_fm = true; }
                {
                    tt::SysvScopedLock l(data->lock);
                    for (UINT32 i = 0; i < k; i++) {
                        if (hit[i]) continue;
                        FT_Fixed a = 0;
                        /* sideways glyphs advance by their height, as GetDesignGlyphMetrics reports it */
                        if (sideways && !FT_HAS_VERTICAL(data->face)) aout[i] = gin[i] < data->face->num_glyphs ? fm.ascent + fm.descent : 0;
                        else aout[i] = FT_Get_Advance(data->face, gin[i], FT_LOAD_NO_SCALE | FT_LOAD_NO_HINTING | FT_LOAD_IGNORE_TRANSFORM |
                                                      (sideways ? FT_LOAD_VERTICAL_LAYOUT : 0), &a) ? 0 : (INT32)a;
                    }
                }
                if (rcache) {
                    bool need_map_wr = false;
                    if (!sideways) {
                        for (UINT32 i = 0; i < k; i++) {
                            if (hit[i]) continue;
                            if (gin[i] < 256u) rcache->fast_hadv[gin[i]].store((int64_t)aout[i], std::memory_order_release);
                            else need_map_wr = true;
                        }
                    } else {
                        need_map_wr = true;
                    }
                    if (need_map_wr) {
                        tt::ScopedFastWrLock wl(rcache->rw);
                        auto &mp = sideways ? rcache->vadv : rcache->hadv;
                        for (UINT32 i = 0; i < k; i++) {
                            if (hit[i] || (!sideways && gin[i] < 256u)) continue;
                            if (mp.find(gin[i]) == mp.end()) {
                                if (!tt::try_hash_insert_probe(mp)) break;
                                mp.emplace(gin[i], aout[i]);
                            }
                        }
                    }
                }
            }
            dwrite_guest_write(advances + off, aout, (size_t)k * sizeof(INT32));
        }
        return S_OK;
    }
    template <UINT32 CHUNK>
    HRESULT WINAPI __attribute__((noinline)) get_design_glyph_advances_chunked(UINT32 n, const UINT16 *glyphs, INT32 *advances, BOOL sideways)
    {
        return get_design_glyph_advances_chunked_sysv<CHUNK>(n, glyphs, advances, sideways);
    }
    HRESULT WINAPI TT_NOSP GetDesignGlyphAdvances(UINT32 n, const UINT16 *glyphs, INT32 *advances, BOOL sideways) override
    {
        if (!n) return S_OK;
        if (!glyphs || !advances) return E_INVALIDARG;
        return n <= 16u ? get_design_glyph_advances_chunked<16>(n, glyphs, advances, sideways) : get_design_glyph_advances_chunked<256>(n, glyphs, advances, sideways);
    }
    HRESULT WINAPI GetGdiCompatibleGlyphAdvances(FLOAT em, FLOAT ppd, const DWRITE_MATRIX_ *t, BOOL natural, BOOL sideways, UINT32 n, const UINT16 *glyphs, INT32 *advances) override
    {
        if (!n) return S_OK;
        if (!glyphs || !advances) return E_INVALIDARG;
        if (!dwrite_need_array(glyphs, n, sizeof(UINT16)) || !dwrite_touch_array(advances, n, sizeof(INT32))) return E_INVALIDARG;
        while (__builtin_expect(!tt_poke_zero(advances, (size_t)n * sizeof(INT32)), 0)) tt_raise_guest_fault(true);
        GdiWidth gdi;
        if (!gdi.init(this, em, ppd, t, natural)) return E_INVALIDARG;
        HRESULT hr = n <= 16u ? get_design_glyph_advances_chunked_sysv<16>(n, glyphs, advances, sideways)
                              : get_design_glyph_advances_chunked_sysv<256>(n, glyphs, advances, sideways);
        if (hr) return hr;
        INT32 buf[256];
        for (UINT32 off = 0; off < n; ) {
            UINT32 k = std::min<UINT32>(256, n - off);
            dwrite_guest_read(buf, advances + off, (size_t)k * sizeof(INT32));
            for (UINT32 i = 0; i < k; i++) buf[i] = gdi.fit(buf[i]);
            dwrite_guest_write(advances + off, buf, (size_t)k * sizeof(INT32));
            off += k;
        }
        return S_OK;
    }
    HRESULT WINAPI GetKerningPairAdjustments(UINT32 n, const UINT16 *glyphs, INT32 *adjustments) override
    {
        if (!n) return S_OK;
        if (!adjustments || !dwrite_touch_array(adjustments, n, sizeof(INT32))) return E_INVALIDARG;
        if (!glyphs) {
            while (__builtin_expect(!tt_poke_zero(adjustments, (size_t)n * sizeof(INT32)), 0)) tt_raise_guest_fault(true);
            return E_INVALIDARG;
        }
        if (!dwrite_need_array(glyphs, n, sizeof(UINT16))) return E_INVALIDARG;
        dwrite_kerning(data.get(), glyphs, n, adjustments);
        return S_OK;
    }
    BOOL WINAPI TT_NOSP HasKerningPairs() override
    {
        if (FaceReadCache *rc = rcache.get()) {
            int8_t v = rc->has_kerning.load(std::memory_order_acquire);
            if (__builtin_expect(v >= 0, 1)) return v ? TRUE : FALSE;
        }
        return (BOOL)TT_COLD_CALL(face_has_kerning_cold, data.get(), rcache.get());
    }
    HRESULT WINAPI GetVerticalGlyphVariants(UINT32 n, const UINT16 *nominal, UINT16 *vertical) override
    {
        if (!n) return S_OK;
        if (!nominal || !vertical || !dwrite_need_array(nominal, n, sizeof(UINT16)) ||
            !dwrite_touch_array(vertical, n, sizeof(UINT16))) return E_INVALIDARG;
        dwrite_vertical_glyphs(data.get(), nominal, n, vertical);
        return S_OK;
    }
    BOOL WINAPI TT_NOSP HasVerticalGlyphVariants() override
    {
        if (FaceReadCache *rc = rcache.get()) {
            int8_t v = rc->has_vertical.load(std::memory_order_acquire);
            if (__builtin_expect(v >= 0, 1)) return v ? TRUE : FALSE;
        }
        return (BOOL)TT_COLD_CALL(face_has_vertical_cold, data.get(), rcache.get());
    }

    /* ---- IDWriteFontFace2 */
    BOOL WINAPI TT_NOSP IsColorFont() override
    {
        if (FaceReadCache *rc = rcache.get()) {
            int8_t v = rc->is_color.load(std::memory_order_acquire);
            if (__builtin_expect(v >= 0, 1)) return v ? TRUE : FALSE;
        }
        return (BOOL)TT_COLD_CALL(face_is_color_cold, data.get(), rcache.get());
    }
    UINT32 WINAPI TT_NOSP GetColorPaletteCount() override
    {
        if (FaceReadCache *rc = rcache.get(); __builtin_expect(rc && rc->have_palette_size.load(std::memory_order_acquire), 1))
            return rc->palette_count;
        return (UINT32)TT_COLD_CALL(face_palette_size_cold, data.get(), (uintptr_t)rcache.get());
    }
    UINT32 WINAPI TT_NOSP GetPaletteEntryCount() override
    {
        if (FaceReadCache *rc = rcache.get(); __builtin_expect(rc && rc->have_palette_size.load(std::memory_order_acquire), 1))
            return rc->palette_entry_count;
        return (UINT32)TT_COLD_CALL(face_palette_size_cold, data.get(), (uintptr_t)rcache.get() | 1u);
    }
    HRESULT WINAPI GetPaletteEntries(UINT32 palette, UINT32 first, UINT32 n, DWRITE_COLOR_F_ *entries) override { return dwrite_palette_entries(data.get(), palette, first, n, entries); }

    /* ---- IDWriteFontFace3 */
    HRESULT WINAPI TT_NOSP GetFontFaceReference(IDWriteFontFaceReference **reference) override
    {
        if (!dwrite_writable_small(reference, sizeof(*reference)) || !tt_poke(reference, (IDWriteFontFaceReference *)NULL)) return E_INVALIDARG;
        AddRef();
        if (!tt_poke(reference, static_cast<IDWriteFontFaceReference *>(&face_ref_))) { Release(); return E_INVALIDARG; }
        return S_OK;
    }
    void WINAPI GetPanose(DWRITE_PANOSE_ *p) override { if (p) dwrite_panose(data.get(), p); }
    int WINAPI TT_NOSP GetWeight() override
    {
        if (sims & 1) return 700;
        if (FaceReadCache *rc = rcache.get()) {
            uint32_t sp = rc->style_props.load(std::memory_order_acquire);
            if (__builtin_expect(sp != UINT32_MAX, 1)) return (int)(sp & 0xFFFFu);
        }
        return (int)(TT_COLD_CALL(face_style_props_cold, data.get(), rcache.get()) & 0xFFFFu);
    }
    int WINAPI TT_NOSP GetStretch() override
    {
        if (FaceReadCache *rc = rcache.get()) {
            uint32_t sp = rc->style_props.load(std::memory_order_acquire);
            if (__builtin_expect(sp != UINT32_MAX, 1)) return (int)((sp >> 16) & 0xFFu);
        }
        return (int)((TT_COLD_CALL(face_style_props_cold, data.get(), rcache.get()) >> 16) & 0xFFu);
    }
    int WINAPI TT_NOSP GetStyle() override
    {
        if (sims & 2) return 1;
        if (FaceReadCache *rc = rcache.get()) {
            uint32_t sp = rc->style_props.load(std::memory_order_acquire);
            if (__builtin_expect(sp != UINT32_MAX, 1)) return (int)((sp >> 24) & 0xFFu);
        }
        return (int)((TT_COLD_CALL(face_style_props_cold, data.get(), rcache.get()) >> 24) & 0xFFu);
    }
    HRESULT WINAPI GetFamilyNames(IDWriteLocalizedStrings **names) override
    {
        if (!names || !tt_mem_writable(names, sizeof(*names))) return E_INVALIDARG;
        if (!win32_family.empty()) return dwrite_publish_com(names, strings_of(win32_family));
        return dwrite_publish_com(names, dwrite_make_localized_strings(dwrite_face_family_names(data.get())));
    }
    HRESULT WINAPI GetFaceNames(IDWriteLocalizedStrings **names) override
    {
        if (!names || !tt_mem_writable(names, sizeof(*names))) return E_INVALIDARG;
        if (sims) {
            const ws n = sims == 1 ? u"Bold" : (sims == 3 || GetWeight() >= 600) ? u"Bold Oblique" : u"Oblique";
            return dwrite_publish_com(names, strings_of(n));
        }
        return dwrite_publish_com(names, dwrite_make_localized_strings(dwrite_face_face_names(data.get())));
    }
    HRESULT WINAPI GetInformationalStrings(int id, IDWriteLocalizedStrings **strings, BOOL *exists) override
    {
        if (!strings || !exists) return E_INVALIDARG;
        if (!tt_poke_zero(strings, sizeof(*strings)) || !tt_poke_zero(exists, sizeof(*exists))) return E_INVALIDARG;
        auto items = dwrite_face_info_strings(data.get(), id);
        if (items.empty()) return S_OK;
        return dwrite_publish_info_strings(strings, exists, dwrite_make_localized_strings(std::move(items)));
    }
    static TT_COLD_FN uintptr_t has_char_cold(uintptr_t ff_ptr, uintptr_t cp)
    {
        auto *ff = (FontFace *)ff_ptr;
        return face_glyph_index(ff->data.get(), (UINT32)cp, ff->rcache.get()) != 0 ? (uintptr_t)TRUE : (uintptr_t)FALSE;
    }
    BOOL WINAPI TT_NOSP HasCharacter(UINT32 cp) override
    {
        if (FaceReadCache *rc = rcache.get(); __builtin_expect(rc && cp < 128u, 1)) {
            int32_t g = rc->ascii_cmap[cp].load(std::memory_order_acquire);
            if (__builtin_expect(g >= 0, 1)) return g != 0 ? TRUE : FALSE;
        }
        return (BOOL)TT_COLD_CALL(has_char_cold, this, cp);
    }
    HRESULT WINAPI TT_NOSP __attribute__((noinline)) GetRecommendedRenderingMode(FLOAT em, FLOAT dpi_x, FLOAT dpi_y, const DWRITE_MATRIX_ *t, BOOL sideways, int threshold, int measuring,
        IDWriteRenderingParams *params, DWRITE_RENDERING_MODE1_ *mode, int *grid_fit) override
    {
        (void)sideways;
        if (!mode || !grid_fit) return E_INVALIDARG;
        *mode = DWRITE_RENDERING_MODE1_DEFAULT_; *grid_fit = 0;
        if (threshold < 0 || threshold > 1 || measuring < 0 || measuring > 2) return E_INVALIDARG;
        int m = 0;
        HRESULT hr = dwrite_recommended_mode_slow(data.get(), em, dpi_x, dpi_y, t, threshold, measuring, params, true, &m, grid_fit);
        if (FAILED(hr)) return hr;
        *mode = (DWRITE_RENDERING_MODE1_)m;
        return S_OK;
    }
    BOOL WINAPI TT_NOSP IsCharacterLocal(UINT32 cp) override { return HasCharacter(cp); }
    BOOL WINAPI IsGlyphLocal(UINT16 glyph) override { return glyph < GetGlyphCount() ? TRUE : FALSE; }
    HRESULT WINAPI AreCharactersLocal(const WCHAR *chars, UINT32 count, BOOL enqueue_if_not, BOOL *are_local) override
    {
        (void)enqueue_if_not;
        if (!are_local) return E_INVALIDARG;
        *are_local = FALSE;
        if (count && !chars) return E_INVALIDARG;
        *are_local = TRUE;
        return S_OK;
    }
    HRESULT WINAPI AreGlyphsLocal(const UINT16 *glyphs, UINT32 count, BOOL enqueue_if_not, BOOL *are_local) override
    {
        (void)enqueue_if_not;
        if (!are_local) return E_INVALIDARG;
        *are_local = FALSE;
        if (count && !glyphs) return E_INVALIDARG;
        *are_local = TRUE;
        return S_OK;
    }

    /* ---- IDWriteFontFace4 */
    static bool dw_load_sfnt_buf(FT_Face face, FT_ULong tag, std::vector<uint8_t> &out)
    {
        FT_ULong len = 0;
        if (FT_Load_Sfnt_Table(face, tag, 0, nullptr, &len) || len == 0) return false;
        if ((uint64_t)len > out.max_size() || !tt::try_alloc_probe((size_t)len)) return false;
        out.resize((size_t)len);
        FT_ULong got = len;
        if (FT_Load_Sfnt_Table(face, tag, 0, out.data(), &got) || got < len) { out.clear(); return false; }
        return true;
    }

    static bool dw_svg_glyph(FT_Face face, UINT16 glyph, std::vector<uint8_t> *out_bytes, UINT32 *out_uid)
    {
        std::vector<uint8_t> tbl;
        if (!dw_load_sfnt_buf(face, 0x53564720 /* 'SVG ' */, tbl) || tbl.size() < 10) return false;
        uint32_t list_off = tt_rd32_be(tbl.data() + 2);
        if ((uint64_t)list_off + 2u > tbl.size()) return false;
        uint16_t num = tt_rd16_be(tbl.data() + list_off);
        uint64_t recs_end = (uint64_t)list_off + 2u + (uint64_t)num * 12u;
        if (recs_end > tbl.size()) return false;
        for (uint16_t i = 0; i < num; ++i) {
            const uint8_t *r = tbl.data() + list_off + 2u + (size_t)i * 12u;
            uint16_t g0 = tt_rd16_be(r + 0), g1 = tt_rd16_be(r + 2);
            if (glyph < g0 || glyph > g1) continue;
            uint32_t doff = tt_rd32_be(r + 4), dlen = tt_rd32_be(r + 8);
            uint64_t abs_off = (uint64_t)list_off + (uint64_t)doff;
            if (dlen == 0 || abs_off > tbl.size() || (uint64_t)dlen > tbl.size() - abs_off) return false;
            if (!out_bytes) return true;
            /* Win11 26100 (p8s3/dw_glyph_data): return raw SVG table slice (including gzip 0x1F 0x8B). */
            const uint8_t *doc = tbl.data() + abs_off;
            if ((size_t)dlen > out_bytes->max_size() || !tt::try_alloc_probe(dlen)) return false;
            out_bytes->assign(doc, doc + dlen);
            if (out_uid) *out_uid = (UINT32)i + 1u;
            return true;
        }
        return false;
    }

    static int dw_sbix_tag_fmt(const uint8_t *tag)
    {
        if (!memcmp(tag, "png ", 4)) return DWRITE_GLYPH_IMAGE_FORMATS_PNG_;
        if (!memcmp(tag, "jpg ", 4)) return DWRITE_GLYPH_IMAGE_FORMATS_JPEG_;
        if (!memcmp(tag, "tiff", 4)) return DWRITE_GLYPH_IMAGE_FORMATS_TIFF_;
        return DWRITE_GLYPH_IMAGE_FORMATS_NONE_;
    }

    static bool dw_sbix_glyph(FT_Face face, UINT16 glyph, UINT32 ppem_lo, UINT32 ppem_hi, int want_fmt,
                              std::vector<uint8_t> *out_bytes, DWRITE_GLYPH_IMAGE_DATA_ *out_meta, int *out_fmts)
    {
        std::vector<uint8_t> tbl;
        if (!dw_load_sfnt_buf(face, 0x73626978 /* 'sbix' */, tbl) || tbl.size() < 8) return false;
        uint32_t nstrikes = tt_rd32_be(tbl.data() + 4);
        uint32_t nglyphs = (uint32_t)face->num_glyphs;
        if (glyph >= nglyphs || nstrikes == 0) return false;
        if (8u + (uint64_t)nstrikes * 4u > tbl.size()) return false;

        int found_fmts = 0;
        uint32_t best_strike = UINT32_MAX;
        uint16_t best_ppem = 0;
        bool best_ge = false;
        uint64_t best_off = 0, best_len = 0;
        int16_t best_ox = 0, best_oy = 0;

        for (uint32_t s = 0; s < nstrikes; ++s) {
            uint32_t soff = tt_rd32_be(tbl.data() + 8u + (size_t)s * 4u);
            uint64_t hdr_end = (uint64_t)soff + 4u + ((uint64_t)nglyphs + 1u) * 4u;
            if (hdr_end > tbl.size()) continue;
            uint16_t sp = tt_rd16_be(tbl.data() + soff);
            if (out_fmts && (sp < ppem_lo || sp > ppem_hi)) continue;

            UINT16 cur_g = glyph;
            int16_t ox = 0, oy = 0;
            uint64_t data_off = 0, data_len = 0;
            int gfmt = DWRITE_GLYPH_IMAGE_FORMATS_NONE_;
            for (int depth = 0; depth < 8; ++depth) {
                uint32_t o0 = tt_rd32_be(tbl.data() + soff + 4u + (size_t)cur_g * 4u);
                uint32_t o1 = tt_rd32_be(tbl.data() + soff + 4u + ((size_t)cur_g + 1u) * 4u);
                if (o1 <= o0 || o1 - o0 < 8u) break;
                uint64_t abs0 = (uint64_t)soff + (uint64_t)o0;
                uint64_t abs1 = (uint64_t)soff + (uint64_t)o1;
                if (abs1 > tbl.size()) break;
                const uint8_t *gh = tbl.data() + abs0;
                if (!memcmp(gh + 4, "dupe", 4)) {
                    if (o1 - o0 < 10u) break;
                    UINT16 target = tt_rd16_be(gh + 8);
                    if (target >= nglyphs || target == cur_g) break;
                    cur_g = target;
                    continue;
                }
                gfmt = dw_sbix_tag_fmt(gh + 4);
                ox = (int16_t)tt_rd16_be(gh + 0);
                oy = (int16_t)tt_rd16_be(gh + 2);
                data_off = abs0 + 8u;
                data_len = (abs1 - abs0) - 8u;
                break;
            }
            if (!gfmt || data_len == 0) continue;
            found_fmts |= gfmt;
            if (want_fmt && gfmt == want_fmt) {
                bool is_ge = (sp >= ppem_lo);
                bool take = (best_strike == UINT32_MAX) ||
                            (is_ge && (!best_ge || sp < best_ppem)) ||
                            (!is_ge && !best_ge && sp > best_ppem);
                if (take) {
                    best_strike = s; best_ppem = sp; best_ge = is_ge;
                    best_off = data_off; best_len = data_len; best_ox = ox; best_oy = oy;
                }
            }
        }
        if (out_fmts) *out_fmts |= found_fmts;
        if (!out_bytes) return found_fmts != 0;
        if (best_strike == UINT32_MAX) return false;
        if (best_len > UINT32_MAX || (uint64_t)best_len > out_bytes->max_size() || !tt::try_alloc_probe((size_t)best_len)) return false;
        out_bytes->assign(tbl.data() + best_off, tbl.data() + best_off + best_len);
        if (out_meta) {
            out_meta->pixelsPerEm = best_ppem;
            out_meta->uniqueDataId = (best_strike << 16) | glyph;
            out_meta->horizontalLeftOrigin.x = best_ox;
            out_meta->horizontalLeftOrigin.y = best_oy;
            if (want_fmt == DWRITE_GLYPH_IMAGE_FORMATS_PNG_ && best_len >= 24 &&
                !memcmp(out_bytes->data(), "\x89PNG\r\n\x1a\n", 8) &&
                !memcmp(out_bytes->data() + 12, "IHDR", 4)) {
                out_meta->pixelSize.width = tt_rd32_be(out_bytes->data() + 16);
                out_meta->pixelSize.height = tt_rd32_be(out_bytes->data() + 20);
            }
        }
        return true;
    }

    static bool dw_cbdt_glyph(FT_Face face, UINT16 glyph, UINT32 ppem_lo, UINT32 ppem_hi, int want_fmt,
                              std::vector<uint8_t> *out_bytes, DWRITE_GLYPH_IMAGE_DATA_ *out_meta, int *out_fmts)
    {
        std::vector<uint8_t> cblc, cbdt;
        if (!dw_load_sfnt_buf(face, 0x43424C43 /* 'CBLC' */, cblc) || cblc.size() < 8) return false;
        if (!dw_load_sfnt_buf(face, 0x43424454 /* 'CBDT' */, cbdt) || cbdt.size() < 4) return false;
        uint32_t nsizes = tt_rd32_be(cblc.data() + 4);
        if (8u + (uint64_t)nsizes * 48u > cblc.size()) nsizes = (uint32_t)((cblc.size() - 8u) / 48u);

        int found_fmts = 0;
        uint32_t best_strike = UINT32_MAX;
        uint16_t best_ppem = 0;
        bool best_ge = false;
        uint64_t best_off = 0, best_len = 0;
        int32_t best_ox = 0, best_oy = 0;

        for (uint32_t s = 0; s < nsizes; ++s) {
            const uint8_t *st = cblc.data() + 8u + (size_t)s * 48u;
            uint32_t sub_arr_off = tt_rd32_be(st + 0);
            uint32_t num_sub = tt_rd32_be(st + 8);
            uint16_t gfirst = tt_rd16_be(st + 40), glast = tt_rd16_be(st + 42);
            uint8_t ppem_x = st[44], ppem_y = st[45], bpp = st[46];
            uint16_t sp = ppem_y ? ppem_y : ppem_x;
            if (glyph < gfirst || glyph > glast) continue;
            if (out_fmts && (sp < ppem_lo || sp > ppem_hi)) continue;
            if ((uint64_t)sub_arr_off + (uint64_t)num_sub * 8u > cblc.size()) continue;
            for (uint32_t j = 0; j < num_sub; ++j) {
                const uint8_t *se = cblc.data() + sub_arr_off + (size_t)j * 8u;
                uint16_t fg = tt_rd16_be(se + 0), lg = tt_rd16_be(se + 2);
                if (glyph < fg || glyph > lg) continue;
                uint64_t ioff = (uint64_t)sub_arr_off + (uint64_t)tt_rd32_be(se + 4);
                if (ioff + 8u > cblc.size()) break;
                uint16_t idx_fmt = tt_rd16_be(cblc.data() + ioff);
                uint16_t img_fmt = tt_rd16_be(cblc.data() + ioff + 2);
                uint32_t img_base = tt_rd32_be(cblc.data() + ioff + 4);
                uint64_t g_off = 0, g_end = 0;
                uint32_t idx = (uint32_t)(glyph - fg);
                if (idx_fmt == 1 && ioff + 8u + ((uint64_t)idx + 2u) * 4u <= cblc.size()) {
                    g_off = (uint64_t)img_base + (uint64_t)tt_rd32_be(cblc.data() + ioff + 8u + (size_t)idx * 4u);
                    g_end = (uint64_t)img_base + (uint64_t)tt_rd32_be(cblc.data() + ioff + 8u + ((size_t)idx + 1u) * 4u);
                } else if (idx_fmt == 3 && ioff + 8u + ((uint64_t)idx + 2u) * 2u <= cblc.size()) {
                    g_off = (uint64_t)img_base + (uint64_t)tt_rd16_be(cblc.data() + ioff + 8u + (size_t)idx * 2u);
                    g_end = (uint64_t)img_base + (uint64_t)tt_rd16_be(cblc.data() + ioff + 8u + ((size_t)idx + 1u) * 2u);
                }
                if (g_end <= g_off || g_end > cbdt.size()) break;
                if (img_fmt == 17 || img_fmt == 18 || img_fmt == 19) {
                    size_t mhdr = (img_fmt == 17) ? 5u : ((img_fmt == 18) ? 8u : 0u);
                    if (g_off + mhdr + 4u > g_end) break;
                    uint32_t dlen = tt_rd32_be(cbdt.data() + g_off + mhdr);
                    if (g_off + mhdr + 4u + dlen > g_end || dlen == 0) break;
                    found_fmts |= DWRITE_GLYPH_IMAGE_FORMATS_PNG_;
                    if (bpp == 32) found_fmts |= DWRITE_GLYPH_IMAGE_FORMATS_PREMULTIPLIED_B8G8R8A8_;
                    if (want_fmt == DWRITE_GLYPH_IMAGE_FORMATS_PNG_) {
                        bool is_ge = (sp >= ppem_lo);
                        bool take = (best_strike == UINT32_MAX) ||
                                    (is_ge && (!best_ge || sp < best_ppem)) ||
                                    (!is_ge && !best_ge && sp > best_ppem);
                        if (take) {
                            best_strike = s; best_ppem = sp; best_ge = is_ge;
                            best_off = g_off + mhdr + 4u; best_len = dlen;
                            best_ox = (mhdr >= 5) ? (int8_t)cbdt[g_off + 2] : 0;
                            best_oy = (mhdr >= 5) ? (int8_t)cbdt[g_off + 3] : 0;
                        }
                    }
                }
                break;
            }
        }
        if (out_fmts) *out_fmts |= found_fmts;
        if (!out_bytes) return found_fmts != 0;
        if (best_strike == UINT32_MAX) return false;
        if (best_len > UINT32_MAX || (uint64_t)best_len > out_bytes->max_size() || !tt::try_alloc_probe((size_t)best_len)) return false;
        out_bytes->assign(cbdt.data() + best_off, cbdt.data() + best_off + best_len);
        if (out_meta) {
            out_meta->pixelsPerEm = best_ppem;
            out_meta->uniqueDataId = 0x40000000u | (best_strike << 16) | glyph;
            out_meta->horizontalLeftOrigin.x = best_ox;
            out_meta->horizontalLeftOrigin.y = best_oy;
            if (best_len >= 24 && !memcmp(out_bytes->data(), "\x89PNG\r\n\x1a\n", 8) &&
                !memcmp(out_bytes->data() + 12, "IHDR", 4)) {
                out_meta->pixelSize.width = tt_rd32_be(out_bytes->data() + 16);
                out_meta->pixelSize.height = tt_rd32_be(out_bytes->data() + 20);
            }
        }
        return true;
    }

    static bool dw_bgra_glyph(FT_Face face, UINT16 glyph, UINT32 ppem,
                              std::vector<uint8_t> *out_bytes, DWRITE_GLYPH_IMAGE_DATA_ *out_meta)
    {
        if (!FT_HAS_COLOR(face)) return false;
        UINT32 req = ppem ? ppem : 32u;
        UINT32 used_ppem = req;
        if (face->num_fixed_sizes > 0 && face->available_sizes) {
            int best = 0;
            for (int i = 1; i < face->num_fixed_sizes; ++i) {
                uint32_t cur = (uint32_t)(face->available_sizes[i].y_ppem >> 6);
                uint32_t bval = (uint32_t)(face->available_sizes[best].y_ppem >> 6);
                bool cge = cur >= req, bge = bval >= req;
                if ((cge && (!bge || cur < bval)) || (!cge && !bge && cur > bval)) best = i;
            }
            if (FT_Select_Size(face, best)) return false;
            used_ppem = (uint32_t)(face->available_sizes[best].y_ppem >> 6);
        } else {
            if (FT_Set_Pixel_Sizes(face, 0, req)) return false;
        }
        if (FT_Load_Glyph(face, glyph, FT_LOAD_COLOR | FT_LOAD_RENDER)) return false;
        const FT_Bitmap &bm = face->glyph->bitmap;
        if (bm.pixel_mode != FT_PIXEL_MODE_BGRA || bm.width == 0 || bm.rows == 0 || !bm.buffer) return false;
        size_t row_cb = 0, tot_cb = 0;
        if (!tt::checked_mul((size_t)bm.width, (size_t)4, &row_cb) ||
            !tt::checked_mul(row_cb, (size_t)bm.rows, &tot_cb) ||
            tot_cb > UINT32_MAX || !tt::try_alloc_probe(tot_cb))
            return false;
        out_bytes->resize(tot_cb);
        int pitch = bm.pitch;
        for (unsigned y = 0; y < bm.rows; ++y) {
            const uint8_t *src = pitch >= 0 ? (bm.buffer + (size_t)y * (size_t)pitch)
                                            : (bm.buffer + (size_t)(bm.rows - 1 - y) * (size_t)(-pitch));
            memcpy(out_bytes->data() + (size_t)y * row_cb, src, row_cb);
        }
        if (out_meta) {
            out_meta->pixelsPerEm = used_ppem;
            out_meta->pixelSize.width = bm.width;
            out_meta->pixelSize.height = bm.rows;
            out_meta->horizontalLeftOrigin.x = -face->glyph->bitmap_left;
            out_meta->horizontalLeftOrigin.y = face->glyph->bitmap_top;
            out_meta->uniqueDataId = 0x80000000u | ((used_ppem & 0x7FFFu) << 16) | glyph;
        }
        return true;
    }

    static inline __attribute__((always_inline)) std::unordered_set<void *> &glyph_img_live()
    {
        return ColdSingleton<std::unordered_set<void *>>::get();
    }
    static inline __attribute__((always_inline)) std::unordered_set<void *> *glyph_img_live_try()
    {
        return ColdSingleton<std::unordered_set<void *>>::try_get();
    }

    static WINAPI __attribute__((noinline)) HRESULT get_glyph_image_formats_slow(
        FontFace *self, UINT16 glyph, UINT32 ppem_first, UINT32 ppem_last, int face_fmts, DWRITE_GLYPH_IMAGE_FORMATS_ *formats)
    {
        constexpr int kOutlineOnly = DWRITE_GLYPH_IMAGE_FORMATS_TRUETYPE_ | DWRITE_GLYPH_IMAGE_FORMATS_CFF_;
        int fmts = DWRITE_GLYPH_IMAGE_FORMATS_NONE_;
        if (face_fmts & (DWRITE_GLYPH_IMAGE_FORMATS_COLR_ | DWRITE_GLYPH_IMAGE_FORMATS_COLR_PAINT_TREE_)) {
            fmts |= (int)dwrite_glyph_image_formats(self->data.get(), glyph) & ~kOutlineOnly;
        }
        const bool want_svg = (face_fmts & DWRITE_GLYPH_IMAGE_FORMATS_SVG_) != 0;
        const bool want_sbix = (ppem_first <= ppem_last) &&
            (face_fmts & (DWRITE_GLYPH_IMAGE_FORMATS_PNG_ | DWRITE_GLYPH_IMAGE_FORMATS_JPEG_ | DWRITE_GLYPH_IMAGE_FORMATS_TIFF_)) != 0;
        const bool want_cbdt = (ppem_first <= ppem_last) &&
            (face_fmts & (DWRITE_GLYPH_IMAGE_FORMATS_PNG_ | DWRITE_GLYPH_IMAGE_FORMATS_PREMULTIPLIED_B8G8R8A8_)) != 0;
        if (want_svg || want_sbix || want_cbdt) {
            tt::SysvScopedLock l(self->data->lock);
            if (glyph < (UINT32)self->data->face->num_glyphs) {
                if (want_svg && dw_svg_glyph(self->data->face, glyph, nullptr, nullptr))
                    fmts |= DWRITE_GLYPH_IMAGE_FORMATS_SVG_;
                if (want_sbix)
                    dw_sbix_glyph(self->data->face, glyph, ppem_first, ppem_last, 0, nullptr, nullptr, &fmts);
                if (want_cbdt)
                    dw_cbdt_glyph(self->data->face, glyph, ppem_first, ppem_last, 0, nullptr, nullptr, &fmts);
            }
        }
        DWRITE_GLYPH_IMAGE_FORMATS_ res = (DWRITE_GLYPH_IMAGE_FORMATS_)fmts;
        if (!tt_poke_copy(formats, &res, sizeof res)) {
            tt_raise_av(true, formats);
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetGlyphImageFormats(UINT16 glyph, UINT32 ppem_first, UINT32 ppem_last, DWRITE_GLYPH_IMAGE_FORMATS_ *formats) override
    {
        if (__builtin_expect(!dwrite_writable_small(formats, sizeof *formats) || !tt_poke_zero(formats, sizeof *formats), 0)) {
            TT_COLD_CALL(dwrite_raise_av_write_cold, (uintptr_t)formats, 0);
            return E_POINTER;
        }
        /* Win11 26100 (S139-RP-01, p8s3/dw_glyph_fmts): 4-arg GetGlyphImageFormats reports only image/color glyph
         * formats (COLR/SVG/PNG/JPEG/TIFF/BGRA), returning NONE (0) for monochrome TrueType/CFF outline glyphs.
         * Vector formats (COLR/SVG) are ppem-independent; inverted ppem ranges only skip bitmap strikes. */
        int32_t face_fmts = -1;
        if (FaceReadCache *rc = rcache.get())
            face_fmts = rc->image_formats.load(std::memory_order_acquire);
        if (__builtin_expect(face_fmts < 0, 0))
            face_fmts = (int32_t)TT_COLD_CALL(face_image_formats_cold, data.get(), rcache.get());
        constexpr int kOutlineOnly = DWRITE_GLYPH_IMAGE_FORMATS_TRUETYPE_ | DWRITE_GLYPH_IMAGE_FORMATS_CFF_;
        if (__builtin_expect((face_fmts & ~kOutlineOnly) == 0, 1))
            return S_OK;
        return get_glyph_image_formats_slow(this, glyph, ppem_first, ppem_last, face_fmts, formats);
    }
    DWRITE_GLYPH_IMAGE_FORMATS_ WINAPI TT_NOSP GetGlyphImageFormats() override
    {
        if (FaceReadCache *rc = rcache.get()) {
            int32_t fmt = rc->image_formats.load(std::memory_order_acquire);
            if (__builtin_expect(fmt >= 0, 1)) return (DWRITE_GLYPH_IMAGE_FORMATS_)fmt;
        }
        return (DWRITE_GLYPH_IMAGE_FORMATS_)TT_COLD_CALL(face_image_formats_cold, data.get(), rcache.get());
    }
    HRESULT WINAPI GetGlyphImageData(UINT16 glyph, UINT32 ppem, DWRITE_GLYPH_IMAGE_FORMATS_ format, DWRITE_GLYPH_IMAGE_DATA_ *out_data, void **context) override
    {
        if ((out_data && !tt_mem_writable(out_data, sizeof *out_data)) ||
            (context && !tt_mem_writable(context, sizeof *context))) return E_INVALIDARG;
        bool z_ok = true;
        if (context) {
            void *null_ctx = nullptr;
            if (!tt_probe_poke_copy(context, &null_ctx, sizeof null_ctx)) z_ok = false;
        }
        if (out_data) {
            DWRITE_GLYPH_IMAGE_DATA_ zero = {};
            if (!tt_probe_poke_copy(out_data, &zero, sizeof zero)) z_ok = false;
        }
        if (!z_ok || !out_data || !context) return E_INVALIDARG;
        constexpr int IMG_MASK = DWRITE_GLYPH_IMAGE_FORMATS_SVG_ | DWRITE_GLYPH_IMAGE_FORMATS_PNG_ |
            DWRITE_GLYPH_IMAGE_FORMATS_JPEG_ | DWRITE_GLYPH_IMAGE_FORMATS_TIFF_ | DWRITE_GLYPH_IMAGE_FORMATS_PREMULTIPLIED_B8G8R8A8_;
        int f = (int)format;
        if (!f || (f & ~IMG_MASK) || (f & (f - 1))) return E_INVALIDARG;
        if (glyph >= GetGlyphCount()) return E_INVALIDARG;

        DWRITE_GLYPH_IMAGE_DATA_ res = {};
        std::vector<uint8_t> bytes;
        bool found = false;
        {
            tt::SysvScopedLock l(data->lock);
            if (f == DWRITE_GLYPH_IMAGE_FORMATS_SVG_) {
                UINT32 uid = 0;
                found = dw_svg_glyph(data->face, glyph, &bytes, &uid);
                res.uniqueDataId = uid;
                res.pixelsPerEm = 0;
            } else if (f == DWRITE_GLYPH_IMAGE_FORMATS_PNG_ ||
                       f == DWRITE_GLYPH_IMAGE_FORMATS_JPEG_ ||
                       f == DWRITE_GLYPH_IMAGE_FORMATS_TIFF_) {
                found = dw_sbix_glyph(data->face, glyph, ppem, UINT32_MAX, f, &bytes, &res, nullptr);
                if (!found && f == DWRITE_GLYPH_IMAGE_FORMATS_PNG_)
                    found = dw_cbdt_glyph(data->face, glyph, ppem, UINT32_MAX, f, &bytes, &res, nullptr);
            } else if (f == DWRITE_GLYPH_IMAGE_FORMATS_PREMULTIPLIED_B8G8R8A8_) {
                found = dw_bgra_glyph(data->face, glyph, ppem, &bytes, &res);
            }
        }
        if (!found || bytes.empty()) return S_OK;
        if (bytes.size() > UINT32_MAX) return E_OUTOFMEMORY;
        void *gbuf = tt_heap_alloc(bytes.size(), false);
        if (!gbuf) return E_OUTOFMEMORY;
        memcpy(gbuf, bytes.data(), bytes.size());
        bool ins_ok = false;
        {
            tt::SysvScopedLock lk(g_glyph_img_ctx_lock);
            if (tt::try_hash_insert_probe(glyph_img_live())) {
                glyph_img_live().insert(gbuf);
                ins_ok = true;
            }
        }
        if (!ins_ok) {
            tt_heap_free(gbuf);
            return E_OUTOFMEMORY;
        }
        res.imageData = gbuf;
        res.imageDataSize = (UINT32)bytes.size();
        if (!tt_probe_poke_copy(out_data, &res, sizeof res) || !tt_probe_poke_copy(context, &gbuf, sizeof gbuf)) {
            DWRITE_GLYPH_IMAGE_DATA_ zero = {};
            void *null_ctx = nullptr;
            (void)tt_probe_poke_copy(out_data, &zero, sizeof zero);
            (void)tt_probe_poke_copy(context, &null_ctx, sizeof null_ctx);
            bool owned = false;
            {
                tt::SysvScopedLock lk(g_glyph_img_ctx_lock);
                owned = glyph_img_live().erase(gbuf) > 0;
            }
            if (owned) tt_heap_free(gbuf);
            return E_INVALIDARG;
        }
        return S_OK;
    }
    static WINAPI __attribute__((noinline)) void release_glyph_img_data_slow(void *context, std::unordered_set<void *> *live)
    {
        bool owned = false;
        {
            tt::SysvScopedLock lk(g_glyph_img_ctx_lock);
            owned = live->erase(context) > 0;
        }
        if (owned) tt_heap_free(context);
    }
    void WINAPI TT_NOSP ReleaseGlyphImageData(void *context) override
    {
        if (!context) return;
        if (auto *live = glyph_img_live_try())
            release_glyph_img_data_slow(context, live);
    }

    /* ---- IDWriteFontFace5 */
    UINT32 WINAPI GetFontAxisValueCount() override { return (UINT32)axis_values.size(); }
    HRESULT WINAPI TT_NOSP GetFontAxisValues(DWRITE_FONT_AXIS_VALUE_ *values, UINT32 value_count) override
    {
        size_t n = axis_values.size();
        if ((value_count && !values) || value_count < n) return E_INVALIDARG;
        size_t cb = 0;
        if (n) {
            if (!tt::checked_mul(n, sizeof(DWRITE_FONT_AXIS_VALUE_), &cb) || !dwrite_mem_writable_ms(values, cb)) return E_INVALIDARG;
            const DWRITE_FONT_AXIS_VALUE_ *src = axis_values.data();
            for (size_t i = 0; i < n; i++) values[i] = src[i];
        }
        return S_OK;
    }
    BOOL WINAPI HasVariations() override { return has_variations ? TRUE : FALSE; }
    HRESULT WINAPI GetFontResource(IDWriteFontResource **resource) override
    {
        return dwrite_create_font_resource(files.empty() ? nullptr : files[0].get(), unix_path, index, resource);
    }
    BOOL WINAPI Equals(IDWriteFontFace *other) override;

    /* ---- IDWriteFontFace6 */
    HRESULT WINAPI GetFamilyNames(DWRITE_FONT_FAMILY_MODEL_ model, IDWriteLocalizedStrings **names) override
    {
        if (!names || !tt_poke_zero(names, sizeof(*names))) return E_INVALIDARG;
        if (model != DWRITE_FONT_FAMILY_MODEL_TYPOGRAPHIC_ && model != DWRITE_FONT_FAMILY_MODEL_WEIGHT_STRETCH_STYLE_) return E_INVALIDARG;
        return dwrite_publish_com(names, dwrite_make_localized_strings(dwrite_face_family_names_model(data.get(), model)));
    }
    HRESULT WINAPI GetFaceNames(DWRITE_FONT_FAMILY_MODEL_ model, IDWriteLocalizedStrings **names) override
    {
        if (!names || !tt_poke_zero(names, sizeof(*names))) return E_INVALIDARG;
        if (model != DWRITE_FONT_FAMILY_MODEL_TYPOGRAPHIC_ && model != DWRITE_FONT_FAMILY_MODEL_WEIGHT_STRETCH_STYLE_) return E_INVALIDARG;
        return dwrite_publish_com(names, dwrite_make_localized_strings(dwrite_face_face_names_model(data.get(), model)));
    }

    /* ---- IDWriteFontFace7 */
    DWRITE_PAINT_FEATURE_LEVEL_ WINAPI GetPaintFeatureLevel(DWRITE_GLYPH_IMAGE_FORMATS_ format) override
    {
        if (format != DWRITE_GLYPH_IMAGE_FORMATS_COLR_PAINT_TREE_) return DWRITE_PAINT_FEATURE_LEVEL_NONE_;
        return dwrite_face_paint_feature_level(data.get());
    }
    HRESULT WINAPI CreatePaintReader(DWRITE_GLYPH_IMAGE_FORMATS_ format, DWRITE_PAINT_FEATURE_LEVEL_ level, IDWritePaintReader **reader) override
    {
        if (!reader || !tt_poke_zero(reader, sizeof(*reader))) return E_INVALIDARG;
        if (format != DWRITE_GLYPH_IMAGE_FORMATS_COLR_PAINT_TREE_ ||
            (level != DWRITE_PAINT_FEATURE_LEVEL_COLR_V0_ && level != DWRITE_PAINT_FEATURE_LEVEL_COLR_V1_))
            return E_INVALIDARG;
        return dwrite_create_paint_reader(data, level, reader);
    }
};

/* outlines: FreeType's (y up, design units) to DirectWrite's (y down, DIPs), quadratics as cubics.
 * Decompose into a local command buffer while holding data->lock, then replay to the caller's sink
 * after unlocking so re-entrant calls back into FontFace never self-deadlock. */
struct OutlineOp {
    enum Kind : uint8_t { BEGIN, END, LINE, BEZIER_OP } kind;
    POINT2F p1, p2, p3;
};
/* sideways: the glyph turns a quarter left about its vertical origin (vx, vy, design units), which sits at (ox, oy) */
struct OutlineCtx { std::vector<OutlineOp> *ops; FLOAT scale, ox, oy; bool open, has_pending, oom; POINT2F last, pending; bool side; FLOAT vx, vy; };
POINT2F pt_of(const OutlineCtx *c, const FT_Vector *v)
{
    if (c->side) return { c->ox + (c->vy - v->y) * c->scale, c->oy - (v->x - c->vx) * c->scale };
    return { c->ox + v->x * c->scale, c->oy - v->y * c->scale };
}
bool ol_push(OutlineCtx *c, const OutlineOp &op)
{
    if (!tt::try_vec_grow(*c->ops, c->ops->size() + 1u)) { c->oom = true; return false; }
    c->ops->push_back(op);
    return true;
}
bool ol_commit_begin(OutlineCtx *c)
{
    if (c->has_pending) {
        if (!ol_push(c, { OutlineOp::BEGIN, c->pending, {}, {} })) return false;
        c->open = true;
        c->has_pending = false;
    }
    return true;
}
int ol_move(const FT_Vector *to, void *u)
{
    OutlineCtx *c = (OutlineCtx *)u;
    if (c->open) {
        if (!ol_push(c, { OutlineOp::END, {}, {}, {} })) return 1;
        c->open = false;
    }
    c->last = c->pending = pt_of(c, to);
    c->has_pending = true;
    return 0;
}
int ol_line(const FT_Vector *to, void *u)
{
    OutlineCtx *c = (OutlineCtx *)u;
    if (!ol_commit_begin(c)) return 1;
    c->last = pt_of(c, to);
    return ol_push(c, { OutlineOp::LINE, c->last, {}, {} }) ? 0 : 1;
}
int ol_conic(const FT_Vector *ctl, const FT_Vector *to, void *u)
{
    OutlineCtx *c = (OutlineCtx *)u;
    if (!ol_commit_begin(c)) return 1;
    POINT2F q = pt_of(c, ctl), p = pt_of(c, to), s = c->last;
    if (!ol_push(c, { OutlineOp::BEZIER_OP,
        { s.x + 2.f / 3 * (q.x - s.x), s.y + 2.f / 3 * (q.y - s.y) },
        { p.x + 2.f / 3 * (q.x - p.x), p.y + 2.f / 3 * (q.y - p.y) }, p }))
        return 1;
    c->last = p;
    return 0;
}
int ol_cubic(const FT_Vector *c1, const FT_Vector *c2, const FT_Vector *to, void *u)
{
    OutlineCtx *c = (OutlineCtx *)u;
    if (!ol_commit_begin(c)) return 1;
    POINT2F p3 = pt_of(c, to);
    if (!ol_push(c, { OutlineOp::BEZIER_OP, pt_of(c, c1), pt_of(c, c2), p3 })) return 1;
    c->last = p3;
    return 0;
}
HRESULT WINAPI FontFace::GetGlyphRunOutline(FLOAT em, const UINT16 *glyphs, const FLOAT *adv, const DWRITE_GLYPH_OFFSET_ *offs, UINT32 n, BOOL sideways, BOOL rtl, IDWriteGeometrySink *sink)
{
    if (!sink || !tt_probe_com_iface(sink, 10, true) || (n && !glyphs)) return E_INVALIDARG;
    if (!n) return S_OK;
    if (!tt_probe_read_array(glyphs, n, sizeof(UINT16)) ||
        (adv && !tt_probe_read_array(adv, n, sizeof(FLOAT))) ||
        (offs && !tt_probe_read_array(offs, n, sizeof(DWRITE_GLYPH_OFFSET_))))
        return E_INVALIDARG;
    tt::SelfPin<FontFace> self_pin(this);
    DWRITE_FONT_METRICS_ fm; GetMetrics(&fm);
    { tt::CallOut app; sink->SetFillMode(1 /* D2D1_FILL_MODE_WINDING */); }
    auto *ops_ptr = new (std::nothrow) std::vector<OutlineOp>();
    if (!ops_ptr) return E_OUTOFMEMORY;
    std::unique_ptr<std::vector<OutlineOp>> ops_own(ops_ptr);
    tt::UnwindUndo ops_undo(ops_ptr, [](void *p) { delete static_cast<std::vector<OutlineOp> *>(p); });
    BEZIER *gb = (BEZIER *)tt_heap_alloc(sizeof(BEZIER), false);
    if (!gb) return E_OUTOFMEMORY;
    tt::UnwindUndo gb_undo(gb, tt_heap_free);
    std::vector<OutlineOp> &ops = *ops_ptr;
    FLOAT pen = 0;
    constexpr UINT32 CHUNK = 256;
    UINT16 gin[CHUNK];
    FLOAT ain[CHUNK];
    DWRITE_GLYPH_OFFSET_ oin[CHUNK];
    for (UINT32 off = 0, k = 0; off < n; off += k) {
        k = std::min(CHUNK, n - off);
        if (!tt_peek_copy(gin, glyphs + off, (size_t)k * sizeof(UINT16)) ||
            (adv && !tt_peek_copy(ain, adv + off, (size_t)k * sizeof(FLOAT))) ||
            (offs && !tt_peek_copy(oin, offs + off, (size_t)k * sizeof(DWRITE_GLYPH_OFFSET_)))) {
            gb_undo.end(); tt_heap_free(gb);
            return E_INVALIDARG;
        }
        bool oom = false;
        {
            tt::SysvScopedLock l(data->lock);
            FT_Face f = data->face;
            FLOAT scale = em / (f->units_per_EM ? f->units_per_EM : 2048);
            FT_Outline_Funcs fn = { ol_move, ol_line, ol_conic, ol_cubic, 0, 0 };
            for (UINT32 i = 0; i < k; i++) {
                if (FT_Load_Glyph(f, gin[i], FT_LOAD_NO_SCALE | FT_LOAD_NO_HINTING | FT_LOAD_NO_BITMAP)) continue;
                VMetrics v = sideways ? vertical_metrics(f, fm) : VMetrics{};
                FLOAT advance = adv ? ain[i] : (sideways ? v.advance : f->glyph->metrics.horiAdvance) * scale;
                if (rtl) pen -= advance;
                if (f->glyph->format == FT_GLYPH_FORMAT_OUTLINE && f->glyph->outline.n_contours > 0 && f->glyph->outline.n_points > 1) {
                    if (sims & 1) FT_Outline_Embolden(&f->glyph->outline, f->units_per_EM / 24);   /* DWRITE_FONT_SIMULATIONS_BOLD */
                    if (sims & 2) { FT_Matrix sl = { 0x10000, DWRITE_OBLIQUE_SLANT, 0, 0x10000 }; FT_Outline_Transform(&f->glyph->outline, &sl); }   /* OBLIQUE: ~12 degrees */
                    OutlineCtx c = { &ops, scale, pen + (offs ? oin[i].advanceOffset * (rtl ? -1.f : 1.f) : 0), offs ? -oin[i].ascenderOffset : 0, false, false, false, { 0, 0 }, { 0, 0 },
                                     sideways != 0, f->glyph->metrics.horiAdvance / 2.f, (FLOAT)v.vorg_y };
                    FT_Outline_Decompose(&f->glyph->outline, &fn, &c);
                    if (c.oom || (c.open && !ol_push(&c, { OutlineOp::END, {}, {}, {} }))) { oom = true; break; }
                }
                if (!rtl) pen += advance;
            }
        }
        if (oom) {
            gb_undo.end();
            tt_heap_free(gb);
            return E_OUTOFMEMORY;
        }
        for (const OutlineOp &op : ops) {
            tt::CallOut app;
            switch (op.kind) {
            case OutlineOp::BEGIN: sink->BeginFigure(op.p1, 0 /* FILLED */); break;
            case OutlineOp::END: sink->EndFigure(1 /* CLOSED */); break;
            case OutlineOp::LINE: gb->p1 = op.p1; sink->AddLines(&gb->p1, 1); break;
            case OutlineOp::BEZIER_OP: gb->p1 = op.p1; gb->p2 = op.p2; gb->p3 = op.p3; sink->AddBeziers(gb, 1); break;
            }
        }
        ops.clear();
    }
    gb_undo.end();
    tt_heap_free(gb);
    return S_OK;
}

tt::ComPtr<FontFace> as_font_face(IDWriteFontFace *face)
{
    return font_face_live().acquire(face);
}
BOOL WINAPI FontFace::Equals(IDWriteFontFace *other)
{
    if (!other) return FALSE;
    if (other == static_cast<IDWriteFontFace *>(this)) return TRUE;
    if (auto o = as_font_face(other)) {
        if (index != o->index || sims != o->sims || axis_values.size() != o->axis_values.size()) return FALSE;
        for (size_t i = 0; i < axis_values.size(); i++)
            if (axis_values[i].axisTag != o->axis_values[i].axisTag || axis_values[i].value != o->axis_values[i].value) return FALSE;
        if (!unix_path.empty() && !o->unix_path.empty()) return unix_path == o->unix_path ? TRUE : FALSE;
        if (!files.empty() && !o->files.empty()) return dwrite_font_files_equal(files[0].get(), o->files[0].get()) ? TRUE : FALSE;
        return FALSE;
    }
    return FALSE;
}

} // namespace
std::shared_ptr<FaceData> dwrite_face_data(IDWriteFontFace *face, int *sims)
{
    if (sims) *sims = 0;
    auto ff = as_font_face(face);
    if (!ff) return nullptr;
    if (sims) *sims = ff->sims;
    return ff->data;
}
namespace {

/* d: the opened face, null: open it */
HRESULT make_face(IDWriteFontFile *file, const std::string &unix_path, UINT32 index, int sims, FontFace **out,
    std::shared_ptr<FaceData> d = nullptr, const DWRITE_FONT_AXIS_VALUE_ *req_axes = nullptr, UINT32 req_axis_count = 0,
    const ws &win32_family = {})
{
    *out = NULL;
    if (index > (UINT32)INT32_MAX || (sims & ~3) != 0) return E_INVALIDARG;
    HRESULT shr = S_OK;
    if (!d) d = unix_path.empty() ? open_font_file_face(file, (int)index, &shr) : open_face_file(unix_path, (int)index);
    if (!d) {
        if (FAILED(shr)) return shr;
        if (index > 0) {
            auto d0 = unix_path.empty() ? open_font_file_face(file, 0) : open_face_file(unix_path, 0);
            if (d0) return E_INVALIDARG;   /* valid font file, out-of-range face index */
        }
        return DWRITE_E_FILEFORMAT;
    }
    bool use_cache = !req_axes || !req_axis_count;
    if (use_cache) {
        FontFace *cached = nullptr;
        {
            tt::ScopedFastRdLock l(font_face_cache_lock);
            auto &m = font_face_cache();
            auto it = m.find({ d.get(), sims, win32_family });
            if (it != m.end() && it->second->try_addref()) cached = it->second;
        }
        if (cached) { *out = cached; return S_OK; }
    }
    auto *f = new (std::nothrow) FontFace();
    if (!f) return E_OUTOFMEMORY;
    f->data = d; f->rcache = face_read_cache_get(d.get()); f->index = index; f->sims = sims; f->unix_path = unix_path; f->win32_family = win32_family;
    if (file) {
        tt::UnwindUndo f_undo(f, [](void *q) { ((FontFace *)q)->Release(); });
        bool ok = dwrite_addref_safe(file);
        f_undo.end();
        if (!ok) { f->Release(); return E_INVALIDARG; }
        f->files.push_back(CallOutPtr<IDWriteFontFile>(file));
    } else if (IDWriteFontFile *lf = local_file(unix_path)) f->files.push_back(CallOutPtr<IDWriteFontFile>(lf));
    {
        tt::SysvScopedLock l(d->lock);
        const char *fmt = FT_Get_Font_Format(d->face);
        f->type = d->face->num_faces > 1 ? 2 : fmt && !strcmp(fmt, "CFF") ? 0 : 1;
    }
    if (req_axes && req_axis_count) {
        if (!tt::try_vec_grow(f->ref_axis_values, req_axis_count)) { f->Release(); return E_OUTOFMEMORY; }
        f->ref_axis_values.assign(req_axes, req_axes + req_axis_count);
    }
    std::vector<DWriteAxisInfo> info;
    dwrite_face_axes(d.get(), info, &f->has_variations);
    if (!tt::try_vec_grow(f->axis_values, info.size())) { f->Release(); return E_OUTOFMEMORY; }
    for (const auto &a : info) {
        FLOAT val = a.def_val;
        if (a.tag == DWRITE_FONT_AXIS_TAG_WEIGHT_ && (sims & 1)) val = 700.0f;
        if (a.tag == DWRITE_FONT_AXIS_TAG_SLANT_ && (sims & 2)) val = -20.0f;
        for (UINT32 i = 0; req_axes && i < req_axis_count; i++) {
            if (req_axes[i].axisTag == a.tag && isfinite(req_axes[i].value))
                val = (a.attrs & DWRITE_FONT_AXIS_ATTRIBUTES_VARIABLE_) ? std::clamp(req_axes[i].value, a.min_val, std::max(a.min_val, a.max_val)) : val;   /* a Type 1 MM axis may run downwards */
        }
        f->axis_values.push_back({ a.tag, val });
    }
    if (use_cache) {
        FontFace *existing = nullptr;
        {
            tt::ScopedFastWrLock l(font_face_cache_lock);
            auto &m = font_face_cache();
            FaceCacheKey fkey{ d.get(), sims, win32_family };
            auto it = m.find(fkey);
            if (it != m.end() && it->second->try_addref()) {
                existing = it->second;
            } else {
                f->cached = true;
                font_face_live().add(f);
                m[std::move(fkey)] = f;
            }
        }
        if (existing) {
            f->Release();
            *out = existing;
            return S_OK;
        }
    } else {
        font_face_live().add(f);
    }
    *out = f;
    return S_OK;
}
HRESULT make_face(IDWriteFontFile *file, const std::string &unix_path, UINT32 index, int sims, IDWriteFontFace **out, std::shared_ptr<FaceData> d = nullptr)
{
    FontFace *f = NULL;
    HRESULT hr = make_face(file, unix_path, index, sims, &f, std::move(d));
    *out = f;
    return hr;
}

/* ---- collections, families, fonts ---- */
struct Collection;
struct Factory;
void factory_detach_sys_coll(Factory *f, Collection *c);
void factory_release(Factory *f);
struct Font final : tt::LiveCom<Font, IDWriteFont3> {
    tt::ComPtr<IDWriteFontCollection> coll;
    tt::ComPtr<IDWriteFontFamily> fam;
    const CollectionData *data = nullptr; int fi = 0; int sims = 0;
    std::shared_ptr<FaceData> held;   /* a custom-loaded file's face, from its first use (custom_face_lock) */
    const FontEntry &e() const { return data->fonts.data()[fi]; }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDWriteFont, &IID_IDWriteFont1, &IID_IDWriteFont2 }); }
    HRESULT WINAPI GetFontFamily(IDWriteFontFamily **family) override;
    static TT_COLD_FN uintptr_t resolve_style_cold(uintptr_t f_ptr, uintptr_t)
    {
        auto *self = (Font *)f_ptr;
        const FontEntry &fe = self->e();
        int w = fe.weight, st = fe.stretch, sl = fe.style;
        bool cacheable = true;
        if (self->data == system_collection()) {
            if (auto d = self->face_data()) {
                face_style_props_cached(d.get(), &w, &st, &sl);
            } else {
                cacheable = false;
            }
        }
        uint32_t packed = ((uint32_t)w & 0xFFFFu) | (((uint32_t)st & 0xFFu) << 16) | (((uint32_t)sl & 0xFFu) << 24);
        if (cacheable && (unsigned)w <= 0xFFFFu && (unsigned)st <= 0xFFu && (unsigned)sl <= 0xFEu)
            __atomic_store_n(&fe.resolved_style_props, packed, __ATOMIC_RELEASE);
        return (uintptr_t)packed;
    }
    static TT_COLD_FN uintptr_t resolve_flag_cold(uintptr_t f_ptr, uintptr_t which)
    {
        auto *self = (Font *)f_ptr;
        auto d = self->face_data();
        if (!d) return (uintptr_t)FALSE;
        const FontEntry &fe = self->e();
        BOOL res = FALSE;
        if (which == 0) {
            res = face_is_symbol(d.get());
            __atomic_store_n(&fe.cached_symbol, res ? (int8_t)1 : (int8_t)0, __ATOMIC_RELEASE);
        } else if (which == 1) {
            res = face_is_monospaced_cached(d.get());
            __atomic_store_n(&fe.cached_mono, res ? (int8_t)1 : (int8_t)0, __ATOMIC_RELEASE);
        } else {
            res = face_is_color_cached(d.get());
            __atomic_store_n(&fe.cached_color, res ? (int8_t)1 : (int8_t)0, __ATOMIC_RELEASE);
        }
        return (uintptr_t)res;
    }
    int WINAPI TT_NOSP GetWeight() override
    {
        if (sims & 1) return 700;
        uint32_t sp = __atomic_load_n(&e().resolved_style_props, __ATOMIC_ACQUIRE);
        if (__builtin_expect(sp != UINT32_MAX, 1)) return (int)(sp & 0xFFFFu);
        return (int)(TT_COLD_CALL(resolve_style_cold, this, 0) & 0xFFFFu);
    }
    int WINAPI TT_NOSP GetStretch() override
    {
        uint32_t sp = __atomic_load_n(&e().resolved_style_props, __ATOMIC_ACQUIRE);
        if (__builtin_expect(sp != UINT32_MAX, 1)) return (int)((sp >> 16) & 0xFFu);
        return (int)((TT_COLD_CALL(resolve_style_cold, this, 0) >> 16) & 0xFFu);
    }
    int WINAPI TT_NOSP GetStyle() override
    {
        if (sims & 2) return 1;
        uint32_t sp = __atomic_load_n(&e().resolved_style_props, __ATOMIC_ACQUIRE);
        if (__builtin_expect(sp != UINT32_MAX, 1)) return (int)((sp >> 24) & 0xFFu);
        return (int)((TT_COLD_CALL(resolve_style_cold, this, 0) >> 24) & 0xFFu);
    }
    BOOL WINAPI TT_NOSP IsSymbolFont() override
    {
        int8_t v = __atomic_load_n(&e().cached_symbol, __ATOMIC_ACQUIRE);
        if (__builtin_expect(v >= 0, 1)) return v ? TRUE : FALSE;
        return (BOOL)TT_COLD_CALL(resolve_flag_cold, this, 0);
    }
    HRESULT WINAPI GetFaceNames(IDWriteLocalizedStrings **names) override
    {
        if (!names || !tt_mem_writable(names, sizeof(*names))) return E_INVALIDARG;
        if (sims) {
            const ws n = sims == 1 ? u"Bold" : (sims == 3 || GetWeight() >= 600) ? u"Bold Oblique" : u"Oblique";
            return dwrite_publish_com(names, strings_of(n));
        }
        return dwrite_publish_com(names, strings_of(e().face_name));
    }
    HRESULT WINAPI GetInformationalStrings(int id, IDWriteLocalizedStrings **s, BOOL *exists) override
    {
        if (!s || !exists) return E_INVALIDARG;
        if (!tt_poke_zero(s, sizeof(*s)) || !tt_poke_zero(exists, sizeof(*exists))) return E_INVALIDARG;
        ws v;
        switch (id) {
        case 11: case 13: case 19: v = e().family; break;        /* WIN32_FAMILY_NAMES, TYPOGRAPHIC_FAMILY_NAMES, WWS_FAMILY_NAME */
        case 12: case 14: v = e().face_name; break;              /* WIN32_SUBFAMILY_NAMES, TYPOGRAPHIC_SUBFAMILY_NAMES */
        case 16: v = e().full_name.empty() ? e().family + u" " + e().face_name : e().full_name; break;   /* FULL_NAME */
        case 17: v = e().postscript; break;                      /* POSTSCRIPT_NAME */
        default:
            if (auto d = face_data()) {
                auto items = dwrite_face_info_strings(d.get(), id);
                if (!items.empty())
                    return dwrite_publish_info_strings(s, exists, dwrite_make_localized_strings(std::move(items)));
            }
            return S_OK;
        }
        if (v.empty()) return S_OK;
        return dwrite_publish_info_strings(s, exists, strings_of(v));
    }
    int WINAPI GetSimulations() override { return sims; }
    void WINAPI GetMetrics(DWRITE_FONT_METRICS_ *m) override
    {
        if (!m) return;
        if (auto d = face_data()) face_metrics(d.get(), m);
        else { DWRITE_FONT_METRICS_ z = {}; tt_poke_struct(m, z); }
    }
    HRESULT WINAPI HasCharacter(UINT32 cp, BOOL *exists) override
    {
        if (!exists || !tt_mem_writable(exists, sizeof(*exists))) return E_INVALIDARG;
        auto d = face_data();
        BOOL has = (d && face_glyph_index(d.get(), cp) != 0) ? TRUE : FALSE;
        if (!tt_poke(exists, has)) return E_INVALIDARG;
        return d ? S_OK : DWRITE_E_FILEFORMAT;
    }
    HRESULT WINAPI CreateFontFace(IDWriteFontFace **face) override
    {
        if (!face) return E_INVALIDARG;
        *face = NULL;
        auto d = face_data();
        if (!d) return DWRITE_E_FILEFORMAT;
        FontFace *ff = NULL;
        HRESULT hr = make_face(e().file.get(), e().path, (UINT32)e().index, sims, &ff, d, nullptr, 0, e().family);
        *face = ff;
        return hr;
    }
    /* null when the file does not open */
    std::shared_ptr<FaceData> face_data()
    {
        if (!e().path.empty()) return open_face_file(e().path, e().index);
        std::shared_ptr<FaceData> res;
        {
            tt::ScopedFastRdLock l(custom_face_lock);
            if (held) return held;
            res = e().live.lock();
        }
        if (!res) {
            res = open_font_file_face(e().file.get(), e().index);   /* the program's loader: no lock held */
            if (!res) return nullptr;
        }
        std::shared_ptr<FaceData> ret;
        {
            tt::ScopedFastWrLock l(custom_face_lock);
            if (!held) {
                held = e().live.lock();   /* another thread may have been faster */
                if (!held) e().live = held = res;
            }
            ret = held;
        }
        return ret;
    }

    /* ---- IDWriteFont1 and 2 */
    void WINAPI GetMetrics(DWRITE_FONT_METRICS1_ *m) override
    {
        if (!m) return;
        if (auto d = face_data()) face_metrics(d.get(), m);
        else { DWRITE_FONT_METRICS1_ z = {}; tt_poke_struct(m, z); }
    }
    void WINAPI GetPanose(DWRITE_PANOSE_ *p) override
    {
        if (!p) return;
        if (auto d = face_data()) dwrite_panose(d.get(), p);
        else (void)tt_poke_zero(p, sizeof *p);
    }
    HRESULT WINAPI GetUnicodeRanges(UINT32 max, DWRITE_UNICODE_RANGE_ *ranges, UINT32 *count) override
    {
        UINT32 zero = 0;
        if (count && !tt_probe_poke_copy(count, &zero, sizeof zero)) return E_INVALIDARG;
        auto d = face_data();
        return d ? dwrite_unicode_ranges(d.get(), max, ranges, count) : DWRITE_E_FILEFORMAT;
    }
    BOOL WINAPI TT_NOSP IsMonospacedFont() override
    {
        int8_t v = __atomic_load_n(&e().cached_mono, __ATOMIC_ACQUIRE);
        if (__builtin_expect(v >= 0, 1)) return v ? TRUE : FALSE;
        return (BOOL)TT_COLD_CALL(resolve_flag_cold, this, 1);
    }
    BOOL WINAPI TT_NOSP IsColorFont() override
    {
        int8_t v = __atomic_load_n(&e().cached_color, __ATOMIC_ACQUIRE);
        if (__builtin_expect(v >= 0, 1)) return v ? TRUE : FALSE;
        return (BOOL)TT_COLD_CALL(resolve_flag_cold, this, 2);
    }

    /* ---- IDWriteFont3 (shares IDWriteFont2's IID) */
    HRESULT WINAPI CreateFontFace(IDWriteFontFace3 **face3) override
    {
        if (!face3) return E_INVALIDARG;
        *face3 = NULL;
        auto d = face_data();
        if (!d) return DWRITE_E_FILEFORMAT;
        FontFace *ff = NULL;
        HRESULT hr = make_face(e().file.get(), e().path, (UINT32)e().index, sims, &ff, d, nullptr, 0, e().family);
        *face3 = ff;
        return hr;
    }
    BOOL WINAPI Equals(IDWriteFont *other) override;
    HRESULT WINAPI GetFontFaceReference(IDWriteFontFaceReference **reference) override
    {
        if (!reference) return E_INVALIDARG;
        *reference = NULL;
        DWRITE_FONT_AXIS_VALUE_ std_axes[4] = {
            { DWRITE_FONT_AXIS_TAG_WEIGHT_, (FLOAT)GetWeight() },
            { DWRITE_FONT_AXIS_TAG_WIDTH_, dwrite_stretch_to_width(GetStretch()) },
            { DWRITE_FONT_AXIS_TAG_ITALIC_, GetStyle() == 2 ? 1.0f : 0.0f },
            { DWRITE_FONT_AXIS_TAG_SLANT_, GetStyle() == 1 ? -20.0f : 0.0f },
        };
        IDWriteFontFaceReference1 *r1 = NULL;
        HRESULT hr = dwrite_create_font_face_ref1(e().file.get(), e().path, (UINT32)e().index, sims, std_axes, 4, &r1);
        *reference = r1;
        return hr;
    }
    BOOL WINAPI HasCharacter(UINT32 cp) override { BOOL has = FALSE; return !HasCharacter(cp, &has) && has; }
    int WINAPI GetLocality() override { return DWRITE_LOCALITY_LOCAL_; }
};
tt::ComPtr<Font> as_font(IDWriteFont *f)
{
    return Font::live().acquire(f);
}
BOOL WINAPI Font::Equals(IDWriteFont *other)
{
    auto o = as_font(other);
    if (!o || e().index != o->e().index || sims != o->sims) return FALSE;
    if (!e().path.empty() || !o->e().path.empty()) return e().path == o->e().path;
    return dwrite_font_files_equal(e().file.get(), o->e().file.get()) ? TRUE : FALSE;
}
Font *WINAPI __attribute__((noinline)) new_font_obj(IDWriteFontCollection *c, const CollectionData *d, int fi, int sims, IDWriteFontFamily *fam = nullptr)
{
    auto *f = new (std::nothrow) Font();
    if (!f) return nullptr;
    if (fam) { fam->AddRef(); f->fam = tt::ComPtr<IDWriteFontFamily>(fam); }
    else { c->AddRef(); f->coll = tt::ComPtr<IDWriteFontCollection>(c); }
    f->data = d; f->fi = fi; f->sims = sims;
    f->publish();
    return f;
}
static inline __attribute__((always_inline)) IDWriteFont *new_font(IDWriteFontCollection *c, const CollectionData *d, int fi, int sims, IDWriteFontFamily *fam = nullptr) { return new_font_obj(c, d, fi, sims, fam); }

/* helper to build DWriteFontDesc list from a subset of CollectionData::fonts */
std::vector<DWriteFontDesc> descs_from_indices(const CollectionData *data, const std::vector<int> &indices)
{
    std::vector<DWriteFontDesc> out;
    if (!data) return out;
    out.reserve(indices.size());
    for (int fi : indices) {
        if (fi < 0 || (size_t)fi >= data->fonts.size()) continue;
        const FontEntry &fe = data->fonts[(size_t)fi];
        DWriteFontDesc desc;
        desc.unix_path = fe.path;
        if (fe.file && dwrite_addref_safe(fe.file.get())) desc.file = tt::ComPtr<IDWriteFontFile>(fe.file.get());
        desc.index = (UINT32)fe.index;
        desc.sims = fe.sims;
        desc.weight = fe.weight;
        desc.stretch = fe.stretch;
        desc.style = fe.style;
        desc.family = fe.family;
        desc.face_name = fe.face_name;
        desc.full_name = fe.full_name;
        desc.postscript = fe.postscript;
        out.push_back(std::move(desc));
    }
    return out;
}

/* Pure font list (returned by IDWriteFontFamily::GetMatchingFonts): implements IDWriteFontList2. */
struct FontListObj final : tt::Com<FontListObj, IDWriteFontList2> {
    tt::ComPtr<IDWriteFontFamily> fam;
    tt::ComPtr<IDWriteFontCollection> coll;
    const CollectionData *data = nullptr; std::vector<int> fonts;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDWriteFontList, &IID_IDWriteFontList1, &IID_IDWriteFontList2 }); }
    HRESULT WINAPI GetFontCollection(IDWriteFontCollection **c) override
    {
        if (!c || !tt_mem_writable(c, sizeof *c)) return E_INVALIDARG;
        if (!tt_poke(c, (IDWriteFontCollection *)NULL)) return E_INVALIDARG;
        if (fam) return fam->GetFontCollection(c);
        if (IDWriteFontCollection *local = coll.get()) {
            local->AddRef();
            if (!tt_poke(c, local)) { local->Release(); return E_INVALIDARG; }
            return S_OK;
        }
        return E_FAIL;
    }
    UINT32 WINAPI GetFontCount() override { return (UINT32)fonts.size(); }
    HRESULT WINAPI TT_NOSP GetFont(UINT32 i, IDWriteFont **font) override
    {
        if (!font || !tt_poke_zero(font, sizeof(*font))) return E_INVALIDARG;
        if (i >= fonts.size()) return E_FAIL;
        const size_t fi = fonts.data()[i];
        return dwrite_publish_com(font, new_font(coll.get(), data, (int)fi, data->fonts.data()[fi].sims, fam.get()));
    }
    int WINAPI GetFontLocality(UINT32 i) override { return i < fonts.size() ? DWRITE_LOCALITY_LOCAL_ : DWRITE_LOCALITY_REMOTE_; }
    HRESULT WINAPI TT_NOSP GetFont(UINT32 i, IDWriteFont3 **font) override
    {
        if (!font || !tt_poke_zero(font, sizeof(*font))) return E_INVALIDARG;
        if (i >= fonts.size()) return E_FAIL;
        const size_t fi = fonts.data()[i];
        return dwrite_publish_com(font, static_cast<IDWriteFont3 *>(new_font_obj(coll.get(), data, (int)fi, data->fonts.data()[fi].sims, fam.get())));
    }
    HRESULT WINAPI GetFontFaceReference(UINT32 i, IDWriteFontFaceReference **reference) override
    {
        if (!reference || !tt_poke_zero(reference, sizeof(*reference))) return E_INVALIDARG;
        if (i >= fonts.size()) return E_FAIL;
        const FontEntry &fe = data->fonts.data()[fonts.data()[i]];
        DWRITE_FONT_AXIS_VALUE_ std_axes[4] = {
            { DWRITE_FONT_AXIS_TAG_WEIGHT_, (FLOAT)fe.weight },
            { DWRITE_FONT_AXIS_TAG_WIDTH_, dwrite_stretch_to_width(fe.stretch) },
            { DWRITE_FONT_AXIS_TAG_ITALIC_, fe.style == 2 ? 1.0f : 0.0f },
            { DWRITE_FONT_AXIS_TAG_SLANT_, fe.style == 1 ? -20.0f : 0.0f },
        };
        IDWriteFontFaceReference1 *r1 = NULL;
        HRESULT hr = dwrite_create_font_face_ref1(fe.file.get(), fe.path, (UINT32)fe.index, fe.sims, std_axes, 4, &r1);
        if (FAILED(hr)) return hr;
        return dwrite_publish_com(reference, static_cast<IDWriteFontFaceReference *>(r1));
    }
    HRESULT WINAPI GetFontSet(IDWriteFontSet1 **fontset) override
    {
        if (!fontset || !tt_poke_zero(fontset, sizeof(*fontset))) return E_INVALIDARG;
        return dwrite_create_font_set1_from_descs(descs_from_indices(data, fonts), fontset);
    }
};

/* Font family: implements IDWriteFontFamily2, plus an embedded tear-off for IDWriteFontList2
 * (different vtable slot layout than IDWriteFontFamily2; avoids multiple inheritance per com.h). */
struct FontFamilyObj final : tt::Com<FontFamilyObj, IDWriteFontFamily2> {
    struct List2TearOff : IDWriteFontList2 {
        FontFamilyObj *p;
        explicit List2TearOff(FontFamilyObj *parent) : p(parent) {}
        HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override { return p->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return p->AddRef(); }
        ULONG WINAPI TT_NOSP Release() override { return p->Release(); }
        HRESULT WINAPI GetFontCollection(IDWriteFontCollection **c) override { return p->GetFontCollection(c); }
        UINT32 WINAPI GetFontCount() override { return p->GetFontCount(); }
        HRESULT WINAPI TT_NOSP GetFont(UINT32 i, IDWriteFont **f) override { return p->GetFont(i, f); }
        int WINAPI GetFontLocality(UINT32 i) override { return p->GetFontLocality(i); }
        HRESULT WINAPI TT_NOSP GetFont(UINT32 i, IDWriteFont3 **f) override { return p->GetFont(i, f); }
        HRESULT WINAPI GetFontFaceReference(UINT32 i, IDWriteFontFaceReference **r) override { return p->GetFontFaceReference(i, r); }
        HRESULT WINAPI GetFontSet(IDWriteFontSet1 **fs) override { return p->GetFontSet(fs); }
    };
    List2TearOff list2_{ this };
    tt::ComPtr<IDWriteFontCollection> coll; const CollectionData *data; std::vector<int> fonts; int family;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_POINTER;
        if (*piid == IID_IDWriteFontList || *piid == IID_IDWriteFontList1 || *piid == IID_IDWriteFontList2) { AddRef(); *out = static_cast<IDWriteFontList2 *>(&list2_); return S_OK; }
        return qi(*piid, out, { &IID_IDWriteFontFamily, &IID_IDWriteFontFamily1, &IID_IDWriteFontFamily2 });
    }
    HRESULT WINAPI GetFontCollection(IDWriteFontCollection **c) override
    {
        if (!c || !tt_mem_writable(c, sizeof *c)) return E_INVALIDARG;
        if (!tt_poke(c, (IDWriteFontCollection *)NULL)) return E_INVALIDARG;
        IDWriteFontCollection *local = coll.get();
        if (!local) return E_FAIL;
        local->AddRef();
        if (!tt_poke(c, local)) { local->Release(); return E_INVALIDARG; }
        return S_OK;
    }
    UINT32 WINAPI GetFontCount() override { return (UINT32)fonts.size(); }
    HRESULT WINAPI TT_NOSP GetFont(UINT32 i, IDWriteFont **font) override
    {
        if (!font || !tt_poke_zero(font, sizeof(*font))) return E_INVALIDARG;
        if (i >= fonts.size()) return E_FAIL;
        const size_t fi = fonts.data()[i];
        return dwrite_publish_com(font, new_font(coll.get(), data, (int)fi, data->fonts.data()[fi].sims, this));
    }
    HRESULT WINAPI GetFamilyNames(IDWriteLocalizedStrings **names) override { if (!names || !tt_mem_writable(names, sizeof(*names))) return E_INVALIDARG; return dwrite_publish_com(names, strings_of(data->families[family].name)); }
    HRESULT WINAPI GetFirstMatchingFont(int weight, int stretch, int style, IDWriteFont **font) override
    {
        if (!font || !tt_poke_zero(font, sizeof(*font))) return E_INVALIDARG;
        int fi = match_font(data, data->families[family], weight, stretch, style);
        if (fi < 0) return DWRITE_E_NOFONT;
        const FontEntry &e = data->fonts[fi];
        int sims = e.sims;
        int ew = e.weight;
        if (data == system_collection() && !e.path.empty()) {
            uint32_t sp = __atomic_load_n(&e.resolved_style_props, __ATOMIC_ACQUIRE);
            if (sp != UINT32_MAX) {
                ew = (int)(sp & 0xFFFFu);
            } else if (auto d = open_face_file(e.path, e.index)) {
                int st = e.stretch, sl = e.style;
                face_style_props_cached(d.get(), &ew, &st, &sl);
                if ((unsigned)ew <= 0xFFFFu && (unsigned)st <= 0xFFu && (unsigned)sl <= 0xFEu) {
                    uint32_t packed = ((uint32_t)ew & 0xFFFFu) | (((uint32_t)st & 0xFFu) << 16) | (((uint32_t)sl & 0xFFu) << 24);
                    __atomic_store_n(&e.resolved_style_props, packed, __ATOMIC_RELEASE);
                }
            }
        }
        if (weight >= 600 && ew <= 500) sims |= 1;                             /* bold simulation */
        if (style != 0 && e.style == 0) sims |= 2;                             /* oblique simulation */
        return dwrite_publish_com(font, new_font(coll.get(), data, fi, sims, this));
    }
    HRESULT WINAPI GetMatchingFonts(int weight, int stretch, int style, IDWriteFontList **out) override
    {
        if (!out || !tt_poke_zero(out, sizeof(*out))) return E_INVALIDARG;
        auto *l = new (std::nothrow) FontListObj();
        if (!l) return E_OUTOFMEMORY;
        AddRef(); l->fam = tt::ComPtr<IDWriteFontFamily>(this); l->data = data;
        /* best matches first */
        std::vector<std::pair<int64_t, int>> scored;
        if (!tt::try_vec_grow(scored, fonts.size()) || !tt::try_vec_grow(l->fonts, fonts.size())) {
            l->Release();
            return E_OUTOFMEMORY;
        }
        for (int fi : fonts) {
            const FontEntry &e = data->fonts[fi];
            int64_t s = llabs((int64_t)e.stretch - (int64_t)stretch) * 100000 + (e.style != style ? 10000 : 0) + llabs((int64_t)e.weight - (int64_t)weight);
            scored.push_back({ s, fi });
        }
        std::sort(scored.begin(), scored.end());
        for (auto &p : scored) l->fonts.push_back(p.second);
        return dwrite_publish_com(out, static_cast<IDWriteFontList *>(l));
    }
    int WINAPI GetFontLocality(UINT32 i) override { return i < fonts.size() ? DWRITE_LOCALITY_LOCAL_ : DWRITE_LOCALITY_REMOTE_; }
    HRESULT WINAPI TT_NOSP GetFont(UINT32 i, IDWriteFont3 **font) override
    {
        if (!font || !tt_poke_zero(font, sizeof(*font))) return E_INVALIDARG;
        if (i >= fonts.size()) return E_FAIL;
        const size_t fi = fonts.data()[i];
        return dwrite_publish_com(font, static_cast<IDWriteFont3 *>(new_font_obj(coll.get(), data, (UINT32)fi, data->fonts.data()[fi].sims, this)));
    }
    HRESULT WINAPI GetFontFaceReference(UINT32 i, IDWriteFontFaceReference **reference) override
    {
        if (!reference || !tt_poke_zero(reference, sizeof(*reference))) return E_INVALIDARG;
        if (i >= fonts.size()) return E_FAIL;
        const FontEntry &fe = data->fonts.data()[fonts.data()[i]];
        DWRITE_FONT_AXIS_VALUE_ std_axes[4] = {
            { DWRITE_FONT_AXIS_TAG_WEIGHT_, (FLOAT)fe.weight },
            { DWRITE_FONT_AXIS_TAG_WIDTH_, dwrite_stretch_to_width(fe.stretch) },
            { DWRITE_FONT_AXIS_TAG_ITALIC_, fe.style == 2 ? 1.0f : 0.0f },
            { DWRITE_FONT_AXIS_TAG_SLANT_, fe.style == 1 ? -20.0f : 0.0f },
        };
        IDWriteFontFaceReference1 *r1 = NULL;
        HRESULT hr = dwrite_create_font_face_ref1(fe.file.get(), fe.path, (UINT32)fe.index, fe.sims, std_axes, 4, &r1);
        if (FAILED(hr)) return hr;
        return dwrite_publish_com(reference, static_cast<IDWriteFontFaceReference *>(r1));
    }
    /* ---- IDWriteFontFamily2 */
    HRESULT WINAPI GetMatchingFonts(const DWRITE_FONT_AXIS_VALUE_ *axis_values, UINT32 num_values, IDWriteFontList2 **out) override
    {
        if (!out || !tt_poke_zero(out, sizeof(*out))) return E_INVALIDARG;
        if (num_values && !axis_values) return E_INVALIDARG;
        int w = 400, st = 5, sl = 0;
        dwrite_axes_to_wss(axis_values, num_values, &w, &st, &sl);
        IDWriteFontList *base = NULL;
        HRESULT hr = GetMatchingFonts(w, st, sl, &base);
        if (FAILED(hr)) return hr;
        return dwrite_publish_com(out, static_cast<IDWriteFontList2 *>(static_cast<FontListObj *>(base)));
    }
    HRESULT WINAPI GetFontSet(IDWriteFontSet1 **fontset) override
    {
        if (!fontset || !tt_poke_zero(fontset, sizeof(*fontset))) return E_INVALIDARG;
        return dwrite_create_font_set1_from_descs(descs_from_indices(data, fonts), fontset);
    }
};

std::vector<DWriteFontDesc> descs_from_collection_data(const CollectionData *d)
{
    std::vector<DWriteFontDesc> out;
    if (!d) return out;
    out.reserve(d->fonts.size());
    for (const FontEntry &fe : d->fonts) {
        DWriteFontDesc desc;
        desc.unix_path = fe.path;
        if (fe.file && dwrite_addref_safe(fe.file.get())) desc.file = tt::ComPtr<IDWriteFontFile>(fe.file.get());
        desc.index = (UINT32)fe.index;
        desc.sims = fe.sims;
        desc.weight = fe.weight;
        desc.stretch = fe.stretch;
        desc.style = fe.style;
        desc.family = fe.family;
        desc.face_name = fe.face_name;
        desc.full_name = fe.full_name;
        desc.postscript = fe.postscript;
        out.push_back(std::move(desc));
    }
    return out;
}

struct Collection final : tt::Com<Collection, IDWriteFontCollection3> {
    CollectionData *data; bool owned = false;
    Factory *owner_factory = nullptr;
    LONG c_refs = 1;
    DWRITE_FONT_FAMILY_MODEL_ family_model = DWRITE_FONT_FAMILY_MODEL_WEIGHT_STRETCH_STYLE_;
    std::atomic<IDWriteFontSet *> fontset{ nullptr };
    std::atomic<HANDLE> expiration_event{ nullptr };
    ~Collection()
    {
        if (HANDLE ev = expiration_event.exchange(nullptr, std::memory_order_acq_rel)) {
            if (tt::Ref o = tt::handle(ev, 0)) tt_handle_close_if(ev, o.get());
        }
        if (owned) delete data;
    }
    bool try_addref()
    {
        LONG cur = __atomic_load_n(&c_refs, __ATOMIC_RELAXED);
        while (cur > 0) {
            if (__atomic_compare_exchange_n(&c_refs, &cur, cur + 1, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) return true;
        }
        return false;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&c_refs, 1, __ATOMIC_ACQ_REL); }
    static TT_COLD_FN uintptr_t release_cold(uintptr_t self_ptr, uintptr_t)
    {
        auto *self = (Collection *)self_ptr;
        Factory *f = std::exchange(self->owner_factory, nullptr);
        HANDLE ev = self->expiration_event.exchange(nullptr, std::memory_order_acq_rel);
        IDWriteFontSet *fs = self->fontset.exchange(nullptr, std::memory_order_acq_rel);
        if (f) factory_detach_sys_coll(f, self);
        delete self;
        tt::UnwindUndo u_f(f, [](void *p) { if (p) factory_release((Factory *)p); });
        tt::UnwindUndo u_fs(fs, [](void *p) { if (p) ((IDWriteFontSet *)p)->Release(); });
        if (ev) { if (tt::Ref o = tt::handle(ev, 0)) tt_handle_close_if(ev, o.get()); }
        if (fs) { u_fs.end(); fs->Release(); }
        if (f) { u_f.end(); factory_release(f); }
        return 0;
    }
    ULONG WINAPI TT_NOSP Release() override
    {
        LONG r = __atomic_sub_fetch(&c_refs, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COLD_CALL(release_cold, this, 0);
        return (ULONG)r;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_IDWriteFontCollection, &IID_IDWriteFontCollection1, &IID_IDWriteFontCollection2, &IID_IDWriteFontCollection3 });
    }
    UINT32 WINAPI GetFontFamilyCount() override { return (UINT32)data->families.size(); }
    HRESULT WINAPI TT_NOSP GetFontFamily(UINT32 i, IDWriteFontFamily **family) override
    {
        if (!dwrite_writable_small(family, sizeof(*family)) || !tt_poke(family, (IDWriteFontFamily *)NULL)) return E_INVALIDARG;
        IDWriteFontFamily2 *f2 = NULL;
        HRESULT hr = GetFontFamily(i, &f2);
        if (!FAILED(hr) && f2 && !tt_poke(family, static_cast<IDWriteFontFamily *>(f2))) {
            f2->Release();
            return E_INVALIDARG;
        }
        return hr;
    }
    HRESULT WINAPI TT_NOSP FindFamilyName(const WCHAR *name, UINT32 *index, BOOL *exists) override
    {
        if (!name || !index || !exists) return E_INVALIDARG;
        int i = data->find_family(WV(name));
        *index = i < 0 ? 0xFFFFFFFF : (UINT32)i; *exists = i >= 0;
        return S_OK;
    }
    HRESULT WINAPI GetFontFromFontFace(IDWriteFontFace *face, IDWriteFont **font) override
    {
        if (!face || !font || !tt_poke_zero(font, sizeof(*font))) return E_INVALIDARG;
        auto ff = as_font_face(face);
        if (!ff) return DWRITE_E_NOFONT;
        if (!ff->unix_path.empty()) {
            auto it = data->file_map.find(FaceKey{ ff->unix_path, (int)ff->index });
            if (it != data->file_map.end()) return dwrite_publish_com(font, new_font(this, data, it->second, ff->sims));
            return DWRITE_E_NOFONT;
        }
        for (size_t i = 0; i < data->fonts.size(); i++) {
            const FontEntry &e = data->fonts[i];
            if (e.file && !ff->files.empty() && dwrite_font_files_equal(e.file.get(), ff->files[0].get()) && (UINT32)e.index == ff->index) {
                return dwrite_publish_com(font, new_font(this, data, (int)i, ff->sims));
            }
        }
        return DWRITE_E_NOFONT;
    }
    /* ---- IDWriteFontCollection1 */
    HRESULT WINAPI __attribute__((noinline)) GetFontSet(IDWriteFontSet **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_INVALIDARG;
        if (!tt_poke(out, (IDWriteFontSet *)NULL)) return E_INVALIDARG;
        if (data == system_collection()) {
            IDWriteFontSet2 *fs2 = NULL;
            HRESULT hr = dwrite_create_system_font_set_instance(&fs2);
            if (FAILED(hr)) return hr;
            if (!tt_poke(out, static_cast<IDWriteFontSet *>(fs2))) {
                if (fs2) fs2->Release();
                return E_INVALIDARG;
            }
            return hr;
        }
        IDWriteFontSet *cached = fontset.load(std::memory_order_acquire);
        if (!cached) {
            IDWriteFontSet *built = NULL;
            HRESULT hr = dwrite_create_font_set_from_descs(descs_from_collection_data(data), &built);
            if (hr) return hr;
            IDWriteFontSet *expected = nullptr;
            if (fontset.compare_exchange_strong(expected, built, std::memory_order_acq_rel, std::memory_order_acquire)) {
                cached = built;
            } else {
                built->Release();
                cached = expected;
            }
        }
        cached->AddRef();
        if (!tt_poke(out, cached)) {
            cached->Release();
            return E_INVALIDARG;
        }
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetFontFamily(UINT32 i, IDWriteFontFamily1 **family) override
    {
        if (!dwrite_writable_small(family, sizeof(*family)) || !tt_poke(family, (IDWriteFontFamily1 *)NULL)) return E_INVALIDARG;
        IDWriteFontFamily2 *f2 = NULL;
        HRESULT hr = GetFontFamily(i, &f2);
        if (!FAILED(hr) && f2 && !tt_poke(family, static_cast<IDWriteFontFamily1 *>(f2))) {
            f2->Release();
            return E_INVALIDARG;
        }
        return hr;
    }
    /* ---- IDWriteFontCollection2 */
    HRESULT WINAPI __attribute__((noinline)) GetFontFamily(UINT32 i, IDWriteFontFamily2 **family) override
    {
        if (!family || !tt_mem_writable(family, sizeof(*family)) || !tt_poke(family, (IDWriteFontFamily2 *)NULL)) return E_INVALIDARG;
        if (i >= data->families.size()) return E_FAIL;
        auto *f = new (std::nothrow) FontFamilyObj();
        if (!f) return E_OUTOFMEMORY;
        AddRef(); f->coll = tt::ComPtr<IDWriteFontCollection>(this); f->data = data; f->family = (int)i; f->fonts = data->families[i].fonts;
        if (!tt_poke(family, static_cast<IDWriteFontFamily2 *>(f))) {
            f->Release();
            return E_INVALIDARG;
        }
        return S_OK;
    }
    HRESULT WINAPI GetMatchingFonts(const WCHAR *family_name, const DWRITE_FONT_AXIS_VALUE_ *axis_values, UINT32 num_values, IDWriteFontList2 **fontlist) override
    {
        if (!fontlist) return E_INVALIDARG;
        *fontlist = NULL;
        if (!family_name || (num_values && !axis_values)) return E_INVALIDARG;
        int fi = data->find_family(WV(family_name));
        if (fi < 0) {
            auto *l = new (std::nothrow) FontListObj();
            if (!l) return E_OUTOFMEMORY;
            AddRef(); l->coll = tt::ComPtr<IDWriteFontCollection>(this); l->data = data;
            *fontlist = l;
            return S_OK;
        }
        IDWriteFontFamily2 *fam = NULL;
        HRESULT hr = GetFontFamily((UINT32)fi, &fam);
        if (FAILED(hr) || !fam) return hr ? hr : E_FAIL;
        hr = fam->GetMatchingFonts(axis_values, num_values, fontlist);
        fam->Release();
        return hr;
    }
    DWRITE_FONT_FAMILY_MODEL_ WINAPI GetFontFamilyModel() override { return family_model; }
    HRESULT WINAPI TT_NOSP GetFontSet(IDWriteFontSet1 **out) override
    {
        if (!out) return E_INVALIDARG;
        *out = NULL;
        IDWriteFontSet *base = NULL;
        HRESULT hr = GetFontSet(&base);
        if (FAILED(hr) || !base) return hr ? hr : E_FAIL;
        void *p = NULL;
        hr = base->QueryInterface(IID_IDWriteFontSet1, &p);
        base->Release();
        if (FAILED(hr)) return hr;
        *out = static_cast<IDWriteFontSet1 *>(p);
        return S_OK;
    }
    /* ---- IDWriteFontCollection3 */
    static TT_COLD_FN uintptr_t get_expiration_event_cold(uintptr_t self_ptr, uintptr_t)
    {
        auto *self = (Collection *)self_ptr;
        if (self->data != system_collection()) return (uintptr_t)NULL;
        HANDLE created = dwrite_create_event(TRUE, FALSE);
        if (!created) return (uintptr_t)NULL;
        HANDLE expected = nullptr;
        if (self->expiration_event.compare_exchange_strong(expected, created, std::memory_order_acq_rel, std::memory_order_acquire))
            return (uintptr_t)created;
        dwrite_close_event(created);
        return (uintptr_t)expected;
    }
    HANDLE WINAPI TT_NOSP GetExpirationEvent() override
    {
        if (HANDLE ev = expiration_event.load(std::memory_order_acquire)) return ev;
        return (HANDLE)TT_COLD_CALL(get_expiration_event_cold, this, 0);
    }
};
pthread_once_t system_coll_once = PTHREAD_ONCE_INIT;
Collection *system_coll;
void build_system_coll(void) { CollectionData *sd = system_collection(); if (!sd) return; auto *c = new (std::nothrow) Collection(); if (!c) return; c->data = sd; system_coll = c; }
Collection *get_system_coll(void) { pthread_once(&system_coll_once, build_system_coll); return system_coll; }
HRESULT WINAPI Font::GetFontFamily(IDWriteFontFamily **family)
{
    if (!family || !tt_mem_writable(family, sizeof(*family)) || !tt_poke(family, (IDWriteFontFamily *)NULL)) return E_INVALIDARG;
    if (fam) {
        IDWriteFontFamily *f = fam.get();
        f->AddRef();
        if (!tt_poke(family, f)) { f->Release(); return E_INVALIDARG; }
        return S_OK;
    }
    return coll ? coll->GetFontFamily((UINT32)e().family_idx, family) : E_FAIL;
}

/* ---- glyph run analysis: FreeType rendering with the run's transform ---- */
struct GlyphBitmap { int x = 0, y = 0, w = 0, h = 0; std::unique_ptr<uint8_t[]> a; };
struct GlyphRunAnalysis final : tt::Com<GlyphRunAnalysis, IDWriteGlyphRunAnalysis> {
    std::vector<GlyphBitmap> glyphs; RECT_ bounds = { 0, 0, 0, 0 };
    int texture = 1;   /* DWRITE_TEXTURE_CLEARTYPE_3x1, or ALIASED_1x1 (aliased and grayscale) */
    int render_mode = 0;
    bool is_grayscale = false;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDWriteGlyphRunAnalysis }); }
    HRESULT WINAPI TT_NOSP GetAlphaTextureBounds(int type, RECT_ *b) override
    {
        RECT_ v = type == texture ? bounds : RECT_{ 0, 0, 0, 0 };
        if (!b || !tt_poke_copy(b, &v, sizeof v)) return E_INVALIDARG;
        return type == 0 || type == 1 ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI CreateAlphaTexture(int type, const RECT_ *b, BYTE *out, UINT32 size) override
    {
        RECT_ r{};
        if (!b || !out || (type != 0 && type != 1) || !tt_peek_copy(&r, b, sizeof r)) return E_INVALIDARG;
        if (type == 1 && texture == 0) return DWRITE_E_UNSUPPORTEDOPERATION;
        int64_t w64 = (int64_t)r.right - (int64_t)r.left;
        int64_t h64 = (int64_t)r.bottom - (int64_t)r.top;
        int bpp = type == 1 ? 3 : 1;
        if (w64 <= 0 || h64 <= 0) return S_OK;
        if (w64 > INT_MAX || h64 > INT_MAX) return E_NOT_SUFFICIENT_BUFFER_;
        uint64_t need = (uint64_t)w64 * (uint64_t)h64;
        if (need > UINT64_MAX / (uint64_t)bpp || need * (uint64_t)bpp > size) return E_NOT_SUFFICIENT_BUFFER_;
        size_t ob = (size_t)(need * (uint64_t)bpp);
        if (!tt_poke_zero(out, ob)) return E_INVALIDARG;
        if (type != texture) return S_OK;
        int w = (int)w64, h = (int)h64;
        uint8_t chunk[256];
        for (const GlyphBitmap &g : glyphs)
            for (int y = 0; y < g.h; y++) {
                int64_t ty = (int64_t)g.y + y - r.top;
                if (ty < 0 || ty >= h) continue;
                int64_t x0 = std::max<int64_t>(0, (int64_t)r.left - g.x);
                int64_t x1 = std::min<int64_t>(g.w, (int64_t)r.left + w - g.x);
                if (x0 >= x1) continue;
                size_t row_bytes = (size_t)(x1 - x0) * (size_t)bpp;
                const uint8_t *sv = g.a.get() + ((size_t)y * (size_t)g.w + (size_t)x0) * (size_t)bpp;
                BYTE *dp = out + ((size_t)ty * (size_t)w + (size_t)((int64_t)g.x + x0 - r.left)) * (size_t)bpp;
                for (size_t off = 0; off < row_bytes; ) {
                    size_t n = std::min(sizeof(chunk), row_bytes - off);
                    if (!tt_peek_copy(chunk, dp + off, n)) return E_INVALIDARG;
                    for (size_t i = 0; i < n; i++) { int s = chunk[i] + sv[off + i]; chunk[i] = (uint8_t)(s > 255 ? 255 : s); }
                    if (!tt_poke_copy(dp + off, chunk, n)) return E_INVALIDARG;
                    off += n;
                }
            }
        return S_OK;
    }
    static inline uintptr_t g_user32_spi = 0;
    static WINAPI __attribute__((noinline, cold)) uintptr_t user32_spi_init()
    {
        uintptr_t v = (uintptr_t)tt_builtin_lookup("user32", "SystemParametersInfoW");
        if (!v) v = 1;
        __atomic_store_n(&g_user32_spi, v, __ATOMIC_RELEASE);
        return v;
    }
    HRESULT WINAPI GetAlphaBlendParams(IDWriteRenderingParams *p, FLOAT *gamma, FLOAT *contrast, FLOAT *cleartype) override
    {
        if (!p || !gamma || !contrast || !cleartype ||
            !tt_mem_writable(gamma, sizeof *gamma) ||
            !tt_mem_writable(contrast, sizeof *contrast) ||
            !tt_mem_writable(cleartype, sizeof *cleartype))
            return E_INVALIDARG;
        if (render_mode == 2 /* GDI_CLASSIC */ || render_mode == 3 /* GDI_NATURAL */) {
            typedef BOOL (WINAPI *spi_t)(UINT, UINT, void *, UINT);
            uintptr_t raw = __atomic_load_n(&g_user32_spi, __ATOMIC_ACQUIRE);
            if (__builtin_expect(!raw, 0)) raw = user32_spi_init();
            auto spi = raw > 1 ? (spi_t)raw : nullptr;
            UINT val = 1200;
            if (spi) spi(0x200Cu /* SPI_GETFONTSMOOTHINGCONTRAST */, 0, &val, 0);
            *gamma = (FLOAT)(val / 1000.0);
            *contrast = 0.0f;
            *cleartype = is_grayscale ? 0.0f : 1.0f;
            return S_OK;
        }
        bool gray = is_grayscale;
        if (!tt_probe_com_slots(p, gray ? std::initializer_list<size_t>{ 3, 4 } : std::initializer_list<size_t>{ 3, 4, 5 }))
            return E_INVALIDARG;
        tt::SelfPin<GlyphRunAnalysis> self_pin(this);
        FLOAT g = 0.0f, c = 0.0f, ct = 0.0f;
        {
            tt::CallOut app;
            g = p->GetGamma();
            c = p->GetEnhancedContrast();
            ct = gray ? 0.0f : p->GetClearTypeLevel();
        }
        if (!tt_poke(gamma, g) || !tt_poke(contrast, c) || !tt_poke(cleartype, ct)) return E_INVALIDARG;
        return S_OK;
    }
};
HRESULT __attribute__((noinline)) build_analysis_sysv(const DWRITE_GLYPH_RUN_ *app_run, FLOAT ppd, const DWRITE_MATRIX_ *t, int mode, int measuring, int grid_fit, bool grayscale, FLOAT ox, FLOAT oy, IDWriteGlyphRunAnalysis **out)
{
    if (!out || !tt_poke(out, (IDWriteGlyphRunAnalysis *)NULL)) return E_INVALIDARG;
    DWRITE_GLYPH_RUN_ own{};
    if (!app_run || !tt_probe_peek_copy(&own, app_run, sizeof own)) return E_INVALIDARG;
    DWRITE_MATRIX_ m = { 1, 0, 0, 1, 0, 0 };
    if (t && !tt_probe_peek_copy(&m, t, sizeof m)) return E_INVALIDARG;
    const DWRITE_GLYPH_RUN_ *run = &own;
    if (!run->fontFace || (run->glyphCount && !run->glyphIndices) ||
        mode < 1 || mode > 5 /* DEFAULT and OUTLINE are not rasterized */ || measuring < 0 || measuring > 2 ||
        !isfinite(run->fontEmSize) || !isfinite(ppd) || !(run->fontEmSize >= 0) || !(ppd > 0) ||
        !isfinite(m.m11) || !isfinite(m.m12) || !isfinite(m.m21) || !isfinite(m.m22) ||
        !isfinite(m.dx) || !isfinite(m.dy) || !isfinite(ox) || !isfinite(oy))
        return E_INVALIDARG;
    auto ff = as_font_face(run->fontFace);
    if (!ff) return E_INVALIDARG;
    constexpr UINT32 CHUNK = 64;
    UINT32 n = run->glyphCount;
    UINT16 gstack[CHUNK];
    FLOAT astack[CHUNK];
    DWRITE_GLYPH_OFFSET_ ostack[CHUNK];
    std::unique_ptr<uint8_t[]> heap;
    UINT16 *gbuf = gstack;
    FLOAT *abuf = astack;
    DWRITE_GLYPH_OFFSET_ *obuf = ostack;
    if (n) {
        size_t gid_bytes = 0, adv_bytes = 0, off_bytes = 0, total = 0;
        if (!tt::checked_mul((size_t)n, sizeof(UINT16), &gid_bytes) ||
            (run->glyphAdvances && !tt::checked_mul((size_t)n, sizeof(FLOAT), &adv_bytes)) ||
            (run->glyphOffsets && !tt::checked_mul((size_t)n, sizeof(DWRITE_GLYPH_OFFSET_), &off_bytes)) ||
            !tt::checked_add(off_bytes, adv_bytes, &total) ||
            !tt::checked_add(total, gid_bytes, &total) ||
            total > UINT32_MAX)   /* Win11 sizes the run's copy in 32 bits: 0xFFFFFFFF glyphs is E_OUTOFMEMORY on x64 too */
            return E_OUTOFMEMORY;
        if (n > CHUNK) {
            if (!tt::can_alloc_hw(total)) return E_OUTOFMEMORY;
            heap.reset(new (std::nothrow) uint8_t[total]);
            if (!heap) return E_OUTOFMEMORY;
            uint8_t *p = heap.get();
            obuf = (DWRITE_GLYPH_OFFSET_ *)p; p += off_bytes;
            abuf = (FLOAT *)p;                p += adv_bytes;
            gbuf = (UINT16 *)p;
        }
        /* Copy guest glyph arrays off-lock before allocating analysis state so PAGE_NOACCESS faults
         * cleanly with EXCEPTION_ACCESS_VIOLATION (Win11 / wave_992) without leaking ff or heap. */
        tt::UnwindUndo undo_ff(ff.get(), [](void *p) { ((FontFace *)p)->Release(); });
        if (heap) {
            tt::UnwindUndo undo_heap(heap.get(), [](void *p) { delete[] (uint8_t *)p; });
            tt_guest_read(gbuf, run->glyphIndices, gid_bytes);
            if (adv_bytes) tt_guest_read(abuf, run->glyphAdvances, adv_bytes);
            if (off_bytes) tt_guest_read(obuf, run->glyphOffsets, off_bytes);
        } else {
            tt_guest_read(gbuf, run->glyphIndices, gid_bytes);
            if (adv_bytes) tt_guest_read(abuf, run->glyphAdvances, adv_bytes);
            if (off_bytes) tt_guest_read(obuf, run->glyphOffsets, off_bytes);
        }
        own.glyphIndices = gbuf;
        if (own.glyphAdvances) own.glyphAdvances = abuf;
        if (own.glyphOffsets) own.glyphOffsets = obuf;
    }
    const FLOAT *advances = run->glyphAdvances;
    std::vector<FLOAT> nominal;
    if (!advances) {
        if (HRESULT hr = dwrite_run_advances(run, measuring, ppd, t ? &m : nullptr, nominal)) return hr;
        advances = nominal.data();
    }
    auto *a = new (std::nothrow) GlyphRunAnalysis();
    if (!a) return E_OUTOFMEMORY;
    bool aliased = mode == 1;
    bool lcd = !aliased && !grayscale;
    bool hint = grid_fit != 1 /* DWRITE_GRID_FIT_MODE_DISABLED */;
    int bpp = lcd ? 3 : 1;
    a->texture = lcd ? 1 : 0;
    a->render_mode = mode;
    a->is_grayscale = grayscale;
    FLOAT px = run->fontEmSize * ppd;
    if (!(px > 0) || !run->glyphCount) {
        if (!tt_poke(out, static_cast<IDWriteGlyphRunAnalysis *>(a))) { a->Release(); return E_INVALIDARG; }
        return S_OK;
    }
    if (px > 16384.0f) px = 16384.0f;
    bool side = run->isSideways;
    /* Fold DPI/zoom transform scale into char_sz when hinting so FreeType hints at actual device ppem. */
    double hint_scale = 1.0;
    if (hint) {
        double sc = side ? hypot((double)m.m11, (double)m.m12) : hypot((double)m.m21, (double)m.m22);
        if (isfinite(sc) && sc > 0.25 && sc < 256.0 && (double)px * sc >= 1.0 && (double)px * sc <= 4096.0)
            hint_scale = sc;
    }
    FT_F26Dot6 char_sz = (FT_F26Dot6)lround((double)px * hint_scale * 64.0);
    if (char_sz <= 0) {
        if (!tt_poke(out, static_cast<IDWriteGlyphRunAnalysis *>(a))) { a->Release(); return E_INVALIDARG; }
        return S_OK;
    }
    auto clamp_fixed = [](double v) -> FT_Fixed {
        double s = v * 65536.0;
        if (s < -2147483000.0) s = -2147483000.0;
        else if (s > 2147483000.0) s = 2147483000.0;
        return (FT_Fixed)lround(s);
    };
    double inv_sc = 1.0 / hint_scale;
    FT_Matrix fm = { clamp_fixed(m.m11 * inv_sc), clamp_fixed(-m.m21 * inv_sc), clamp_fixed(-m.m12 * inv_sc), clamp_fixed(m.m22 * inv_sc) };
    /* sideways glyphs turn a quarter left (y-up: (x, y) -> (-y, x)) about their vertical origin */
    if (side) fm = { fm.xy, -fm.xx, fm.yy, -fm.yx };
    bool snap_y = hint && !side && m.m12 == 0.0f && m.m21 == 0.0f;
    int load_target = aliased ? FT_LOAD_TARGET_MONO
                    : (mode == 2 || mode == 3) ? (lcd ? FT_LOAD_TARGET_LCD : FT_LOAD_TARGET_NORMAL)
                    : FT_LOAD_TARGET_LIGHT;
    int load_flags = FT_LOAD_NO_BITMAP | (hint ? load_target : FT_LOAD_NO_HINTING);
    FT_Render_Mode render_mode = aliased ? FT_RENDER_MODE_MONO : lcd ? FT_RENDER_MODE_LCD : FT_RENDER_MODE_NORMAL;
    DWRITE_FONT_METRICS_ fmet; ff->GetMetrics(&fmet);
    FLOAT unit = run->fontEmSize / (fmet.designUnitsPerEm ? fmet.designUnitsPerEm : 2048);
    bool first = true;
    FLOAT pen = 0;
    bool rtl = run->bidiLevel & 1;
    bool oom = false;
    DWRITE_GLYPH_METRICS_ gmet[CHUNK];
    for (UINT32 off = 0, k = 0; off < run->glyphCount && !oom; off += k) {
        k = std::min(CHUNK, run->glyphCount - off);
        if (side && (k <= 16u ? ff->get_design_glyph_metrics_chunked_sysv<16>(gbuf + off, k, gmet)
                              : ff->get_design_glyph_metrics_chunked_sysv<128>(gbuf + off, k, gmet)))
            memset(gmet, 0, sizeof gmet);   /* before the face lock: it takes it */
        tt::SysvScopedLock l(ff->data->lock);
        FT_Face f = ff->data->face;
        FT_Set_Char_Size(f, 0, char_sz, 72, 72);
        for (UINT32 i = 0; i < k; i++) {
            FLOAT advance = advances[off + i];
            if (rtl) pen -= advance;
            FLOAT gx = ox + pen + (run->glyphOffsets ? obuf[off + i].advanceOffset * (rtl ? -1.f : 1.f) : 0);
            FLOAT gy = oy - (run->glyphOffsets ? obuf[off + i].ascenderOffset : 0);
            if (side) { gx += (FLOAT)gmet[i].verticalOriginY * unit; gy += gmet[i].advanceWidth * unit / 2; }   /* the glyph's own origin */
            /* device position of the glyph origin, split into whole pixels and a 26.6 remainder */
            double dx = (gx * m.m11 + gy * m.m21) * ppd + m.dx, dy = (gx * m.m12 + gy * m.m22) * ppd + m.dy;
            if (!isfinite(dx) || !isfinite(dy) || dx < -2147483000.0 || dx > 2147483000.0 || dy < -2147483000.0 || dy > 2147483000.0) {
                if (!rtl) pen += advance;
                continue;
            }
            double ix = floor(dx), iy = snap_y ? floor(dy + 0.5) : floor(dy);
            FT_Vector delta = { (FT_Pos)lround((dx - ix) * 64), snap_y ? 0 : (FT_Pos)lround(-(dy - iy) * 64) };
            FT_Set_Transform(f, &fm, &delta);
            if (!FT_Load_Glyph(f, gbuf[off + i], load_flags)) {
                if (ff->sims & 1 && f->glyph->format == FT_GLYPH_FORMAT_OUTLINE) FT_Outline_Embolden(&f->glyph->outline, (FT_Pos)(px * hint_scale * 64 / 24));
                /* a transform that scales the glyph to more than 4096x4096 pixels: not rasterized (the bitmap and its copy
                 * ran out of memory, an abort); the advance still counts */
                bool skip = false;
                if (f->glyph->format == FT_GLYPH_FORMAT_OUTLINE) {
                    /* a blank glyph (a space) adds no ink; the mono renderer would make it a 1x1 bitmap in the bounds */
                    skip = !f->glyph->outline.n_contours;
                    FT_BBox cb;
                    FT_Outline_Get_CBox(&f->glyph->outline, &cb);
                    skip = skip || ((double)cb.xMax - cb.xMin) / 64 * (((double)cb.yMax - cb.yMin) / 64) > 4096.0 * 4096.0;
                }
                if (!skip && !FT_Render_Glyph(f->glyph, render_mode)) {
                    FT_Bitmap &bm = f->glyph->bitmap;
                    unsigned pw_u = bm.pixel_mode == FT_PIXEL_MODE_LCD ? bm.width / 3u : bm.width;
                    if (pw_u > 0 && pw_u <= (unsigned)INT_MAX && bm.rows > 0 && bm.rows <= (unsigned)INT_MAX && bm.buffer) {
                        size_t row_bytes = 0, nb = 0;
                        if (!tt::checked_mul((size_t)pw_u, (size_t)bpp, &row_bytes) ||
                            !tt::checked_mul(row_bytes, (size_t)bm.rows, &nb)) {
                            oom = true;
                            break;
                        }
                        GlyphBitmap g;
                        g.x = (int)ix + f->glyph->bitmap_left; g.y = (int)iy - f->glyph->bitmap_top; g.w = (int)pw_u; g.h = (int)bm.rows;
                        g.a.reset(new (std::nothrow) uint8_t[nb]);
                        if (!g.a) { oom = true; break; }
                        for (int y = 0; y < g.h; y++) {
                            const uint8_t *row = bm.pitch >= 0
                                ? bm.buffer + (size_t)y * (size_t)bm.pitch
                                : bm.buffer + (size_t)(g.h - 1 - y) * (size_t)(-(ptrdiff_t)bm.pitch);
                            uint8_t *dst = g.a.get() + (size_t)y * row_bytes;
                            if (bm.pixel_mode == FT_PIXEL_MODE_LCD && bpp == 3) {
                                memcpy(dst, row, row_bytes);
                            } else if (bm.pixel_mode == FT_PIXEL_MODE_MONO) {
                                for (int x = 0; x < g.w; x++) {
                                    uint8_t v = (uint8_t)(((row[x >> 3] >> (7 - (x & 7))) & 1) * 255);
                                    for (int c = 0; c < bpp; c++) dst[(size_t)x * (size_t)bpp + (size_t)c] = v;
                                }
                            } else {
                                for (int x = 0; x < g.w; x++) {
                                    uint8_t v = row[x];
                                    for (int c = 0; c < bpp; c++) dst[(size_t)x * (size_t)bpp + (size_t)c] = v;
                                }
                            }
                        }
                        if (!tt::try_vec_grow(a->glyphs, a->glyphs.size() + 1u)) { oom = true; break; }
                        RECT_ r = { g.x, g.y, g.x + g.w, g.y + g.h };
                        if (first) { a->bounds = r; first = false; }
                        else { a->bounds.left = std::min(a->bounds.left, r.left); a->bounds.top = std::min(a->bounds.top, r.top); a->bounds.right = std::max(a->bounds.right, r.right); a->bounds.bottom = std::max(a->bounds.bottom, r.bottom); }
                        a->glyphs.push_back(std::move(g));
                    }
                }
            }
            if (!rtl) pen += advance;
        }
        FT_Set_Transform(f, NULL, NULL);
    }
    if (oom) { a->Release(); return E_OUTOFMEMORY; }
    if (!tt_poke(out, static_cast<IDWriteGlyphRunAnalysis *>(a))) { a->Release(); return E_INVALIDARG; }
    return S_OK;
}
HRESULT WINAPI __attribute__((noinline)) build_analysis(const DWRITE_GLYPH_RUN_ *app_run, FLOAT ppd, const DWRITE_MATRIX_ *t, int mode, int measuring, int grid_fit, bool grayscale, FLOAT ox, FLOAT oy, IDWriteGlyphRunAnalysis **out)
{
    return build_analysis_sysv(app_run, ppd, t, mode, measuring, grid_fit, grayscale, ox, oy, out);
}

/* ---- GDI interop ---- */
typedef HANDLE HGDIOBJ_;
struct Gdi32Fns {
    HDC (WINAPI *CreateCompatibleDC)(HDC);
    BOOL (WINAPI *DeleteDC)(HDC);
    HGDIOBJ_ (WINAPI *SelectObject)(HDC, HGDIOBJ_);
    BOOL (WINAPI *DeleteObject)(HGDIOBJ_);
    HGDIOBJ_ (WINAPI *GetCurrentObject)(HDC, UINT);
    int (WINAPI *GetObjectW)(HGDIOBJ_, int, void *);
    int (WINAPI *SetGraphicsMode)(HDC, int);
    int (WINAPI *GetDeviceCaps)(HDC, int);
    HGDIOBJ_ (WINAPI *CreateDIBSection)(HDC, const void *, UINT, void **, HANDLE, DWORD);
    DWORD (WINAPI *GetFontData)(HDC, DWORD, DWORD, void *, DWORD);
    BOOL (WINAPI *GetFontRealizationInfo)(HDC, void *);
};
const Gdi32Fns *g_gdi32_fns = nullptr;
static WINAPI __attribute__((noinline, cold)) const Gdi32Fns *gdi32_init()
{
    static const Gdi32Fns f = {
        (HDC (WINAPI *)(HDC))tt_builtin_lookup("gdi32", "CreateCompatibleDC"),
        (BOOL (WINAPI *)(HDC))tt_builtin_lookup("gdi32", "DeleteDC"),
        (HGDIOBJ_ (WINAPI *)(HDC, HGDIOBJ_))tt_builtin_lookup("gdi32", "SelectObject"),
        (BOOL (WINAPI *)(HGDIOBJ_))tt_builtin_lookup("gdi32", "DeleteObject"),
        (HGDIOBJ_ (WINAPI *)(HDC, UINT))tt_builtin_lookup("gdi32", "GetCurrentObject"),
        (int (WINAPI *)(HGDIOBJ_, int, void *))tt_builtin_lookup("gdi32", "GetObjectW"),
        (int (WINAPI *)(HDC, int))tt_builtin_lookup("gdi32", "SetGraphicsMode"),
        (int (WINAPI *)(HDC, int))tt_builtin_lookup("gdi32", "GetDeviceCaps"),
        (HGDIOBJ_ (WINAPI *)(HDC, const void *, UINT, void **, HANDLE, DWORD))tt_builtin_lookup("gdi32", "CreateDIBSection"),
        (DWORD (WINAPI *)(HDC, DWORD, DWORD, void *, DWORD))tt_builtin_lookup("gdi32", "GetFontData"),
        (BOOL (WINAPI *)(HDC, void *))tt_builtin_lookup("gdi32", "GetFontRealizationInfo"),
    };
    __atomic_store_n(&g_gdi32_fns, &f, __ATOMIC_RELEASE);
    return &f;
}
static inline __attribute__((always_inline)) const Gdi32Fns &gdi32()
{
    const Gdi32Fns *p = __atomic_load_n(&g_gdi32_fns, __ATOMIC_ACQUIRE);
    return __builtin_expect(p != nullptr, 1) ? *p : *gdi32_init();
}

struct BitmapRenderTarget final : tt::Com<BitmapRenderTarget, IDWriteBitmapRenderTarget3> {
    HDC memdc = nullptr;
    HGDIOBJ_ default_bmp = nullptr;
    HGDIOBJ_ dib = nullptr;
    uint32_t *bits = nullptr;
    SIZE_ sz = { 0, 0 };
    FLOAT ppd = 1.0f;
    DWRITE_MATRIX_ xform = { 1.0f, 0.0f, 0.0f, 1.0f, 0.0f, 0.0f };
    int aa_mode = 0;   /* DWRITE_TEXT_ANTIALIAS_MODE_CLEARTYPE */

    ~BitmapRenderTarget()
    {
        const auto &g = gdi32();
        if (memdc) {
            if (default_bmp) g.SelectObject(memdc, default_bmp);
            if (dib) g.DeleteObject(dib);
            g.DeleteDC(memdc);
        }
    }
    HRESULT init(HDC ref_dc, UINT32 w, UINT32 h)
    {
        if (w > 0x7fffffffu || h > 0x7fffffffu) return E_OUTOFMEMORY;
        const auto &g = gdi32();
        if (!g.CreateCompatibleDC || !g.SetGraphicsMode || !g.GetCurrentObject || !g.CreateDIBSection ||
            !g.SelectObject || !g.DeleteObject || !g.DeleteDC)
            return E_FAIL;
        memdc = g.CreateCompatibleDC(ref_dc);
        if (!memdc) return E_OUTOFMEMORY;
        g.SetGraphicsMode(memdc, 2 /* GM_ADVANCED */);
        default_bmp = g.GetCurrentObject(memdc, 7 /* OBJ_BITMAP */);
        if (ref_dc && g.GetDeviceCaps) {
            int dpi = g.GetDeviceCaps(ref_dc, 90 /* LOGPIXELSY */);
            if (dpi > 0) ppd = (FLOAT)dpi / 96.0f;
        }
        if (w && h) return alloc_dib(w, h);
        sz = { (LONG)w, (LONG)h };
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP __attribute__((noinline)) alloc_dib(UINT32 w, UINT32 h)
    {
        const auto &g = gdi32();
        if (w == 0 || h == 0) {
            if (default_bmp) g.SelectObject(memdc, default_bmp);
            if (dib) { g.DeleteObject(dib); dib = nullptr; bits = nullptr; }
            sz = { (LONG)w, (LONG)h };
            return S_OK;
        }
        size_t px = 0, bytes = 0;
        if (w > 0x7fffffffu || h > 0x7fffffffu || __builtin_mul_overflow((size_t)w, (size_t)h, &px) ||
            __builtin_mul_overflow(px, (size_t)4, &bytes))
            return E_OUTOFMEMORY;
        struct { DWORD sz; LONG w, h; WORD planes, bpp; DWORD comp, img; LONG xppm, yppm; DWORD used, imp; } bih = {};
        bih.sz = sizeof(bih);
        bih.w = (LONG)w;
        bih.h = -(LONG)h;   /* top-down 32bpp */
        bih.planes = 1;
        bih.bpp = 32;
        void *nbits = nullptr;
        HGDIOBJ_ ndib = g.CreateDIBSection(memdc, &bih, 0 /* DIB_RGB_COLORS */, &nbits, nullptr, 0);
        if (!ndib || !nbits) {
            if (ndib) g.DeleteObject(ndib);
            return E_OUTOFMEMORY;
        }
        if (!g.SelectObject(memdc, ndib)) {
            g.DeleteObject(ndib);
            return E_FAIL;
        }
        if (dib) g.DeleteObject(dib);
        dib = ndib;
        bits = (uint32_t *)nbits;
        sz = { (LONG)w, (LONG)h };
        return S_OK;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_IDWriteBitmapRenderTarget, &IID_IDWriteBitmapRenderTarget1, &IID_IDWriteBitmapRenderTarget2, &IID_IDWriteBitmapRenderTarget3 });
    }
    HRESULT WINAPI __attribute__((noinline)) draw_glyph_run_impl(FLOAT x, FLOAT y, int measuring, const DWRITE_GLYPH_RUN_ *run, IDWriteRenderingParams *params, DWORD color, RECT_ *blackbox)
    {
        if (!tt_probe_com_slots(params, { 7 }, true)) return E_INVALIDARG;
        tt::SelfPin<BitmapRenderTarget> self_pin(this);
        int mode = 0, grid_fit = 0;
        if (FAILED(dwrite_params_modes(params, true, &mode, &grid_fit))) return E_INVALIDARG;
        if (mode == 7) mode = 5;
        if (mode < 1 || mode > 5) mode = 4 /* DWRITE_RENDERING_MODE_NATURAL */;
        if (grid_fit < 0 || grid_fit > 2) grid_fit = 0;
        IDWriteGlyphRunAnalysis *analysis = nullptr;
        HRESULT hr = build_analysis_sysv(run, ppd, &xform, mode, measuring, grid_fit, aa_mode == 1, x, y, &analysis);
        if (FAILED(hr)) return hr;
        tt::ComPtr<IDWriteGlyphRunAnalysis> analysis_own(analysis);
        auto *a = static_cast<GlyphRunAnalysis *>(analysis);
        if (blackbox && (!dwrite_writable_small(blackbox, sizeof a->bounds) || !tt_poke_copy(blackbox, &a->bounds, sizeof a->bounds))) return E_INVALIDARG;
        if (sz.cx <= 0 || sz.cy <= 0 || !bits) return S_OK;
        uint32_t sr = color & 0xFFu, sg = (color >> 8) & 0xFFu, sb = (color >> 16) & 0xFFu;
        uint32_t opaque_px = (sr << 16) | (sg << 8) | sb;
        int gbpp = a->texture == 1 ? 3 : 1;
        auto div255 = [](uint32_t v) -> uint32_t { return (v + 1u + (v >> 8)) >> 8; };
        for (const GlyphBitmap &g : a->glyphs) {
            int64_t x0 = std::max<int64_t>(0, (int64_t)g.x);
            int64_t y0 = std::max<int64_t>(0, (int64_t)g.y);
            int64_t x1 = std::min<int64_t>((int64_t)sz.cx, (int64_t)g.x + (int64_t)g.w);
            int64_t y1 = std::min<int64_t>((int64_t)sz.cy, (int64_t)g.y + (int64_t)g.h);
            if (x0 >= x1 || y0 >= y1) continue;
            for (int64_t py = y0; py < y1; py++) {
                uint32_t *dst = bits + (size_t)py * (size_t)sz.cx;
                const uint8_t *sp = g.a.get() + ((size_t)(py - (int64_t)g.y) * (size_t)g.w + (size_t)(x0 - (int64_t)g.x)) * (size_t)gbpp;
                if (gbpp == 3) {
                    for (int64_t px = x0; px < x1; px++, sp += 3) {
                        uint32_t ar = sp[0], ag = sp[1], ab = sp[2];
                        if (!(ar | ag | ab)) continue;
                        if ((ar & ag & ab) == 255u) { dst[px] = opaque_px; continue; }
                        uint32_t d = dst[px];
                        uint32_t db = d & 0xFFu, dg = (d >> 8) & 0xFFu, dr = (d >> 16) & 0xFFu;
                        uint32_t or_ = div255(sr * ar + dr * (255u - ar));
                        uint32_t og_ = div255(sg * ag + dg * (255u - ag));
                        uint32_t ob_ = div255(sb * ab + db * (255u - ab));
                        dst[px] = (or_ << 16) | (og_ << 8) | ob_;
                    }
                } else {
                    for (int64_t px = x0; px < x1; px++, sp++) {
                        uint32_t al = sp[0];
                        if (!al) continue;
                        if (al == 255u) { dst[px] = opaque_px; continue; }
                        uint32_t d = dst[px], ia = 255u - al;
                        uint32_t db = d & 0xFFu, dg = (d >> 8) & 0xFFu, dr = (d >> 16) & 0xFFu;
                        uint32_t or_ = div255(sr * al + dr * ia);
                        uint32_t og_ = div255(sg * al + dg * ia);
                        uint32_t ob_ = div255(sb * al + db * ia);
                        dst[px] = (or_ << 16) | (og_ << 8) | ob_;
                    }
                }
            }
        }
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP DrawGlyphRun(FLOAT x, FLOAT y, int measuring, const DWRITE_GLYPH_RUN_ *run, IDWriteRenderingParams *params, DWORD color, RECT_ *blackbox) override
    {
        if (blackbox) {
            RECT_ zero = { 0, 0, 0, 0 };
            if (!dwrite_writable_small(blackbox, sizeof zero) || !tt_poke_struct(blackbox, zero)) return E_INVALIDARG;
        }
        /* Windows returns S_OK early on a zero-sized render target before validating params/measuring */
        if (sz.cx == 0 || sz.cy == 0 || !bits) return S_OK;
        if (!run || !params || measuring < 0 || measuring > 2) return E_INVALIDARG;
        return draw_glyph_run_impl(x, y, measuring, run, params, color, blackbox);
    }
    HDC WINAPI GetMemoryDC() override { return memdc; }
    FLOAT WINAPI GetPixelsPerDip() override { return ppd; }
    HRESULT WINAPI SetPixelsPerDip(FLOAT v) override
    {
        if (!(v > 0.0f) || !isfinite(v)) return E_INVALIDARG;
        ppd = v;
        return S_OK;
    }
    HRESULT WINAPI GetCurrentTransform(DWRITE_MATRIX_ *t) override
    {
        if (!t || !tt_mem_writable(t, sizeof *t)) return E_INVALIDARG;
        *t = xform;
        return S_OK;
    }
    HRESULT WINAPI SetCurrentTransform(const DWRITE_MATRIX_ *t) override
    {
        if (t && !tt_mem_readable(t, sizeof *t)) return E_INVALIDARG;
        xform = t ? *t : DWRITE_MATRIX_{ 1.0f, 0.0f, 0.0f, 1.0f, 0.0f, 0.0f };
        return S_OK;
    }
    HRESULT WINAPI GetSize(SIZE_ *s) override
    {
        if (!s || !tt_mem_writable(s, sizeof *s)) return E_INVALIDARG;
        *s = sz;
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP Resize(UINT32 w, UINT32 h) override
    {
        if (w > 0x7fffffffu || h > 0x7fffffffu) return E_OUTOFMEMORY;
        if ((LONG)w == sz.cx && (LONG)h == sz.cy) return S_OK;
        return alloc_dib(w, h);
    }
    int WINAPI GetTextAntialiasMode() override { return aa_mode; }
    HRESULT WINAPI SetTextAntialiasMode(int mode) override
    {
        if (mode < 0 || mode > 1) return E_INVALIDARG;
        aa_mode = mode;
        return S_OK;
    }
    /* ---- IDWriteBitmapRenderTarget2 */
    HRESULT WINAPI GetBitmapData(DWRITE_BITMAP_DATA_BGRA32_ *bitmap_data) override
    {
        if (!bitmap_data || !tt_mem_writable(bitmap_data, sizeof *bitmap_data)) return E_INVALIDARG;
        bitmap_data->width = (UINT32)sz.cx;
        bitmap_data->height = (UINT32)sz.cy;
        bitmap_data->pixels = bits;
        return S_OK;
    }
    /* ---- IDWriteBitmapRenderTarget3 */
    DWRITE_PAINT_FEATURE_LEVEL_ WINAPI GetPaintFeatureLevel() override { return DWRITE_PAINT_FEATURE_LEVEL_COLR_V0_; }
    HRESULT WINAPI DrawPaintGlyphRun(FLOAT x, FLOAT y, int measuring, const DWRITE_GLYPH_RUN_ *run,
        DWRITE_GLYPH_IMAGE_FORMATS_ image_format, DWORD text_color, UINT32 palette_index, RECT_ *black_box) override
    {
        if (black_box) {
            RECT_ zero = { 0, 0, 0, 0 };
            if (!tt_mem_writable(black_box, sizeof zero) || !tt_poke_copy(black_box, &zero, sizeof zero)) return E_INVALIDARG;
        }
        if (sz.cx == 0 || sz.cy == 0 || !bits) return S_OK;
        if (!run || measuring < 0 || measuring > 2) return E_INVALIDARG;
        auto *rp = new (std::nothrow) RenderingParams();
        if (!rp) return E_OUTOFMEMORY;
        tt::UnwindUndo rp_undo(rp, [](void *p) { static_cast<RenderingParams *>(p)->Release(); });
        HRESULT hr = (image_format & (DWRITE_GLYPH_IMAGE_FORMATS_COLR_ | DWRITE_GLYPH_IMAGE_FORMATS_COLR_PAINT_TREE_))
            ? DrawGlyphRunWithColorSupport(x, y, measuring, run, rp, text_color, palette_index, black_box)
            : DrawGlyphRun(x, y, measuring, run, rp, text_color, black_box);
        rp_undo.end();
        rp->Release();
        return hr;
    }
    HRESULT WINAPI __attribute__((noinline)) draw_glyph_run_color_impl(FLOAT x, FLOAT y, int measuring, const DWRITE_GLYPH_RUN_ *run,
        IDWriteRenderingParams *params, DWORD text_color, UINT32 palette_index, RECT_ *black_box)
    {
        tt::SelfPin<BitmapRenderTarget> self_pin(this);
        if (palette_index != 0xFFFFFFFFu) {
            IDWriteColorGlyphRunEnumerator *en = NULL;
            if (dwrite_translate_color_run(x, y, run, measuring, &xform, palette_index, &en) == S_OK && en) {
                tt::UnwindUndo en_undo(en, [](void *p) { static_cast<IDWriteColorGlyphRunEnumerator *>(p)->Release(); });
                RECT_ total = { 0, 0, 0, 0 };
                bool have_box = false;
                BOOL has = FALSE;
                HRESULT draw_hr = S_OK;
                auto to_ch = [](FLOAT v) -> uint32_t {
                    if (!isfinite(v)) return 0u;
                    FLOAT s = v * 255.0f;
                    if (s <= 0.0f) return 0u;
                    if (s >= 255.0f) return 255u;
                    return (uint32_t)lroundf(s);
                };
                while (!FAILED(en->MoveNext(&has)) && has) {
                    const DWRITE_COLOR_GLYPH_RUN_ *cr = NULL;
                    if (FAILED(en->GetCurrentRun(&cr)) || !cr) continue;
                    DWORD col = text_color;
                    if (cr->paletteIndex != 0xFFFF) {
                        col = to_ch(cr->runColor.r) | (to_ch(cr->runColor.g) << 8) | (to_ch(cr->runColor.b) << 16);
                    }
                    RECT_ lb = { 0, 0, 0, 0 };
                    draw_hr = DrawGlyphRun(cr->baselineOriginX, cr->baselineOriginY, measuring, &cr->glyphRun, params, col, &lb);
                    if (FAILED(draw_hr)) break;
                    if (lb.right > lb.left && lb.bottom > lb.top) {
                        if (!have_box) { total = lb; have_box = true; }
                        else {
                            total.left = std::min(total.left, lb.left);
                            total.top = std::min(total.top, lb.top);
                            total.right = std::max(total.right, lb.right);
                            total.bottom = std::max(total.bottom, lb.bottom);
                        }
                    }
                }
                en_undo.end();
                en->Release();
                if (FAILED(draw_hr)) return draw_hr;
                if (black_box && have_box && (!dwrite_writable_small(black_box, sizeof total) || !tt_poke_copy(black_box, &total, sizeof total))) return E_INVALIDARG;
                return S_OK;
            }
        }
        return draw_glyph_run_impl(x, y, measuring, run, params, text_color, black_box);
    }
    HRESULT WINAPI TT_NOSP DrawGlyphRunWithColorSupport(FLOAT x, FLOAT y, int measuring, const DWRITE_GLYPH_RUN_ *run,
        IDWriteRenderingParams *params, DWORD text_color, UINT32 palette_index, RECT_ *black_box) override
    {
        if (black_box) {
            RECT_ zero = { 0, 0, 0, 0 };
            if (!dwrite_writable_small(black_box, sizeof zero) || !tt_poke_struct(black_box, zero)) return E_INVALIDARG;
        }
        if (sz.cx == 0 || sz.cy == 0 || !bits) return S_OK;
        if (!run || !params || measuring < 0 || measuring > 2) return E_INVALIDARG;
        return draw_glyph_run_color_impl(x, y, measuring, run, params, text_color, palette_index, black_box);
    }
};

static void fill_logfont_from_face(FaceData *d, int sims, int style, const ws &family, int fallback_weight, LOGFONTW_ *lf)
{
    LONG weight = 400;
    BYTE italic = (sims & 2) ? 1 : 0;
    if (d) {
        tt::SysvScopedLock l(d->lock);
        const TT_OS2 *os2 = (const TT_OS2 *)FT_Get_Sfnt_Table(d->face, FT_SFNT_OS2);
        if (os2 && os2->version == 0xFFFF) os2 = nullptr;
        const TT_Header *head = (const TT_Header *)FT_Get_Sfnt_Table(d->face, FT_SFNT_HEAD);
        if (os2) {
            UINT16 wc = os2->usWeightClass;
            if (wc >= 1 && wc <= 9) wc = (UINT16)(wc * 100);
            if (wc > 950) weight = 950;
            else if (wc > 0) weight = wc;
        } else if (head && (head->Mac_Style & 1)) {
            weight = 700;
        }
        if (!italic && (style == 1 || style == 2)) {
            if (os2) italic = (os2->fsSelection & 1) ? 1 : 0;
            else if (head) italic = (head->Mac_Style & 2) ? 1 : 0;
        }
    } else {
        weight = fallback_weight;
        if (!italic && style != 0) italic = 1;
    }
    if (sims & 1) weight += 151; /* (FW_BOLD - FW_REGULAR) / 2 + 1 */
    lf->lfWeight = weight;
    lf->lfItalic = italic;
    lf->lfCharSet = 1 /* DEFAULT_CHARSET */;
    lf->lfOutPrecision = 8 /* OUT_OUTLINE_PRECIS */;
    lf->lfQuality = 0;
    ws n = family;
    if (n.empty() && d) {
        auto items = dwrite_face_info_strings(d, 11 /* WIN32_FAMILY_NAMES */);
        for (const auto &kv : items) if (ieq(kv.first, u"en-us")) { n = kv.second; break; }
        if (n.empty() && !items.empty()) n = items[0].second;
    }
    size_t k = n.size() < 31 ? n.size() : 31;
    memcpy(lf->lfFaceName, n.data(), k * 2);
    lf->lfFaceName[k] = 0;
}

struct GdiInterop;
void factory_detach_gdi_interop(Factory *f, GdiInterop *g);
struct GdiInterop final : tt::Com<GdiInterop, IDWriteGdiInterop1> {
    Factory *owner_factory = nullptr;
    LONG g_refs = 1;
    bool try_addref()
    {
        LONG cur = __atomic_load_n(&g_refs, __ATOMIC_RELAXED);
        while (cur > 0) {
            if (__atomic_compare_exchange_n(&g_refs, &cur, cur + 1, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) return true;
        }
        return false;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&g_refs, 1, __ATOMIC_ACQ_REL); }
    static TT_COLD_FN uintptr_t release_cold(uintptr_t self_ptr, uintptr_t)
    {
        auto *self = (GdiInterop *)self_ptr;
        Factory *f = self->owner_factory;
        self->owner_factory = nullptr;
        if (f) factory_detach_gdi_interop(f, self);
        delete self;
        if (f) factory_release(f);
        return 0;
    }
    ULONG WINAPI TT_NOSP Release() override
    {
        LONG r = __atomic_sub_fetch(&g_refs, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COLD_CALL(release_cold, this, 0);
        return (ULONG)r;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDWriteGdiInterop, &IID_IDWriteGdiInterop1 }); }
    HRESULT WINAPI CreateFontFromLOGFONT(const LOGFONTW_ *lf, IDWriteFont **font) override
    {
        return CreateFontFromLOGFONT(lf, NULL, font);
    }
    HRESULT WINAPI ConvertFontToLOGFONT(IDWriteFont *font, LOGFONTW_ *lf, BOOL *system) override
    {
        if ((lf && !tt_poke_zero(lf, sizeof *lf)) || (system && !tt_poke(system, (BOOL)FALSE))) return E_INVALIDARG;
        if (!font || !lf || !system) return E_INVALIDARG;
        auto f = as_font(font);
        if (!f) return E_INVALIDARG;
        auto d = f->face_data();
        LOGFONTW_ out_lf{};
        fill_logfont_from_face(d.get(), f->sims, f->GetStyle(), f->e().family, f->GetWeight(), &out_lf);
        BOOL is_sys = (f->data == system_collection() || !f->e().path.empty()) ? TRUE : FALSE;
        return (tt_poke_copy(lf, &out_lf, sizeof out_lf) && tt_poke(system, is_sys)) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI ConvertFontFaceToLOGFONT(IDWriteFontFace *face, LOGFONTW_ *lf) override
    {
        if (lf && !tt_poke_zero(lf, sizeof *lf)) return E_INVALIDARG;
        if (!face || !lf) return E_INVALIDARG;
        auto ff = as_font_face(face);
        if (!ff) return DWRITE_E_NOFONT;
        ws fam = ff->win32_family;
        if (fam.empty()) {
            IDWriteFont *font = NULL;
            if (Collection *sc = get_system_coll(); sc && !FAILED(sc->GetFontFromFontFace(face, &font)) && font) {
                if (auto f = as_font(font)) fam = f->e().family;
                font->Release();
            }
        }
        LOGFONTW_ out_lf{};
        fill_logfont_from_face(ff->data.get(), ff->sims, ff->GetStyle(), fam, ff->GetWeight(), &out_lf);
        return tt_poke_copy(lf, &out_lf, sizeof out_lf) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI CreateFontFaceFromHdc(HDC dc, IDWriteFontFace **face) override
    {
        if (!face) return E_INVALIDARG;
        *face = NULL;
        if (!dc) return E_INVALIDARG;
        const auto &g = gdi32();
        if (!g.GetCurrentObject || !g.GetObjectW) return E_FAIL;
        HGDIOBJ_ hfont = g.GetCurrentObject(dc, 6 /* OBJ_FONT */);
        if (!hfont) return E_FAIL;
        LOGFONTW_ lf = {};
        if (g.GetObjectW(hfont, (int)sizeof lf, &lf) <= 0) return E_FAIL;
        IDWriteFont *font = NULL;
        if (!FAILED(CreateFontFromLOGFONT(&lf, NULL, &font)) && font) {
            HRESULT hr = font->CreateFontFace(face);
            font->Release();
            if (!FAILED(hr)) return S_OK;
        }
        /* Memory resource fonts (AddFontMemResourceEx) are not in the system collection: read SFNT bytes from GDI */
        if (g.GetFontData) {
            DWORD sz = g.GetFontData(dc, 0, 0, NULL, 0);
            if (sz != 0 && sz != 0xFFFFFFFFu && sz <= (DWORD)INT32_MAX) {
                auto data = tt::try_make_shared<MemBlob>();
                if (!data || !(data->p = (uint8_t *)tt_heap_alloc(sz, false))) return E_OUTOFMEMORY;
                data->n = sz;
                if (g.GetFontData(dc, 0, 0, data->p, sz) == sz) {
                    HRESULT fhr = S_OK;
                    auto fd = open_face_memory(data->p, sz, 0, &fhr);
                    if (FAILED(fhr)) return fhr;
                    if (fd) {
                        auto *ff = new (std::nothrow) FontFile();
                        if (!ff) return E_OUTOFMEMORY;
                        uint32_t pref_id = 0;
                        if (g.GetFontRealizationInfo) {
                            struct fri_t { DWORD size, flags, cache_num, instance_id, file_count; WORD face_index, simulations; };
                            tt::GuestScratch<fri_t> fri;
                            if (fri) {
                                fri->size = sizeof(fri_t);
                                if (g.GetFontRealizationInfo(dc, fri.get())) pref_id = fri->instance_id;
                            }
                        }
                        uint32_t id = gdi_mem_loader.add(data, pref_id);
                        if (!id || !ff->key.copy_from(&id, sizeof id)) { ff->Release(); return E_OUTOFMEMORY; }
                        ff->loader = CallOutPtr<IDWriteFontFileLoader>(&gdi_mem_loader);
                        ff->mem_pin = std::move(data);
                        ff->publish();
                        HRESULT hr = make_face(ff, std::string(), 0, 0, face, std::move(fd));
                        ff->Release();
                        return hr;
                    }
                }
            }
        }
        return DWRITE_E_FILEFORMAT;
    }
    HRESULT WINAPI CreateBitmapRenderTarget(HDC dc, UINT32 w, UINT32 h, void **t) override
    {
        if (!t) return E_INVALIDARG;
        *t = NULL;
        auto *rt = new (std::nothrow) BitmapRenderTarget();
        if (!rt) return E_OUTOFMEMORY;
        HRESULT hr = rt->init(dc, w, h);
        if (FAILED(hr)) { rt->Release(); return hr; }
        *t = static_cast<IDWriteBitmapRenderTarget *>(rt);
        return S_OK;
    }

    /* ---- IDWriteGdiInterop1 */
    static void copy_lf_face(const LOGFONTW_ *lf, WCHAR face[33])
    {
        size_t n = 0;
        while (n < 32 && lf->lfFaceName[n]) { face[n] = lf->lfFaceName[n]; n++; }
        face[n] = 0;
    }
    HRESULT WINAPI CreateFontFromLOGFONT(const LOGFONTW_ *lf, IDWriteFontCollection *coll, IDWriteFont **font) override;
    HRESULT WINAPI GetFontSignature(IDWriteFontFace *face, FONTSIGNATURE_ *sig) override
    {
        if (!sig || !tt_poke_zero(sig, sizeof *sig)) return E_INVALIDARG;
        if (!face) return E_INVALIDARG;
        if (auto d = dwrite_face_data(face, nullptr)) {
            FONTSIGNATURE_ out = {};
            dwrite_face_font_signature(d.get(), &out);
            return tt_poke_copy(sig, &out, sizeof out) ? S_OK : E_INVALIDARG;
        }
        if (!tt_probe_com_slots(face, { 12, 13 })) return E_INVALIDARG;
        const void *tbl = NULL; UINT32 sz = 0; void *ctx = NULL; BOOL exists = FALSE;
        /* OpenType 'OS/2' tag in little-endian: 0x322F534F */
        HRESULT thr;
        { tt::CallOut app; thr = face->TryGetFontTable(0x322F534Fu, &tbl, &sz, &ctx, &exists); }
        FONTSIGNATURE_ out = {};
        if (!FAILED(thr) && exists && tbl) {
            auto be16 = [](const uint8_t *p) -> UINT16 { return (UINT16)(((unsigned)p[0] << 8) | p[1]); };
            auto be32 = [](const uint8_t *p) -> DWORD { return ((DWORD)p[0] << 24) | ((DWORD)p[1] << 16) | ((DWORD)p[2] << 8) | p[3]; };
            uint8_t os2[86];
            size_t want = sz >= 86 ? 86 : 58;
            if (sz >= 58 && tt_peek_copy(os2, tbl, want)) {
                for (int k = 0; k < 4; k++) out.fsUsb[k] = be32(os2 + 42 + k * 4);
                UINT16 ver = be16(os2);
                if (ver >= 1 && sz >= 86) {
                    out.fsCsb[0] = be32(os2 + 78);
                    out.fsCsb[1] = be32(os2 + 82);
                }
            }
            { tt::CallOut app; face->ReleaseFontTable(ctx); }
        }
        if (!tt_poke_copy(sig, &out, sizeof out)) return E_INVALIDARG;
        return S_OK;
    }
    HRESULT WINAPI GetFontSignature(IDWriteFont *font, FONTSIGNATURE_ *sig) override
    {
        if (!sig || !tt_poke_zero(sig, sizeof *sig)) return E_INVALIDARG;
        if (!font || !tt_probe_com_slots(font, { 13 })) return E_INVALIDARG;
        IDWriteFontFace *face = NULL;
        HRESULT hr;
        { tt::CallOut app; hr = font->CreateFontFace(&face); }
        if (FAILED(hr) || !face) return hr ? hr : E_FAIL;
        {
            tt::UnwindUndo f_undo(face, [](void *p) { dwrite_release_safe((IDWriteFontFace *)p); });
            hr = GetFontSignature(face, sig);
            f_undo.end();
        }
        dwrite_release_safe(face);
        return hr;
    }
    HRESULT WINAPI GetMatchingFontsByLOGFONT(const LOGFONTW_ *lf, IDWriteFontSet *fontset, IDWriteFontSet **subset) override
    {
        if (!subset || !tt_mem_writable(subset, sizeof *subset)) return E_INVALIDARG;
        *subset = NULL;
        if (!lf || !tt_mem_readable(lf, sizeof *lf) || !fontset || !tt_probe_com_slots(fontset, { 11 })) return E_INVALIDARG;
        WCHAR face[33];
        copy_lf_face(lf, face);
        tt::CallOut app;
        return fontset->GetMatchingFonts(face, lf->lfWeight ? (int)lf->lfWeight : 400, 5, lf->lfItalic ? 2 : 0, subset);
    }
};

/* ---- factory ---- */
struct Factory final : tt::Com<Factory, IDWriteFactory8> {
    LONG own_refs_ = 1;
    std::vector<tt::IUnknown *> collection_loaders;   /* registered collection loaders (AddRef'd outside lock) */
    std::vector<tt::IUnknown *> file_loaders;         /* registered file loaders (AddRef'd outside lock) */
    IDWriteFontDownloadQueue *download_queue = nullptr;
    Collection *sys_coll_cached = nullptr;            /* weak pointer; Collection holds ref to Factory */
    Collection *sys_coll_typo_cached = nullptr;       /* weak pointer; typographic model Collection */
    Collection *eudc_coll_cached = nullptr;           /* weak pointer; EUDC Collection holds ref to Factory */
    IDWriteFontSet2 *sys_fontset_cached = nullptr;    /* weak pointer; system FontSet holds ref to Factory */
    GdiInterop *gdi_interop_cached = nullptr;         /* weak pointer; GdiInterop holds ref to Factory */
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    ~Factory()
    {
        pthread_mutex_destroy(&lock);
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<Factory *>(p);
        if (!self) return;
        if (!tt_unwind_ending && (self->download_queue || !self->collection_loaders.empty() || !self->file_loaders.empty())) {
            tt::UnwindUndo retry(self, destroy, false, true);
            if (IDWriteFontDownloadQueue *q = self->download_queue) {
                self->download_queue = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                dwrite_release_safe(q);
            }
            while (!self->collection_loaders.empty()) {
                tt::IUnknown *l = self->collection_loaders.back();
                self->collection_loaders.pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                dwrite_release_safe(l);
            }
            while (!self->file_loaders.empty()) {
                tt::IUnknown *l = self->file_loaders.back();
                self->file_loaders.pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                dwrite_release_safe(l);
            }
            retry.end();
        }
        delete self;
    }
    [[gnu::noinline, gnu::cold]] static void WINAPI destroy_ms(Factory *self) { destroy(self); }
    ULONG WINAPI TT_NOSP AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI TT_NOSP Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) destroy_ms(this);
        return (ULONG)r;
    }
    static bool has_loader(const std::vector<tt::IUnknown *> &list, const tt::IUnknown *l)
    {
        for (tt::IUnknown *x : list) if (x == l) return true;
        return false;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_IDWriteFactory, &IID_IDWriteFactory1, &IID_IDWriteFactory2, &IID_IDWriteFactory3,
            &IID_IDWriteFactory4, &IID_IDWriteFactory5, &IID_IDWriteFactory6, &IID_IDWriteFactory7, &IID_IDWriteFactory8 });
    }
    HRESULT WINAPI __attribute__((noinline)) GetSystemFontCollection(IDWriteFontCollection **c, BOOL check) override
    {
        (void)check;
        if (!c || !tt_mem_writable(c, sizeof *c)) return E_INVALIDARG;
        *c = NULL;
        CollectionData *sd = system_collection();
        if (!sd) return E_OUTOFMEMORY;
        Collection *res = nullptr;
        {
            tt::SysvScopedLock g(lock);
            if (sys_coll_cached && sys_coll_cached->try_addref()) {
                res = sys_coll_cached;
            } else {
                auto *sc = new (std::nothrow) Collection();
                if (!sc) return E_OUTOFMEMORY;
                sc->data = sd;
                sc->owner_factory = this;
                AddRef();
                sys_coll_cached = sc;
                res = sc;
            }
        }
        if (!tt_poke(c, static_cast<IDWriteFontCollection *>(res))) { res->Release(); return E_INVALIDARG; }
        return S_OK;
    }
    HRESULT WINAPI CreateCustomFontCollection(IDWriteFontCollectionLoader *l, const void *key, UINT32 size, IDWriteFontCollection **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_INVALIDARG;
        *out = NULL;
        if (!l) return E_INVALIDARG;
        {
            tt::SysvScopedLock g(lock);
            if (!has_loader(collection_loaders, l)) return E_INVALIDARG;
        }
        if (!tt_probe_com_iface(l, 4, true) || !dwrite_addref_safe(l)) return E_INVALIDARG;
        IDWriteFontFileEnumerator *en = NULL;
        HRESULT hr;
        {
            tt::UnwindUndo l_undo(l, [](void *p) { dwrite_release_safe((IDWriteFontCollectionLoader *)p); });
            { tt::CallOut app; hr = l->CreateEnumeratorFromKey(this, key, size, &en); }
            l_undo.end();
        }
        dwrite_release_safe(l);
        if (FAILED(hr) || !en) return FAILED(hr) ? hr : E_FAIL;
        if (!tt_probe_com_iface(en, 5, true)) { dwrite_release_safe(en); return E_INVALIDARG; }
        auto *data = new (std::nothrow) CollectionData();
        if (!data) { dwrite_release_safe(en); return E_OUTOFMEMORY; }
        {
            tt::UnwindUndo data_undo(data, [](void *p) { delete (CollectionData *)p; });
            {
                tt::UnwindUndo en_undo(en, [](void *p) { dwrite_release_safe((IDWriteFontFileEnumerator *)p); });
                for (;;) {
                    BOOL more = FALSE;
                    HRESULT mhr;
                    { tt::CallOut app; mhr = en->MoveNext(&more); }
                    if (mhr != S_OK || !more) break;
                    IDWriteFontFile *file = NULL;
                    HRESULT ghr;
                    { tt::CallOut app; ghr = en->GetCurrentFontFile(&file); }
                    if (ghr != S_OK || !file) continue;
                    {
                        auto ff = as_font_file(file);
                        if (!ff && !tt_probe_com_iface(file, 6, true)) {
                            dwrite_release_safe(file);
                            continue;
                        }
                    }
                    {
                        tt::UnwindUndo file_undo(file, [](void *p) { dwrite_release_safe((IDWriteFontFile *)p); });
                        BOOL ok = FALSE; int ft = 0, fct = 0; UINT32 faces = 0;
                        HRESULT ahr;
                        { tt::CallOut app; ahr = file->Analyze(&ok, &ft, &fct, &faces); }
                        if (FAILED(ahr)) ok = FALSE;
                        for (UINT32 i = 0; ok && i < faces; i++) {
                            if (!dwrite_addref_safe(file)) break;
                            std::shared_ptr<FaceData> d;
                            {
                                tt::UnwindUndo add_undo(file, [](void *p) { dwrite_release_safe((IDWriteFontFile *)p); });
                                d = open_font_file_face(file, (int)i);
                                add_undo.end();
                            }
                            if (!d) { dwrite_release_safe(file); break; }
                            FontEntry e;
                            if (auto own_ff = as_font_file(file)) e.path = own_ff->unix_path;
                            e.file = CallOutPtr<IDWriteFontFile>(file); e.index = (int)i;
                            tt::SysvScopedLock fl(d->lock);
                            if (i == 0 && d->face->num_faces > 0 && faces > (UINT32)d->face->num_faces)
                                faces = (UINT32)d->face->num_faces;
                            e.family = W(d->face->family_name ? d->face->family_name : "Unknown");
                            e.face_name = W(d->face->style_name ? d->face->style_name : "Regular");
                            TT_OS2 *os2 = (TT_OS2 *)FT_Get_Sfnt_Table(d->face, FT_SFNT_OS2);
                            e.weight = os2 && os2->usWeightClass ? os2->usWeightClass : (d->face->style_flags & FT_STYLE_FLAG_BOLD ? 700 : 400);
                            e.stretch = os2 && os2->usWidthClass >= 1 && os2->usWidthClass <= 9 ? os2->usWidthClass : 5;
                            e.style = d->face->style_flags & FT_STYLE_FLAG_ITALIC ? 2 : 0;
                            const char *ps = FT_Get_Postscript_Name(d->face);
                            e.postscript = W(ps ? ps : "");
                            if (!tt::try_vec_grow(data->fonts, data->fonts.size() + 1u)) {
                                fl.unlock();
                                file_undo.end();
                                dwrite_release_safe(file);
                                en_undo.end();
                                dwrite_release_safe(en);
                                data_undo.end();
                                delete data;
                                return E_OUTOFMEMORY;
                            }
                            data->fonts.push_back(std::move(e));
                        }
                        file_undo.end();
                    }
                    dwrite_release_safe(file);
                }
                en_undo.end();
            }
            dwrite_release_safe(en);
            data->group();
            auto *c = new (std::nothrow) Collection();
            if (!c) { data_undo.end(); delete data; return E_OUTOFMEMORY; }
            c->data = data; c->owned = true;
            data_undo.end();
            if (!tt_poke(out, static_cast<IDWriteFontCollection *>(c))) { c->Release(); return E_INVALIDARG; }
            return S_OK;
        }
    }
    HRESULT reg(std::vector<tt::IUnknown *> &list, tt::IUnknown *l)
    {
        if (!l || !tt_probe_com_iface(l, 4, true) || !dwrite_addref_safe(l)) return E_INVALIDARG;
        bool dup = false, oom = false;
        {
            tt::SysvScopedLock g(lock);
            dup = has_loader(list, l);
            if (!dup) {
                if (!tt::try_vec_grow(list, list.size() + 1u)) oom = true;
                else list.push_back(l);
            }
        }
        if (dup) { dwrite_release_safe(l); return DWRITE_E_ALREADYREGISTERED; }
        if (oom) { dwrite_release_safe(l); return E_OUTOFMEMORY; }
        return S_OK;
    }
    HRESULT unreg(std::vector<tt::IUnknown *> &list, tt::IUnknown *l)
    {
        tt::IUnknown *dropped = NULL;   /* release outside Factory::lock so app Release() cannot deadlock */
        {
            tt::SysvScopedLock g(lock);
            for (size_t i = 0; i < list.size(); i++) {
                if (list[i] == l) {
                    dropped = list[i];
                    list.erase(list.begin() + (long)i);
                    break;
                }
            }
        }
        if (!dropped) return E_INVALIDARG;
        dwrite_release_safe(dropped);
        return S_OK;
    }
    HRESULT WINAPI RegisterFontCollectionLoader(IDWriteFontCollectionLoader *l) override { return !l ? E_INVALIDARG : reg(collection_loaders, l); }
    HRESULT WINAPI UnregisterFontCollectionLoader(IDWriteFontCollectionLoader *l) override { return unreg(collection_loaders, l); }
    HRESULT WINAPI CreateFontFileReference(const WCHAR *path, const FILETIME *t, IDWriteFontFile **f) override
    {
        if (!f || !tt_poke_zero(f, sizeof(*f))) return E_INVALIDARG;
        if (!path) return E_INVALIDARG;
        ws norm;   /* the file and the key are the same name */
        bool oom = false;
        if (!tt_peek_guest_wstr(path, norm, false, &oom)) return oom ? E_OUTOFMEMORY : E_INVALIDARG;
        FILETIME ft{};
        if (t && !tt_peek_copy(&ft, t, sizeof(ft))) return E_INVALIDARG;
        size_t nchars = 0, nbytes = 0, key_sz = 0;
        if (norm.size() > (size_t)INT_MAX ||
            !tt::checked_add(norm.size(), (size_t)1u, &nchars) ||
            !tt::checked_mul(nchars, sizeof(WCHAR), &nbytes) ||
            !tt::checked_add(nbytes, (size_t)8u, &key_sz) ||
            key_sz > UINT32_MAX)
            return E_OUTOFMEMORY;
        char *u = tt_w2u((const WCHAR *)norm.c_str(), (int)norm.size()), *x = u ? tt_win_to_unix(u) : nullptr; free(u);
        std::string up = x ? x : ""; free(x);
        if (!t) {
            IDWriteFontFile *lf = up.empty() ? NULL : local_file(up);
            if (!lf) return DWRITE_E_FILENOTFOUND;
            return dwrite_publish_com(f, lf);
        }
        /* When lastWriteTime is supplied, Windows does not require the file to exist yet;
         * build a canonical case-folded key so [hello].ttf and [Hello].ttf produce matching keys. */
        auto *ff = new (std::nothrow) FontFile();
        if (!ff) return E_OUTOFMEMORY;
        struct stat st;
        if (!up.empty() && stat(up.c_str(), &st) == 0) ff->unix_path = up;
        for (char16_t &c : norm) if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
        if (!ff->key.alloc(key_sz)) { ff->Release(); return E_OUTOFMEMORY; }
        memcpy(ff->key.mut_data(), &ft, 8);
        memcpy(ff->key.mut_data() + 8, norm.c_str(), nbytes);
        ff->publish();
        return dwrite_publish_com(f, static_cast<IDWriteFontFile *>(ff));
    }
    HRESULT WINAPI CreateCustomFontFileReference(const void *key, UINT32 size, IDWriteFontFileLoader *l, IDWriteFontFile **f) override
    {
        if (!f || !tt_poke_zero(f, sizeof(*f))) return E_INVALIDARG;
        if (!l || (size && (!key || !tt_mem_readable(key, size)))) return E_INVALIDARG;
        if (l == (IDWriteFontFileLoader *)&local_loader) {   /* the local loader's own keys */
            std::string up = key_to_unix(key, size);
            IDWriteFontFile *lf = up.empty() ? NULL : local_file(up);
            if (!lf) return DWRITE_E_FILENOTFOUND;
            return dwrite_publish_com(f, lf);
        }
        if (l != (IDWriteFontFileLoader *)&gdi_mem_loader) {
            tt::SysvScopedLock g(lock);
            if (!has_loader(file_loaders, l)) return E_INVALIDARG;
        }
        auto *file = new (std::nothrow) FontFile();
        if (!file) return E_OUTOFMEMORY;
        if (size) {
            bool bad_mem = false;
            if (!file->key.peek_from(key, size, &bad_mem)) {
                file->Release();
                return bad_mem ? E_INVALIDARG : E_OUTOFMEMORY;
            }
        }
        {
            tt::UnwindUndo file_undo(file, [](void *p) { ((FontFile *)p)->Release(); });
            bool ok = dwrite_addref_safe(l);
            file_undo.end();
            if (!ok) { file->Release(); return E_INVALIDARG; }
        }
        file->loader = CallOutPtr<IDWriteFontFileLoader>(l);
        file->publish();
        if (!tt_poke(f, static_cast<IDWriteFontFile *>(file))) { file->Release(); return E_INVALIDARG; }
        return S_OK;
    }
    HRESULT WINAPI CreateFontFace(int type, UINT32 n, IDWriteFontFile *const *files, UINT32 index, int sims, IDWriteFontFace **face) override
    {
        if (!face || !tt_poke(face, (IDWriteFontFace *)NULL)) return E_INVALIDARG;
        IDWriteFontFile *file = nullptr;
        if (!n || !files || !tt_peek_copy(&file, files, sizeof file)) return E_INVALIDARG;
        if (!file) return E_INVALIDARG;
        if ((sims & ~3) != 0) return E_INVALIDARG;
        if (type == 7 /* RAW_CFF */) return DWRITE_E_UNSUPPORTEDOPERATION;
        if (type < 0 || type > 7 || type == 3 || type == 4 || type == 5) return E_INVALIDARG;
        auto ff = as_font_file(file);
        IDWriteFontFace *created = NULL;
        HRESULT hr = make_face(file, ff ? ff->unix_path : std::string(), index, sims, &created);
        if (FAILED(hr)) return hr;
        if (type != 6 /* UNKNOWN */ && created->GetType() != type) {
            created->Release();
            return DWRITE_E_FILEFORMAT;
        }
        if (!tt_poke(face, created)) { created->Release(); return E_INVALIDARG; }
        return S_OK;
    }
    HRESULT WINAPI CreateRenderingParams(IDWriteRenderingParams **p) override
    {
        return CreateMonitorRenderingParams(nullptr, p);
    }
    HRESULT WINAPI CreateMonitorRenderingParams(void *monitor, IDWriteRenderingParams **p) override
    {
        (void)monitor;
        if (!p || !tt_mem_writable(p, sizeof *p)) return E_INVALIDARG;
        auto *r = new (std::nothrow) RenderingParams();
        if (!r) { tt_poke(p, (IDWriteRenderingParams *)NULL); return E_OUTOFMEMORY; }
        int geo = tt_host_pixel_geometry();
        static const char16_t kAvalonKey[] = u"SOFTWARE\\Microsoft\\Avalon.Graphics\\DISPLAY1";
        const HANDLE roots[2] = { (HANDLE)(ULONG_PTR)0x80000002 /* HKLM */, (HANDLE)(ULONG_PTR)0x80000001 /* HKCU */ };
        const DWORD key_sam[2] = { 0x100u /* KEY_WOW64_64KEY */, 0u };
        const DWORD val_flags[2] = { 0x10u | 0x10000u /* RRF_RT_REG_DWORD | RRF_SUBKEY_WOW6464KEY */, 0x10u };
        bool has_key[2] = {
            tt_reg_internal_key_exists(roots[0], kAvalonKey, key_sam[0]),
            tt_reg_internal_key_exists(roots[1], kAvalonKey, key_sam[1]),
        };
        for (int i = 0; i < 2; i++) {
            if (!has_key[i]) continue;
            DWORD v = 0, cb = sizeof(v);
            if (tt_reg_internal_get_value(roots[i], kAvalonKey, u"PixelStructure", val_flags[i], nullptr, &v, &cb) == 0 && cb == sizeof(v) && v <= 2)
                geo = (int)v;
        }
        r->geometry = geo;
        if (geo == 0 /* FLAT */) {
            /* Match host grayscale rendering when Fontconfig/registry selects FLAT. */
            r->cleartype = 0.0f;
            r->gamma = 1.2f;
            r->contrast = 0.2f;
        }
        for (int i = 0; i < 2; i++) {
            if (!has_key[i]) continue;
            DWORD v = 0, cb = sizeof(v);
            if (tt_reg_internal_get_value(roots[i], kAvalonKey, u"GammaLevel", val_flags[i], nullptr, &v, &cb) == 0 && cb == sizeof(v))
                r->gamma = std::clamp((FLOAT)v / 1000.0f, 1.0f, 2.2f);
            cb = sizeof(v);
            if (tt_reg_internal_get_value(roots[i], kAvalonKey, u"EnhancedContrastLevel", val_flags[i], nullptr, &v, &cb) == 0 && cb == sizeof(v))
                r->contrast = std::clamp((FLOAT)v / 100.0f, 0.0f, 10.0f);
            cb = sizeof(v);
            if (tt_reg_internal_get_value(roots[i], kAvalonKey, u"GrayscaleEnhancedContrastLevel", val_flags[i], nullptr, &v, &cb) == 0 && cb == sizeof(v))
                r->gray_contrast = std::clamp((FLOAT)v / 100.0f, 0.0f, 10.0f);
            cb = sizeof(v);
            if (tt_reg_internal_get_value(roots[i], kAvalonKey, u"ClearTypeLevel", val_flags[i], nullptr, &v, &cb) == 0 && cb == sizeof(v))
                r->cleartype = std::clamp((FLOAT)v / 100.0f, 0.0f, 1.0f);
        }
        if (!tt_poke(p, static_cast<IDWriteRenderingParams *>(r))) { r->Release(); return E_INVALIDARG; }
        return S_OK;
    }
    HRESULT WINAPI CreateCustomRenderingParams(FLOAT gamma, FLOAT contrast, FLOAT cleartype, int geometry, int mode, IDWriteRenderingParams **p) override
    { return custom_params(gamma, contrast, 1.0f, cleartype, geometry, mode, 0, 6, p); }
    HRESULT WINAPI CreateCustomRenderingParams(FLOAT gamma, FLOAT contrast, FLOAT gray_contrast, FLOAT cleartype, int geometry, int mode, IDWriteRenderingParams1 **p) override
    { return custom_params(gamma, contrast, gray_contrast, cleartype, geometry, mode, 0, 6, p); }
    HRESULT WINAPI CreateCustomRenderingParams(FLOAT gamma, FLOAT contrast, FLOAT gray_contrast, FLOAT cleartype, int geometry, int mode, int grid_fit, IDWriteRenderingParams2 **p) override
    { return custom_params(gamma, contrast, gray_contrast, cleartype, geometry, mode, grid_fit, 6, p); }
    template <class I> static HRESULT custom_params(FLOAT gamma, FLOAT contrast, FLOAT gray_contrast, FLOAT cleartype, int geometry, int mode, int grid_fit, int max_mode, I **p)
    {
        if (!p) return E_INVALIDARG;
        *p = NULL;
        if (!(gamma > 0) || gamma > 256 || !(contrast >= 0) || !(gray_contrast >= 0) || !(cleartype >= 0) || geometry < 0 || geometry > 2 ||
            mode < 0 || mode > max_mode || grid_fit < 0 || grid_fit > 2)
            return E_INVALIDARG;
        auto *r = new (std::nothrow) RenderingParams();
        if (!r) return E_OUTOFMEMORY;
        r->gamma = gamma; r->contrast = contrast; r->gray_contrast = gray_contrast; r->cleartype = cleartype;
        r->geometry = geometry; r->mode = mode; r->grid_fit = grid_fit;
        *p = r;
        return S_OK;
    }
    HRESULT WINAPI RegisterFontFileLoader(IDWriteFontFileLoader *l) override { return l == (IDWriteFontFileLoader *)&gdi_mem_loader ? DWRITE_E_ALREADYREGISTERED : reg(file_loaders, l); }
    HRESULT WINAPI UnregisterFontFileLoader(IDWriteFontFileLoader *l) override { return unreg(file_loaders, l); }
    HRESULT WINAPI CreateTextFormat(const WCHAR *family, IDWriteFontCollection *c, int weight, int style, int stretch, FLOAT size, const WCHAR *locale, void **f) override
    {
        tt::ComPtr<IDWriteFontCollection> sys;
        if (!c) {
            IDWriteFontCollection *sc = NULL;
            if (!FAILED(GetSystemFontCollection(&sc, FALSE)) && sc) { sys = tt::ComPtr<IDWriteFontCollection>(sc); c = sc; }
        }
        return dwrite_create_text_format(family, c, weight, style, stretch, size, locale, f);
    }
    HRESULT WINAPI CreateTypography(void **t) override { return dwrite_create_typography(t); }
    HRESULT WINAPI GetGdiInterop(IDWriteGdiInterop **g) override
    {
        if (!g || !tt_mem_writable(g, sizeof *g)) return E_INVALIDARG;
        *g = NULL;
        get_system_coll();
        GdiInterop *res = nullptr;
        {
            tt::SysvScopedLock lg(lock);
            if (gdi_interop_cached && gdi_interop_cached->try_addref()) {
                res = gdi_interop_cached;
            } else {
                auto *gi = new (std::nothrow) GdiInterop();
                if (!gi) return E_OUTOFMEMORY;
                gi->owner_factory = this;
                AddRef();
                gdi_interop_cached = gi;
                res = gi;
            }
        }
        if (!tt_poke(g, static_cast<IDWriteGdiInterop *>(res))) { res->Release(); return E_INVALIDARG; }
        return S_OK;
    }
    HRESULT WINAPI CreateTextLayout(const WCHAR *s, UINT32 len, void *format, FLOAT w, FLOAT h, void **l) override
    { return dwrite_create_text_layout(s, len, format, w, h, 0, 1.0f, NULL, l); }
    HRESULT WINAPI CreateGdiCompatibleTextLayout(const WCHAR *s, UINT32 len, void *format, FLOAT w, FLOAT h, FLOAT ppd, const DWRITE_MATRIX_ *t, BOOL natural, void **l) override
    { return dwrite_create_text_layout(s, len, format, w, h, natural ? 2 : 1, ppd, t, l); }
    HRESULT WINAPI CreateEllipsisTrimmingSign(void *format, void **s) override { return dwrite_create_ellipsis_sign(format, s); }
    HRESULT WINAPI CreateTextAnalyzer(void **a) override { return dwrite_create_text_analyzer(a); }
    HRESULT WINAPI CreateNumberSubstitution(int method, const WCHAR *locale, BOOL ignore, void **s) override { return dwrite_create_number_substitution(method, locale, ignore, s); }
    HRESULT WINAPI TT_NOSP CreateGlyphRunAnalysis(const DWRITE_GLYPH_RUN_ *run, FLOAT ppd, const DWRITE_MATRIX_ *t, int mode, int measuring, FLOAT x, FLOAT y, IDWriteGlyphRunAnalysis **a) override
    {
        if (!dwrite_writable_small(a, sizeof *a)) return E_INVALIDARG;
        return build_analysis(run, ppd, t, mode, measuring, 0 /* DEFAULT */, false, x, y, a);
    }

    /* ---- IDWriteFactory1 and 2 */
    HRESULT WINAPI GetEudcFontCollection(IDWriteFontCollection **c, BOOL check) override
    {
        (void)check;
        if (!c || !tt_mem_writable(c, sizeof *c)) return E_INVALIDARG;
        *c = NULL;
        CollectionData &eudc_data = ColdSingleton<CollectionData>::get();
        Collection *res = nullptr;
        {
            tt::SysvScopedLock g(lock);
            if (eudc_coll_cached && eudc_coll_cached->try_addref()) {
                res = eudc_coll_cached;
            } else {
                auto *ec = new (std::nothrow) Collection();
                if (!ec) return E_OUTOFMEMORY;
                ec->data = &eudc_data;
                ec->owner_factory = this;
                AddRef();
                eudc_coll_cached = ec;
                res = ec;
            }
        }
        if (!tt_poke(c, static_cast<IDWriteFontCollection *>(res))) { res->Release(); return E_INVALIDARG; }
        return S_OK;
    }
    HRESULT WINAPI GetSystemFontFallback(IDWriteFontFallback **f) override { return dwrite_system_fallback(f); }
    HRESULT WINAPI CreateFontFallbackBuilder(IDWriteFontFallbackBuilder **b) override { return dwrite_create_fallback_builder(b, this); }
    HRESULT WINAPI TranslateColorGlyphRun(FLOAT x, FLOAT y, const DWRITE_GLYPH_RUN_ *run, const DWRITE_GLYPH_RUN_DESCRIPTION_ *desc, int measuring,
        const DWRITE_MATRIX_ *t, UINT32 palette, IDWriteColorGlyphRunEnumerator **layers) override
    {
        (void)desc;   /* Windows' color runs have no description */
        return dwrite_translate_color_run(x, y, run, measuring, t, palette, layers);
    }
    HRESULT WINAPI TT_NOSP CreateGlyphRunAnalysis(const DWRITE_GLYPH_RUN_ *run, const DWRITE_MATRIX_ *t, int mode, int measuring, int grid_fit, int antialias, FLOAT x, FLOAT y, IDWriteGlyphRunAnalysis **a) override
    {
        if (!dwrite_writable_small(a, sizeof *a)) return E_INVALIDARG;
        if (!tt_poke(a, (IDWriteGlyphRunAnalysis *)NULL)) return E_INVALIDARG;
        if (grid_fit < 0 || grid_fit > 2 || antialias < 0 || antialias > 1) return E_INVALIDARG;
        return build_analysis(run, 1.0f, t, mode, measuring, grid_fit, antialias == 1 /* GRAYSCALE */, x, y, a);
    }

    /* ---- IDWriteFactory3 */
    HRESULT WINAPI TT_NOSP CreateGlyphRunAnalysis(const DWRITE_GLYPH_RUN_ *run, const DWRITE_MATRIX_ *t, DWRITE_RENDERING_MODE1_ mode, int measuring, int grid_fit, int antialias, FLOAT x, FLOAT y, IDWriteGlyphRunAnalysis **a) override
    {
        if (!dwrite_writable_small(a, sizeof *a)) return E_INVALIDARG;
        if (!tt_poke(a, (IDWriteGlyphRunAnalysis *)NULL)) return E_INVALIDARG;
        int m = (int)mode;
        if (grid_fit < 0 || grid_fit > 2 || antialias < 0 || antialias > 1 || m < 1 || m > 7 || m == 6) return E_INVALIDARG;
        if (m == 7) m = 5;   /* NATURAL_SYMMETRIC_DOWNSAMPLED rasterizes symmetrically */
        return build_analysis(run, 1.0f, t, m, measuring, grid_fit, antialias == 1 /* GRAYSCALE */, x, y, a);
    }
    HRESULT WINAPI CreateCustomRenderingParams(FLOAT gamma, FLOAT contrast, FLOAT gray_contrast, FLOAT cleartype, int geometry,
        DWRITE_RENDERING_MODE1_ mode, int grid_fit, IDWriteRenderingParams3 **p) override
    {
        return custom_params(gamma, contrast, gray_contrast, cleartype, geometry, (int)mode, grid_fit, 7, p);
    }
    static void detach_sys_fontset(void *ctx, IDWriteFontSet2 *fs)
    {
        auto *self = static_cast<Factory *>(ctx);
        tt::SysvScopedLock g(self->lock);
        if (self->sys_fontset_cached == fs) self->sys_fontset_cached = nullptr;
    }
    HRESULT WINAPI __attribute__((noinline)) get_cached_system_fontset(IDWriteFontSet2 **out)
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_INVALIDARG;
        *out = NULL;
        dwrite_prime_system_font_set();
        IDWriteFontSet2 *res = NULL;
        {
            tt::SysvScopedLock g(lock);
            if (sys_fontset_cached && dwrite_font_set_try_addref(sys_fontset_cached)) {
                res = sys_fontset_cached;
            } else {
                HRESULT hr = dwrite_create_system_font_set_instance(&res, this, detach_sys_fontset, this);
                if (FAILED(hr)) return hr;
                sys_fontset_cached = res;
            }
        }
        if (!tt_poke(out, res)) { res->Release(); return E_INVALIDARG; }
        return S_OK;
    }
    HRESULT WINAPI CreateFontFaceReference(IDWriteFontFile *file, UINT32 index, int sims, IDWriteFontFaceReference **ref) override
    {
        if (!ref) return E_INVALIDARG;
        *ref = NULL;
        if (!file || (sims & ~3) != 0) return E_INVALIDARG;
        return dwrite_create_font_face_ref(file, dwrite_font_file_unix_path(file), index, sims, ref, this);
    }
    HRESULT WINAPI CreateFontFaceReference(const WCHAR *path, const FILETIME *writetime, UINT32 index, int sims, IDWriteFontFaceReference **ref) override
    {
        if (!ref) return E_INVALIDARG;
        *ref = NULL;
        if (!path || (sims & ~3) != 0) return E_INVALIDARG;
        IDWriteFontFile *file = NULL;
        HRESULT hr = CreateFontFileReference(path, writetime, &file);
        if (FAILED(hr) || !file) return hr ? hr : DWRITE_E_FILENOTFOUND;
        hr = CreateFontFaceReference(file, index, sims, ref);
        file->Release();
        return hr;
    }
    HRESULT WINAPI TT_NOSP GetSystemFontSet(IDWriteFontSet **fontset) override
    {
        if (!dwrite_writable_small(fontset, sizeof *fontset)) return E_INVALIDARG;
        *fontset = NULL;
        IDWriteFontSet2 *fs2 = NULL;
        HRESULT hr = get_cached_system_fontset(&fs2);
        if (FAILED(hr)) return hr;
        if (!tt_poke(fontset, static_cast<IDWriteFontSet *>(fs2))) { fs2->Release(); return E_INVALIDARG; }
        return S_OK;
    }
    HRESULT WINAPI CreateFontSetBuilder(IDWriteFontSetBuilder **builder) override { return dwrite_create_font_set_builder(builder, this); }
    HRESULT WINAPI CreateFontCollectionFromFontSet(IDWriteFontSet *fontset, IDWriteFontCollection1 **collection) override
    {
        return dwrite_create_collection_from_font_set(fontset, collection);
    }
    HRESULT WINAPI TT_NOSP GetSystemFontCollection(BOOL include_downloadable, IDWriteFontCollection1 **collection, BOOL check_for_updates) override
    {
        (void)include_downloadable;
        if (!dwrite_writable_small(collection, sizeof *collection)) return E_INVALIDARG;
        *collection = NULL;
        IDWriteFontCollection *base = NULL;
        HRESULT hr = GetSystemFontCollection(&base, check_for_updates);
        if (FAILED(hr)) return hr;
        if (!tt_poke(collection, static_cast<IDWriteFontCollection1 *>(base))) { base->Release(); return E_INVALIDARG; }
        return S_OK;
    }
    HRESULT WINAPI GetFontDownloadQueue(IDWriteFontDownloadQueue **queue) override
    {
        if (!queue || !tt_mem_writable(queue, sizeof *queue)) return E_INVALIDARG;
        *queue = NULL;
        IDWriteFontDownloadQueue *ret = NULL;
        {
            tt::SysvScopedLock g(lock);
            if (!download_queue) {
                IDWriteFontDownloadQueue *q = NULL;
                HRESULT hr = dwrite_create_download_queue(&q);
                if (FAILED(hr)) return hr;
                download_queue = q;
            }
            ret = download_queue;
        }
        if (ret) ret->AddRef();
        if (!tt_poke(queue, ret)) { if (ret) ret->Release(); return E_INVALIDARG; }
        return S_OK;
    }

    /* ---- IDWriteFactory4 */
    HRESULT WINAPI TranslateColorGlyphRun(POINT2F origin, const DWRITE_GLYPH_RUN_ *run, const DWRITE_GLYPH_RUN_DESCRIPTION_ *desc,
        DWRITE_GLYPH_IMAGE_FORMATS_ desired_formats, int measuring, const DWRITE_MATRIX_ *t, UINT32 palette, IDWriteColorGlyphRunEnumerator1 **layers) override
    {
        (void)desc;
        return dwrite_translate_color_run1(origin.x, origin.y, run, desired_formats, DWRITE_PAINT_FEATURE_LEVEL_NONE_, measuring, t, palette, layers);
    }
    static HRESULT WINAPI __attribute__((noinline)) compute_origins(const DWRITE_GLYPH_RUN_ *app_run, int measuring, POINT2F origin, const DWRITE_MATRIX_ *t, POINT2F *origins)
    {
        DWRITE_GLYPH_RUN_ own{};
        if (!app_run || !tt_probe_peek_copy(&own, app_run, sizeof own)) return E_INVALIDARG;
        DWRITE_MATRIX_ t_snap{};
        if (t && !tt_probe_peek_copy(&t_snap, t, sizeof t_snap)) return E_INVALIDARG;
        const DWRITE_GLYPH_RUN_ *run = &own;
        if (!origins || (run->glyphCount && !run->glyphIndices) || measuring < 0 || measuring > 2) return E_INVALIDARG;
        if (!run->glyphCount) return S_OK;
        if (!run->fontFace && !run->glyphAdvances) return E_INVALIDARG;
        const UINT32 n = run->glyphCount;
        size_t gcb = 0, acb = 0, ocb = 0, outcb = 0;
        if (!tt::checked_mul((size_t)n, sizeof(UINT16), &gcb) || !tt_mem_readable(run->glyphIndices, gcb) ||
            !tt::checked_mul((size_t)n, sizeof(POINT2F), &outcb) || !tt_mem_writable(origins, outcb))
            return E_INVALIDARG;
        if (run->glyphAdvances && (!tt::checked_mul((size_t)n, sizeof(FLOAT), &acb) || !tt_mem_readable(run->glyphAdvances, acb)))
            return E_INVALIDARG;
        if (run->glyphOffsets && (!tt::checked_mul((size_t)n, sizeof(DWRITE_GLYPH_OFFSET_), &ocb) || !tt_mem_readable(run->glyphOffsets, ocb)))
            return E_INVALIDARG;
        const FLOAT *adv_computed = nullptr;
        std::unique_ptr<std::vector<FLOAT>> computed_own;
        tt::UnwindUndo computed_undo((void *)nullptr, [](void *p) { delete static_cast<std::vector<FLOAT> *>(p); });
        if (!run->glyphAdvances) {
            auto *cp = new (std::nothrow) std::vector<FLOAT>();
            if (!cp) return E_OUTOFMEMORY;
            computed_own.reset(cp);
            computed_undo.held(cp);
            DWRITE_MATRIX_ *gt = nullptr;
            if (t) {
                gt = (DWRITE_MATRIX_ *)tt_heap_alloc(sizeof(DWRITE_MATRIX_), false);
                if (!gt) return E_OUTOFMEMORY;
                *gt = t_snap;
            }
            tt::UnwindUndo gt_undo(gt, [](void *p) { if (p) tt_heap_free(p); });
            HRESULT hr = dwrite_run_advances(run, measuring, 1.0f, gt, *cp);
            gt_undo.end();
            if (gt) tt_heap_free(gt);
            if (FAILED(hr)) return hr;
            adv_computed = cp->data();
        }
        bool rtl = (run->bidiLevel & 1) != 0;
        bool side = run->isSideways != 0;
        void *fn_metrics = nullptr, *fn_gmetrics = nullptr;
        if ((rtl || side) && run->fontFace &&
            (!tt_peek_com_slot(run->fontFace, 8, &fn_metrics) || !tt_peek_com_slot(run->fontFace, 10, &fn_gmetrics, false)))
            return E_INVALIDARG;
        DWRITE_FONT_METRICS_ fm = {};
        if ((rtl || side) && run->fontFace) {
            auto *gfm = (DWRITE_FONT_METRICS_ *)tt_heap_alloc(sizeof(DWRITE_FONT_METRICS_), true);
            if (!gfm) return E_OUTOFMEMORY;
            tt::UnwindUndo gfm_undo(gfm, tt_heap_free);
            { tt::CallOut app; ((void (WINAPI *)(IDWriteFontFace *, DWRITE_FONT_METRICS_ *))fn_metrics)(run->fontFace, gfm); }
            fm = *gfm;
            gfm_undo.end();
            tt_heap_free(gfm);
        }
        POINT2F base = origin;
        if (rtl && !side && run->fontFace && fm.designUnitsPerEm) {
            struct G0Buf { UINT16 g0; DWRITE_GLYPH_METRICS_ gm0; };
            auto *gb = (G0Buf *)tt_heap_alloc(sizeof(G0Buf), true);
            if (!gb) return E_OUTOFMEMORY;
            tt::UnwindUndo gb_undo(gb, tt_heap_free);
            if (!tt_probe_peek_copy(&gb->g0, run->glyphIndices, sizeof(UINT16))) {
                gb_undo.end();
                tt_heap_free(gb);
                return E_INVALIDARG;
            }
            HRESULT mhr;
            { tt::CallOut app; mhr = ((HRESULT (WINAPI *)(IDWriteFontFace *, const UINT16 *, UINT32, DWRITE_GLYPH_METRICS_ *, BOOL))fn_gmetrics)(run->fontFace, &gb->g0, 1, &gb->gm0, FALSE); }
            if (!FAILED(mhr)) base.x -= run->fontEmSize * (FLOAT)gb->gm0.advanceWidth / fm.designUnitsPerEm;
            gb_undo.end();
            tt_heap_free(gb);
        }
        constexpr UINT32 CHUNK = 256;
        struct SideBuf { UINT16 idx[CHUNK]; DWRITE_GLYPH_METRICS_ gm[CHUNK]; };
        SideBuf *sb = nullptr;
        if (side && run->fontFace) {
            sb = (SideBuf *)tt_heap_alloc(sizeof(SideBuf), true);
            if (!sb) return E_OUTOFMEMORY;
        }
        tt::UnwindUndo sb_undo(sb, [](void *p) { if (p) tt_heap_free(p); });
        FLOAT adv_chunk[CHUNK];
        DWRITE_GLYPH_OFFSET_ off_chunk[CHUNK];
        POINT2F out_chunk[CHUNK];
        for (UINT32 off = 0; off < n; ) {
            UINT32 k = std::min(CHUNK, n - off);
            const FLOAT *adv_cur = adv_computed ? (adv_computed + off) : adv_chunk;
            if (!adv_computed && !tt_probe_peek_copy(adv_chunk, run->glyphAdvances + off, (size_t)k * sizeof(FLOAT))) {
                sb_undo.end();
                if (sb) tt_heap_free(sb);
                return E_INVALIDARG;
            }
            if (run->glyphOffsets && !tt_probe_peek_copy(off_chunk, run->glyphOffsets + off, (size_t)k * sizeof(DWRITE_GLYPH_OFFSET_))) {
                sb_undo.end();
                if (sb) tt_heap_free(sb);
                return E_INVALIDARG;
            }
            bool have_gm = false;
            if (sb) {
                if (!tt_probe_peek_copy(sb->idx, run->glyphIndices + off, (size_t)k * sizeof(UINT16))) {
                    sb_undo.end();
                    tt_heap_free(sb);
                    return E_INVALIDARG;
                }
                HRESULT mhr;
                { tt::CallOut app; mhr = ((HRESULT (WINAPI *)(IDWriteFontFace *, const UINT16 *, UINT32, DWRITE_GLYPH_METRICS_ *, BOOL))fn_gmetrics)(run->fontFace, sb->idx, k, sb->gm, TRUE); }
                have_gm = !FAILED(mhr);
            }
            if (off == 0 && rtl && side && have_gm && fm.designUnitsPerEm)
                base.x -= run->fontEmSize * (FLOAT)sb->gm[0].advanceHeight / fm.designUnitsPerEm;
            for (UINT32 j = 0; j < k; j++) {
                out_chunk[j] = base;
                if (side && have_gm && fm.designUnitsPerEm && run->fontEmSize > 0.0f) {
                    out_chunk[j].x += run->fontEmSize * (FLOAT)sb->gm[j].verticalOriginY / fm.designUnitsPerEm;
                    out_chunk[j].y += run->fontEmSize * (FLOAT)sb->gm[j].advanceWidth / (2.0f * fm.designUnitsPerEm);
                }
                FLOAT ao = run->glyphOffsets ? off_chunk[j].advanceOffset : 0.0f;
                FLOAT yo = run->glyphOffsets ? off_chunk[j].ascenderOffset : 0.0f;
                out_chunk[j].x += rtl ? -ao : ao;
                out_chunk[j].y -= yo;
                base.x += rtl ? -adv_cur[j] : adv_cur[j];
            }
            if (!tt_probe_poke_copy(origins + off, out_chunk, (size_t)k * sizeof(POINT2F))) {
                sb_undo.end();
                if (sb) tt_heap_free(sb);
                return E_INVALIDARG;
            }
            off += k;
        }
        sb_undo.end();
        if (sb) tt_heap_free(sb);
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP ComputeGlyphOrigins(const DWRITE_GLYPH_RUN_ *run, POINT2F origin, POINT2F *origins) override
    {
        return compute_origins(run, 0, origin, nullptr, origins);
    }
    HRESULT WINAPI TT_NOSP ComputeGlyphOrigins(const DWRITE_GLYPH_RUN_ *run, int measuring, POINT2F origin, const DWRITE_MATRIX_ *t, POINT2F *origins) override
    {
        return compute_origins(run, measuring, origin, t, origins);
    }

    /* ---- IDWriteFactory5 */
    HRESULT WINAPI CreateFontSetBuilder(IDWriteFontSetBuilder1 **builder) override { return dwrite_create_font_set_builder1(builder, this); }
    HRESULT WINAPI CreateInMemoryFontFileLoader(IDWriteInMemoryFontFileLoader **loader) override { return dwrite_create_in_memory_loader(loader); }
    HRESULT WINAPI CreateHttpFontFileLoader(const WCHAR *referrer_url, const WCHAR *extra_headers, IDWriteRemoteFontFileLoader **loader) override
    {
        return dwrite_create_http_loader(referrer_url, extra_headers, loader);
    }
    DWRITE_CONTAINER_TYPE_ WINAPI AnalyzeContainerType(const void *data, UINT32 data_size) override
    {
        uint8_t b[4];
        if (!data || data_size < 4 || !tt_probe_peek_copy(b, data, 4)) return DWRITE_CONTAINER_TYPE_UNKNOWN_;
        if (b[0] == 'w' && b[1] == 'O' && b[2] == 'F' && b[3] == 'F') return DWRITE_CONTAINER_TYPE_WOFF_;
        if (b[0] == 'w' && b[1] == 'O' && b[2] == 'F' && b[3] == '2') return DWRITE_CONTAINER_TYPE_WOFF2_;
        return DWRITE_CONTAINER_TYPE_UNKNOWN_;
    }
    HRESULT WINAPI UnpackFontFile(DWRITE_CONTAINER_TYPE_ container_type, const void *data, UINT32 data_size, IDWriteFontFileStream **stream) override
    {
        return dwrite_unpack_font_file(container_type, data, data_size, stream);
    }

    /* ---- IDWriteFactory6 */
    HRESULT WINAPI CreateFontFaceReference(IDWriteFontFile *file, UINT32 face_index, int simulations,
        const DWRITE_FONT_AXIS_VALUE_ *axis_values, UINT32 num_axis, IDWriteFontFaceReference1 **face_ref) override
    {
        if (!face_ref || !tt_poke(face_ref, (IDWriteFontFaceReference1 *)NULL)) return E_INVALIDARG;
        if (!file || (simulations & ~3) != 0 || (num_axis && !axis_values)) return E_INVALIDARG;
        return dwrite_create_font_face_ref1(file, dwrite_font_file_unix_path(file), face_index, simulations, axis_values, num_axis, face_ref, this);
    }
    HRESULT WINAPI CreateFontResource(IDWriteFontFile *file, UINT32 face_index, IDWriteFontResource **resource) override
    {
        if (!resource || !tt_poke(resource, (IDWriteFontResource *)NULL)) return E_INVALIDARG;
        if (!file) return E_INVALIDARG;
        return dwrite_create_font_resource(file, dwrite_font_file_unix_path(file), face_index, resource);
    }
    HRESULT WINAPI TT_NOSP GetSystemFontSet(BOOL include_downloadable, IDWriteFontSet1 **fontset) override
    {
        (void)include_downloadable;
        if (!dwrite_writable_small(fontset, sizeof *fontset)) return E_INVALIDARG;
        *fontset = NULL;
        IDWriteFontSet2 *fs2 = NULL;
        HRESULT hr = get_cached_system_fontset(&fs2);
        if (FAILED(hr)) return hr;
        if (!tt_poke(fontset, static_cast<IDWriteFontSet1 *>(fs2))) { fs2->Release(); return E_INVALIDARG; }
        return S_OK;
    }
    HRESULT WINAPI __attribute__((noinline)) GetSystemFontCollection(BOOL include_downloadable, DWRITE_FONT_FAMILY_MODEL_ family_model, IDWriteFontCollection2 **collection) override
    {
        (void)include_downloadable;
        if (!collection || !tt_mem_writable(collection, sizeof *collection)) return E_INVALIDARG;
        *collection = NULL;
        if (family_model == DWRITE_FONT_FAMILY_MODEL_WEIGHT_STRETCH_STYLE_) {
            IDWriteFontCollection *base = NULL;
            HRESULT hr = GetSystemFontCollection(&base, FALSE);
            if (FAILED(hr)) return hr;
            if (!tt_poke(collection, static_cast<IDWriteFontCollection2 *>(static_cast<Collection *>(base)))) { base->Release(); return E_INVALIDARG; }
            return S_OK;
        }
        if (family_model != DWRITE_FONT_FAMILY_MODEL_TYPOGRAPHIC_) return E_INVALIDARG;
        CollectionData *sd = system_collection();
        if (!sd) return E_OUTOFMEMORY;
        Collection *res = nullptr;
        {
            tt::SysvScopedLock g(lock);
            if (sys_coll_typo_cached && sys_coll_typo_cached->try_addref()) {
                res = sys_coll_typo_cached;
            } else {
                auto *sc = new (std::nothrow) Collection();
                if (!sc) return E_OUTOFMEMORY;
                sc->data = sd;
                sc->family_model = family_model;
                sc->owner_factory = this;
                AddRef();
                sys_coll_typo_cached = sc;
                res = sc;
            }
        }
        if (!tt_poke(collection, static_cast<IDWriteFontCollection2 *>(res))) { res->Release(); return E_INVALIDARG; }
        return S_OK;
    }
    HRESULT WINAPI CreateFontCollectionFromFontSet(IDWriteFontSet *fontset, DWRITE_FONT_FAMILY_MODEL_ family_model, IDWriteFontCollection2 **collection) override
    {
        if (!collection) return E_INVALIDARG;
        if (!tt_poke(collection, (IDWriteFontCollection2 *)nullptr)) return E_POINTER;
        if (!fontset || (family_model != DWRITE_FONT_FAMILY_MODEL_TYPOGRAPHIC_ && family_model != DWRITE_FONT_FAMILY_MODEL_WEIGHT_STRETCH_STYLE_))
            return E_INVALIDARG;
        IDWriteFontCollection1 *c1 = NULL;
        HRESULT hr = dwrite_create_collection_from_font_set(fontset, &c1, family_model);
        if (FAILED(hr) || !c1) return hr ? hr : E_FAIL;
        IDWriteFontCollection2 *c2 = static_cast<Collection *>(c1);
        if (!tt_poke(collection, c2)) { c2->Release(); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI CreateFontSetBuilder(IDWriteFontSetBuilder2 **builder) override { return dwrite_create_font_set_builder2(builder, this); }
    HRESULT WINAPI CreateTextFormat(const WCHAR *family_name, IDWriteFontCollection *collection, const DWRITE_FONT_AXIS_VALUE_ *axis_values, UINT32 num_axis,
        FLOAT font_size, const WCHAR *locale_name, IDWriteTextFormat3 **format) override
    {
        tt::ComPtr<IDWriteFontCollection2> sys;
        if (!collection) {
            IDWriteFontCollection2 *sc = NULL;
            if (!FAILED(GetSystemFontCollection(FALSE, DWRITE_FONT_FAMILY_MODEL_TYPOGRAPHIC_, &sc)) && sc) {
                sys = tt::ComPtr<IDWriteFontCollection2>(sc);
                collection = sc;
            }
        }
        return dwrite_create_text_format3(family_name, collection, axis_values, num_axis, font_size, locale_name, format);
    }

    /* ---- IDWriteFactory7 */
    HRESULT WINAPI TT_NOSP GetSystemFontSet(BOOL include_downloadable, IDWriteFontSet2 **fontset) override
    {
        (void)include_downloadable;
        return get_cached_system_fontset(fontset);
    }
    HRESULT WINAPI TT_NOSP GetSystemFontCollection(BOOL include_downloadable, DWRITE_FONT_FAMILY_MODEL_ family_model, IDWriteFontCollection3 **collection) override
    {
        if (!dwrite_writable_small(collection, sizeof *collection)) return E_INVALIDARG;
        *collection = NULL;
        IDWriteFontCollection2 *c2 = NULL;
        HRESULT hr = GetSystemFontCollection(include_downloadable, family_model, &c2);
        if (FAILED(hr) || !c2) return hr ? hr : E_FAIL;
        if (!tt_poke(collection, static_cast<IDWriteFontCollection3 *>(static_cast<Collection *>(c2)))) { c2->Release(); return E_INVALIDARG; }
        return S_OK;
    }

    /* ---- IDWriteFactory8 */
    HRESULT WINAPI TranslateColorGlyphRun(POINT2F origin, const DWRITE_GLYPH_RUN_ *glyph_run, const DWRITE_GLYPH_RUN_DESCRIPTION_ *glyph_run_desc,
        DWRITE_GLYPH_IMAGE_FORMATS_ image_formats, DWRITE_PAINT_FEATURE_LEVEL_ feature_level, int measuring_mode,
        const DWRITE_MATRIX_ *world_and_dpi_transform, UINT32 palette_index, IDWriteColorGlyphRunEnumerator1 **enumerator) override
    {
        (void)glyph_run_desc;
        if (!enumerator) return E_INVALIDARG;
        *enumerator = NULL;
        if (feature_level < DWRITE_PAINT_FEATURE_LEVEL_NONE_ || feature_level > DWRITE_PAINT_FEATURE_LEVEL_COLR_V1_) return E_INVALIDARG;
        return dwrite_translate_color_run1(origin.x, origin.y, glyph_run, image_formats, feature_level, measuring_mode, world_and_dpi_transform, palette_index, enumerator);
    }
};
HRESULT WINAPI GdiInterop::CreateFontFromLOGFONT(const LOGFONTW_ *lf, IDWriteFontCollection *coll, IDWriteFont **font)
{
    if (!font || !tt_mem_writable(font, sizeof *font)) return E_INVALIDARG;
    *font = NULL;
    if (!lf || !tt_mem_readable(lf, sizeof *lf)) return E_INVALIDARG;
    WCHAR face[33];
    copy_lf_face(lf, face);
    int weight = lf->lfWeight ? (int)lf->lfWeight : 400;
    int style = lf->lfItalic ? 2 : 0;
    tt::ComPtr<IDWriteFontCollection> owned_sys;
    IDWriteFontCollection *c = coll;
    if (!c) {
        if (owner_factory) {
            IDWriteFontCollection *sc = NULL;
            if (!FAILED(owner_factory->GetSystemFontCollection(&sc, FALSE)) && sc) {
                owned_sys = tt::ComPtr<IDWriteFontCollection>(sc);
                c = sc;
            }
        }
        if (!c) c = (IDWriteFontCollection *)get_system_coll();
        if (!c) return E_OUTOFMEMORY;
    } else if (!tt_probe_com_slots(c, { 4, 5 })) {
        return E_INVALIDARG;
    }
    UINT32 idx = 0; BOOL exists = FALSE;
    HRESULT hr;
    {
        WCHAR *gface = (WCHAR *)tt_heap_alloc(sizeof(face), false);
        if (!gface) return E_OUTOFMEMORY;
        memcpy(gface, face, sizeof(face));
        tt::UnwindUndo gf_undo(gface, tt_heap_free);
        { tt::CallOut app; hr = c->FindFamilyName(gface, &idx, &exists); }
        gf_undo.end();
        tt_heap_free(gface);
    }
    if (FAILED(hr)) return hr;
    if (!exists) return DWRITE_E_NOFONT;
    IDWriteFontFamily *f = NULL;
    { tt::CallOut app; hr = c->GetFontFamily(idx, &f); }
    if (FAILED(hr) || !f) return hr ? hr : DWRITE_E_NOFONT;
    if (!tt_probe_com_slots(f, { 7 })) { dwrite_release_safe(f); return E_INVALIDARG; }
    {
        tt::UnwindUndo f_undo(f, [](void *p) { dwrite_release_safe((IDWriteFontFamily *)p); });
        { tt::CallOut app; hr = f->GetFirstMatchingFont(weight, 5, style, font); }
        f_undo.end();
    }
    dwrite_release_safe(f);
    return hr;
}
void factory_detach_sys_coll(Factory *f, Collection *c)
{
    tt::SysvScopedLock g(f->lock);
    if (f->sys_coll_cached == c) f->sys_coll_cached = nullptr;
    if (f->sys_coll_typo_cached == c) f->sys_coll_typo_cached = nullptr;
    if (f->eudc_coll_cached == c) f->eudc_coll_cached = nullptr;
}
void factory_detach_gdi_interop(Factory *f, GdiInterop *gi)
{
    tt::SysvScopedLock g(f->lock);
    if (f->gdi_interop_cached == gi) f->gdi_interop_cached = nullptr;
}
void factory_release(Factory *f) { f->Release(); }
} // namespace

/* ---- shared DirectWrite 3 helpers for src/dwrite_fontset.cpp ---- */
IDWriteLocalizedStrings *dwrite_make_localized_strings(std::vector<std::pair<std::u16string, std::u16string>> items)
{
    auto *l = new (std::nothrow) LocalizedStrings();
    if (!l) return nullptr;
    l->items = std::move(items);
    return l;
}
HRESULT dwrite_create_face_from_file(IDWriteFontFile *file, const std::string &unix_path, UINT32 index, int sims, IDWriteFontFace3 **out, std::shared_ptr<FaceData> d)
{
    if (!out) return E_INVALIDARG;
    *out = NULL;
    FontFace *ff = NULL;
    HRESULT hr = make_face(file, unix_path, index, sims, &ff, std::move(d));
    *out = ff;
    return hr;
}
HRESULT dwrite_create_face_from_file_axes(IDWriteFontFile *file, const std::string &unix_path, UINT32 index, int sims,
    const DWRITE_FONT_AXIS_VALUE_ *axes, UINT32 num_axes, IDWriteFontFace5 **out, std::shared_ptr<FaceData> d)
{
    if (!out) return E_INVALIDARG;
    *out = NULL;
    size_t cb = 0;
    if (num_axes && (!axes || !tt::checked_mul((size_t)num_axes, sizeof(DWRITE_FONT_AXIS_VALUE_), &cb) || !tt_mem_readable(axes, cb)))
        return E_INVALIDARG;
    FontFace *ff = NULL;
    HRESULT hr = make_face(file, unix_path, index, sims, &ff, std::move(d), axes, num_axes);
    *out = ff;
    return hr;
}
IDWriteFontFile *dwrite_local_file(const std::string &unix_path)
{
    return unix_path.empty() ? NULL : local_file(unix_path);
}
IDWriteFontFile *dwrite_clone_font_file(IDWriteFontFile *src, const std::string &unix_path)
{
    if (!src) return unix_path.empty() ? NULL : local_file(unix_path);
    auto *nf = new (std::nothrow) FontFile();
    if (!nf) return NULL;
    if (auto ff = as_font_file(src)) {
        if (!nf->key.copy_from(ff->key.data(), ff->key.size())) { nf->Release(); return NULL; }
        nf->loader = ff->loader;
        nf->unix_path = ff->unix_path;
        nf->mem_pin = ff->mem_pin;
        nf->publish();
        return nf;
    }
    if (tt_probe_com_iface(src, 6, true)) {
        tt::UnwindUndo nf_undo(nf, [](void *p) { ((FontFile *)p)->Release(); });
        const void *k = NULL; UINT32 ks = 0;
        HRESULT hr;
        { tt::CallOut app; hr = src->GetReferenceKey(&k, &ks); }
        if (!FAILED(hr) && k && ks && tt_mem_readable(k, ks)) {
            bool bad_mem = false;
            if (!nf->key.peek_from(k, ks, &bad_mem) && !bad_mem) {
                nf_undo.end();
                nf->Release();
                return NULL;
            }
        }
        IDWriteFontFileLoader *ldr = NULL;
        { tt::CallOut app; hr = src->GetLoader(&ldr); }
        if (!FAILED(hr) && ldr) nf->loader = CallOutPtr<IDWriteFontFileLoader>(ldr);
        nf_undo.end();
    }
    nf->unix_path = unix_path;
    nf->publish();
    return nf;
}
std::string dwrite_font_file_unix_path(IDWriteFontFile *file)
{
    auto ff = as_font_file(file);
    return ff ? ff->unix_path : std::string();
}
bool dwrite_font_files_equal(IDWriteFontFile *a, IDWriteFontFile *b)
{
    if (a == b) return a != NULL;
    if (!a || !b) return false;
    auto fa = as_font_file(a), fb = as_font_file(b);
    if (fa && fb && !fa->unix_path.empty() && !fb->unix_path.empty()) return fa->unix_path == fb->unix_path;
    if (!tt_probe_com_slots(a, { 3, 4 }) || !tt_probe_com_slots(b, { 3, 4 })) return false;
    tt::CallRefs held;
    IDWriteFontFileLoader *la = NULL, *lb = NULL;
    HRESULT hra, hrb;
    { tt::CallOut app; hra = a->GetLoader(&la); }
    if (la) held.hold(la, [](void *p) { dwrite_release_safe((IDWriteFontFileLoader *)p); });
    if (FAILED(hra) || !la) return false;
    { tt::CallOut app; hrb = b->GetLoader(&lb); }
    if (lb) held.hold(lb, [](void *p) { dwrite_release_safe((IDWriteFontFileLoader *)p); });
    if (FAILED(hrb) || !lb) return false;
    bool same_loader = (la == lb);
    held.undo(la);
    held.undo(lb);
    if (!same_loader) return false;
    const void *ka = NULL, *kb = NULL; UINT32 sa = 0, sb = 0;
    { tt::CallOut app; hra = a->GetReferenceKey(&ka, &sa); }
    if (FAILED(hra)) return false;
    { tt::CallOut app; hrb = b->GetReferenceKey(&kb, &sb); }
    if (FAILED(hrb)) return false;
    return sa == sb && (sa == 0 || (ka && kb && tt_mem_readable(ka, sa) && tt_mem_readable(kb, sb) && memcmp(ka, kb, sa) == 0));
}
bool dwrite_face_identity(IDWriteFontFace *face, std::string *unix_path, tt::ComPtr<IDWriteFontFile> *file, UINT32 *index, int *sims)
{
    if (!face) return false;
    if (auto ff = as_font_face(face)) {
        if (unix_path) *unix_path = ff->unix_path;
        if (file) {
            if (!ff->files.empty() && ff->files[0] && dwrite_addref_safe(ff->files[0].get()))
                *file = tt::ComPtr<IDWriteFontFile>(ff->files[0].get());
            else
                *file = tt::ComPtr<IDWriteFontFile>();
        }
        if (index) *index = ff->index;
        if (sims) *sims = ff->sims;
        return true;
    }
    if (!tt_probe_com_slots(face, { 4, 5, 6 })) return false;
    UINT32 n = 0;
    HRESULT hr;
    { tt::CallOut app; hr = face->GetFiles(&n, NULL); }
    size_t gbytes = 0;
    if (FAILED(hr) || n == 0 || !tt::checked_mul((size_t)n, sizeof(IDWriteFontFile *), &gbytes)) return false;
    auto **gfiles = (IDWriteFontFile **)tt_heap_alloc(gbytes, true);
    if (!gfiles) return false;
    tt::UnwindUndo gfiles_undo(gfiles, tt_heap_free);
    UINT32 got = n;
    { tt::CallOut app; hr = face->GetFiles(&got, gfiles); }
    tt::CallRefs held;
    for (UINT32 i = 0; i < n; i++)
        if (gfiles[i]) held.hold(gfiles[i], [](void *q) { dwrite_release_safe((IDWriteFontFile *)q); });
    IDWriteFontFile *first = (!FAILED(hr) && got > 0) ? gfiles[0] : NULL;
    gfiles_undo.end();
    tt_heap_free(gfiles);
    if (!first) return false;
    if (unix_path) *unix_path = dwrite_font_file_unix_path(first);
    if (index) { tt::CallOut app; *index = face->GetIndex(); }
    if (sims) { tt::CallOut app; *sims = face->GetSimulations(); }
    if (file && tt_probe_com_slots(first, { 2 }, false)) {
        held.give(first);
        *file = tt::ComPtr<IDWriteFontFile>(first);   /* adopts first ref */
    }
    return true;
}
std::vector<DWriteFontDesc> dwrite_system_font_descs(void)
{
    return descs_from_collection_data(system_collection());
}
HRESULT dwrite_create_collection_from_descs(std::vector<DWriteFontDesc> descs, IDWriteFontSet *source_set, IDWriteFontCollection1 **out, DWRITE_FONT_FAMILY_MODEL_ model)
{
    if (!out) return E_INVALIDARG;
    if (!tt_poke(out, (IDWriteFontCollection1 *)nullptr)) return E_POINTER;
    auto *hdescs = new (std::nothrow) std::vector<DWriteFontDesc>(std::move(descs));
    if (!hdescs) return E_OUTOFMEMORY;
    tt::UnwindUndo hdescs_undo(hdescs, [](void *p) { delete static_cast<std::vector<DWriteFontDesc> *>(p); });
    auto *data = new (std::nothrow) CollectionData();
    if (!data) { hdescs_undo.end(); delete hdescs; return E_OUTOFMEMORY; }
    tt::UnwindUndo data_undo(data, [](void *p) { delete static_cast<CollectionData *>(p); });
    size_t fbytes = 0;
    if (!tt::checked_mul(hdescs->size(), sizeof(FontEntry), &fbytes) || (fbytes && !tt::try_alloc_probe(fbytes))) {
        data_undo.end(); delete data;
        hdescs_undo.end(); delete hdescs;
        return E_OUTOFMEMORY;
    }
    data->fonts.reserve(hdescs->size());
    for (DWriteFontDesc &d : *hdescs) {
        if (d.index > (UINT32)INT32_MAX) continue;
        FontEntry fe;
        fe.path = std::move(d.unix_path);
        if (d.file && dwrite_addref_safe(d.file.get())) fe.file = CallOutPtr<IDWriteFontFile>(d.file.get());
        fe.index = (int)d.index;
        fe.sims = d.sims & 3;
        fe.weight = d.weight;
        fe.stretch = d.stretch;
        fe.style = d.style;
        fe.family = d.family.empty() ? ws(u"Unknown") : std::move(d.family);
        fe.face_name = d.face_name.empty() ? ws(u"Regular") : std::move(d.face_name);
        fe.full_name = std::move(d.full_name);
        fe.postscript = std::move(d.postscript);
        data->fonts.push_back(std::move(fe));
    }
    hdescs_undo.end();
    delete hdescs;
    data->group();
    auto *c = new (std::nothrow) Collection();
    if (!c) { data_undo.end(); delete data; return E_OUTOFMEMORY; }
    data_undo.end();
    c->data = data; c->owned = true; c->family_model = model;
    if (source_set) {
        tt::UnwindUndo c_undo(c, [](void *p) { static_cast<Collection *>(p)->Release(); });
        if (dwrite_addref_safe(source_set))
            c->fontset.store(source_set, std::memory_order_release);
        c_undo.end();
    }
    IDWriteFontCollection1 *res = c;
    if (!tt_poke(out, res)) { c->Release(); return E_POINTER; }
    return S_OK;
}

/* ---- Modern DirectWrite 3 COM classes in named namespace (non-anonymous per guardrail #10) ---- */
namespace tt_dwrite {

struct InMemBuffer {
    uint8_t *owned_ptr = nullptr;
    UINT32 owned_size = 0;
    const void *ext_ptr = nullptr;
    UINT32 ext_size = 0;
    CallOutPtr<tt::IUnknown> owner;
    InMemBuffer() = default;
    InMemBuffer(const InMemBuffer &) = delete;
    InMemBuffer &operator=(const InMemBuffer &) = delete;
    ~InMemBuffer() { if (owned_ptr) tt_heap_free(owned_ptr); }
    const uint8_t *data() const { return owner ? (const uint8_t *)ext_ptr : owned_ptr; }
    UINT32 size() const { return owner ? ext_size : owned_size; }
};

struct InMemoryFontFileStream final : tt::Com<InMemoryFontFileStream, IDWriteFontFileStream> {
    std::shared_ptr<InMemBuffer> buf;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDWriteFontFileStream }); }
    HRESULT WINAPI ReadFileFragment(const void **start, UINT64 off, UINT64 size, void **ctx) override
    {
        if (start) *start = NULL;
        if (ctx) *ctx = NULL;
        if (!start || !ctx) return E_INVALIDARG;
        if (!buf || off > buf->size() || size > buf->size() - off) return E_FAIL;
        *start = buf->data() + off;
        return S_OK;
    }
    void WINAPI ReleaseFileFragment(void *) override {}
    HRESULT WINAPI GetFileSize(UINT64 *s) override { if (!s) return E_INVALIDARG; *s = buf ? buf->size() : 0; return S_OK; }
    HRESULT WINAPI GetLastWriteTime(UINT64 *t) override { if (!t) return E_INVALIDARG; *t = 0; return E_NOTIMPL; }
};

struct InMemoryFontFileLoader final : tt::Com<InMemoryFontFileLoader, IDWriteInMemoryFontFileLoader> {
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    std::vector<std::shared_ptr<InMemBuffer>> entries;
    std::atomic<UINT32> file_count{ 0 };
    ~InMemoryFontFileLoader() { pthread_mutex_destroy(&lock); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_IDWriteFontFileLoader, &IID_IDWriteInMemoryFontFileLoader });
    }
    HRESULT WINAPI TT_NOSP CreateStreamFromKey(const void *key, UINT32 size, IDWriteFontFileStream **stream) override
    {
        if (!stream || !tt_poke_zero(stream, sizeof *stream)) return E_INVALIDARG;
        uint32_t id = 0;
        if (!key || size != sizeof(uint32_t) || !tt_peek_copy(&id, key, sizeof id)) return E_INVALIDARG;
        std::shared_ptr<InMemBuffer> buf;
        {
            tt::SysvScopedLock g(lock);
            if (id >= entries.size()) return E_INVALIDARG;
            buf = entries[id];
        }
        auto *s = new (std::nothrow) InMemoryFontFileStream();
        if (!s) return E_OUTOFMEMORY;
        s->buf = std::move(buf);
        IDWriteFontFileStream *ps = s;
        if (!tt_poke_copy(stream, &ps, sizeof ps)) { s->Release(); return E_INVALIDARG; }
        return S_OK;
    }
    HRESULT WINAPI CreateInMemoryFontFileReference(IDWriteFactory_ *factory, const void *data, UINT32 data_size,
        tt::IUnknown *owner, IDWriteFontFile **fontfile) override
    {
        if (!fontfile || !tt_mem_writable(fontfile, sizeof *fontfile)) return E_INVALIDARG;
        *fontfile = NULL;
        if (!factory || !tt_probe_com_slots(factory, { 8 }) || (data_size && (!data || !tt_mem_readable(data, data_size)))) return E_INVALIDARG;
        if (owner && !tt_probe_com_slots(owner, { 1, 2 }, false)) return E_INVALIDARG;
        tt::SelfPin<InMemoryFontFileLoader> self_pin(this);
        if (owner && !dwrite_addref_safe(owner)) return E_INVALIDARG;
        tt::UnwindUndo owner_undo(owner, [](void *p) { if (p) dwrite_release_safe((tt::IUnknown *)p); });
        auto buf = tt::try_make_shared<InMemBuffer>();
        if (!buf) { owner_undo.end(); if (owner) dwrite_release_safe(owner); return E_OUTOFMEMORY; }
        if (owner) {
            owner_undo.end();
            buf->owner = CallOutPtr<tt::IUnknown>(owner);
            buf->ext_ptr = data;
            buf->ext_size = data_size;
        } else if (data_size) {
            uint8_t *raw = (uint8_t *)tt_heap_alloc(data_size, false);
            if (!raw) return E_OUTOFMEMORY;
            if (!tt_peek_copy(raw, data, data_size)) {
                tt_heap_free(raw);
                return E_INVALIDARG;
            }
            buf->owned_ptr = raw;
            buf->owned_size = data_size;
        }
        uint32_t id = 0;
        {
            tt::SysvScopedLock g(lock);
            if (!tt::try_vec_grow(entries, entries.size() + 1u)) return E_OUTOFMEMORY;
            /* Win11 26100 assigns 0-based sequential keys and retains the entry even if factory registration fails. */
            id = (uint32_t)entries.size();
            entries.push_back(std::move(buf));
            file_count.store((UINT32)entries.size(), std::memory_order_release);
        }
        auto *gid = (uint32_t *)tt_heap_alloc(sizeof(uint32_t), false);
        if (!gid) return E_OUTOFMEMORY;
        *gid = id;
        tt::UnwindUndo gid_undo(gid, tt_heap_free);
        HRESULT hr;
        { tt::CallOut app; hr = factory->CreateCustomFontFileReference(gid, sizeof(*gid), this, fontfile); }
        gid_undo.end();
        tt_heap_free(gid);
        return hr;
    }
    UINT32 WINAPI TT_NOSP GetFileCount() override
    {
        return file_count.load(std::memory_order_acquire);
    }
};

struct AsyncResult final : tt::Com<AsyncResult, IDWriteAsyncResult> {
    HANDLE event = NULL;
    HRESULT result = E_FAIL;
    ~AsyncResult() { if (event) dwrite_close_event(event); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDWriteAsyncResult }); }
    HANDLE WINAPI GetWaitHandle() override { return event; }
    HRESULT WINAPI GetResult() override { return result; }
};

struct RemoteFontFileStream final : tt::Com<RemoteFontFileStream, IDWriteRemoteFontFileStream> {
    ws url;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_IDWriteFontFileStream, &IID_IDWriteRemoteFontFileStream });
    }
    HRESULT WINAPI ReadFileFragment(const void **start, UINT64 off, UINT64 size, void **ctx) override
    {
        (void)off; (void)size;
        if (start) *start = NULL;
        if (ctx) *ctx = NULL;
        if (!start || !ctx) return E_INVALIDARG;
        return DWRITE_E_REMOTEFONT;
    }
    void WINAPI ReleaseFileFragment(void *) override {}
    HRESULT WINAPI GetFileSize(UINT64 *s) override { if (!s) return E_INVALIDARG; *s = 0; return DWRITE_E_REMOTEFONT; }
    HRESULT WINAPI GetLastWriteTime(UINT64 *t) override { if (!t) return E_INVALIDARG; *t = 0; return E_NOTIMPL; }
    HRESULT WINAPI GetLocalFileSize(UINT64 *s) override { if (!s) return E_INVALIDARG; *s = 0; return S_OK; }
    HRESULT WINAPI GetFileFragmentLocality(UINT64 off, UINT64 size, BOOL *is_local, UINT64 *partial_size) override
    {
        (void)off; (void)size;
        if (!is_local || !partial_size) return E_INVALIDARG;
        *is_local = FALSE;
        *partial_size = 0;
        return S_OK;
    }
    int WINAPI GetLocality() override { return DWRITE_LOCALITY_REMOTE_; }
    HRESULT WINAPI BeginDownload(const GUID *op_id, const DWRITE_FILE_FRAGMENT_ *fragments, UINT32 count, IDWriteAsyncResult **async_result) override
    {
        (void)op_id;
        if (!async_result) return E_INVALIDARG;
        *async_result = NULL;
        if (count && !fragments) return E_INVALIDARG;
        auto *ar = new (std::nothrow) AsyncResult();
        if (!ar) return E_OUTOFMEMORY;
        ar->event = dwrite_create_event(TRUE, TRUE);
        ar->result = count ? DWRITE_E_DOWNLOADFAILED : S_OK;
        *async_result = ar;
        return S_OK;
    }
};

struct RemoteFontFileLoader final : tt::Com<RemoteFontFileLoader, IDWriteRemoteFontFileLoader> {
    ws referrer, headers;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_IDWriteFontFileLoader, &IID_IDWriteRemoteFontFileLoader });
    }
    HRESULT WINAPI CreateStreamFromKey(const void *key, UINT32 key_size, IDWriteFontFileStream **stream) override
    {
        if (!tt::com_clear(stream)) return E_INVALIDARG;
        IDWriteRemoteFontFileStream *rs = NULL;
        HRESULT hr = CreateRemoteStreamFromKey(key, key_size, &rs);
        if (FAILED(hr)) return hr;
        return tt::com_publish_owned(stream, rs);
    }
    [[gnu::noinline]] static HRESULT create_remote_stream_slow(const void *key, UINT32 key_size, IDWriteRemoteFontFileStream **stream)
    {
        if (!tt::com_clear(stream)) return E_INVALIDARG;
        if (!key || key_size < 2 || (key_size & 1) || !tt_mem_readable(key, key_size)) return E_INVALIDARG;
        auto *rs = new (std::nothrow) RemoteFontFileStream();
        if (!rs) return E_OUTOFMEMORY;
        size_t nchars = key_size / 2u;
        if (!tt::try_str_reserve(rs->url, nchars)) { rs->Release(); return E_OUTOFMEMORY; }
        rs->url.resize(nchars);
        if (!tt_peek_copy(&rs->url[0], key, key_size)) { rs->Release(); return E_INVALIDARG; }
        while (!rs->url.empty() && rs->url.back() == 0) rs->url.pop_back();
        return tt::com_publish_owned(stream, rs);
    }
    HRESULT WINAPI TT_NOSP CreateRemoteStreamFromKey(const void *key, UINT32 key_size, IDWriteRemoteFontFileStream **stream) override
    {
        if (!stream) return E_INVALIDARG;
        return create_remote_stream_slow(key, key_size, stream);
    }
    HRESULT WINAPI GetLocalityFromKey(const void *key, UINT32 key_size, int *locality) override
    {
        if (!locality) return E_INVALIDARG;
        *locality = DWRITE_LOCALITY_REMOTE_;
        if (!key || key_size < 2 || !tt_mem_readable(key, key_size)) return E_INVALIDARG;
        return S_OK;
    }
    HRESULT WINAPI CreateFontFileReferenceFromUrl(IDWriteFactory_ *factory, const WCHAR *base_url, const WCHAR *file_url, IDWriteFontFile **fontfile) override
    {
        if (!fontfile || !tt_mem_writable(fontfile, sizeof *fontfile)) return E_INVALIDARG;
        *fontfile = NULL;
        tt::SelfPin<RemoteFontFileLoader> self_pin(this);
        WCHAR *key_buf = nullptr;
        UINT32 key_bytes = 0;
        {
            ws b, f;
            bool foom = false, boom = false;
            if (!factory || !tt_probe_com_slots(factory, { 8 }) ||
                !file_url || !tt_peek_guest_wstr(file_url, f, false, &foom) || f.empty() ||
                !tt_peek_guest_wstr(base_url, b, true, &boom))
                return (foom || boom) ? E_OUTOFMEMORY : E_INVALIDARG;
            ws full;
            if (!b.empty()) {
                if (f.find(u"://") != ws::npos) full = std::move(f);
                else {
                    bool need_slash = (b.back() != u'/' && f[0] != u'/');
                    size_t need = 0;
                    if (!tt::checked_add(b.size(), (size_t)(need_slash ? 1u : 0u), &need) ||
                        !tt::checked_add(need, f.size(), &need) ||
                        !tt::try_str_reserve(full, need))
                        return E_OUTOFMEMORY;
                    full.assign(b);
                    if (need_slash) full.push_back(u'/');
                    full.append(f);
                }
            } else {
                full = std::move(f);
            }
            size_t kchars = 0, kbytes = 0;
            if (!tt::checked_add(full.size(), (size_t)1u, &kchars) ||
                !tt::checked_mul(kchars, sizeof(WCHAR), &kbytes) || kbytes > UINT32_MAX)
                return E_OUTOFMEMORY;
            key_bytes = (UINT32)kbytes;
            key_buf = (WCHAR *)tt_heap_alloc(key_bytes, false);
            if (!key_buf) return E_OUTOFMEMORY;
            memcpy(key_buf, full.c_str(), key_bytes);
        }
        tt::UnwindUndo key_undo(key_buf, tt_heap_free);
        HRESULT hr;
        { tt::CallOut app; hr = factory->CreateCustomFontFileReference(key_buf, key_bytes, this, fontfile); }
        key_undo.end();
        tt_heap_free(key_buf);
        return hr;
    }
};

struct FontResource final : tt::Com<FontResource, IDWriteFontResource> {
    CallOutPtr<IDWriteFontFile> file;
    std::string unix_path;
    UINT32 index = 0;
    std::shared_ptr<FaceData> data;
    std::vector<DWriteAxisInfo> axes;
    bool has_variations = false;

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDWriteFontResource }); }
    HRESULT WINAPI GetFontFile(IDWriteFontFile **fontfile) override
    {
        if (!fontfile || !tt_mem_writable(fontfile, sizeof *fontfile)) return E_INVALIDARG;
        *fontfile = NULL;
        if (file) {
            tt::SelfPin<FontResource> self_pin(this);
            IDWriteFontFile *fp = file.get();
            if (!dwrite_addref_safe(fp)) return E_INVALIDARG;
            if (!tt_probe_poke_copy(fontfile, &fp, sizeof fp)) { dwrite_release_safe(fp); return E_INVALIDARG; }
            return S_OK;
        }
        IDWriteFontFile *lf = dwrite_local_file(unix_path);
        if (!lf) return DWRITE_E_FILENOTFOUND;
        *fontfile = lf;
        return S_OK;
    }
    UINT32 WINAPI GetFontFaceIndex() override { return index; }
    UINT32 WINAPI GetFontAxisCount() override { return (UINT32)axes.size(); }
    HRESULT WINAPI GetDefaultFontAxisValues(DWRITE_FONT_AXIS_VALUE_ *values, UINT32 num_values) override
    {
        if ((num_values && !values) || num_values < axes.size()) return E_INVALIDARG;
        for (size_t i = 0; i < axes.size(); i++) values[i] = { axes[i].tag, axes[i].def_val };
        return S_OK;
    }
    HRESULT WINAPI GetFontAxisRanges(DWRITE_FONT_AXIS_RANGE_ *ranges, UINT32 num_ranges) override
    {
        if ((num_ranges && !ranges) || num_ranges < axes.size()) return E_INVALIDARG;
        for (size_t i = 0; i < axes.size(); i++) ranges[i] = { axes[i].tag, axes[i].min_val, axes[i].max_val };
        return S_OK;
    }
    DWRITE_FONT_AXIS_ATTRIBUTES_ WINAPI GetFontAxisAttributes(UINT32 axis) override
    {
        return axis < axes.size() ? axes[axis].attrs : DWRITE_FONT_AXIS_ATTRIBUTES_NONE_;
    }
    HRESULT WINAPI GetAxisNames(UINT32 axis, IDWriteLocalizedStrings **names) override
    {
        if (!names || !tt_poke_zero(names, sizeof(*names))) return E_INVALIDARG;
        if (axis >= axes.size()) return E_INVALIDARG;
        std::vector<std::pair<std::u16string, std::u16string>> items;
        if (axes[axis].name_id && data) items = dwrite_sfnt_name_by_id(data.get(), axes[axis].name_id);
        if (items.empty()) {
            const char16_t *nm = u"Axis";
            switch (axes[axis].tag) {
            case DWRITE_FONT_AXIS_TAG_WEIGHT_: nm = u"Weight"; break;
            case DWRITE_FONT_AXIS_TAG_WIDTH_: nm = u"Width"; break;
            case DWRITE_FONT_AXIS_TAG_SLANT_: nm = u"Slant"; break;
            case DWRITE_FONT_AXIS_TAG_ITALIC_: nm = u"Italic"; break;
            case DWRITE_FONT_AXIS_TAG_OPTICAL_SIZE_: nm = u"Optical Size"; break;
            default: break;
            }
            items.push_back({ u"en-us", nm });
        }
        return dwrite_publish_com(names, dwrite_make_localized_strings(std::move(items)));
    }
    UINT32 WINAPI GetAxisValueNameCount(UINT32 axis) override { return axis < axes.size() ? 1u : 0u; }
    HRESULT WINAPI GetAxisValueNames(UINT32 axis, UINT32 axis_value, DWRITE_FONT_AXIS_RANGE_ *axis_range, IDWriteLocalizedStrings **names) override
    {
        if (names && !tt_poke_zero(names, sizeof(*names))) return E_INVALIDARG;
        if (!axis_range || !names || axis >= axes.size() || axis_value >= 1u) return E_INVALIDARG;
        DWRITE_FONT_AXIS_RANGE_ r = { axes[axis].tag, axes[axis].def_val, axes[axis].def_val };
        if (!tt_poke_copy(axis_range, &r, sizeof(r))) return E_INVALIDARG;
        return dwrite_publish_com(names, dwrite_make_localized_strings({ { u"en-us", u"Regular" } }));
    }
    BOOL WINAPI HasVariations() override { return has_variations ? TRUE : FALSE; }
    HRESULT WINAPI CreateFontFace(int sims, const DWRITE_FONT_AXIS_VALUE_ *axis_values, UINT32 num_values, IDWriteFontFace5 **fontface) override
    {
        return dwrite_create_face_from_file_axes(file.get(), unix_path, index, sims, axis_values, num_values, fontface, data);
    }
    HRESULT WINAPI CreateFontFaceReference(int sims, const DWRITE_FONT_AXIS_VALUE_ *axis_values, UINT32 num_values, IDWriteFontFaceReference1 **reference) override
    {
        return dwrite_create_font_face_ref1(file.get(), unix_path, index, sims, axis_values, num_values, reference);
    }
};

} // namespace tt_dwrite

static uintptr_t g_k32_create_event = 0;
static uintptr_t g_k32_close_handle = 0;
static WINAPI __attribute__((noinline, cold)) uintptr_t k32_create_event_init()
{
    uintptr_t v = (uintptr_t)tt_builtin_lookup("kernel32", "CreateEventW");
    if (!v) v = 1;
    __atomic_store_n(&g_k32_create_event, v, __ATOMIC_RELEASE);
    return v;
}
static WINAPI __attribute__((noinline, cold)) uintptr_t k32_close_handle_init()
{
    uintptr_t v = (uintptr_t)tt_builtin_lookup("kernel32", "CloseHandle");
    if (!v) v = 1;
    __atomic_store_n(&g_k32_close_handle, v, __ATOMIC_RELEASE);
    return v;
}
HANDLE WINAPI TT_NOSP dwrite_create_event(BOOL manual_reset, BOOL initial_state)
{
    typedef HANDLE (WINAPI *create_ev_t)(void *, BOOL, BOOL, const WCHAR *);
    uintptr_t raw = __atomic_load_n(&g_k32_create_event, __ATOMIC_ACQUIRE);
    if (__builtin_expect(!raw, 0)) raw = k32_create_event_init();
    auto fn = raw > 1 ? (create_ev_t)raw : nullptr;
    return fn ? fn(NULL, manual_reset, initial_state, NULL) : NULL;
}
void WINAPI TT_NOSP dwrite_close_event(HANDLE h)
{
    if (!h) return;
    typedef BOOL (WINAPI *close_h_t)(HANDLE);
    uintptr_t raw = __atomic_load_n(&g_k32_close_handle, __ATOMIC_ACQUIRE);
    if (__builtin_expect(!raw, 0)) raw = k32_close_handle_init();
    auto fn = raw > 1 ? (close_h_t)raw : nullptr;
    if (fn) fn(h);
}

HRESULT dwrite_create_font_resource(IDWriteFontFile *file, const std::string &unix_path, UINT32 index, IDWriteFontResource **out)
{
    if (!out || !tt_poke_zero(out, sizeof(*out))) return E_INVALIDARG;
    if ((!file && unix_path.empty()) || index > (UINT32)INT32_MAX) return E_INVALIDARG;
    HRESULT shr = S_OK;
    auto d = unix_path.empty() ? open_font_file_face(file, (int)index, &shr) : open_face_file(unix_path, (int)index);
    if (!d) return FAILED(shr) ? shr : DWRITE_E_FILEFORMAT;
    auto *r = new (std::nothrow) tt_dwrite::FontResource();
    if (!r) return E_OUTOFMEMORY;
    if (file) {
        tt::UnwindUndo r_undo(r, [](void *p) { ((tt_dwrite::FontResource *)p)->Release(); });
        bool ok = dwrite_addref_safe(file);
        r_undo.end();
        if (!ok) { r->Release(); return E_INVALIDARG; }
        r->file = CallOutPtr<IDWriteFontFile>(file);
    }
    r->unix_path = unix_path;
    r->index = index;
    r->data = d;
    dwrite_face_axes(d.get(), r->axes, &r->has_variations);
    return dwrite_publish_com(out, static_cast<IDWriteFontResource *>(r));
}

HRESULT dwrite_create_in_memory_loader(IDWriteInMemoryFontFileLoader **out)
{
    if (!out || !tt_poke_zero(out, sizeof(*out))) return E_INVALIDARG;
    return dwrite_publish_com(out, static_cast<IDWriteInMemoryFontFileLoader *>(new (std::nothrow) tt_dwrite::InMemoryFontFileLoader()));
}

HRESULT dwrite_create_http_loader(const WCHAR *referrer_url, const WCHAR *extra_headers, IDWriteRemoteFontFileLoader **out)
{
    if (!out || !tt_poke_zero(out, sizeof(*out))) return E_INVALIDARG;
    ws ref_s, hdr_s;
    bool room = false, hoom = false;
    if (!tt_peek_guest_wstr(referrer_url, ref_s, true, &room) ||
        !tt_peek_guest_wstr(extra_headers, hdr_s, true, &hoom))
        return (room || hoom) ? E_OUTOFMEMORY : E_INVALIDARG;
    auto *l = new (std::nothrow) tt_dwrite::RemoteFontFileLoader();
    if (!l) return E_OUTOFMEMORY;
    l->referrer = std::move(ref_s);
    l->headers = std::move(hdr_s);
    return dwrite_publish_com(out, static_cast<IDWriteRemoteFontFileLoader *>(l));
}

HRESULT dwrite_unpack_font_file(DWRITE_CONTAINER_TYPE_ container_type, const void *data, UINT32 data_size, IDWriteFontFileStream **out)
{
    if (!out || !tt_poke_zero(out, sizeof(*out))) return E_INVALIDARG;
    if (!data || !data_size || !tt_mem_readable(data, data_size)) return E_INVALIDARG;
    auto be16 = [](const uint8_t *p) -> uint16_t { return (uint16_t)(((unsigned)p[0] << 8) | p[1]); };
    auto be32 = [](const uint8_t *p) -> uint32_t { return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3]; };
    auto wr16 = [](uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; };
    auto wr32 = [](uint8_t *p, uint32_t v) { p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v; };
    if (container_type == DWRITE_CONTAINER_TYPE_WOFF_) {
        if (data_size < 44) return DWRITE_E_FILEFORMAT;
        uint8_t sig[4];
        if (!tt_peek_copy(sig, data, sizeof(sig))) return E_INVALIDARG;
        if (memcmp(sig, "wOFF", 4) != 0) return DWRITE_E_FILEFORMAT;
        tt::TryBuf snap;
        if (!snap.resize(data_size)) return E_OUTOFMEMORY;
        if (!tt_peek_copy(snap.bytes(), data, data_size)) return E_INVALIDARG;
        const uint8_t *b = snap.bytes();
        if (memcmp(b, "wOFF", 4) != 0) return DWRITE_E_FILEFORMAT;
        uint32_t flavor = be32(b + 4);
        uint32_t woff_len = be32(b + 8);
        uint16_t num_tables = be16(b + 12);
        uint32_t total_sfnt = be32(b + 16);
        if (!num_tables || woff_len > data_size || 44u + (uint64_t)num_tables * 20u > data_size)
            return DWRITE_E_FILEFORMAT;
        const uint8_t *dir = b + 44;
        uint32_t sfnt_off = 12u + (uint32_t)num_tables * 16u;
        uint64_t need = sfnt_off;
        for (uint16_t i = 0; i < num_tables; i++) {
            const uint8_t *e = dir + (size_t)i * 20u;
            uint32_t off = be32(e + 4), clen = be32(e + 8), olen = be32(e + 12);
            if (clen > olen || (uint64_t)off + clen > data_size) return DWRITE_E_FILEFORMAT;
            need += ((uint64_t)olen + 3u) & ~3ull;
            if (need > UINT32_MAX || need > (uint64_t)SIZE_MAX) return DWRITE_E_FILEFORMAT;
        }
        (void)total_sfnt;
        uint8_t *dst = (uint8_t *)tt_heap_alloc((size_t)need, true);
        if (!dst) return E_OUTOFMEMORY;
        auto buf = tt::try_make_shared<tt_dwrite::InMemBuffer>();
        if (!buf) { tt_heap_free(dst); return E_OUTOFMEMORY; }
        buf->owned_ptr = dst;
        buf->owned_size = (UINT32)need;
        uint16_t sr = 1, es = 0;
        while ((uint32_t)sr * 2u <= num_tables) { sr *= 2; es++; }
        sr *= 16;
        uint16_t rs = (uint16_t)(num_tables * 16 - sr);
        wr32(dst + 0, flavor); wr16(dst + 4, num_tables); wr16(dst + 6, sr); wr16(dst + 8, es); wr16(dst + 10, rs);
        uint32_t cur = sfnt_off;
        for (uint16_t i = 0; i < num_tables; i++) {
            const uint8_t *e = dir + (size_t)i * 20u;
            uint32_t tag = be32(e + 0), off = be32(e + 4), clen = be32(e + 8), olen = be32(e + 12), csum = be32(e + 16);
            uint8_t *rec = dst + 12u + (size_t)i * 16u;
            wr32(rec + 0, tag); wr32(rec + 4, csum); wr32(rec + 8, cur); wr32(rec + 12, olen);
            if (clen == olen) {
                memcpy(dst + cur, b + off, olen);
            } else {
                uLongf dest_len = (uLongf)olen;
                if (uncompress(dst + cur, &dest_len, b + off, (uLong)clen) != Z_OK || dest_len != (uLongf)olen)
                    return DWRITE_E_FILEFORMAT;
            }
            cur += (olen + 3u) & ~3u;
        }
        auto *s = new (std::nothrow) tt_dwrite::InMemoryFontFileStream();
        if (!s) return E_OUTOFMEMORY;
        s->buf = std::move(buf);
        return dwrite_publish_com(out, static_cast<IDWriteFontFileStream *>(s));
    }
    if (container_type == DWRITE_CONTAINER_TYPE_WOFF2_) {
        if (data_size < 48) return DWRITE_E_FILEFORMAT;
        uint8_t sig[4];
        if (!tt_peek_copy(sig, data, sizeof(sig))) return E_INVALIDARG;
        if (memcmp(sig, "wOF2", 4) != 0) return DWRITE_E_FILEFORMAT;
        return DWRITE_E_UNSUPPORTEDOPERATION;
    }
    return DWRITE_E_FILEFORMAT;
}

/* a system font with the code point for text the requested font cannot show: fontconfig's sorted
 * list for the family, weight, style and language (its fallbacks), the first that has the character.
 * The list is sorted once per request and kept (the system fonts do not change); each character is
 * then a walk over the kept charsets, its answer cached. Fontconfig runs outside the lock. */
namespace {
struct FallbackList {
    std::vector<std::pair<FcCharSet *, int>> fonts;   /* charset (a reference), system font index */
    std::unordered_map<UINT32, int> by_cp;            /* cached hits (under fallback_lock) */
    ~FallbackList() { for (auto &f : fonts) if (f.first) FcCharSetDestroy(f.first); }
};
struct FallbackCache {
    std::unordered_map<std::string, std::shared_ptr<FallbackList>> map;
};
tt::FastRwLock fallback_lock;
static inline __attribute__((always_inline)) FallbackCache &fallback_cache()
{
    return ColdSingleton<FallbackCache>::get();
}

using FallbackByFileMap = std::unordered_map<std::string, int>;
static const FallbackByFileMap *g_fallback_by_file = nullptr;
static WINAPI __attribute__((noinline, cold)) const FallbackByFileMap *fallback_by_file_init(CollectionData *d)
{
    alignas(FallbackByFileMap) static unsigned char storage[sizeof(FallbackByFileMap)];
    static const FallbackByFileMap *m = [d] {
        auto *p = new (storage) FallbackByFileMap();
        for (size_t k = 0; k < d->fonts.size(); k++) {
            char idx_buf[32];
            int idx_len = snprintf(idx_buf, sizeof idx_buf, "%d", d->fonts[k].index);
            if (idx_len < 0) continue;
            size_t key_len = 0;
            if (__builtin_add_overflow(d->fonts[k].path.size(), (size_t)idx_len + 1u, &key_len)) continue;
            std::string key;
            if (!tt::try_str_reserve(key, key_len)) break;
            key.append(d->fonts[k].path);
            key.push_back('\n');
            key.append(idx_buf, (size_t)idx_len);
            if (!tt::try_hash_insert_probe(*p)) break;
            p->emplace(std::move(key), (int)k);
        }
        return p;
    }();
    __atomic_store_n(&g_fallback_by_file, m, __ATOMIC_RELEASE);
    return m;
}

FallbackList *make_fallback_list(CollectionData *d, const std::string &fam, const std::string &lang, int weight, int style)
{
    const FallbackByFileMap *bfp = __atomic_load_n(&g_fallback_by_file, __ATOMIC_ACQUIRE);
    const FallbackByFileMap &by_file = __builtin_expect(bfp != nullptr, 1) ? *bfp : *fallback_by_file_init(d);
    auto *l = new (std::nothrow) FallbackList();
    if (!l) return nullptr;
    FcPattern *pat = FcPatternCreate();
    if (!fam.empty()) FcPatternAddString(pat, FC_FAMILY, (const FcChar8 *)fam.c_str());
    if (!lang.empty()) FcPatternAddString(pat, FC_LANG, (const FcChar8 *)lang.c_str());
    FcPatternAddInteger(pat, FC_WEIGHT, FcWeightFromOpenTypeDouble(weight));
    FcPatternAddInteger(pat, FC_SLANT, style == 2 ? FC_SLANT_ITALIC : style == 1 ? FC_SLANT_OBLIQUE : FC_SLANT_ROMAN);
    FcPatternAddBool(pat, FC_SCALABLE, FcTrue);
    FcConfigSubstitute(NULL, pat, FcMatchPattern); FcDefaultSubstitute(pat);
    FcResult r;
    FcFontSet *set = FcFontSort(NULL, pat, FcFalse, NULL, &r);
    std::unordered_set<int> seen;
    for (int i = 0; set && i < set->nfont; i++) {
        FcCharSet *fcs = NULL;
        if (FcPatternGetCharSet(set->fonts[i], FC_CHARSET, 0, &fcs) != FcResultMatch || !fcs) continue;
        int v, index = FcPatternGetInteger(set->fonts[i], FC_INDEX, 0, &v) == FcResultMatch ? (v & 0xFFFF) : 0;
        auto it = by_file.find(fc_string(set->fonts[i], FC_FILE) + '\n' + std::to_string(index));
        if (it == by_file.end()) continue;
        if (seen.insert(it->second).second) l->fonts.push_back({ FcCharSetCopy(fcs), it->second });
    }
    if (set) FcFontSetDestroy(set);
    FcPatternDestroy(pat);
    return l;
}
struct FallbackTls {
    static constexpr size_t kListSlots = 4;
    static constexpr size_t kCpMask = 63;
    static constexpr size_t kSymMask = 15;
    struct ListSlot {
        std::u16string fam, lang;
        int weight = 0, nstyle = 0;
        FallbackList *list = nullptr;
    };
    struct CpSlot {
        FallbackList *list = nullptr;
        UINT32 cp = 0;
        int fi = -1;
    };
    struct SymSlot {
        int mi = -1;
        UINT32 cp = 0;
        int8_t has = 0;
    };
    ListSlot lists[kListSlots];
    size_t next_list = 0;
    CpSlot cps[kCpMask + 1];
    SymSlot syms[kSymMask + 1];
};
__thread FallbackTls *tls_fb_cache;
pthread_key_t fb_tls_key;
pthread_once_t fb_tls_once = PTHREAD_ONCE_INIT;
void fb_tls_free(void *p) { tls_fb_cache = nullptr; delete static_cast<FallbackTls *>(p); }
void fb_tls_key_init() { pthread_key_create(&fb_tls_key, fb_tls_free); }
FallbackTls *fallback_tls()
{
    if (__builtin_expect(!tls_fb_cache, 0)) {
        pthread_once(&fb_tls_once, fb_tls_key_init);
        tls_fb_cache = new (std::nothrow) FallbackTls();
        if (tls_fb_cache && pthread_setspecific(fb_tls_key, tls_fb_cache) != 0) {
            delete tls_fb_cache;
            tls_fb_cache = nullptr;
        }
    }
    return tls_fb_cache;
}
std::atomic<int> segoe_sym_sfi{ -2 };

bool u16_eq_exact(const std::u16string &a, const WCHAR *b, size_t blen)
{
    return a.size() == blen && (blen == 0 || memcmp(a.data(), b, blen * sizeof(WCHAR)) == 0);
}
bool u16_eq_ascii_ci(const std::u16string &a, const WCHAR *b, size_t blen)
{
    if (a.size() != blen) return false;
    for (size_t i = 0; i < blen; i++) {
        WCHAR c = b[i];
        if (c >= u'A' && c <= u'Z') c = (WCHAR)(c + 32);
        if (a[i] != c) return false;
    }
    return true;
}
bool w16_to_u8(const WCHAR *s, size_t len, bool lower_ascii, std::string &out)
{
    bool ascii = true;
    for (size_t i = 0; i < len; i++) { if (s[i] >= 0x80) { ascii = false; break; } }
    if (ascii) {
        if (!tt::try_str_reset_resize(out, len)) return false;
        for (size_t i = 0; i < len; i++) {
            unsigned char c = (unsigned char)s[i];
            out[i] = lower_ascii ? (char)tt_ascii_tolower(c) : (char)c;
        }
        return true;
    }
    if (len > (size_t)INT_MAX) return false;
    char *u = tt_w2u(s, (int)len);
    if (!u) return false;
    size_t ulen = strlen(u);
    bool ok = tt::try_str_reset_resize(out, ulen);
    if (ok && ulen) memcpy(out.data(), u, ulen);
    free(u);
    if (!ok) return false;
    if (lower_ascii) for (char &c : out) c = (char)tt_ascii_tolower((unsigned char)c);
    return true;
}
} // namespace

int tt_host_pixel_geometry(void)
{
    pthread_once(&host_fc_rgba_once, init_host_fc_rgba);
    return host_fc_rgba_val == FC_RGBA_RGB ? 1 : host_fc_rgba_val == FC_RGBA_BGR ? 2 : 0;
}

int dwrite_fallback_index(const WCHAR *family, const WCHAR *locale, UINT32 cp, int weight, int style)
{
    CollectionData *d = system_collection();
    if (!d) return -1;
    FallbackTls *tls = fallback_tls();
    if (cp >= 0x25A0 && cp <= 0x27BF) {
        int sfi = segoe_sym_sfi.load(std::memory_order_acquire);
        if (__builtin_expect(sfi == -2, 0)) {
            sfi = d->find_family(u"Segoe UI Symbol");
            segoe_sym_sfi.store(sfi, std::memory_order_release);
        }
        if (sfi >= 0) {
            int mi = match_font(d, d->families[sfi], weight, 5, style);
            if (mi >= 0) {
                FallbackTls::SymSlot *ss = tls ? &tls->syms[((unsigned)mi ^ cp) & FallbackTls::kSymMask] : nullptr;
                if (ss && ss->mi == mi && ss->cp == cp && ss->has != 0) {
                    if (ss->has > 0) return mi;
                } else {
                    bool ok = false;
                    if (auto fd = open_face_file(d->fonts[mi].path, d->fonts[mi].index))
                        ok = face_glyph_index(fd.get(), cp) != 0;
                    if (ss) { ss->mi = mi; ss->cp = cp; ss->has = ok ? 1 : -1; }
                    if (ok) return mi;
                }
            }
        }
    }
    const WCHAR *fstr = family ? family : (const WCHAR *)u"";
    const WCHAR *lstr = locale ? locale : (const WCHAR *)u"";
    size_t flen = 0, llen = 0;
    while (fstr[flen]) flen++;
    while (lstr[llen]) llen++;
    int nstyle = style == 0 ? 0 : style == 1 ? 1 : 2;

    FallbackList *l = nullptr;
    if (tls) {
        for (size_t i = 0; i < FallbackTls::kListSlots; i++) {
            auto &s = tls->lists[i];
            if (s.list && s.weight == weight && s.nstyle == nstyle &&
                u16_eq_exact(s.fam, fstr, flen) && u16_eq_ascii_ci(s.lang, lstr, llen)) {
                l = s.list;
                break;
            }
        }
        if (l) {
            auto &cs = tls->cps[(((uintptr_t)l >> 4) ^ cp) & FallbackTls::kCpMask];
            if (cs.list == l && cs.cp == cp) return cs.fi;
        }
    }

    FallbackCache &fc = fallback_cache();
    if (!l) {
        std::string fam, lang;
        if (!w16_to_u8(fstr, flen, false, fam) || !w16_to_u8(lstr, llen, true, lang)) return -1;
        std::string key = fam + "\n" + lang + "\n" + std::to_string(weight) + "/" + std::to_string(nstyle);
        {
            tt::ScopedFastRdLock g(fallback_lock);
            auto it = fc.map.find(key);
            if (it != fc.map.end()) l = it->second.get();
        }
        if (!l) {
            auto made = tt::try_wrap_shared<FallbackList>(make_fallback_list(d, fam, lang, weight, style));
            if (!made) return -1;
            {
                tt::ScopedFastWrLock g(fallback_lock);
                auto it = fc.map.find(key);
                if (it != fc.map.end()) {
                    l = it->second.get();
                } else if (tt::try_hash_insert_probe(fc.map, key.size() + 1u)) {
                    auto [ins, inserted] = fc.map.emplace(std::move(key), std::move(made));
                    l = ins->second.get();
                }
            }
            if (!l) return -1;
        }
        if (tls) {
            auto &dst = tls->lists[tls->next_list++ % FallbackTls::kListSlots];
            dst.list = nullptr;
            if (tt::try_str_reset_resize(dst.fam, flen) && tt::try_str_reset_resize(dst.lang, llen)) {
                if (flen) memcpy(dst.fam.data(), fstr, flen * sizeof(WCHAR));
                for (size_t i = 0; i < llen; i++) {
                    WCHAR c = lstr[i];
                    dst.lang[i] = (c >= u'A' && c <= u'Z') ? (char16_t)(c + 32) : (char16_t)c;
                }
                dst.weight = weight;
                dst.nstyle = nstyle;
                dst.list = l;
            }
        }
    }
    /* l lives inside leaked fallback_cache().map (never erased), so raw pointer is immortal. */
    int fi = -1;
    {
        tt::ScopedFastRdLock g(fallback_lock);
        auto c = l->by_cp.find(cp);
        if (c != l->by_cp.end()) {
            fi = c->second;
            if (tls) {
                auto &cs = tls->cps[(((uintptr_t)l >> 4) ^ cp) & FallbackTls::kCpMask];
                cs.list = l; cs.cp = cp; cs.fi = fi;
            }
            return fi;
        }
    }
    for (auto &f : l->fonts) if (FcCharSetHasChar(f.first, cp)) { fi = f.second; break; }
    {
        tt::ScopedFastWrLock g(fallback_lock);
        if (l->by_cp.find(cp) != l->by_cp.end() || tt::try_hash_insert_probe(l->by_cp))
            l->by_cp[cp] = fi;
    }
    if (tls) {
        auto &cs = tls->cps[(((uintptr_t)l >> 4) ^ cp) & FallbackTls::kCpMask];
        cs.list = l; cs.cp = cp; cs.fi = fi;
    }
    return fi;
}
IDWriteFont *dwrite_system_font(int index, int weight, int style)
{
    CollectionData *d = system_collection();
    Collection *sc = get_system_coll();
    if (!d || !sc) return nullptr;
    const FontEntry &e = d->fonts[index];
    int sims = 0;
    if (weight >= 600 && e.weight <= 500) sims |= 1;
    if (style != 0 && e.style == 0) sims |= 2;
    return new_font(sc, d, index, sims);
}
HRESULT dwrite_fallback_font(const WCHAR *family, const WCHAR *locale, UINT32 cp, int weight, int style, int stretch, IDWriteFont **out)
{
    (void)stretch;
    int i = dwrite_fallback_index(family, locale, cp, weight, style);
    IDWriteFont *f = i < 0 ? NULL : dwrite_system_font(i, weight, style);
    if (!tt_probe_poke_copy(out, &f, sizeof(f))) {
        if (f) f->Release();
        return E_POINTER;
    }
    return f ? S_OK : DWRITE_E_NOFONT;
}
IDWriteFontCollection *dwrite_system_collection(void) { return get_system_coll(); }

/* DWRITE_FACTORY_TYPE_SHARED (0) / ISOLATED (1); one system collection either way */
static WINAPI HRESULT tt_DWriteCreateFactory(int type, const GUID *iid, void **out)
{
    if (!out) return E_INVALIDARG;
    void *null_p = nullptr;
    if (!tt_probe_poke_copy(out, &null_p, sizeof(null_p))) return E_POINTER;
    GUID g{};
    if ((type != 0 && type != 1) || !iid) return E_INVALIDARG;
    if (!tt_probe_read_guid(iid, &g)) return E_POINTER;
    get_system_coll();
    if (type == 0) {
        static pthread_mutex_t shared_mu = PTHREAD_MUTEX_INITIALIZER;
        static Factory *shared_factory = nullptr;
        Factory *sf = nullptr;
        {
            tt::SysvScopedLock lk(shared_mu);
            if (!shared_factory) shared_factory = new (std::nothrow) Factory();
            sf = shared_factory;
        }
        if (!sf) return E_OUTOFMEMORY;
        return sf->QueryInterface(g, out);
    }
    Factory *f = new (std::nothrow) Factory();
    if (!f) return E_OUTOFMEMORY;
    HRESULT hr = f->QueryInterface(g, out);
    f->Release();
    return hr;
}

TT_EXPORTS("dwrite", dwrite, TT_X(DWriteCreateFactory))
