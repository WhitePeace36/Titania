/*
 * gdi32: fonts and text on fontconfig and FreeType.
 *
 * A LOGFONT is matched through fontconfig (Windows family names map to the usual aliases:
 * "MS Shell Dlg"/"Tahoma"/"Segoe UI" to sans-serif, "Courier New"/"Consolas" to monospace, ...).
 * Matches, open font files, sized faces and their rendered glyphs are cached process-wide (see the
 * comment above ft_file), so fonts created per frame cost a hash lookup, not a fontconfig match.
 * Characters a face lacks come from a fallback face
 * fontconfig picks for that character, so mixed-script text renders like with Windows' font
 * linking. Glyphs are rendered grayscale (monochrome for NONANTIALIASED_QUALITY) and blended
 * with the text colour; advances are whole pixels, as GDI's are.
 *
 * DrawText and the tabbed-text functions are user32's but live here: they are text layout.
 */
#include "gdi_internal.h"
#include "util/sysv_lock.h"
#define GDI_TEXT_API(dll, name, ...) ({ static void *tt_slot_ = nullptr; (__VA_ARGS__)tt_cached_builtin(&tt_slot_, "" dll, "" name); })
#include "util/ascii.h"
#include "util/box_vec.h"
#include "util/code_ptr.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/dib.h"
#include "util/endian.h"
#include "util/filetime.h"
#include "util/cache_file.h"
#include "util/cjk_break.h"
#include "util/east_asian_fonts.h"
#include "util/fnv1a.h"
#include "util/open_eintr.h"
#include "util/reg_list.h"
#include "util/try_alloc.h"
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>
#include <dirent.h>
#include <memory>
#include <new>
#include <string>
#include <string_view>
#include <fontconfig/fontconfig.h>
#include <ft2build.h>
#include FT_FREETYPE_H
#include FT_OUTLINE_H
#include FT_BITMAP_H
#include FT_TRUETYPE_TABLES_H
#include FT_SFNT_NAMES_H
#include FT_SIZES_H
#include <math.h>
#include <wctype.h>
#include <algorithm>
#include <list>
#include <map>
#include <memory>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <new>

std::string tt_bundled_path(const char *sub);   /* proton.cpp: Titania's own copy next to the runtime, or "" */
std::string tt_proton_fonts_dir(void);          /* proton.cpp */
extern "C" int tt_gdi_lock_depth(void);

namespace {
pthread_once_t ft_once = PTHREAD_ONCE_INIT;
/* Titania's own Liberation fonts (packaging/corelibs.sh: metric-compatible Arial, Times New Roman, Courier New) join
 * fontconfig's (GDI and DirectWrite ask it): the replacements exist without the host's ttf-liberation */
void ft_init()
{
    FcInit();
    std::string own = tt_bundled_path("fonts");
    if (own.empty()) return;
    if (FcConfigAppFontAddDir(nullptr, (const FcChar8 *)own.c_str())) TT_TRACE("fonts: Titania's own %s\n", own.c_str());
    else tt_log("fonts: cannot add %s\n", own.c_str());
}

/* Fonts the program added. A memory resource (AddFontMemResourceEx) keeps one copy of its data,
 * shared by its faces and by the open FT_Faces made from it. */
struct mem_font {
    uint8_t *buf = nullptr;
    size_t len = 0;
    int refs = 0;
    mem_font() = default;
    ~mem_font() { free(buf); }
    mem_font(const mem_font &) = delete;
    mem_font &operator=(const mem_font &) = delete;
};
struct private_font {
    std::string family, sec_family, full, style, path, res_path;   /* path: font file for FreeType; res_path: registered path (e.g. .fot) */
    int index;
    mem_font *mem;
    bool enumerable;            /* a file added without FR_NOT_ENUM (memory fonts never are) */
    uintptr_t resource;         /* the AddFontResourceEx/AddFontMemResourceEx call that added it */
    int weight; bool italic;    /* usWeightClass, italic style */
    bool priv;                  /* FR_PRIVATE (RemoveFontResourceEx must say so too) */
    bool vertical;              /* @-prefixed vertical font face */
};
std::vector<private_font> private_fonts;
/* bumped whenever the private fonts change: cached matches and enumeration data are stale then */
unsigned font_generation = 1;

/* Every cache here is guarded by the GDI lock (gdi_guard): face_for and the functions below run
 * under it.
 *
 * ft_file: one FT_Face per font file and face index, shared by all sizes and fonts using it.
 * gdi_face: a file at one pixel size, width scale and render mode (its own FT_Size on the shared
 *   FT_Face, plus rendered glyphs and character fallbacks), shared by all fonts realized at it.
 * Requests: the LOGFONT fields matching depends on + the DC scale -> gdi_face, LRU-bounded; programs
 *   that create and delete the same fonts every frame hit it instead of fontconfig.
 * Matches: family/weight/slant/pitch (or a fallback character) -> font file, fontconfig's answer. */
struct char_range { WCHAR first_w, last_w, brk, def; BYTE first_a, last_a; };
/* Each ft_file owns an isolated FT_Library + FT_Face guarded by its non-recursive mutex mu
 * (PTHREAD_MUTEX_INITIALIZER participates in tt_nosuspend automatically).
 * Lock order: never acquire gdi_lock while holding ft_file::mu (either gdi_lock -> mu, or mu alone). */
struct ft_file {
    std::string key, path;
    DWORD id = 0; /* GetFontRealizationInfo */
    int index = 0;
    FT_Library own_lib = nullptr;
    FT_Face face = nullptr;
    mem_font *mem = nullptr;
    int refs = 0;
    bool have_range = false;
    char_range range{};
    bool have_kern_info = false;
    DWORD kern_count = 0;
    bool have_glyphset = false;
    std::vector<uint8_t> glyphset;
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    ft_file() = default;
    ~ft_file() { pthread_mutex_destroy(&mu); }
    ft_file(const ft_file &) = delete;
    ft_file &operator=(const ft_file &) = delete;
};
std::unordered_map<std::string, ft_file *> files;
std::unordered_map<DWORD, ft_file *> files_by_id;
static pthread_mutex_t font_io_mu = PTHREAD_MUTEX_INITIALIZER;

std::string lower(std::string s) { for (char &c : s) c = (char)tolower((unsigned char)c); return s; }
/* Locale-independent UTF-8 case folding for ASCII + Latin-1 Supplement (e.g. É -> é) */
std::string lower_u(std::string s)
{
    for (size_t i = 0; i < s.size(); i++) {
        unsigned char c = (unsigned char)s[i];
        if (c >= 'A' && c <= 'Z') { s[i] = (char)(c + 32); }
        else if (c == 0xC3 && i + 1 < s.size()) {
            unsigned char c2 = (unsigned char)s[i + 1];
            if (c2 >= 0x80 && c2 <= 0x9E && c2 != 0x97) s[i + 1] = (char)(c2 + 0x20);
            i++;
        }
    }
    return s;
}
std::string trunc_u16_utf8(const std::u16string &s, size_t max_wchars)
{
    std::u16string t = s.size() > max_wchars ? s.substr(0, max_wchars) : s;
    tt::U8 u((const WCHAR *)t.c_str());
    return u.c_str() ? std::string(u.c_str()) : std::string();
}
std::string trunc_utf8_wchars(const std::string &s, size_t max_wchars)
{
    tt::U16 w(s.c_str());
    if (!w.c_str()) return {};
    size_t len = tt_wcslen(w.c_str());
    if (len <= max_wchars) return s;
    std::u16string t((const char16_t *)w.c_str(), max_wchars);
    tt::U8 u((const WCHAR *)t.c_str());
    return u.c_str() ? std::string(u.c_str()) : std::string();
}
/* Parse OpenType GSUB first 'vert' feature SingleSubst lookups for @-vertical fonts */
void load_vert_subst(FT_Face face, std::unordered_map<uint16_t, uint16_t> &out)
{
    FT_ULong len = 0;
    if (!face || FT_Load_Sfnt_Table(face, FT_MAKE_TAG('G', 'S', 'U', 'B'), 0, nullptr, &len) || len < 10)
        return;
    std::unique_ptr<uint8_t[]> buf(new (std::nothrow) uint8_t[len]);
    if (!buf || FT_Load_Sfnt_Table(face, FT_MAKE_TAG('G', 'S', 'U', 'B'), 0, buf.get(), &len)) return;
    const uint8_t *d = buf.get();
    size_t feat_off = tt_rd16_be(d + 6);
    size_t look_off = tt_rd16_be(d + 8);
    if (!feat_off || !look_off || feat_off + 2 > len || look_off + 2 > len) return;
    uint16_t feat_cnt = tt_rd16_be(d + feat_off);
    uint16_t look_cnt = tt_rd16_be(d + look_off);
    size_t vert_feat = 0;
    for (uint16_t i = 0; i < feat_cnt && feat_off + 2 + (size_t)(i + 1) * 6 <= len; i++) {
        size_t rec = feat_off + 2 + (size_t)i * 6;
        uint32_t tag = tt_rd32_be(d + rec);
        if (tag == 0x76657274u /* 'vert' */) {
            vert_feat = feat_off + tt_rd16_be(d + rec + 4);
            break;   /* Win11 uses the first 'vert' feature table */
        }
    }
    if (!vert_feat || vert_feat + 4 > len) return;
    uint16_t lidx_cnt = tt_rd16_be(d + vert_feat + 2);
    auto parse_single = [&](size_t st) {
        if (st > len || len - st < 6) return;
        uint16_t fmt = tt_rd16_be(d + st);
        size_t cov_rel = tt_rd16_be(d + st + 2);
        if (cov_rel > len - st) return;
        size_t cov = st + cov_rel;
        if (len - cov < 4) return;
        uint16_t cfmt = tt_rd16_be(d + cov);
        uint16_t ccnt = tt_rd16_be(d + cov + 2);
        auto emit = [&](uint16_t gid, uint16_t cidx) {
            if (out.size() >= 65536) return;
            if (fmt == 1) {
                int16_t delta = (int16_t)tt_rd16_be(d + st + 4);
                out[gid] = (uint16_t)(gid + delta);
            } else if (fmt == 2) {
                uint16_t gcnt = tt_rd16_be(d + st + 4);
                if (cidx < gcnt && (size_t)cidx * 2 + 2 <= len - st - 6)
                    out[gid] = tt_rd16_be(d + st + 6 + (size_t)cidx * 2);
            }
        };
        if (cfmt == 1) {
            for (uint16_t k = 0; k < ccnt && (size_t)k * 2 + 2 <= len - cov - 4 && out.size() < 65536; k++)
                emit(tt_rd16_be(d + cov + 4 + (size_t)k * 2), k);
        } else if (cfmt == 2) {
            for (uint16_t k = 0; k < ccnt && (size_t)k * 6 + 6 <= len - cov - 4 && out.size() < 65536; k++) {
                uint16_t sg = tt_rd16_be(d + cov + 4 + (size_t)k * 6);
                uint16_t eg = tt_rd16_be(d + cov + 4 + (size_t)k * 6 + 2);
                uint16_t sc = tt_rd16_be(d + cov + 4 + (size_t)k * 6 + 4);
                for (uint32_t g = sg; g <= eg && g <= 0xFFFFu && out.size() < 65536; g++)
                    emit((uint16_t)g, (uint16_t)(sc + (g - sg)));
            }
        }
    };
    for (uint16_t i = 0; i < lidx_cnt && (size_t)i * 2 + 2 <= len - vert_feat - 4; i++) {
        uint16_t lidx = tt_rd16_be(d + vert_feat + 4 + (size_t)i * 2);
        if (lidx >= look_cnt || (size_t)lidx * 2 + 2 > len - look_off - 2) continue;
        size_t lk_rel = tt_rd16_be(d + look_off + 2 + (size_t)lidx * 2);
        if (lk_rel > len - look_off) continue;
        size_t lk = look_off + lk_rel;
        if (len - lk < 6) continue;
        uint16_t ltype = tt_rd16_be(d + lk);
        uint16_t scnt = tt_rd16_be(d + lk + 4);
        for (uint16_t s = 0; s < scnt && (size_t)s * 2 + 2 <= len - lk - 6; s++) {
            size_t st_rel = tt_rd16_be(d + lk + 6 + (size_t)s * 2);
            if (st_rel > len - lk) continue;
            size_t st = lk + st_rel;
            if (ltype == 1) parse_single(st);
            else if (ltype == 7 && len - st >= 8 && tt_rd16_be(d + st) == 1 && tt_rd16_be(d + st + 2) == 1) {
                size_t ext_off = tt_rd32_be(d + st + 4);
                if (ext_off <= len - st) parse_single(st + ext_off);
            }
        }
    }
}
bool read_vmtx(FT_Face face, FT_UInt gi, uint16_t *out_adv, int16_t *out_tsb)
{
    FT_ULong vhea_len = 0, vmtx_len = 0;
    if (FT_Load_Sfnt_Table(face, FT_MAKE_TAG('v', 'h', 'e', 'a'), 0, nullptr, &vhea_len) || vhea_len < 36) return false;
    if (FT_Load_Sfnt_Table(face, FT_MAKE_TAG('v', 'm', 't', 'x'), 0, nullptr, &vmtx_len) || vmtx_len < 4) return false;
    uint8_t vhea[36]; vhea_len = 36;
    if (FT_Load_Sfnt_Table(face, FT_MAKE_TAG('v', 'h', 'e', 'a'), 0, vhea, &vhea_len)) return false;
    uint16_t nlong = tt_rd16_be(vhea + 34);
    if (!nlong) return false;
    uint8_t rec[4]; FT_ULong rlen;
    if (gi < nlong) {
        size_t off = (size_t)gi * 4;
        if (off + 4 > vmtx_len) return false;
        rlen = 4;
        if (FT_Load_Sfnt_Table(face, FT_MAKE_TAG('v', 'm', 't', 'x'), (FT_Long)off, rec, &rlen)) return false;
        *out_adv = tt_rd16_be(rec);
        *out_tsb = (int16_t)tt_rd16_be(rec + 2);
        return true;
    }
    size_t adv_off = (size_t)(nlong - 1) * 4;
    size_t tsb_off = (size_t)nlong * 4 + (size_t)(gi - nlong) * 2;
    if (adv_off + 2 > vmtx_len || tsb_off + 2 > vmtx_len) return false;
    rlen = 2;
    if (FT_Load_Sfnt_Table(face, FT_MAKE_TAG('v', 'm', 't', 'x'), (FT_Long)adv_off, rec, &rlen)) return false;
    *out_adv = tt_rd16_be(rec);
    rlen = 2;
    if (FT_Load_Sfnt_Table(face, FT_MAKE_TAG('v', 'm', 't', 'x'), (FT_Long)tsb_off, rec + 2, &rlen)) return false;
    *out_tsb = (int16_t)tt_rd16_be(rec + 2);
    return true;
}
/* fixed pitch: the post table's isFixedPitch, or PANOSE proportion "monospaced" (Noto Sans Mono and
 * other fonts clear isFixedPitch but say so in PANOSE) */
bool fixed_pitch(FT_Face face)
{
    if (FT_IS_FIXED_WIDTH(face)) return true;
    TT_OS2 *os2 = (TT_OS2 *)FT_Get_Sfnt_Table(face, FT_SFNT_OS2);
    return os2 && os2->panose[0] == 2 /* Latin text */ && os2->panose[3] == 9 /* monospaced */;
}
/* TEXTMETRIC's first, last, break and default characters as Windows derives them: the W range from
 * the Microsoft cmap's first and last segments (format 4), break/default from the OS/2 first
 * character; symbol fonts use the private-use range. Fonts without these tables keep 1E..FFFC. */
char_range font_char_range(ft_file *file)
{
    if (__atomic_load_n(&file->have_range, __ATOMIC_ACQUIRE)) return file->range;
    char_range r = { 0x1E, 0xFFFC, 0x20, 0x1F, 0x1E, 0xFF };
    tt::SysvScopedLock fl(file->mu);
    if (__atomic_load_n(&file->have_range, __ATOMIC_RELAXED)) return file->range;
    FT_Face face = file->face;
    TT_OS2 *os2 = FT_IS_SFNT(face) ? (TT_OS2 *)FT_Get_Sfnt_Table(face, FT_SFNT_OS2) : nullptr;
    FT_ULong len = 0;
    std::unique_ptr<uint8_t[]> cmap;
    size_t cmap_len = 0;
    if (os2 && !FT_Load_Sfnt_Table(face, FT_MAKE_TAG('c', 'm', 'a', 'p'), 0, nullptr, &len) && len >= 4) {
        cmap.reset(new (std::nothrow) uint8_t[len]);
        if (cmap && !FT_Load_Sfnt_Table(face, FT_MAKE_TAG('c', 'm', 'a', 'p'), 0, cmap.get(), &len)) cmap_len = len;
        else cmap.reset();
    }
    /* (o: up to 2^32 - 1 from the file, more than o + 2 can hold on i386) */
    auto be16 = [&](size_t o) -> unsigned { return o < cmap_len && cmap_len - o >= 2 ? (unsigned)cmap[o] << 8 | cmap[o + 1] : 0; };
    auto be32 = [&](size_t o) -> size_t { return o + 4 <= cmap_len ? (size_t)be16(o) << 16 | be16(o + 2) : 0; };
    size_t uni = 0, sym = 0;
    for (unsigned i = 0, n = be16(2); cmap_len && i < n; i++) {
        unsigned plat = be16(4 + i * 8), enc = be16(6 + i * 8);
        if (plat == 3 && enc == 1 && !uni) uni = be32(8 + i * 8);
        if (plat == 3 && enc == 0 && !sym) sym = be32(8 + i * 8);
    }
    size_t sub = uni ? uni : sym;
    unsigned first = 0x10000, last = 0;
    if (sub && be16(sub) == 4) {   /* the segments' start and end codes, the 0xFFFF one excluded */
        unsigned segs = be16(sub + 6) / 2;
        for (unsigned i = 0; i < segs; i++) {
            unsigned start = be16(sub + 16 + segs * 2 + i * 2), end = be16(sub + 14 + i * 2);
            if (start > 0xFFFE) break;
            if (first == 0x10000) first = start;
            last = std::min(end, 0xFFFEu);
        }
    }
    if (os2 && first != 0x10000) {
        unsigned of = os2->usFirstCharIndex, ol = os2->usLastCharIndex;
        if (!uni || (first >= 0xF000 && first < 0xF100)) {   /* a symbol font */
            r.first_w = 0; r.last_w = 0xF0FF; r.brk = 0x20; r.def = 0x1F; r.first_a = 0x1E;
            r.last_a = (BYTE)std::min(ol - of + 0x20, 0xFFu);
        } else {
            r.first_w = (WCHAR)first; r.last_w = (WCHAR)last;
            r.brk = (WCHAR)(of <= 1 ? of + 2 : of > 0xFF ? 0x20 : of);
            r.def = (WCHAR)(r.brk - 1); r.first_a = (BYTE)(r.def - 1); r.last_a = (BYTE)std::min(ol, 0xFFu);
        }
    }
    file->range = r; __atomic_store_n(&file->have_range, true, __ATOMIC_RELEASE);
    return r;
}
static DWORD file_ids;   /* the last ft_file::id given */
ft_file *open_file(const std::string &path, int index, mem_font *mem, bool allow_unlock = false)
{
    char tail[48]; snprintf(tail, sizeof tail, "\n%d\n%p", index, (void *)mem);
    std::string key = path + tail;
    auto it = files.find(key);
    if (it != files.end()) { it->second->refs++; return it->second; }
    FT_Face face = nullptr;
    FT_Library own_lib = nullptr;
    bool unlock = allow_unlock && tt_gdi_lock_depth() == 1;
    if (unlock) {
        /* Pin mem_font across unlocked FreeType parse so RemoveFontMemResourceEx cannot free it. */
        if (mem) mem->refs++;
        const uint8_t *mdata = mem ? mem->buf : nullptr;
        FT_Long msize = mem ? (FT_Long)mem->len : 0;
        FT_Error err = -1;
        {
            gdi_unlock_scope u;
            if (!FT_Init_FreeType(&own_lib)) {
                err = mdata ? FT_New_Memory_Face(own_lib, mdata, msize, index, &face)
                            : FT_New_Face(own_lib, path.c_str(), index, &face);
                if (err) { FT_Done_FreeType(own_lib); own_lib = nullptr; }
            }
        }
        if (err) {
            if (mem && !--mem->refs) delete mem;
            return nullptr;
        }
        auto it2 = files.find(key);
        if (it2 != files.end()) {
            FT_Done_Face(face);
            if (own_lib) FT_Done_FreeType(own_lib);
            if (mem && !--mem->refs) delete mem;
            it2->second->refs++;
            return it2->second;
        }
    } else {
        /* Always use a dedicated FT_Library so every ft_file can rasterize concurrently off gdi_lock. */
        if (FT_Init_FreeType(&own_lib)) return nullptr;
        FT_Error err = mem ? FT_New_Memory_Face(own_lib, mem->buf, (FT_Long)mem->len, index, &face)
                           : FT_New_Face(own_lib, path.c_str(), index, &face);
        if (err) { FT_Done_FreeType(own_lib); return nullptr; }
        if (mem) mem->refs++;
    }
    ft_file *f = new (std::nothrow) ft_file();
    if (!f) {
        FT_Done_Face(face);
        if (own_lib) FT_Done_FreeType(own_lib);
        if (mem && !--mem->refs) delete mem;
        return nullptr;
    }
    size_t b1 = 0, b2 = 0, total_probe = 0;
    bool prep_ok = tt::try_str_reserve(f->key, key.size()) &&
                   tt::try_str_reserve(f->path, path.size()) &&
                   tt::hash_insert_probe_bytes(files, &b1, key.size() + 1) &&
                   tt::hash_insert_probe_bytes(files_by_id, &b2) &&
                   tt::checked_add(b1, b2, &total_probe) &&
                   tt::try_alloc_probe(total_probe);
    if (!prep_ok) {
        delete f;
        FT_Done_Face(face);
        if (own_lib) FT_Done_FreeType(own_lib);
        if (mem && !--mem->refs) delete mem;
        return nullptr;
    }
    f->id = ++file_ids;
    f->key = key; f->path = path; f->index = index; f->own_lib = own_lib; f->face = face; f->mem = mem; f->refs = 1;
    files[key] = f;
    files_by_id[f->id] = f;
    return f;
}
void release_file(ft_file *f)
{
    if (--f->refs) return;
    files.erase(f->key);
    files_by_id.erase(f->id);
    FT_Done_Face(f->face);
    if (f->own_lib) FT_Done_FreeType(f->own_lib);
    if (f->mem && !--f->mem->refs) delete f->mem;
    delete f;
}

struct glyph { int left = 0, top = 0, w = 0, h = 0, pitch = 0; int adv = 0; std::vector<uint8_t> bits; bool mono = false; };
struct outline_box { FT_BBox cbox; FT_Pos adv; };
const size_t max_glyphs = 4096;   /* per face and size: a CJK font's whole repertoire is not kept */
static uint64_t g_glyph_evict_gen = 0;   /* bumped under exclusive gdi_lock whenever a glyph GenCache clears warm */
/* 2-generation hot/warm cache: avoids clear-all thrashing cliffs while capping total entries at 2 * HalfCap. */
template <class K, class V, size_t HalfCap = 2048>
struct GenCache {
    std::unordered_map<K, V> hot, warm;
    V *find(const K &k)
    {
        auto it = hot.find(k);
        if (it != hot.end()) return &it->second;
        auto wit = warm.find(k);
        if (wit == warm.end()) return nullptr;
        auto node = warm.extract(wit);
        if (hot.size() >= HalfCap) { if constexpr (std::is_same_v<V, glyph>) g_glyph_evict_gen++; warm.clear(); hot.swap(warm); }
        return &hot.insert(std::move(node)).position->second;
    }
    WINAPI TT_NOSP __attribute__((noinline)) const V *peek(const K &k) const   /* find() for readers: nothing moves between the generations */
    {
        auto it = hot.find(k);
        if (it != hot.end()) return &it->second;
        auto wit = warm.find(k);
        return wit != warm.end() ? &wit->second : nullptr;
    }
    V &emplace(const K &k, V &&v)
    {
        if (hot.size() >= HalfCap) { if constexpr (std::is_same_v<V, glyph>) g_glyph_evict_gen++; warm.clear(); hot.swap(warm); }
        return hot.emplace(k, std::move(v)).first->second;
    }
    V &emplace(const K &k, const V &v)
    {
        if (hot.size() >= HalfCap) { if constexpr (std::is_same_v<V, glyph>) g_glyph_evict_gen++; warm.clear(); hot.swap(warm); }
        return hot.emplace(k, v).first->second;
    }
    void put(const K &k, const V &v)
    {
        if (hot.size() >= HalfCap) { if constexpr (std::is_same_v<V, glyph>) g_glyph_evict_gen++; warm.clear(); hot.swap(warm); }
        hot[k] = v;
    }
    void clear() { if constexpr (std::is_same_v<V, glyph>) g_glyph_evict_gen++; hot.clear(); warm.clear(); }
};
enum core_vdmx : uint8_t { VDMX_NONE = 0, VDMX_ARIAL = 1, VDMX_TIMES = 2 };
struct gdi_face_impl {
    ft_file *file = nullptr;
    FT_Face face = nullptr;        /* file->face: activate() selects this size on it */
    FT_Size size = nullptr;
    int em = 0;                    /* pixel size (device) */
    int ascent = 0, descent = 0, ext_leading = 0, avg_width = 0, max_width = 0;
    bool mono_render = false;
    bool tahoma_metrics = false;   /* substituted Tahoma: canonical Win11 2049/423 vertical metrics */
    bool marlett_metrics = false;  /* substituted Marlett: canonical Win11 2048/0 (1:1 em==height) metrics */
    core_vdmx vdmx_kind = VDMX_NONE; /* substituted Arial/Times: canonical Win11 VDMX metrics when fallback lacks VDMX */
    bool synth_bold = false, synth_italic = false, vertical = false;
    std::unordered_map<uint16_t, uint16_t> vert_subst;
    GenCache<uint32_t, glyph, max_glyphs / 2> glyphs;        /* by glyph index */
    GenCache<uint32_t, outline_box, max_glyphs / 2> boxes;   /* GetGlyphOutline metrics: glyph index | unhinted << 31 */
    std::string family, style, path;
    std::string alias_family, alias_style; /* substituted Windows core font display family/style for OTM and 'name' table */
    int index = 0;
    double xscale = 1;             /* lfWidth */
};
/* takes over one reference to the file */
bool impl_init(gdi_face_impl &f, ft_file *file)
{
    {
        tt::SysvScopedLock fl(file->mu);
        if (FT_New_Size(file->face, &f.size)) { f.size = nullptr; }
        else {
            f.family = file->face->family_name ? file->face->family_name : "";
            f.style = file->face->style_name ? file->face->style_name : "Regular";
        }
    }
    if (!f.size) { release_file(file); return false; }
    f.file = file; f.face = file->face; f.path = file->path; f.index = file->index;
    return true;
}
void impl_done(gdi_face_impl &f)
{
    if (f.size && f.file) { tt::SysvScopedLock fl(f.file->mu); FT_Done_Size(f.size); f.size = nullptr; }
    if (f.file) { release_file(f.file); f.file = nullptr; }
}
FT_Face activate(gdi_face_impl &f) { if (f.face->size != f.size) FT_Activate_Size(f.size); return f.face; }
struct face_key {
    ft_file *file; int em; double xscale; bool mono; bool tahoma_metrics; bool marlett_metrics; core_vdmx vdmx_kind; bool synth_bold; bool synth_italic; bool vertical; std::string alias_family, alias_style;
    bool operator<(const face_key &o) const
    {
        if (file != o.file) return file < o.file;
        if (em != o.em) return em < o.em;
        if (xscale != o.xscale) return xscale < o.xscale;
        if (mono != o.mono) return mono < o.mono;
        if (tahoma_metrics != o.tahoma_metrics) return tahoma_metrics < o.tahoma_metrics;
        if (marlett_metrics != o.marlett_metrics) return marlett_metrics < o.marlett_metrics;
        if (vdmx_kind != o.vdmx_kind) return vdmx_kind < o.vdmx_kind;
        if (synth_bold != o.synth_bold) return synth_bold < o.synth_bold;
        if (synth_italic != o.synth_italic) return synth_italic < o.synth_italic;
        if (vertical != o.vertical) return vertical < o.vertical;
        if (alias_family != o.alias_family) return alias_family < o.alias_family;
        return alias_style < o.alias_style;
    }
};
}
struct char_hit { gdi_face_impl *who; FT_UInt gi; };
struct gdi_face {
    gdi_face_impl main;
    GenCache<uint32_t, char_hit> chars;             /* char_face's answers: main or one of fallback, which live as long */
    std::map<uint32_t, gdi_face_impl *> fallback;   /* by codepoint block (owned; nullptr: none) */
    face_key key;
    int refs = 0;
    int16_t ascii_adv[128];                         /* -1 = uncached; atomic release-stored under exclusive gdi_lock */
    gdi_face() { for (int16_t &a : ascii_adv) a = -1; }
};
namespace {
typedef struct {
    LONG tmHeight, tmAscent, tmDescent, tmInternalLeading, tmExternalLeading, tmAveCharWidth, tmMaxCharWidth, tmWeight, tmOverhang, tmDigitizedAspectX, tmDigitizedAspectY;
    WCHAR tmFirstChar, tmLastChar, tmDefaultChar, tmBreakChar;
    BYTE tmItalic, tmUnderlined, tmStruckOut, tmPitchAndFamily, tmCharSet;
} TEXTMETRICW_;
static_assert(sizeof(TEXTMETRICW_) == 60, "TEXTMETRICW layout");
struct font_cache {
    double sy, sx; bool mono; gdi_face *face;
    bool have_tm = false; TEXTMETRICW_ tm = {}; char_range cr = { 0x1E, 0xFFFC, 0x20, 0x1F, 0x1E, 0xFF };
    int raster_cell = -1;
    unsigned face_name_gen = 0; uint8_t face_name_len = 0; WCHAR face_name[32] = {};
};
std::unordered_map<gdi_font *, std::vector<font_cache>> sized;   /* per font: the faces it was realized at */
std::map<face_key, gdi_face *> faces;

/* Generic fontconfig aliases for Windows families without an installed metric-compatible font */
std::string family_for(const std::string &face, int pitch)
{
    std::string l = lower(face);
    if (l.empty()) return (pitch & 3) == 1 ? "monospace" : "sans-serif";
    static const struct { const char *win, *fc; } map[] = {
        { "ms shell dlg", "sans-serif" }, { "ms shell dlg 2", "sans-serif" }, { "ms sans serif", "sans-serif" }, { "system", "sans-serif" },
        { "tahoma", "sans-serif" }, { "segoe ui", "sans-serif" }, { "arial", "sans-serif" }, { "verdana", "sans-serif" }, { "microsoft sans serif", "sans-serif" },
        { "calibri", "sans-serif" }, { "arial narrow", "sans-serif" }, { "trebuchet ms", "sans-serif" },
        { "courier new", "monospace" }, { "courier", "monospace" }, { "consolas", "monospace" }, { "lucida console", "monospace" },
        { "fixedsys", "monospace" }, { "terminal", "monospace" }, { "times new roman", "serif" }, { "times", "serif" }, { "georgia", "serif" },
        { "cambria", "serif" }, { "ms serif", "serif" },
        { "segoe ui emoji", "emoji" }, { "segoe ui symbol", "sans-serif" }, { "marlett", "sans-serif" },
    };
    for (auto &m : map) if (l == m.win) return m.fc;
    return face;
}
/* the generic family a LOGFONT's pitch-and-family byte asks for (FF_ROMAN, FF_MODERN, fixed pitch) */
const char *generic_for(int pitch)
{
    if ((pitch & 3) == 1 || (pitch & 0xF0) == 0x30 /* FF_MODERN */) return "monospace";
    if ((pitch & 0xF0) == 0x10 /* FF_ROMAN */) return "serif";
    return "sans-serif";
}
/* Windows core fonts -> families with the same advance widths and vertical metrics (Liberation and
 * the ChromeOS core fonts are metric-compatible by design; Selawik with Segoe UI, Gelasio with
 * Georgia), so text laid out for Windows fits. The first installed one wins. */
const char *const metric_sans[] = { "Liberation Sans", "Arimo", nullptr }, *const metric_serif[] = { "Liberation Serif", "Tinos", nullptr },
    *const metric_mono[] = { "Liberation Mono", "Cousine", nullptr }, *const carlito[] = { "Carlito", nullptr },
    *const caladea[] = { "Caladea", nullptr }, *const selawik[] = { "Selawik", "Carlito", "Liberation Sans", "DejaVu Sans", nullptr }, *const narrow[] = { "Liberation Sans Narrow", nullptr },
    *const gelasio[] = { "Gelasio", nullptr }, *const dejavu[] = { "DejaVu Sans", nullptr },
    *const metric_tahoma[] = { "Adwaita Sans", "Carlito", "DejaVu Sans", nullptr },
    *const rtl_arabic[] = { "Noto Naskh Arabic", "Noto Sans Arabic", "Amiri", "DejaVu Sans", nullptr },
    *const rtl_hebrew[] = { "Noto Sans Hebrew", "Noto Serif Hebrew", "Noto Rashi Hebrew", "Liberation Sans", "DejaVu Sans", nullptr },
    *const emoji_fam[] = { "Noto Color Emoji", "Twemoji Mozilla", "EmojiOne Color", "Symbola", "DejaVu Sans", nullptr };
const char *const *metric_family(const std::string &lface)   /* constant tables: no function-local statics to construct */
{
    const char *const *sans = metric_sans, *const *serif = metric_serif, *const *mono = metric_mono;
    const struct { const char *win; const char *const *to; } map[] = {
        { "arial", sans }, { "helvetica", sans }, { "microsoft sans serif", sans }, { "ms sans serif", sans },
        { "times new roman", serif }, { "times", serif }, { "ms serif", serif },
        { "courier new", mono }, { "courier", mono },
        { "calibri", carlito }, { "cambria", caladea }, { "segoe ui", selawik }, { "arial narrow", narrow },
        { "georgia", gelasio }, { "tahoma", metric_tahoma }, { "verdana", dejavu }, { "system", dejavu }, { "marlett", sans },
    };
    for (auto &m : map) if (lface == m.win) return m.to;
    return nullptr;
}
/* Non-core Windows CJK/RTL/Emoji families -> installed Linux fallback chains (used for CreateFont/FontLink
 * realization without claiming the Windows family itself is installed in EnumFontFamiliesEx). */
const char *const *script_fallback_family(const std::string &lface)
{
    const struct { const char *win; const char *const *to; } map[] = {
        { "arabic typesetting", rtl_arabic }, { "traditional arabic", rtl_arabic }, { "simplified arabic", rtl_arabic },
        { "sakkal majalla", rtl_arabic }, { "andalus", rtl_arabic },
        { "david", rtl_hebrew }, { "miriam", rtl_hebrew }, { "miriam fixed", rtl_hebrew }, { "narkisim", rtl_hebrew },
        { "frankruehl", rtl_hebrew }, { "gisha", rtl_hebrew },
        { "segoe ui emoji", emoji_fam },
    };
    for (auto &m : map) if (lface == m.win) return m.to;
    for (const tt_ea_font &f : tt_ea_fonts) if (tt_ascii_ieq(lface, f.name)) return f.hosts;
    return nullptr;
}
const char *canonical_core_family(const std::string &lface)
{
    const struct { const char *l; const char *name; } map[] = {
        { "arial", "Arial" }, { "times new roman", "Times New Roman" }, { "courier new", "Courier New" },
        { "tahoma", "Tahoma" }, { "microsoft sans serif", "Microsoft Sans Serif" },
        { "calibri", "Calibri" }, { "cambria", "Cambria" }, { "segoe ui", "Segoe UI" },
        { "arial narrow", "Arial Narrow" }, { "georgia", "Georgia" }, { "verdana", "Verdana" },
    };
    for (auto &m : map) if (lface == m.l) return m.name;
    return nullptr;
}
/* fontconfig knows a family by exactly this name (or the program added it) */
GenCache<std::string, bool, 1024> installed_names;
unsigned installed_generation;
struct private_ref { size_t idx; bool is_fam; };
std::unordered_set<std::string> private_family_set;   /* lower(p.family) for installed_family() */
std::unordered_map<std::string, std::vector<private_ref>> private_by_name;   /* lower_u(family/sec_family/full) */
unsigned private_sets_generation;
static void sync_private_sets_locked()
{
    if (private_sets_generation == font_generation) return;
    private_family_set.clear();
    private_by_name.clear();
    for (size_t i = 0; i < private_fonts.size(); i++) {
        const private_font &p = private_fonts[i];
        if (!p.family.empty()) {
            private_family_set.insert(lower(p.family));
            private_by_name[lower_u(p.family)].push_back({ i, true });
        }
        if (!p.sec_family.empty()) private_by_name[lower_u(p.sec_family)].push_back({ i, true });
        if (!p.full.empty()) {
            std::string lf = lower_u(p.full);
            std::string lf31 = trunc_utf8_wchars(lf, 31);
            if (lf31 != lf) private_by_name[lf31].push_back({ i, false });
            private_by_name[std::move(lf)].push_back({ i, false });
        }
    }
    private_sets_generation = font_generation;
}
bool installed_family(const std::string &family, bool allow_unlock = false)
{
    if (installed_generation != font_generation) { installed_names.clear(); installed_generation = font_generation; }
    std::string l = lower(family);
    if (bool *hit = installed_names.find(l)) return *hit;
    sync_private_sets_locked();
    bool found = private_family_set.count(l) != 0;
    unsigned gen = font_generation;
    if (!found) {
        std::string fam_copy = family;
        gdi_unlock_scope u(allow_unlock);
        pthread_mutex_lock(&font_io_mu);
        FcPattern *pat = FcPatternCreate();
        FcPatternAddString(pat, FC_FAMILY, (const FcChar8 *)fam_copy.c_str());
        FcObjectSet *os = FcObjectSetBuild(FC_FAMILY, (char *)nullptr);
        FcFontSet *set = FcFontList(nullptr, pat, os);
        found = set && set->nfont > 0;
        if (set) FcFontSetDestroy(set);
        FcObjectSetDestroy(os); FcPatternDestroy(pat);
        pthread_mutex_unlock(&font_io_mu);
    }
    if (installed_generation != font_generation) { installed_names.clear(); installed_generation = font_generation; }
    if (gen == font_generation) installed_names.emplace(l, found);
    return found;
}
/* an East Asian font asked for by the name it has in its own language: the English one ('@' stays), which the lists here and the
 * answers have; unless there is a font with that very name only. Other names as they are. May drop the GDI lock. */
std::string english_name(const std::string &name)
{
    const size_t at = !name.empty() && name[0] == '@';
    if (name.size() == at || !(name[at] & 0x80)) return name;
    const std::string own = name.substr(at);
    tt::U16 own_w(own.c_str());
    const char *en = own_w.c_str() ? tt_ea_english((const char16_t *)own_w.c_str()) : nullptr;
    if (!en || (installed_family(own, true) && !installed_family(en, true))) return name;
    return (at ? "@" : "") + std::string(en);
}
/* the fontconfig family for a (substituted) face name: itself when installed, else its first
 * installed metric-compatible family, else empty (fontconfig's alias rules and the generic family) */
std::string installed_for(const std::string &face, bool allow_unlock = false)
{
    if (face.empty()) return {};
    if (installed_family(face, allow_unlock)) return face;
    std::string lf = lower(face);
    if (const char *const *m = metric_family(lf))
        for (; *m; m++) if (installed_family(*m, allow_unlock)) return *m;
    if (const char *const *m = script_fallback_family(lf))
        for (; *m; m++) if (installed_family(*m, allow_unlock)) return *m;
    return {};
}

/* HKLM\Software\Microsoft\Windows NT\CurrentVersion\FontSubstitutes ("Face" or "Face,charset" ->
 * "Face" or "Face,charset") and FontLink\SystemLink (face -> "FILE,Face[,scale]" lines), read like
 * Windows reads them: once, again only when the program changes its fonts. */
struct subst_entry { std::string to; int from_charset, to_charset; };
std::unordered_map<std::string, std::vector<subst_entry>> substitutes;   /* lower(from face) */
std::unordered_map<std::string, std::vector<std::string>> font_links;    /* lower(face) -> linked faces */
unsigned subst_generation;
typedef LONG (WINAPI *RegOpenKeyExW_t)(HANDLE, const WCHAR *, DWORD, DWORD, HANDLE *);
typedef LONG (WINAPI *RegCloseKey_t)(HANDLE);
template <class F> void enum_hklm_values(const char16_t *path, F fn)
{
    tt_reg_system reg_sys_;   /* the system's own lookup (titania.h) */
    auto open = GDI_TEXT_API("advapi32", "RegOpenKeyExW", RegOpenKeyExW_t);
    auto close = GDI_TEXT_API("advapi32", "RegCloseKey", RegCloseKey_t);
    HANDLE k;
    if (!open || !close || open((HANDLE)(LONG_PTR)(LONG)0x80000002, (const WCHAR *)path, 0, 0x20019 /* KEY_READ */, &k)) return;
    std::vector<tt_reg_item> items;
    LONG r = tt_reg_list_values(k, items);
    close(k);
    if (r != 0) return;
    std::u16string data;
    for (tt_reg_item &it : items) {
        tt_reg_counted_name(&it.name);
        size_t chars = it.data.size() / sizeof(char16_t);
        if (!tt::try_str_reset_resize(data, chars)) continue;
        if (chars) memcpy(&data[0], it.data.data(), chars * sizeof(char16_t));
        fn(std::u16string_view(it.name), it.type, std::u16string_view(data));
    }
}
std::string utf8_view(std::u16string_view s)
{
    if (s.empty() || s.size() > (size_t)(INT_MAX / 3)) return {};
    int need = tt_utf16_to_utf8((const WCHAR *)s.data(), (int)s.size(), nullptr, 0);
    if (need <= 0) return {};
    std::string out;
    size_t n = (size_t)need;
    if (n > out.capacity()) {
        size_t cap = n < 30 ? 30 : n, ab = 0;
        if (!tt::checked_add(cap, (size_t)1, &ab)) return {};
        void *volatile pr = malloc(ab);
        if (!pr) return {};
        free(pr);
    }
    out.resize(n);
    tt_utf16_to_utf8((const WCHAR *)s.data(), (int)s.size(), &out[0], need);
    return out;
}
/* "Face,charset" -> face and charset (-1 without one) */
void split_charset(const std::string &v, std::string *face, int *cs)
{
    size_t c = v.rfind(',');
    *cs = -1; *face = v;
    if (c != std::string::npos && c + 1 < v.size() && v.find_first_not_of("0123456789", c + 1) == std::string::npos) {
        *face = v.substr(0, c); *cs = atoi(v.c_str() + c + 1);
    }
    while (!face->empty() && face->back() == ' ') face->pop_back();
}
void load_substitutes()
{
    if (subst_generation == font_generation) return;
    subst_generation = font_generation;
    substitutes.clear(); font_links.clear();
    enum_hklm_values(u"Software\\Microsoft\\Windows NT\\CurrentVersion\\FontSubstitutes",
        [](std::u16string_view name, DWORD type, std::u16string_view data) {
            if (type != 1 /* REG_SZ */ && type != 2 /* REG_EXPAND_SZ */) return;
            subst_entry e; std::string from;
            size_t z = data.find(u'\0');
            if (z != std::u16string_view::npos) data = data.substr(0, z);
            split_charset(utf8_view(name), &from, &e.from_charset);
            split_charset(utf8_view(data), &e.to, &e.to_charset);
            if (!from.empty() && !e.to.empty()) substitutes[lower(from)].push_back(e);
        });
    enum_hklm_values(u"Software\\Microsoft\\Windows NT\\CurrentVersion\\FontLink\\SystemLink",
        [](std::u16string_view name, DWORD type, std::u16string_view data) {
            if (type != 7 /* REG_MULTI_SZ */ && type != 1 /* REG_SZ */) return;
            std::vector<std::string> &faces = font_links[lower(utf8_view(name))];
            for (size_t at = 0; at < data.size();) {   /* "FILE.TTF,Face Name[,scale,scale]" per string */
                size_t end = data.find(u'\0', at);
                if (end == std::u16string_view::npos) end = data.size();
                std::string line = utf8_view(data.substr(at, end - at));
                size_t c = line.find(',');
                if (c != std::string::npos) {
                    std::string face = line.substr(c + 1);
                    size_t c2 = face.find(',');
                    if (c2 != std::string::npos) face.resize(c2);
                    if (!face.empty()) faces.push_back(face);
                }
                at = end + 1;
            }
        });
}
/* the FontSubstitutes entry for a face and charset: exact charset first, then one without a charset
 * (and any charset for a DEFAULT_CHARSET request); empty when there is none */
std::string substitute(const std::string &face, int charset, int *to_charset)
{
    if (face.empty()) return {};
    load_substitutes();
    auto it = substitutes.find(lower(face));
    if (it == substitutes.end()) return {};
    const subst_entry *best = nullptr;
    for (const subst_entry &e : it->second) if (e.from_charset == charset) best = &e;
    if (!best) for (const subst_entry &e : it->second) if (e.from_charset == -1) best = &e;
    if (!best && charset == 1 /* DEFAULT_CHARSET */) best = &it->second.front();
    if (!best) return {};
    if (to_charset) *to_charset = best->to_charset;
    return best->to;
}
/* the faces SystemLink lists for a realized family: under its own name and under the Windows names
 * that map to it (Liberation Sans serves Arial, so Arial's links apply) */
std::vector<std::string> links_for(const std::string &family)
{
    load_substitutes();
    std::vector<std::string> out;
    if (font_links.empty()) return out;
    std::string l = lower(family);
    for (auto &k : font_links) {
        bool match = k.first == l;
        if (!match) if (const char *const *m = metric_family(k.first)) for (; *m; m++) if (lower(*m) == l) match = true;
        if (match) out.insert(out.end(), k.second.begin(), k.second.end());
    }
    return out;
}
int fc_weight(int weight) { return weight >= 700 ? FC_WEIGHT_BOLD : weight >= 600 ? FC_WEIGHT_DEMIBOLD : weight >= 500 ? FC_WEIGHT_MEDIUM : weight > 0 && weight <= 300 ? FC_WEIGHT_LIGHT : FC_WEIGHT_REGULAR; }
bool find_enum_fullname(const std::string &l, bool allow_family_match, std::string *path, int *index, bool allow_unlock = false);
/* the file for a family, weight and slant (private fonts first) */
bool find_file_uncached(const std::string &family, int weight, bool italic, int pitch, std::string *path, int *index, mem_font **mem, uint32_t need_char, bool allow_unlock = false)
{
    *mem = nullptr;
    if (!need_char) {   /* the program's fonts: the closest weight, then the right slant */
        std::string l = lower_u(family);
        sync_private_sets_locked();
        if (!l.empty() && !private_by_name.empty()) {
            const private_font *best = nullptr; int best_score = 0; size_t best_idx = 0;
            auto consider = [&](const std::string &key, bool fam_only) {
                auto it = private_by_name.find(key);
                if (it == private_by_name.end()) return;
                for (const private_ref &r : it->second) {
                    if (fam_only && !r.is_fam) continue;
                    const private_font &p = private_fonts[r.idx];
                    int score = abs(p.weight - (weight ? weight : 400)) + (p.italic != italic ? 1000 : 0) + (r.is_fam ? 0 : 10);
                    if (!best || score < best_score || (score == best_score && r.idx < best_idx)) {
                        best = &p; best_score = score; best_idx = r.idx;
                    }
                }
            };
            consider(l, false);
            std::string l31 = trunc_utf8_wchars(l, 31);
            if (l31 != l) consider(l31, true);
            if (best) { *path = best->path; *index = best->index; *mem = best->mem; return true; }
        }
        if (!l.empty() && find_enum_fullname(l, weight == 0 && !italic, path, index, allow_unlock)) return true;
    }
    std::string req_family = family.substr(!family.empty() && family[0] == '@');   /* the vertical face is in the same file */
    if (!need_char && weight == 0 && !italic) {
        std::string l = lower(req_family);
        auto strip_suffix = [&](const char *suf, int w, bool it) -> bool {
            size_t sl = strlen(suf);
            if (l.size() > sl && l.compare(l.size() - sl, sl, suf) == 0) {
                req_family.resize(req_family.size() - sl);
                if (w) weight = w;
                if (it) italic = true;
                return true;
            }
            return false;
        };
        if (!strip_suffix(" bold italic", 700, true) && !strip_suffix(" bold oblique", 700, true)) {
            if (!strip_suffix(" bold", 700, false) && !strip_suffix(" italic", 0, true))
                strip_suffix(" oblique", 0, true);
        }
    }
    /* the face itself, else its metric-compatible family, else fontconfig's alias; the generic
     * family of its pitch and family second (an unknown name falls back by FF_ROMAN etc.) */
    std::string fam = need_char ? req_family : installed_for(req_family, allow_unlock);
    if (fam.empty()) fam = family_for(req_family, pitch);
    std::string gen_fam = generic_for(pitch);
    std::string out_path;
    int out_idx = 0;
    bool ok = false;
    {
        gdi_unlock_scope u(allow_unlock);
        pthread_mutex_lock(&font_io_mu);
        FcPattern *pat = FcPatternCreate();
        FcPatternAddString(pat, FC_FAMILY, (const FcChar8 *)fam.c_str());
        if (lower(fam) != gen_fam) FcPatternAddString(pat, FC_FAMILY, (const FcChar8 *)gen_fam.c_str());
        FcPatternAddInteger(pat, FC_WEIGHT, fc_weight(weight));
        FcPatternAddInteger(pat, FC_SLANT, italic ? FC_SLANT_ITALIC : FC_SLANT_ROMAN);
        if ((pitch & 3) == 1) FcPatternAddInteger(pat, FC_SPACING, FC_MONO);
        FcPatternAddBool(pat, FC_SCALABLE, FcTrue);
        if (need_char) { FcCharSet *cs = FcCharSetCreate(); FcCharSetAddChar(cs, need_char); FcPatternAddCharSet(pat, FC_CHARSET, cs); FcCharSetDestroy(cs); }
        FcConfigSubstitute(nullptr, pat, FcMatchPattern);
        FcDefaultSubstitute(pat);
        FcResult res;
        FcPattern *m = FcFontMatch(nullptr, pat, &res);
        FcPatternDestroy(pat);
        if (m) {
            FcChar8 *file = nullptr; int idx = 0;
            ok = FcPatternGetString(m, FC_FILE, 0, &file) == FcResultMatch;
            if (ok) { out_path = (const char *)file; FcPatternGetInteger(m, FC_INDEX, 0, &idx); out_idx = idx; }
            FcPatternDestroy(m);
        }
        pthread_mutex_unlock(&font_io_mu);
    }
    if (ok) { *path = std::move(out_path); *index = out_idx; }
    return ok;
}
struct match { bool ok; std::string path; int index; mem_font *mem; };
const size_t max_matches = 4096;
GenCache<std::string, match, max_matches / 2> matches;
unsigned matches_generation;
bool find_file(const std::string &family, int weight, bool italic, int pitch, std::string *path, int *index, mem_font **mem, uint32_t need_char = 0, bool allow_unlock = false)
{
    if (matches_generation != font_generation) { matches.clear(); matches_generation = font_generation; }
    char tail[64]; snprintf(tail, sizeof tail, "\n%d\n%d\n%d\n%u", weight, italic ? 1 : 0, (pitch & 3) == 1 ? 1 : 0, need_char);
    std::string key = lower(family) + tail;
    match *hit = matches.find(key);
    if (!hit) {
        unsigned gen = font_generation;
        match m = { false, {}, 0, nullptr };
        m.ok = find_file_uncached(family, weight, italic, pitch, &m.path, &m.index, &m.mem, need_char, allow_unlock);
        if (matches_generation != font_generation) { matches.clear(); matches_generation = font_generation; }
        if (gen == font_generation) {
            hit = &matches.emplace(key, m);
        } else {
            if (!m.ok) return false;
            *path = m.path; *index = m.index; *mem = m.mem;
            return true;
        }
    }
    if (!hit->ok) return false;
    *path = hit->path; *index = hit->index; *mem = hit->mem;
    return true;
}
/* OpenType VDMX (Vertical Device Metrics) lookup for 1:1 device aspect ratio (Windows GDI uses bCharSet == 1).
 * When height_target > 0: picks largest yPelHeight with (yMax - yMin) <= height_target.
 * When height_target <= 0: looks up exact yPelHeight == ppem. */
bool vdmx_lookup(FT_Face face, int ppem, int height_target, int *out_ppem, int *out_ymax, int *out_ymin)
{
    FT_ULong len = 0;
    if (FT_Load_Sfnt_Table(face, FT_MAKE_TAG('V', 'D', 'M', 'X'), 0, nullptr, &len) || len < 6)
        return false;
    std::unique_ptr<uint8_t[]> buf(new (std::nothrow) uint8_t[len]);
    if (!buf || FT_Load_Sfnt_Table(face, FT_MAKE_TAG('V', 'D', 'M', 'X'), 0, buf.get(), &len)) return false;
    uint16_t num_ratios = tt_rd16_be(buf.get() + 4);
    size_t ratios_end = 6 + (size_t)num_ratios * 4;
    size_t offs_end = ratios_end + (size_t)num_ratios * 2;
    if (offs_end > len) return false;
    size_t group_off = 0;
    for (uint16_t i = 0; i < num_ratios; i++) {
        const uint8_t *r = buf.get() + 6 + (size_t)i * 4;
        if (r[0] != 1) continue;   /* Windows GDI matches bCharSet == 1 (non-zero default character set) */
        if ((r[1] == 0 && r[2] == 0 && r[3] == 0) || (r[1] == 1 && r[2] <= 1 && r[3] >= 1)) {
            group_off = tt_rd16_be(buf.get() + ratios_end + (size_t)i * 2);
            break;
        }
    }
    if (!group_off || group_off + 4 > len) return false;
    uint16_t recs = tt_rd16_be(buf.get() + group_off);
    if (group_off + 4 + (size_t)recs * 6 > len) return false;
    const uint8_t *vt = buf.get() + group_off + 4;
    if (height_target > 0) {
        bool found = false;
        int best_pel = 0, best_ymax = 0, best_ymin = 0;
        for (uint16_t i = 0; i < recs; i++) {
            uint16_t ypel = tt_rd16_be(vt + i * 6);
            int16_t ymax = (int16_t)tt_rd16_be(vt + i * 6 + 2);
            int16_t ymin = (int16_t)tt_rd16_be(vt + i * 6 + 4);
            int h = (int)ymax - (int)ymin;
            if (h == height_target) {
                if (out_ppem) *out_ppem = ypel;
                if (out_ymax) *out_ymax = ymax;
                if (out_ymin) *out_ymin = ymin;
                return true;
            }
            if (h < height_target) {
                found = true; best_pel = ypel; best_ymax = ymax; best_ymin = ymin;
            } else {
                if (found) {
                    if (out_ppem) *out_ppem = best_pel;
                    if (out_ymax) *out_ymax = best_ymax;
                    if (out_ymin) *out_ymin = best_ymin;
                    return true;
                }
                return false;   /* target is smaller than the smallest VDMX entry */
            }
        }
        return false;   /* target exceeds the largest VDMX entry: fall back to OS/2 scaling */
    }
    for (uint16_t i = 0; i < recs; i++) {
        uint16_t ypel = tt_rd16_be(vt + i * 6);
        if ((int)ypel == ppem) {
            if (out_ppem) *out_ppem = ypel;
            if (out_ymax) *out_ymax = (int16_t)tt_rd16_be(vt + i * 6 + 2);
            if (out_ymin) *out_ymin = (int16_t)tt_rd16_be(vt + i * 6 + 4);
            return true;
        }
        if ((int)ypel > ppem) break;
    }
    return false;
}
/* Canonical Win11 VDMX fallback for substituted Arial/Times New Roman when the Linux metric-compatible
 * substitute (Liberation Sans/Serif) lacks an SFNT VDMX table. */
void core_vdmx_entry(core_vdmx kind, int p, int *ymax, int *ymin)
{
    if (kind == VDMX_ARIAL) {
        if (p <= 16) {
            *ymax = (1854 * p + 2047) / 2048;
            *ymin = -((434 * p + 2047) / 2048 + (p == 9 ? 1 : 0));
        } else {
            *ymax = (int)lround(1845.0 * p / 2048.0);
            *ymin = -(int)lround(434.0 * p / 2048.0);
        }
    } else {
        *ymax = (1825 * p + 2047) / 2048;
        *ymin = -std::max(p >= 9 ? 3 : 2, (int)lround(476.0 * p / 2048.0));
    }
}
bool core_vdmx_lookup(core_vdmx kind, int ppem, int height_target, int *out_ppem, int *out_ymax, int *out_ymin)
{
    if (kind == VDMX_NONE) return false;
    if (height_target > 0) {
        bool found = false;
        int best_pel = 0, best_ymax = 0, best_ymin = 0;
        for (int p = 8; p <= 255; p++) {
            int ym = 0, yn = 0;
            core_vdmx_entry(kind, p, &ym, &yn);
            int h = ym - yn;
            if (h == height_target) {
                if (out_ppem) *out_ppem = p;
                if (out_ymax) *out_ymax = ym;
                if (out_ymin) *out_ymin = yn;
                return true;
            }
            if (h < height_target) {
                found = true; best_pel = p; best_ymax = ym; best_ymin = yn;
            } else {
                if (found) {
                    if (out_ppem) *out_ppem = best_pel;
                    if (out_ymax) *out_ymax = best_ymax;
                    if (out_ymin) *out_ymin = best_ymin;
                    return true;
                }
                return false;
            }
        }
        return false;
    }
    if (ppem < 8 || ppem > 255) return false;
    int ym = 0, yn = 0;
    core_vdmx_entry(kind, ppem, &ym, &yn);
    if (out_ppem) *out_ppem = ppem;
    if (out_ymax) *out_ymax = ym;
    if (out_ymin) *out_ymin = yn;
    return true;
}
void set_size(gdi_face_impl &f, int em, double xscale)
{
    f.em = em; f.xscale = xscale;
    tt::SysvScopedLock fl(f.file->mu);
    activate(f);
    if (!FT_IS_SCALABLE(f.face) && f.face->num_fixed_sizes > 0) {
        int best = 0;
        if (f.face->available_sizes) {
            int best_d = abs(f.face->available_sizes[0].height - em);
            for (int i = 1; i < f.face->num_fixed_sizes; i++) {
                int d = abs(f.face->available_sizes[i].height - em);
                if (d < best_d) { best_d = d; best = i; }
            }
        }
        FT_Select_Size(f.face, best);
    } else FT_Set_Pixel_Sizes(f.face, (FT_UInt)std::max(1L, lround(em * xscale)), (FT_UInt)std::max(1, em));
    FT_Size_Metrics &sm = f.face->size->metrics;
    TT_OS2 *os2 = (TT_OS2 *)FT_Get_Sfnt_Table(f.face, FT_SFNT_OS2);
    double scale = (double)em / std::max<int>(1, f.face->units_per_EM);
    int v_ymax = 0, v_ymin = 0;
    if (f.tahoma_metrics) {
        f.ascent = std::max(1, (int)lround(2049.0 * em / 2048.0));
        f.descent = std::max(0, (int)lround(423.0 * em / 2048.0));
        f.ext_leading = 0;
        f.avg_width = os2 && os2->xAvgCharWidth > 0 ? (int)lround(os2->xAvgCharWidth * scale * xscale) : 0;
    } else if (f.marlett_metrics) {
        f.ascent = std::max(1, em);
        f.descent = 0;
        f.ext_leading = 0;
        f.avg_width = std::max(1, (int)lround(em * xscale));
    } else if (vdmx_lookup(f.face, em, 0, nullptr, &v_ymax, &v_ymin) ||
               (f.vdmx_kind == VDMX_ARIAL && em == 9 && core_vdmx_lookup(f.vdmx_kind, em, 0, nullptr, &v_ymax, &v_ymin))) {
        f.ascent = std::max(1, v_ymax);
        f.descent = std::max(0, -v_ymin);
        TT_HoriHeader *hh = (TT_HoriHeader *)FT_Get_Sfnt_Table(f.face, FT_SFNT_HHEA);
        int gap = (os2 && hh && os2->usWinAscent + os2->usWinDescent > 0)
            ? (int)lround(std::max(0.0, (hh->Ascender - hh->Descender + hh->Line_Gap - (os2->usWinAscent + os2->usWinDescent)) * scale)) : 0;
        f.ext_leading = std::max(0, gap);
        f.avg_width = os2 && os2->xAvgCharWidth > 0 ? (int)lround(os2->xAvgCharWidth * scale * xscale) : 0;
    } else if (os2 && os2->usWinAscent + os2->usWinDescent > 0) {
        f.ascent = std::max(1, (int)lround(os2->usWinAscent * scale));
        f.descent = std::max(0, (int)lround(os2->usWinDescent * scale));
        TT_HoriHeader *hh = (TT_HoriHeader *)FT_Get_Sfnt_Table(f.face, FT_SFNT_HHEA);
        int gap = hh ? (int)lround(std::max(0.0, (hh->Ascender - hh->Descender + hh->Line_Gap - (os2->usWinAscent + os2->usWinDescent)) * scale)) : 0;
        f.ext_leading = std::max(0, gap);
        f.avg_width = os2->xAvgCharWidth > 0 ? (int)lround(os2->xAvgCharWidth * scale * xscale) : 0;
    } else {
        f.ascent = (int)((sm.ascender + 63) >> 6); f.descent = (int)((-sm.descender + 63) >> 6);
        f.ext_leading = 0;
    }
    f.max_width = (int)((sm.max_advance + 63) >> 6);
    if (!f.avg_width) {
        FT_UInt gi = FT_Get_Char_Index(f.face, 'x');
        if (gi && !FT_Load_Glyph(f.face, gi, FT_LOAD_DEFAULT)) f.avg_width = (int)((f.face->glyph->advance.x + 32) >> 6);
        else f.avg_width = std::max(1, em / 2);
    }
    if (f.synth_bold) { f.avg_width += 1; f.max_width += 1; }
}
/* a file at a size: shared, one more reference */
gdi_face *get_face(ft_file *file, int em, double xscale, bool mono, bool tahoma_metrics = false, bool synth_bold = false, bool synth_italic = false, bool vertical = false, bool marlett_metrics = false, core_vdmx vdmx_kind = VDMX_NONE, const std::string &alias_family = {}, const std::string &alias_style = {})
{
    face_key k = { file, em, xscale, mono, tahoma_metrics, marlett_metrics, vdmx_kind, synth_bold, synth_italic, vertical, {}, {} };
    if (!tt::try_str_reserve(k.alias_family, alias_family.size()) ||
        !tt::try_str_reserve(k.alias_style, alias_style.size()))
        return nullptr;
    k.alias_family = alias_family;
    k.alias_style = alias_style;
    auto it = faces.find(k);
    if (it != faces.end()) { it->second->refs++; return it->second; }
    gdi_face *f = new (std::nothrow) gdi_face();
    if (!f) return nullptr;
    file->refs++;
    if (!impl_init(f->main, file)) { delete f; return nullptr; }
    if (!tt::try_str_reserve(f->main.alias_family, alias_family.size()) ||
        !tt::try_str_reserve(f->main.alias_style, alias_style.size()) ||
        !tt::try_str_reserve(f->key.alias_family, alias_family.size()) ||
        !tt::try_str_reserve(f->key.alias_style, alias_style.size())) {
        impl_done(f->main); delete f; return nullptr;
    }
    f->main.mono_render = mono;
    f->main.tahoma_metrics = tahoma_metrics;
    f->main.marlett_metrics = marlett_metrics;
    f->main.vdmx_kind = vdmx_kind;
    f->main.synth_bold = synth_bold;
    f->main.synth_italic = synth_italic;
    f->main.vertical = vertical;
    f->main.alias_family = alias_family;
    f->main.alias_style = alias_style;
    if (vertical) { tt::SysvScopedLock fl(file->mu); load_vert_subst(f->main.face, f->main.vert_subst); }
    set_size(f->main, em, xscale);
    f->key.file = file; f->key.em = em; f->key.xscale = xscale; f->key.mono = mono;
    f->key.tahoma_metrics = tahoma_metrics; f->key.marlett_metrics = marlett_metrics;
    f->key.vdmx_kind = vdmx_kind; f->key.synth_bold = synth_bold; f->key.synth_italic = synth_italic;
    f->key.vertical = vertical;
    f->key.alias_family = alias_family;
    f->key.alias_style = alias_style;
    f->refs = 1;
    if (!tt::try_alloc_probe(sizeof(decltype(faces)::value_type) + 64u)) {
        impl_done(f->main); delete f; return nullptr;
    }
    faces.emplace(std::move(k), f);
    return f;
}
void release_face(gdi_face *f)
{
    if (--f->refs) return;
    faces.erase(f->key);
    for (auto &fb : f->fallback) if (fb.second) { impl_done(*fb.second); delete fb.second; }
    impl_done(f->main);
    delete f;
}
DWORD codepage_bits(FT_Face face);
uint32_t charset_bit_for(BYTE cs);
bool find_file_for_charset(BYTE charset, uint32_t need_bit, int weight, bool italic, int pitch, std::string *path, int *index);
struct raster_strike {
    const char *name;
    int weight, height, ascent, descent, int_leading, ext_leading, avg_w, max_w;
    BYTE def_char;
    bool fixed;
    BYTE family_bits;
};
const raster_strike kRasterStrikes[] = {
    { "MS Sans Serif", 400, 13, 11, 2, 2, 0,  5, 11, 0x81, false, 0x20 },
    { "MS Sans Serif", 400, 16, 13, 3, 3, 0,  7, 14, 0x81, false, 0x20 },
    { "MS Sans Serif", 400, 20, 16, 4, 4, 0,  8, 16, 0x81, false, 0x20 },
    { "MS Sans Serif", 400, 24, 19, 5, 6, 0,  9, 19, 0x81, false, 0x20 },
    { "MS Sans Serif", 400, 29, 23, 6, 5, 0, 12, 24, 0x81, false, 0x20 },
    { "MS Sans Serif", 400, 37, 29, 8, 5, 0, 16, 32, 0x81, false, 0x20 },
    { "MS Serif",      400, 10,  8, 2, 2, 0,  4,  8, 0x80, false, 0x10 },
    { "MS Serif",      400, 11,  9, 2, 2, 0,  5,  9, 0x80, false, 0x10 },
    { "MS Serif",      400, 13, 11, 2, 2, 0,  5, 11, 0x80, false, 0x10 },
    { "MS Serif",      400, 16, 13, 3, 3, 0,  6, 14, 0x80, false, 0x10 },
    { "MS Serif",      400, 19, 15, 4, 3, 0,  8, 18, 0x80, false, 0x10 },
    { "MS Serif",      400, 21, 16, 5, 3, 0,  9, 17, 0x80, false, 0x10 },
    { "MS Serif",      400, 27, 21, 6, 3, 0, 12, 23, 0x80, false, 0x10 },
    { "MS Serif",      400, 35, 27, 8, 3, 0, 16, 33, 0x80, false, 0x10 },
    { "Courier",       400, 13, 11, 2, 0, 0,  8,  8, 0x80, true,  0x30 },
    { "Courier",       400, 16, 13, 3, 0, 0,  9,  9, 0x80, true,  0x30 },
    { "Courier",       400, 20, 16, 4, 0, 0, 12, 12, 0x80, true,  0x30 },
    { "System",        700, 16, 13, 3, 3, 0,  7, 14, 0x80, false, 0x20 },
    { "Small Fonts",   400,  3,  2, 1, 0, 0,  1,  2, 0x80, false, 0x20 },
    { "Small Fonts",   400,  5,  4, 1, 1, 0,  3,  4, 0x80, false, 0x20 },
    { "Small Fonts",   400,  6,  5, 1, 1, 0,  3, 13, 0x80, false, 0x20 },
    { "Small Fonts",   400,  8,  7, 1, 1, 0,  4,  7, 0x80, false, 0x20 },
    { "Small Fonts",   400, 10,  8, 2, 2, 0,  4,  8, 0x80, false, 0x20 },
    { "Small Fonts",   400, 11,  9, 2, 2, 0,  5,  9, 0x80, false, 0x20 },
    { "Fixedsys",      400, 15, 12, 3, 3, 0,  8,  8, 0x80, true,  0x30 },
};
const raster_strike *find_raster_strike(const WCHAR *face, LONG lf_height, LONG lf_width, double sy, double sx, int *out_scale_x, int *out_scale_y)
{
    if (out_scale_x) *out_scale_x = 1;
    if (out_scale_y) *out_scale_y = 1;
    if (!face || !face[0]) return nullptr;
    tt::U8 u(face);
    if (!u.c_str()) return nullptr;
    std::string l = lower(u.c_str());
    const raster_strike *first = nullptr, *last = nullptr;
    for (const raster_strike &s : kRasterStrikes) {
        if (lower(s.name) == l) {
            if (!first) first = &s;
            last = &s;
        }
    }
    if (!first) return nullptr;
    if (lf_height == 0) {
        for (const raster_strike *p = first; p <= last; p++)
            if (p->height == 13 || p->height == 15 || p->height == 16) return p;
        return last;
    }
    bool em_mode = lf_height < 0;
    int target = std::max(1, (int)lround(std::abs((double)lf_height) * sy));
    auto metric = [&](const raster_strike *p) { return em_mode ? (p->height - p->int_leading) : p->height; };
    const raster_strike *best = first;
    for (const raster_strike *p = first; p <= last; p++) {
        if (metric(p) <= target) best = p;
    }
    int best_scale_y = 1;
    if (target > metric(last)) {
        if (first == last) {
            /* Single-size bitmap font (e.g. System): WinNT integer vertical scaling rule */
            int m = std::max(1, metric(first));
            int sc = (target + m - 1) / m;
            if (sc > 2 && sc * m - target > m / 4) sc--;
            else if (sc == 2 && sc * m - target > m / 4 - 1) sc--;
            best_scale_y = std::max(1, sc);
        } else {
            int best_diff = std::abs(metric(best) - target);
            for (const raster_strike *p = first; p <= last; p++) {
                int m = std::max(1, metric(p));
                int k = std::max(1, (target + m / 2) / m);
                int d = std::abs(m * k - target);
                if (d < best_diff) { best_diff = d; best = p; best_scale_y = k; }
            }
        }
    }
    int best_scale_x = best_scale_y;
    if (lf_width != 0) {
        double aw = std::abs((double)lf_width) * sx;
        best_scale_x = std::max(1, (int)lround(aw / std::max(1, best->avg_w)));
    }
    if (out_scale_x) *out_scale_x = best_scale_x;
    if (out_scale_y) *out_scale_y = best_scale_y;
    return best;
}
/* a LOGFONT at a DC scale -> a new reference to its face */
gdi_face *realize(const LOGFONTW_ &lf, double sy, double sx)
{
    tt::U8 name(lf.lfFaceName);
    const char *nm = name.c_str() ? name.c_str() : "";
    std::string path; int index = 0; mem_font *mem = nullptr;
    ft_file *file = nullptr;
    /* FontSubstitutes apply before matching (MS Shell Dlg -> Microsoft Sans Serif, Helvetica -> Arial) */
    std::string want = substitute(nm, lf.lfCharSet, nullptr);
    want = english_name(want.empty() ? nm : want);
    bool vertical = !want.empty() && want[0] == '@';
    std::string lwant = lower(want);
    std::string base_want = vertical ? want.substr(1) : want;
    std::string lbase = lower(base_want);
    bool full_bold = false, full_italic = false;
    auto strip_core_suf = [&](const char *suf, bool b, bool it) -> bool {
        size_t sl = strlen(suf);
        if (lbase.size() > sl && lbase.compare(lbase.size() - sl, sl, suf) == 0) {
            std::string cand = lbase.substr(0, lbase.size() - sl);
            if (canonical_core_family(cand)) {
                lbase = std::move(cand);
                base_want.resize(base_want.size() - sl);
                full_bold = b; full_italic = it;
                return true;
            }
        }
        return false;
    };
    if (!strip_core_suf(" bold italic", true, true)) {
        if (!strip_core_suf(" bold", true, false)) strip_core_suf(" italic", false, true);
    }
    const char *core_canon = canonical_core_family(lbase);
    bool core_sub = (core_canon != nullptr) && !installed_family(base_want, true);
    bool tahoma_metrics = ((lbase == "tahoma" || lbase == "microsoft sans serif") && core_sub);
    bool marlett_metrics = (lwant == "marlett" && !installed_family(want, true));
    core_vdmx vdmx_kind = (core_sub && lbase == "arial") ? VDMX_ARIAL : (core_sub && lbase == "times new roman") ? VDMX_TIMES : VDMX_NONE;
    bool single_style = (lwant == "wingdings" || lwant == "webdings" || lwant == "symbol" || lwant == "marlett") && !installed_family(want, true);
    bool raster_req = lf.lfOutPrecision != 7 /* OUT_TT_ONLY_PRECIS */ && (lwant == "system" || lwant == "fixedsys" || lwant == "terminal" || lwant == "small fonts" || lwant == "ms sans serif" || lwant == "ms serif" || lwant == "courier");
    int match_weight = (single_style || raster_req) ? 400 : (full_bold && !lf.lfWeight ? 700 : lf.lfWeight);
    bool match_italic = (single_style || raster_req || tahoma_metrics) ? false : (lf.lfItalic != 0 || full_italic);
    const std::string &find_name = core_sub ? base_want : want;
    if (find_file(find_name, match_weight, match_italic, lf.lfPitchAndFamily, &path, &index, &mem, 0, true)) file = open_file(path, index, mem, true);
    if (!file && vertical && !core_sub && find_file(want.substr(1), match_weight, match_italic, lf.lfPitchAndFamily, &path, &index, &mem, 0, true)) file = open_file(path, index, mem, true);
    if (!file && find_file("sans-serif", match_weight, match_italic, 0, &path, &index, &mem, 0, true)) file = open_file(path, index, mem, true);
    /* unnamed font (or unknown fallback family with explicit non-Latin charset): pick an installed face covering it */
    bool explicit_script_cs = lf.lfCharSet != 0 && lf.lfCharSet != 1 && lf.lfCharSet != 2 && lf.lfCharSet != 255;
    bool charset_fallback = (want.empty() && lf.lfCharSet != 1 /* DEFAULT_CHARSET */) ||
                            (!want.empty() && explicit_script_cs && !core_sub && !raster_req &&
                             !installed_family(base_want, true) && !metric_family(lbase) && !script_fallback_family(lbase));
    if (charset_fallback) {
        uint32_t need_bit = charset_bit_for(lf.lfCharSet);
        bool has_bit = false;
        if (need_bit && file) { tt::SysvScopedLock fl(file->mu); has_bit = (codepage_bits(file->face) & need_bit) != 0; }
        if (need_bit && !has_bit) {
            std::string cpath; int cidx = 0;
            if (find_file_for_charset(lf.lfCharSet, need_bit, lf.lfWeight, lf.lfItalic != 0, lf.lfPitchAndFamily, &cpath, &cidx)) {
                if (ft_file *cf = open_file(cpath, cidx, nullptr, true)) {
                    if (file) release_file(file);
                    file = cf;
                }
            }
        }
    }
    if (!file) return nullptr;
    FT_Face face = file->face;
    int rscale_x = 1, rscale_y = 1;
    const raster_strike *rs = raster_req ? find_raster_strike(lf.lfFaceName, lf.lfHeight, lf.lfWidth, sy, sx, &rscale_x, &rscale_y) : nullptr;
    bool face_bold = false, face_italic = false;
    int em = 1;
    {
        tt::SysvScopedLock fl(file->mu);
        TT_OS2 *ros2 = (TT_OS2 *)FT_Get_Sfnt_Table(face, FT_SFNT_OS2);
        face_bold = (face->style_flags & FT_STYLE_FLAG_BOLD) || (ros2 && ros2->usWeightClass >= 550) || (tahoma_metrics && match_weight >= 550);
        face_italic = (face->style_flags & FT_STYLE_FLAG_ITALIC) != 0;
        if (!rs) {
            if (lf.lfHeight < 0) {
                double emd = -(double)lf.lfHeight * sy;
                em = emd >= 65535.5 || !(emd == emd) ? 1 : std::max(1, (int)lround(emd));
            } else {
                double cell = lf.lfHeight ? (double)lf.lfHeight * sy : 16;
                int v_ppem = 0;
                if (marlett_metrics) {
                    em = cell >= 65535.5 || !(cell == cell) ? 1 : std::max(1, (int)lround(cell));
                } else if (!tahoma_metrics && cell >= 1.0 && cell < 65535.5 &&
                           (vdmx_lookup(face, 0, (int)lround(cell), &v_ppem, nullptr, nullptr) ||
                            core_vdmx_lookup(vdmx_kind, 0, (int)lround(cell), &v_ppem, nullptr, nullptr)) && v_ppem > 0) {
                    em = v_ppem;
                } else {
                    double units = tahoma_metrics ? (2472.0 * face->units_per_EM / 2048.0)
                        : (ros2 && ros2->usWinAscent + ros2->usWinDescent ? ros2->usWinAscent + ros2->usWinDescent : face->height ? face->height : face->units_per_EM);
                    double emd = cell * (double)face->units_per_EM / units;
                    em = emd >= 65535.5 || !(emd == emd) ? 1 : std::max(1, (int)lround(emd));
                    if (em > 1 && lround(units * em / (double)face->units_per_EM) > lround(cell)) em--;
                }
            }
        }
    }
    bool synth_bold = (lf.lfWeight >= 550) && (rs ? (rs->weight < 550) : (raster_req || !face_bold));
    bool synth_italic = (lf.lfItalic != 0) && (raster_req || !face_italic);
    std::string alias_family, alias_style;
    if (core_sub && !raster_req) {
        alias_family = core_canon;
        bool ab = face_bold;
        bool ai = tahoma_metrics ? false : face_italic;
        alias_style = ab ? (ai ? "Bold Italic" : "Bold") : (ai ? "Italic" : "Regular");
    }
    if (rs) {
        em = std::max(1, (rs->height - rs->int_leading) * rscale_y);
        bool mono = lf.lfQuality == 3;
        gdi_face *f = get_face(file, em, (double)rscale_x / (double)rscale_y, mono, false, synth_bold, synth_italic, false);
        release_file(file);
        return f;
    }
    bool mono = lf.lfQuality == 3;   /* NONANTIALIASED_QUALITY */
    gdi_face *f = get_face(file, em, 1, mono, tahoma_metrics, synth_bold, synth_italic, vertical, marlett_metrics, vdmx_kind, alias_family, alias_style);
    double aw = lf.lfWidth < 0 ? -(double)lf.lfWidth : (double)lf.lfWidth;
    if (f && aw > 0 && aw * sx <= 65535 && aw * sx < 100.0 * (f->main.ascent + f->main.descent) && f->main.avg_width > 0) {   /* Win11: >100:1 stretch ignored */
        gdi_face *w = get_face(file, em, aw * sx / f->main.avg_width, mono, tahoma_metrics, synth_bold, synth_italic, vertical, marlett_metrics, vdmx_kind, alias_family, alias_style);
        release_face(f);
        f = w;
    }
    release_file(file);
    return f;
}
/* the request cache: the LOGFONT fields that matching and sizing read (face names compare ASCII
 * case-insensitively, like fontconfig's family names) and the DC scale */
struct request { std::string key; gdi_face *face; };
std::list<request> lru;
std::unordered_map<std::string, std::list<request>::iterator> requests;
unsigned requests_generation;
const size_t max_requests = 256;
std::string request_key(const LOGFONTW_ &lf, double sy, double sx)
{
    struct { double sy, sx; LONG height, width, weight; BYTE italic, charset, mono, pitch, out_prec; WCHAR face[32]; } k;
    memset(&k, 0, sizeof k);
    k.sy = sy; k.sx = sx; k.height = lf.lfHeight; k.width = lf.lfWidth; k.weight = lf.lfWeight;
    k.italic = lf.lfItalic ? 1 : 0; k.charset = lf.lfCharSet; k.mono = lf.lfQuality == 3; k.pitch = lf.lfPitchAndFamily;
    k.out_prec = lf.lfOutPrecision == 7 /* OUT_TT_ONLY_PRECIS */ ? 1 : 0;
    for (int i = 0; i < 31 && lf.lfFaceName[i]; i++) { WCHAR c = lf.lfFaceName[i]; k.face[i] = c >= 'A' && c <= 'Z' ? (WCHAR)(c + 32) : c; }
    return std::string((const char *)&k, sizeof k);
}
void flush_requests()
{
    for (request &r : lru) release_face(r.face);
    lru.clear(); requests.clear();
}
gdi_face *resolve(const LOGFONTW_ &lf, double sy, double sx)
{
    if (requests_generation != font_generation) { flush_requests(); requests_generation = font_generation; }
    std::string key = request_key(lf, sy, sx);
    auto it = requests.find(key);
    if (it != requests.end()) { lru.splice(lru.begin(), lru, it->second); return it->second->face; }
    gdi_face *f = realize(lf, sy, sx);
    if (!f) return nullptr;
    if (requests_generation != font_generation) { flush_requests(); requests_generation = font_generation; }
    auto it2 = requests.find(key);
    if (it2 != requests.end()) { release_face(f); lru.splice(lru.begin(), lru, it2->second); return it2->second->face; }
    lru.push_front({ key, f });
    requests[key] = lru.begin();
    while (lru.size() > max_requests) { requests.erase(lru.back().key); release_face(lru.back().face); lru.pop_back(); }
    return f;
}
static inline __attribute__((always_inline)) bool forces_mono(const gdi_dc *dc) { return dc && !dc->mf && dc->surface && dc->surface->bpp <= 8; }
static WINAPI __attribute__((noinline, cold)) void dc_scale_xy_slow(const gdi_dc *dc, double *sy, double *sx)
{
    *sy = gdi_scale_y(dc);
    *sx = gdi_scale_x(dc);
}
/* the font as already realized at the DC's scale, else NULL (reads only: also under the shared GDI lock) */
WINAPI TT_NOSP font_cache *realized_at(gdi_font *font, const gdi_dc *dc)
{
    font_cache *base = static_cast<font_cache *>(font->sized_data);
    uint8_t n = font->sized_n;
    if (!n) return nullptr;
    double sy = 1.0, sx = 1.0;
    if (dc) {
        if (__builtin_expect(dc->s.mapmode == 1 && dc->s.world.m12 == 0.0 && dc->s.world.m21 == 0.0, 1)) {
            sy = fabs(dc->s.world.m22);
            sx = fabs(dc->s.world.m11);
        } else {
            dc_scale_xy_slow(dc, &sy, &sx);
        }
    }
    bool force_mono = forces_mono(dc);
    for (uint8_t i = 0; i < n; i++)
        if (base[i].sy == sy && base[i].sx == sx && base[i].mono == force_mono) return &base[i];
    return nullptr;
}
/* the face for a font at the DC's scale */
gdi_face *face_for(gdi_font *font, gdi_dc *dc)
{
    pthread_once(&ft_once, ft_init);
    if (font_cache *c = realized_at(font, dc)) return c->face;
    double sy = dc ? gdi_scale_y(dc) : 1, sx = dc ? gdi_scale_x(dc) : 1;
    bool force_mono = forces_mono(dc);
    HGDIOBJ font_h = font->handle;
    LOGFONTW_ lf = font->lf;
    if (force_mono) lf.lfQuality = 3 /* NONANTIALIASED_QUALITY */;
    gdi_face *f = resolve(lf, sy, sx);
    if (!f) return nullptr;
    if (gdi_get(font_h, G_FONT) != font) return nullptr;
    std::vector<font_cache> &cache = sized[font];
    for (const font_cache &c : cache) if (c.sy == sy && c.sx == sx && c.mono == force_mono) return c.face;
    f->refs++;
    /* a few scales per font: zooming (SetWorldTransform, MM_ANISOTROPIC) makes a new one per step, and each held a
     * face and its glyphs for the font's life (the request cache above still keeps the recent ones) */
    if (cache.size() >= 8) {
        release_face(cache.front().face);
        cache.erase(cache.begin());
        font->sized_data = cache.data();
        font->sized_n = (uint8_t)cache.size();
    }
    cache.push_back({ sy, sx, force_mono, f });
    font->sized_data = cache.data();
    font->sized_n = (uint8_t)cache.size();
    return f;
}
struct face_pin {
    gdi_face *f = nullptr;
    explicit face_pin(gdi_face *face) : f(face) { if (f) f->refs++; }
    ~face_pin() { if (f) release_face(f); }   /* caller holds gdi_lock */
    face_pin(const face_pin &) = delete;
    face_pin &operator=(const face_pin &) = delete;
};
gdi_face_impl *fallback_for(gdi_face *f, uint32_t ch, bool allow_unlock = false, bool *unlocked = nullptr)
{
    uint32_t block = ch >> 8;
    auto it = f->fallback.find(block);
    if (it != f->fallback.end()) return it->second;
    bool can_unlock = allow_unlock && tt_gdi_lock_depth() == 1;
    face_pin pin(can_unlock ? f : nullptr);
    if (can_unlock && unlocked) *unlocked = true;
    std::string family = f->main.family;
    std::string main_path = f->main.path;
    bool mono = f->main.mono_render;
    int em = f->main.em;
    double xscale = f->main.xscale;
    std::string path; int index = 0; mem_font *mem = nullptr;
    ft_file *chosen = nullptr;
    /* FontLink\SystemLink first: the first linked face that is installed and has the character */
    std::vector<std::string> links = links_for(family);
    for (const std::string &l : links) {
        std::string fam = installed_for(l, can_unlock);
        if (fam.empty() || !find_file(fam, 400, false, 0, &path, &index, &mem, 0, can_unlock) || path == main_path) continue;
        ft_file *file = open_file(path, index, mem, can_unlock);
        if (!file) continue;
        bool has_ch = false;
        { tt::SysvScopedLock fl(file->mu); has_ch = FT_Get_Char_Index(file->face, ch) != 0; }
        if (has_ch) { chosen = file; break; }
        release_file(file);
    }
    if (!chosen) {
        mem = nullptr;
        if (find_file(family, 400, false, 0, &path, &index, &mem, ch, can_unlock) && path != main_path)
            chosen = open_file(path, index, nullptr, can_unlock);
    }
    if (can_unlock) {
        auto it2 = f->fallback.find(block);
        if (it2 != f->fallback.end()) {
            if (chosen) release_file(chosen);
            return it2->second;
        }
    }
    gdi_face_impl *fb = nullptr;
    if (chosen) {
        fb = new (std::nothrow) gdi_face_impl();
        if (fb && impl_init(*fb, chosen)) { fb->mono_render = mono; set_size(*fb, em, xscale); }
        else { if (!fb) release_file(chosen); delete fb; fb = nullptr; }
    }
    f->fallback[block] = fb;
    return fb;
}
glyph rasterize_glyph(ft_file *file, FT_Size size, bool mono_render, bool synth_bold, FT_UInt gi)
{
    glyph g;
    tt::SysvScopedLock fl(file->mu);
    FT_Face face = file->face;
    if (face->size != size) FT_Activate_Size(size);
    int flags = FT_LOAD_DEFAULT | (mono_render ? FT_LOAD_TARGET_MONO : FT_LOAD_TARGET_NORMAL);
    if (FT_Load_Glyph(face, gi, flags)) return g;
    FT_GlyphSlot s = face->glyph;
    g.adv = (int)((s->advance.x + 32) >> 6) + (synth_bold ? 1 : 0);
    /* glyph bitmaps beyond 4096 x 4096 pixels (a 65535 ppem font, or one scaled up by a world
     * transform) are not rendered: the metrics stay, the memory does not run out (it aborted) */
    if ((double)((s->metrics.width >> 6) + 2) * (double)((s->metrics.height >> 6) + 2) > 4096.0 * 4096.0) return g;
    /* blank (a space): FreeType's mono renderer would give it a 1x1 bitmap, which ABC widths and the touched rect count as ink */
    if (s->format == FT_GLYPH_FORMAT_OUTLINE && !s->outline.n_contours) return g;
    if (FT_Render_Glyph(s, mono_render ? FT_RENDER_MODE_MONO : FT_RENDER_MODE_NORMAL)) return g;
    FT_Bitmap &b = s->bitmap;
    g.left = s->bitmap_left; g.top = s->bitmap_top; g.w = (int)b.width; g.h = (int)b.rows;
    g.mono = b.pixel_mode == FT_PIXEL_MODE_MONO;
    g.pitch = g.w;
    size_t nbits = (size_t)g.w * (size_t)g.h;
    if (!tt::try_vec_grow(g.bits, nbits)) { g.w = g.h = g.pitch = 0; return g; }
    g.bits.resize(nbits);
    for (int y = 0; y < g.h; y++)
        for (int x = 0; x < g.w; x++) {
            const uint8_t *row = b.buffer + (long)y * b.pitch;
            g.bits[(size_t)y * g.w + x] = g.mono ? (((row[x / 8] >> (7 - x % 8)) & 1) ? 255 : 0) : row[x];
        }
    return g;
}
const glyph &render(gdi_face_impl &f, FT_UInt gi, gdi_face *unlock_owner = nullptr, bool *unlocked = nullptr)
{
    if (const glyph *g = f.glyphs.find(gi)) return *g;
    ft_file *file = f.file;
    FT_Size size = f.size;
    bool mono_render = f.mono_render;
    bool synth_bold = f.synth_bold;
    glyph tmp;
    if (unlock_owner && tt_gdi_lock_depth() == 1) {
        face_pin pin(unlock_owner);
        if (unlocked) *unlocked = true;
        {
            gdi_unlock_scope u;
            tmp = rasterize_glyph(file, size, mono_render, synth_bold, gi);
        }
        if (const glyph *g2 = f.glyphs.find(gi)) return *g2;
    } else {
        tmp = rasterize_glyph(file, size, mono_render, synth_bold, gi);
    }
    return f.glyphs.emplace(gi, std::move(tmp));
}
/* a character: the face that has it and the glyph index */
gdi_face_impl *char_face(gdi_face *f, uint32_t ch, FT_UInt *gi, bool allow_unlock = false, bool *unlocked = nullptr)
{
    if (const char_hit *hit = f->chars.find(ch)) { *gi = hit->gi; return hit->who; }
    gdi_face_impl *who = &f->main;   /* without a fallback: .notdef */
    { tt::SysvScopedLock fl(f->main.file->mu); *gi = FT_Get_Char_Index(f->main.face, ch); }
    if (!*gi && ch >= 0x20)
        if (gdi_face_impl *fb = fallback_for(f, ch, allow_unlock, unlocked)) {
            tt::SysvScopedLock fl(fb->file->mu);
            if (FT_UInt g = FT_Get_Char_Index(fb->face, ch)) { *gi = g; who = fb; }
        }
    if (const char_hit *hit2 = f->chars.find(ch)) { *gi = hit2->gi; return hit2->who; }
    f->chars.emplace(ch, char_hit{ who, *gi });
    return who;
}
uint32_t next_char(const WCHAR *s, int n, int *i)
{
    uint32_t c = s[*i];
    if (c >= 0xD800 && c < 0xDC00 && *i + 1 < n && s[*i + 1] >= 0xDC00 && s[*i + 1] < 0xE000) { c = 0x10000 + ((c - 0xD800) << 10) + (s[*i + 1] - 0xDC00); (*i)++; }
    (*i)++;
    return c;
}
/* per-character device advances (one entry per UTF-16 unit; the second half of a pair gets 0) */
}
static WINAPI TT_NOSP UINT font_cp_from_charset(BYTE cs);
static WINAPI UINT cp_char_to_u16(UINT cp, UINT c);
namespace {
/* A text call runs under the exclusive GDI lock, which fills the caches (dropping the lock to rasterize when unlocked is
 * given), or 'shared' (text_shared below): next to other threads' calls, only reading them. */
struct text_mode { bool shared = false; bool *unlocked = nullptr; };
/* the glyph drawn for the character or glyph index at s[*i] (rcp: a raster font's glyph indexes are characters of that
 * code page); NULL: not cached, in shared mode only */
const glyph *next_glyph(gdi_face *f, const WCHAR *s, int n, int *i, bool glyph_indices, UINT rcp, const text_mode &mode)
{
    gdi_face_impl *fi = &f->main; FT_UInt gi;
    if (glyph_indices && !rcp) gi = s[(*i)++];
    else {
        uint32_t c = glyph_indices ? cp_char_to_u16(rcp, s[(*i)++]) : next_char(s, n, i);
        if (mode.shared) {
            const char_hit *hit = f->chars.peek(c);
            if (!hit) return nullptr;
            fi = hit->who; gi = hit->gi;
        } else fi = char_face(f, c, &gi, mode.unlocked != nullptr, mode.unlocked);
    }
    return mode.shared ? fi->glyphs.peek(gi) : &render(*fi, gi, mode.unlocked ? f : nullptr, mode.unlocked);
}
/* false: a glyph is not cached, in shared mode only */
bool advances(double sx, int charextra, int break_count, int break_extra, gdi_face *f, const WCHAR *s, int n, bool glyph_indices, int *out, UINT rcp, const text_mode &mode = {}, const glyph **out_gls = nullptr)
{
    for (int i = 0; i < n; i++) out[i] = 0;
    double extra_acc = 0.0;
    int prev_extra = 0;
    for (int i = 0; i < n; ) {
        int at = i;
        const glyph *gl = next_glyph(f, s, n, &i, glyph_indices, rcp, mode);
        if (!gl) return false;
        if (out_gls) {
            out_gls[at] = gl;
            for (int k = at + 1; k < i; k++) out_gls[k] = nullptr;
        }
        extra_acc += charextra * sx;
        int cur_extra = (int)lround(extra_acc);
        out[at] = gl->adv + (cur_extra - prev_extra);
        prev_extra = cur_extra;
    }
    if (break_count > 0 && break_extra) {   /* SetTextJustification */
        FT_UInt sp_gi = 0;
        if (glyph_indices && !rcp) { tt::SysvScopedLock fl(f->main.file->mu); sp_gi = FT_Get_Char_Index(f->main.face, ' '); }
        auto is_brk = [&](WCHAR ch) -> bool {
            return (glyph_indices && !rcp) ? (sp_gi && ch == sp_gi) : (ch == ' ');
        };
        int breaks = 0;
        for (int i = 0; i < n; i++) if (is_brk(s[i])) breaks++;
        int left = (int)lround(break_extra * sx);
        for (int i = 0, k = 0; i < n && k < breaks; i++) if (is_brk(s[i])) { int add = left / (breaks - k); out[i] += add; left -= add; k++; }
    }
    return true;
}
int dev_to_log_x(gdi_dc *dc, double v) { double s = gdi_scale_x(dc); return (int)lround(s ? v / s : v); }
int dev_to_log_y(gdi_dc *dc, double v) { double s = gdi_scale_y(dc); return (int)lround(s ? v / s : v); }
}

void gdi_text_init(void) { pthread_once(&ft_once, ft_init); }

/* C:\windows\Fonts holds the host's font files (symlinks, flat as on Windows): programs with their own
 * font stack (fontconfig/FreeType in GTK apps, games reading .ttf files) look there. Synced when the
 * folder is missing or older than the host font directories. */
extern "C++" void tt_fonts_dir_sync(void)
{
    tt::Malloc<char> dir((char *)malloc(4096));
    if (!dir) return;
    tt_prefix_path(dir.get(), 4096, NULL, "drive_c/windows/Fonts");   /* the prefix's case (audit 11.1) */
    if (!*dir) return;
    struct stat st;
    bool have = !stat(dir.get(), &st);
    time_t newest = 0;
    const char *home = getenv("HOME");
    std::string hosts[] = { "/usr/share/fonts", "/usr/local/share/fonts", home ? std::string(home) + "/.local/share/fonts" : "", home ? std::string(home) + "/.fonts" : "" };
    /* Titania's own Liberation fonts, then Proton's metric-compatible arial.ttf, times.ttf, msgothic.ttc ...: the first
     * of a name stays */
    std::string own[] = { tt_bundled_path("fonts"), tt_proton_fonts_dir() };
    for (auto &h : hosts) { struct stat hs; if (!h.empty() && !stat(h.c_str(), &hs) && hs.st_mtime > newest) newest = hs.st_mtime; }
    for (auto &pf : own) { struct stat ps; if (!pf.empty() && !stat(pf.c_str(), &ps) && ps.st_mtime > newest) newest = ps.st_mtime; }
    if (have && st.st_mtime >= newest) return;
    mkdir(dir.get(), 0755);
    int linked = 0;
    for (auto &pf : own) if (!pf.empty()) if (DIR *d = opendir(pf.c_str())) {
        while (dirent *e = readdir(d)) {
            const char *ext = strrchr(e->d_name, '.');
            if (!ext || (strcasecmp(ext, ".ttf") && strcasecmp(ext, ".ttc") && strcasecmp(ext, ".otf"))) continue;
            std::string link = std::string(dir.get()) + "/" + e->d_name, target = pf + "/" + e->d_name;
            if (!symlink(target.c_str(), link.c_str())) linked++;
        }
        closedir(d);
    }
    FcConfig *cfg = FcInitLoadConfigAndFonts();
    if (!cfg) return;
    FcPattern *pat = FcPatternCreate();
    FcObjectSet *os = FcObjectSetBuild(FC_FILE, (char *)nullptr);
    FcFontSet *set = FcFontList(cfg, pat, os);
    for (int i = 0; set && i < set->nfont; i++) {
        FcChar8 *file = nullptr;
        if (FcPatternGetString(set->fonts[i], FC_FILE, 0, &file) != FcResultMatch) continue;
        const char *f = (const char *)file, *base = strrchr(f, '/');
        base = base ? base + 1 : f;
        const char *ext = strrchr(base, '.');
        if (!ext || (strcasecmp(ext, ".ttf") && strcasecmp(ext, ".otf") && strcasecmp(ext, ".ttc") && strcasecmp(ext, ".otc"))) continue;
        std::string link = std::string(dir.get()) + "/" + base;
        if (!symlink(f, link.c_str())) linked++;   /* existing names (duplicates, earlier syncs) stay */
    }
    if (set) FcFontSetDestroy(set);
    FcObjectSetDestroy(os); FcPatternDestroy(pat); FcConfigDestroy(cfg);
    utimes(dir.get(), nullptr);
    TT_TRACE("fonts: %d host fonts linked into C:\\windows\\Fonts\n", linked);
}
void gdi_font_destroy(gdi_font *f)
{
    f->sized_data = nullptr;
    f->sized_n = 0;
    auto it = sized.find(f);
    if (it == sized.end()) return;
    for (font_cache &c : it->second) release_face(c.face);
    sized.erase(it);
}

/* ------------------------------------------------------------------ fonts */

/* names: the ENUMLOGFONTEXW tail (elfFullName, elfStyle, elfScript) of CreateFontIndirectEx, or null */
static WINAPI HGDIOBJ create_font(const LOGFONTW_ *lf, const WCHAR *names)
{
    if (!lf) return nullptr;
    static void *gso_slot;
    tt_cached_builtin(&gso_slot, "gdi32", "GetStockObject");
    gdi_font *f = new (std::nothrow) gdi_font();
    if (!f) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    f->type = G_FONT; f->lf = *lf;
    f->face_last = f->lf.lfFaceName[31];
    f->lf.lfFaceName[31] = 0;
    if (names) memcpy(f->elf_names, names, sizeof f->elf_names);   /* kept as given, unterminated too (Win11) */
    return gdi_add(f);
}
static WINAPI __attribute__((no_stack_protector)) HGDIOBJ tt_CreateFontIndirectW(const LOGFONTW_ *lf)
{
    LOGFONTW_ snap;
    if (!lf || !tt_peek_copy(&snap, lf, sizeof snap)) return nullptr;
    return create_font(&snap, nullptr);
}
typedef struct { LONG l[5]; BYTE b[8]; char face[32]; } LOGFONTA_;
static WINAPI LOGFONTW_ lf_from_a(const LOGFONTA_ *a)
{
    LOGFONTW_ w; memcpy(&w, a, 28);
    memset(w.lfFaceName, 0, sizeof w.lfFaceName);
    size_t len = strnlen(a->face, sizeof a->face);
    if (len) {
        tt_acp_to_utf16(a->face, (int)len, w.lfFaceName, 32);   /* the ANSI code page */
        w.lfFaceName[31] = 0;
    }
    return w;
}
static WINAPI __attribute__((no_stack_protector)) HGDIOBJ tt_CreateFontIndirectA(const LOGFONTA_ *lf)
{
    LOGFONTA_ snap;
    if (!lf || !tt_peek_copy(&snap, lf, sizeof snap)) return nullptr;
    LOGFONTW_ w = lf_from_a(&snap);
    return create_font(&w, nullptr);
}
/* ENUMLOGFONTEXDVW/A: LOGFONT, elfFullName[64], elfStyle[32], elfScript[32], DESIGNVECTOR */
static WINAPI __attribute__((no_stack_protector)) HGDIOBJ tt_CreateFontIndirectExW(const void *elf)
{
    if (!elf) return nullptr;
    LOGFONTW_ lf;
    WCHAR names[128];
    if (!tt_peek_copy(&lf, elf, sizeof lf) ||
        !tt_peek_copy(names, (const char *)elf + sizeof(LOGFONTW_), sizeof names))
        return nullptr;
    return create_font(&lf, names);
}
static WINAPI HGDIOBJ tt_CreateFontIndirectExA(const void *elf)
{
    if (!elf) return nullptr;
    LOGFONTA_ lfa;
    char anames[128];
    if (!tt_peek_copy(&lfa, elf, sizeof lfa) ||
        !tt_peek_copy(anames, (const char *)elf + sizeof(LOGFONTA_), sizeof anames))
        return nullptr;
    WCHAR names[128] = {};
    static const int caps[3] = { 64, 32, 32 };
    for (int i = 0, off = 0; i < 3; off += caps[i++]) {   /* the ANSI names, terminated like lfFaceName */
        size_t len = strnlen(anames + off, (size_t)caps[i]);
        if (len) tt_acp_to_utf16(anames + off, (int)len, names + off, caps[i]);
        names[off + caps[i] - 1] = 0;
    }
    LOGFONTW_ w = lf_from_a(&lfa);
    return create_font(&w, names);
}
static WINAPI HGDIOBJ tt_CreateFontW(int h, int w, int esc, int orient, int weight, DWORD italic, DWORD underline, DWORD strike, DWORD charset,
                                    DWORD outprec, DWORD clipprec, DWORD quality, DWORD pitch, LPCWSTR face)
{
    LOGFONTW_ lf = {};
    lf.lfHeight = h; lf.lfWidth = w; lf.lfEscapement = esc; lf.lfOrientation = orient; lf.lfWeight = weight;
    lf.lfItalic = (BYTE)italic; lf.lfUnderline = (BYTE)underline; lf.lfStrikeOut = (BYTE)strike; lf.lfCharSet = (BYTE)charset;
    lf.lfOutPrecision = (BYTE)outprec; lf.lfClipPrecision = (BYTE)clipprec; lf.lfQuality = (BYTE)quality; lf.lfPitchAndFamily = (BYTE)pitch;
    if (face) {
        size_t fl = 0;
        if (!tt_safe_wcsnlen(face, 31, &fl)) return nullptr;
        if (fl && !tt_peek_copy(lf.lfFaceName, face, fl * sizeof(WCHAR))) return nullptr;
    }
    return create_font(&lf, nullptr);
}
static WINAPI HGDIOBJ tt_CreateFontA(int h, int w, int esc, int orient, int weight, DWORD italic, DWORD underline, DWORD strike, DWORD charset,
                                    DWORD outprec, DWORD clipprec, DWORD quality, DWORD pitch, LPCSTR face)
{
    LOGFONTW_ lf = {};
    lf.lfHeight = h; lf.lfWidth = w; lf.lfEscapement = esc; lf.lfOrientation = orient; lf.lfWeight = weight;
    lf.lfItalic = (BYTE)italic; lf.lfUnderline = (BYTE)underline; lf.lfStrikeOut = (BYTE)strike; lf.lfCharSet = (BYTE)charset;
    lf.lfOutPrecision = (BYTE)outprec; lf.lfClipPrecision = (BYTE)clipprec; lf.lfQuality = (BYTE)quality; lf.lfPitchAndFamily = (BYTE)pitch;
    if (face) {
        size_t fl = 0;
        if (!tt_safe_strnlen(face, 1, 31, &fl)) return nullptr;
        char buf[32] = {};
        if (fl && !tt_peek_copy(buf, face, fl)) return nullptr;
        if (fl) {
            tt_acp_to_utf16(buf, (int)fl, lf.lfFaceName, 31);
            lf.lfFaceName[31] = 0;
        }
    }
    return create_font(&lf, nullptr);
}

/* ------------------------------------------------------------------ metrics */

static bool virtual_symbol_font(gdi_face *f, const LOGFONTW_ &lf);
static bool virtual_oem_font(const LOGFONTW_ &lf);
static BYTE realized_charset(gdi_face *f, const LOGFONTW_ &lf);
namespace { BYTE family_bits(FT_Face face); }
static WINAPI __attribute__((noinline, noclone)) TT_NOSP bool is_raster_bitmap_face(const WCHAR *face, bool *is_fixed)
{
    if (!face || !face[0]) return false;
    static const struct { const char *name; bool fixed; } kRaster[] = {
        { "System", false }, { "Fixedsys", true }, { "Terminal", true },
        { "Small Fonts", false }, { "MS Sans Serif", false }, { "MS Serif", false }, { "Courier", true },
    };
    for (const auto &r : kRaster) {
        const WCHAR *a = face; const char *b = r.name;
        while (*a && *b && (*a < 0x80 && tt_ascii_tolower((unsigned char)*a) == tt_ascii_tolower((unsigned char)*b))) { a++; b++; }
        if (!*a && !*b) { if (is_fixed) *is_fixed = r.fixed; return true; }
    }
    return false;
}
/* a raster (bitmap) font as Windows realizes it: no outlines and no TrueType tables */
static inline __attribute__((always_inline)) bool raster_font(const gdi_font *font, bool *fixed = nullptr)
{
    return font->lf.lfOutPrecision != 7 /* OUT_TT_ONLY_PRECIS */ && is_raster_bitmap_face(font->lf.lfFaceName, fixed);
}
/* the height of a raster font's strike in device pixels, 0: it has none. Kept with the realized font: the search costs
 * microseconds. Exclusive lock (raster fonts never take the shared path). */
static int raster_cell(const gdi_dc *dc, gdi_font *font)
{
    font_cache *c = realized_at(font, dc);
    if (c && c->raster_cell >= 0) return c->raster_cell;
    int scale = 1;
    const raster_strike *rs = find_raster_strike(font->lf.lfFaceName, font->lf.lfHeight, font->lf.lfWidth, gdi_scale_y(dc), gdi_scale_x(dc), nullptr, &scale);
    int h = rs ? rs->height * scale : 0;
    if (c) c->raster_cell = h;
    return h;
}
static void fill_metrics(gdi_dc *dc, gdi_font *font, gdi_face *f, TEXTMETRICW_ *tm)
{
    memset(tm, 0, sizeof *tm);
    gdi_face_impl &m = f->main;
    bool raster_fixed = false;
    bool raster = raster_font(font, &raster_fixed);
    int rscale_x = 1, rscale_y = 1;
    const raster_strike *rs = raster ? find_raster_strike(font->lf.lfFaceName, font->lf.lfHeight, font->lf.lfWidth, dc ? gdi_scale_y(dc) : 1.0, dc ? gdi_scale_x(dc) : 1.0, &rscale_x, &rscale_y) : nullptr;
    if (rs) {
        tm->tmAscent = dev_to_log_y(dc, rs->ascent * rscale_y);
        tm->tmDescent = dev_to_log_y(dc, rs->descent * rscale_y);
        tm->tmHeight = tm->tmAscent + tm->tmDescent;
        tm->tmInternalLeading = dev_to_log_y(dc, rs->int_leading * rscale_y);
        tm->tmExternalLeading = dev_to_log_y(dc, rs->ext_leading * rscale_y);
        tm->tmAveCharWidth = dev_to_log_x(dc, rs->avg_w * rscale_x);
        tm->tmMaxCharWidth = dev_to_log_x(dc, rs->max_w * rscale_x);
        tm->tmWeight = font->lf.lfWeight ? font->lf.lfWeight : rs->weight;
        tm->tmDigitizedAspectX = tm->tmDigitizedAspectY = 96;
        tm->tmFirstChar = 0x20; tm->tmLastChar = 0xFF; tm->tmDefaultChar = rs->def_char; tm->tmBreakChar = 0x20;
        tm->tmItalic = font->lf.lfItalic ? 255 : 0; tm->tmUnderlined = font->lf.lfUnderline ? 255 : 0; tm->tmStruckOut = font->lf.lfStrikeOut ? 255 : 0;
        tm->tmPitchAndFamily = (BYTE)(rs->family_bits | (rs->fixed ? 0 : 1));
        if (m.synth_bold && rs->weight < 550) {
            tm->tmOverhang = 1;
            tm->tmAveCharWidth += rscale_x;
            tm->tmMaxCharWidth += rscale_x;
        }
        tm->tmCharSet = realized_charset(f, font->lf);
        return;
    }
    tm->tmAscent = dev_to_log_y(dc, m.ascent); tm->tmDescent = dev_to_log_y(dc, m.descent);
    tm->tmHeight = tm->tmAscent + tm->tmDescent;
    tm->tmInternalLeading = std::max<LONG>(0, tm->tmHeight - dev_to_log_y(dc, m.em));
    tm->tmExternalLeading = dev_to_log_y(dc, m.ext_leading);
    tm->tmAveCharWidth = dev_to_log_x(dc, m.avg_width); tm->tmMaxCharWidth = dev_to_log_x(dc, m.max_width);
    bool fixed = false;
    BYTE family = 0;
    {
        tt::SysvScopedLock fl(m.file->mu);
        TT_OS2 *os2 = (TT_OS2 *)FT_Get_Sfnt_Table(m.face, FT_SFNT_OS2);
        tm->tmWeight = font->lf.lfWeight ? font->lf.lfWeight : os2 ? os2->usWeightClass : (m.face->style_flags & FT_STYLE_FLAG_BOLD ? 700 : 400);
        fixed = fixed_pitch(m.face);
        family = family_bits(m.face);
    }
    tm->tmDigitizedAspectX = tm->tmDigitizedAspectY = 96;
    char_range cr = font_char_range(m.file);
    tm->tmFirstChar = cr.first_w; tm->tmLastChar = cr.last_w; tm->tmDefaultChar = cr.def; tm->tmBreakChar = cr.brk;
    tm->tmItalic = font->lf.lfItalic ? 255 : 0; tm->tmUnderlined = font->lf.lfUnderline ? 255 : 0; tm->tmStruckOut = font->lf.lfStrikeOut ? 255 : 0;
    if (raster) {
        tm->tmPitchAndFamily = (BYTE)(family | (raster_fixed ? 0 : 1 /* TMPF_FIXED_PITCH means variable */));
        if (m.synth_bold) {
            tm->tmOverhang = 1;
            int scale = std::max(1, (int)lround((double)tm->tmHeight / 16.0));
            if (scale > 1) {
                tm->tmAveCharWidth += scale - 1;
                tm->tmMaxCharWidth += scale - 1;
            }
        }
    } else {
        tm->tmPitchAndFamily = (BYTE)(family | (fixed ? 0 : 1 /* TMPF_FIXED_PITCH means variable */) | 2 /* TMPF_VECTOR */ | 4 /* TMPF_TRUETYPE */);
    }
    tm->tmCharSet = realized_charset(f, font->lf);
}
static __attribute__((noipa)) bool dc_font(HDC h, gdi_dc **dc, gdi_font **font, gdi_face **face, bool set_err = true)
{
    *dc = gdi_get_dc(h);
    if (!*dc) { if (set_err) tt_set_last_error(ERROR_INVALID_HANDLE); return false; }
    for (int tries = 0; tries < 4; tries++) {
        gdi_font *orig = static_cast<gdi_font *>(gdi_get((*dc)->s.font, G_FONT));
        if (!orig) { *font = nullptr; *face = nullptr; return false; }
        double sy = gdi_scale_y(*dc), sx = gdi_scale_x(*dc);
        bool mono = !(*dc)->mf && (*dc)->surface && (*dc)->surface->bpp <= 8;
        gdi_face *f = face_for(orig, *dc);
        /* Re-validate dc, selected font, and scale in case face_for dropped gdi_guard during cold FontConfig/FreeType I/O */
        *dc = gdi_get_dc(h);
        if (!*dc) { *font = nullptr; *face = nullptr; return false; }
        gdi_font *cur = static_cast<gdi_font *>(gdi_get((*dc)->s.font, G_FONT));
        double nsy = gdi_scale_y(*dc), nsx = gdi_scale_x(*dc);
        bool nmono = !(*dc)->mf && (*dc)->surface && (*dc)->surface->bpp <= 8;
        if (cur != orig || (!f && cur) || nsy != sy || nsx != sx || nmono != mono) continue;
        *font = cur;
        *face = f;
        return *face != nullptr;
    }
    *font = nullptr; *face = nullptr;
    return false;
}
/* Text calls on a DC whose font is realized run in parallel: the reader side of the GDI lock (fonts, faces and caches
 * stay as they are) and the DC's own lock. It sleeps while a writer is active. dc is NULL when the exclusive lock is
 * needed: this thread has it already, the DC is in use, the font is not realized yet or is a raster font. The scope must
 * not touch program memory that can fault (the DC's lock is not given back by an unwind) nor call anything that takes
 * the exclusive lock (gdi_get). */
static void fast_mu_unwind(void *p) { if (p) gdi_obj_fast_unlock(static_cast<gdi_obj *>(p)); }
struct dc_fast_hold {
    gdi_dc *dc = nullptr;
    __attribute__((always_inline)) ~dc_fast_hold() { if (dc) gdi_obj_fast_unlock(dc); }
};
struct fast_mu_unwind_entry : tt_unwind_entry {
    __attribute__((always_inline)) fast_mu_unwind_entry(void *obj) : tt_unwind_entry(obj, fast_mu_unwind) {}
    __attribute__((always_inline)) void disarm()
    {
        if (at < tt_unwind_locks.n) tt_unwind_locks.e[at].obj = nullptr;
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
    }
};
struct text_shared {
    gdi_shared_guard_ms sg;
    dc_fast_hold hold;
    fast_mu_unwind_entry mu_unwind;
    gdi_dc *dc = nullptr; gdi_font *font = nullptr; const font_cache *fc = nullptr;
    static __attribute__((always_inline)) gdi_dc *try_take(gdi_shared_guard_ms &sg, HDC h)
    {
        gdi_dc *d = sg ? static_cast<gdi_dc *>(gdi_get_shared(h, G_DC)) : nullptr;
        return (d && gdi_obj_fast_trylock(d)) ? d : nullptr;
    }
    __attribute__((always_inline)) explicit text_shared(HDC h)
        : hold{ try_take(sg, h) }, mu_unwind(hold.dc)
    {
        gdi_dc *d = hold.dc;
        if (!d) return;
        if (gdi_get_shared(h, G_DC) == d) {   /* not deleted before its lock was taken */
            font = static_cast<gdi_font *>(gdi_get_shared(d->s.font, G_FONT));
            if (font && !raster_font(font)) fc = realized_at(font, d);
        }
        if (fc) dc = d;
        else { mu_unwind.disarm(); hold.dc = nullptr; gdi_obj_fast_unlock(d); }
    }
    __attribute__((always_inline)) ~text_shared() = default;
    text_shared(const text_shared &) = delete;
    text_shared &operator=(const text_shared &) = delete;
};
constexpr int max_shared_text = 256;   /* characters: longer runs go to the exclusive path, their arrays (tt::guest_array) to the heap */
static int logical_y_dir(const gdi_dc *dc) { return (dc->s.vp_ext.cy < 0) != (dc->s.wnd_ext.cy < 0) ? -1 : 1; }
struct tm_raw { uint32_t w[15]; };
static_assert(sizeof(tm_raw) == sizeof(TEXTMETRICW_), "tm_raw covers all 60 bytes including tail padding");
static WINAPI __attribute__((noinline, cold)) BOOL get_text_metrics_w_slow(HDC h, TEXTMETRICW_ *tm, int *y_dir, bool *is_raster_out = nullptr, char_range *cr_out = nullptr)
{
    TEXTMETRICW_ got;
    {
        gdi_guard g; gdi_dc *dc; gdi_font *font; gdi_face *f;
        if (!dc_font(h, &dc, &font, &f, false)) return FALSE;
        fill_metrics(dc, font, f, &got);
        char_range cr = font_char_range(f->main.file);
        if (font_cache *c = realized_at(font, dc)) { *(tm_raw *)&c->tm = *(const tm_raw *)&got; c->cr = cr; c->have_tm = true; }
        if (y_dir) *y_dir = logical_y_dir(dc);
        if (is_raster_out) *is_raster_out = raster_font(font);
        if (cr_out) *cr_out = cr;
    }
    if (!tt_mem_writable(tm, sizeof *tm)) { tt_raise_av(true, tm); return FALSE; }
    *(tm_raw *)tm = *(const tm_raw *)&got;
    return TRUE;
}
static WINAPI TT_NOSP BOOL get_text_metrics_w(HDC h, TEXTMETRICW_ *tm, int *y_dir = nullptr, bool *is_raster_out = nullptr, char_range *cr_out = nullptr)
{
    if (__builtin_expect(!tm, 0)) return FALSE;
    tm_raw got; bool have = false;
    {
        text_shared t(h);
        if (__builtin_expect(t.dc && t.fc->have_tm, 1)) {
            got = *(const tm_raw *)&t.fc->tm;
            have = true;
            if (y_dir) *y_dir = logical_y_dir(t.dc);
            if (is_raster_out) *is_raster_out = false;
            if (cr_out) *cr_out = t.fc->cr;
        }
    }
    if (__builtin_expect(!have || ((uintptr_t)tm & 4095u) > 4096u - sizeof(TEXTMETRICW_), 0)) return get_text_metrics_w_slow(h, tm, y_dir, is_raster_out, cr_out);
    *(tm_raw *)tm = got;   /* copy all 60 bytes incl. tail padding; a bad pointer is the program's AV (sweep112) */
    return TRUE;
}
static WINAPI TT_NOSP BOOL tt_GetTextMetricsW(HDC h, TEXTMETRICW_ *tm) { return get_text_metrics_w(h, tm); }
static WINAPI TT_NOSP BOOL tt_GetTextMetricsA(HDC h, void *out)
{
    alignas(64) TEXTMETRICW_ w;
    char_range cr = { 0x1E, 0xFFFC, 0x20, 0x1F, 0x1E, 0xFF };
    bool is_raster = false;
    if (!get_text_metrics_w(h, &w, nullptr, &is_raster, &cr)) return FALSE;
    uint8_t o[53];
    memcpy(o, &w, 44);
    if (is_raster) {
        o[44] = (BYTE)w.tmFirstChar; o[45] = (BYTE)w.tmLastChar; o[46] = (BYTE)w.tmDefaultChar; o[47] = (BYTE)w.tmBreakChar;
    } else {
        o[44] = cr.first_a; o[45] = cr.last_a; o[46] = (BYTE)cr.def; o[47] = (BYTE)cr.brk;
    }
    memcpy(o + 48, &w.tmItalic, 5);
    if (!out || !tt_poke_copy(out, o, sizeof o)) { tt_raise_av(true, out); return FALSE; }
    return TRUE;
}
static bool known_family(const WCHAR *face);
static WINAPI __attribute__((noinline, cold)) int get_text_face_w_slow(HDC h, int n, LPWSTR out)
{
    std::u16string name;
    {
        gdi_guard g; gdi_dc *dc; gdi_font *font; gdi_face *f;
        if (!dc_font(h, &dc, &font, &f, false)) return 0;
        /* Copy fields before known_family() may drop gdi_lock via gdi_unlock_scope. */
        HGDIOBJ font_h = dc->s.font;
        WCHAR req_face[32];
        memcpy(req_face, font->lf.lfFaceName, sizeof req_face);
        req_face[31] = 0;
        BYTE req_cs = font->lf.lfCharSet;
        std::string matched_fam = f->main.family;
        LONG req_weight = font->lf.lfWeight, req_height = font->lf.lfHeight;
        BYTE req_pitch = font->lf.lfPitchAndFamily;
        tt::U8 asked_u8(req_face);
        const std::string asked = asked_u8.c_str() ? asked_u8.c_str() : "", english = english_name(asked);
        if (english != asked) tt_utf8_to_utf16(english.c_str(), -1, req_face, 32);
        unsigned gen = font_generation;
        /* the requested name when it was a known family or a FontSubstitutes name (Windows reports
         * "MS Shell Dlg", not its substitute), else the matched one (Win11 default fallback: Arial / MS Sans Serif) */
        tt::U8 rf_u8(req_face);
        if (req_face[0] && (known_family(req_face) || (rf_u8.c_str() && !substitute(rf_u8.c_str(), req_cs, nullptr).empty())))
            name = (const char16_t *)req_face;
        else if (req_face[0]) {
            if (req_weight == 0 && (req_pitch & 0xF0) == 0 && req_height < 0) name = u"MS Sans Serif";
            else if ((req_pitch & 0xF0) == 0x10 /* FF_ROMAN */) name = u"Times New Roman";
            else if ((req_pitch & 3) == 1 || (req_pitch & 0xF0) == 0x30 /* FF_MODERN */) name = u"Courier New";
            else name = u"Arial";
        } else { tt::U16 w(matched_fam.c_str()); if (w.c_str()) name = (const char16_t *)w.c_str(); }
        if (gen == font_generation && name.size() < 32) {
            if (gdi_dc *dc2 = gdi_get_dc(h); dc2 && dc2->s.font == font_h) {
                if (gdi_font *f2 = static_cast<gdi_font *>(gdi_get(dc2->s.font, G_FONT)); f2 == font && !raster_font(f2)) {
                    if (font_cache *fc = realized_at(f2, dc2)) {
                        memcpy(fc->face_name, name.c_str(), (name.size() + 1) * sizeof(WCHAR));
                        fc->face_name_len = (uint8_t)name.size();
                        __atomic_store_n(&fc->face_name_gen, gen, __ATOMIC_RELEASE);
                    }
                }
            }
        }
    }
    if (!out) return (int)name.size() + 1;
    int c = std::min<int>(n - 1, (int)name.size());
    name.resize((size_t)c);
    if (!tt_poke_copy(out, name.c_str(), ((size_t)c + 1) * 2)) return 0;
    return c + 1;   /* Windows GetTextFaceW includes the NUL terminator in the returned count */
}
static WINAPI TT_NOSP int tt_GetTextFaceW(HDC h, int n, LPWSTR out)
{
    if (n <= 0 && out) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    if (out && !tt_mem_writable(out, (size_t)n * sizeof(WCHAR))) return 0;   /* Win11: the last error stays */
    WCHAR buf[32];
    uint8_t blen = 0;
    bool hit = false;
    {
        text_shared t(h);
        if (__builtin_expect(t.dc != nullptr, 1)) {
            unsigned gen = __atomic_load_n(&font_generation, __ATOMIC_ACQUIRE);
            if (__builtin_expect(__atomic_load_n(&t.fc->face_name_gen, __ATOMIC_ACQUIRE) == gen && gen != 0, 1)) {
                blen = t.fc->face_name_len;
                for (uint8_t i = 0; i <= blen && i < 32; i++) buf[i] = t.fc->face_name[i];
                hit = true;
            }
        }
    }
    if (__builtin_expect(!hit, 0)) return get_text_face_w_slow(h, n, out);
    if (!out) return (int)blen + 1;
    int c = (n - 1) < (int)blen ? (n - 1) : (int)blen;
    buf[c] = 0;
    if (!tt_poke_copy(out, buf, ((size_t)c + 1) * 2)) return 0;
    return c + 1;
}
static WINAPI int tt_GetTextFaceA(HDC h, int n, LPSTR out)
{
    if (n <= 0 && out) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    if (out && !tt_mem_writable(out, (size_t)n)) { tt_set_last_error(ERROR_NOACCESS); return 0; }
    WCHAR w[64];
    int r = tt_GetTextFaceW(h, 64, w);
    if (!r) return 0;
    char b[256]; tt_utf16_to_acp(w, -1, b, sizeof b);
    if (!out) return (int)strlen(b) + 1;
    int c = std::min<int>(n - 1, (int)strlen(b));
    char nul = 0;
    if ((c && !tt_poke_copy(out, b, (size_t)c)) || !tt_poke_copy(out + c, &nul, 1)) { tt_set_last_error(ERROR_NOACCESS); return 0; }
    return c;
}
static WINAPI bool gdi_has_dc(HDC h, bool set_inv_handle)
{
    {
        gdi_shared_guard_ms sg;
        if (__builtin_expect((bool)sg, 1)) {
            if (gdi_get_shared(h, G_DC)) return true;
            if (set_inv_handle) tt_set_last_error(ERROR_INVALID_HANDLE);
            return false;
        }
    }
    gdi_guard g;
    if (gdi_get_dc(h)) return true;
    if (set_inv_handle) tt_set_last_error(ERROR_INVALID_HANDLE);
    return false;
}
/* false: a glyph is not cached, in shared mode only */
static bool measure(gdi_dc *dc, gdi_font *font, gdi_face *f, const WCHAR *s, int n, bool gi, int max_extent, int *fit, int *dx, SIZE *sz, bool *raster, const text_mode &mode)
{
    double sx = gdi_scale_x(dc), sy = gdi_scale_y(dc);
    auto d2lx = [&](double v) { return (int)lround(sx ? v / sx : v); };
    auto d2ly = [&](double v) { return (int)lround(sy ? v / sy : v); };
    bool is_raster = raster_font(font);
    UINT rcp = (gi && is_raster) ? font_cp_from_charset(realized_charset(f, font->lf)) : 0;
    int charextra = dc->s.charextra;
    int break_count = dc->s.break_count, break_extra = dc->s.break_extra;
    int cell_h = f->main.ascent + f->main.descent;
    if (is_raster) if (int h = raster_cell(dc, font)) cell_h = h;
    face_pin pin(mode.shared ? nullptr : f);
    /* SetTextCharacterExtra and SetTextJustification are in logical units; single pass with zero heap allocations */
    bool has_justify = break_count > 0 && break_extra != 0;
    FT_UInt sp_gi = 0;
    int breaks = 0, left = break_extra, brk_k = 0;
    auto is_brk = [&](WCHAR ch) -> bool {
        return (gi && !is_raster) ? (sp_gi && ch == sp_gi) : (ch == ' ');
    };
    if (has_justify) {
        if (gi && !is_raster) { tt::SysvScopedLock fl(f->main.file->mu); sp_gi = FT_Get_Char_Index(f->main.face, ' '); }
        for (int i = 0; i < n; i++) if (is_brk(s[i])) breaks++;
    }
    int total_dev = 0, total_log_extra = 0, fitted = 0;
    for (int i = 0; i < n; ) {
        int at = i;
        const glyph *gl = next_glyph(f, s, n, &i, gi, rcp, mode);
        if (!gl) return false;
        int adv = gl->adv;
        if (!mode.shared && !gi && !is_raster && i == at + 1 && s[at] >= 0x20 && s[at] < 0x7F && adv >= 0 && adv <= 32767)
            __atomic_store_n(&f->ascii_adv[s[at]], (int16_t)adv, __ATOMIC_RELEASE);
        for (int k = at; k < i; k++) {
            if (k == at) total_dev += adv;
            int ex = charextra;
            if (has_justify && brk_k < breaks && is_brk(s[k])) { int add = left / (breaks - brk_k); ex += add; left -= add; brk_k++; }
            total_log_extra += ex;
            int lt = d2lx(total_dev) + total_log_extra;
            if (dx) dx[k] = lt;
            if (max_extent < 0 || lt <= max_extent) fitted = k + 1;
        }
    }
    if (fit) *fit = fitted;
    *raster = is_raster;
    sz->cx = d2lx(total_dev) + total_log_extra;
    sz->cy = n ? d2ly(cell_h) : 0;
    return true;
}
/* Internal host-buffer measurement: s, fit, dx, sz are already-validated host buffers (or NULL for fit/dx).
 * Skips guest-range clamping so >2 GiB host glibc buffers work on non-LAA i386. */
static BOOL extent_host(HDC h, const WCHAR *s, int n, bool gi, int max_extent, int *fit, int *dx, SIZE *sz, bool *raster = nullptr)
{
    if (!h) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!gdi_get_shared(h, G_DC)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (n < 0) return FALSE;
    int lfit = 0; SIZE lsz{};
    bool done = false, is_raster = false;
    if (n && n <= max_shared_text) {
        text_shared t(h);
        if (t.dc && !(gi && t.dc->s.break_extra))
            done = measure(t.dc, t.font, t.fc->face, s, n, gi, max_extent, &lfit, dx, &lsz, &is_raster, { true, nullptr });
    }
    if (!done) {
        gdi_guard g; gdi_dc *dc; gdi_font *font; gdi_face *f;
        if (!dc_font(h, &dc, &font, &f)) return FALSE;
        bool unlocked = false;
        measure(dc, font, f, s, n, gi, max_extent, &lfit, dx, &lsz, &is_raster, { false, &unlocked });
    }
    if (raster) *raster = is_raster;
    *sz = lsz;
    if (fit) *fit = lfit;
    return TRUE;
}
/* user: a program's call as Windows 11 answers it (sweep112, gdiptr.GetTextExtent*): an unreadable string is its access
 * violation, outputs are written in the order size, fit, dx up to the first one that cannot be, with last error 0.
 * raster: for a call that decides about the last error itself */
static WINAPI BOOL extent(HDC h, const WCHAR *s, int n, bool gi, int max_extent, int *fit, int *dx, SIZE *sz, bool user = false, bool *raster = nullptr)
{
    if (!h) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!gdi_get_shared(h, G_DC)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (n < 0) { if (user && !raster) tt_set_last_error(0); return FALSE; }
    size_t sbytes = 0;
    if (!tt::checked_mul((size_t)n, sizeof *s, &sbytes) || !tt_mem_readable(s, sbytes)) { if (user) tt_raise_av(false, s); return FALSE; }
    tt::guest_array<WCHAR> str((size_t)n); tt::guest_array<int> ldx(dx ? (size_t)n : 0);
    if (!str.p || !ldx.p) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    if (n && !str.read(s, (size_t)n)) { str.heap.reset(); ldx.heap.reset(); if (user) tt_raise_av(false, s); return FALSE; }
    int lfit = 0; SIZE lsz{};
    bool is_raster = false;
    if (!extent_host(h, str.p, n, gi, max_extent, fit ? &lfit : nullptr, dx ? ldx.p : nullptr, &lsz, &is_raster)) return FALSE;
    if (raster) *raster = is_raster;
    else if (user) tt_set_last_error(0);
    if (!tt_mem_writable(sz, sizeof *sz) || !tt_poke_copy(sz, &lsz, sizeof lsz)) return FALSE;
    if (fit && (!tt_mem_writable(fit, sizeof *fit) || !tt_poke_copy(fit, &lfit, sizeof lfit))) return FALSE;
    if (dx && n) { size_t dxb = 0; if (!tt::checked_mul((size_t)n, sizeof *dx, &dxb) || !tt_mem_writable(dx, dxb) || !tt_poke_copy(dx, ldx.p, dxb)) return FALSE; }
    return TRUE;
}
/* 64-bit Windows measures a TrueType font without a system call: a bad size is the program's fault and the last error stays */
static WINAPI TT_NOSP __attribute__((noinline, cold)) BOOL get_text_extent_32w_slow(HDC h, LPCWSTR s, int n, SIZE *sz)
{
    SIZE got; bool raster;
    if (!extent(h, s, n, false, -1, nullptr, nullptr, &got, true, &raster)) return FALSE;
    if (sizeof(void *) != 8 || raster) {
        if (!sz) return FALSE;
        tt_set_last_error(0);
        if (!tt_mem_writable(sz, sizeof *sz) || !tt_poke_copy(sz, &got, sizeof got)) return FALSE;
    } else if (!tt_mem_writable(sz, sizeof *sz) || !tt_poke_copy(sz, &got, sizeof got)) { tt_raise_av(true, sz); return FALSE; }
    return TRUE;
}
static BOOL write_text_extent_32w(SIZE *sz, const SIZE &got, bool raster)
{
    if (sizeof(void *) != 8 || raster) {
        if (!sz) return FALSE;
        tt_set_last_error(0);
        if (!tt_mem_writable(sz, sizeof *sz) || !tt_poke_copy(sz, &got, sizeof got)) return FALSE;
    } else if (!tt_mem_writable(sz, sizeof *sz) || !tt_poke_copy(sz, &got, sizeof got)) { tt_raise_av(true, sz); return FALSE; }
    return TRUE;
}
static BOOL get_text_extent_32w_host(HDC h, const WCHAR *s, int n, SIZE *sz)
{
    SIZE got{}; bool raster = false;
    if (!extent_host(h, s, n, false, -1, nullptr, nullptr, &got, &raster)) return FALSE;
    return write_text_extent_32w(sz, got, raster);
}
static WINAPI TT_NOSP BOOL tt_GetTextExtentPoint32W(HDC h, LPCWSTR s, int n, SIZE *sz)
{
    if (__builtin_expect(!h || !sz || n < 0 || n > max_shared_text || (n > 0 && !s) ||
                         (((uintptr_t)sz & 0xFFFu) > 0xFF8u), 0))
        return get_text_extent_32w_slow(h, s, n, sz);
    LONG cx = 0, cy = 0;
    bool hit = false;
    {
        text_shared t(h);
        if (__builtin_expect(t.dc != nullptr, 1)) {
            const gdi_dcstate &st = t.dc->s;
            bool unit_scale = ((st.wnd_ext.cx == st.vp_ext.cx && st.wnd_ext.cy == st.vp_ext.cy) ||
                               (!st.wnd_ext.cx && !st.wnd_ext.cy)) &&
                              st.world.m11 == 1.0 && st.world.m22 == 1.0 &&
                              st.world.m12 == 0.0 && st.world.m21 == 0.0;
            if (__builtin_expect(unit_scale && st.charextra == 0 && (st.break_count <= 0 || st.break_extra == 0), 1)) {
                const gdi_face *f = t.fc->face;
                int total = 0;
                bool ok = true;
                for (int i = 0; i < n; i++) {
                    uint16_t ch;
                    if (__builtin_expect(!tt_peek_u16(s + i, &ch) || ch < 0x20u || ch >= 0x7Fu, 0)) { ok = false; break; }
                    int16_t a = __atomic_load_n(&f->ascii_adv[ch], __ATOMIC_ACQUIRE);
                    if (__builtin_expect(a < 0, 0)) { ok = false; break; }
                    total += a;
                }
                if (__builtin_expect(ok, 1)) {
                    cx = total;
                    cy = n ? (f->main.ascent + f->main.descent) : 0;
                    hit = true;
                }
            }
        }
    }
    if (__builtin_expect(!hit, 0)) return get_text_extent_32w_slow(h, s, n, sz);
    if constexpr (sizeof(void *) != 8) {
        tt_set_last_error(0);
        if (__builtin_expect(!tt_poke(&sz->cx, cx) || !tt_poke(&sz->cy, cy), 0)) return FALSE;
    } else {
        if (__builtin_expect(!tt_poke(&sz->cx, cx) || !tt_poke(&sz->cy, cy), 0))
            return get_text_extent_32w_slow(h, s, n, sz);
    }
    return TRUE;
}
static WINAPI BOOL tt_GetTextExtentPoint32A(HDC h, LPCSTR s, int n, SIZE *sz)
{
    if (!sz || !tt_mem_writable(sz, sizeof(*sz))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (n < 0) { if (!h) tt_set_last_error(ERROR_INVALID_PARAMETER); else gdi_has_dc(h, true); return FALSE; }
    if (n > 0 && (!s || !tt_mem_readable(s, (size_t)n))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (n == 0) return get_text_extent_32w_host(h, (const WCHAR *)u"", 0, sz);
    SIZE got{}; bool raster = false;
    {
        tt::guest_array<char> a((size_t)n);
        if (!a.p) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        if (!a.read(s, (size_t)n)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        int wl = tt_acp_to_utf16(a.p, n, nullptr, 0);
        if (wl < 0) wl = 0;
        tt::guest_array<WCHAR> w((size_t)wl);
        if (!w.p) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        if (wl) tt_acp_to_utf16(a.p, n, w.p, wl);
        if (!extent_host(h, w.p, wl, false, -1, nullptr, nullptr, &got, &raster)) return FALSE;
    }
    return write_text_extent_32w(sz, got, raster);
}
/* Win11: no string measures as an empty one whatever the count; no DC fails without an error code */
static WINAPI BOOL tt_GetTextExtentExPointW(HDC h, LPCWSTR s, int n, int max, int *fit, int *dx, SIZE *sz)
{
    return h && sz && extent(h, s, s ? n : 0, false, fit ? max : -1, fit, dx, sz, s != nullptr);
}
/* the A form counts in bytes: *fit is the bytes of the characters that fit, dx has an entry per byte
 * (both bytes of a double-byte character get its extent), as Windows (bug: they were in UTF-16
 * units, a DBCS caller read half its array as garbage and cut strings in the middle of a character) */
static WINAPI BOOL tt_GetTextExtentExPointA(HDC h, LPCSTR s, int n, int max, int *fit, int *dx, SIZE *sz)
{
    if (!sz || !tt_mem_writable(sz, sizeof(*sz))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (n < 0) { if (!h) tt_set_last_error(ERROR_INVALID_PARAMETER); else gdi_has_dc(h, true); return FALSE; }
    if (fit && max < -1) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (n > 0 && (!s || !tt_mem_readable(s, (size_t)n))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (n == 0) {
        int wfit = 0; SIZE lsz{};
        if (!extent_host(h, (const WCHAR *)u"", 0, false, fit ? max : -1, fit ? &wfit : nullptr, nullptr, &lsz)) return FALSE;
        tt_set_last_error(0);
        if (!tt_mem_writable(sz, sizeof *sz)) return FALSE;
        *sz = lsz;
        if (fit) { if (!tt_mem_writable(fit, sizeof *fit)) return FALSE; *fit = wfit; }
        return TRUE;
    }
    tt::guest_array<char> a((size_t)n + 1);
    if (!a.p) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    if (!a.read(s, (size_t)n)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    a.p[n] = '\0';
    int wl = tt_acp_to_utf16(a.p, n, nullptr, 0);
    if (wl < 0) wl = 0;
    tt::guest_array<WCHAR> w((size_t)wl);
    if (!w.p) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    if (wl) tt_acp_to_utf16(a.p, n, w.p, wl);
    if (wl == n || (!fit && !dx)) {   /* one unit per byte: the counts are the same */
        tt::guest_array<int> ldx(dx ? (size_t)wl : 0);
        if (!ldx.p) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        int wfit = 0; SIZE lsz{};
        if (!extent_host(h, w.p, wl, false, fit ? max : -1, fit ? &wfit : nullptr, dx ? ldx.p : nullptr, &lsz)) return FALSE;
        tt_set_last_error(0);
        if (!tt_poke_copy(sz, &lsz, sizeof lsz)) return FALSE;
        if (fit && !tt_poke_copy(fit, &wfit, sizeof wfit)) return FALSE;
        if (dx && wl) {
            size_t dxb = 0;
            if (!tt::checked_mul((size_t)wl, sizeof *dx, &dxb) || !tt_poke_copy(dx, ldx.p, dxb)) return FALSE;
        }
        return TRUE;
    }
    tt::guest_array<int> wdx(dx ? (size_t)wl : 0), ldx(dx ? (size_t)n : 0);
    if (!wdx.p || !ldx.p) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    if (dx) memset(ldx.p, 0, (size_t)n * sizeof(int));
    int wfit = 0; SIZE lsz{};
    if (!extent_host(h, w.p, wl, false, fit ? max : -1, fit ? &wfit : nullptr, dx ? wdx.p : nullptr, &lsz)) return FALSE;
    tt_set_last_error(0);
    if (!tt_poke_copy(sz, &lsz, sizeof lsz)) return FALSE;
    int chars = fit ? wfit : wl, i = 0, j = 0;   /* i: UTF-16 units, j: bytes */
    while (i < chars && j < n) {
        int nb;
        if (a.p[j] == '\0') nb = 1;
        else {
            const char *p = a.p + j, *q = tt_cp_next_char(tt_acp, p);
            nb = (int)(q - p);
            if (nb <= 0) nb = 1;
            if (j + nb > n) nb = n - j;
        }
        int nu = std::max(1, tt_acp_to_utf16(a.p + j, nb, nullptr, 0));
        if (i + nu > chars) break;
        if (dx) for (int b = 0; b < nb; b++) ldx.p[j + b] = wdx.p[(size_t)(i + nu - 1)];
        i += nu; j += nb;
    }
    if (fit && !tt_poke_copy(fit, &j, sizeof j)) return FALSE;
    if (dx) {
        size_t dxb = 0;
        if (!tt::checked_mul((size_t)n, sizeof *dx, &dxb) || !tt_poke_copy(dx, ldx.p, dxb)) return FALSE;
    }
    return TRUE;
}
static WINAPI BOOL tt_GetTextExtentPointI(HDC h, const WORD *gi, int n, SIZE *sz) { return sz && extent(h, (const WCHAR *)gi, n, true, -1, nullptr, nullptr, sz); }
static WINAPI BOOL tt_GetTextExtentExPointI(HDC h, const WORD *gi, int n, int max, int *fit, int *dx, SIZE *sz) { return sz && extent(h, (const WCHAR *)gi, n, true, fit ? max : -1, fit, dx, sz); }
static WINAPI __attribute__((noinline, cold)) BOOL get_char_width32_w_host_slow(HDC h, UINT first, UINT last, int *out, bool has_out)
{
    const size_t n = has_out && out && last >= first && last <= 0xFFFF ? (size_t)(last - first) + 1 : 0;
    if (n) {
        text_shared t(h);
        if (t.dc) {
            gdi_face *f = t.fc->face;
            double sx = gdi_scale_x(t.dc);
            bool ok = true;
            for (size_t i = 0; i < n; i++) {
                const char_hit *hit = f->chars.peek(first + (UINT)i);
                if (!hit) { ok = false; break; }
                const glyph *gl = hit->who->glyphs.peek(hit->gi);
                if (!gl) { ok = false; break; }
                out[i] = (int)lround(sx ? gl->adv / sx : gl->adv);
            }
            if (ok) return TRUE;
        }
    }
    gdi_guard g; gdi_dc *dc; gdi_font *font; gdi_face *f;
    if (!dc_font(h, &dc, &font, &f)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!n) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    double sx = gdi_scale_x(dc);
    face_pin pin(f);
    for (size_t i = 0; i < n; i++) { FT_UInt gi; gdi_face_impl *fi = char_face(f, first + (UINT)i, &gi, true); int adv = render(*fi, gi, f).adv; out[i] = (int)lround(sx ? adv / sx : adv); }
    return TRUE;
}
static WINAPI TT_NOSP __attribute__((noinline)) BOOL get_char_width32_w_host(HDC h, UINT first, UINT last, int *out, bool has_out = true)
{
    const size_t n = has_out && out && last >= first && last <= 0xFFFF ? (size_t)(last - first) + 1 : 0;
    if (__builtin_expect(n != 0, 1)) {
        text_shared t(h);
        if (__builtin_expect(t.dc != nullptr &&
            (t.dc->s.vp_ext.cx == t.dc->s.wnd_ext.cx || !t.dc->s.wnd_ext.cx) &&
            t.dc->s.world.m11 == 1.0f && t.dc->s.world.m12 == 0.0f, 1)) {
            gdi_face *f = t.fc->face;
            bool ok = true;
            for (size_t i = 0; i < n; i++) {
                const char_hit *hit = f->chars.peek(first + (UINT)i);
                if (!hit) { ok = false; break; }
                const glyph *gl = hit->who->glyphs.peek(hit->gi);
                if (!gl) { ok = false; break; }
                out[i] = gl->adv;
            }
            if (__builtin_expect(ok, 1)) return TRUE;
        }
    }
    return get_char_width32_w_host_slow(h, first, last, out, has_out);
}
static WINAPI __attribute__((noinline, cold)) BOOL get_char_width32_w_fail(HDC h, int *out)
{
#ifndef __i386__
    bool raster;
    { gdi_guard g; gdi_dc *dc; gdi_font *font; gdi_face *f; raster = !dc_font(h, &dc, &font, &f) || raster_font(font); }
    if (!raster) tt_raise_av(true, out);   /* sweep112: only here; elsewhere the call fails with the last error as it was */
#else
    (void)h; (void)out;
#endif
    return FALSE;
}
static WINAPI __attribute__((noinline, cold)) BOOL get_char_width32_w_large(HDC h, UINT first, UINT last, int *out, size_t n)
{
    tt::guest_array<int> w(n);
    if (!w.p) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    if (!get_char_width32_w_host(h, first, last, w.p, out != nullptr)) return FALSE;
    if (tt_mem_writable(out, n * sizeof *out) && w.write(out, n)) return TRUE;
    w.heap.reset();
    return get_char_width32_w_fail(h, out);
}
static WINAPI TT_NOSP BOOL get_char_width32_w(HDC h, UINT first, UINT last, int *out)
{
    const size_t n = out && last >= first && last <= 0xFFFF ? (size_t)(last - first) + 1 : 0;
    if (__builtin_expect(n > 256, 0)) return get_char_width32_w_large(h, first, last, out, n);
    int w[256];
    if (!get_char_width32_w_host(h, first, last, w, out != nullptr)) return FALSE;
    if (tt_mem_writable(out, n * sizeof *out) && tt_poke_copy(out, w, n * sizeof *out)) return TRUE;
    return get_char_width32_w_fail(h, out);
}
static WINAPI TT_NOSP BOOL tt_GetCharWidth32W(HDC h, UINT first, UINT last, int *out) { return get_char_width32_w(h, first, last, out); }
/* an ANSI code page character code (a DBCS one as lead << 8 | trail) as UTF-16 */
static WINAPI TT_NOSP UINT font_cp_from_charset(BYTE cs)
{
    switch (cs) {
    case 128: return 932;  /* SHIFTJIS_CHARSET */
    case 129: return 949;  /* HANGEUL_CHARSET */
    case 130: return 1361; /* JOHAB_CHARSET */
    case 134: return 936;  /* GB2312_CHARSET */
    case 136: return 950;  /* CHINESEBIG5_CHARSET */
    case 161: return 1253; /* GREEK_CHARSET */
    case 162: return 1254; /* TURKISH_CHARSET */
    case 163: return 1258; /* VIETNAMESE_CHARSET */
    case 177: return 1255; /* HEBREW_CHARSET */
    case 178: return 1256; /* ARABIC_CHARSET */
    case 186: return 1257; /* BALTIC_CHARSET */
    case 204: return 1251; /* RUSSIAN_CHARSET */
    case 222: return 874;  /* THAI_CHARSET */
    case 238: return 1250; /* EASTEUROPE_CHARSET */
    case 0:   return 1252; /* ANSI_CHARSET */
    default:  return tt_acp;
    }
}
static WINAPI __attribute__((noinline, cold)) UINT font_cp_of_slow(HDC h)
{
    gdi_guard g; gdi_dc *dc; gdi_font *font; gdi_face *f;
    if (!dc_font(h, &dc, &font, &f)) return tt_acp;
    return font_cp_from_charset(font->lf.lfCharSet);
}
static WINAPI TT_NOSP UINT font_cp_of(HDC h)
{
    {
        gdi_shared_guard_ms sg;
        if (__builtin_expect((bool)sg, 1)) {
            gdi_dc *dc = static_cast<gdi_dc *>(gdi_get_shared(h, G_DC));
            if (!dc) return tt_acp;
            if (gdi_obj_fast_trylock(dc)) {
                UINT cp = tt_acp;
                if (gdi_get_shared(h, G_DC) == dc) {
                    gdi_font *font = static_cast<gdi_font *>(gdi_get_shared(dc->s.font, G_FONT));
                    if (font) cp = font_cp_from_charset(font->lf.lfCharSet);
                }
                gdi_obj_fast_unlock(dc);
                return cp;
            }
        }
    }
    return font_cp_of_slow(h);
}
static bool cp_is_dbcs(UINT cp) { return cp == 932 || cp == 936 || cp == 949 || cp == 950 || cp == 1361; }
static WINAPI TT_NOSP UINT cp_char_to_u16(UINT cp, UINT c)
{
    c &= 0xFFFFu;
    char b[2]; int n = 0;
    if (c > 0xFF && cp_is_dbcs(cp)) {
        typedef BOOL (WINAPI *idlb_t)(UINT, BYTE);
        static void *idlb_slot;
        auto idlb = (idlb_t)tt_cached_builtin(&idlb_slot, "kernel32", "IsDBCSLeadByteEx");
        if (idlb && idlb(cp, (BYTE)(c >> 8))) b[n++] = (char)(c >> 8);
    }
    b[n++] = (char)(c & 0xFF);
    WCHAR w[2];
    typedef int (WINAPI *m2w_t)(UINT, DWORD, const char *, int, WCHAR *, int);
    static void *m2w_slot;
    auto m2w = (m2w_t)tt_cached_builtin(&m2w_slot, "kernel32", "MultiByteToWideChar");
    if (m2w && m2w(cp, 0, b, n, w, 2) == 1) return w[0];
    return tt_acp_to_utf16(b, n, w, 2) == 1 ? w[0] : (c & 0xFF);
}
/* Batch-convert an a_range_ok() range [first, first + n - 1] (n <= 256) to UTF-16 outside the GDI lock. */
static void cp_range_to_u16(UINT cp, UINT first, size_t n, WCHAR *out)
{
    if (!cp_is_dbcs(cp) && first + n - 1 <= 0xFFu) {
        size_t hi_off = n;
        for (size_t i = 0; i < n; i++) {
            UINT c = first + (UINT)i;
            if (c < 0x80u) out[i] = (WCHAR)c;
            else { hi_off = i; break; }
        }
        if (hi_off < n) {
            size_t cnt = n - hi_off;
            char buf[256];
            for (size_t j = 0; j < cnt; j++) buf[j] = (char)(first + hi_off + j);
            typedef int (WINAPI *m2w_t)(UINT, DWORD, const char *, int, WCHAR *, int);
            static void *m2w_slot;
            auto m2w = (m2w_t)tt_cached_builtin(&m2w_slot, "kernel32", "MultiByteToWideChar");
            if (!m2w || m2w(cp, 0, buf, (int)cnt, out + hi_off, (int)cnt) != (int)cnt) {
                for (size_t j = 0; j < cnt; j++) out[hi_off + j] = (WCHAR)cp_char_to_u16(cp, first + (UINT)(hi_off + j));
            }
        }
        return;
    }
    for (size_t i = 0; i < n; i++) {
        UINT c = first + (UINT)i;
        out[i] = c < 0x80u ? (WCHAR)c : (WCHAR)cp_char_to_u16(cp, c);
    }
}
static BOOL get_char_widths_u16_host(HDC h, const WCHAR *u16, size_t n, int *out, bool *is_raster_out = nullptr)
{
    {
        text_shared t(h);
        if (t.dc) {
            gdi_face *f = t.fc->face;
            double sx = gdi_scale_x(t.dc);
            bool ok = true;
            for (size_t i = 0; i < n; i++) {
                const char_hit *hit = f->chars.peek(u16[i]);
                if (!hit) { ok = false; break; }
                const glyph *gl = hit->who->glyphs.peek(hit->gi);
                if (!gl) { ok = false; break; }
                out[i] = (int)lround(sx ? gl->adv / sx : gl->adv);
            }
            if (ok) {
                if (is_raster_out) *is_raster_out = false;
                return TRUE;
            }
        }
    }
    gdi_guard g; gdi_dc *dc; gdi_font *font; gdi_face *f;
    if (!dc_font(h, &dc, &font, &f)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (is_raster_out) *is_raster_out = raster_font(font);
    double sx = gdi_scale_x(dc);
    face_pin pin(f);
    for (size_t i = 0; i < n; i++) { FT_UInt gi; gdi_face_impl *fi = char_face(f, u16[i], &gi, true); int adv = render(*fi, gi, f).adv; out[i] = (int)lround(sx ? adv / sx : adv); }
    return TRUE;
}
/* the code range of GetCharWidth(32)A, GetCharABCWidthsA and their Float forms: single bytes in a
 * single-byte (or UTF-8) code page; in a double-byte one codes up to 0xFFFF that share the lead byte
 * (lead << 8 | trail). Windows fails any other range (bug: they were all taken, 0..0xFFFFFFFF
 * walked four billion characters through the caller's buffer). */
static bool a_range_ok(UINT first, UINT last, UINT cp)
{
    if (last < first) return false;
    return (tt_acp_dbcs() || cp_is_dbcs(cp)) ? last <= 0xFFFF && (first ^ last) <= 0xFF : last <= 0xFF;
}
/* GetCharWidth(32)A: a range of ANSI code page characters */
static WINAPI BOOL tt_GetCharWidth32A(HDC h, UINT first, UINT last, int *out)
{
    UINT cp = font_cp_of(h);
    if (!out || !a_range_ok(first, last, cp)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (tt_cp_is_utf8(cp)) return get_char_width32_w(h, first, last, out);
    const size_t n = (size_t)(last - first) + 1;
    WCHAR u16[256];
    int w[256];
    cp_range_to_u16(cp, first, n, u16);
    bool is_raster = false;
    if (!get_char_widths_u16_host(h, u16, n, w, &is_raster)) return FALSE;
    if (tt_mem_writable(out, n * sizeof *out) && tt_poke_copy(out, w, n * sizeof *out)) return TRUE;
#ifndef __i386__
    if (!is_raster) tt_raise_av(true, out);
#endif
    return FALSE;
}
/* GetCharWidthI and GetCharABCWidthsI: fast() under text_shared when all glyphs are cached, else one() under gdi_guard */
template <class T, class Fast, class F> static BOOL glyph_widths(HDC h, UINT first, UINT n, const WORD *gis, T *out, Fast fast, F one)
{
    if (n && !gis && (first > 0xFFFFu || (uint64_t)n > 0x10000u - (uint64_t)first)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    size_t gi_bytes = 0, out_bytes = 0;
    if (n && ((gis && !tt::checked_mul((size_t)n, sizeof(WORD), &gi_bytes)) ||
              !tt::checked_mul((size_t)n, sizeof *out, &out_bytes))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (n && ((gis && !tt_mem_readable(gis, gi_bytes)) || (out && !tt_mem_writable(out, out_bytes)))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    tt::guest_array<WORD> gi(gis ? n : 0);
    tt::guest_array<T> w(n);
    if (!gi.p || !w.p) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    if (n && gis && !gi.read(gis, n)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    bool done = false;
    if (out) {
        text_shared t(h);
        if (t.dc) done = fast(gdi_scale_x(t.dc), t.fc->face, gis ? gi.p : nullptr, first, n, w.p);
    }
    if (!done) {
        gdi_guard g; gdi_dc *dc; gdi_font *font; gdi_face *f;
        if (!dc_font(h, &dc, &font, &f)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
        if (!out) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        double sx = gdi_scale_x(dc);
        face_pin pin(f);
        for (UINT i = 0; i < n; i++) one(sx, f, gis ? gi.p[i] : first + i, &w.p[i]);
    }
    if (tt_mem_writable(out, out_bytes) && w.write(out, n)) return TRUE;
    tt_set_last_error(ERROR_NOACCESS);
    return FALSE;
}
static WINAPI BOOL tt_GetCharWidthI(HDC h, UINT first, UINT n, const WORD *gis, int *out)
{
    return glyph_widths<int>(h, first, n, gis, out,
        [](double sx, const gdi_face *f, const WORD *gi, UINT first_, UINT cnt, int *w) {
            for (UINT i = 0; i < cnt; i++) {
                const glyph *gl = f->main.glyphs.peek(gi ? gi[i] : first_ + i);
                if (!gl) return false;
                w[i] = (int)lround(sx ? gl->adv / sx : gl->adv);
            }
            return true;
        },
        [](double sx, gdi_face *f, FT_UInt gi, int *w) { int adv = render(f->main, gi, f).adv; *w = (int)lround(sx ? adv / sx : adv); });
}
static BOOL get_char_width_float_w_host(HDC h, UINT first, UINT last, float *out)
{
    if (!out || last < first || last > 0xFFFF) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    const size_t n = (size_t)(last - first) + 1;
    tt::guest_array<int, 64> w(n);
    if (!w.p) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    if (!get_char_width32_w_host(h, first, last, w.p)) return FALSE;
    for (size_t i = 0; i < n; i++) out[i] = (float)w.p[i] / 16.0f;
    return TRUE;
}
static WINAPI BOOL get_char_width_float_w(HDC h, UINT first, UINT last, float *out)
{
    if (!out || last < first || last > 0xFFFF) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    const size_t n = (size_t)(last - first) + 1;
    tt::guest_array<float, 64> f(n);
    if (!f.p) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    if (!get_char_width_float_w_host(h, first, last, f.p)) return FALSE;
    return tt_mem_writable(out, n * sizeof *out) && f.write(out, n);
}
static WINAPI BOOL tt_GetCharWidthFloatW(HDC h, UINT first, UINT last, float *out) { return get_char_width_float_w(h, first, last, out); }
typedef struct { int abcA; UINT abcB; int abcC; } ABC_;
static FT_UInt apply_vert_subst(const gdi_face_impl &fi, FT_UInt gi)
{
    if (!fi.vertical || fi.vert_subst.empty()) return gi;
    auto it = fi.vert_subst.find((uint16_t)gi);
    return it != fi.vert_subst.end() ? (FT_UInt)it->second : gi;
}
static bool vertical_glyph_box(gdi_face_impl &fi, FT_UInt gi, int *out_x0, int *out_bw, int *out_bh, int *out_y1, int *out_adv)
{
    tt::SysvScopedLock fl(fi.file->mu);
    FT_Face face = activate(fi);
    if (FT_Load_Glyph(face, gi, FT_LOAD_NO_BITMAP | FT_LOAD_NO_HINTING)) return false;
    FT_GlyphSlot s = face->glyph;
    FT_BBox bb; FT_Outline_Get_CBox(&s->outline, &bb);
    long hx0 = bb.xMin >> 6, hy0 = bb.yMin >> 6, hx1 = (bb.xMax + 63) >> 6, hy1 = (bb.yMax + 63) >> 6;
    long hbw = std::max(1L, hx1 - hx0), hbh = std::max(1L, hy1 - hy0);
    TT_OS2 *os2 = (TT_OS2 *)FT_Get_Sfnt_Table(face, FT_SFNT_OS2);
    double sc = (double)fi.em / std::max<int>(1, face->units_per_EM);
    int otm_desc = os2 ? (int)lround(os2->sTypoDescender * sc) : -fi.descent;
    uint16_t vadv_u = 0; int16_t tsb_u = 0;
    int vadv = fi.em, tsb = 0;
    if (read_vmtx(face, gi, &vadv_u, &tsb_u)) {
        vadv = (int)lround(vadv_u * sc);
        tsb = (int)lround(tsb_u * sc);
    } else {
        tsb = (int)(fi.ascent - hy1);
    }
    *out_x0 = tsb;
    *out_bw = (int)hbh;
    *out_bh = (int)hbw;
    *out_y1 = (int)(hx1 + otm_desc);
    *out_adv = vadv;
    return true;
}
static void abc_of(double sx, gdi_face *owner, gdi_face_impl &fi, FT_UInt gi, ABC_ *abc)
{
    auto d2lx = [&](double v) { return (int)lround(sx ? v / sx : v); };
    if (fi.vertical) {
        gi = apply_vert_subst(fi, gi);
        int x0, bw, bh, y1, vadv;
        if (vertical_glyph_box(fi, gi, &x0, &bw, &bh, &y1, &vadv)) {
            abc->abcA = d2lx(x0);
            abc->abcB = (UINT)d2lx(bw);
            abc->abcC = d2lx(vadv - x0 - bw);
            return;
        }
    }
    const glyph &gl = render(fi, gi, owner);
    int a = gl.w ? gl.left : 0, b = gl.w ? gl.w : 1, c = gl.adv - a - b;
    abc->abcA = d2lx(a); abc->abcB = (UINT)d2lx(b); abc->abcC = d2lx(c);
}
static BOOL get_char_abc_widths_w_host(HDC h, UINT first, UINT last, ABC_ *out, bool has_out = true)
{
    const size_t n = has_out && out && last >= first && last <= 0xFFFF ? (size_t)(last - first) + 1 : 0;
    if (n) {
        text_shared t(h);
        if (t.dc && !t.fc->face->main.vertical) {
            gdi_face *f = t.fc->face;
            double sx = gdi_scale_x(t.dc);
            bool ok = true;
            for (size_t i = 0; i < n; i++) {
                const char_hit *hit = f->chars.peek(first + (UINT)i);
                if (!hit || hit->who->vertical) { ok = false; break; }
                const glyph *gl = hit->who->glyphs.peek(hit->gi);
                if (!gl) { ok = false; break; }
                int a = gl->w ? gl->left : 0, b = gl->w ? gl->w : 1, c = gl->adv - a - b;
                out[i].abcA = (int)lround(sx ? a / sx : a);
                out[i].abcB = (UINT)(int)lround(sx ? b / sx : b);
                out[i].abcC = (int)lround(sx ? c / sx : c);
            }
            if (ok) return TRUE;
        }
    }
    gdi_guard g; gdi_dc *dc; gdi_font *font; gdi_face *f;
    if (!dc_font(h, &dc, &font, &f)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!n) { if (!has_out || !out || last < first) tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    double sx = gdi_scale_x(dc);
    face_pin pin(f);
    for (size_t i = 0; i < n; i++) { FT_UInt gi; gdi_face_impl *fi = char_face(f, first + (UINT)i, &gi, true); abc_of(sx, f, *fi, gi, &out[i]); }
    return TRUE;
}
static WINAPI BOOL get_char_abc_widths_w(HDC h, UINT first, UINT last, ABC_ *out)
{
    const size_t n = out && last >= first && last <= 0xFFFF ? (size_t)(last - first) + 1 : 0;
    tt::guest_array<ABC_> w(n);
    if (!w.p) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    if (!get_char_abc_widths_w_host(h, first, last, w.p, out != nullptr)) return FALSE;
    return tt_mem_writable(out, n * sizeof *out) && w.write(out, n);   /* Win11: the last error stays (sweep112) */
}
static WINAPI BOOL tt_GetCharABCWidthsW(HDC h, UINT first, UINT last, ABC_ *out) { return get_char_abc_widths_w(h, first, last, out); }
static BOOL get_char_abc_widths_u16_host(HDC h, const WCHAR *u16, size_t n, ABC_ *out)
{
    {
        text_shared t(h);
        if (t.dc && !t.fc->face->main.vertical) {
            gdi_face *f = t.fc->face;
            double sx = gdi_scale_x(t.dc);
            bool ok = true;
            for (size_t i = 0; i < n; i++) {
                const char_hit *hit = f->chars.peek(u16[i]);
                if (!hit || hit->who->vertical) { ok = false; break; }
                const glyph *gl = hit->who->glyphs.peek(hit->gi);
                if (!gl) { ok = false; break; }
                int a = gl->w ? gl->left : 0, b = gl->w ? gl->w : 1, c = gl->adv - a - b;
                out[i].abcA = (int)lround(sx ? a / sx : a);
                out[i].abcB = (UINT)(int)lround(sx ? b / sx : b);
                out[i].abcC = (int)lround(sx ? c / sx : c);
            }
            if (ok) return TRUE;
        }
    }
    gdi_guard g; gdi_dc *dc; gdi_font *font; gdi_face *f;
    if (!dc_font(h, &dc, &font, &f)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    double sx = gdi_scale_x(dc);
    face_pin pin(f);
    for (size_t i = 0; i < n; i++) { FT_UInt gi; gdi_face_impl *fi = char_face(f, u16[i], &gi, true); abc_of(sx, f, *fi, gi, &out[i]); }
    return TRUE;
}
static WINAPI BOOL tt_GetCharABCWidthsA(HDC h, UINT first, UINT last, ABC_ *out)
{
    UINT cp = font_cp_of(h);
    if (!out || !a_range_ok(first, last, cp)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (tt_cp_is_utf8(cp)) return get_char_abc_widths_w(h, first, last, out);
    const size_t n = (size_t)(last - first) + 1;
    WCHAR u16[256];
    ABC_ w[256];
    cp_range_to_u16(cp, first, n, u16);
    if (!get_char_abc_widths_u16_host(h, u16, n, w)) return FALSE;
    return tt_mem_writable(out, n * sizeof *out) && tt_poke_copy(out, w, n * sizeof *out);
}
static WINAPI BOOL tt_GetCharABCWidthsI(HDC h, UINT first, UINT n, const WORD *gis, ABC_ *out)
{
    return glyph_widths<ABC_>(h, first, n, gis, out,
        [](double sx, const gdi_face *f, const WORD *gi, UINT first_, UINT cnt, ABC_ *abc) {
            if (f->main.vertical) return false;
            for (UINT i = 0; i < cnt; i++) {
                const glyph *gl = f->main.glyphs.peek(gi ? gi[i] : first_ + i);
                if (!gl) return false;
                int a = gl->w ? gl->left : 0, b = gl->w ? gl->w : 1, c = gl->adv - a - b;
                abc[i].abcA = (int)lround(sx ? a / sx : a);
                abc[i].abcB = (UINT)(int)lround(sx ? b / sx : b);
                abc[i].abcC = (int)lround(sx ? c / sx : c);
            }
            return true;
        },
        [](double sx, gdi_face *f, FT_UInt gi, ABC_ *abc) { abc_of(sx, f, f->main, gi, abc); });
}
typedef struct { float A, B, C; } ABCFLOAT_;
static BOOL get_char_abc_widths_float_w_host(HDC h, UINT first, UINT last, ABCFLOAT_ *out)
{
    if (!out || last < first || last > 0xFFFF) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    const size_t n = (size_t)(last - first) + 1;
    tt::guest_array<ABC_, 32> a(n);
    if (!a.p) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    if (!get_char_abc_widths_w_host(h, first, last, a.p)) return FALSE;
    for (size_t i = 0; i < n; i++) out[i] = { (float)a.p[i].abcA, (float)a.p[i].abcB, (float)a.p[i].abcC };
    return TRUE;
}
static WINAPI BOOL get_char_abc_widths_float_w(HDC h, UINT first, UINT last, ABCFLOAT_ *out)
{
    if (!out || last < first || last > 0xFFFF) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    const size_t n = (size_t)(last - first) + 1;
    tt::guest_array<ABCFLOAT_, 32> f(n);
    if (!f.p) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    if (!get_char_abc_widths_float_w_host(h, first, last, f.p)) return FALSE;
    return tt_mem_writable(out, n * sizeof *out) && f.write(out, n);
}
static WINAPI BOOL tt_GetCharABCWidthsFloatW(HDC h, UINT first, UINT last, ABCFLOAT_ *out) { return get_char_abc_widths_float_w(h, first, last, out); }
static bool glyph_indices(HDC h, const WCHAR *s, int n, WORD *out, DWORD flags);
static WINAPI DWORD get_glyph_indices_w(HDC h, LPCWSTR s, int n, WORD *out, DWORD flags)
{
    if (!s || !out || n <= 0) return 0xFFFFFFFF;
    size_t bytes = 0;
    /* Win11: probe before allocating so huge/unmapped n fails cleanly without clobbering LastError (sweep112) */
    if (!tt::checked_mul((size_t)n, sizeof(WCHAR), &bytes) ||
        !tt_mem_readable(s, bytes) || !tt_mem_writable(out, bytes))
        return 0xFFFFFFFF;
    tt::guest_array<WCHAR> str((size_t)n);
    tt::guest_array<WORD> gi((size_t)n);
    if (!str.p || !gi.p) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0xFFFFFFFF; }
    return str.read(s, (size_t)n) && glyph_indices(h, str.p, n, gi.p, flags) && gi.write(out, (size_t)n) ? (DWORD)n : 0xFFFFFFFF;
}
static bool glyph_indices(HDC h, const WCHAR *s, int n, WORD *out, DWORD flags)
{
    {
        text_shared t(h);
        if (t.dc && !t.fc->face->main.vertical) {
            const gdi_face *f = t.fc->face;
            const WORD miss = (flags & 1 /* GGI_MARK_NONEXISTING_GLYPHS */) ? 0xFFFF : 0;
            bool ok = true;
            for (int i = 0; i < n; i++) {
                const char_hit *hit = f->chars.peek(s[i]);
                if (!hit) { ok = false; break; }
                FT_UInt gi = (hit->who == &f->main) ? hit->gi : 0;
                out[i] = gi ? (WORD)gi : miss;
            }
            if (ok) return true;
        }
    }
    gdi_guard g; gdi_dc *dc; gdi_font *font; gdi_face *f;
    if (!dc_font(h, &dc, &font, &f)) return false;
    if (raster_font(font)) {
        UINT cp = font_cp_from_charset(realized_charset(f, font->lf));
        const raster_strike *rs = find_raster_strike(font->lf.lfFaceName, font->lf.lfHeight, font->lf.lfWidth, dc ? gdi_scale_y(dc) : 1.0, dc ? gdi_scale_x(dc) : 1.0, nullptr, nullptr);
        char_range cr = font_char_range(f->main.file);
        WORD def_g = (flags & 1 /* GGI_MARK_NONEXISTING_GLYPHS */) ? 0xFFFF : (WORD)(rs ? rs->def_char : cr.def);
        typedef int (WINAPI *w2m_t)(UINT, DWORD, const WCHAR *, int, char *, int, const char *, BOOL *);
        static void *w2m_slot;
        auto w2m = (w2m_t)tt_cached_builtin(&w2m_slot, "kernel32", "WideCharToMultiByte");
        for (int i = 0; i < n; i++) {
            WCHAR wc = s[i];
            if (wc >= 0x20 && wc < 0x80) { out[i] = wc; continue; }
            char buf[4] = {}; BOOL used_def = FALSE;
            int nb = w2m ? w2m(cp, 0x400 /* WC_NO_BEST_FIT_CHARS */, &wc, 1, buf, sizeof buf, nullptr, &used_def) : 0;
            if (nb == 1 && !used_def && (unsigned char)buf[0] >= 0x20) out[i] = (WORD)(unsigned char)buf[0];
            else out[i] = def_g;
        }
        return true;
    }
    {
        tt::SysvScopedLock fl(f->main.file->mu);
        for (int i = 0; i < n; i++) {
            FT_UInt gi = FT_Get_Char_Index(f->main.face, s[i]);
            if (gi) {
                if (!f->chars.peek(s[i])) f->chars.emplace(s[i], char_hit{ &f->main, gi });
                gi = apply_vert_subst(f->main, gi);
            }
            out[i] = gi ? (WORD)gi : (flags & 1 /* GGI_MARK_NONEXISTING_GLYPHS */) ? 0xFFFF : 0;
        }
    }
    return true;
}
static WINAPI DWORD tt_GetGlyphIndicesW(HDC h, LPCWSTR s, int n, WORD *out, DWORD flags) { return get_glyph_indices_w(h, s, n, out, flags); }
static WINAPI DWORD tt_GetGlyphIndicesA(HDC h, LPCSTR s, int n, WORD *out, DWORD flags)
{
    if (n < 0) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0xFFFFFFFF; }
    if (n == 0) return (s && out && gdi_has_dc(h, false)) ? 0 : 0xFFFFFFFF;
    if (n > 0 && (!s || !tt_mem_readable(s, (size_t)n))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0xFFFFFFFF;
    }
    if (!out) return 0xFFFFFFFF; /* Win11 26100 (S146-RP-13): NULL out -> GDI_ERROR/kept */
    if (!gdi_has_dc(h, false)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0xFFFFFFFF; } /* Win11 26100 (S146-OPEN-10): invalid/NULL HDC -> 87 */
    /* convert using the selected font's charset code page (not only ACP) */
    UINT cp = font_cp_of(h);
    size_t wlen = (size_t)n + 1u, wbytes = 0;
    if (!tt::checked_mul(wlen, sizeof(WCHAR), &wbytes)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return 0xFFFFFFFF;
    }
    tt::guest_array<char, 256> a((size_t)n);
    tt::guest_array<WCHAR, 256> w(wlen);
    if (!a.p || !w.p) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0xFFFFFFFF; }
    if (!a.read(s, (size_t)n)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0xFFFFFFFF; }
    w.p[0] = 0;
    int wn = 0;
    if (n > 0) {
        typedef int (WINAPI *m2w_t)(UINT, DWORD, const char *, int, WCHAR *, int);
        static void *m2w_slot;
        auto m2w = (m2w_t)tt_cached_builtin(&m2w_slot, "kernel32", "MultiByteToWideChar");
        wn = m2w ? m2w(cp, 0, a.p, n, w.p, n) : tt_acp_to_utf16(a.p, n, w.p, n);
    }
    if (wn <= 0) return 0xFFFFFFFF;
    size_t obytes = 0;
    if (!tt::checked_mul((size_t)wn, sizeof(WORD), &obytes) || !tt_mem_writable(out, obytes)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0xFFFFFFFF;
    }
    tt::guest_array<WORD, 256> gi((size_t)wn);
    if (!gi.p) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0xFFFFFFFF; }
    return glyph_indices(h, w.p, wn, gi.p, flags) && gi.write(out, (size_t)wn) ? (DWORD)wn : 0xFFFFFFFF;
}
/* Patch SFNT 'name' table family/subfamily/full-name entries (IDs 1/2/4) for substituted Windows core fonts
 * so GetFontData('name') matches EnumFontFamiliesEx and GetOutlineTextMetrics while preserving all other IDs. */
static bool build_aliased_name_table(FT_Face face, const std::string &fam, const std::string &style, std::vector<uint8_t> *out)
{
    FT_ULong len = 0;
    if (FT_Load_Sfnt_Table(face, FT_MAKE_TAG('n', 'a', 'm', 'e'), 0, nullptr, &len) || len < 6)
        return false;
    std::vector<uint8_t> src(len);
    if (FT_Load_Sfnt_Table(face, FT_MAKE_TAG('n', 'a', 'm', 'e'), 0, src.data(), &len)) return false;
    uint16_t count = tt_rd16_be(src.data() + 2);
    uint16_t str_off = tt_rd16_be(src.data() + 4);
    size_t hdr_len = 6u + (size_t)count * 12u;
    if (hdr_len > len || hdr_len > 0xFFFFu || str_off > len) return false;
    std::string full = (style == "Regular") ? fam : (fam + " " + style);
    auto encode = [](const std::string &s, uint16_t plat) -> std::vector<uint8_t> {
        std::vector<uint8_t> b;
        if (plat == 3 || plat == 0) {
            b.reserve(s.size() * 2);
            for (unsigned char c : s) { b.push_back(0); b.push_back(c); }
        } else {
            b.assign(s.begin(), s.end());
        }
        return b;
    };
    uint16_t new_str_off = (uint16_t)hdr_len;
    std::vector<uint8_t> hdr(hdr_len, 0), strings;
    tt_wr16_be(hdr.data(), 0);   /* format 0 */
    tt_wr16_be(hdr.data() + 2, count);
    tt_wr16_be(hdr.data() + 4, new_str_off);
    for (uint16_t i = 0; i < count; i++) {
        const uint8_t *r = src.data() + 6 + (size_t)i * 12;
        uint16_t plat = tt_rd16_be(r), enc = tt_rd16_be(r + 2), lang = tt_rd16_be(r + 4), nid = tt_rd16_be(r + 6);
        uint16_t rlen = tt_rd16_be(r + 8), roff = tt_rd16_be(r + 10);
        std::vector<uint8_t> val;
        if (nid == 1) val = encode(fam, plat);
        else if (nid == 2) val = encode(style, plat);
        else if (nid == 4) val = encode(full, plat);
        else if ((size_t)str_off + roff + rlen <= len) val.assign(src.data() + str_off + roff, src.data() + str_off + roff + rlen);
        if (strings.size() + val.size() > 0xFFFFu) return false;
        uint16_t off = (uint16_t)strings.size(), vlen = (uint16_t)val.size();
        strings.insert(strings.end(), val.begin(), val.end());
        uint8_t *w = hdr.data() + 6 + (size_t)i * 12;
        tt_wr16_be(w, plat); tt_wr16_be(w + 2, enc); tt_wr16_be(w + 4, lang);
        tt_wr16_be(w + 6, nid); tt_wr16_be(w + 8, vlen); tt_wr16_be(w + 10, off);
    }
    out->swap(hdr);
    out->insert(out->end(), strings.begin(), strings.end());
    return true;
}
/* n bytes of a font table (tag 0: of the file) into the program's memory, in parts: no copy of a whole 25 MB CJK file */
static bool sfnt_to_guest(FT_Face face, FT_ULong tag, uint64_t offset, void *out, size_t n)
{
    FT_Byte part[2048];
    for (size_t at = 0; at < n; ) {
        FT_ULong c = (FT_ULong)std::min(sizeof part, n - at);
        if (FT_Load_Sfnt_Table(face, tag, (FT_Long)(offset + at), part, &c) || !tt_poke_copy((uint8_t *)out + at, part, c)) return false;
        at += c;
    }
    return true;
}
static WINAPI __attribute__((noinline)) DWORD get_font_data_impl(gdi_face_impl &m, DWORD table, DWORD offset, void *out, DWORD n)
{
    tt::SysvScopedLock fl(m.file->mu);
    if (table == 0x656d616e /* 'name' */ && !m.alias_family.empty()) {
        std::vector<uint8_t> patched;
        if (build_aliased_name_table(m.face, m.alias_family, m.alias_style, &patched)) {
            if (offset >= patched.size()) return 0xFFFFFFFF;
            if (!out || !n) return (DWORD)(patched.size() - offset);
            size_t c = std::min<size_t>(n, patched.size() - offset);
            if (!c) return 0;
            return tt_mem_writable(out, c) && tt_poke_copy(out, patched.data() + offset, c) ? (DWORD)c : 0xFFFFFFFF;
        }
    }
    FT_ULong tag = table == 0x66637474 /* 'ttcf' */ ? 0 : __builtin_bswap32(table), len = 0;
    if (FT_Load_Sfnt_Table(m.face, tag, 0, nullptr, &len)) return 0xFFFFFFFF;
    if (offset >= len) return 0xFFFFFFFF;   /* Win11: also at the end ('head' at 54) */
    if (!out || !n) return (DWORD)(len - offset);
    FT_ULong c = std::min<FT_ULong>(n, len - offset);
    if (!c) return 0;
    return tt_mem_writable(out, c) && sfnt_to_guest(m.face, tag, offset, out, c) ? (DWORD)c : 0xFFFFFFFF;
}
static WINAPI __attribute__((noinline, cold)) DWORD get_font_data_slow(HDC h, DWORD table, DWORD offset, void *out, DWORD n)
{
    gdi_guard g; gdi_dc *dc; gdi_font *font; gdi_face *f;
    if (!dc_font(h, &dc, &font, &f) || raster_font(font)) return 0xFFFFFFFF;   /* Win11: a raster font has no tables */
    return get_font_data_impl(f->main, table, offset, out, n);
}
static WINAPI TT_NOSP DWORD tt_GetFontData(HDC h, DWORD table, DWORD offset, void *out, DWORD n)
{
    {
        text_shared t(h);
        if (__builtin_expect(t.dc != nullptr, 1)) return get_font_data_impl(t.fc->face->main, table, offset, out, n);
    }
    return get_font_data_slow(h, table, offset, out, n);
}
/* GetTextCharsetInfo: the realized charset and the face's FONTSIGNATURE (OS/2 Unicode and code page ranges) */
static void font_signature(FT_Face face, DWORD sig[6]);
static void char_width_info_impl(gdi_dc *dc, gdi_face_impl &m, int out[3])
{
    tt::SysvScopedLock fl(m.file->mu);
    TT_HoriHeader *hh = (TT_HoriHeader *)FT_Get_Sfnt_Table(m.face, FT_SFNT_HHEA);
    double s = (double)m.em / std::max<int>(1, m.face->units_per_EM);
    int lsb = hh ? (int)lround(hh->min_Left_Side_Bearing * s) : 0;
    int rsb = hh ? (int)lround(hh->min_Right_Side_Bearing * s) : 0;
    if (m.synth_italic) {
        lsb -= std::max(1, (int)lround(m.descent * 0.3));
        rsb -= std::max(1, (int)lround(m.ascent * 0.3));
    }
    out[0] = dev_to_log_x(dc, lsb);
    out[1] = dev_to_log_x(dc, rsb);
    out[2] = 0;
}
bool gdi_char_width_info(HDC h, int out[3])
{
    {
        text_shared t(h);
        if (t.dc) { char_width_info_impl(t.dc, t.fc->face->main, out); return true; }
    }
    gdi_guard g; gdi_dc *dc; gdi_font *font; gdi_face *f;
    if (!dc_font(h, &dc, &font, &f)) return false;
    if (raster_font(font)) { out[0] = out[1] = out[2] = 0; return true; }
    char_width_info_impl(dc, f->main, out);
    return true;
}
/* The realized font as DirectWrite and browsers ask for it: the first is three DWORDs, the second starts with its
 * size, 16 or 24 bytes */
static WINAPI bool realization(HDC h, DWORD *flags, DWORD *id, int *face_index, WORD *simulations = nullptr)
{
    {
        text_shared t(h);
        if (t.dc) {
            gdi_face *f = t.fc->face;
            { tt::SysvScopedLock fl(f->main.file->mu); *flags = FT_IS_SCALABLE(f->main.face) ? 3 : 1; }
            *id = f->main.file->id; *face_index = f->main.index;
            if (simulations) *simulations = (WORD)((f->main.synth_bold ? 1 : 0) | (f->main.synth_italic ? 2 : 0));
            return true;
        }
    }
    gdi_guard g; gdi_dc *dc; gdi_font *font; gdi_face *f;
    if (!dc_font(h, &dc, &font, &f)) return false;
    { tt::SysvScopedLock fl(f->main.file->mu); *flags = (!raster_font(font) && FT_IS_SCALABLE(f->main.face)) ? 3 : 1; }
    *id = f->main.file->id; *face_index = f->main.index;
    if (simulations) *simulations = (WORD)((f->main.synth_bold ? 1 : 0) | (f->main.synth_italic ? 2 : 0));
    return true;
}
static WINAPI TT_NOSP BOOL tt_GdiRealizationInfo(HDC h, DWORD *info)
{
    DWORD flags, id; int face;
    NTSTATUS st = 0;
    if (!info || !tt_probe_write_range(info, 3 * sizeof(DWORD), &st) || !realization(h, &flags, &id, &face)) return FALSE;
    const DWORD out[3] = { flags, 1, id };   /* (the second: a cache number) */
    return tt_poke_copy(info, out, sizeof out);
}
static WINAPI BOOL tt_GetFontRealizationInfo(HDC h, void *info)
{
    struct { DWORD size, flags, cache_num, instance_id, file_count; WORD face_index, simulations; } out = {};
    NTSTATUS st = 0;
    if (!info || !tt_peek_copy(&out.size, info, sizeof out.size)) return FALSE;
    if (out.size != 16 && out.size != 24) return FALSE;
    if (!tt_probe_write_range(info, out.size, &st)) return FALSE;
    int face;
    if (!realization(h, &out.flags, &out.instance_id, &face, &out.simulations)) return FALSE;
    out.cache_num = 1; out.file_count = 1; out.face_index = (WORD)face;
    return tt_poke_copy(info, &out, out.size);
}
/* the open font file GetFontRealizationInfo named; NULL: the last error is set. GDI lock (shared or exclusive) held */
static WINAPI ft_file *instance_file(DWORD id)
{
    auto it = files_by_id.find(id);
    if (it != files_by_id.end()) return it->second;
    tt_set_last_error(ERROR_INVALID_PARAMETER);
    return nullptr;
}
/* a font's file: its time, size and path (a font in memory has no path) */
static WINAPI BOOL tt_GetFontFileInfo(DWORD id, DWORD, void *info, SIZE_T size, SIZE_T *needed)
{
    NTSTATUS pst = 0;
    SIZE_T z = 0;
    if (needed && !tt_poke_copy(needed, &z, sizeof z)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    if (info && size && !tt_probe_write_range(info, size, &pst)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    std::string path;
    struct { uint64_t time, size; } out = {};
    bool found = false;
    {
        gdi_shared_guard_ms sg;
        if (sg) {
            ft_file *f = instance_file(id);
            if (!f) return FALSE;
            if (f->mem) out.size = f->mem->len;
            path = f->path;
            found = true;
        }
    }
    if (!found) {
        gdi_guard g;
        ft_file *f = instance_file(id);
        if (!f) return FALSE;
        if (f->mem) out.size = f->mem->len;
        path = f->path;
    }
    struct stat st;
    WCHAR *w = nullptr;
    if (!path.empty() && !stat(path.c_str(), &st)) {
        out.size = (uint64_t)st.st_size;
        out.time = tt_unix_timespec_to_ft100(st.st_mtim);   /* FILETIME */
        if (char *win = tt_unix_to_win(path.c_str())) {
            for (char *p = win; *p; p++) if (*p >= 'a' && *p <= 'z') *p = (char)(*p - 32);
            w = tt_u2w(win, -1); free(win);
        }
    }
    static const WCHAR none[1] = { 0 };
    const size_t bytes = (w ? tt_wcslen(w) + 1 : 1) * sizeof(WCHAR), need = sizeof out + bytes;
    if (needed && !tt_poke_copy(needed, &need, sizeof need)) { free(w); tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    bool fits = info && size >= need;
    if (fits) {
        if (!tt_poke_copy(info, &out, sizeof out) ||
            !tt_poke_copy((uint8_t *)info + sizeof out, w ? w : none, bytes)) {
            tt_set_last_error(998 /* ERROR_NOACCESS */);
            fits = false;
        }
    } else tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
    free(w);
    return fits;
}
static WINAPI BOOL font_file_data_locked(ft_file *f, uint64_t offset, void *out, SIZE_T n)
{
    tt::SysvScopedLock fl(f->mu);
    FT_ULong size = 0;   /* table 0: the whole file */
    if (FT_Load_Sfnt_Table(f->face, 0, 0, nullptr, &size) || offset > size || n > size - offset) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!n || !out || !tt_mem_writable(out, n)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    if (!sfnt_to_guest(f->face, 0, offset, out, n)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_GetFontFileData(DWORD id, DWORD, uint64_t offset, void *out, SIZE_T n)
{
    {
        gdi_shared_guard_ms sg;
        if (sg) {
            ft_file *f = instance_file(id);
            return f ? font_file_data_locked(f, offset, out, n) : FALSE;
        }
    }
    gdi_guard g;
    ft_file *f = instance_file(id);
    if (!f) return FALSE;
    return font_file_data_locked(f, offset, out, n);
}
static WINAPI __attribute__((noinline)) int get_text_charset_info_fill(gdi_face *f, const LOGFONTW_ &lf, void *sig, DWORD s[6])
{
    int cs = realized_charset(f, lf);
    if (sig) {
        { tt::SysvScopedLock fl(f->main.file->mu); font_signature(f->main.face, s); }
        if (virtual_symbol_font(f, lf)) { s[4] = 0x80000000u; s[5] = 0; }
        else if (virtual_oem_font(lf)) s[4] |= 0x40000000u;
    }
    return cs;
}
static WINAPI __attribute__((noinline, cold)) int get_text_charset_info_slow(HDC h, void *sig)
{
    DWORD s[6] = {};
    int cs = 1 /* DEFAULT_CHARSET */;
    {
        gdi_guard g; gdi_dc *dc; gdi_font *font; gdi_face *f;
        if (dc_font(h, &dc, &font, &f))
            cs = get_text_charset_info_fill(f, font->lf, sig, s);
    }
    return !sig || (tt_mem_writable(sig, sizeof s) && tt_poke_copy(sig, s, sizeof s)) ? cs : 1;
}
static WINAPI TT_NOSP int tt_GetTextCharsetInfo(HDC h, void *sig, DWORD flags)
{
    (void)flags;
    DWORD s[6] = {};
    int cs = 1 /* DEFAULT_CHARSET */;
    bool done = false;
    {
        text_shared t(h);
        if (__builtin_expect(t.dc != nullptr, 1)) {
            cs = get_text_charset_info_fill(t.fc->face, t.font->lf, sig, s);
            done = true;
        }
    }
    if (__builtin_expect(!done, 0)) return get_text_charset_info_slow(h, sig);
    return !sig || (tt_mem_writable(sig, sizeof s) && tt_poke_copy(sig, s, sizeof s)) ? cs : 1;
}
static WINAPI TT_NOSP int tt_GetTextCharset(HDC h) { return tt_GetTextCharsetInfo(h, nullptr, 0); }
/* GetKerningPairs: the format 0 subtables of the 'kern' table (GDI ignores GPOS kerning), glyphs mapped
 * back to characters, amounts scaled to the font size as Windows rounds them */
typedef struct { WORD wFirst, wSecond; int iKernAmount; } KERNINGPAIR_;
static WINAPI __attribute__((noinline, cold)) DWORD kern_pair_count_slow(ft_file *file)
{
    tt::SysvScopedLock fl(file->mu);
    if (__atomic_load_n(&file->have_kern_info, __ATOMIC_RELAXED)) return file->kern_count;
    DWORD cnt = 0;
    FT_ULong len = 0;
    if (!FT_Load_Sfnt_Table(file->face, FT_MAKE_TAG('k', 'e', 'r', 'n'), 0, nullptr, &len) && len >= 4) {
        std::vector<uint8_t> t;
        if (tt::try_vec_grow(t, len)) {
            t.resize(len);
            if (!FT_Load_Sfnt_Table(file->face, FT_MAKE_TAG('k', 'e', 'r', 'n'), 0, t.data(), &len)) {
                auto be16 = [&](size_t o) { return o + 2 <= t.size() ? (unsigned)(t[o] << 8 | t[o + 1]) : 0u; };
                unsigned ntables = be16(2);
                size_t at = 4;
                for (unsigned i = 0; i < ntables && at + 6 <= t.size(); i++) {
                    unsigned sublen = be16(at + 2), coverage = be16(at + 4);
                    if (sublen < 6) break;
                    size_t sub_end = std::min(t.size(), at + (size_t)sublen);
                    if ((coverage >> 8) == 0 && (coverage & 1) && !(coverage & 4) && at + 14 <= sub_end) {
                        unsigned n = be16(at + 6);
                        unsigned max_n = (unsigned)((sub_end - (at + 14)) / 6);
                        cnt += std::min(n, max_n);
                    }
                    at += sublen;
                }
            }
        }
    }
    file->kern_count = cnt;
    __atomic_store_n(&file->have_kern_info, true, __ATOMIC_RELEASE);
    return cnt;
}
static inline DWORD kern_pair_count(ft_file *file)
{
    if (__builtin_expect(__atomic_load_n(&file->have_kern_info, __ATOMIC_ACQUIRE), 1)) return file->kern_count;
    return kern_pair_count_slow(file);
}
static void kerning_pairs(gdi_face_impl &m, std::vector<KERNINGPAIR_> &out)
{
    out.clear();
    DWORD expected = kern_pair_count(m.file);
    if (!expected) return;
    tt::SysvScopedLock fl(m.file->mu);
    FT_ULong len = 0;
    if (FT_Load_Sfnt_Table(m.face, FT_MAKE_TAG('k', 'e', 'r', 'n'), 0, nullptr, &len) || len < 4) return;
    std::vector<uint8_t> t;
    if (!tt::try_vec_grow(t, len)) return;
    t.resize(len);
    if (FT_Load_Sfnt_Table(m.face, FT_MAKE_TAG('k', 'e', 'r', 'n'), 0, t.data(), &len)) return;
    auto be16 = [&](size_t o) { return o + 2 <= t.size() ? (unsigned)(t[o] << 8 | t[o + 1]) : 0u; };
    std::vector<uint16_t> to_char;
    if (!tt::try_vec_grow(to_char, 65536)) return;
    to_char.assign(65536, 0);
    FT_UInt gi; FT_ULong c = FT_Get_First_Char(m.face, &gi);
    while (gi) { if (c <= 0xFFFF && gi <= 0xFFFF && !to_char[gi]) to_char[gi] = (uint16_t)c; c = FT_Get_Next_Char(m.face, c, &gi); }
    long upem = m.face->units_per_EM ? m.face->units_per_EM : 2048, ppem = m.em;
    (void)tt::try_vec_grow(out, expected);
    unsigned ntables = be16(2);
    size_t at = 4;
    for (unsigned i = 0; i < ntables && at + 6 <= t.size(); i++) {
        unsigned sublen = be16(at + 2), coverage = be16(at + 4);
        if (sublen < 6) break;
        size_t sub_end = std::min(t.size(), at + (size_t)sublen);
        if ((coverage >> 8) == 0 && (coverage & 1) /* horizontal */ && !(coverage & 4) /* not cross-stream */ && at + 14 <= sub_end) {
            unsigned n = be16(at + 6);
            for (unsigned k = 0; k < n; k++) {
                size_t r = at + 14 + (size_t)k * 6;
                if (r + 6 > sub_end) break;
                long v = (short)be16(r + 4) * ppem;   /* Windows' rounding (as Wine found it) */
                if (v < 0) v -= upem / 2 + ppem; else if (v > 0) v += upem / 2 + ppem;
                if (!tt::try_vec_grow(out, out.size() + 1)) return;
                out.push_back({ to_char[be16(r)], to_char[be16(r + 2)], (int)(v / upem) });
            }
        }
        at += sublen;
    }
}
static __attribute__((noinline)) DWORD get_kerning_pairs_w_fill_sysv(HDC h, DWORD n, void *pairs, bool host_out)
{
    std::vector<KERNINGPAIR_> all;
    DWORD c = 0;
    bool done = false;
    {
        text_shared t(h);
        if (t.dc) {
            kerning_pairs(t.fc->face->main, all);
            c = std::min<DWORD>(n, (DWORD)all.size());
            for (DWORD i = 0; i < c; i++) all[i].iKernAmount = dev_to_log_x(t.dc, all[i].iKernAmount);
            done = true;
        }
    }
    if (!done) {
        gdi_guard g; gdi_dc *dc; gdi_font *font; gdi_face *f;
        if (!dc_font(h, &dc, &font, &f, false) || raster_font(font)) return 0;   /* Win11: a raster font has no pairs (sweep112) */
        kerning_pairs(f->main, all);
        c = std::min<DWORD>(n, (DWORD)all.size());
        for (DWORD i = 0; i < c; i++) all[i].iKernAmount = dev_to_log_x(dc, all[i].iKernAmount);
    }
    static_assert(sizeof(KERNINGPAIR_) == 8);
    if (host_out) {
        if (c) memcpy(pairs, all.data(), (size_t)c * 8);
        return c;
    }
    return tt_mem_writable(pairs, (size_t)c * 8) && tt_poke_copy(pairs, all.data(), (size_t)c * 8) ? c : 0;   /* Win11: the last error stays */
}
static WINAPI __attribute__((noinline)) DWORD get_kerning_pairs_w_fill(HDC h, DWORD n, void *pairs, bool host_out)
{
    return get_kerning_pairs_w_fill_sysv(h, n, pairs, host_out);
}
static __attribute__((noinline, cold)) DWORD get_kerning_pairs_w_count_slow_sysv(HDC h)
{
    gdi_guard g; gdi_dc *dc; gdi_font *font; gdi_face *f;
    if (!dc_font(h, &dc, &font, &f, false) || raster_font(font)) return 0;   /* Win11: a raster font has no pairs (sweep112) */
    return kern_pair_count(f->main.file);
}
static WINAPI __attribute__((noinline, cold)) DWORD get_kerning_pairs_w_count_slow(HDC h)
{
    return get_kerning_pairs_w_count_slow_sysv(h);
}
static WINAPI TT_NOSP DWORD get_kerning_pairs_w(HDC h, DWORD n, void *pairs, bool host_out)
{
    if (!n && pairs) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    if (pairs) return get_kerning_pairs_w_fill(h, n, pairs, host_out);
    {
        text_shared t(h);
        if (__builtin_expect(t.dc != nullptr, 1)) return kern_pair_count(t.fc->face->main.file);
    }
    return get_kerning_pairs_w_count_slow(h);
}
static WINAPI TT_NOSP DWORD tt_GetKerningPairsW(HDC h, DWORD n, void *pairs) { return get_kerning_pairs_w(h, n, pairs, false); }
/* GetKerningPairsA: the pairs whose characters the ANSI code page has as single bytes, as those bytes
 * (bug: only ASCII pairs, the ANSI code page taken as UTF-8) */
static int acp_single(WCHAR c)
{
    if (c < 0x80) return c;
    if (tt_cp_is_utf8(tt_acp)) return -1;
    char b[4]; WCHAR back = 0;
    if (tt_utf16_to_acp(&c, 1, b, sizeof b) != 1 || tt_acp_to_utf16(b, 1, &back, 1) != 1 || back != c) return -1;   /* no best fit */
    return (unsigned char)b[0];
}
static WINAPI DWORD tt_GetKerningPairsA(HDC h, DWORD n, void *pairs)
{
    if (!n && pairs) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    DWORD total = 0;
    bool got_count = false;
    {
        text_shared t(h);
        if (__builtin_expect(t.dc != nullptr, 1)) {
            total = kern_pair_count(t.fc->face->main.file);
            got_count = true;
        }
    }
    if (!got_count) total = get_kerning_pairs_w_count_slow_sysv(h);
    if (!total) return 0;
    size_t w_bytes = 0;
    if (!tt::checked_mul((size_t)total, sizeof(KERNINGPAIR_), &w_bytes)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return 0;
    }
    std::unique_ptr<KERNINGPAIR_[]> w(new (std::nothrow) KERNINGPAIR_[total]);
    if (!w) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    DWORD got = get_kerning_pairs_w_fill_sysv(h, total, w.get(), true);
    DWORD c = 0;
    for (DWORD i = 0; i < got; i++) {
        KERNINGPAIR_ k = w[i];
        int f = acp_single(k.wFirst), sc = acp_single(k.wSecond);
        if (f < 0 || sc < 0) continue;
        if (pairs) {
            if (c >= n) break;
            k.wFirst = (WORD)f;
            k.wSecond = (WORD)sc;
            w[c] = k;   /* compact in-place: c <= i always */
        }
        c++;
    }
    if (!pairs) return c;
    size_t bytes = (size_t)c * sizeof(KERNINGPAIR_);
    return tt_mem_writable(pairs, bytes) && tt_poke_copy(pairs, w.get(), bytes) ? c : 0;   /* Win11: the last error stays */
}
/* GCP_* flags of the selected font (as Wine derives them): DBCS code pages, Arabic shaping, kerning pairs */
static WINAPI DWORD tt_GetFontLanguageInfo(HDC h)
{
    {
        text_shared t(h);
        if (t.dc) {
            gdi_face *f = t.fc->face;
            DWORD sig[6] = {};
            { tt::SysvScopedLock fl(f->main.file->mu); font_signature(f->main.face, sig); }
            if (virtual_symbol_font(f, t.font->lf)) { sig[4] = 0x80000000u; sig[5] = 0; }
            else if (virtual_oem_font(t.font->lf)) sig[4] |= 0x40000000u;
            DWORD r = 0;
            if (sig[4] & 0x003F0000) r |= 0x0001;   /* GCP_DBCS */
            if (sig[4] & 0x00000040) r |= 0x0010;   /* GCP_GLYPHSHAPE (Arabic) */
            if (kern_pair_count(f->main.file)) r |= 0x0008;   /* GCP_USEKERNING */
            return r;
        }
    }
    if (!gdi_has_dc(h, false)) return 0x8000;   /* GCP_ERROR */
    DWORD sig[6];
    tt_GetTextCharsetInfo(h, sig, 0);
    DWORD r = 0;
    if (sig[4] & 0x003F0000) r |= 0x0001;   /* GCP_DBCS */
    if (sig[4] & 0x00000040) r |= 0x0010;   /* GCP_GLYPHSHAPE (Arabic) */
    if (tt_GetKerningPairsW(h, 0, nullptr)) r |= 0x0008;   /* GCP_USEKERNING */
    return r;
}
static bool collect_unicode_ranges(gdi_face *f, std::vector<std::pair<uint32_t, uint32_t>> &ranges, uint32_t *total_out)
{
    uint32_t total = 0;
    tt::SysvScopedLock fl(f->main.file->mu);
    FT_UInt gi; FT_ULong c = FT_Get_First_Char(f->main.face, &gi);
    while (gi) {
        if (c > 0xFFFF) break;
        if (!ranges.empty() && ranges.back().first + ranges.back().second == c && ranges.back().second < 0xFFFF) ranges.back().second++;
        else {
            if (!tt::try_vec_grow(ranges, ranges.size() + 1)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return false; }
            ranges.push_back({ (uint32_t)c, 1 });
        }
        total++;
        c = FT_Get_Next_Char(f->main.face, c, &gi);
    }
    *total_out = total;
    return true;
}
static WINAPI __attribute__((noinline, cold)) bool ensure_glyphset_ms(ft_file *file)
{
    tt::SysvScopedLock fl(file->mu);
    if (__atomic_load_n(&file->have_glyphset, __ATOMIC_RELAXED)) return true;
    std::vector<std::pair<uint32_t, uint32_t>> ranges;
    uint32_t total = 0;
    FT_UInt gi; FT_ULong c = FT_Get_First_Char(file->face, &gi);
    while (gi) {
        if (c > 0xFFFF) break;
        if (!ranges.empty() && ranges.back().first + ranges.back().second == c && ranges.back().second < 0xFFFF) ranges.back().second++;
        else {
            if (!tt::try_vec_grow(ranges, ranges.size() + 1)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return false; }
            ranges.push_back({ (uint32_t)c, 1 });
        }
        total++;
        c = FT_Get_Next_Char(file->face, c, &gi);
    }
    DWORD size = (DWORD)(16 + ranges.size() * 4);
    std::vector<uint8_t> blob;
    if (!tt::try_vec_grow(blob, size)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return false; }
    blob.resize(size);
    DWORD v[4] = { size, 0, total, (DWORD)ranges.size() }; memcpy(blob.data(), v, 16);
    for (size_t i = 0; i < ranges.size(); i++) { WORD r[2] = { (WORD)ranges[i].first, (WORD)ranges[i].second }; memcpy(blob.data() + 16 + i * 4, r, 4); }
    file->glyphset.swap(blob);
    __atomic_store_n(&file->have_glyphset, true, __ATOMIC_RELEASE);
    return true;
}
static WINAPI __attribute__((noinline, cold)) DWORD get_font_unicode_ranges_slow(HDC h, void *gs)
{
    std::vector<std::pair<uint32_t, uint32_t>> ranges;
    uint32_t total = 0;
    {
        gdi_guard g; gdi_dc *dc; gdi_font *font; gdi_face *f;
        if (!dc_font(h, &dc, &font, &f, false)) return 0;
        if (!collect_unicode_ranges(f, ranges, &total)) return 0;
    }
    DWORD size = (DWORD)(16 + ranges.size() * 4);
    if (!gs) return size;
    std::unique_ptr<uint8_t[]> o(new (std::nothrow) uint8_t[size]);
    if (!o) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    DWORD v[4] = { size, 0, total, (DWORD)ranges.size() }; memcpy(o.get(), v, 16);
    for (size_t i = 0; i < ranges.size(); i++) { WORD r[2] = { (WORD)ranges[i].first, (WORD)ranges[i].second }; memcpy(o.get() + 16 + i * 4, r, 4); }
    return tt_mem_writable(gs, size) && tt_poke_copy(gs, o.get(), size) ? size : 0;   /* Win11: the last error stays */
}
static WINAPI TT_NOSP DWORD tt_GetFontUnicodeRanges(HDC h, void *gs)
{
    /* GLYPHSET { cbThis, flAccel, cGlyphsSupported, cRanges, WCRANGE ranges[] { WCHAR wcLow; USHORT cGlyphs } } */
    {
        text_shared t(h);
        if (__builtin_expect(t.dc != nullptr, 1)) {
            ft_file *file = t.fc->face->main.file;
            if (__builtin_expect(!__atomic_load_n(&file->have_glyphset, __ATOMIC_ACQUIRE), 0)) {
                if (!ensure_glyphset_ms(file)) return 0;
            }
            DWORD size = (DWORD)file->glyphset.size();
            if (!gs) return size;
            return tt_mem_writable(gs, size) && tt_poke_copy(gs, file->glyphset.data(), size) ? size : 0;
        }
    }
    return get_font_unicode_ranges_slow(h, gs);
}
static WINAPI TT_NOSP BOOL tt_GetRasterizerCaps(void *st, UINT n)
{
    UINT copy = std::min<UINT>(n, 6);
    if (!st) return FALSE;
    if (!copy) return tt_mem_writable(st, 1);
    WORD v[3] = { 6, 3 /* TT_AVAILABLE | TT_ENABLED */, 0 };
    return tt_poke_copy(st, v, copy);
}

/* OUTLINETEXTMETRICW */
typedef struct { BYTE b[10]; } PANOSE_;
typedef struct {
    UINT otmSize; TEXTMETRICW_ otmTextMetrics; BYTE otmFiller; PANOSE_ otmPanoseNumber; UINT otmfsSelection, otmfsType;
    int otmsCharSlopeRise, otmsCharSlopeRun, otmItalicAngle; UINT otmEMSquare; int otmAscent, otmDescent; UINT otmLineGap, otmsCapEmHeight, otmsXHeight;
    RECT otmrcFontBox; int otmMacAscent, otmMacDescent; UINT otmMacLineGap, otmusMinimumPPEM;
    POINT otmptSubscriptSize, otmptSubscriptOffset, otmptSuperscriptSize, otmptSuperscriptOffset; UINT otmsStrikeoutSize; int otmsStrikeoutPosition;
    int otmsUnderscoreSize, otmsUnderscorePosition; char *otmpFamilyName, *otmpFaceName, *otmpStyleName, *otmpFullName;
} OTM_;
static bool sfnt_name_u16(FT_Face face, FT_UShort name_id, std::u16string *out)
{
    if (!face) return false;
    FT_UInt cnt = FT_Get_Sfnt_Name_Count(face);
    std::u16string fallback;
    for (FT_UInt i = 0; i < cnt; i++) {
        FT_SfntName sn;
        if (FT_Get_Sfnt_Name(face, i, &sn) != 0 || sn.name_id != name_id || !sn.string || !sn.string_len) continue;
        if (sn.platform_id == 3 /* Microsoft */ && (sn.encoding_id == 1 || sn.encoding_id == 10)) {
            std::u16string s;
            s.reserve(sn.string_len / 2);
            for (FT_UInt k = 0; k + 1 < sn.string_len; k += 2)
                s.push_back((char16_t)(((unsigned)sn.string[k] << 8) | sn.string[k + 1]));
            if (sn.language_id == 0x0409) { *out = std::move(s); return true; }
            if (fallback.empty()) fallback = std::move(s);
        }
    }
    if (!fallback.empty()) { *out = std::move(fallback); return true; }
    return false;
}
/* Single-pass SFNT name table scan for the 4 OTM strings (ids 1, 2, 4, 3). */
static void sfnt_otm_names_u16(FT_Face face, std::u16string *family, std::u16string *style, std::u16string *full_name, std::u16string *unique_id)
{
    if (!face) return;
    FT_UInt cnt = FT_Get_Sfnt_Name_Count(face);
    std::u16string en[4], fb[4];
    bool have_en[4] = {}, have_fb[4] = {};
    int en_done = 0;
    for (FT_UInt i = 0; i < cnt && en_done < 4; i++) {
        FT_SfntName sn;
        if (FT_Get_Sfnt_Name(face, i, &sn) != 0 || !sn.string || !sn.string_len) continue;
        int slot = sn.name_id == 1 ? 0 : sn.name_id == 2 ? 1 : sn.name_id == 4 ? 2 : sn.name_id == 3 ? 3 : -1;
        if (slot < 0 || have_en[slot]) continue;
        if (sn.platform_id == 3 /* Microsoft */ && (sn.encoding_id == 1 || sn.encoding_id == 10)) {
            bool is_en = (sn.language_id == 0x0409);
            if (!is_en && have_fb[slot]) continue;
            std::u16string s;
            s.reserve(sn.string_len / 2);
            for (FT_UInt k = 0; k + 1 < sn.string_len; k += 2)
                s.push_back((char16_t)(((unsigned)sn.string[k] << 8) | sn.string[k + 1]));
            if (is_en) { en[slot] = std::move(s); have_en[slot] = true; en_done++; }
            else { fb[slot] = std::move(s); have_fb[slot] = true; }
        }
    }
    if (have_en[0] || have_fb[0]) *family = std::move(have_en[0] ? en[0] : fb[0]);
    if (have_en[1] || have_fb[1]) *style = std::move(have_en[1] ? en[1] : fb[1]);
    if (have_en[2] || have_fb[2]) *full_name = std::move(have_en[2] ? en[2] : fb[2]);
    else *full_name = *family;
    if (have_en[3] || have_fb[3]) *unique_id = std::move(have_en[3] ? en[3] : fb[3]);
}
static UINT fill_outline_text_metrics_locked(gdi_dc *dc, gdi_font *font, gdi_face *f, bool is_sys,
                                             UINT n, bool want_out, OTM_ *o_out, std::vector<uint8_t> *tail_out)
{
    gdi_face_impl &m = f->main;
    std::u16string family, style, face_name, unique_id;
    if (is_sys) {
        /* Win11 26100 returns sizeof(OUTLINETEXTMETRICW) + 32 (264 x64 / 248 x86) for stock SYSTEM_FONT */
        family = u"System";
        face_name = u"System";
    } else {
        tt::U16 fam(m.family.c_str()), sty(m.style.c_str());
        if (!fam.c_str() || !sty.c_str()) return 0;
        family = (const char16_t *)fam.c_str();
        style = (const char16_t *)sty.c_str();
        face_name = family;
        unique_id = family + u" " + style;
        {
            tt::SysvScopedLock fl(m.file->mu);
            sfnt_otm_names_u16(m.face, &family, &style, &face_name, &unique_id);
        }
        if (!m.alias_family.empty()) {
            tt::U16 af(m.alias_family.c_str()), as(m.alias_style.c_str());
            if (!af.c_str() || !as.c_str()) return 0;
            family = (const char16_t *)af.c_str();
            style = (const char16_t *)as.c_str();
            face_name = (m.alias_style == "Regular") ? family : (family + u" " + style);
        }
        if (font->lf.lfFaceName[0] == u'@') {
            family.insert(family.begin(), u'@');
            face_name.insert(face_name.begin(), u'@');
        }
    }
    UINT need = (UINT)(sizeof(OTM_) + (family.size() + 1 + face_name.size() + 1 + style.size() + 1 + unique_id.size() + 1) * 2);
    if (!want_out) return need;
    OTM_ o = {};
    o.otmSize = need;   /* Win11 26100 (S131-WO-58): otmSize always reports full required size */
    fill_metrics(dc, font, f, &o.otmTextMetrics);
    {
        tt::SysvScopedLock fl(m.file->mu);
        TT_OS2 *os2 = (TT_OS2 *)FT_Get_Sfnt_Table(m.face, FT_SFNT_OS2);
        TT_Postscript *post = (TT_Postscript *)FT_Get_Sfnt_Table(m.face, FT_SFNT_POST);
        TT_HoriHeader *hh = (TT_HoriHeader *)FT_Get_Sfnt_Table(m.face, FT_SFNT_HHEA);
        double s = (double)m.em / m.face->units_per_EM;
        auto L = [&](double v) { return dev_to_log_y(dc, v * s); };
        if (os2) {
            memcpy(o.otmPanoseNumber.b, os2->panose, 10);
            o.otmfsSelection = os2->fsSelection; o.otmfsType = os2->fsType & 0x30eu;
            if (m.synth_bold) { o.otmfsSelection |= 0x20u; o.otmfsSelection &= ~0x40u; }
            if (m.synth_italic) { o.otmfsSelection |= 0x01u; o.otmfsSelection &= ~0x40u; }
            o.otmAscent = L(os2->sTypoAscender); o.otmDescent = L(os2->sTypoDescender); o.otmLineGap = (UINT)L(os2->sTypoLineGap);
            o.otmsCapEmHeight = (UINT)dev_to_log_y(dc, (m.em + 1) / 2);
            o.otmsXHeight = (UINT)dev_to_log_y(dc, (m.em + 2) / 4);
            o.otmptSubscriptSize = { L(os2->ySubscriptXSize), L(os2->ySubscriptYSize) }; o.otmptSubscriptOffset = { L(os2->ySubscriptXOffset), L(os2->ySubscriptYOffset) };
            o.otmptSuperscriptSize = { L(os2->ySuperscriptXSize), L(os2->ySuperscriptYSize) }; o.otmptSuperscriptOffset = { L(os2->ySuperscriptXOffset), L(os2->ySuperscriptYOffset) };
            o.otmsStrikeoutSize = (UINT)L(os2->yStrikeoutSize); o.otmsStrikeoutPosition = L(os2->yStrikeoutPosition);
        } else { o.otmAscent = o.otmTextMetrics.tmAscent; o.otmDescent = -o.otmTextMetrics.tmDescent; }
        o.otmsCharSlopeRise = 1; o.otmsCharSlopeRun = 0;
        if (post) { o.otmItalicAngle = (int)(post->italicAngle >> 16) * 10; o.otmsUnderscoreSize = L(post->underlineThickness); o.otmsUnderscorePosition = L(post->underlinePosition); }
        o.otmEMSquare = is_sys ? (UINT)std::max<LONG>(1, o.otmTextMetrics.tmHeight - o.otmTextMetrics.tmInternalLeading) : m.face->units_per_EM;
        o.otmrcFontBox = { L(m.face->bbox.xMin), L(m.face->bbox.yMax), L(m.face->bbox.xMax), L(m.face->bbox.yMin) };
        if (hh) { o.otmMacAscent = L(hh->Ascender); o.otmMacDescent = L(hh->Descender); o.otmMacLineGap = (UINT)L(hh->Line_Gap); }
    }
    o.otmusMinimumPPEM = 9;
    /* the strings follow the structure; the pointers are offsets from its start */
    size_t off = sizeof(OTM_);
    tail_out->clear();
    auto put = [&](const std::u16string &str) -> char * {
        size_t at = off + tail_out->size(), bytes = (str.size() + 1) * 2;
        const uint8_t *p = (const uint8_t *)str.c_str();
        tail_out->insert(tail_out->end(), p, p + bytes);
        return (at + bytes <= n) ? (char *)(uintptr_t)at : nullptr;
    };
    o.otmpFamilyName = put(family); o.otmpFaceName = put(face_name); o.otmpStyleName = put(style); o.otmpFullName = put(unique_id);
    *o_out = o;
    return need;
}
static __attribute__((noinline)) UINT get_outline_text_metrics_w_sysv(HDC h, UINT n, OTM_ *out, bool host_out)
{
    /* sweep112: a bad buffer is 0 with the last error as it was, in a 32-bit program (UINT)-1 with 998 */
    auto unwritable = [] {
#ifdef __i386__
        tt_set_last_error(ERROR_NOACCESS);
        return ~0u;
#else
        return 0u;
#endif
    };
    OTM_ o = {};
    std::vector<uint8_t> tail;
    UINT need = 0;
    bool done = false;
    {
        text_shared t(h);
        if (t.dc) {
            if (!host_out && out && n && !tt_mem_writable(out, std::min<size_t>(n, sizeof *out))) return unwritable();
            need = fill_outline_text_metrics_locked(t.dc, t.font, t.fc->face, false, n, out && n, &o, &tail);
            done = true;
        }
    }
    if (!done) {
        gdi_guard g; gdi_dc *dc; gdi_font *font; gdi_face *f;
        if (!dc_font(h, &dc, &font, &f)) return 0;
        if (!host_out && out && n && !tt_mem_writable(out, std::min<size_t>(n, sizeof *out))) return unwritable();
        bool is_sys = false;
        if (raster_font(font)) {
            size_t flen = 0;
            while (flen < 32 && font->lf.lfFaceName[flen]) flen++;
            is_sys = tt_u16_ascii_ieq(font->lf.lfFaceName, flen, "System");
            if (!is_sys) return 0;
        }
        need = fill_outline_text_metrics_locked(dc, font, f, is_sys, n, out && n, &o, &tail);
    }
    if (!need || !out || !n) return need;
    if (!host_out && !tt_mem_writable(out, std::min<size_t>(n, need))) return unwritable();
    UINT ret = std::min<UINT>(n, need);
    if (host_out) {
        memcpy(out, &o, std::min<size_t>(n, sizeof o));
        if (n > sizeof o) memcpy(out + 1, tail.data(), std::min<size_t>(n - sizeof o, tail.size()));
        return ret;
    }
    if (!tt_poke_copy(out, &o, std::min<size_t>(n, sizeof o)) ||
        (n > sizeof o && !tt_poke_copy(out + 1, tail.data(), std::min<size_t>(n - sizeof o, tail.size())))) return unwritable();
    return ret;
}
static WINAPI UINT tt_GetOutlineTextMetricsW(HDC h, UINT n, OTM_ *out) { return get_outline_text_metrics_w_sysv(h, n, out, false); }

/* GetGlyphOutline: metrics, bitmaps (1 bpp and 2/4/8-bit gray) and outlines (TTPOLYGONHEADER) */
typedef struct { UINT gmBlackBoxX, gmBlackBoxY; POINT gmptGlyphOrigin; short gmCellIncX, gmCellIncY; } GLYPHMETRICS_;
typedef struct { WORD fract; short value; } FIXED_;
typedef struct { FIXED_ eM11, eM12, eM21, eM22; } MAT2_;
namespace {
struct outline_writer { std::vector<uint8_t> out; size_t header = 0, curve = 0; int cur_type = 0; bool cubic; FT_Vector last = {}; };
int32_t fix(FT_Pos v) { return (int32_t)((int64_t)v * 1024); }   /* 26.6 -> 16.16 (FT_Pos is 32 bits on i386) */
void put32(std::vector<uint8_t> &o, int32_t v) { uint8_t b[4]; memcpy(b, &v, 4); o.insert(o.end(), b, b + 4); }
void close_curve(outline_writer &w) { w.cur_type = 0; }
void add_point(outline_writer &w, int type, FT_Pos x, FT_Pos y)
{
    if (w.cur_type != type) {   /* a new TTPOLYCURVE { WORD wType, cpfx; POINTFX apfx[] } */
        w.curve = w.out.size();
        uint16_t hdr[2] = { (uint16_t)type, 0 };
        w.out.insert(w.out.end(), (uint8_t *)hdr, (uint8_t *)hdr + 4);
        w.cur_type = type;
    }
    put32(w.out, fix(x)); put32(w.out, fix(y));
    uint16_t cnt; memcpy(&cnt, &w.out[w.curve + 2], 2); cnt++; memcpy(&w.out[w.curve + 2], &cnt, 2);
    uint32_t cb; memcpy(&cb, &w.out[w.header], 4); cb = (uint32_t)(w.out.size() - w.header); memcpy(&w.out[w.header], &cb, 4);
}
int o_move(const FT_Vector *to, void *u)
{
    outline_writer &w = *(outline_writer *)u;
    w.header = w.out.size();   /* TTPOLYGONHEADER { DWORD cb, dwType (TT_POLYGON_TYPE 24); POINTFX pfxStart } */
    put32(w.out, 16); put32(w.out, 24); put32(w.out, fix(to->x)); put32(w.out, fix(to->y));
    w.cur_type = 0; w.last = *to;
    return 0;
}
int o_line(const FT_Vector *to, void *u) { outline_writer &w = *(outline_writer *)u; add_point(w, 1, to->x, to->y); w.last = *to; return 0; }   /* TT_PRIM_LINE */
int o_conic(const FT_Vector *c, const FT_Vector *to, void *u)
{
    outline_writer &w = *(outline_writer *)u;
    if (w.cubic) {   /* GGO_BEZIER: the same curve as a cubic, controls 2/3 of the way from each end to the quadratic's */
        add_point(w, 3, w.last.x + FT_MulDiv(c->x - w.last.x, 2, 3), w.last.y + FT_MulDiv(c->y - w.last.y, 2, 3));
        add_point(w, 3, to->x + FT_MulDiv(c->x - to->x, 2, 3), to->y + FT_MulDiv(c->y - to->y, 2, 3));
        add_point(w, 3, to->x, to->y);
        w.last = *to;
        return 0;
    }
    close_curve(w);
    add_point(w, 2, c->x, c->y); add_point(w, 2, to->x, to->y);   /* TT_PRIM_QSPLINE */
    close_curve(w);
    w.last = *to;
    return 0;
}
/* CFF cubics stay TT_PRIM_CSPLINE in GGO_NATIVE too, as Wine/Proton return them */
int o_cubic(const FT_Vector *a, const FT_Vector *b, const FT_Vector *to, void *u)
{
    outline_writer &w = *(outline_writer *)u;
    add_point(w, 3, a->x, a->y); add_point(w, 3, b->x, b->y); add_point(w, 3, to->x, to->y);   /* TT_PRIM_CSPLINE */
    w.last = *to;
    return 0;
}
}
static bool load_glyph_outline_ft(ft_file *ftf, FT_Size fts, int fi_ascent, int fi_descent, bool fi_synth_bold,
                                  FT_UInt gi, int load, UINT kind, bool xf, const FT_Matrix &mx,
                                  bool want_buf, DWORD n, void *buf,
                                  FT_BBox *bb_out, FT_Vector *adv_out, GLYPHMETRICS_ *gm_out,
                                  std::vector<uint8_t> *out_bytes, DWORD *ret_val_out)
{
    auto metrics_bytes = [](const GLYPHMETRICS_ &m) -> DWORD {
        uint64_t st = 0, sz = 0;
        return tt_dib_size(m.gmBlackBoxX, m.gmBlackBoxY, 1u, &st, &sz, 0xFFFFFFFEu) ? (DWORD)sz : 0xFFFFFFFFu;
    };
    tt::SysvScopedLock fl(ftf->mu);
    FT_Face face = ftf->face;
    if (face->size != fts) FT_Activate_Size(fts);
    if (FT_Load_Glyph(face, gi, load)) return false;
    FT_GlyphSlot s = face->glyph;
    FT_Vector adv = { s->advance.x, 0 };
    if (xf) { FT_Outline_Transform(&s->outline, &mx); FT_Vector_Transform(&adv, &mx); }
    FT_BBox bb = {};
    if (s->format == FT_GLYPH_FORMAT_BITMAP)
        bb = { (FT_Pos)s->bitmap_left * 64, ((FT_Pos)s->bitmap_top - (FT_Pos)s->bitmap.rows) * 64,
               ((FT_Pos)s->bitmap_left + (FT_Pos)s->bitmap.width) * 64, (FT_Pos)s->bitmap_top * 64 };
    else FT_Outline_Get_CBox(&s->outline, &bb);
    long x0 = bb.xMin >> 6, y0 = bb.yMin >> 6, x1 = (bb.xMax + 63) >> 6, y1 = (bb.yMax + 63) >> 6;
    if (!xf) {
        if (y1 > fi_ascent) y1 = fi_ascent;
        if (y0 < -fi_descent) y0 = -fi_descent;
        if (y1 < y0) y1 = y0;
    }
    GLYPHMETRICS_ out_gm = {};
    out_gm.gmBlackBoxX = (UINT)std::max(1L, x1 - x0); out_gm.gmBlackBoxY = (UINT)std::max(1L, y1 - y0);
    if (!xf && y1 - (long)out_gm.gmBlackBoxY < -fi_descent) y1 = std::min<long>(fi_ascent, -fi_descent + (long)out_gm.gmBlackBoxY);
    out_gm.gmptGlyphOrigin = { (LONG)x0, (LONG)y1 };
    out_gm.gmCellIncX = (short)(((adv.x + 32) >> 6) + (fi_synth_bold ? 1 : 0)); out_gm.gmCellIncY = (short)-((adv.y + 32) >> 6);
    DWORD ret_val = 0xFFFFFFFF;
    if (kind == 0) {
        ret_val = metrics_bytes(out_gm);
    } else if (kind == 2 || kind == 3) {
        outline_writer w; w.cubic = kind == 3;
        bool has_cubic = false;
        if (!w.cubic) {
            for (int pi = 0; pi < s->outline.n_points; pi++)
                if (FT_CURVE_TAG(s->outline.tags[pi]) == FT_CURVE_TAG_CUBIC) { has_cubic = true; break; }
        }
        if (!w.cubic && !has_cubic) {
            const FT_Outline &ol = s->outline;
            auto is_on = [&](int idx) { return (FT_CURVE_TAG(ol.tags[idx]) & 1) != 0; };
            for (int ci = 0; ci < ol.n_contours; ci++) {
                int first = ci == 0 ? 0 : ol.contours[ci - 1] + 1;
                int last = ol.contours[ci];
                if (last <= first) continue;
                bool all_same = true;
                for (int k = first + 1; k <= last; k++)
                    if (ol.points[k].x != ol.points[first].x || ol.points[k].y != ol.points[first].y) { all_same = false; break; }
                if (all_same) continue;
                FT_Vector start;
                std::vector<std::pair<FT_Vector, bool>> seq;
                seq.reserve((size_t)(last - first + 2));
                if (is_on(first)) {
                    start = ol.points[first];
                    for (int k = first + 1; k <= last; k++) seq.push_back({ ol.points[k], is_on(k) });
                } else if (is_on(last)) {
                    start = ol.points[last];
                    for (int k = first; k < last; k++) seq.push_back({ ol.points[k], is_on(k) });
                } else {
                    start = { (ol.points[last].x + ol.points[first].x) / 2, (ol.points[last].y + ol.points[first].y) / 2 };
                    for (int k = first; k <= last; k++) seq.push_back({ ol.points[k], is_on(k) });
                }
                if (!seq.empty() && !seq.back().second)
                    seq.push_back({ start, true });
                o_move(&start, &w);
                size_t si = 0;
                while (si < seq.size()) {
                    if (seq[si].second) {
                        add_point(w, 1 /* TT_PRIM_LINE */, seq[si].first.x, seq[si].first.y);
                        si++;
                    } else {
                        close_curve(w);
                        while (si < seq.size() && !seq[si].second) {
                            add_point(w, 2 /* TT_PRIM_QSPLINE */, seq[si].first.x, seq[si].first.y);
                            si++;
                        }
                        if (si < seq.size()) {
                            add_point(w, 2 /* TT_PRIM_QSPLINE */, seq[si].first.x, seq[si].first.y);
                            si++;
                        }
                        close_curve(w);
                    }
                }
            }
        } else {
            FT_Outline_Funcs fn = { o_move, o_line, o_conic, o_cubic, 0, 0 };
            FT_Outline_Decompose(&s->outline, &fn, &w);
        }
        if (!(w.out.empty() && want_buf)) {
            if (!want_buf) ret_val = (DWORD)w.out.size();
            else if (n >= w.out.size()) { *out_bytes = std::move(w.out); ret_val = (DWORD)out_bytes->size(); }
        }
    } else {
        bool mono = kind == 1;
        int levels = kind == 4 ? 4 : kind == 5 ? 16 : kind == 6 ? 64 : 1;
        if (((double)bb.xMax - bb.xMin + 192) * ((double)bb.yMax - bb.yMin + 192) <= 4096.0 * 4096.0 * 4096.0) {
            bool blank = s->format == FT_GLYPH_FORMAT_OUTLINE && !s->outline.n_contours;
            if (!FT_Render_Glyph(s, mono ? FT_RENDER_MODE_MONO : FT_RENDER_MODE_NORMAL)) {
                FT_Bitmap &b = s->bitmap;
                if (blank || !b.width || !b.rows) {
                    if (!want_buf) {
                        out_gm.gmBlackBoxX = 1; out_gm.gmBlackBoxY = 1; out_gm.gmptGlyphOrigin = { 0, 0 };
                        ret_val = 0;
                    }
                } else {
                    int bw = (int)b.width, bh = (int)b.rows;
                    out_gm.gmBlackBoxX = (UINT)bw; out_gm.gmBlackBoxY = (UINT)bh; out_gm.gmptGlyphOrigin = { s->bitmap_left, s->bitmap_top };
                    uint64_t stride64 = 0, size64 = 0;
                    if (tt_dib_size((uint64_t)b.width, (uint64_t)b.rows, mono ? 1u : 8u, &stride64, &size64, 0xFFFFFFFEu)) {
                        size_t pitch = (size_t)stride64;
                        DWORD size = (DWORD)size64;
                        if (!want_buf) {
                            ret_val = size;
                        } else if (n >= size) {
                            if (!tt_mem_writable(buf, size)) {
                                tt_set_last_error(ERROR_NOACCESS);
                            } else if (tt::try_vec_grow(*out_bytes, size)) {
                                FT_Bitmap px; FT_Bitmap_Init(&px);
                                if (!FT_Bitmap_Convert(s->library, &b, &px, 1) && (int)px.width == bw && (int)px.rows == bh) {
                                    int top = std::max(1, (int)px.num_grays - 1);
                                    out_bytes->assign(size, 0);
                                    for (int y = 0; y < bh; y++)
                                        for (int x = 0; x < bw; x++) {
                                            int v = px.buffer[(intptr_t)y * px.pitch + x] * 255 / top;
                                            uint8_t *o = out_bytes->data() + (size_t)y * pitch;
                                            if (mono) { if (v >= 128) o[x / 8] |= (uint8_t)(0x80 >> (x % 8)); }
                                            else o[x] = (uint8_t)((v * levels + 127) / 255);
                                        }
                                    ret_val = size;
                                }
                                FT_Bitmap_Done(s->library, &px);
                            }
                        }
                    }
                }
            }
        }
    }
    *bb_out = bb;
    *adv_out = adv;
    *gm_out = out_gm;
    *ret_val_out = ret_val;
    return true;
}
static WINAPI __attribute__((noinline)) DWORD get_glyph_outline_w_slow(HDC h, UINT ch, UINT fmt, GLYPHMETRICS_ *gm, DWORD n, void *buf, const MAT2_ *mat)
{
    auto answer = [&](const GLYPHMETRICS_ &m, DWORD r) {
        if (tt_poke_struct(gm, m)) return r;
        tt_set_last_error(ERROR_NOACCESS);
        return (DWORD)0xFFFFFFFF;
    };
    auto metrics_bytes = [](const GLYPHMETRICS_ &m) -> DWORD {
        uint64_t st = 0, sz = 0;
        return tt_dib_size(m.gmBlackBoxX, m.gmBlackBoxY, 1u, &st, &sz, 0xFFFFFFFEu) ? (DWORD)sz : 0xFFFFFFFFu;
    };
    int32_t m11, m12, m21, m22;
    memcpy(&m11, &mat->eM11, 4); memcpy(&m12, &mat->eM12, 4); memcpy(&m21, &mat->eM21, 4); memcpy(&m22, &mat->eM22, 4);
    bool singular = ((int64_t)m11 * m22 == (int64_t)m12 * m21);
    UINT ch16 = ch & 0xFFFFu;
    UINT kind = fmt & ~0x180u;
    FT_Matrix mx = { (FT_Fixed)m11, (FT_Fixed)m21, (FT_Fixed)m12, (FT_Fixed)m22 };
    bool xf = mx.xx != 0x10000 || mx.yy != 0x10000 || mx.xy || mx.yx;
    bool unhinted = (fmt & 0x100 /* GGO_UNHINTED */) || xf;
    bool want_buf = (buf != nullptr && n != 0);
    {
        bool sh_done = false;
        GLYPHMETRICS_ sh_gm = {};
        DWORD sh_ret = 0xFFFFFFFF;
        std::vector<uint8_t> sh_bytes;
        {
            text_shared t(h);
            if (t.dc) {
                if (singular) { tt_set_last_error(1003 /* ERROR_CAN_NOT_COMPLETE */); return 0xFFFFFFFF; }
                if (kind > 6) return 0xFFFFFFFF;
                gdi_face_impl *fi = &t.fc->face->main;
                FT_UInt gi = 0;
                if (fmt & 0x80 /* GGO_GLYPH_INDEX */) {
                    gi = ch16;
                } else {
                    { tt::SysvScopedLock fl(fi->file->mu); gi = FT_Get_Char_Index(fi->face, ch16); }
                    if (gi) gi = apply_vert_subst(*fi, gi);
                }
                if ((fmt & 0x80) || gi != 0) {
                    if (fi->vertical && kind == 0 && !xf) {
                        int vx0, vbw, vbh, vy1, vadv;
                        if (vertical_glyph_box(*fi, gi, &vx0, &vbw, &vbh, &vy1, &vadv)) {
                            sh_gm.gmBlackBoxX = (UINT)vbw; sh_gm.gmBlackBoxY = (UINT)vbh;
                            sh_gm.gmptGlyphOrigin = { vx0, vy1 };
                            sh_gm.gmCellIncX = (short)(vadv + (fi->synth_bold ? 1 : 0)); sh_gm.gmCellIncY = 0;
                            sh_ret = metrics_bytes(sh_gm);
                            sh_done = true;
                        }
                    }
                    if (!sh_done) {
                        bool scalable_ok = true;
                        if (xf) { tt::SysvScopedLock fl(fi->file->mu); scalable_ok = FT_IS_SCALABLE(fi->face); }
                        if (!scalable_ok) return 0xFFFFFFFF;
                        uint32_t box_key = gi | (unhinted ? 0x80000000u : 0);
                        if (kind == 0 && !xf) {
                            if (const outline_box *cached = fi->boxes.peek(box_key)) {
                                FT_BBox bb = cached->cbox;
                                FT_Pos adv_x = cached->adv;
                                long x0 = bb.xMin >> 6, y0 = bb.yMin >> 6, x1 = (bb.xMax + 63) >> 6, y1 = (bb.yMax + 63) >> 6;
                                if (y1 > fi->ascent) y1 = fi->ascent;
                                if (y0 < -fi->descent) y0 = -fi->descent;
                                if (y1 < y0) y1 = y0;
                                sh_gm.gmBlackBoxX = (UINT)std::max(1L, x1 - x0); sh_gm.gmBlackBoxY = (UINT)std::max(1L, y1 - y0);
                                if (y1 - (long)sh_gm.gmBlackBoxY < -fi->descent) y1 = std::min<long>(fi->ascent, -fi->descent + (long)sh_gm.gmBlackBoxY);
                                sh_gm.gmptGlyphOrigin = { (LONG)x0, (LONG)y1 };
                                sh_gm.gmCellIncX = (short)(((adv_x + 32) >> 6) + (fi->synth_bold ? 1 : 0)); sh_gm.gmCellIncY = 0;
                                sh_ret = metrics_bytes(sh_gm);
                                sh_done = true;
                            }
                        } else {
                            int load = unhinted ? FT_LOAD_NO_HINTING : (FT_LOAD_DEFAULT | (fi->mono_render ? FT_LOAD_TARGET_MONO : FT_LOAD_TARGET_NORMAL));
                            if (kind == 2 || kind == 3 || xf) load |= FT_LOAD_NO_BITMAP;
                            FT_BBox bb = {}; FT_Vector adv = {};
                            load_glyph_outline_ft(fi->file, fi->size, fi->ascent, fi->descent, fi->synth_bold,
                                                  gi, load, kind, xf, mx, want_buf, n, buf,
                                                  &bb, &adv, &sh_gm, &sh_bytes, &sh_ret);
                            sh_done = true;
                        }
                    }
                }
            }
        }
        if (sh_done) {
            if (sh_ret == 0xFFFFFFFF) return 0xFFFFFFFF;
            if (!sh_bytes.empty() && (!tt_mem_writable(buf, sh_bytes.size()) || !tt_poke_copy(buf, sh_bytes.data(), sh_bytes.size()))) {
                tt_set_last_error(ERROR_NOACCESS);
                return 0xFFFFFFFF;
            }
            return answer(sh_gm, sh_ret);
        }
    }
    gdi_guard g; gdi_dc *dc; gdi_font *font; gdi_face *f;
    /* Win11: no DC and a raster font fail without an error code, a singular matrix with ERROR_CAN_NOT_COMPLETE */
    if (!dc_font(h, &dc, &font, &f) || raster_font(font)) return 0xFFFFFFFF;
    if (singular) { tt_set_last_error(1003 /* ERROR_CAN_NOT_COMPLETE */); return 0xFFFFFFFF; }
    ch = ch16;
    FT_UInt gi; gdi_face_impl *fi;
    face_pin pin(f);
    if (fmt & 0x80 /* GGO_GLYPH_INDEX */) { gi = ch; fi = &f->main; }
    else { fi = char_face(f, ch, &gi, true); if (gi) gi = apply_vert_subst(*fi, gi); }
    if (kind > 6) return 0xFFFFFFFF;
    if (fi->vertical && kind == 0 && !xf) {
        int vx0, vbw, vbh, vy1, vadv;
        if (vertical_glyph_box(*fi, gi, &vx0, &vbw, &vbh, &vy1, &vadv)) {
            GLYPHMETRICS_ out_gm = {};
            out_gm.gmBlackBoxX = (UINT)vbw; out_gm.gmBlackBoxY = (UINT)vbh;
            out_gm.gmptGlyphOrigin = { vx0, vy1 };
            out_gm.gmCellIncX = (short)(vadv + (fi->synth_bold ? 1 : 0)); out_gm.gmCellIncY = 0;
            DWORD mb = metrics_bytes(out_gm);
            return mb == 0xFFFFFFFFu ? 0xFFFFFFFFu : answer(out_gm, mb);
        }
    }
    /* hints fit the untransformed pixel grid: a scaled or rotated glyph is loaded unhinted (linear advance) */
    int load = unhinted ? FT_LOAD_NO_HINTING : (FT_LOAD_DEFAULT | (fi->mono_render ? FT_LOAD_TARGET_MONO : FT_LOAD_TARGET_NORMAL));
    { tt::SysvScopedLock fl(fi->file->mu); if (xf && !FT_IS_SCALABLE(fi->face)) return 0xFFFFFFFF; }   /* a bitmap font cannot be transformed */
    /* GGO_NATIVE/BEZIER (and a transform) need the outline; metrics and bitmaps use an embedded strike like
     * ExtTextOut does, so a box from here fits the image it draws */
    if (kind == 2 || kind == 3 || xf) load |= FT_LOAD_NO_BITMAP;
    /* GGO_METRICS (layout code asks per character, per frame) comes from the face's box cache */
    uint32_t box_key = gi | (unhinted ? 0x80000000u : 0);
    bool cache = kind == 0 && !xf;
    outline_box *cached = cache ? fi->boxes.find(box_key) : nullptr;
    if (cached) {
        FT_BBox bb = cached->cbox;
        FT_Pos adv_x = cached->adv;
        GLYPHMETRICS_ out_gm = {};
        long x0 = bb.xMin >> 6, y0 = bb.yMin >> 6, x1 = (bb.xMax + 63) >> 6, y1 = (bb.yMax + 63) >> 6;
        if (y1 > fi->ascent) y1 = fi->ascent;
        if (y0 < -fi->descent) y0 = -fi->descent;
        if (y1 < y0) y1 = y0;
        out_gm.gmBlackBoxX = (UINT)std::max(1L, x1 - x0); out_gm.gmBlackBoxY = (UINT)std::max(1L, y1 - y0);
        if (y1 - (long)out_gm.gmBlackBoxY < -fi->descent) y1 = std::min<long>(fi->ascent, -fi->descent + (long)out_gm.gmBlackBoxY);
        out_gm.gmptGlyphOrigin = { (LONG)x0, (LONG)y1 };
        out_gm.gmCellIncX = (short)(((adv_x + 32) >> 6) + (fi->synth_bold ? 1 : 0)); out_gm.gmCellIncY = 0;
        DWORD mb = metrics_bytes(out_gm);
        return mb == 0xFFFFFFFFu ? 0xFFFFFFFFu : answer(out_gm, mb);
    }
    /* Face already pinned above; run FreeType glyph load / outline / rasterization off global gdi_lock under per-file mutex. */
    ft_file *ftf = fi->file;
    FT_Size fts = fi->size;
    int fi_ascent = fi->ascent, fi_descent = fi->descent;
    bool fi_synth_bold = fi->synth_bold;
    bool can_unlock = (tt_gdi_lock_depth() == 1);
    bool loaded = false;
    FT_BBox bb = {};
    FT_Vector adv = {};
    GLYPHMETRICS_ out_gm = {};
    DWORD ret_val = 0xFFFFFFFF;
    std::vector<uint8_t> out_bytes;
    {
        gdi_unlock_scope unlock(can_unlock);
        loaded = load_glyph_outline_ft(ftf, fts, fi_ascent, fi_descent, fi_synth_bold,
                                       gi, load, kind, xf, mx, want_buf, n, buf,
                                       &bb, &adv, &out_gm, &out_bytes, &ret_val);
    }
    if (loaded && cache) {
        fi->boxes.put(box_key, { bb, adv.x });
    }
    if (ret_val == 0xFFFFFFFF) return 0xFFFFFFFF;
    if (!out_bytes.empty() && (!tt_mem_writable(buf, out_bytes.size()) || !tt_poke_copy(buf, out_bytes.data(), out_bytes.size()))) {
        tt_set_last_error(ERROR_NOACCESS);
        return 0xFFFFFFFF;
    }
    return answer(out_gm, ret_val);
}
static WINAPI TT_NOSP DWORD tt_GetGlyphOutlineW(HDC h, UINT ch, UINT fmt, GLYPHMETRICS_ *gm, DWORD n, void *buf, const MAT2_ *pmat)
{
    if (!h || !gm || !pmat) return 0xFFFFFFFF;
    MAT2_ matrix;
    if (!tt_mem_writable(gm, sizeof *gm) || !tt_peek_copy(&matrix, pmat, sizeof matrix)) {
        tt_set_last_error(ERROR_NOACCESS);
        return 0xFFFFFFFF;
    }
    int32_t m11, m12, m21, m22;
    memcpy(&m11, &matrix.eM11, 4); memcpy(&m12, &matrix.eM12, 4); memcpy(&m21, &matrix.eM21, 4); memcpy(&m22, &matrix.eM22, 4);
    UINT kind = fmt & ~0x180u;
    if (__builtin_expect(kind == 0 && m11 == 0x10000 && m22 == 0x10000 && m12 == 0 && m21 == 0, 1)) {
        GLYPHMETRICS_ sh_gm = {};
        DWORD sh_ret = 0xFFFFFFFF;
        bool hit_ok = false;
        {
            text_shared t(h);
            if (__builtin_expect(t.dc != nullptr && !t.fc->face->main.vertical, 1)) {
                gdi_face_impl *fi = &t.fc->face->main;
                UINT ch16 = ch & 0xFFFFu;
                FT_UInt gi = 0;
                bool have_gi = false;
                if (fmt & 0x80 /* GGO_GLYPH_INDEX */) {
                    gi = ch16;
                    have_gi = true;
                } else if (const char_hit *ch_hit = t.fc->face->chars.peek(ch16)) {
                    if (ch_hit->who == fi && ch_hit->gi != 0) { gi = ch_hit->gi; have_gi = true; }
                }
                if (have_gi) {
                    uint32_t box_key = gi | ((fmt & 0x100 /* GGO_UNHINTED */) ? 0x80000000u : 0);
                    if (const outline_box *cached = fi->boxes.peek(box_key)) {
                        FT_BBox bb = cached->cbox;
                        FT_Pos adv_x = cached->adv;
                        long x0 = bb.xMin >> 6, y0 = bb.yMin >> 6, x1 = (bb.xMax + 63) >> 6, y1 = (bb.yMax + 63) >> 6;
                        if (y1 > fi->ascent) y1 = fi->ascent;
                        if (y0 < -fi->descent) y0 = -fi->descent;
                        if (y1 < y0) y1 = y0;
                        sh_gm.gmBlackBoxX = (UINT)std::max(1L, x1 - x0); sh_gm.gmBlackBoxY = (UINT)std::max(1L, y1 - y0);
                        if (y1 - (long)sh_gm.gmBlackBoxY < -fi->descent) y1 = std::min<long>(fi->ascent, -fi->descent + (long)sh_gm.gmBlackBoxY);
                        sh_gm.gmptGlyphOrigin = { (LONG)x0, (LONG)y1 };
                        sh_gm.gmCellIncX = (short)(((adv_x + 32) >> 6) + (fi->synth_bold ? 1 : 0)); sh_gm.gmCellIncY = 0;
                        uint64_t st = 0, sz = 0;
                        sh_ret = tt_dib_size(sh_gm.gmBlackBoxX, sh_gm.gmBlackBoxY, 1u, &st, &sz, 0xFFFFFFFEu) ? (DWORD)sz : 0xFFFFFFFFu;
                        hit_ok = true;
                    }
                }
            }
        }
        if (__builtin_expect(hit_ok, 1)) {
            if (sh_ret == 0xFFFFFFFF) return 0xFFFFFFFF;
            if (tt_poke_struct(gm, sh_gm)) return sh_ret;
            tt_set_last_error(ERROR_NOACCESS);
            return 0xFFFFFFFF;
        }
    }
    return get_glyph_outline_w_slow(h, ch, fmt, gm, n, buf, &matrix);
}
/* opengl.cpp: wglUseFontBitmaps */
DWORD tt_gdi_glyph_outline(HDC h, UINT ch, UINT fmt, void *gm, DWORD n, void *buf, const void *mat)
{ return tt_GetGlyphOutlineW(h, ch, fmt, (GLYPHMETRICS_ *)gm, n, buf, (const MAT2_ *)mat); }
static WINAPI DWORD tt_GetGlyphOutlineA(HDC h, UINT ch, UINT fmt, GLYPHMETRICS_ *gm, DWORD n, void *buf, const MAT2_ *mat)
{ return tt_GetGlyphOutlineW(h, (fmt & 0x80 /* GGO_GLYPH_INDEX */) ? ch : cp_char_to_u16(font_cp_of(h), ch), fmt, gm, n, buf, mat); }

/* ------------------------------------------------------------------ drawing text */

namespace {
/* Windows GDI ANTIALIASED_QUALITY 16-level grayscale gamma-ramp blending (matches GGO_GRAY4_BITMAP) */
static inline uint32_t gdi_aa_comp(uint32_t dst, uint32_t text, uint32_t alpha)
{
    static constexpr uint8_t ramp[17] = {
        0, 0x4d, 0x68, 0x7c, 0x8c, 0x9a, 0xa7, 0xb2,
        0xbd, 0xc7, 0xd0, 0xd9, 0xe1, 0xe9, 0xf0, 0xf8, 0xff
    };
    if (alpha >= 16) return text;
    if (alpha <= 1 || text == dst) return dst;
    uint32_t min_c = (ramp[alpha] * text) / 0xffu;
    uint32_t max_c = ramp[16 - alpha] + ((0xffu - ramp[16 - alpha]) * text) / 0xffu;
    if (dst > text) return text + ((dst - text) * (max_c - text)) / (0xffu - text);
    return text - ((text - dst) * (text - min_c)) / text;
}
void blend_glyph(gdi_view &v, pixman_region32_t &clip, const glyph &gl, int x, int y, uint32_t color, RECT &touched)
{
    if (!gl.w || !gl.h) return;
    int gx = x + gl.left, gy = y - gl.top;
    int n; pixman_box32_t *b = pixman_region32_rectangles(&clip, &n);
    uint32_t cr = (color >> 16) & 0xFF, cg = (color >> 8) & 0xFF, cb = color & 0xFF;
    for (int i = 0; i < n; i++) {
        int x0 = std::max(gx, b[i].x1), y0 = std::max(gy, b[i].y1), x1 = std::min(gx + gl.w, b[i].x2), y1 = std::min(gy + gl.h, b[i].y2);
        for (int yy = y0; yy < y1; yy++) {
            const uint8_t *m = gl.bits.data() + (size_t)(yy - gy) * gl.pitch - gx;
            uint32_t *row = v.px + (long)yy * v.pitch;
            for (int xx = x0; xx < x1; xx++) {
                uint32_t a = m[xx];
                if (!a) continue;
                uint32_t alpha = (a * 16u + 127u) / 255u;
                if (alpha <= 1) continue;
                if (alpha >= 16) { row[xx] = color; continue; }
                uint32_t d = row[xx];
                uint32_t r = gdi_aa_comp((d >> 16) & 0xFF, cr, alpha);
                uint32_t gg = gdi_aa_comp((d >> 8) & 0xFF, cg, alpha);
                uint32_t bb = gdi_aa_comp(d & 0xFF, cb, alpha);
                row[xx] = (r << 16) | (gg << 8) | bb;
            }
        }
    }
    touched.left = std::min<LONG>(touched.left, gx); touched.top = std::min<LONG>(touched.top, gy);
    touched.right = std::max<LONG>(touched.right, gx + gl.w); touched.bottom = std::max<LONG>(touched.bottom, gy + gl.h);
}
}
/* The device advances of a run (dx: the caller's; ETO_PDY's vertical ones to advy), with its glyphs cached for text_draw.
 * false: one is not cached, in shared mode only */
static bool text_advances(const gdi_dc *dc, gdi_face *f, const WCHAR *s, int n, bool gi, UINT rcp, const int *dx, bool pdy, int *adv, int *advy, const text_mode &mode, const glyph **out_gls = nullptr)
{
    double sx = gdi_scale_x(dc), sy = gdi_scale_y(dc);
    if (!dx) {
        return advances(sx, dc->s.charextra, dc->s.break_count, dc->s.break_extra, f, s, n, gi, adv, rcp, mode, out_gls);
    }
    for (int i = 0; i < n; i++) adv[i] = (int)lround(dx[pdy ? i * 2 : i] * sx);
    /* the second value of each pair moves the next character up (Windows: positive is up) */
    if (pdy) for (int i = 0; i < n; i++) advy[i] = -(int)lround(dx[i * 2 + 1] * sy);
    if (dc->path.open) return true;
    for (int i = 0; i < n; ) {
        int at = i;
        const glyph *gl = next_glyph(f, s, n, &i, gi, rcp, mode);
        if (!gl) return false;
        if (out_gls) {
            out_gls[at] = gl;
            for (int k = at + 1; k < i; k++) out_gls[k] = nullptr;
        }
    }
    return true;
}
static BOOL text_draw(gdi_dc *dc, gdi_font *font, gdi_face *f, int x, int y, UINT opts, const RECT *rc, const WCHAR *s, int n, UINT rcp, const int *adv, const int *advy, const text_mode &mode, const glyph *const *gls = nullptr);
/* text_out next to other threads' text calls, for cached glyphs on a memory DC with a 32 bpp bitmap; -1: it needs the
 * exclusive lock, else the result */
static int text_out_shared(HDC h, int x, int y, UINT opts, const RECT *rc, const WCHAR *s, int n, const int *dx)
{
    bool gi = opts & 0x10 /* ETO_GLYPH_INDEX */, pdy = opts & 0x2000 /* ETO_PDY */;
    int adv[max_shared_text], advy[max_shared_text];
    const glyph *gls[max_shared_text];
    text_shared t(h);
    gdi_dc *dc = t.dc;
    if (!dc || dc->kind != 0 || dc->type != G_MEMDC || dc->mf || dc->path.open || (gi && dc->s.break_extra)) return -1;
    const gdi_bitmap *b = dc->surface;
    if (!mem_bitmap_pinnable(b) || b->view || !b->top || !b->argb() || (dc->s.textalign & 1 /* TA_UPDATECP */) ||
        ((dc->s.text | dc->s.bk) >> 24) /* a palette index */ || t.font->lf.lfUnderline || t.font->lf.lfStrikeOut) return -1;
    const text_mode shared = { true, nullptr };
    if (!text_advances(dc, t.fc->face, s, n, gi, 0, dx, pdy, adv, advy, shared, gls)) return -1;
    return text_draw(dc, t.font, t.fc->face, x, y, opts, rc, s, n, 0, adv, pdy ? advy : nullptr, shared, gls);
}
/* the pointers of a text call as Windows 11 takes them (sweep112, gdiptr.*TextOut*; the rectangle: sweep170, eto.*): an unreadable
 * string is the program's access violation, an unreadable first spacing fails with last error 0, a spacing array that ends early
 * faults again. A rectangle that is used and cannot be read fails on a DIB section and is an access violation on everything else.
 * Before any buffer of ours, which an exception would leak. */
static bool text_args(HDC h, const RECT *&rc, UINT opts, const void *s, size_t n, size_t bytes, const int *dx, size_t ndx)
{
    if (!tt_mem_readable(s, bytes)) { tt_raise_av(false, s); return false; }
    if (rc && !tt_mem_readable(rc, sizeof *rc)) {
        bool dib = false, mf = false, there;
        {
            gdi_guard g;
            const gdi_dc *dc = gdi_get_dc(h);
            there = dc != nullptr;
            if (dc) { mf = dc->mf != nullptr; dib = dc->type == G_MEMDC && dc->surface && dc->surface->dib; }
        }
        const bool used = (opts & 2 /* ETO_OPAQUE */) || ((opts & 4 /* ETO_CLIPPED */) && (n || mf));
        if (used && there) {
            if (!dib || mf) tt_raise_av(false, rc);
            else if (n) tt_set_last_error(0);
            return false;
        }
        rc = nullptr;
    }
    if (dx && ndx && !tt_mem_readable(dx, sizeof *dx)) { tt_set_last_error(0); return false; }
    if (dx && ndx && !tt_mem_readable(dx, ndx * sizeof *dx)) { tt_raise_av(false, dx); return false; }
    return true;
}
/* Internal host-buffer text_out: rc, s, dx are already-validated host buffers (or NULL). */
static BOOL text_out_host(HDC h, int x, int y, UINT opts, const RECT *rc, const WCHAR *s, int n, const int *dx)
{
    if (n < 0) return FALSE;
    bool gi = opts & 0x10 /* ETO_GLYPH_INDEX */, pdy = opts & 0x2000 /* ETO_PDY */;
    if (pdy && !dx && n > 0) return FALSE;
    if (n <= max_shared_text)
        if (int r = text_out_shared(h, x, y, opts, rc, s, n, dx); r >= 0) return r;
    gdi_guard g; gdi_dc *dc; gdi_font *font; gdi_face *f;
    if (!dc_font(h, &dc, &font, &f)) return FALSE;
    UINT rcp = gi && raster_font(font) ? font_cp_from_charset(realized_charset(f, font->lf)) : 0;
    if (dc->mf) {
        tt::guest_array<int, 64> syn_dx((dc->kind == 4 /* EMF */ && n > 0 && !dx) ? (size_t)n : 0);
        if (!syn_dx.p) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        const int *edx = dx;
        bool has_syn_dx = false;
        if (dc->kind == 4 /* EMF */ && n > 0 && !dx) {
            advances(gdi_scale_x(dc), dc->s.charextra, dc->s.break_count, dc->s.break_extra, f, s, n, gi, syn_dx.p, rcp);
            for (int i = 0; i < n; i++) syn_dx.p[i] = dev_to_log_x(dc, syn_dx.p[i]);
            edx = syn_dx.p;
            has_syn_dx = true;
        }
        RECT tb = { 0, 0, -1, -1 };
        if (dc->kind == 4 && !dc->path.open) {
            double dx0, dy0, dx1, dy1;
            gdi_lp_to_dp(dc, 0, 0, &dx0, &dy0);
            gdi_lp_to_dp(dc, 1, 1, &dx1, &dy1);
            const int64_t x_step = dx1 < dx0 ? -1 : 1, y_down = dy1 < dy0 ? -1 : 1;
            if (n > 0) {
                auto clamp32 = [](int64_t v) -> LONG {
                    return (LONG)std::max<int64_t>(INT32_MIN, std::min<int64_t>(INT32_MAX, v));
                };
                int64_t lh = std::max(1, dev_to_log_y(dc, f->main.ascent + f->main.descent));
                int64_t cx = x, cy = y, x0 = x, x1 = x;
                int64_t y0 = std::min<int64_t>(y, y + y_down * lh), y1 = std::max<int64_t>(y, y + y_down * lh);
                for (int i = 0; i < n; i++) {
                    size_t idx = pdy ? (size_t)i * 2u : (size_t)i;
                    cx += x_step * (edx ? edx[idx] : 0);
                    if (pdy && edx) cy -= y_down * edx[idx + 1u];
                    x0 = std::min(x0, cx); x1 = std::max(x1, cx);
                    int64_t cy2 = cy + y_down * lh;
                    y0 = std::min(y0, std::min(cy, cy2)); y1 = std::max(y1, std::max(cy, cy2));
                }
                tb = { clamp32(x0), clamp32(y0), clamp32(std::max(x0, x1 - 1)), clamp32(std::max(y0, y1 - 1)) };
            }
            auto norm_rc = [](const RECT *r, RECT *out) -> bool {
                auto [rl, rr] = std::minmax(r->left, r->right);
                auto [rt, rb] = std::minmax(r->top, r->bottom);
                if (rl == rr || rt == rb) return false;
                *out = { rl, rt, rr, rb };
                return true;
            };
            RECT nrc = {};
            bool rc_ok = rc && norm_rc(rc, &nrc);
            if (rc && (opts & 2 /* ETO_OPAQUE */) && rc_ok) {
                RECT ob = { nrc.left, nrc.top, nrc.right - 1, nrc.bottom - 1 };
                if (tb.right < tb.left) tb = ob;
                else {
                    tb.left = std::min(tb.left, ob.left); tb.top = std::min(tb.top, ob.top);
                    tb.right = std::max(tb.right, ob.right); tb.bottom = std::max(tb.bottom, ob.bottom);
                }
            }
            if (rc && (opts & 4 /* ETO_CLIPPED */) && tb.right >= tb.left) {
                if (!rc_ok) {
                    tb = { 0, 0, -1, -1 };
                } else {
                    tb.left = std::max(tb.left, nrc.left); tb.top = std::max(tb.top, nrc.top);
                    tb.right = std::min(tb.right, nrc.right - 1); tb.bottom = std::min(tb.bottom, nrc.bottom - 1);
                    if (tb.right < tb.left || tb.bottom < tb.top) tb = { 0, 0, -1, -1 };
                }
            }
        }
        tt_mf_text(dc, x, y, opts, rc, s, n, dx, has_syn_dx ? syn_dx.p : nullptr, dc->kind == 4 ? &tb : nullptr);
        if (!dc->path.open) return TRUE;
    }
    /* advances in device pixels: small-buffer optimization for n <= 128; pre-warm glyphs off gdi_lock */
    tt::guest_array<int, 128> adv_buf((size_t)n);
    tt::guest_array<int, 64> advy_buf(pdy ? (size_t)n : 0);
    tt::guest_array<const glyph *, 128> gls_buf(!dc->path.open ? (size_t)n : 0);
    if (!adv_buf.p || !advy_buf.p || !gls_buf.p) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    int *adv = adv_buf.p;
    int *advy = pdy ? advy_buf.p : nullptr;
    const glyph **gls = !dc->path.open ? gls_buf.p : nullptr;
    bool did_unlock = false;
    uint64_t ev0 = g_glyph_evict_gen;
    face_pin pin(f);
    text_advances(dc, f, s, n, gi, rcp, dx, pdy, adv, advy, { false, &did_unlock }, gls);
    if (did_unlock) {
        dc = gdi_get_dc(h);
        if (!dc) return FALSE;
        font = static_cast<gdi_font *>(gdi_get(dc->s.font, G_FONT));
        if (!font) return FALSE;
        gls = nullptr;
    } else if (g_glyph_evict_gen != ev0) {
        gls = nullptr;
    }
    return text_draw(dc, font, f, x, y, opts, rc, s, n, rcp, adv, advy, {}, gls);
}
/* draws a run whose advances are known: into the open path, else on the surface. FALSE: nothing was drawn, the
 * program protected its DIB's pixels */
static BOOL text_draw(gdi_dc *dc, gdi_font *font, gdi_face *f, int x, int y, UINT opts, const RECT *rc, const WCHAR *s, int n, UINT rcp, const int *adv, const int *advy, const text_mode &mode, const glyph *const *gls)
{
    bool gi = opts & 0x10 /* ETO_GLYPH_INDEX */;
    UINT align = dc->s.textalign;
    if (align & 1 /* TA_UPDATECP */) { x = (int)lround(dc->s.cur_x); y = (int)lround(dc->s.cur_y); }
    int64_t sum = 0;   /* a program's advances can add up to more than an int */
    for (int i = 0; i < n; i++) sum += adv[i];
    int width = (int)std::clamp<int64_t>(sum, INT_MIN / 4, INT_MAX / 4);
    double ox, oy; gdi_lp_to_dp(dc, x, y, &ox, &oy);
    int px = (int)lround(ox), py = (int)lround(oy);
    gdi_face_impl &m = f->main;
    /* horizontal and vertical alignment of the reference point */
    if ((align & 6) == 6) px -= width / 2; else if (align & 2) px -= width;
    int baseline = (align & 24) == 24 ? py : (align & 8) ? py - m.descent : py + m.ascent;
    if (align & 1) { double lx, ly; gdi_dp_to_lp(dc, (align & 6) == 2 ? px : px + width, py, &lx, &ly); dc->s.cur_x = lx; }
    if (dc->path.open) {
        bool stock_bitmap = font->stock && std::u16string_view((const char16_t *)font->lf.lfFaceName) != u"MS Shell Dlg";
        if (dc->mf || stock_bitmap) return TRUE;
        struct PathCtx { gdi_path *p; double gx, gy, lx, ly; bool has_pt; };
        FT_Outline_Funcs of = {};
        of.move_to = [](const FT_Vector *to, void *u) -> int {
            auto *c = (PathCtx *)u;
            if (c->has_pt && !c->p->type.empty()) c->p->type.back() |= 1;
            c->lx = c->gx + to->x / 64.0; c->ly = c->gy - to->y / 64.0;
            c->p->x.push_back(c->lx); c->p->y.push_back(c->ly); c->p->type.push_back(6 /* PT_MOVETO */);
            c->has_pt = true;
            return 0;
        };
        of.line_to = [](const FT_Vector *to, void *u) -> int {
            auto *c = (PathCtx *)u;
            c->lx = c->gx + to->x / 64.0; c->ly = c->gy - to->y / 64.0;
            c->p->x.push_back(c->lx); c->p->y.push_back(c->ly); c->p->type.push_back(2 /* PT_LINETO */);
            return 0;
        };
        of.conic_to = [](const FT_Vector *ctrl, const FT_Vector *to, void *u) -> int {
            auto *c = (PathCtx *)u;
            double cx = c->gx + ctrl->x / 64.0, cy = c->gy - ctrl->y / 64.0;
            double tx = c->gx + to->x / 64.0, ty = c->gy - to->y / 64.0;
            double c1x = c->lx + 2.0 / 3.0 * (cx - c->lx), c1y = c->ly + 2.0 / 3.0 * (cy - c->ly);
            double c2x = tx + 2.0 / 3.0 * (cx - tx), c2y = ty + 2.0 / 3.0 * (cy - ty);
            c->p->x.push_back(c1x); c->p->y.push_back(c1y); c->p->type.push_back(4);
            c->p->x.push_back(c2x); c->p->y.push_back(c2y); c->p->type.push_back(4);
            c->p->x.push_back(tx);  c->p->y.push_back(ty);  c->p->type.push_back(4);
            c->lx = tx; c->ly = ty;
            return 0;
        };
        of.cubic_to = [](const FT_Vector *c1, const FT_Vector *c2, const FT_Vector *to, void *u) -> int {
            auto *c = (PathCtx *)u;
            double tx = c->gx + to->x / 64.0, ty = c->gy - to->y / 64.0;
            c->p->x.push_back(c->gx + c1->x / 64.0); c->p->y.push_back(c->gy - c1->y / 64.0); c->p->type.push_back(4);
            c->p->x.push_back(c->gx + c2->x / 64.0); c->p->y.push_back(c->gy - c2->y / 64.0); c->p->type.push_back(4);
            c->p->x.push_back(tx); c->p->y.push_back(ty); c->p->type.push_back(4);
            c->lx = tx; c->ly = ty;
            return 0;
        };
        double pen_x = px, pen_y = baseline;
        for (int i = 0; i < n; ) {
            int at = i;
            FT_UInt gid = 0; gdi_face_impl *who = &m;
            if (gi) { gid = s[i++]; }
            else { uint32_t ch = next_char(s, n, &i); who = char_face(f, ch, &gid); }
            if (gid && who) {
                tt::SysvScopedLock fl(who->file->mu);
                FT_Face ft_f = activate(*who);
                if (!FT_Load_Glyph(ft_f, gid, FT_LOAD_NO_BITMAP) && ft_f->glyph->format == FT_GLYPH_FORMAT_OUTLINE) {
                    PathCtx ctx = { &dc->path, pen_x, pen_y, pen_x, pen_y, false };
                    FT_Outline_Decompose(&ft_f->glyph->outline, &of, &ctx);
                    if (ctx.has_pt && !dc->path.type.empty()) dc->path.type.back() |= 1;
                }
            }
            for (int k = at; k < i; k++) {
                if (k < n) pen_x += adv[k];
                if (advy && k < n) pen_y += advy[k];
            }
        }
        dc->path.new_fig = true; dc->path.use_fig_start = false;
        return TRUE;
    }
    int sx0 = dc->origin.x, sy0 = dc->origin.y;
    RECT drc = {};
    if (rc) drc = gdi_rect_to_dev(dc, rc);
    pixman_region32_t clip; gdi_clip_region(dc, &clip);
    if (rc && (opts & 4 /* ETO_CLIPPED */)) {
        const pixman_box32_t *ce = pixman_region32_extents(&clip);
        int64_t x0 = std::max<int64_t>((int64_t)drc.left + sx0, ce->x1), y0 = std::max<int64_t>((int64_t)drc.top + sy0, ce->y1);
        int64_t x1 = std::min<int64_t>((int64_t)drc.right + sx0, ce->x2), y1 = std::min<int64_t>((int64_t)drc.bottom + sy0, ce->y2);
        if (x0 < x1 && y0 < y1) pixman_region32_intersect_rect(&clip, &clip, (int)x0, (int)y0, (unsigned)(x1 - x0), (unsigned)(y1 - y0));
        else { pixman_region32_fini(&clip); pixman_region32_init(&clip); }
    }
    bool lines = font->lf.lfUnderline || font->lf.lfStrikeOut;
    int thick = 0, under = 0;   /* the underline's height and its place below the baseline */
    if (lines) {
        TT_Postscript *post = nullptr;
        double sc = 0;
        { tt::SysvScopedLock fl(m.file->mu); post = (TT_Postscript *)FT_Get_Sfnt_Table(m.face, FT_SFNT_POST); sc = (double)m.em / m.face->units_per_EM; }
        thick = std::max(1, post ? (int)lround(post->underlineThickness * sc) : m.em / 14);
        under = std::max(1, post ? (int)lround(-post->underlinePosition * sc) : 1);
    }
    /* the pixels that change: an 8/16/24 bpp bitmap converts only those, and a DIB's must be writable */
    RECT need = { 1 << 30, 1 << 30, -(1 << 30), -(1 << 30) };
    auto reach = [](RECT &r, int64_t x0, int64_t y0, int64_t x1, int64_t y1) {
        if (x0 >= x1 || y0 >= y1) return;
        auto c30 = [](int64_t q) { return (LONG)std::clamp<int64_t>(q, -(1 << 30), 1 << 30); };
        r.left = std::min(r.left, c30(x0)); r.top = std::min(r.top, c30(y0));
        r.right = std::max(r.right, c30(x1)); r.bottom = std::max(r.bottom, c30(y1));
    };
    int64_t gx = (int64_t)px + sx0, gy = (int64_t)baseline + sy0;
    bool raster = raster_font(font);
    int below = m.descent;   /* the cell under the baseline: a raster font's is as high as the strike that measure() reports */
    if (raster) below = std::max(below, raster_cell(dc, font) - m.ascent);
    if (rc && (opts & 2 /* ETO_OPAQUE */)) reach(need, (int64_t)drc.left + sx0, (int64_t)drc.top + sy0, (int64_t)drc.right + sx0, (int64_t)drc.bottom + sy0);
    if (dc->s.bkmode == 2 /* OPAQUE */ && n) reach(need, gx, gy - m.ascent, gx + width, gy + below);
    if (font->lf.lfUnderline) reach(need, gx, gy + under, gx + width, gy + under + thick);
    if (font->lf.lfStrikeOut) reach(need, gx, gy - m.ascent / 3, gx + width, gy - m.ascent / 3 + thick);
    /* SetBoundsRect collects the text's cells and glyphs, blanks and transparent text too; Windows makes smoothed text a
     * pixel wider on both sides (sweep112, text.GetBoundsRect) */
    RECT cell = { 1 << 30, 1 << 30, -(1 << 30), -(1 << 30) };
    bool bounds = dc->track_bounds;
    int smooth = font->lf.lfQuality != 3 /* NONANTIALIASED_QUALITY */ && !raster;
    if (gls) {
        for (int i = 0; i < n; i++) {
            if (const glyph *gp = gls[i]) {
                reach(need, gx + gp->left, gy - gp->top, gx + gp->left + gp->w, gy - gp->top + gp->h);
                if (bounds && gp->w) reach(cell, gx + gp->left - smooth, gy - gp->top, gx + gp->left + gp->w + smooth, gy - gp->top + gp->h);
            }
            if (bounds) reach(cell, std::min(gx, gx + adv[i]) - smooth, gy - m.ascent, std::max(gx, gx + adv[i]) + smooth, gy + below);
            gx += adv[i]; if (advy) gy += advy[i];
        }
    } else {
        for (int i = 0; i < n; ) {
            int at = i;
            const glyph &gl = *next_glyph(f, s, n, &i, gi, rcp, mode);
            reach(need, gx + gl.left, gy - gl.top, gx + gl.left + gl.w, gy - gl.top + gl.h);
            if (bounds && gl.w) reach(cell, gx + gl.left - smooth, gy - gl.top, gx + gl.left + gl.w + smooth, gy - gl.top + gl.h);
            for (int k = at; k < i; k++) {
                if (bounds) reach(cell, std::min(gx, gx + adv[k]) - smooth, gy - m.ascent, std::max(gx, gx + adv[k]) + smooth, gy + below);
                gx += adv[k]; if (advy) gy += advy[k];
            }
        }
    }
    const pixman_box32_t *ce = pixman_region32_extents(&clip);
    need.left = std::max<LONG>(need.left, ce->x1); need.top = std::max<LONG>(need.top, ce->y1);
    need.right = std::min<LONG>(need.right, ce->x2); need.bottom = std::min<LONG>(need.bottom, ce->y2);
    /* nothing below draws beside what is checked and converted, whatever its coordinates wrap to */
    pixman_region32_intersect_rect(&clip, &clip, need.left, need.top, (unsigned)std::max<LONG>(0, need.right - need.left), (unsigned)std::max<LONG>(0, need.bottom - need.top));
    gdi_view v;
    if (!gdi_begin(dc, &v, &need)) { pixman_region32_fini(&clip); return !(dc->surface && dc->surface->kmt); }   /* fails where the program's own memory cannot be written */
    RECT touched = { 1 << 30, 1 << 30, -(1 << 30), -(1 << 30) };
    gdi_paint bg; bg.color = gdi_dc_pixel(dc, dc->s.bk, false); bg.rop2 = 13;
    if (rc && (opts & 2 /* ETO_OPAQUE */)) {
        const pixman_box32_t *be = pixman_region32_extents(&clip);
        int64_t x0 = std::max<int64_t>((int64_t)drc.left + sx0, be->x1), y0 = std::max<int64_t>((int64_t)drc.top + sy0, be->y1);
        int64_t x1 = std::min<int64_t>((int64_t)drc.right + sx0, be->x2), y1 = std::min<int64_t>((int64_t)drc.bottom + sy0, be->y2);
        if (x0 < x1 && y0 < y1) {
            gdi_paint_box(&v, &clip, &bg, (int)x0, (int)y0, (int)x1, (int)y1);
            touched = { (LONG)x0, (LONG)y0, (LONG)x1, (LONG)y1 };
        }
    }
    if (dc->s.bkmode == 2 /* OPAQUE */ && n) {
        gdi_paint_box(&v, &clip, &bg, px + sx0, baseline - m.ascent + sy0, px + width + sx0, baseline + below + sy0);
        touched.left = std::min<LONG>(touched.left, px + sx0); touched.top = std::min<LONG>(touched.top, baseline - m.ascent + sy0);
        touched.right = std::max<LONG>(touched.right, px + width + sx0); touched.bottom = std::max<LONG>(touched.bottom, baseline + below + sy0);
    }
    uint32_t color = gdi_dc_pixel(dc, dc->s.text, true);
    gx = (int64_t)px + sx0; gy = (int64_t)baseline + sy0;
    if (gls) {
        for (int i = 0; i < n; i++) {
            if (const glyph *gp = gls[i]) {
                if (std::abs(gx) < 1 << 30 && std::abs(gy) < 1 << 30) blend_glyph(v, clip, *gp, (int)gx, (int)gy, color, touched);
            }
            gx += adv[i]; if (advy) gy += advy[i];
        }
    } else {
        for (int i = 0; i < n; ) {
            int at = i;
            const glyph &gl = *next_glyph(f, s, n, &i, gi, rcp, mode);   /* cached by text_advances in shared mode */
            if (std::abs(gx) < 1 << 30 && std::abs(gy) < 1 << 30) blend_glyph(v, clip, gl, (int)gx, (int)gy, color, touched);
            for (int k = at; k < i; k++) { gx += adv[k]; if (advy) gy += advy[k]; }
        }
    }
    if (lines) {
        gdi_paint line; line.color = color; line.rop2 = 13;
        if (font->lf.lfUnderline) { int uy = baseline + under; gdi_paint_box(&v, &clip, &line, px + sx0, uy + sy0, px + width + sx0, uy + thick + sy0); }
        if (font->lf.lfStrikeOut) { int sy = baseline - m.ascent / 3; gdi_paint_box(&v, &clip, &line, px + sx0, sy + sy0, px + width + sx0, sy + thick + sy0); }
        touched.left = std::min<LONG>(touched.left, px + sx0); touched.right = std::max<LONG>(touched.right, px + width + sx0);
        touched.top = std::min<LONG>(touched.top, baseline - m.ascent + sy0); touched.bottom = std::max<LONG>(touched.bottom, baseline + m.descent + sy0 + thick);
    }
    pixman_region32_fini(&clip);
    if (touched.right > touched.left) gdi_end(dc, &touched);   /* else nothing changed (a blank): without a box the whole surface would count */
    if (bounds) {   /* also what gdi_end cut off at the converted pixels */
        if (touched.right > touched.left) reach(cell, touched.left, touched.top, touched.right, touched.bottom);
        if (cell.right > cell.left) gdi_touched(dc, &cell);
    }
    return TRUE;
}
/* drawn text sets the last error to 0 */
static inline BOOL text_done(BOOL ok, UINT n) { if (ok && n) tt_set_last_error(0); return ok; }
static BOOL text_out(HDC h, int x, int y, UINT opts, const RECT *rc, const WCHAR *s, int n, const int *dx)
{
    if (n < 0) return FALSE;
    bool pdy = (opts & 0x2000 /* ETO_PDY */) != 0;
    if (pdy && !dx && n > 0) return FALSE;
    size_t sbytes = 0, ndx = 0, dxbytes = 0;
    if (!tt::checked_mul((size_t)n, sizeof *s, &sbytes) ||
        !tt::checked_mul((size_t)n, pdy ? 2u : 1u, &ndx) ||
        (dx && !tt::checked_mul(ndx, sizeof *dx, &dxbytes))) return FALSE;
    if (!text_args(h, rc, opts, s, (size_t)n, sbytes, dx, ndx)) return FALSE;
    tt::guest_array<WCHAR> str((size_t)n); tt::guest_array<int, 128> ldx(dx ? ndx : 0);
    if (!str.p || !ldx.p) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    RECT lrc = {};
    if (n && !str.read(s, (size_t)n)) { str.heap.reset(); ldx.heap.reset(); tt_raise_av(false, s); return FALSE; }
    if (n && dx && !ldx.read(dx, ndx)) { str.heap.reset(); ldx.heap.reset(); tt_raise_av(false, dx); return FALSE; }
    if (rc && !tt_peek_copy(&lrc, rc, sizeof lrc)) { str.heap.reset(); ldx.heap.reset(); tt_raise_av(false, rc); return FALSE; }
    return text_out_host(h, x, y, opts, rc ? &lrc : nullptr, n ? str.p : nullptr, n, (n && dx) ? ldx.p : nullptr);
}
static WINAPI __attribute__((noinline)) BOOL ext_text_out_w_ms(HDC h, int x, int y, UINT opts, const RECT *rc, LPCWSTR s, UINT n, const INT *dx)
{
    return text_done(text_out(h, x, y, opts, rc, s, (int)n, dx), n);
}
static WINAPI TT_NOSP BOOL tt_ExtTextOutW(HDC h, int x, int y, UINT opts, const RECT *rc, LPCWSTR s, UINT n, const INT *dx)
{
    if (__builtin_expect((!s && n) || (int)n < 0 || ((opts & 0x2000u /* ETO_PDY */) && !dx && n > 0), 0))
        return FALSE;
    return ext_text_out_w_ms(h, x, y, opts, rc, s, n, dx);
}
static WINAPI BOOL tt_ExtTextOutA(HDC h, int x, int y, UINT opts, const RECT *rc, LPCSTR s, UINT n, const INT *dx)
{
    if (!gdi_has_dc(h, true)) return FALSE;
    if (n > (UINT)INT_MAX) return FALSE;
    if (!s && n) return FALSE;
    if (opts & 0x10 /* ETO_GLYPH_INDEX */) return text_done(text_out(h, x, y, opts, rc, (const WCHAR *)s, (int)n, dx), n);
    size_t ndx = 0, dxbytes = 0;
    if (!tt::checked_mul((size_t)n, (opts & 0x2000u) ? 2u : 1u, &ndx) ||
        (dx && !tt::checked_mul(ndx, sizeof *dx, &dxbytes))) return FALSE;
    if (!text_args(h, rc, opts, s, n, n, dx, ndx)) return FALSE;
    RECT lrc = {};
    if (rc && !tt_peek_copy(&lrc, rc, sizeof lrc)) { tt_raise_av(false, rc); return FALSE; }
    const size_t alen = s ? (size_t)n : 0u;
    tt::guest_array<char> a(alen + 1u);
    if (!a.p) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    if (alen && !a.read(s, alen)) { a.heap.reset(); tt_raise_av(false, s); return FALSE; }
    a.p[alen] = '\0';
    tt::guest_array<int, 2 * max_shared_text> ldx((dx && n) ? ndx : 0u);
    if (!ldx.p) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    if (dx && n && !ldx.read(dx, ndx)) { ldx.heap.reset(); a.heap.reset(); tt_raise_av(false, dx); return FALSE; }
    const int *sdx = (dx && n) ? ldx.p : nullptr;
    int len = alen ? tt_acp_to_utf16(a.p, (int)alen, nullptr, 0) : 0;
    if (len < 0) len = 0;
    tt::guest_array<WCHAR, max_shared_text> w((size_t)len + 1u);
    if (!w.p) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    if (len) {
        int got = tt_acp_to_utf16(a.p, (int)alen, w.p, len);
        len = got > 0 ? std::min(got, len) : 0;
    }
    w.p[len] = 0;
    bool pdy = (opts & 0x2000u) != 0;
    size_t wdx_cnt = (sdx && len != (int)n) ? (size_t)len * (pdy ? 2u : 1u) : 0u;
    tt::guest_array<int, 2 * max_shared_text> wdx(wdx_cnt);
    if (!wdx.p) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    if (wdx_cnt) {   /* multibyte input: one advance (or dx,dy pair) per character */
        int bi = 0, ialen = (int)alen;
        size_t out_i = 0;
        for (int i = 0; i < len; i++) {
            if (i > 0 && w.p[i - 1] >= 0xD800 && w.p[i - 1] <= 0xDBFF && w.p[i] >= 0xDC00 && w.p[i] <= 0xDFFF) {
                wdx.p[out_i++] = 0;
                if (pdy) wdx.p[out_i++] = 0;
                continue;
            }
            int sum_x = 0, sum_y = 0, bytes = 1;
            if (bi < ialen) {
                unsigned char c = (unsigned char)a.p[bi];
                if (tt_acp_table) bytes = tt_acp_lead(c) ? 2 : 1;
                else if (c >= 0xF0) bytes = 4;
                else if (c >= 0xE0) bytes = 3;
                else if (c >= 0xC0) bytes = 2;
            }
            for (int k = 0; k < bytes && bi < ialen; k++, bi++) {
                if (pdy) { sum_x += sdx[bi * 2]; sum_y += sdx[bi * 2 + 1]; }
                else sum_x += sdx[bi];
            }
            wdx.p[out_i++] = sum_x;
            if (pdy) wdx.p[out_i++] = sum_y;
        }
        sdx = wdx.p;
    }
    return text_done(text_out_host(h, x, y, opts, rc ? &lrc : nullptr, w.p, len, sdx), n);
}
static WINAPI TT_NOSP BOOL tt_TextOutW(HDC h, int x, int y, LPCWSTR s, int n)
{
    if (__builtin_expect(!s && n, 0)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (__builtin_expect(n < 0, 0)) return FALSE;
    return ext_text_out_w_ms(h, x, y, 0, nullptr, s, (UINT)n, nullptr);
}
static WINAPI BOOL tt_TextOutA(HDC h, int x, int y, LPCSTR s, int n)
{
    if (!s && n) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return tt_ExtTextOutA(h, x, y, 0, nullptr, s, (UINT)n, nullptr);
}
typedef struct { int x, y; UINT n; LPCWSTR lpstr; UINT uiFlags; RECT rcl; int *pdx; } POLYTEXTW_;
static WINAPI __attribute__((noinline)) BOOL poly_text_out_w_ms(HDC h, const POLYTEXTW_ *t, int n)
{
    for (int i = 0; i < n; i++) {
        POLYTEXTW_ item;
        if (!tt_peek_copy(&item, t + i, sizeof item)) return FALSE;
        if (!text_out(h, item.x, item.y, item.uiFlags, &item.rcl, item.lpstr, item.lpstr ? (int)item.n : 0, item.pdx)) return FALSE;
    }
    return TRUE;
}
static WINAPI TT_NOSP BOOL tt_PolyTextOutW(HDC h, const POLYTEXTW_ *t, int n)
{
    if (n < 0 || (n && !t)) return FALSE;
    if (!n) return TRUE;
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)n, sizeof *t, &bytes) || !tt_mem_readable(t, bytes)) return FALSE;
    /* (Win11 leaves the last error alone here) */
    return poly_text_out_w_ms(h, t, n);
}
typedef struct { DWORD lStructSize; LPWSTR lpOutString; UINT *lpOrder; int *lpDx; int *lpCaretPos; LPSTR lpClass; LPWSTR lpGlyphs; UINT nGlyphs; int nMaxFit; } GCP_RESULTSW_;
static DWORD get_character_placement_w(HDC h, LPCWSTR s, int n, int max, GCP_RESULTSW_ *r, DWORD flags,
                                       bool host_s = false, bool host_r = false, bool host_outstr = false)
{
    if (!h || !n) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }   /* Win11: no characters too */
    if (n < 0) { gdi_has_dc(h, true); return 0; }
    tt::guest_array<WCHAR> sbuf(host_s ? 0u : (size_t)n);
    const WCHAR *sp = s;
    if (!host_s) {
        size_t sbytes = 0;
        if (!s || !tt::checked_mul((size_t)n, sizeof(WCHAR), &sbytes) || !tt_mem_readable(s, sbytes)) { tt_set_last_error(ERROR_NOACCESS); return 0; }
        if (!sbuf.p) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
        if (!sbuf.read(s, (size_t)n)) { tt_set_last_error(ERROR_NOACCESS); return 0; }
        sp = sbuf.p;
    } else if (!sp) {
        tt_set_last_error(ERROR_NOACCESS);
        return 0;
    }
    GCP_RESULTSW_ snap{};
    if (r) {
        if (!host_r) {
            if (!tt_mem_writable(r, sizeof *r) || !tt_peek_copy(&snap, r, sizeof snap)) { tt_set_last_error(ERROR_NOACCESS); return 0; }
        } else {
            snap = *r;
        }
    }
    bool maxext = flags & 0x100000 /* GCP_MAXEXTENT */;   /* then nMaxExtent counts, 0 too: only what fits is placed */
    SIZE sz{}; tt::guest_array<int, 256> part((size_t)n); int fit = n;
    if (!part.p) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    if (!extent_host(h, sp, n, false, max, max || maxext ? &fit : nullptr, part.p, &sz)) return 0;
    if (r) {
        if (!snap.nGlyphs) { r->nMaxFit = 0; tt_set_last_error(0); return 0; }   /* no places: nothing is written, whatever arrays there are (sweep144) */
        int cnt = (int)std::min<UINT>((UINT)n, snap.nGlyphs);
        if (maxext) cnt = std::min(cnt, fit);
        auto probe_w = [](void *p, int c, size_t esz) -> bool {
            if (!p || c <= 0) return true;
            size_t b = 0;
            return tt::checked_mul((size_t)c, esz, &b) && tt_mem_writable(p, b);
        };
        if (cnt > 0 && (!probe_w(snap.lpDx, cnt, sizeof(int)) ||
                        !probe_w(snap.lpCaretPos, cnt, sizeof(int)) ||
                        !probe_w(snap.lpOrder, cnt, sizeof(UINT)) ||
                        (!host_outstr && !probe_w(snap.lpOutString, cnt, sizeof(WCHAR))) ||
                        !probe_w(snap.lpGlyphs, cnt, sizeof(WORD)))) {
            tt_set_last_error(ERROR_NOACCESS);
            return 0;
        }
        for (int i = 0; i < cnt; i++) {
            if (snap.lpDx) snap.lpDx[i] = part.p[i] - (i ? part.p[i - 1] : 0);
            if (snap.lpCaretPos) snap.lpCaretPos[i] = i ? part.p[i - 1] : 0;
            if (snap.lpOrder) snap.lpOrder[i] = (UINT)i;
            if (snap.lpOutString) snap.lpOutString[i] = sp[i];
        }
        if (snap.lpGlyphs && cnt > 0) {
            tt::guest_array<WORD, 256> gi((size_t)cnt);
            if (gi.p && glyph_indices(h, sp, cnt, gi.p, 0)) gi.write(snap.lpGlyphs, (size_t)cnt);
        }
        r->nGlyphs = (UINT)cnt; r->nMaxFit = fit;
    }
    tt_set_last_error(0);
    return (DWORD)(sz.cx | (sz.cy << 16));
}
static WINAPI DWORD tt_GetCharacterPlacementW(HDC h, LPCWSTR s, int n, int max, GCP_RESULTSW_ *r, DWORD flags)
{
    return get_character_placement_w(h, s, n, max, r, flags);
}

/* ------------------------------------------------------------------ font enumeration and resources */

typedef struct { LOGFONTW_ elfLogFont; WCHAR elfFullName[64], elfStyle[32], elfScript[32]; } ENUMLOGFONTEXW_;
typedef struct { TEXTMETRICW_ tm; DWORD ntmFlags; UINT ntmSizeEM, ntmCellHeight, ntmAvgWidth; DWORD fsUsb[4], fsCsb[2]; } NEWTEXTMETRICEXW_;
typedef int (WINAPI *font_enum_w)(const ENUMLOGFONTEXW_ *, const NEWTEXTMETRICEXW_ *, DWORD, LPARAM);
static bool is_core_font(const std::string &lname)
{
    static const char *const core[] = {
        "arial", "arial black", "arial narrow", "tahoma", "verdana", "times new roman", "courier new", "courier", "segoe ui",
        "segoe ui symbol", "microsoft sans serif", "ms sans serif", "ms serif", "ms shell dlg", "ms shell dlg 2", "calibri", "cambria",
        "consolas", "georgia", "trebuchet ms", "lucida console", "lucida sans unicode", "comic sans ms", "impact", "palatino linotype",
        "book antiqua", "century gothic", "franklin gothic medium", "garamond", "system", "fixedsys", "terminal", "small fonts",
        "symbol", "wingdings", "webdings", "marlett" };
    for (const char *c : core) if (lname == c) return true;
    const std::string_view base = std::string_view(lname).substr(!lname.empty() && lname[0] == '@');   /* "@MS Gothic": its vertical face */
    for (const tt_ea_font &f : tt_ea_fonts) if (tt_ascii_ieq(base, f.name)) return true;
    return false;
}

/* The installed and enumerable added faces, grouped by family, built once per font generation (so
 * fontconfig is listed once, not per call). A face's ENUMLOGFONTEX/NEWTEXTMETRICEX are computed the
 * first time it is enumerated, at the 32 ppem cell Windows reports for TrueType fonts. */
namespace {
/* What an enumeration tells of a font, in font units. The font is opened for it once: the next processes, of both architectures,
 * take the record from the prefix's cache file as long as the font is the same file. */
struct face_record {
    uint64_t id; int64_t size, mtime, ctime; uint64_t inode; uint32_t index;   /* the file it was read from (id: path and index) */
    int32_t upem, asc, desc, line /* hhea ascender to descender and gap */, avg, max_adv;
    uint32_t usb[4], csb[2];
    uint16_t selection /* OS/2 fsSelection */; uint8_t pitch, flags;
    char16_t style[32];
};
static_assert(sizeof(face_record) == 160 && offsetof(face_record, upem) == 44, "read by both architectures");
constexpr uint32_t face_record_version = 1;   /* another one for every change of what the records hold */
enum { FACE_KNOWN = 1 /* the file was looked at in this process */, FACE_FONT = 2 /* and is a font */, FACE_OS2 = 4, FACE_PS = 8 };
std::unordered_map<uint64_t, face_record> face_records;
bool records_loaded, records_new;   /* records_new: the cache file lacks some */
struct face_ref { std::string path; int index; };
void (WINAPI *font_read_hook)(void);   /* tests: before a font file is opened */

struct enum_face {
    std::string style, full, lfull, lfull31, path; int index = 0;
    std::vector<std::string> lother;   /* the family's other names */
    uint64_t id = 0;   /* in face_records */
    int weight = 400; bool italic = false;
    bool symbol_only = false, is_private = false;
    bool done = false, ok = false;
    ENUMLOGFONTEXW_ elf; NEWTEXTMETRICEXW_ ntm;
    /* it is found by this name (lower case) besides its family's */
    bool called(const std::string &l) const { return lfull == l || lfull31 == l || std::find(lother.begin(), lother.end(), l) != lother.end(); }
};
struct enum_family { std::string name, lname; std::vector<enum_face> faces; };
struct enum_list {
    std::vector<enum_family> families;
    std::unordered_map<std::string, std::pair<size_t, size_t>> by_full_any, by_full_nonfam;
    std::unordered_map<std::string, size_t> by_fam31;
    bool have_arial = false, have_tahoma = false;
};
enum_list enums;
std::unordered_map<std::string, std::vector<enum_face>> core_faces;   /* core Windows names without such a family: the faces realized for them */
unsigned enum_generation;
GenCache<std::string, bool, 1024> known_names;   /* GetTextFace: is a name a family (lowercase) */
unsigned known_generation;

uint64_t record_id(const std::string &path, int index) { return tt_fnv1a_64_update(tt_fnv1a_64(path.data(), path.size()), &index, sizeof index); }
bool record_known(uint64_t id)
{
    auto it = face_records.find(id);
    return it != face_records.end() && (it->second.flags & FACE_KNOWN);
}
BYTE family_bits(FT_Face face);
DWORD codepage_bits(FT_Face face);
/* r without its font: what tells the file from another one */
bool record_file(face_record *r, const std::string &path, int index)
{
    struct stat st;
    memset(r, 0, sizeof *r);
    r->id = record_id(path, index); r->index = (uint32_t)index; r->flags = FACE_KNOWN;
    if (stat(path.c_str(), &st)) return false;
    r->size = st.st_size; r->inode = st.st_ino;
    r->mtime = (int64_t)st.st_mtim.tv_sec * 1000000000 + st.st_mtim.tv_nsec;
    r->ctime = (int64_t)st.st_ctim.tv_sec * 1000000000 + st.st_ctim.tv_nsec;
    return true;
}
void record_font(face_record *r, FT_Face face)
{
    TT_OS2 *os2 = (TT_OS2 *)FT_Get_Sfnt_Table(face, FT_SFNT_OS2);
    TT_HoriHeader *hh = (TT_HoriHeader *)FT_Get_Sfnt_Table(face, FT_SFNT_HHEA);
    bool win = os2 && os2->usWinAscent + os2->usWinDescent;
    r->upem = face->units_per_EM ? face->units_per_EM : 2048;
    r->asc = win ? os2->usWinAscent : hh ? hh->Ascender : face->ascender;
    r->desc = win ? os2->usWinDescent : hh ? -hh->Descender : -face->descender;
    r->line = hh ? hh->Ascender - hh->Descender + hh->Line_Gap : 0;
    r->avg = os2 && os2->xAvgCharWidth > 0 ? os2->xAvgCharWidth : r->upem / 2;
    r->max_adv = hh ? hh->advance_Width_Max : r->upem;
    r->pitch = (uint8_t)(family_bits(face) | (fixed_pitch(face) ? 0 : 1) | 2 /* TMPF_VECTOR */ | (FT_IS_SFNT(face) ? 4 /* TMPF_TRUETYPE */ : 0));
    r->csb[0] = codepage_bits(face);
    FT_ULong len = 0;
    r->flags = (uint8_t)(FACE_KNOWN | FACE_FONT | (FT_Load_Sfnt_Table(face, FT_MAKE_TAG('C', 'F', 'F', ' '), 0, nullptr, &len) ? 0 : FACE_PS));
    if (os2) {
        r->flags |= FACE_OS2; r->selection = os2->fsSelection;
        r->usb[0] = (uint32_t)os2->ulUnicodeRange1; r->usb[1] = (uint32_t)os2->ulUnicodeRange2;
        r->usb[2] = (uint32_t)os2->ulUnicodeRange3; r->usb[3] = (uint32_t)os2->ulUnicodeRange4;
        if (os2->version >= 1) r->csb[1] = (uint32_t)os2->ulCodePageRange2;
    }
    std::u16string style;
    if (sfnt_name_u16(face, 2 /* TT_NAME_ID_FONT_SUBFAMILY */, &style)) style.copy(r->style, 31);
}
/* The records of these faces (after this every one is FACE_KNOWN). The GDI lock is dropped while files are read. */
void read_faces(const std::vector<face_ref> &want)
{
    if (!records_loaded) {
        std::vector<uint8_t> file;
        { gdi_unlock_scope u; tt_cache_read("fonts", face_record_version, file); }
        for (size_t at = sizeof(tt_cache_head); !records_loaded && at + sizeof(face_record) <= file.size(); at += sizeof(face_record)) {
            face_record r;
            memcpy(&r, file.data() + at, sizeof r);
            r.flags &= (uint8_t)~FACE_KNOWN; r.style[31] = 0;
            face_records.emplace(r.id, r);
        }
        records_loaded = true;
    }
    std::vector<face_record> got(want.size());
    for (size_t i = 0; i < want.size(); i++) {
        auto it = face_records.find(record_id(want[i].path, want[i].index));
        if (it != face_records.end()) got[i] = it->second;
    }
    bool opened = false;
    {
        gdi_unlock_scope u;
        FT_Library lib = nullptr;
        for (size_t i = 0; i < want.size(); i++) {
            face_record r; FT_Face face;
            bool there = record_file(&r, want[i].path, want[i].index);
            if (there && (got[i].flags & FACE_FONT) && !memcmp(&got[i], &r, offsetof(face_record, upem))) { got[i].flags |= FACE_KNOWN; continue; }
            if (there && (lib || !FT_Init_FreeType(&lib))) {
                if (font_read_hook) font_read_hook();
                if (!FT_New_Face(lib, want[i].path.c_str(), want[i].index, &face)) { record_font(&r, face); FT_Done_Face(face); opened = true; }
            }
            got[i] = r;
        }
        if (lib) FT_Done_FreeType(lib);
    }
    for (const face_record &r : got) if (!record_known(r.id)) face_records[r.id] = r;   /* (AddFontResourceEx may have read it meanwhile) */
    records_new |= opened;
}
int style_order(const enum_face &f) { return (f.weight > 550 ? 2 : 0) + (f.italic ? 1 : 0); }
/* the host's scalable faces, listed from fontconfig once: an AddFontResource changes only the private fonts (an
 * installer adding 100 fonts between enumerations listed every host font 100 times). shortcut: fonts installed on
 * the host while the program runs are not seen, as fontconfig's loaded configuration does not see them either */
struct host_face { std::string family, style, full, path; int index, weight; bool italic; std::vector<std::string> own; /* its names in other languages */ };
std::vector<host_face> list_host_faces()
{
    std::vector<host_face> list;
    pthread_mutex_lock(&font_io_mu);
    FcPattern *pat = FcPatternCreate();
    FcPatternAddBool(pat, FC_SCALABLE, FcTrue);
    FcObjectSet *os = FcObjectSetBuild(FC_FAMILY, FC_FAMILYLANG, FC_STYLE, FC_STYLELANG, FC_FULLNAME, FC_FILE, FC_INDEX, FC_WEIGHT, FC_SLANT, (char *)nullptr);
    FcFontSet *set = FcFontList(nullptr, pat, os);
    FcObjectSetDestroy(os); FcPatternDestroy(pat);
    for (int i = 0; set && i < set->nfont; i++) {
        FcPattern *p = set->fonts[i];
        FcChar8 *fam = nullptr, *style = nullptr, *full = nullptr, *file = nullptr; int index = 0, weight = FC_WEIGHT_REGULAR, slant = FC_SLANT_ROMAN;
        if (FcPatternGetString(p, FC_FAMILY, 0, &fam) != FcResultMatch || FcPatternGetString(p, FC_FILE, 0, &file) != FcResultMatch) continue;
        FcPatternGetString(p, FC_STYLE, 0, &style); FcPatternGetString(p, FC_FULLNAME, 0, &full);
        /* FontConfig puts OpenType Name ID 16 (Preferred Family) at index 0 and Name ID 1 (GDI Family) behind it. Windows GDI
         * enumerates by Name ID 1, so prefer the next English name (others are the font's names in its own language). */
        auto second = [&](const char *names, const char *langs) -> FcChar8 * {
            FcChar8 *name = nullptr, *lang = nullptr;
            for (int k = 1; FcPatternGetString(p, names, k, &name) == FcResultMatch; k++)
                if (FcPatternGetString(p, langs, k, &lang) != FcResultMatch || !strcmp((const char *)lang, "en")) return name && *name ? name : nullptr;
            return nullptr;
        };
        if (FcChar8 *fam1 = second(FC_FAMILY, FC_FAMILYLANG)) {
            fam = fam1;
            if (FcChar8 *st1 = second(FC_STYLE, FC_STYLELANG)) style = st1;
        }
        std::vector<std::string> own;   /* its names in other languages */
        FcChar8 *name = nullptr, *lang = nullptr;
        for (int k = 0; FcPatternGetString(p, FC_FAMILY, k, &name) == FcResultMatch && FcPatternGetString(p, FC_FAMILYLANG, k, &lang) == FcResultMatch; k++)
            if (strcmp((const char *)lang, "en")) own.push_back((const char *)name);
        FcPatternGetInteger(p, FC_INDEX, 0, &index); FcPatternGetInteger(p, FC_WEIGHT, 0, &weight); FcPatternGetInteger(p, FC_SLANT, 0, &slant);
        if (index >> 16) continue;   /* named instances of variable fonts: the default instance stands for them */
        std::string st = style ? (const char *)style : "Regular", fn = full ? (const char *)full : st == "Regular" ? (const char *)fam : std::string((const char *)fam) + " " + st;
        list.push_back({ (const char *)fam, st, fn, (const char *)file, index, (int)FcWeightToOpenType(weight), slant != FC_SLANT_ROMAN, std::move(own) });
    }
    if (set) FcFontSetDestroy(set);
    pthread_mutex_unlock(&font_io_mu);
    return list;
}
std::vector<host_face> host_face_cache;
bool host_face_loaded = false;
/* after read_faces: the records of the host's fonts for the next process (never those of fonts the program added) */
void keep_records()
{
    if (!records_new) return;
    records_new = false;
    std::string all;
    for (const host_face &h : host_face_cache) {
        auto it = face_records.find(record_id(h.path, h.index));
        if (it != face_records.end() && (it->second.flags & FACE_FONT)) all.append((const char *)&it->second, sizeof it->second);
    }
    gdi_unlock_scope u;
    tt_cache_write("fonts", face_record_version, all);
}
const std::vector<host_face> &host_faces(bool allow_unlock = false)
{
    if (!host_face_loaded) {
        std::vector<host_face> list;
        {
            gdi_unlock_scope u(allow_unlock);
            list = list_host_faces();
        }
        if (!host_face_loaded) {
            host_face_cache = std::move(list);
            host_face_loaded = true;
        }
    }
    return host_face_cache;
}
enum_list make_enum_list(const std::vector<private_font> &added, const std::vector<host_face> &hf)
{
    enum_list list;
    std::vector<enum_family> &enum_families = list.families;
    std::unordered_map<std::string, size_t> by_name;
    auto add = [&](const std::string &family, const std::vector<std::string> &other, const std::string &style, const std::string &full, const std::string &path, int index, int weight, bool italic, bool is_priv) {
        std::string l = lower_u(family);
        auto it = by_name.find(l);
        if (it == by_name.end()) { it = by_name.emplace(l, enum_families.size()).first; enum_families.push_back({ family, l, {} }); }
        enum_family &fam = enum_families[it->second];
        if (!is_priv) {
            for (enum_face &f : fam.faces) if (!f.is_private && lower(f.style) == lower(style)) {   /* the same style twice (.ttf and .otf): one entry, both files' names */
                for (const std::string &o : other) f.lother.push_back(lower_u(o));
                return;
            }
        }
        enum_face f;
        /* the regular face's full name is the family name, as with Windows' fonts ("Arial", not "Arial
         * Regular"): programs look a family up by EnumFontFamilies and compare elfFullName with the name
         * they asked for (4Classic drew no text at all when Noto Sans reported "Noto Sans Regular") */
        std::string ls = lower(style);
        bool regular = !is_priv && (ls == "regular" || ls == "normal" || ls == "book" || ls == "roman" || ls == "standard" || ls.empty());
        f.style = style; f.full = regular ? family : full; f.lfull = lower_u(f.full);
        f.lfull31 = trunc_utf8_wchars(f.lfull, 31);
        for (const std::string &o : other) if (!o.empty()) f.lother.push_back(lower_u(o));
        f.path = path; f.index = index; f.id = record_id(path, index); f.weight = weight; f.italic = italic; f.is_private = is_priv;
        fam.faces.push_back(f);
    };
    for (const private_font &p : added) {
        if (!p.enumerable) continue;
        std::string st = !p.style.empty() ? p.style : (p.weight > 550 ? (p.italic ? "Bold Italic" : "Bold") : (p.italic ? "Italic" : "Regular"));
        std::string fn = !p.full.empty() ? p.full : (st == "Regular" ? p.family : p.family + " " + st);
        add(p.family, { p.sec_family }, st, fn, p.path, p.index, p.weight, p.italic, true);
    }
    for (const host_face &h : hf) add(h.family, h.own, h.style, h.full, h.path, h.index, h.weight, h.italic, false);
    /* Marlett is a built-in Windows TrueType symbol font (always present in EnumFontFamilies/SYMBOL_CHARSET) */
    if (by_name.find("marlett") == by_name.end()) {
        std::string bp; int bi = 0;
        for (const char *cand : { "liberation sans", "dejavu sans" }) {
            auto it = by_name.find(cand);
            if (it != by_name.end() && !enum_families[it->second].faces.empty()) { bp = enum_families[it->second].faces[0].path; bi = enum_families[it->second].faces[0].index; break; }
        }
        if (bp.empty()) for (const enum_family &fam : enum_families) if (!fam.faces.empty()) { bp = fam.faces[0].path; bi = fam.faces[0].index; break; }
        if (!bp.empty()) {
            add("Marlett", {}, "Regular", "Marlett", bp, bi, 400, false, false);
            enum_families[by_name["marlett"]].faces[0].symbol_only = true;
        }
    }
    /* Segoe UI is the Windows 11 system UI font (SPI_GETNONCLIENTMETRICS); alias it in EnumFontFamilies when not installed. */
    if (by_name.find("segoe ui") == by_name.end()) {
        const enum_family *src_fam = nullptr;
        for (const char *cand : { "selawik", "carlito", "liberation sans", "dejavu sans" }) {
            auto it = by_name.find(cand);
            if (it != by_name.end() && !enum_families[it->second].faces.empty()) { src_fam = &enum_families[it->second]; break; }
        }
        if (!src_fam) for (const enum_family &fam : enum_families) if (!fam.faces.empty()) { src_fam = &fam; break; }
        if (src_fam) {
            std::vector<enum_face> copy_faces = src_fam->faces;
            for (const enum_face &ef : copy_faces)
                add("Segoe UI", {}, ef.style, ef.style == "Regular" ? "Segoe UI" : ("Segoe UI " + ef.style), ef.path, ef.index, ef.weight, ef.italic, false);
        }
    }
    std::sort(enum_families.begin(), enum_families.end(), [](const enum_family &a, const enum_family &b) { return a.lname < b.lname; });
    for (size_t fi = 0; fi < enum_families.size(); fi++) {
        enum_family &f = enum_families[fi];
        list.have_arial |= f.lname == "arial"; list.have_tahoma |= f.lname == "tahoma";
        std::string f31 = trunc_utf8_wchars(f.lname, 31);
        if (f31 != f.lname) list.by_fam31.emplace(f31, fi);
        std::stable_sort(f.faces.begin(), f.faces.end(), [](const enum_face &a, const enum_face &b) { return style_order(a) < style_order(b); });
        for (size_t ei = 0; ei < f.faces.size(); ei++) {
            const std::string &lf = f.faces[ei].lfull;
            const std::string &lf31 = f.faces[ei].lfull31;
            list.by_full_any.emplace(lf, std::pair<size_t, size_t>{ fi, ei });
            if (lf31 != lf) list.by_full_any.emplace(lf31, std::pair<size_t, size_t>{ fi, ei });
            if (f.lname != lf) {
                list.by_full_nonfam.emplace(lf, std::pair<size_t, size_t>{ fi, ei });
                if (lf31 != lf && f.lname != lf31) list.by_full_nonfam.emplace(lf31, std::pair<size_t, size_t>{ fi, ei });
            }
        }
    }
    return list;
}
/* the list for the fonts there are now; it is made without the GDI lock and appears finished */
void build_enum_list(bool allow_unlock = false)
{
    while (enum_generation != font_generation) {
        const std::vector<host_face> &hf = host_faces(allow_unlock);   /* (stays as it is once it is there) */
        const std::vector<private_font> added = private_fonts;
        const unsigned generation = font_generation;
        enum_list list;
        { gdi_unlock_scope u(allow_unlock); list = make_enum_list(added, hf); }
        if (generation != font_generation || enum_generation == generation) continue;
        enums = std::move(list); core_faces.clear();
        enum_generation = generation;
    }
}
/* the records of the faces 'match' picks (first_only: of every family's first one that is a font) */
template <class F> void read_matching(F match, bool first_only)
{
    for (std::vector<face_ref> want;; want.clear()) {
        build_enum_list(true);
        for (const enum_family &fam : enums.families)
            for (const enum_face &e : fam.faces) {
                if (!match(fam, e)) continue;
                const bool known = e.done || record_known(e.id);
                if (!known) want.push_back({ e.path, e.index });
                if (first_only && (!known || (face_records[e.id].flags & FACE_FONT))) break;
            }
        if (want.empty() && !records_new) return;
        if (want.empty()) keep_records(); else read_faces(want);   /* both drop the lock: look at the list again */
    }
}
bool find_enum_fullname(const std::string &l, bool allow_family_match, std::string *path, int *index, bool allow_unlock)
{
    build_enum_list(allow_unlock);
    const auto &m = allow_family_match ? enums.by_full_any : enums.by_full_nonfam;
    auto it = m.find(l);
    if (it != m.end()) {
        const enum_face &e = enums.families[it->second.first].faces[it->second.second];
        *path = e.path; *index = e.index;
        return true;
    }
    auto it31 = enums.by_fam31.find(l);
    if (it31 != enums.by_fam31.end() && !enums.families[it31->second].faces.empty()) {
        const enum_face &e = enums.families[it31->second].faces[0];
        *path = e.path; *index = e.index;
        return true;
    }
    return false;
}
UINT muldiv_round(long a, long b, long c) { return c ? (UINT)((a * b + c / 2) / c) : 0; }
/* FF_* from the PANOSE classification (matches Windows GetTextMetrics/EnumFontFamiliesEx) */
BYTE family_bits(FT_Face face)
{
    TT_OS2 *os2 = (TT_OS2 *)FT_Get_Sfnt_Table(face, FT_SFNT_OS2);
    if (!os2) return fixed_pitch(face) ? 0x30 : 0x00;
    if (os2->panose[0] == 3) return 0x40;   /* PAN_FAMILY_SCRIPT: FF_SCRIPT */
    if (os2->panose[0] == 4) return 0x50;   /* PAN_FAMILY_DECORATIVE: FF_DECORATIVE */
    if (fixed_pitch(face) || os2->panose[3] == 9 /* PAN_PROP_MONOSPACED */) return 0x30;   /* FF_MODERN */
    if (os2->panose[1] >= 2 && os2->panose[1] <= 10) return 0x10;    /* FF_ROMAN */
    if (os2->panose[1] >= 11 && os2->panose[1] <= 15) return 0x20;   /* FF_SWISS */
    return 0x00;   /* FF_DONTCARE */
}
/* the code page ranges (fsCsb[0]): from the OS/2 table, else Latin 1 or symbol by the cmap */
DWORD codepage_bits(FT_Face face)
{
    TT_OS2 *os2 = (TT_OS2 *)FT_Get_Sfnt_Table(face, FT_SFNT_OS2);
    if (os2 && os2->version >= 1 && os2->ulCodePageRange1) return (DWORD)os2->ulCodePageRange1;
    for (int i = 0; i < face->num_charmaps; i++) if (face->charmaps[i]->encoding == FT_ENCODING_MS_SYMBOL) return 0x80000000u;
    return FT_Get_Char_Index(face, 'A') ? 1 : 0;
}
/* e.elf and e.ntm from the font's record (read_faces was there) */
bool enum_data(enum_face &e, const std::string &family, bool core_alias = false)
{
    if (e.done) return e.ok;
    e.done = true;
    const face_record &r = face_records[e.id];
    if (!(r.flags & FACE_FONT)) return false;
    long upem = r.upem;
    bool tahoma_metrics = lower(family) == "tahoma" && !enums.have_tahoma;
    long asc = tahoma_metrics ? muldiv_round(2049, upem, 2048) : r.asc;
    long desc = tahoma_metrics ? muldiv_round(423, upem, 2048) : r.desc;
    long cell = std::max(1L, asc + desc);
    memset(&e.elf, 0, sizeof e.elf); memset(&e.ntm, 0, sizeof e.ntm);
    TEXTMETRICW_ &tm = e.ntm.tm;
    tm.tmHeight = (LONG)muldiv_round(32, cell, upem);
    auto scale = [&](long v) { return (LONG)muldiv_round(tm.tmHeight, std::max(0L, v), cell); };
    tm.tmAscent = scale(asc); tm.tmDescent = tm.tmHeight - tm.tmAscent;
    tm.tmInternalLeading = scale(cell - upem);
    tm.tmExternalLeading = tahoma_metrics ? 0 : scale(r.line - cell);
    tm.tmAveCharWidth = scale(r.avg);
    tm.tmMaxCharWidth = scale(r.max_adv);
    tm.tmWeight = e.weight;
    tm.tmDigitizedAspectX = tm.tmDigitizedAspectY = 96;
    tm.tmFirstChar = 0x1E; tm.tmLastChar = 0xFFFC; tm.tmDefaultChar = 0x1F; tm.tmBreakChar = 0x20;
    tm.tmItalic = e.italic ? 255 : 0;
    tm.tmPitchAndFamily = r.pitch;
    bool italic = r.flags & FACE_OS2 ? r.selection & 0x01 : e.italic, bold = r.flags & FACE_OS2 ? r.selection & 0x20 : e.weight > 550;
    e.ntm.ntmFlags = (italic ? 1 /* NTM_ITALIC */ : 0) | (bold ? 0x20 /* NTM_BOLD */ : 0);
    if (!e.ntm.ntmFlags) e.ntm.ntmFlags = 0x40;   /* NTM_REGULAR */
    if (r.flags & FACE_PS) e.ntm.ntmFlags |= 0x20000;   /* NTM_PS_OPENTYPE */
    e.ntm.ntmSizeEM = (UINT)upem; e.ntm.ntmCellHeight = (UINT)cell;
    e.ntm.ntmAvgWidth = (UINT)r.avg;
    for (int i = 0; i < 4; i++) e.ntm.fsUsb[i] = r.usb[i];
    e.ntm.fsCsb[0] = e.symbol_only ? 0x80000000u : r.csb[0];
    e.ntm.fsCsb[1] = e.symbol_only ? 0 : r.csb[1];
    LOGFONTW_ &lf = e.elf.elfLogFont;
    lf.lfHeight = tm.tmHeight; lf.lfWidth = tm.tmAveCharWidth; lf.lfWeight = tm.tmWeight; lf.lfItalic = tm.tmItalic;
    lf.lfOutPrecision = 3 /* OUT_STROKE_PRECIS */; lf.lfClipPrecision = 2 /* CLIP_STROKE_PRECIS */; lf.lfQuality = 1 /* DRAFT_QUALITY */;
    lf.lfPitchAndFamily = (BYTE)((tm.tmPitchAndFamily & 0xF1) + 1);
    tt_utf8_to_utf16(family.c_str(), -1, lf.lfFaceName, 32); lf.lfFaceName[31] = 0;
    tt_utf8_to_utf16(e.full.c_str(), -1, e.elf.elfFullName, 64); e.elf.elfFullName[63] = 0;
    if (((e.is_private || core_alias) && !e.style.empty()) || !r.style[0]) {
        tt_utf8_to_utf16(e.style.c_str(), -1, e.elf.elfStyle, 32); e.elf.elfStyle[31] = 0;
    } else memcpy(e.elf.elfStyle, r.style, sizeof r.style);
    return e.ok = true;
}
/* the charsets of fsCsb[0] bits and their elfScript names */
struct charset_bit { int bit; BYTE charset; const char16_t *script; };
const charset_bit charset_bits[] = {
    { 0, 0, u"Western" }, { 1, 238, u"Central European" }, { 2, 204, u"Cyrillic" }, { 3, 161, u"Greek" }, { 4, 162, u"Turkish" },
    { 5, 177, u"Hebrew" }, { 6, 178, u"Arabic" }, { 7, 186, u"Baltic" }, { 8, 163, u"Vietnamese" }, { 16, 222, u"Thai" },
    { 17, 128, u"Japanese" }, { 18, 134, u"CHINESE_GB2312" }, { 19, 129, u"Hangul" }, { 20, 136, u"CHINESE_BIG5" },
    { 21, 130, u"Hangul(Johab)" }, { 30, 255, u"OEM/DOS" }, { 31, 2, u"Symbol" },
};
uint32_t charset_bit_for(BYTE cs)
{
    for (const charset_bit &c : charset_bits) if (c.charset == cs) return 1u << c.bit;
    return 0;
}
const char *fc_lang_for(BYTE cs)
{
    switch (cs) {
    case 128: return "ja"; case 134: return "zh-cn"; case 136: return "zh-tw";
    case 129: case 130: return "ko"; case 222: return "th"; case 177: return "he";
    case 178: return "ar"; case 161: return "el"; case 204: return "ru";
    case 162: return "tr"; case 163: return "vi"; case 186: return "lt"; case 238: return "pl";
    default: return nullptr;
    }
}
struct cs_match { bool ok; std::string path; int index; };
GenCache<uint64_t, cs_match, max_matches / 2> charset_matches;
unsigned charset_matches_gen;
bool find_file_for_charset(BYTE charset, uint32_t need_bit, int weight, bool italic, int pitch, std::string *path, int *index)
{
    if (charset_matches_gen != font_generation) { charset_matches.clear(); charset_matches_gen = font_generation; }
    uint64_t key = (uint64_t)charset | ((uint64_t)(weight & 0xFFFF) << 8) | ((uint64_t)(italic ? 1 : 0) << 24) | ((uint64_t)(pitch & 0xFF) << 25);
    if (cs_match *hit = charset_matches.find(key)) {
        if (!hit->ok) return false;
        *path = hit->path; *index = hit->index;
        return true;
    }
    unsigned gen = font_generation;
    cs_match res = { false, {}, 0 };
    if (const char *lang = fc_lang_for(charset)) {
        std::string cand_path; int cand_fi = 0; bool have_cand = false;
        {
            gdi_unlock_scope u(true);
            pthread_mutex_lock(&font_io_mu);
            FcPattern *pat = FcPatternCreate();
            FcPatternAddString(pat, FC_FAMILY, (const FcChar8 *)generic_for(pitch));
            FcPatternAddString(pat, FC_LANG, (const FcChar8 *)lang);
            FcPatternAddInteger(pat, FC_WEIGHT, fc_weight(weight));
            FcPatternAddInteger(pat, FC_SLANT, italic ? FC_SLANT_ITALIC : FC_SLANT_ROMAN);
            if ((pitch & 3) == 1) FcPatternAddInteger(pat, FC_SPACING, FC_MONO);
            FcPatternAddBool(pat, FC_SCALABLE, FcTrue);
            FcConfigSubstitute(nullptr, pat, FcMatchPattern);
            FcDefaultSubstitute(pat);
            FcResult r;
            if (FcPattern *m = FcFontMatch(nullptr, pat, &r)) {
                FcChar8 *fp = nullptr; int fi = 0;
                if (FcPatternGetString(m, FC_FILE, 0, &fp) == FcResultMatch) {
                    FcPatternGetInteger(m, FC_INDEX, 0, &fi);
                    cand_path = (const char *)fp; cand_fi = fi; have_cand = true;
                }
                FcPatternDestroy(m);
            }
            FcPatternDestroy(pat);
            pthread_mutex_unlock(&font_io_mu);
        }
        if (have_cand) {
            if (ft_file *f = open_file(cand_path, cand_fi, nullptr, true)) {
                {
                    tt::SysvScopedLock fl(f->mu);
                    TT_OS2 *os2 = (TT_OS2 *)FT_Get_Sfnt_Table(f->face, FT_SFNT_OS2);
                    int w = os2 ? os2->usWeightClass : (f->face->style_flags & FT_STYLE_FLAG_BOLD ? 700 : 400);
                    if ((codepage_bits(f->face) & need_bit) && (weight != 0 || w <= 500)) {
                        res = { true, cand_path, cand_fi };
                    }
                }
                release_file(f);
            }
        }
    }
    if (!res.ok) {
        int want_w = weight ? weight : 400, best_score = INT_MAX;
        for (std::vector<face_ref> want;; want.clear()) {   /* a full match ends the search: the unread fonts are read in parts */
            build_enum_list(true);
            res = { false, {}, 0 }; best_score = INT_MAX;
            for (enum_family &fam : enums.families) {
                for (enum_face &e : fam.faces) {
                    if (e.symbol_only && need_bit != 0x80000000u) continue;
                    if (!e.done && !record_known(e.id)) want.push_back({ e.path, e.index });
                    if (!want.empty() || !enum_data(e, fam.name) || !(e.ntm.fsCsb[0] & need_bit)) continue;
                    bool is_fixed = !(e.ntm.tm.tmPitchAndFamily & 1);
                    int score = ((!weight && e.weight > 500) ? 20000 : 0) +
                                (((pitch & 3) == 1 && !is_fixed) || ((pitch & 3) == 2 && is_fixed) ? 10000 : 0) +
                                (e.italic != italic ? 2000 : 0) + abs(e.weight - want_w);
                    if (score < best_score) {
                        best_score = score;
                        res = { true, e.path, e.index };
                        if (score == 0) break;
                    }
                }
                if (best_score == 0 || want.size() >= 64) break;
            }
            if (want.empty()) break;
            read_faces(want);
        }
        keep_records();
    }
    if (charset_matches_gen != font_generation) { charset_matches.clear(); charset_matches_gen = font_generation; }
    if (gen == font_generation) {
        charset_matches.emplace(key, res);
    }
    if (!res.ok) return false;
    *path = res.path; *index = res.index;
    return true;
}
struct enum_entry { ENUMLOGFONTEXW_ elf; NEWTEXTMETRICEXW_ ntm; DWORD font_type = 4 /* TRUETYPE_FONTTYPE */; };
/* a face once per charset it has (DEFAULT_CHARSET: all, else only that one; ex = false: the first) */
void push_charsets(std::vector<enum_entry> &out, const enum_face &e, int want, bool ex, const std::string *rename)
{
    enum_entry en = { e.elf, e.ntm, 4 };
    if (rename) {   /* a FontSubstitutes alias: lfFaceName is the requested alias, elfFullName stays the target's */
        tt_utf8_to_utf16(rename->c_str(), -1, en.elf.elfLogFont.lfFaceName, 32); en.elf.elfLogFont.lfFaceName[31] = 0;
    }
    DWORD csb = e.ntm.fsCsb[0], known = 0;
    auto emit = [&](BYTE charset, const char16_t *script) {
        en.elf.elfLogFont.lfCharSet = en.ntm.tm.tmCharSet = charset;
        memset(en.elf.elfScript, 0, sizeof en.elf.elfScript);
        for (int k = 0; k < 31 && script[k]; k++) en.elf.elfScript[k] = script[k];
        out.push_back(en);
    };
    if (!csb) { if (want == 1 || want == 255) emit(255, u"OEM/DOS"); return; }
    for (const charset_bit &c : charset_bits) {
        known |= 1u << c.bit;
        if (!(csb & (1u << c.bit))) continue;
        if (want != 1 && want != c.charset) continue;
        emit(c.charset, c.script);
        if (!ex) return;
    }
    if (want == 1 && !(csb & known)) emit(1, u"");   /* only unknown bits: DEFAULT_CHARSET */
}
bool valid_charset_filter(int cs)
{
    if (cs == 1 || cs == 255) return true;
    for (const charset_bit &c : charset_bits) if (c.charset == cs) return true;
    return false;
}
}
static bool is_symbol_family(const std::string &l)
{
    return l == "marlett" || l == "symbol" || l == "wingdings" || l == "wingdings 2" || l == "wingdings 3" || l == "webdings";
}
/* a Windows symbol face (Marlett, Symbol, ...) or unnamed SYMBOL_CHARSET backed by a host font without OS/2 bit 31 */
static bool virtual_symbol_font(gdi_face *f, const LOGFONTW_ &lf)
{
    { tt::SysvScopedLock fl(f->main.file->mu); if (codepage_bits(f->main.face) & 0x80000000u) return false; }
    if (!lf.lfFaceName[0]) return lf.lfCharSet == 2 /* SYMBOL_CHARSET */;
    tt::U8 u(lf.lfFaceName);
    return u.c_str() && is_symbol_family(lower(u.c_str()));
}
/* a Windows OEM raster face (Terminal, OEM Fixed Font, or another raster face with OEM_CHARSET) always realizes OEM_CHARSET */
static bool virtual_oem_font(const LOGFONTW_ &lf)
{
    if (!lf.lfFaceName[0]) return lf.lfCharSet == 255 /* OEM_CHARSET */;
    tt::U8 u(lf.lfFaceName);
    std::string l = u.c_str() ? lower(u.c_str()) : std::string();
    if (l == "terminal" || l == "oem fixed font") return true;
    return lf.lfCharSet == 255 /* OEM_CHARSET */ && is_raster_bitmap_face(lf.lfFaceName, nullptr);
}
/* the charset a font is realized with: the requested one when the face has it, DEFAULT_CHARSET: ANSI
 * when the face has it, else the face's first charset (OEM when it has none) */
static BYTE realized_charset(gdi_face *f, const LOGFONTW_ &lf)
{
    if (virtual_symbol_font(f, lf)) return 2 /* SYMBOL_CHARSET */;
    if (virtual_oem_font(lf)) return 255 /* OEM_CHARSET */;
    if (lf.lfOutPrecision != 7 /* OUT_TT_ONLY_PRECIS */ && is_raster_bitmap_face(lf.lfFaceName, nullptr)) return 0 /* ANSI_CHARSET */;
    BYTE requested = lf.lfCharSet;
    DWORD csb = 0;
    { tt::SysvScopedLock fl(f->main.file->mu); csb = codepage_bits(f->main.face); }
    if (!csb) return 255;
    if (requested != 1) for (const charset_bit &c : charset_bits) if (c.charset == requested && (csb & (1u << c.bit))) return requested;
    for (const charset_bit &c : charset_bits) if (csb & (1u << c.bit)) return c.charset;
    return requested == 1 ? 0 : requested;
}
static void font_signature(FT_Face face, DWORD sig[6])
{
    memset(sig, 0, 24);
    TT_OS2 *os2 = (TT_OS2 *)FT_Get_Sfnt_Table(face, FT_SFNT_OS2);
    if (os2) { sig[0] = (DWORD)os2->ulUnicodeRange1; sig[1] = (DWORD)os2->ulUnicodeRange2; sig[2] = (DWORD)os2->ulUnicodeRange3; sig[3] = (DWORD)os2->ulUnicodeRange4; }
    sig[4] = codepage_bits(face);
    if (os2 && os2->version >= 1) sig[5] = (DWORD)os2->ulCodePageRange2;
}

/* a family GDI would report under its own name: installed (fontconfig), added by the program, or a core Windows font */
static bool known_family(const WCHAR *face)
{
    pthread_once(&ft_once, ft_init);
    tt::U8 u(face);
    if (!u.c_str()) return false;
    std::string l = lower_u(u.c_str());
    if (l.empty()) return false;
    if (is_core_font(l)) return true;
    gdi_guard g;
    if (known_generation != font_generation) { known_names.clear(); known_generation = font_generation; }
    if (bool *hit = known_names.find(l)) return *hit;
    sync_private_sets_locked();
    bool found = private_by_name.count(l) != 0;
    unsigned gen = font_generation;
    if (!found) {
        std::string fam_copy = u.c_str();
        gdi_unlock_scope unlock(true);
        pthread_mutex_lock(&font_io_mu);
        FcPattern *pat = FcPatternCreate();
        FcPatternAddString(pat, FC_FAMILY, (const FcChar8 *)fam_copy.c_str());
        FcObjectSet *os = FcObjectSetBuild(FC_FAMILY, (char *)nullptr);
        FcFontSet *set = FcFontList(nullptr, pat, os);
        found = set && set->nfont > 0;
        if (set) FcFontSetDestroy(set);
        FcObjectSetDestroy(os); FcPatternDestroy(pat);
        pthread_mutex_unlock(&font_io_mu);
    }
    if (known_generation != font_generation) { known_names.clear(); known_generation = font_generation; }
    if (gen == font_generation) known_names.emplace(l, found);
    return found;
}
/* EnumFontFamilies(Ex)/EnumFonts. With a face name: every style of that family (or the face with that
 * full name); without: the first style of every family. Ex: once per charset of the face (filtered
 * by lfCharSet), else once. The entries are collected under the GDI lock, the callback runs without it. */
static int enum_fonts(HDC h, const LOGFONTW_ *want, font_enum_w fn, LPARAM l, bool ex, bool direct_guest = true)
{
    pthread_once(&ft_once, ft_init);
    if (!gdi_get_dc(h)) { tt_set_last_error(ERROR_INVALID_HANDLE); return 0; }
    if (!fn || (direct_guest && !tt_code_callable((const void *)fn))) return 0;
    LOGFONTW_ own;
    if (want) { if (!tt_peek_copy(&own, want, sizeof own)) return 0; own.lfFaceName[31] = 0; want = &own; }   /* before the lock: it can fault */
    int charset = want ? want->lfCharSet : 1;
    if (!valid_charset_filter(charset)) charset = 1;   /* an unknown charset: DEFAULT_CHARSET */
    tt::BoxVec<enum_entry> out_box;
    if (!out_box.v) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    {
        std::string filter;
        if (want && want->lfFaceName[0]) { tt::U8 f(want->lfFaceName); if (f.c_str()) filter = lower_u(f.c_str()); }
        std::vector<enum_entry> &out = *out_box.v;
        gdi_guard g;
        filter = lower_u(english_name(filter));
        auto picked = [&](const enum_family &fam, const enum_face &e) {
            return filter.empty() || fam.lname == filter || e.called(filter);
        };
        read_matching(picked, filter.empty());
        bool matched = false, raster_matched = false;
        /* Check if filter matches one of Windows' built-in 96-DPI raster bitmap fonts */
        if (!filter.empty()) {
            for (const raster_strike &s : kRasterStrikes) {
                if (lower(s.name) != filter) continue;
                matched = raster_matched = true;
                if (charset != 1 && charset != 0) continue;   /* 96-DPI ANSI strikes */
                enum_entry en = {};
                en.font_type = 1 /* RASTER_FONTTYPE */;
                TEXTMETRICW_ &tm = en.ntm.tm;
                tm.tmHeight = s.height; tm.tmAscent = s.ascent; tm.tmDescent = s.descent;
                tm.tmInternalLeading = s.int_leading; tm.tmExternalLeading = s.ext_leading;
                tm.tmAveCharWidth = s.avg_w; tm.tmMaxCharWidth = s.max_w;
                tm.tmWeight = s.weight; tm.tmDigitizedAspectX = tm.tmDigitizedAspectY = 96;
                tm.tmFirstChar = 0x20; tm.tmLastChar = 0xFF; tm.tmDefaultChar = s.def_char; tm.tmBreakChar = 0x20;
                tm.tmPitchAndFamily = (BYTE)(s.family_bits | (s.fixed ? 0 : 1));
                tm.tmCharSet = 0 /* ANSI_CHARSET */;
                LOGFONTW_ &lf = en.elf.elfLogFont;
                lf.lfHeight = s.height; lf.lfWidth = s.avg_w; lf.lfWeight = s.weight;
                lf.lfCharSet = 0; lf.lfOutPrecision = 1; lf.lfClipPrecision = 2; lf.lfQuality = 1;
                lf.lfPitchAndFamily = (BYTE)((tm.tmPitchAndFamily & 0xF1) + 1);
                tt_utf8_to_utf16(s.name, -1, lf.lfFaceName, 32); lf.lfFaceName[31] = 0;
                tt_utf8_to_utf16(s.name, -1, en.elf.elfFullName, 64); en.elf.elfFullName[63] = 0;
                const char16_t *st = s.weight >= 700 ? u"Bold" : u"Regular";
                for (int k = 0; st[k]; k++) en.elf.elfStyle[k] = st[k];
                const char16_t *sc = u"Western";
                for (int k = 0; sc[k]; k++) en.elf.elfScript[k] = sc[k];
                out.push_back(en);
            }
        }
        for (enum_family &fam : enums.families) {
            if (raster_matched) break;
            for (enum_face &e : fam.faces) {
                if (!picked(fam, e)) continue;
                matched = true;
                if (enum_data(e, fam.name)) { push_charsets(out, e, charset, ex, nullptr); if (filter.empty()) break; }
            }
        }
        auto get_core_faces = [&](const std::string &lkey, const std::string &display_name) -> std::vector<enum_face> {
            auto it = core_faces.find(lkey);
            if (it != core_faces.end()) return it->second;
            const unsigned generation = enum_generation;
            std::vector<enum_face> faces, there;
            std::vector<face_ref> want_read;
            std::string path; int index = 0; mem_font *mem = nullptr;
            for (int k = 0; k < 4; k++) {
                bool bold = k & 2, italic = k & 1;
                if (lkey == "tahoma" && italic) continue;   /* Win11 Tahoma only ships Regular and Bold */
                if (!find_file(display_name, bold ? 700 : 400, italic, 0, &path, &index, &mem, 0, true) || mem) continue;
                enum_face e; e.path = path; e.index = index; e.id = record_id(path, index); e.weight = bold ? 700 : 400; e.italic = italic;
                e.style = bold ? (italic ? "Bold Italic" : "Bold") : (italic ? "Italic" : "Regular"); e.full = display_name;
                if (k == 2) e.full += " Bold"; else if (k == 1) e.full += " Italic"; else if (k == 3) e.full += " Bold Italic";
                e.lfull = lower_u(e.full);
                if (!record_known(e.id)) want_read.push_back({ e.path, e.index });
                faces.push_back(e);
            }
            if (!want_read.empty()) { read_faces(want_read); keep_records(); }
            for (enum_face &e : faces) if (enum_data(e, display_name, true)) there.push_back(e);
            if (generation == font_generation && generation == enum_generation) core_faces[lkey] = there;   /* (else fonts came or went meanwhile) */
            return there;
        };
        if (filter.empty() && !enums.have_arial) {
            const auto af = get_core_faces("arial", "Arial");
            if (!af.empty()) push_charsets(out, af[0], charset, ex, nullptr);
        }
        /* metric-compatible Windows core fonts (Arial, Courier New, Times New Roman, Tahoma, etc.) and
         * FontSubstitutes aliases (MS Shell Dlg -> Microsoft Sans Serif, MS Shell Dlg 2 -> Tahoma):
         * report under their requested name when queried directly */
        if (!filter.empty() && !matched) {
            tt::U8 name(want->lfFaceName);
            if (!name.c_str()) {} else if (metric_family(filter) != nullptr) {
                for (const enum_face &e : get_core_faces(filter, name.c_str())) push_charsets(out, e, charset, ex, nullptr);
            } else {
                /* Check core font full names such as "Arial Bold", "Arial Bold Italic", "Arial Italic" */
                bool core_full_hit = false;
                static const char *const kSufs[] = { " bold italic", " bold", " italic" };
                for (const char *suf : kSufs) {
                    size_t sl = strlen(suf);
                    if (filter.size() > sl && filter.compare(filter.size() - sl, sl, suf) == 0) {
                        std::string base = filter.substr(0, filter.size() - sl);
                        if (metric_family(base) != nullptr) {
                            std::string disp = std::string(name.c_str()).substr(0, strlen(name.c_str()) - sl);
                            for (const enum_face &e : get_core_faces(base, disp)) {
                                if (e.lfull == filter) { push_charsets(out, e, charset, ex, nullptr); core_full_hit = true; }
                            }
                        }
                        break;
                    }
                }
                if (!core_full_hit) {
                    int sub_cs = -1;
                    std::string sub = substitute(name.c_str(), charset, &sub_cs);
                    if (!sub.empty()) {
                        std::string lsub = lower(sub), orig = name.c_str();
                        int eff_cs = sub_cs >= 0 ? sub_cs : charset;
                        bool sub_matched = false;
                        read_matching([&](const enum_family &fam, const enum_face &) { return fam.lname == lsub; }, false);
                        for (enum_family &fam : enums.families) {
                            if (fam.lname != lsub) continue;
                            sub_matched = true;
                            for (enum_face &e : fam.faces) if (enum_data(e, fam.name)) push_charsets(out, e, eff_cs, ex, &orig);
                        }
                        if (!sub_matched && metric_family(lsub) != nullptr)
                            for (const enum_face &e : get_core_faces(lsub, sub)) push_charsets(out, e, eff_cs, ex, &orig);
                    } else TT_TRACE("EnumFontFamilies: no font family \"%s\"\n", filter.c_str());
                }
            }
        }
    }
    int r = 1;
    for (const enum_entry &e : *out_box.v) {
        if (direct_guest) { tt::AppCall app; r = fn(&e.elf, &e.ntm, e.font_type, l); }
        else r = fn(&e.elf, &e.ntm, e.font_type, l);
        if (!r) break;
    }
    return r;
}
/* GDI+'s installed families: the names EnumFontFamiliesEx lists for DEFAULT_CHARSET and the Windows core names it answers
 * with a substitute, without opening a font file per family for metrics nobody asked for (the splash stall):
 * fontconfig listed only faces it had parsed */
void tt_gdi_family_names(std::vector<std::u16string> &out)
{
    static const char *const core[] = {
        "Arial", "Courier New", "Times New Roman", "Tahoma", "Microsoft Sans Serif", "Segoe UI", "Verdana", "Georgia",
        "Trebuchet MS", "Comic Sans MS", "Impact", "Lucida Console", "Palatino Linotype", "Symbol", "Marlett", "Wingdings",
    };
    pthread_once(&ft_once, ft_init);
    gdi_guard g;
    build_enum_list(true);
    auto add = [&](const char *family) {
        WCHAR name[32] = {};
        tt_utf8_to_utf16(family, -1, name, 32); name[31] = 0;
        out.emplace_back((const char16_t *)name);
    };
    for (const enum_family &fam : enums.families) add(fam.name.c_str());
    if (enums.families.empty()) return;
    for (const char *name : core) {
        std::string l = lower(name), lsub;
        bool found = false, sub_found = false;
        if (!metric_family(l)) lsub = lower(substitute(name, 1 /* DEFAULT_CHARSET */, nullptr));
        for (const enum_family &fam : enums.families) {
            found |= fam.lname == l;
            sub_found |= fam.lname == lsub;
            if (l != "arial")   /* EnumFontFamiliesEx adds Arial unless a family has that name, whatever a face is called */
                for (const enum_face &e : fam.faces) found |= e.called(l);
        }
        if (!found && (metric_family(l) || metric_family(lsub) || sub_found)) add(name);
    }
}
static WINAPI int tt_EnumFontFamiliesExW(HDC h, const LOGFONTW_ *lf, font_enum_w fn, LPARAM l, DWORD flags)
{
    (void)flags;
    if (!gdi_get_dc(h)) { tt_set_last_error(ERROR_INVALID_HANDLE); return 0; }
    return fn ? enum_fonts(h, lf, fn, l, true) : 0;
}
namespace { struct a_ctx { void *fn; LPARAM l; }; }
static WINAPI TT_NOSP int a_thunk(const ENUMLOGFONTEXW_ *e, const NEWTEXTMETRICEXW_ *tm, DWORD type, LPARAM l)
{
    a_ctx *c = (a_ctx *)l;
    struct { LOGFONTA_ lf; char full[64], style[32], script[32]; } ea = {};
    memcpy(&ea.lf, &e->elfLogFont, 28);
    tt_utf16_to_acp(e->elfLogFont.lfFaceName, -1, ea.lf.face, 31);   /* the ANSI code page */
    tt_utf16_to_acp(e->elfFullName, -1, ea.full, 63); tt_utf16_to_acp(e->elfStyle, -1, ea.style, 31); tt_utf16_to_acp(e->elfScript, -1, ea.script, 31);
    uint8_t tma[56 + 40] = {};
    memcpy(tma, &tm->tm, 44);
    if (type == 1 /* RASTER_FONTTYPE */) {
        tma[44] = (BYTE)tm->tm.tmFirstChar; tma[45] = (BYTE)tm->tm.tmLastChar;
        tma[46] = (BYTE)tm->tm.tmDefaultChar; tma[47] = (BYTE)tm->tm.tmBreakChar;
    } else {
        tma[44] = 0x1E; tma[45] = 0xFF; tma[46] = 0x1F; tma[47] = 0x20;
    }
    memcpy(tma + 48, &tm->tm.tmItalic, 5);
    memcpy(tma + 56, &tm->ntmFlags, 40);
    tt::AppCall app;
    return ((int (WINAPI *)(const void *, const void *, DWORD, LPARAM))c->fn)(&ea, tma, type, c->l);
}
static WINAPI int enum_fonts_a(HDC h, const LOGFONTA_ *lf, void *fn, LPARAM l, bool ex)
{
    if (!gdi_get_dc(h)) { tt_set_last_error(ERROR_INVALID_HANDLE); return 0; }
    if (!fn || !tt_code_callable(fn)) return 0;
    LOGFONTW_ w = {};
    if (lf) {
        LOGFONTA_ snap;
        if (!tt_peek_copy(&snap, lf, sizeof snap)) return 0;
        w = lf_from_a(&snap);
    }
    a_ctx c = { fn, l };
    return enum_fonts(h, lf ? &w : nullptr, a_thunk, (LPARAM)&c, ex, false);
}
static WINAPI int tt_EnumFontFamiliesExA(HDC h, const LOGFONTA_ *lf, void *fn, LPARAM l, DWORD flags) { (void)flags; return enum_fonts_a(h, lf, fn, l, true); }
static WINAPI int tt_EnumFontFamiliesW(HDC h, LPCWSTR family, font_enum_w fn, LPARAM l)
{
    if (!gdi_get_dc(h)) { tt_set_last_error(ERROR_INVALID_HANDLE); return 0; }
    LOGFONTW_ lf = {}; lf.lfCharSet = 1;
    if (family) {
        size_t fl = 0;
        if (!tt_safe_wcsnlen(family, 31, &fl)) return 0;
        if (!fl) return 1;
        if (!tt_peek_copy(lf.lfFaceName, family, fl * sizeof(WCHAR))) return 0;
    }
    return fn ? enum_fonts(h, &lf, fn, l, false) : 0;
}
static WINAPI int tt_EnumFontsW(HDC h, LPCWSTR face, font_enum_w fn, LPARAM l) { return tt_EnumFontFamiliesW(h, face, fn, l); }
static WINAPI int tt_EnumFontFamiliesA(HDC h, LPCSTR family, void *fn, LPARAM l)
{
    if (!gdi_get_dc(h)) { tt_set_last_error(ERROR_INVALID_HANDLE); return 0; }
    LOGFONTA_ lf = {}; lf.b[3] = 1;
    if (family) {
        size_t fl = 0;
        if (!tt_safe_strnlen(family, 1, 31, &fl)) return 0;
        if (!fl) return 1;
        if (!tt_peek_copy(lf.face, family, fl)) return 0;
    }
    return enum_fonts_a(h, &lf, fn, l, false);
}
static WINAPI int tt_EnumFontsA(HDC h, LPCSTR face, void *fn, LPARAM l) { return tt_EnumFontFamiliesA(h, face, fn, l); }
/* Font resources. Every add is one "resource" (an id): the same file added twice needs two removes,
 * as on Windows. The fonts stay out of fontconfig: they are matched by family first (find_file), so
 * removing them really removes them and FR_NOT_ENUM/memory fonts stay out of enumeration. */
static uintptr_t next_resource = 0x7EF00010;
static bool face_style(FT_Face f, int *weight, bool *italic)
{
    TT_OS2 *os2 = (TT_OS2 *)FT_Get_Sfnt_Table(f, FT_SFNT_OS2);
    *weight = os2 && os2->usWeightClass ? os2->usWeightClass : (f->style_flags & FT_STYLE_FLAG_BOLD) ? 700 : 400;
    *italic = f->style_flags & FT_STYLE_FLAG_ITALIC;
    return true;
}
/* Extract Win11 SFNT Name IDs 1 (Family), 2 (Subfamily), 4 (FullName) with primary + secondary lang priority.
 * Never uses Name ID 16/17 (Typographic) or 21/22 (WWS). */
static void extract_sfnt_names(FT_Face face, std::string *out_fam, std::string *out_sec_fam, std::string *out_full, std::string *out_style)
{
    typedef WORD (WINAPI *gsl_t)(void);
    static void *gsl_slot;
    auto gsl = (gsl_t)tt_cached_builtin(&gsl_slot, "kernel32", "GetSystemDefaultLangID");
    WORD sys_lang = gsl ? gsl() : 0x0409;
    WORD sys_pri = (WORD)(sys_lang & 0x3ff);
    struct rec { WORD lang; std::u16string str; };
    std::vector<rec> n1, n2, n4;
    FT_UInt cnt = FT_Get_Sfnt_Name_Count(face);
    for (FT_UInt i = 0; i < cnt; i++) {
        FT_SfntName sn;
        if (FT_Get_Sfnt_Name(face, i, &sn) != 0 || !sn.string || !sn.string_len) continue;
        if (sn.name_id != 1 && sn.name_id != 2 && sn.name_id != 4) continue;
        if (sn.platform_id != 3 /* Microsoft */ || (sn.encoding_id != 1 && sn.encoding_id != 10)) continue;
        std::u16string s;
        s.reserve(sn.string_len / 2);
        for (FT_UInt k = 0; k + 1 < sn.string_len; k += 2)
            s.push_back((char16_t)(((unsigned)sn.string[k] << 8) | sn.string[k + 1]));
        if (s.empty()) continue;
        if (sn.name_id == 1) n1.push_back({ sn.language_id, std::move(s) });
        else if (sn.name_id == 2) n2.push_back({ sn.language_id, std::move(s) });
        else if (sn.name_id == 4) n4.push_back({ sn.language_id, std::move(s) });
    }
    auto pick_primary = [&](const std::vector<rec> &v, WORD *picked_lang) -> std::u16string {
        if (v.empty()) return {};
        const rec *best = nullptr;
        for (const rec &r : v) if (r.lang == sys_lang) { best = &r; break; }
        if (!best) for (const rec &r : v) if ((r.lang & 0x3ff) == sys_pri && (!best || r.lang < best->lang)) best = &r;
        if (!best) for (const rec &r : v) if (r.lang == 0x0409) { best = &r; break; }
        if (!best) for (const rec &r : v) if ((r.lang & 0x3ff) == 0x09 && (!best || r.lang < best->lang)) best = &r;
        if (!best) for (const rec &r : v) if (!best || r.lang < best->lang) best = &r;
        if (picked_lang) *picked_lang = best->lang;
        return best->str;
    };
    WORD pri_lang = 0;
    std::u16string fam = pick_primary(n1, &pri_lang);
    std::u16string sec_fam;
    if (!n1.empty()) {
        const rec *sec = nullptr;
        if ((pri_lang & 0x3ff) != 0x09) {
            for (const rec &r : n1) if (r.lang == 0x0409) { sec = &r; break; }
            if (!sec) for (const rec &r : n1) if ((r.lang & 0x3ff) == 0x09 && (!sec || r.lang < sec->lang)) sec = &r;
        }
        if (!sec) {
            for (const rec &r : n1) if (r.lang != pri_lang && (!sec || r.lang < sec->lang)) sec = &r;
        }
        if (sec) sec_fam = sec->str;
    }
    std::u16string sty = pick_primary(n2, nullptr);
    std::u16string full = pick_primary(n4, nullptr);
    *out_fam = !fam.empty() ? trunc_u16_utf8(fam, 31) : trunc_utf8_wchars(face->family_name ? face->family_name : "", 31);
    *out_sec_fam = !sec_fam.empty() ? trunc_u16_utf8(sec_fam, 31) : "";
    *out_style = !sty.empty() ? trunc_u16_utf8(sty, 31) : (face->style_name ? trunc_utf8_wchars(face->style_name, 31) : "Regular");
    *out_full = !full.empty() ? trunc_u16_utf8(full, 63) : "";
}
/* the faces of a file or memory font; 0 when it is no font. Not under the GDI lock: the font is read here */
static int add_faces(const char *unix_path, mem_font *mem, bool enumerable, bool priv, uintptr_t *resource)
{
    pthread_once(&ft_once, ft_init);
    std::vector<private_font> fonts;
    std::vector<face_record> records;
    FT_Library lib;
    std::string load_path = unix_path ? unix_path : "";
    if (!mem && unix_path) {
        int fd = tt_open_eintr(unix_path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
        if (fd >= 0) {
            struct stat st{};
            if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
                close(fd);
                return 0;
            }
            FILE *fp = fdopen(fd, "rb");
            if (!fp) {
                close(fd);
            } else {
                uint8_t hdr[64] = {};
                if (fread(hdr, 1, sizeof hdr, fp) == sizeof hdr && hdr[0] == 'M' && hdr[1] == 'Z' && hdr[4] == 'F' && hdr[5] == 'O' && hdr[6] == 'T' && hdr[7] == 0) {
                    if (hdr[2]) { enumerable = false; priv = true; }
                    tt::Malloc<char> target((char *)malloc(4096));
                    if (target) {
                        size_t got = fread(target.get(), 1, 4095, fp);
                        target[got] = 0;
                        char *tu = target[0] ? tt_win_to_unix(target.get()) : nullptr;
                        if (tu) { load_path = tu; free(tu); }
                    }
                }
                fclose(fp);
            }
        }
    }
    if (FT_Init_FreeType(&lib)) return 0;
    if (font_read_hook) font_read_hook();
    for (int i = 0; ; i++) {
        FT_Face f;
        face_record r;
        if (!mem) record_file(&r, load_path, i);
        if (mem ? FT_New_Memory_Face(lib, mem->buf, (FT_Long)mem->len, i, &f) : FT_New_Face(lib, load_path.c_str(), i, &f)) break;
        int count = (int)f->num_faces;
        if (f->family_name && FT_IS_SCALABLE(f)) {
            std::string fam, sec_fam, full, sty;
            extract_sfnt_names(f, &fam, &sec_fam, &full, &sty);
            private_font p = { fam, sec_fam, full, sty, mem ? "" : load_path, mem ? "" : unix_path, i, mem, enumerable, 0, 400, false, priv, false };
            face_style(f, &p.weight, &p.italic);
            fonts.push_back(p);
            if (!mem) { record_font(&r, f); records.push_back(r); }
            FT_ULong vlen = 0;
            TT_OS2 *os2 = (TT_OS2 *)FT_Get_Sfnt_Table(f, FT_SFNT_OS2);
            bool has_vert = (!FT_Load_Sfnt_Table(f, FT_MAKE_TAG('v', 'h', 'e', 'a'), 0, nullptr, &vlen) && vlen > 0) ||
                            (!FT_Load_Sfnt_Table(f, FT_MAKE_TAG('v', 'm', 't', 'x'), 0, nullptr, &vlen) && vlen > 0) ||
                            (os2 && os2->version >= 1 && (os2->ulCodePageRange1 & 0x003e0000u));
            if (has_vert && !fam.empty() && fam[0] != '@') {
                private_font vp = p;
                vp.family = trunc_utf8_wchars("@" + fam, 31);
                vp.sec_family = sec_fam.empty() ? "" : trunc_utf8_wchars("@" + sec_fam, 31);
                vp.full = full.empty() ? "" : trunc_utf8_wchars("@" + full, 63);
                vp.vertical = true;
                fonts.push_back(vp);
            }
        }
        FT_Done_Face(f);
        if (i + 1 >= count) break;
    }
    FT_Done_FreeType(lib);
    if (fonts.empty()) return 0;
    gdi_guard g;
    *resource = next_resource++;
    for (const face_record &r : records) face_records[r.id] = r;
    for (private_font &p : fonts) { p.resource = *resource; if (mem) mem->refs++; private_fonts.push_back(std::move(p)); }
    __atomic_add_fetch(&font_generation, 1u, __ATOMIC_RELEASE);
    return (int)fonts.size();
}
static int remove_resource(uintptr_t resource)
{
    size_t w = 0;
    for (size_t i = 0; i < private_fonts.size(); i++) {
        private_font &p = private_fonts[i];
        if (p.resource == resource) {
            if (p.mem && !--p.mem->refs) delete p.mem;
            continue;
        }
        if (w != i) private_fonts[w] = std::move(p);
        w++;
    }
    int n = (int)(private_fonts.size() - w);
    if (n) { private_fonts.resize(w); __atomic_add_fetch(&font_generation, 1u, __ATOMIC_RELEASE); }
    return n;
}
extern "C" unsigned tt_gdi_font_generation(void) { return __atomic_load_n(&font_generation, __ATOMIC_ACQUIRE); }
/* a font file name: Win11 bare filename order is Fonts -> cwd -> system32 */
static char *font_unix_path(LPCWSTR name, size_t len)
{
    if (len > (size_t)INT32_MAX) return nullptr;
    tt::U8 n(name, (int)len);
    if (!n.c_str()) return nullptr;
    struct stat st;
    if (!strchr(n.c_str(), '\\') && !strchr(n.c_str(), '/') && !strchr(n.c_str(), ':')) {
        std::string in_fonts = std::string("C:\\windows\\Fonts\\") + n.c_str();
        char *u = tt_win_to_unix(in_fonts.c_str());
        if (u && !stat(u, &st) && S_ISREG(st.st_mode)) return u;
        free(u);
        u = tt_win_to_unix(n.c_str());
        if (u && !stat(u, &st) && S_ISREG(st.st_mode)) return u;
        free(u);
#if defined(__x86_64__)
        std::string in_sys32 = std::string("C:\\windows\\system32\\") + n.c_str();
#else
        /* Win11 win32k does not WoW64-redirect bare font filenames to SysWOW64. */
        std::string in_sys32 = std::string("C:\\windows\\sysnative\\") + n.c_str();
#endif
        u = tt_win_to_unix(in_sys32.c_str());
        if (u && !stat(u, &st) && S_ISREG(st.st_mode)) return u;
        free(u);
        return nullptr;
    }
    char *u = tt_win_to_unix(n.c_str());
    if (u && !stat(u, &st) && S_ISREG(st.st_mode)) return u;
    free(u);
    return nullptr;
}
#define FR_PRIVATE_ 0x10
#define FR_NOT_ENUM_ 0x20
static int add_font_resource_ex_w_host(LPCWSTR name, size_t len, DWORD flags, void *res)
{
    if (len == 0 || (flags & ~(FR_PRIVATE_ | FR_NOT_ENUM_)) || res != nullptr) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    char *u = font_unix_path(name, len);
    if (!u) { tt_set_last_error(ERROR_FILE_NOT_FOUND); return 0; }
    uintptr_t id;
    int r = add_faces(u, nullptr, !(flags & FR_NOT_ENUM_), flags & FR_PRIVATE_, &id);
    free(u);
    if (!r) tt_set_last_error(ERROR_INVALID_DATA);
    return r;
}
static WINAPI int tt_AddFontResourceExW(LPCWSTR name, DWORD flags, void *res)
{
    if (!name) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    std::u16string wname;
    bool oom = false;
    if (!tt_peek_guest_wstr(name, wname, false, &oom)) {
        if (oom) tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return 0;
    }
    if (wname.size() > (size_t)INT32_MAX) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    return add_font_resource_ex_w_host((LPCWSTR)wname.c_str(), wname.size(), flags, res);
}
static WINAPI int tt_AddFontResourceW(LPCWSTR name) { return tt_AddFontResourceExW(name, 0, nullptr); }
static WINAPI int tt_AddFontResourceExA(LPCSTR name, DWORD flags, void *res)
{
    if (!name) return 0;
    std::string aname;
    bool oom = false;
    if (!tt_peek_guest_astr(name, aname, false, &oom)) {
        if (oom) tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return 0;
    }
    if (aname.size() > (size_t)INT32_MAX) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    tt::A16 w(aname.c_str(), (int)aname.size());
    if (!w.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    return add_font_resource_ex_w_host(w.c_str(), tt_wcslen(w.c_str()), flags, res);
}
static WINAPI int tt_AddFontResourceA(LPCSTR name) { return tt_AddFontResourceExA(name, 0, nullptr); }
/* the latest add of that file with the same FR_PRIVATE flag */
static BOOL remove_font_resource_ex_w_host(LPCWSTR name, size_t len, DWORD flags, void *res)
{
    if (len == 0 || (flags & ~(FR_PRIVATE_ | FR_NOT_ENUM_)) || res != nullptr) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    char *u = font_unix_path(name, len);
    if (!u) { tt_set_last_error(ERROR_FILE_NOT_FOUND); return FALSE; }
    gdi_guard g;
    uintptr_t found = 0;
    for (const private_font &p : private_fonts)
        if (!p.mem && p.resource && p.res_path == u && p.priv == !!(flags & FR_PRIVATE_)) found = std::max(found, p.resource);
    free(u);
    if (!found || !remove_resource(found)) { tt_set_last_error(ERROR_FILE_NOT_FOUND); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_RemoveFontResourceExW(LPCWSTR name, DWORD flags, void *res)
{
    if (!name) return FALSE;
    std::u16string wname;
    bool oom = false;
    if (!tt_peek_guest_wstr(name, wname, false, &oom)) {
        if (oom) tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    if (wname.size() > (size_t)INT32_MAX) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return remove_font_resource_ex_w_host((LPCWSTR)wname.c_str(), wname.size(), flags, res);
}
static WINAPI BOOL tt_RemoveFontResourceW(LPCWSTR name) { return tt_RemoveFontResourceExW(name, 0, nullptr); }
static WINAPI BOOL tt_RemoveFontResourceExA(LPCSTR name, DWORD flags, void *res)
{
    if (!name) return FALSE;
    std::string aname;
    bool oom = false;
    if (!tt_peek_guest_astr(name, aname, false, &oom)) {
        if (oom) tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    if (aname.size() > (size_t)INT32_MAX) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt::A16 w(aname.c_str(), (int)aname.size());
    if (!w.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    return remove_font_resource_ex_w_host(w.c_str(), tt_wcslen(w.c_str()), flags, res);
}
static WINAPI BOOL tt_RemoveFontResourceA(LPCSTR name) { return tt_RemoveFontResourceExA(name, 0, nullptr); }
/* private to the process and never enumerated */
static WINAPI BOOL tt_RemoveFontMemResourceEx(HANDLE h);
static WINAPI HANDLE tt_AddFontMemResourceEx(void *data, DWORD size, void *res, DWORD *count)
{
    if (!data || !size || !count) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    if (res) return nullptr;   /* Win11 26100 (S132-WO-37): non-NULL pReserved fails preserving LastError */
    if (!tt_mem_readable(data, size) || !tt_mem_writable(count, sizeof(DWORD))) {
        tt_set_last_error(ERROR_INVALID_DATA);
        return nullptr;
    }
    mem_font *mem = new (std::nothrow) mem_font();
    if (!mem) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    mem->buf = (uint8_t *)malloc(size);
    if (!mem->buf) { delete mem; tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    if (!tt_peek_copy(mem->buf, data, size)) { delete mem; tt_set_last_error(ERROR_INVALID_DATA); return nullptr; }
    mem->len = size;
    uintptr_t id = 0;
    int added = add_faces(nullptr, mem, false, true, &id);   /* (its faces own mem from there on) */
    if (!added) { delete mem; tt_set_last_error(ERROR_INVALID_DATA); return nullptr; }
    DWORD added_dw = (DWORD)added;
    if (!tt_poke_copy(count, &added_dw, sizeof added_dw)) {
        tt_RemoveFontMemResourceEx((HANDLE)id);
        tt_set_last_error(ERROR_INVALID_DATA);
        return nullptr;
    }
    return (HANDLE)id;
}
static WINAPI BOOL tt_RemoveFontMemResourceEx(HANDLE h)
{
    if (!h) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    gdi_guard g;
    bool mem = false;
    for (const private_font &p : private_fonts) if (p.resource == (uintptr_t)h && p.mem) mem = true;
    if (!mem || !remove_resource((uintptr_t)h)) return FALSE;
    return TRUE;
}

/* test hook (TITANIA_TEST_HOOKS=1): called before a font file is opened for an enumeration or AddFontResourceEx; NULL turns it off */
static WINAPI BOOL tt_TitaniaFontReadTest(void (WINAPI *fn)(void))
{
    const char *e = getenv("TITANIA_TEST_HOOKS");
    if (!e || e[0] != '1') return FALSE;
    font_read_hook = fn;
    return TRUE;
}

/* ------------------------------------------------------------------ user32: DrawText and tabbed text */

#define DT_CENTER 0x1
#define DT_RIGHT 0x2
#define DT_VCENTER 0x4
#define DT_BOTTOM 0x8
#define DT_WORDBREAK 0x10
#define DT_SINGLELINE 0x20
#define DT_EXPANDTABS 0x40
#define DT_TABSTOP 0x80
#define DT_NOCLIP 0x100
#define DT_CALCRECT 0x400
#define DT_NOPREFIX 0x800
#define DT_PATH_ELLIPSIS 0x4000
#define DT_END_ELLIPSIS 0x8000
#define DT_MODIFYSTRING 0x10000
#define DT_WORD_ELLIPSIS 0x40000
#define DT_NOFULLWIDTHCHARBREAK 0x80000
#define DT_HIDEPREFIX 0x100000
#define DT_PREFIXONLY 0x200000
namespace {
int text_width(HDC h, const std::u16string &s) { SIZE sz = {}; extent_host(h, (const WCHAR *)s.c_str(), (int)s.size(), false, -1, nullptr, nullptr, &sz); return sz.cx; }
/* strip '&' prefixes; *underline gets the position of the underlined character */
std::u16string strip_prefix(const std::u16string &s, int *underline)
{
    std::u16string o; *underline = -1;
    for (size_t i = 0; i < s.size(); i++) {
        if (s[i] == u'&' && i + 1 < s.size()) { if (s[i + 1] == u'&') { o += u'&'; i++; continue; } *underline = (int)o.size(); continue; }
        o += s[i];
    }
    return o;
}
std::u16string expand_tabs(const std::u16string &s, int tabchars)
{
    std::u16string o;
    for (char16_t c : s) { if (c == u'\t') { size_t n = tabchars - o.size() % tabchars; o.append(n, u' '); } else o += c; }
    return o;
}
/* the first n characters of s as drawn (prefixes stripped, tabs expanded); src[i]: the index in s of shown char i */
std::u16string visible(std::u16string_view s, size_t n, bool prefixes, int tabchars, std::vector<size_t> &src)
{
    std::u16string o; src.clear();
    for (size_t i = 0; i < n; i++) {
        char16_t c = s[i];
        if (prefixes && c == u'&' && i + 1 < s.size()) { if (s[i + 1] != u'&') continue; i++; }
        size_t k = c == u'\t' && tabchars ? tabchars - o.size() % tabchars : 1;
        o.append(k, c == u'\t' && tabchars ? u' ' : c);
        src.insert(src.end(), k, i);
    }
    return o;
}
struct DRAWTEXTPARAMS_ { UINT cbSize; int iTabLength, iLeftMargin, iRightMargin; UINT uiLengthDrawn; };
}
static int draw_text_ex_w(HDC h, LPWSTR str, int n, RECT *rc, UINT fmt, DRAWTEXTPARAMS_ *params,
                          bool *modified = nullptr, bool host_str = false, bool host_params = false)
{
    /* Windows' order (Wine user32:text test_DrawTextCalcRect): with a bad DC nothing else is looked at (wild
     * string and rectangle pointers are fine, the last error stays), a count of 0 on a non-empty string answers
     * the line height, then a DRAWTEXTPARAMS of the wrong size fails */
    if (!str || n < -1) return 0;
    TEXTMETRICW_ tm;
    DWORD le = tt_get_last_error();
    int y_dir = 1;
    if (!get_text_metrics_w(h, &tm, &y_dir)) { tt_set_last_error(le); return 0; }
    int lh = tm.tmHeight + ((fmt & 0x0200 /* DT_EXTERNALLEADING */) ? tm.tmExternalLeading : 0);
    /* Win11: a string or a rectangle it cannot read is the program's access violation (sweep112) */
    RECT lrc{};
    if (!rc || !tt_mem_readable(rc, sizeof *rc) || !tt_peek_copy(&lrc, rc, sizeof lrc)) { tt_raise_av(false, rc); return 0; }
    if ((fmt & DT_CALCRECT) && !tt_mem_writable(rc, sizeof *rc)) { tt_raise_av(true, rc); return 0; }
    if (n == 0) {
        if (host_str) {
            if (str[0] != 0) return (fmt & DT_SINGLELINE) ? lh : 1;
        } else {
            uint16_t ch0 = 0;
            if (!tt_mem_readable(str, sizeof ch0) || !tt_peek_u16(str, &ch0) || ch0 != 0)
                return (fmt & DT_SINGLELINE) ? lh : 1;
        }
    }
    DRAWTEXTPARAMS_ lparams{};
    if (params && !host_params) {
        if (!tt_mem_readable(params, sizeof params->cbSize) || !tt_peek_copy(&lparams.cbSize, &params->cbSize, sizeof lparams.cbSize)) { tt_raise_av(false, params); return 0; }
        if (lparams.cbSize != sizeof *params) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
        if (!tt_mem_writable(params, sizeof *params)) { tt_raise_av(true, params); return 0; }
        if (!tt_peek_copy(&lparams, params, sizeof lparams)) { tt_raise_av(false, params); return 0; }
    } else if (params) {
        lparams = *params;
        if (lparams.cbSize != sizeof *params) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
    }
    size_t slen = 0;
    if (host_str) {
        slen = (n == -1) ? tt_wcslen(str) : (size_t)n;
    } else if (n == -1) {
        if (!tt_safe_cwcsnlen(str, (size_t)INT_MAX, &slen)) { tt_raise_av(false, str); return 0; }
    } else if (n > 0) {
        size_t sbytes = 0;
        if (!tt::checked_mul((size_t)n, sizeof(WCHAR), &sbytes) || !tt_mem_readable(str, sbytes)) { tt_raise_av(false, str); return 0; }
        slen = (size_t)n;
    }
    tt::guest_array<WCHAR> text_buf(slen);
    if (!text_buf.p) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    if (slen) {
        if (host_str) memcpy(text_buf.p, str, slen * sizeof(WCHAR));
        else if (!text_buf.read(str, slen)) { text_buf.heap.reset(); tt_raise_av(false, str); return 0; }
    }
    std::u16string_view text((const char16_t *)text_buf.p, slen);
    if (text.empty()) {
        if (fmt & DT_CALCRECT) {
            lrc.right = lrc.left;
            lrc.bottom = lrc.top + y_dir * (fmt & DT_SINGLELINE ? lh : 0);
            tt_poke_copy(rc, &lrc, sizeof lrc);
        }
        return (fmt & DT_SINGLELINE) ? lh : 1;
    }
    int tabchars = (fmt & DT_TABSTOP) && params ? lparams.iTabLength : 8;
    if (tabchars <= 0) tabchars = 8;
    const int lmargin = params ? lparams.iLeftMargin : 0, rmargin = params ? lparams.iRightMargin : 0;
    if (params) {
        UINT ld = (UINT)text.size();
        if (host_params) params->uiLengthDrawn = ld;
        else tt_poke_copy(&params->uiLengthDrawn, &ld, sizeof ld);
    }
    const int left = lrc.left + lmargin, right = lrc.right - rmargin, maxw = right - left;
    /* break into lines (track original end offset per line for uiLengthDrawn) */
    tt::guest_array<WCHAR> single_buf((fmt & DT_SINGLELINE) ? slen : 0);
    if (!single_buf.p) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    std::vector<std::u16string_view> lines;
    std::vector<size_t> line_end;
    if (fmt & DT_SINGLELINE) {
        size_t sl = 0;
        for (char16_t c : text) if (c != u'\r' && c != u'\n') single_buf.p[sl++] = (WCHAR)c;
        lines.emplace_back((const char16_t *)single_buf.p, sl);
        line_end.push_back(text.size());
    } else {
        std::vector<size_t> raw_start;
        size_t lstart = 0;
        for (size_t i = 0; i <= text.size(); i++) {
            if (i == text.size() || text[i] == u'\n' || text[i] == u'\r') {
                lines.push_back(text.substr(lstart, i - lstart)); raw_start.push_back(lstart);
                size_t next_i = i;
                if (i < text.size() && text[i] == u'\r' && i + 1 < text.size() && text[i + 1] == u'\n') { i++; next_i = i; }
                line_end.push_back(i < text.size() ? next_i + 1 : i);
                lstart = i + 1;
            }
        }
        if (fmt & DT_WORDBREAK) {   /* wrap at spaces and at Chinese, Japanese and Korean characters (only split inside a word when DT_EDITCONTROL is set) */
            const bool cjk = !(fmt & DT_NOFULLWIDTHCHARBREAK);
            std::vector<std::u16string_view> wrapped;
            std::vector<size_t> wrapped_end;
            std::vector<size_t> src;
            auto is_break = [](char16_t c) { return c == u' ' || c == u'\t' || c == 0xF020; };
            for (size_t li = 0; li < lines.size(); li++) {
                std::u16string_view l = lines[li];
                std::u16string_view rest = l;
                size_t base = raw_start[li];
                while (!rest.empty()) {
                    std::u16string vis;
                    int fit = 0;
                    for (size_t win = 256;; win *= 2) {   /* a window of the rest, grown while all of it fits */
                        size_t m = std::min(win, rest.size());
                        if (m < rest.size() && rest[m - 1] == u'&') m++;   /* never split a prefix from its character */
                        vis = visible(rest, m, !(fmt & DT_NOPREFIX), (fmt & DT_EXPANDTABS) ? tabchars : 0, src);
                        SIZE sz;
                        if (!extent_host(h, (const WCHAR *)vis.c_str(), (int)vis.size(), false, maxw < 0 ? 0 : maxw, &fit, nullptr, &sz)) fit = (int)vis.size();
                        if ((size_t)fit < vis.size() || m == rest.size()) break;
                    }
                    if ((size_t)fit >= vis.size()) {
                        wrapped.push_back(rest);
                        wrapped_end.push_back(line_end[li]);
                        break;
                    }
                    size_t lim = src[(size_t)fit];   /* rest[0, lim) fits; rest[lim] does not */
                    size_t sp = lim + 1;
                    while (sp > 0 && !is_break(rest[sp - 1])) sp--;
                    size_t mid = 0;   /* the last place behind that where the line can end without a space */
                    for (size_t k = (size_t)fit; cjk && !mid && k && src[k - 1] + 1 > sp; k--)
                        if (tt_cjk_break(vis[k - 1], vis[k])) mid = src[k - 1] + 1;
                    if (mid) {
                        wrapped.push_back(rest.substr(0, mid));
                        wrapped_end.push_back(base + mid);
                        base += mid;
                        rest.remove_prefix(mid);
                    } else if (!sp) {
                        if (!(fmt & 0x2000 /* DT_EDITCONTROL */)) {
                            /* Without DT_EDITCONTROL, keep the overlong word intact until the next break char */
                            size_t nxt = lim;
                            auto ends = [&](size_t i) { return cjk && i && ((fmt & DT_NOPREFIX) || rest[i - 1] != u'&') && tt_cjk_break(rest[i - 1], rest[i]); };
                            while (nxt < rest.size() && !is_break(rest[nxt]) && !ends(nxt)) nxt++;
                            wrapped.push_back(rest.substr(0, nxt));
                            size_t adv = nxt < rest.size() && is_break(rest[nxt]) ? nxt + 1 : nxt;
                            wrapped_end.push_back(adv < rest.size() ? base + adv : line_end[li]);
                            base += adv;
                            rest.remove_prefix(adv);
                        } else {
                            size_t cut = src[fit ? (size_t)fit - 1 : 0] + 1;
                            wrapped.push_back(rest.substr(0, cut));
                            wrapped_end.push_back(base + cut);
                            base += cut;
                            rest.remove_prefix(cut);
                        }
                    } else {
                        wrapped.push_back(rest.substr(0, sp - 1));
                        wrapped_end.push_back(base + sp);
                        base += sp;
                        rest.remove_prefix(sp);
                    }
                }
                if (l.empty()) { wrapped.push_back(l); wrapped_end.push_back(line_end[li]); }
            }
            lines.swap(wrapped);
            line_end.swap(wrapped_end);
        }
    }
    int total_h = (int)lines.size() * lh, widest = 0;
    std::vector<std::u16string> shown(lines.size()); std::vector<int> ul(lines.size(), -1);
    for (size_t i = 0; i < lines.size(); i++) {
        std::u16string s = (fmt & DT_NOPREFIX) ? std::u16string(lines[i]) : strip_prefix(std::u16string(lines[i]), &ul[i]);
        if (fmt & DT_EXPANDTABS) s = expand_tabs(s, tabchars);
        if ((fmt & (DT_END_ELLIPSIS | DT_WORD_ELLIPSIS | DT_PATH_ELLIPSIS)) && text_width(h, s) > maxw) {
            std::u16string e = u"...";
            int ew = text_width(h, e), fit = 0;   /* one measurement: what fits beside the ellipsis */
            SIZE sz;
            if (maxw - ew >= 0 && extent_host(h, (const WCHAR *)s.c_str(), (int)s.size(), false, maxw - ew, &fit, nullptr, &sz))
                s.resize((size_t)fit);
            else s.clear();
            s += e;
            if ((fmt & DT_MODIFYSTRING) && (fmt & (DT_END_ELLIPSIS | DT_PATH_ELLIPSIS)) && n == -1 && lines.size() == 1) {
                size_t k = std::min(s.size(), text.size() + 3);
                if (host_str) {
                    for (size_t j = 0; j < k; j++) str[j] = s[j];
                    str[k] = 0;
                    if (modified) *modified = true;
                } else if (tt_mem_writable(str, (k + 1) * sizeof(WCHAR))) {
                    tt::guest_array<WCHAR> tmp(k + 1);
                    if (tmp.p) {
                        for (size_t j = 0; j < k; j++) tmp.p[j] = s[j];
                        tmp.p[k] = 0;
                        if (tt_poke_copy(str, tmp.p, (k + 1) * sizeof(WCHAR)) && modified) *modified = true;
                    }
                }
            }
        }
        shown[i] = s;
        widest = std::max(widest, text_width(h, s));
    }
    if (fmt & DT_CALCRECT) {
        lrc.right = lrc.left + lmargin + widest + rmargin;
        int ret_h = total_h;
        if (fmt & DT_SINGLELINE) {
            if (fmt & DT_BOTTOM) ret_h = (lrc.bottom - lrc.top) * y_dir;
            else if (fmt & DT_VCENTER) ret_h = ((lrc.bottom - lrc.top) * y_dir - lh) / 2 + lh;
            if (ret_h == 0) ret_h = 1;
        }
        lrc.bottom = lrc.top + y_dir * total_h;
        tt_poke_copy(rc, &lrc, sizeof lrc);
        return ret_h;
    }
    int y = lrc.top;
    if (fmt & DT_SINGLELINE) {
        if (fmt & DT_VCENTER) y = lrc.top + y_dir * (((lrc.bottom - lrc.top) * y_dir - lh) / 2);
        else if (fmt & DT_BOTTOM) y = lrc.bottom - y_dir * lh;
    }
    UINT opts = (fmt & DT_NOCLIP) ? 0 : 4 /* ETO_CLIPPED */;
    size_t drawn_chars = 0;
    for (size_t i = 0; i < shown.size(); i++, y += y_dir * lh) {
        if (!(fmt & DT_NOCLIP) && (fmt & 0x2000 /* DT_EDITCONTROL */) && i > 0) {
            if ((y_dir > 0 && y + lh > lrc.bottom) || (y_dir < 0 && y - lh < lrc.bottom)) break;
        }
        drawn_chars = line_end[i];
        int w = text_width(h, shown[i]);
        int x = (fmt & DT_CENTER) ? left + (maxw - w) / 2 : (fmt & DT_RIGHT) ? right - w : left;
        if (!(fmt & DT_PREFIXONLY)) text_done(text_out_host(h, x, y, opts, &lrc, (const WCHAR *)shown[i].c_str(), (int)shown[i].size(), nullptr), (UINT)shown[i].size());
        if (ul[i] >= 0 && !(fmt & DT_HIDEPREFIX) && ul[i] < (int)shown[i].size()) {   /* underline the prefixed character */
            int x0 = x + text_width(h, shown[i].substr(0, (size_t)ul[i])), x1 = x + text_width(h, shown[i].substr(0, (size_t)ul[i] + 1));
            gdi_guard g; gdi_dc *dc = gdi_get_dc(h);
            if (dc) {
                HGDIOBJ br = TT_BUILTIN_FN("gdi32", CreateSolidBrush, HGDIOBJ, COLORREF)(dc->s.text);
                RECT u = { x0, y + tm.tmAscent + 1, x1, y + tm.tmAscent + 2 };
                TT_BUILTIN_FN("user32", FillRect, int, HDC, const RECT *, HGDIOBJ)(h, &u, br);
                TT_BUILTIN_FN("gdi32", DeleteObject, BOOL, HGDIOBJ)(br);
            }
        }
    }
    if (params && (fmt & 0x2000 /* DT_EDITCONTROL */) && !(fmt & DT_NOCLIP)) {
        UINT ld = (UINT)drawn_chars;
        if (host_params) params->uiLengthDrawn = ld;
        else tt_poke_copy(&params->uiLengthDrawn, &ld, sizeof ld);
    }
    return total_h;
}
static WINAPI __attribute__((noinline)) int draw_text_ex_w_ms(HDC h, LPWSTR str, int n, RECT *rc, UINT fmt, DRAWTEXTPARAMS_ *params)
{
    return draw_text_ex_w(h, str, n, rc, fmt, params);
}
static WINAPI TT_NOSP int tt_DrawTextExW(HDC h, LPWSTR str, int n, RECT *rc, UINT fmt, DRAWTEXTPARAMS_ *params)
{
    if (__builtin_expect(!str || n < -1, 0)) return 0;
    return draw_text_ex_w_ms(h, str, n, rc, fmt, params);
}
/* DrawText's format has the tab length in bits 8-15 with DT_TABSTOP (which then name no options); DrawTextEx's has not */
struct tab_format {
    DRAWTEXTPARAMS_ p;
    UINT fmt;
    tab_format(UINT f) : p{ sizeof p, (int)((f >> 8) & 0xFF), 0, 0, 0 }, fmt(f & (f & DT_TABSTOP ? ~0xFF00u : ~0u)) {}
    DRAWTEXTPARAMS_ *params() { return fmt & DT_TABSTOP ? &p : nullptr; }
};
static WINAPI __attribute__((noinline)) int draw_text_w_ms(HDC h, LPCWSTR s, int n, RECT *rc, UINT fmt)
{
    tab_format t(fmt);
    return draw_text_ex_w(h, (LPWSTR)s, n, rc, t.fmt, t.params(), nullptr, false, true);
}
static WINAPI TT_NOSP int tt_DrawTextW(HDC h, LPCWSTR s, int n, RECT *rc, UINT fmt)
{
    if (__builtin_expect(!s || n < -1, 0)) return 0;
    return draw_text_w_ms(h, s, n, rc, fmt);
}
/* Windows' order (Wine's DrawTextExA): the DC before the string, a count of 0 draws nothing, a NULL string is an
 * empty one; the text goes by its length (bug: it ended at an embedded NUL) */
static int draw_text_ex_a(HDC h, LPSTR s, int n, RECT *rc, UINT fmt, DRAWTEXTPARAMS_ *params, bool host_params = false)
{
    TEXTMETRICW_ tm;
    if (!get_text_metrics_w(h, &tm)) { tt_set_last_error(ERROR_INVALID_HANDLE); return 0; }
    if (!n || n < -1 || (!s && n > 0)) return 0;
    bool nul_term = (n == -1);
    if (n == -1) {
        size_t sl = 0;
        if (s && !tt_safe_cstrnlen(s, (size_t)INT_MAX, &sl)) { tt_raise_av(false, s); return 0; }
        n = (int)sl;
    } else if (!tt_mem_readable(s, (size_t)n)) {
        tt_raise_av(false, s);
        return 0;
    }
    tt::guest_array<char> a((size_t)n);
    if (!a.p) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    if (n && !a.read(s, (size_t)n)) { a.heap.reset(); tt_raise_av(false, s); return 0; }
    int wn = n ? tt_acp_to_utf16(a.p, n, nullptr, 0) : 0;
    if (wn < 0) wn = 0;
    tt::guest_array<WCHAR> w((size_t)wn + 5);   /* DT_MODIFYSTRING adds up to four characters */
    if (!w.p) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    int got = wn ? tt_acp_to_utf16(a.p, n, w.p, wn) : 0;
    a.heap.reset();
    if (got < 0) got = 0;
    if (got > wn) got = wn;
    memset(w.p + got, 0, ((size_t)(wn - got) + 5) * sizeof(WCHAR));
    wn = got;
    bool modify = nul_term && wn && (fmt & DT_MODIFYSTRING) && (fmt & (DT_END_ELLIPSIS | DT_PATH_ELLIPSIS));
    bool modified = false;
    WCHAR *w_heap = w.heap.release();
    tt::UnwindUndo w_undo(w_heap, [](void *q) { delete[] static_cast<WCHAR *>(q); });
    int r = draw_text_ex_w(h, w.p, modify || !wn ? -1 : wn, rc, fmt, params, &modified, true, host_params);
    w_undo.end();
    w.heap.reset(w_heap);
    if (modify && r && modified && s) {
        int cap = n + 4;
        tt::guest_array<char> ma((size_t)cap);
        if (ma.p) {
            int al = tt_utf16_to_acp(w.p, -1, ma.p, cap);
            if (al > 0 && tt_mem_writable(s, (size_t)al)) tt_poke_copy(s, ma.p, (size_t)al);
        }
    }
    return s || !r ? r : 1;   /* a NULL string with a count of -1: 1 (sweep112, ptr.DrawTextA) */
}
static WINAPI int tt_DrawTextExA(HDC h, LPSTR s, int n, RECT *rc, UINT fmt, DRAWTEXTPARAMS_ *params) { return draw_text_ex_a(h, s, n, rc, fmt, params); }
static WINAPI int tt_DrawTextA(HDC h, LPCSTR s, int n, RECT *rc, UINT fmt) { tab_format t(fmt); return draw_text_ex_a(h, (LPSTR)s, n, rc, t.fmt, t.params(), true); }
/* tab stops: positive stops left-align the next segment; negative stops right-align the next segment to |stop| */
static WINAPI int tab_extent(HDC h, int x, int y, const WCHAR *s, int n, int ntabs, const INT *tabs, int origin, bool draw)
{
    if (n <= 0) return 0;
    size_t sbytes = 0, tbytes = 0;
    if (!tt::checked_mul((size_t)n, sizeof(WCHAR), &sbytes) || !tt_mem_readable(s, sbytes)) { tt_raise_av(false, s); return 0; }
    if (ntabs > 0 && tabs && (!tt::checked_mul((size_t)ntabs, sizeof(INT), &tbytes) || !tt_mem_readable(tabs, tbytes))) { tt_raise_av(false, tabs); return 0; }
    TEXTMETRICW_ tm;
    if (!get_text_metrics_w(h, &tm)) return 0;
    tt::guest_array<WCHAR> sbuf((size_t)n);
    tt::guest_array<INT> tbuf((ntabs > 0 && tabs) ? (size_t)ntabs : 0);
    if (!sbuf.p || !tbuf.p) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    if (!sbuf.read(s, (size_t)n)) { sbuf.heap.reset(); tbuf.heap.reset(); tt_raise_av(false, s); return 0; }
    if (ntabs > 0 && tabs && !tbuf.read(tabs, (size_t)ntabs)) { sbuf.heap.reset(); tbuf.heap.reset(); tt_raise_av(false, tabs); return 0; }
    const WCHAR *sp = sbuf.p;
    const INT *tp = (ntabs > 0 && tabs) ? tbuf.p : nullptr;
    int def_raw = (ntabs == 1 && tp && tp[0] != 0) ? tp[0] : 8 * std::max<LONG>(1, tm.tmAveCharWidth);
    bool def_right = def_raw < 0;
    int64_t defw64 = def_raw < 0 ? -(int64_t)def_raw : (int64_t)def_raw;
    int defw = (def_raw == INT_MIN || defw64 <= 0 || defw64 > INT_MAX) ? 8 * std::max<LONG>(1, tm.tmAveCharWidth) : (int)defw64;
    auto seg_width = [&](int off, int len) -> int {
        if (len <= 0) return 0;
        SIZE sz = {};
        extent_host(h, sp + off, len, false, -1, nullptr, nullptr, &sz);
        return sz.cx;
    };
    auto next_stop = [](int64_t p, int64_t orig, int64_t step) -> int {
        int64_t d = p - orig;
        int64_t q = d >= 0 ? (d / step) : -((-d + step - 1) / step);
        return (int)std::clamp<int64_t>(orig + (q + 1) * step, INT_MIN, INT_MAX);
    };
    int pos = x, start = 0;
    bool right_next = false;
    int right_target = 0;
    for (int i = 0; i <= n; i++) {
        if (i < n && sp[i] != '\t') continue;
        int slen = i - start;
        int sw = seg_width(start, slen);
        if (right_next) {
            if (draw && slen > 0) text_done(text_out_host(h, right_target - sw, y, 0, nullptr, sp + start, slen, nullptr), (UINT)slen);
            pos = right_target;
            right_next = false;
        } else {
            if (draw && slen > 0) text_done(text_out_host(h, pos, y, 0, nullptr, sp + start, slen, nullptr), (UINT)slen);
            pos += sw;
        }
        if (i < n) {
            /* peek width of next segment for negative (right-aligned) tab stops */
            int j = i + 1;
            while (j < n && sp[j] != '\t') j++;
            int nw = j > i + 1 ? seg_width(i + 1, j - i - 1) : 0;
            bool found = false;
            if (ntabs > 1 && tp) {
                for (int k = 0; k < ntabs; k++) {
                    int tk = tp[k];
                    int64_t mag = tk < 0 ? -(int64_t)tk : (int64_t)tk;
                    int64_t need = tk < 0 ? (int64_t)pos + nw : (int64_t)pos;
                    if ((int64_t)origin + mag > need) {
                        int target = (int)std::min<int64_t>((int64_t)INT_MAX, (int64_t)origin + mag);
                        if (tk < 0) { right_next = true; right_target = target; }
                        else pos = target;
                        found = true;
                        break;
                    }
                }
            }
            if (!found) {
                if (def_right) {
                    right_next = true;
                    right_target = next_stop((int64_t)pos + nw, origin, defw);
                } else {
                    pos = next_stop(pos, origin, defw);
                }
            }
        }
        start = i + 1;
    }
    return pos - x;
}
static LONG tabbed_text_out_w(HDC h, int x, int y, LPCWSTR s, int n, int ntabs, const INT *tabs, int origin)
{
    if (!s || n <= 0) return 0;
    TEXTMETRICW_ tm;
    if (!get_text_metrics_w(h, &tm)) return 0;
    int w = tab_extent(h, x, y, s, n, ntabs, tabs, origin, true);
    return (LONG)((DWORD)w | ((DWORD)tm.tmHeight << 16));
}
static DWORD get_tabbed_text_extent_w(HDC h, LPCWSTR s, int n, int ntabs, const INT *tabs)
{
    if (n < 0 || (!s && n > 0)) return 0;
    TEXTMETRICW_ tm;
    if (!get_text_metrics_w(h, &tm)) return 0;
    int w = tab_extent(h, 0, 0, s, n, ntabs, tabs, 0, false);
    tt_set_last_error(0);   /* Win11 (sweep112) */
    return (DWORD)w | ((DWORD)tm.tmHeight << 16);
}
static WINAPI TT_NOSP LONG tt_TabbedTextOutW(HDC h, int x, int y, LPCWSTR s, int n, int ntabs, const INT *tabs, int origin) { return tabbed_text_out_w(h, x, y, s, n, ntabs, tabs, origin); }
static WINAPI TT_NOSP DWORD tt_GetTabbedTextExtentW(HDC h, LPCWSTR s, int n, int ntabs, const INT *tabs) { return get_tabbed_text_extent_w(h, s, n, ntabs, tabs); }

TT_EXPORTS("gdi32", gdi_text,
    TT_X(CreateFontIndirectW), TT_X(CreateFontIndirectA), TT_X(CreateFontIndirectExA), TT_X(CreateFontIndirectExW), TT_X(CreateFontW), TT_X(CreateFontA),
    TT_X(GetTextMetricsW), TT_X(GetTextMetricsA), TT_X(GetTextFaceW), TT_X(GetTextFaceA), TT_X(GetTextExtentPoint32W),
    TT_X(GetTextExtentPoint32A), { "GetTextExtentPointW", (void *)tt_GetTextExtentPoint32W }, { "GetTextExtentPointA", (void *)tt_GetTextExtentPoint32A },
    TT_X(GetTextExtentExPointW), TT_X(GetTextExtentExPointA), TT_X(GetTextExtentPointI), TT_X(GetTextExtentExPointI),
    TT_X(GetCharWidth32W), { "GetCharWidthW", (void *)tt_GetCharWidth32W }, { "GetCharWidth32A", (void *)tt_GetCharWidth32A }, { "GetCharWidthA", (void *)tt_GetCharWidth32A },
    TT_X(GetCharWidthI), TT_X(GetCharWidthFloatW), TT_X(GetCharABCWidthsW), TT_X(GetCharABCWidthsA), TT_X(GetCharABCWidthsI),
    TT_X(GetCharABCWidthsFloatW), TT_X(GetGlyphIndicesW), TT_X(GetGlyphIndicesA), TT_X(GetFontData), TT_X(GetFontLanguageInfo),
    TT_X(GetTextCharsetInfo), TT_X(GetTextCharset), TT_X(GetKerningPairsW), TT_X(GetKerningPairsA), { "GetKerningPairs", (void *)tt_GetKerningPairsA }, TT_X(GetFontUnicodeRanges),
    TT_X(GetRasterizerCaps), TT_X(GetOutlineTextMetricsW), TT_X(GetGlyphOutlineW), TT_X(GetGlyphOutlineA),
    TT_X(ExtTextOutW), TT_X(ExtTextOutA), TT_X(TextOutW), TT_X(TextOutA), TT_X(PolyTextOutW), TT_X(GetCharacterPlacementW),
    TT_X(EnumFontFamiliesExW), TT_X(EnumFontFamiliesExA), TT_X(EnumFontFamiliesW), TT_X(EnumFontFamiliesA), TT_X(EnumFontsW), TT_X(EnumFontsA),
    TT_X(AddFontResourceExW), TT_X(AddFontResourceW), TT_X(AddFontResourceA), TT_X(AddFontResourceExA), TT_X(RemoveFontResourceExW),
    TT_X(RemoveFontResourceW), TT_X(RemoveFontResourceA), TT_X(RemoveFontResourceExA), TT_X(AddFontMemResourceEx), TT_X(RemoveFontMemResourceEx),
    TT_X(GdiRealizationInfo), TT_X(GetFontRealizationInfo), TT_X(GetFontFileInfo), TT_X(GetFontFileData), TT_X(TitaniaFontReadTest))
TT_EXPORTS("user32", user32_text,
    TT_X(DrawTextExW), TT_X(DrawTextW), TT_X(DrawTextA), TT_X(DrawTextExA), TT_X(TabbedTextOutW), TT_X(GetTabbedTextExtentW))

/* ------------------------------------------------------------------ ANSI entry points without a W twin in the table above
 * (ANSI strings through kernel32's code page functions) */
namespace {
typedef int (WINAPI *mb2wc_t)(UINT, DWORD, const char *, int, WCHAR *, int);
typedef int (WINAPI *wc2mb_t)(UINT, DWORD, const WCHAR *, int, char *, int, const char *, BOOL *);
std::u16string acp_to_w(const char *s, int n)
{
    static void *fn_slot;
    auto fn = (mb2wc_t)tt_cached_builtin(&fn_slot, "kernel32", "MultiByteToWideChar");
    if (!s || !n || !fn) return {};
    int len = fn(0 /* CP_ACP */, 0, s, n, nullptr, 0);
    std::u16string w((size_t)std::max(len, 0), u'\0');
    if (len > 0) fn(0, 0, s, n, (WCHAR *)w.data(), len);
    return w;
}
std::string w_to_acp(const char16_t *w, int n)
{
    static void *fn_slot;
    auto fn = (wc2mb_t)tt_cached_builtin(&fn_slot, "kernel32", "WideCharToMultiByte");
    if (!w || !n || !fn) return {};
    int len = fn(0 /* CP_ACP */, 0, (const WCHAR *)w, n, nullptr, 0, nullptr, nullptr);
    std::string a((size_t)std::max(len, 0), '\0');
    if (len > 0) fn(0, 0, (const WCHAR *)w, n, a.data(), len, nullptr, nullptr);
    return a;
}
typedef struct { LONG l[11]; BYTE tmFirstChar, tmLastChar, tmDefaultChar, tmBreakChar, tmItalic, tmUnderlined, tmStruckOut, tmPitchAndFamily, tmCharSet; } TEXTMETRICA_;
static_assert(sizeof(TEXTMETRICA_) == 56, "TEXTMETRICA layout");
typedef struct {
    UINT otmSize; TEXTMETRICA_ otmTextMetrics; BYTE otmFiller; PANOSE_ otmPanoseNumber; UINT otmfsSelection, otmfsType;
    int otmsCharSlopeRise, otmsCharSlopeRun, otmItalicAngle; UINT otmEMSquare; int otmAscent, otmDescent; UINT otmLineGap, otmsCapEmHeight, otmsXHeight;
    RECT otmrcFontBox; int otmMacAscent, otmMacDescent; UINT otmMacLineGap, otmusMinimumPPEM;
    POINT otmptSubscriptSize, otmptSubscriptOffset, otmptSuperscriptSize, otmptSuperscriptOffset; UINT otmsStrikeoutSize; int otmsStrikeoutPosition;
    int otmsUnderscoreSize, otmsUnderscorePosition; char *otmpFamilyName, *otmpFaceName, *otmpStyleName, *otmpFullName;
} OTMA_;
typedef struct { DWORD lStructSize; LPSTR lpOutString; UINT *lpOrder; int *lpDx; int *lpCaretPos; LPSTR lpClass; LPWSTR lpGlyphs; UINT nGlyphs; int nMaxFit; } GCP_RESULTSA_;
typedef struct { UINT ciCharset, ciACP; DWORD fsUsb[4], fsCsb[2]; } CHARSETINFO_;
/* the font signature bits and their charsets/code pages (bit index = position in fsCsb[0]) */
const struct { BYTE charset; WORD acp; } tci_bits[32] = {
    { 0, 1252 }, { 238, 1250 }, { 204, 1251 }, { 161, 1253 }, { 162, 1254 }, { 177, 1255 }, { 178, 1256 }, { 186, 1257 },
    { 163, 1258 }, { 1, 0 }, { 1, 0 }, { 1, 0 }, { 1, 0 }, { 1, 0 }, { 1, 0 }, { 1, 0 },
    { 222, 874 }, { 128, 932 }, { 134, 936 }, { 129, 949 }, { 136, 950 }, { 130, 1361 }, { 1, 0 }, { 1, 0 },
    { 1, 0 }, { 1, 0 }, { 1, 0 }, { 1, 0 }, { 1, 0 }, { 1, 0 }, { 1, 0 }, { 2, 42 /* CP_SYMBOL */ },
};
}
/* OUTLINETEXTMETRICA: the W structure with TEXTMETRICA and the names in the ANSI code page */
static WINAPI UINT tt_GetOutlineTextMetricsA(HDC h, UINT n, void *out)
{
    UINT wn = get_outline_text_metrics_w_sysv(h, 0, nullptr, true);
    if (!wn) return 0;
    std::vector<uint8_t> wb(wn);
    if (!get_outline_text_metrics_w_sysv(h, wn, (OTM_ *)wb.data(), true)) return 0;
    const OTM_ *w = (const OTM_ *)wb.data();
    auto str = [&](char *off) { size_t o = (size_t)(uintptr_t)off; const char16_t *p = o < wn ? (const char16_t *)(wb.data() + o) : u""; return w_to_acp(p, -1); };
    std::string names[4] = { str(w->otmpFamilyName), str(w->otmpFaceName), str(w->otmpStyleName), str(w->otmpFullName) };   /* with their terminators */
    UINT need = (UINT)sizeof(OTMA_);
    for (auto &s : names) need += (UINT)std::max<size_t>(s.size(), 1);
    if (!need || !out || !n) return need;
    if (!tt_mem_writable(out, std::min<size_t>(n, need))) { tt_set_last_error(ERROR_NOACCESS); return 0; }
    OTMA_ a = {};
    UINT ret = std::min<UINT>(n, need);
    a.otmSize = need;   /* Win11 26100 (S131-WO-58): otmSize always reports full required size */
    memcpy(&a.otmTextMetrics, &w->otmTextMetrics, 44);
    uint8_t tma[56] = {};
    if (tt_GetTextMetricsA(h, tma)) memcpy(&a.otmTextMetrics, tma, sizeof tma);
    memcpy(&a.otmFiller, &w->otmFiller, offsetof(OTM_, otmpFamilyName) - offsetof(OTM_, otmFiller));   /* the same layout from here */
    std::string tail;
    char **ptrs[4] = { &a.otmpFamilyName, &a.otmpFaceName, &a.otmpStyleName, &a.otmpFullName };
    for (int i = 0; i < 4; i++) {
        size_t at = sizeof(OTMA_) + tail.size();
        size_t bytes = names[i].empty() ? 1u : names[i].size();
        *ptrs[i] = (at + bytes <= n) ? (char *)(uintptr_t)at : nullptr;
        if (names[i].empty()) tail.push_back('\0'); else tail += names[i];
    }
    if (!tt_poke_copy(out, &a, std::min<size_t>(n, sizeof a)) ||
        (n > sizeof a && !tt_poke_copy((uint8_t *)out + sizeof a, tail.data(), std::min<size_t>(n - sizeof a, tail.size())))) {
        tt_set_last_error(ERROR_NOACCESS);
        return 0;
    }
    return ret;
}
static WINAPI DWORD tt_GetCharacterPlacementA(HDC h, LPCSTR s, int n, int max, GCP_RESULTSA_ *r, DWORD flags)
{
    if (!h || !n) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    if (n < 0 || !s) { gdi_has_dc(h, true); return 0; }
    if (!tt_mem_readable(s, (size_t)n)) { tt_set_last_error(ERROR_NOACCESS); return 0; }
    GCP_RESULTSA_ ra{};
    if (r) {
        if (!tt_mem_writable(r, sizeof *r) || !tt_peek_copy(&ra, r, sizeof ra)) { tt_set_last_error(ERROR_NOACCESS); return 0; }
        if (!ra.nGlyphs) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }   /* Win11 26100 sweep312: 0, GLE 87, nothing written */
        if (ra.lpOutString && !tt_mem_writable(ra.lpOutString, 1)) { tt_set_last_error(ERROR_NOACCESS); return 0; }
    }
    tt::guest_array<char, 256> a((size_t)n);
    if (!a.p) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    if (!a.read(s, (size_t)n)) { tt_set_last_error(ERROR_NOACCESS); return 0; }
    std::u16string w = acp_to_w(a.p, n);
    if (!r) return get_character_placement_w(h, (LPCWSTR)w.c_str(), (int)w.size(), max, nullptr, flags, true, true, false);
    GCP_RESULTSW_ rw; memcpy(&rw, &ra, sizeof rw);
    /* at most one glyph per character: a garbage nGlyphs zero-filled gigabytes (or, 0xFFFFFFFF,
     * wrapped to an empty buffer the W call wrote through) */
    rw.nGlyphs = std::min<UINT>(ra.nGlyphs, (UINT)w.size());
    tt::guest_array<WCHAR, 256> outw(ra.lpOutString ? (size_t)rw.nGlyphs + 1u : 0);
    if (ra.lpOutString) {
        if (!outw.p) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
        rw.lpOutString = outw.p;
    }
    DWORD ret = get_character_placement_w(h, (LPCWSTR)w.c_str(), (int)w.size(), max, &rw, flags, true, true, ra.lpOutString != nullptr);
    if (ret) {
        if (ra.lpOutString) {
            std::string aout = w_to_acp((const char16_t *)outw.p, (int)std::min<UINT>(rw.nGlyphs, (UINT)w.size()));
            size_t copy_n = std::min<size_t>(aout.size(), ra.nGlyphs);
            if (copy_n && !tt_poke_copy(ra.lpOutString, aout.data(), copy_n)) { tt_set_last_error(ERROR_NOACCESS); return 0; }
        }
        if (!tt_poke_copy(&r->nGlyphs, &rw.nGlyphs, sizeof rw.nGlyphs) ||
            !tt_poke_copy(&r->nMaxFit, &rw.nMaxFit, sizeof rw.nMaxFit)) { tt_set_last_error(ERROR_NOACCESS); return 0; }
    }
    return ret;
}
/* the float widths of ANSI codes: below 0x80 every ANSI code page is ASCII */
static WINAPI BOOL tt_GetCharWidthFloatA(HDC h, UINT first, UINT last, float *out)
{
    UINT cp = font_cp_of(h);
    if (!out || !a_range_ok(first, last, cp)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    const size_t n = (size_t)(last - first) + 1;
    WCHAR u16[256];
    int iw[256];
    float f[256];
    cp_range_to_u16(cp, first, n, u16);
    if (!get_char_widths_u16_host(h, u16, n, iw)) return FALSE;
    for (size_t i = 0; i < n; i++) f[i] = (float)iw[i] / 16.0f;
    return tt_mem_writable(out, n * sizeof *out) && tt_poke_copy(out, f, n * sizeof *out);
}
static WINAPI BOOL tt_GetCharABCWidthsFloatA(HDC h, UINT first, UINT last, ABCFLOAT_ *out)
{
    UINT cp = font_cp_of(h);
    if (!out || !a_range_ok(first, last, cp)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    const size_t n = (size_t)(last - first) + 1;
    WCHAR u16[256];
    ABC_ a[256];
    ABCFLOAT_ f[256];
    cp_range_to_u16(cp, first, n, u16);
    if (!get_char_abc_widths_u16_host(h, u16, n, a)) return FALSE;
    for (size_t i = 0; i < n; i++) f[i] = { (float)a[i].abcA, (float)a[i].abcB, (float)a[i].abcC };
    return tt_mem_writable(out, n * sizeof *out) && tt_poke_copy(out, f, n * sizeof *out);
}
typedef struct { int x, y; UINT n; LPCSTR lpstr; UINT uiFlags; RECT rcl; int *pdx; } POLYTEXTA_;
static WINAPI TT_NOSP BOOL tt_PolyTextOutA(HDC h, const POLYTEXTA_ *t, int n)
{
    if (n < 0 || (n && !t)) return FALSE;
    size_t bytes = 0;
    if (n && (!tt::checked_mul((size_t)n, sizeof *t, &bytes) || !tt_mem_readable(t, bytes))) return FALSE;
    for (int i = 0; i < n; i++) {
        POLYTEXTA_ item;
        if (!tt_peek_copy(&item, t + i, sizeof item)) return FALSE;
        if (!tt_ExtTextOutA(h, item.x, item.y, item.uiFlags, &item.rcl, item.lpstr, item.n, item.pdx)) return FALSE;
    }
    return TRUE;
}
/* TranslateCharsetInfo: a charset, code page or font signature to its CHARSETINFO */
static WINAPI TT_NOSP BOOL tt_TranslateCharsetInfo(DWORD *src, CHARSETINFO_ *cs, DWORD flags)
{
    int idx = -1;
    uintptr_t v = (uintptr_t)src;
    switch (flags) {
    case 3: {   /* TCI_SRCFONTSIG: the first set bit of fsCsb[0] */
        DWORD bits = 0;
        if (!src || !tt_peek_copy(&bits, src, sizeof bits)) return FALSE;
        for (int i = 0; i < 32; i++) if ((bits >> i) & 1) { idx = i; break; }
        break;
    }
    case 2: for (int i = 0; i < 32; i++) if (tci_bits[i].charset != 1 && tci_bits[i].acp == v) { idx = i; break; } break;   /* TCI_SRCCODEPAGE */
    case 1: for (int i = 0; i < 32; i++) if (tci_bits[i].charset != 1 && tci_bits[i].charset == v) { idx = i; break; } break;   /* TCI_SRCCHARSET */
    default: return FALSE;
    }
    if (idx < 0 || tci_bits[idx].charset == 1 /* reserved */ || !cs || !tt_mem_writable(cs, sizeof *cs)) return FALSE;
    CHARSETINFO_ out = {};
    out.ciCharset = tci_bits[idx].charset; out.ciACP = tci_bits[idx].acp; out.fsCsb[0] = 1u << idx;
    return tt_poke_copy(cs, &out, sizeof out);
}
/* the average width of the alphabet, as dialog base units use it */
static WINAPI LONG tt_GdiGetCharDimensions(HDC h, TEXTMETRICW_ *tm, LONG *height)
{
    TEXTMETRICW_ local_tm;
    if (tm && !get_text_metrics_w(h, &local_tm)) return 0;
    SIZE sz;
    if (!extent_host(h, (const WCHAR *)u"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ", 52, false, -1, nullptr, nullptr, &sz)) return 0;
    if (tm && !tt_mem_writable(tm, sizeof *tm)) { tt_raise_av(true, tm); return 0; }
    if (height && !tt_mem_writable(height, sizeof *height)) { tt_raise_av(true, height); return 0; }
    if (tm) *(tm_raw *)tm = *(const tm_raw *)&local_tm;
    if (height) *height = sz.cy;
    return (sz.cx / 26 + 1) / 2;
}
static const char *const tt_ea_jp_sans[] = { "Noto Sans CJK JP", "Noto Sans Mono CJK JP", "IPAexGothic", "IPAGothic", "VL Gothic", "TakaoPGothic", "Droid Sans Fallback", nullptr };
static const char *const tt_ea_jp_mono[] = { "Noto Sans Mono CJK JP", "Noto Sans CJK JP", "IPAGothic", "IPAexGothic", "VL Gothic", "TakaoGothic", "Droid Sans Fallback", nullptr };
static const char *const tt_ea_jp_serif[] = { "Noto Serif CJK JP", "IPAexMincho", "IPAMincho", "TakaoMincho", "Noto Sans CJK JP", nullptr };
static const char *const tt_ea_sc_sans[] = { "Noto Sans CJK SC", "WenQuanYi Micro Hei", "WenQuanYi Zen Hei", "Droid Sans Fallback", nullptr };
static const char *const tt_ea_sc_serif[] = { "Noto Serif CJK SC", "AR PL UMing CN", "Noto Sans CJK SC", "WenQuanYi Micro Hei", nullptr };
static const char *const tt_ea_tc_sans[] = { "Noto Sans CJK TC", "Noto Sans CJK HK", "WenQuanYi Micro Hei", "Droid Sans Fallback", nullptr };
static const char *const tt_ea_tc_serif[] = { "Noto Serif CJK TC", "AR PL UMing TW", "Noto Sans CJK TC", "Noto Sans CJK HK", nullptr };
static const char *const tt_ea_kr_sans[] = { "Noto Sans CJK KR", "NanumGothic", "UnDotum", "Baekmuk Gulim", "Droid Sans Fallback", nullptr };
static const char *const tt_ea_kr_serif[] = { "Noto Serif CJK KR", "NanumMyeongjo", "UnBatang", "Baekmuk Batang", "Noto Sans CJK KR", nullptr };

extern const tt_ea_font tt_ea_fonts[33] = {
    { "MS Gothic", u"\uFF2D\uFF33 \u30B4\u30B7\u30C3\u30AF", "ja", tt_ea_jp_mono },
    { "MS PGothic", u"\uFF2D\uFF33 \uFF30\u30B4\u30B7\u30C3\u30AF", "ja", tt_ea_jp_sans },
    { "MS UI Gothic", nullptr, "ja", tt_ea_jp_sans },
    { "MS Mincho", u"\uFF2D\uFF33 \u660E\u671D", "ja", tt_ea_jp_serif },
    { "MS PMincho", u"\uFF2D\uFF33 \uFF30\u660E\u671D", "ja", tt_ea_jp_serif },
    { "Meiryo", u"\u30E1\u30A4\u30EA\u30AA", "ja", tt_ea_jp_sans },
    { "Meiryo UI", nullptr, "ja", tt_ea_jp_sans },
    { "Yu Gothic", u"\u6E38\u30B4\u30B7\u30C3\u30AF", "ja", tt_ea_jp_sans },
    { "Yu Gothic Medium", u"\u6E38\u30B4\u30B7\u30C3\u30AF Medium", "ja", tt_ea_jp_sans },
    { "Yu Gothic UI", nullptr, "ja", tt_ea_jp_sans },
    { "Yu Mincho", u"\u6E38\u660E\u671D", "ja", tt_ea_jp_serif },
    { "Microsoft YaHei", u"\u5FAE\u8F6F\u96C5\u9ED1", "zh-cn", tt_ea_sc_sans },
    { "Microsoft YaHei UI", nullptr, "zh-cn", tt_ea_sc_sans },
    { "SimHei", u"\u9ED1\u4F53", "zh-cn", tt_ea_sc_sans },
    { "DengXian", u"\u7B49\u7EBF", "zh-cn", tt_ea_sc_sans },
    { "SimSun", u"\u5B8B\u4F53", "zh-cn", tt_ea_sc_serif },
    { "NSimSun", u"\u65B0\u5B8B\u4F53", "zh-cn", tt_ea_sc_serif },
    { "FangSong", u"\u4EFF\u5B8B", "zh-cn", tt_ea_sc_serif },
    { "KaiTi", u"\u6977\u4F53", "zh-cn", tt_ea_sc_serif },
    { "Microsoft JhengHei", u"\u5FAE\u8EDF\u6B63\u9ED1\u9AD4", "zh-tw", tt_ea_tc_sans },
    { "Microsoft JhengHei UI", nullptr, "zh-tw", tt_ea_tc_sans },
    { "PMingLiU", u"\u65B0\u7D30\u660E\u9AD4", "zh-tw", tt_ea_tc_serif },
    { "MingLiU", u"\u7D30\u660E\u9AD4", "zh-tw", tt_ea_tc_serif },
    { "DFKai-SB", u"\u6A19\u6977\u9AD4", "zh-tw", tt_ea_tc_serif },
    { "Malgun Gothic", u"\uB9D1\uC740 \uACE0\uB515", "ko", tt_ea_kr_sans },
    { "Gulim", u"\uAD74\uB9BC", "ko", tt_ea_kr_sans },
    { "GulimChe", u"\uAD74\uB9BC\uCCB4", "ko", tt_ea_kr_sans },
    { "Dotum", u"\uB3CB\uC6C0", "ko", tt_ea_kr_sans },
    { "DotumChe", u"\uB3CB\uC6C0\uCCB4", "ko", tt_ea_kr_sans },
    { "Batang", u"\uBC14\uD0D5", "ko", tt_ea_kr_serif },
    { "BatangChe", u"\uBC14\uD0D5\uCCB4", "ko", tt_ea_kr_serif },
    { "Gungsuh", u"\uAD81\uC11C", "ko", tt_ea_kr_serif },
    { "GungsuhChe", u"\uAD81\uC11C\uCCB4", "ko", tt_ea_kr_serif },
};

TT_EXPORTS("gdi32", gdi_text_ansi, TT_X(GdiGetCharDimensions),
    TT_X(GetOutlineTextMetricsA), TT_X(GetCharacterPlacementA), TT_X(GetCharWidthFloatA), TT_X(GetCharABCWidthsFloatA), TT_X(PolyTextOutA),
    TT_X(TranslateCharsetInfo))
