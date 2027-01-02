/*
 * t2embed.dll (11 exports), fontsub.dll (1 export), fntcache.dll (1 export).
 *
 *   - t2embed: TrueType/OpenType font embedding & loading backed by GDI GetFontData,
 *     AddFontMemResourceEx / RemoveFontMemResourceEx, and OS/2 fsType permission checks.
 *   - fontsub: CreateFontPackage (cdecl) font packaging & TTC face extraction.
 *   - fntcache: Windows Font Cache Service entry point (ServiceMain).
 */
#include "titania.h"
#include "util/code_ptr.h"
#include "util/endian.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/try_alloc.h"
#include "util/sysv_lock.h"
#include "util/unwind_undo.h"
#include "ui.h"
#include <atomic>
#include <memory>
#include <mutex>
#include <set>
#include <stdint.h>
#include <string>
#include <string.h>
#include <vector>
#include <new>

namespace {

/* t2embed error codes (t2embapi.h) */
constexpr LONG T2_E_NONE = 0x0000;
constexpr LONG T2_E_HDCINVALID = 0x0006;
constexpr LONG T2_E_NOFREEMEMORY = 0x0007;
constexpr LONG T2_E_FONTREFERENCEINVALID = 0x0008;
constexpr LONG T2_E_NOTATRUETYPEFONT = 0x000A;
constexpr LONG T2_E_ERRORACCESSINGFONTDATA = 0x000C;
constexpr LONG T2_E_ERRORACCESSINGFACENAME = 0x000D;
constexpr LONG T2_E_READFROMSTREAMFAILED = 0x0002;
constexpr LONG T2_E_WRITETOSTREAMFAILED = 0x0003;
constexpr LONG T2_E_INVALIDPARAM = 0x0101;
constexpr LONG T2_E_FONTDATAINVALID = 0x0102;
constexpr LONG T2_E_NAMECHANGEFAILED = 0x0103;
constexpr LONG T2_E_EOT_READFROMSTREAMFAILED = 0x0107;
constexpr LONG T2_E_FACENAMEINVALID = 0x0113;
constexpr LONG T2_E_PERMISSIONSINVALID = 0x0117;
constexpr LONG T2_E_PBENABLEDINVALID = 0x0118;

/* t2embed embedding privilege types */
constexpr ULONG EMBED_PREVIEWPRINT_ = 1;
constexpr ULONG EMBED_EDITABLE_ = 2;
constexpr ULONG EMBED_INSTALLABLE_ = 3;
constexpr ULONG EMBED_NOEMBEDDING_ = 4;

/* fontsub error codes */
constexpr ULONG FS_ERR_GENERIC = 1000;
constexpr ULONG FS_ERR_MEM = 1005;

typedef ULONG (CDECL *read_embed_proc_t)(void *, void *, ULONG);
typedef ULONG (CDECL *write_embed_proc_t)(void *, void *, ULONG);
typedef void *(CDECL *cfp_alloc_t)(size_t);
typedef void *(CDECL *cfp_realloc_t)(void *, size_t);
typedef void (CDECL *cfp_free_t)(void *);

struct embedded_font {
    HANDLE gdi_res = nullptr;
    tt::TryBuf data;
    std::u16string win_family;
    std::string mac_family;
};

pthread_mutex_t t2_mu = PTHREAD_MUTEX_INITIALIZER;
std::set<embedded_font *> t2_fonts;
std::set<std::string> t2_disabled_faces;

void ascii_lower_in_place(std::string &s)
{
    for (char &c : s) {
        if (c >= 'A' && c <= 'Z') c = (char)(c - 'A' + 'a');
    }
}

inline uint16_t be16(const uint8_t *p) { return tt_rd16_be(p); }
inline uint32_t be32(const uint8_t *p) { return tt_rd32_be(p); }
inline uint16_t le16(const uint8_t *p) { return tt_rd16_le(p); }
inline uint32_t le32(const uint8_t *p) { return tt_rd32_le(p); }

ULONG fstype_to_embed(uint16_t fsType)
{
    uint16_t perm = fsType & 0x000Fu;
    if (perm == 0) return EMBED_INSTALLABLE_;
    if (perm & 0x0008u) return EMBED_EDITABLE_;
    if (perm & 0x0004u) return EMBED_PREVIEWPRINT_;
    if (perm & 0x0002u) return EMBED_NOEMBEDDING_;
    return EMBED_INSTALLABLE_;
}

bool is_valid_sfnt(const uint8_t *p, size_t n)
{
    if (n < 12) return false;
    uint32_t tag = be32(p);
    return tag == 0x00010000u || tag == 0x4F54544Fu /* OTTO */ || tag == 0x74727565u /* true */ || tag == 0x74746366u /* ttcf */;
}

/* Parse OS/2 fsType from raw SFNT font data (overflow-safe on i386) */
ULONG sfnt_embed_type(const uint8_t *p, size_t n)
{
    if (n < 12) return EMBED_INSTALLABLE_;
    size_t sfnt_off = 0;
    if (be32(p) == 0x74746366u /* ttcf */) {
        if (n < 16 || be32(p + 8) == 0) return EMBED_INSTALLABLE_;
        sfnt_off = be32(p + 12);
        if (sfnt_off > n || n - sfnt_off < 12) return EMBED_INSTALLABLE_;
    }
    uint16_t ntables = be16(p + sfnt_off + 4);
    size_t dir_avail = n - sfnt_off - 12;
    for (uint16_t i = 0; i < ntables; i++) {
        size_t rel = (size_t)i * 16;
        if (rel > dir_avail || dir_avail - rel < 16) break;
        size_t rec = sfnt_off + 12 + rel;
        if (memcmp(p + rec, "OS/2", 4) == 0) {
            size_t toff = be32(p + rec + 8), tlen = be32(p + rec + 12);
            if (toff <= n && n - toff >= 10 && tlen >= 10) return fstype_to_embed(be16(p + toff + 8));
            break;
        }
    }
    return EMBED_INSTALLABLE_;
}

/* Extract a single face from a TrueType Collection ('ttcf') into a standalone SFNT (caller frees *out_ptr) */
bool extract_ttc_face(const uint8_t *src, size_t src_len, unsigned short face_index, uint8_t **out_ptr, size_t *out_len)
{
    *out_ptr = nullptr; *out_len = 0;
    if (src_len < 16 || be32(src) != 0x74746366u) return false;
    uint32_t num_fonts = be32(src + 8);
    if (face_index >= num_fonts || (size_t)num_fonts > (src_len - 12) / 4) return false;
    size_t sfnt_off = be32(src + 12 + (size_t)face_index * 4);
    if (sfnt_off > src_len || src_len - sfnt_off < 12) return false;
    uint8_t sfnt_hdr[12];
    memcpy(sfnt_hdr, src + sfnt_off, 12);
    uint16_t ntables = be16(sfnt_hdr + 4);
    if (ntables == 0) return false;
    size_t dir_bytes = (size_t)ntables * 16;
    if (dir_bytes > src_len - sfnt_off - 12) return false;
    struct ttc_rec { uint8_t tag_csum[8]; uint32_t toff, tlen; };
    std::unique_ptr<ttc_rec[], decltype(&free)> recs((ttc_rec *)malloc((size_t)ntables * sizeof(ttc_rec)), free);
    if (!recs) return false;
    size_t hdr_size = 12 + dir_bytes;
    uint64_t total = hdr_size;
    for (uint16_t i = 0; i < ntables; i++) {
        uint8_t raw_rec[16];
        memcpy(raw_rec, src + sfnt_off + 12 + (size_t)i * 16, 16);
        memcpy(recs[i].tag_csum, raw_rec, 8);
        recs[i].toff = be32(raw_rec + 8);
        recs[i].tlen = be32(raw_rec + 12);
        if (recs[i].toff > src_len || recs[i].tlen > src_len - recs[i].toff) return false;
        uint64_t padded = ((uint64_t)recs[i].tlen + 3u) & ~3ull;
        if (padded > (uint64_t)UINT32_MAX - total) return false; /* SFNT table offsets & ULONG length are 32-bit */
        total += padded;
    }
    uint8_t *out = (uint8_t *)calloc(1, (size_t)total);
    if (!out) return false;
    memcpy(out, sfnt_hdr, 12);
    size_t cur = hdr_size;
    for (uint16_t i = 0; i < ntables; i++) {
        uint8_t *drec = out + 12 + (size_t)i * 16;
        uint32_t toff = recs[i].toff, tlen = recs[i].tlen;
        memcpy(drec, recs[i].tag_csum, 8); /* tag + checksum */
        uint32_t new_off = (uint32_t)cur;
        tt_wr32_be(drec + 8, new_off);
        tt_wr32_be(drec + 12, tlen);
        if (tlen && !tt_peek_copy(out + cur, src + toff, tlen)) { free(out); return false; }
        cur += (size_t)(((uint64_t)tlen + 3u) & ~3ull);
    }
    *out_ptr = out;
    *out_len = (size_t)total;
    return true;
}

enum class sfnt_extract_res { ok_sfnt, ok_eot, bad_eot_hdr };

/* Extract raw SFNT bytes from either raw SFNT or an uncompressed EOT wrapper */
sfnt_extract_res extract_sfnt_payload(const uint8_t *raw_data, size_t raw_size, const uint8_t **out_ptr, size_t *out_len)
{
    if (is_valid_sfnt(raw_data, raw_size)) {
        *out_ptr = raw_data;
        *out_len = raw_size;
        return sfnt_extract_res::ok_sfnt;
    }
    /* EOT header (minimum 82 bytes, MagicNumber 0x504C at offset 34, valid EOT version) */
    if (raw_size < 82 || le16(raw_data + 34) != 0x504Cu)
        return sfnt_extract_res::bad_eot_hdr;
    uint32_t eot_size = le32(raw_data + 0);
    uint32_t font_data_size = le32(raw_data + 4);
    uint32_t ver = le32(raw_data + 8);
    uint32_t flags = le32(raw_data + 12);
    if (ver != 0x00010000u && ver != 0x00020001u && ver != 0x00020002u)
        return sfnt_extract_res::bad_eot_hdr;
    if ((flags & 1u) != 0)
        return sfnt_extract_res::bad_eot_hdr; /* MTX-compressed EOT not supported */
    if (eot_size < 82 || eot_size > raw_size || font_data_size < 12 || font_data_size > eot_size)
        return sfnt_extract_res::bad_eot_hdr;
    size_t off = 82;
    auto skip_padded_str = [&]() -> bool {
        if (off > eot_size || eot_size - off < 2) return false;
        size_t sz = le16(raw_data + off);
        off += 2;
        if (eot_size - off < sz || eot_size - off - sz < 2) return false; /* +2 for Padding */
        off += sz + 2;
        return true;
    };
    auto skip_str = [&]() -> bool {
        if (off > eot_size || eot_size - off < 2) return false;
        size_t sz = le16(raw_data + off);
        off += 2;
        if (eot_size - off < sz) return false;
        off += sz;
        return true;
    };
    /* FamilyName (+Pad2), StyleName (+Pad3), VersionName (+Pad4), FullName (no Pad5 in v1) */
    for (int i = 0; i < 3; i++)
        if (!skip_padded_str()) return sfnt_extract_res::bad_eot_hdr;
    if (!skip_str()) return sfnt_extract_res::bad_eot_hdr;
    if (ver == 0x00020001u || ver == 0x00020002u) {
        if (off > eot_size || eot_size - off < 2) return sfnt_extract_res::bad_eot_hdr;
        off += 2; /* Padding5 */
        if (!skip_str()) return sfnt_extract_res::bad_eot_hdr; /* RootString */
    }
    if (ver == 0x00020002u) {
        /* RootStringCheckSum(4) + EUDCCodePage(4) + Padding6(2) */
        if (off > eot_size || eot_size - off < 10) return sfnt_extract_res::bad_eot_hdr;
        off += 10;
        if (!skip_str()) return sfnt_extract_res::bad_eot_hdr; /* Signature */
        /* EUDCFlags(4) + EUDCFontSize(4) + EUDCFontData */
        if (off > eot_size || eot_size - off < 8) return sfnt_extract_res::bad_eot_hdr;
        uint32_t eudc_sz = le32(raw_data + off + 4);
        off += 8;
        if (eot_size - off < eudc_sz) return sfnt_extract_res::bad_eot_hdr;
        off += eudc_sz;
    }
    if (off > eot_size || eot_size - off != font_data_size)
        return sfnt_extract_res::bad_eot_hdr;
    *out_ptr = raw_data + off;
    *out_len = font_data_size;
    return sfnt_extract_res::ok_eot;
}

bool valid_dc(HDC hdc)
{
    if (!hdc) return false;
    UI("gdi32", GetObjectType, DWORD (WINAPI *)(HANDLE));
    if (!GetObjectType_) return true;
    DWORD t = GetObjectType_(hdc);
    return t == 3 /* OBJ_DC */ || t == 10 /* OBJ_MEMDC */ || t == 12 /* OBJ_ENHMETADC */;
}

} /* anonymous namespace */

/* ================================================================== t2embed (11 exports) */

static LONG tt_is_embedding_enabled_facename_impl(LPCSTR facename, BOOL *enabled, bool probe_face)
{
    NTSTATUS st = 0;
    std::string face_snap;
    if (probe_face) {
        DWORD perr = 0;
        if (!tt_probe_copy_astr_err(facename, face_snap, SIZE_MAX, &perr))
            return perr == 8u ? T2_E_NOFREEMEMORY : T2_E_FACENAMEINVALID;
        if (face_snap.empty()) return T2_E_FACENAMEINVALID;
    } else {
        if (!facename || !*facename) return T2_E_FACENAMEINVALID;
        face_snap = facename;
    }
    if (!enabled || !tt_probe_write_range(enabled, sizeof(BOOL), &st)) return T2_E_PBENABLEDINVALID;
    ascii_lower_in_place(face_snap);
    BOOL res = TRUE;
    {
        tt::SysvScopedLock g(t2_mu);
        res = t2_disabled_faces.count(face_snap) ? FALSE : TRUE;
    }
    *enabled = res;
    return T2_E_NONE;
}

static WINAPI LONG tt_TTIsEmbeddingEnabledForFacename(LPCSTR facename, BOOL *enabled)
{
    return tt_is_embedding_enabled_facename_impl(facename, enabled, true);
}

static WINAPI LONG tt_TTEnableEmbeddingForFacename(LPCSTR facename, BOOL enable)
{
    std::string face_snap;
    DWORD perr = 0;
    if (!tt_probe_copy_astr_err(facename, face_snap, SIZE_MAX, &perr))
        return perr == 8u ? T2_E_NOFREEMEMORY : T2_E_FACENAMEINVALID;
    if (face_snap.empty()) return T2_E_FACENAMEINVALID;
    ascii_lower_in_place(face_snap);
    tt::SysvScopedLock g(t2_mu);
    if (enable) t2_disabled_faces.erase(face_snap);
    else if (!t2_disabled_faces.count(face_snap)) {
        if (!tt::try_alloc_probe(sizeof(std::string) + 64u)) return T2_E_NOFREEMEMORY;
        t2_disabled_faces.insert(std::move(face_snap));
    }
    return T2_E_NONE;
}

static WINAPI LONG tt_TTIsEmbeddingEnabled(HDC hdc, BOOL *enabled)
{
    if (!valid_dc(hdc)) return T2_E_HDCINVALID;
    NTSTATUS st = 0;
    if (!enabled || !tt_probe_write_range(enabled, sizeof(BOOL), &st)) return T2_E_PBENABLEDINVALID;
    UI("gdi32", GetTextFaceA, int (WINAPI *)(HDC, int, char *));
    char face[128] = {};
    if (!GetTextFaceA_ || GetTextFaceA_(hdc, sizeof face, face) <= 0) return T2_E_ERRORACCESSINGFACENAME;
    return tt_is_embedding_enabled_facename_impl(face, enabled, false);
}

static LONG tt_get_embedding_type_impl(HDC hdc, ULONG *status, bool probe_status)
{
    if (!hdc) return T2_E_HDCINVALID;
    UI("gdi32", GetCurrentObject, HANDLE (WINAPI *)(HDC, UINT));
    UI("gdi32", GetStockObject, HANDLE (WINAPI *)(int));
    if (GetCurrentObject_ && GetStockObject_) {
        HANDLE cur = GetCurrentObject_(hdc, 6 /* OBJ_FONT */);
        if (!cur || cur == GetStockObject_(13 /* SYSTEM_FONT */)) return T2_E_NOTATRUETYPEFONT;
    }
    UI("gdi32", GetFontData, DWORD (WINAPI *)(HDC, DWORD, DWORD, void *, DWORD));
    if (!GetFontData_) return T2_E_NOTATRUETYPEFONT;
    /* Read OS/2 table (tag '2/SO' = 0x322F534F in little-endian DWORD) */
    uint8_t os2[16] = {};
    DWORD got = GetFontData_(hdc, 0x322F534Fu, 0, os2, 10);
    ULONG perm = EMBED_INSTALLABLE_;
    if (got == 0xFFFFFFFFu || got < 10) {
        /* Fallback: check if the font is at least a TrueType/OpenType font */
        DWORD sz = GetFontData_(hdc, 0, 0, nullptr, 0);
        if (sz == 0xFFFFFFFFu || sz < 12) return T2_E_NOTATRUETYPEFONT;
    } else {
        perm = fstype_to_embed(be16(os2 + 8));
    }
    NTSTATUS st = 0;
    if (!status || (probe_status && !tt_probe_write_range(status, sizeof(ULONG), &st))) return T2_E_PERMISSIONSINVALID;
    *status = perm;
    return T2_E_NONE;
}

static WINAPI LONG tt_TTGetEmbeddingType(HDC hdc, ULONG *status)
{
    return tt_get_embedding_type_impl(hdc, status, true);
}

static inline bool t2_code_ptr_ok(const void *fn)
{
    return fn && (tt_code_is_titania(fn) || tt_code_executable(fn));
}

static WINAPI LONG tt_TTLoadEmbeddedFont(HANDLE *phFontReference, ULONG ulFlags, ULONG *pulPrivStatus,
    ULONG ulPrivs, ULONG *pulStatus, void *lpfnReadFromStream, void *lpvReadStream,
    LPWSTR szWinFamilyName, LPSTR szMacFamilyName, void *pTTLoadInfo)
{
    (void)ulPrivs;
    NTSTATUS st = 0;
    if (!phFontReference) return 0x0008; /* E_FONTREFERENCEINVALID */
    if (!tt_probe_write_range(phFontReference, sizeof(HANDLE), &st)) return 0x0013;
    if (!pulPrivStatus || !tt_probe_write_range(pulPrivStatus, sizeof(ULONG), &st)) return 0x0013;
    if (!pulStatus || !tt_probe_write_range(pulStatus, sizeof(ULONG), &st)) return 0x0013;
    if ((ulFlags & ~0x001Fu) != 0) return 0x010C; /* E_FLAGSINVALID */
    if (pTTLoadInfo) {
        struct TTLOADINFO_ { uint16_t usStructSize; uint16_t usRefStrSize; uint16_t *pusRefStr; };
        if (!tt_probe_read_range(pTTLoadInfo, sizeof(TTLOADINFO_), &st)) return 0x0105;
        TTLOADINFO_ li = {};
        memcpy(&li, pTTLoadInfo, sizeof(li));
        if (li.usStructSize != sizeof(TTLOADINFO_)) return 0x0105;
    }
    if (!t2_code_ptr_ok(lpfnReadFromStream)) return 0x0105;

    *phFontReference = nullptr;
    *pulPrivStatus = 0;
    *pulStatus = 0;

    read_embed_proc_t reader = (read_embed_proc_t)lpfnReadFromStream;
    auto *raw = new (std::nothrow) tt::TryBuf();
    if (!raw) return T2_E_NOFREEMEMORY;
    tt::UnwindUndo raw_undo(raw, [](void *p) { delete static_cast<tt::TryBuf *>(p); });
    uint8_t *chunk = (uint8_t *)tt_heap_alloc(8192, false);
    if (!chunk) { raw_undo.end(); delete raw; return T2_E_NOFREEMEMORY; }
    tt::UnwindUndo chunk_undo(chunk, tt_heap_free);
    auto free_raw = [&]() {
        if (chunk) { chunk_undo.end(); tt_heap_free(chunk); chunk = nullptr; }
        raw_undo.end(); delete raw; raw = nullptr;
    };
    for (;;) {
        ULONG got = 0;
        { tt::AppCall ac; got = reader(lpvReadStream, chunk, 8192); }
        if (got == 0) break;
        if (got > 8192) { free_raw(); return T2_E_READFROMSTREAMFAILED; }
        if (!raw->append(chunk, got)) { free_raw(); return T2_E_NOFREEMEMORY; }
    }
    chunk_undo.end();
    tt_heap_free(chunk);
    chunk = nullptr;
    if (raw->size() < 12) { free_raw(); return T2_E_EOT_READFROMSTREAMFAILED; }

    const uint8_t *sfnt = nullptr;
    size_t sfnt_len = 0;
    sfnt_extract_res ex = extract_sfnt_payload((const uint8_t *)raw->data(), raw->size(), &sfnt, &sfnt_len);
    if (ex == sfnt_extract_res::bad_eot_hdr) { free_raw(); return T2_E_FONTDATAINVALID; }
    if (sfnt_len > UINT32_MAX) { free_raw(); return T2_E_NOTATRUETYPEFONT; }
    bool from_eot = (ex == sfnt_extract_res::ok_eot);
    if (from_eot && !is_valid_sfnt(sfnt, sfnt_len)) {
        free_raw();
        return T2_E_NAMECHANGEFAILED;
    }

    ULONG perm = sfnt_embed_type(sfnt, sfnt_len);
    if (perm == EMBED_NOEMBEDDING_) {
        free_raw();
        if (!tt_poke(pulPrivStatus, perm)) return 0x0013;
        return T2_E_PERMISSIONSINVALID;
    }

    UI("gdi32", AddFontMemResourceEx, HANDLE (WINAPI *)(void *, DWORD, void *, DWORD *));
    if (!AddFontMemResourceEx_) { free_raw(); return T2_E_ERRORACCESSINGFONTDATA; }

    embedded_font *ef = new (std::nothrow) embedded_font();
    if (!ef || !ef->data.append(sfnt, sfnt_len)) { delete ef; free_raw(); return T2_E_NOFREEMEMORY; }
    free_raw();
    if (szWinFamilyName) {
        std::u16string tmp;
        if (tt_peek_guest_wstr(szWinFamilyName, tmp)) {
            if (tmp.size() > 64) tmp.resize(64);
            ef->win_family = std::move(tmp);
        }
    }
    if (szMacFamilyName) {
        std::string tmp;
        if (tt_peek_guest_astr(szMacFamilyName, tmp)) {
            if (tmp.size() > 64) tmp.resize(64);
            ef->mac_family = std::move(tmp);
        }
    }
    DWORD num_fonts = 0;
    ef->gdi_res = AddFontMemResourceEx_(const_cast<char *>(ef->data.data()), (DWORD)ef->data.size(), nullptr, &num_fonts);
    if (!ef->gdi_res) {
        delete ef;
        return from_eot ? T2_E_NAMECHANGEFAILED : T2_E_NOTATRUETYPEFONT;
    }
    auto rollback_ef = [&]() {
        UI("gdi32", RemoveFontMemResourceEx, BOOL (WINAPI *)(HANDLE));
        if (ef->gdi_res && RemoveFontMemResourceEx_) RemoveFontMemResourceEx_(ef->gdi_res);
        delete ef;
    };
    ULONG zero_status = 0;
    if (!tt_poke(pulPrivStatus, perm) || !tt_poke(pulStatus, zero_status)) {
        rollback_ef();
        return 0x0013;
    }
    bool tracked = false;
    {
        tt::SysvScopedLock g(t2_mu);
        if (tt::try_alloc_probe(sizeof(embedded_font *) + 64u)) {
            t2_fonts.insert(ef);
            tracked = true;
        }
    }
    if (!tracked) {
        rollback_ef();
        return T2_E_NOFREEMEMORY;
    }
    if (!tt_poke(phFontReference, (HANDLE)ef)) {
        bool owned = false;
        { tt::SysvScopedLock g(t2_mu); owned = t2_fonts.erase(ef) != 0; }
        if (owned) rollback_ef();
        return 0x0013;
    }
    return T2_E_NONE;
}

static WINAPI LONG tt_TTDeleteEmbeddedFont(HANDLE hFontReference, ULONG flags, ULONG *status)
{
    (void)flags;
    if (!hFontReference) return T2_E_FONTREFERENCEINVALID;
    if (status) {
        NTSTATUS st = 0;
        if (!tt_probe_write_range(status, sizeof(ULONG), &st)) return T2_E_INVALIDPARAM;
        *status = 0;
    }
    embedded_font *ef = nullptr;
    {
        tt::SysvScopedLock g(t2_mu);
        auto it = t2_fonts.find((embedded_font *)hFontReference);
        if (it == t2_fonts.end()) return T2_E_FONTREFERENCEINVALID;
        ef = *it;
        t2_fonts.erase(it);
    }
    UI("gdi32", RemoveFontMemResourceEx, BOOL (WINAPI *)(HANDLE));
    if (ef->gdi_res && RemoveFontMemResourceEx_) RemoveFontMemResourceEx_(ef->gdi_res);
    delete ef;
    return T2_E_NONE;
}

static WINAPI LONG tt_TTEmbedFont(HDC hdc, ULONG ulFlags, ULONG ulCharSet, ULONG *pulPrivStatus,
    ULONG *pulStatus, void *lpfnWriteToStream, void *lpvWriteStream,
    USHORT *pusCharCodeSet, USHORT usCharCodeCount, USHORT usLanguage, void *pTTEmbedInfo)
{
    (void)ulFlags; (void)ulCharSet; (void)pusCharCodeSet; (void)usCharCodeCount; (void)usLanguage; (void)pTTEmbedInfo;
    if (!valid_dc(hdc)) return T2_E_HDCINVALID;
    NTSTATUS st = 0;
    if (!pulPrivStatus || !tt_probe_write_range(pulPrivStatus, sizeof(ULONG), &st)) return T2_E_PERMISSIONSINVALID;
    if (!pulStatus || !tt_probe_write_range(pulStatus, sizeof(ULONG), &st)) return T2_E_INVALIDPARAM;
    if (!t2_code_ptr_ok(lpfnWriteToStream)) return T2_E_WRITETOSTREAMFAILED;

    ULONG perm = EMBED_INSTALLABLE_;
    LONG r = tt_get_embedding_type_impl(hdc, &perm, false);
    if (r != T2_E_NONE) return r;
    *pulPrivStatus = perm;
    *pulStatus = 0;
    if (perm == EMBED_NOEMBEDDING_) return T2_E_PERMISSIONSINVALID;

    UI("gdi32", GetFontData, DWORD (WINAPI *)(HDC, DWORD, DWORD, void *, DWORD));
    if (!GetFontData_) return T2_E_ERRORACCESSINGFONTDATA;
    DWORD sz = GetFontData_(hdc, 0, 0, nullptr, 0);
    if (sz == 0xFFFFFFFFu || sz < 12) return T2_E_NOTATRUETYPEFONT;
    uint8_t *buf = (uint8_t *)tt_heap_alloc(sz, false);
    if (!buf) return T2_E_NOFREEMEMORY;
    DWORD got = GetFontData_(hdc, 0, 0, buf, sz);
    if (got == 0xFFFFFFFFu || got < 12) { tt_heap_free(buf); return T2_E_ERRORACCESSINGFONTDATA; }

    uint8_t *stage = (uint8_t *)tt_heap_alloc(8192, false);
    if (!stage) { tt_heap_free(buf); return T2_E_NOFREEMEMORY; }
    tt::UnwindUndo buf_undo(buf, tt_heap_free);
    tt::UnwindUndo stage_undo(stage, tt_heap_free);
    write_embed_proc_t writer = (write_embed_proc_t)lpfnWriteToStream;
    size_t off = 0;
    LONG ret = T2_E_NONE;
    while (off < got) {
        ULONG chunk = (ULONG)((got - off) > 8192 ? 8192 : (got - off));
        memcpy(stage, buf + off, chunk);
        ULONG w = 0;
        { tt::AppCall ac; w = writer(lpvWriteStream, stage, chunk); }
        if (w == 0 || w > chunk) { ret = T2_E_WRITETOSTREAMFAILED; break; }
        off += w;
    }
    stage_undo.end();
    tt_heap_free(stage);
    buf_undo.end();
    tt_heap_free(buf);
    return ret;
}

static WINAPI LONG tt_TTEmbedFontEx(HDC hdc, ULONG ulFlags, ULONG ulCharSet, ULONG *pulPrivStatus,
    ULONG *pulStatus, void *lpfnWriteToStream, void *lpvWriteStream,
    ULONG *pulCharCodeSet, USHORT usCharCodeCount, USHORT usLanguage, void *pTTEmbedInfo)
{
    NTSTATUS st = 0;
    if (usCharCodeCount && (!pulCharCodeSet || !tt_probe_read_range(pulCharCodeSet, (size_t)usCharCodeCount * sizeof(ULONG), &st)))
        return T2_E_INVALIDPARAM;
    return tt_TTEmbedFont(hdc, ulFlags, ulCharSet, pulPrivStatus, pulStatus,
                          lpfnWriteToStream, lpvWriteStream, nullptr, 0, usLanguage, pTTEmbedInfo);
}

static WINAPI LONG tt_TTEmbedFontFromFileA(HDC hdc, LPCSTR szFontFileName, USHORT usTTCIndex,
    ULONG ulFlags, ULONG ulCharSet, ULONG *pulPrivStatus, ULONG *pulStatus,
    void *lpfnWriteToStream, void *lpvWriteStream,
    USHORT *pusCharCodeSet, USHORT usCharCodeCount, USHORT usLanguage, void *pTTEmbedInfo)
{
    (void)hdc; (void)ulFlags; (void)ulCharSet; (void)pusCharCodeSet; (void)usCharCodeCount; (void)usLanguage; (void)pTTEmbedInfo;
    NTSTATUS st = 0;
    HANDLE hf = nullptr;
    {
        std::string fname;
        DWORD perr = 0;
        if (!tt_probe_copy_astr_err(szFontFileName, fname, SIZE_MAX, &perr))
            return perr == 8u ? T2_E_NOFREEMEMORY : T2_E_INVALIDPARAM;
        if (fname.empty()) return T2_E_INVALIDPARAM;
        if (!pulPrivStatus || !tt_probe_write_range(pulPrivStatus, sizeof(ULONG), &st)) return T2_E_PERMISSIONSINVALID;
        if (!pulStatus || !tt_probe_write_range(pulStatus, sizeof(ULONG), &st)) return T2_E_INVALIDPARAM;
        if (!t2_code_ptr_ok(lpfnWriteToStream)) return T2_E_WRITETOSTREAMFAILED;

        UI("kernel32", CreateFileA, HANDLE (WINAPI *)(LPCSTR, DWORD, DWORD, void *, DWORD, DWORD, HANDLE));
        if (!CreateFileA_) return T2_E_ERRORACCESSINGFONTDATA;
        size_t alloc_sz = 0;
        if (!tt::checked_add(fname.size(), (size_t)1u, &alloc_sz)) return T2_E_NOFREEMEMORY;
        char *gfname = (char *)tt_heap_alloc(alloc_sz, false);
        if (!gfname) return T2_E_NOFREEMEMORY;
        memcpy(gfname, fname.c_str(), alloc_sz);
        hf = CreateFileA_(gfname, 0x80000000u /* GENERIC_READ */, 1 /* FILE_SHARE_READ */, nullptr, 3 /* OPEN_EXISTING */, 0, nullptr);
        tt_heap_free(gfname);
    }
    UI("kernel32", GetFileSize, DWORD (WINAPI *)(HANDLE, DWORD *));
    UI("kernel32", ReadFile, BOOL (WINAPI *)(HANDLE, void *, DWORD, DWORD *, void *));
    UI("kernel32", CloseHandle, BOOL (WINAPI *)(HANDLE));
    if (!GetFileSize_ || !ReadFile_ || !CloseHandle_) {
        if (hf && hf != (HANDLE)(LONG_PTR)-1 && CloseHandle_) CloseHandle_(hf);
        return T2_E_ERRORACCESSINGFONTDATA;
    }
    if (!hf || hf == (HANDLE)(LONG_PTR)-1) return T2_E_ERRORACCESSINGFONTDATA;
    DWORD hi = 0;
    DWORD fsz = GetFileSize_(hf, &hi);
    if (hi != 0 || fsz == 0xFFFFFFFFu || fsz < 12) {
        CloseHandle_(hf);
        return T2_E_NOTATRUETYPEFONT;
    }
    uint8_t *buf = (uint8_t *)tt_heap_alloc(fsz, false);
    if (!buf) { CloseHandle_(hf); return T2_E_NOFREEMEMORY; }
    DWORD rd = 0;
    BOOL ok = ReadFile_(hf, buf, fsz, &rd, nullptr);
    CloseHandle_(hf);
    if (!ok || rd < 12) { tt_heap_free(buf); return T2_E_ERRORACCESSINGFONTDATA; }
    if (!is_valid_sfnt(buf, rd)) { tt_heap_free(buf); return T2_E_NOTATRUETYPEFONT; }

    uint8_t *out_buf = buf;
    size_t out_len = rd;
    bool out_is_malloc = false;
    if (be32(buf) == 0x74746366u) {
        uint8_t *face = nullptr;
        size_t face_len = 0;
        bool extracted = extract_ttc_face(buf, rd, usTTCIndex, &face, &face_len);
        tt_heap_free(buf);
        if (!extracted) return T2_E_NOTATRUETYPEFONT;
        out_buf = face;
        out_len = face_len;
        out_is_malloc = true;
    }

    ULONG perm = sfnt_embed_type(out_buf, out_len);
    ULONG zero_st = 0;
    if (!tt_poke_copy(pulPrivStatus, &perm, sizeof(perm))) {
        if (out_is_malloc) free(out_buf);
        else tt_heap_free(out_buf);
        return T2_E_PERMISSIONSINVALID;
    }
    if (!tt_poke_copy(pulStatus, &zero_st, sizeof(zero_st))) {
        if (out_is_malloc) free(out_buf);
        else tt_heap_free(out_buf);
        return T2_E_INVALIDPARAM;
    }
    if (perm == EMBED_NOEMBEDDING_) {
        if (out_is_malloc) free(out_buf);
        else tt_heap_free(out_buf);
        return T2_E_PERMISSIONSINVALID;
    }

    uint8_t *stage = (uint8_t *)tt_heap_alloc(8192, false);
    if (!stage) {
        if (out_is_malloc) free(out_buf);
        else tt_heap_free(out_buf);
        return T2_E_NOFREEMEMORY;
    }
    tt::UnwindUndo out_undo(out_buf, out_is_malloc ? free : tt_heap_free);
    tt::UnwindUndo stage_undo(stage, tt_heap_free);
    write_embed_proc_t writer = (write_embed_proc_t)lpfnWriteToStream;
    size_t off = 0;
    LONG ret = T2_E_NONE;
    while (off < out_len) {
        ULONG chunk = (ULONG)((out_len - off) > 8192 ? 8192 : (out_len - off));
        memcpy(stage, out_buf + off, chunk);
        ULONG w = 0;
        { tt::AppCall ac; w = writer(lpvWriteStream, stage, chunk); }
        if (w == 0 || w > chunk) { ret = T2_E_WRITETOSTREAMFAILED; break; }
        off += w;
    }
    stage_undo.end();
    tt_heap_free(stage);
    out_undo.end();
    if (out_is_malloc) free(out_buf);
    else tt_heap_free(out_buf);
    return ret;
}

static WINAPI LONG tt_TTCharToUnicode(HDC hdc, UCHAR *pucCharCodes, ULONG ulCharCodeSize,
    USHORT *pusShortCodes, ULONG ulShortCodeSize, ULONG ulFlags)
{
    (void)ulFlags;
    if (!valid_dc(hdc)) return T2_E_HDCINVALID;
    NTSTATUS st = 0;
    if (!pucCharCodes || !ulCharCodeSize || ulCharCodeSize > 0x7FFFFFFFu || !tt_probe_read_range(pucCharCodes, ulCharCodeSize, &st))
        return T2_E_INVALIDPARAM;
    if (!pusShortCodes || !ulShortCodeSize || ulShortCodeSize > 0x7FFFFFFFu ||
        ulShortCodeSize > SIZE_MAX / sizeof(USHORT) ||
        !tt_probe_write_range(pusShortCodes, (size_t)ulShortCodeSize * sizeof(USHORT), &st))
        return T2_E_INVALIDPARAM;
    UI("kernel32", MultiByteToWideChar, int (WINAPI *)(UINT, DWORD, const char *, int, WCHAR *, int));
    if (MultiByteToWideChar_) {
        int n = MultiByteToWideChar_(0 /* CP_ACP */, 0, (const char *)pucCharCodes, (int)ulCharCodeSize,
                                     (WCHAR *)pusShortCodes, (int)ulShortCodeSize);
        if (n <= 0) return T2_E_INVALIDPARAM;
        return T2_E_NONE;
    }
    if (ulShortCodeSize < ulCharCodeSize) return T2_E_INVALIDPARAM;
    for (ULONG i = 0; i < ulCharCodeSize; i++) pusShortCodes[i] = (USHORT)pucCharCodes[i];
    return T2_E_NONE;
}

static WINAPI LONG tt_TTGetEmbeddedFontInfo(ULONG ulFlags, ULONG *pulPrivStatus, ULONG ulPrivs,
    ULONG *pulStatus, void *lpfnReadFromStream, void *lpvReadStream, void *pTTLoadInfo)
{
    (void)ulFlags; (void)ulPrivs; (void)pTTLoadInfo;
    NTSTATUS st = 0;
    if (!pulPrivStatus || !tt_probe_write_range(pulPrivStatus, sizeof(ULONG), &st)) return T2_E_PERMISSIONSINVALID;
    if (!pulStatus || !tt_probe_write_range(pulStatus, sizeof(ULONG), &st)) return T2_E_INVALIDPARAM;
    if (!t2_code_ptr_ok(lpfnReadFromStream)) return T2_E_READFROMSTREAMFAILED;
    *pulPrivStatus = 0;
    *pulStatus = 0;

    read_embed_proc_t reader = (read_embed_proc_t)lpfnReadFromStream;
    auto *raw = new (std::nothrow) tt::TryBuf();
    if (!raw) return T2_E_NOFREEMEMORY;
    tt::UnwindUndo raw_undo(raw, [](void *p) { delete static_cast<tt::TryBuf *>(p); });
    uint8_t *chunk = (uint8_t *)tt_heap_alloc(8192, false);
    if (!chunk) { raw_undo.end(); delete raw; return T2_E_NOFREEMEMORY; }
    tt::UnwindUndo chunk_undo(chunk, tt_heap_free);
    auto free_raw = [&]() {
        if (chunk) { chunk_undo.end(); tt_heap_free(chunk); chunk = nullptr; }
        raw_undo.end(); delete raw; raw = nullptr;
    };
    for (;;) {
        ULONG got = 0;
        { tt::AppCall ac; got = reader(lpvReadStream, chunk, 8192); }
        if (got == 0) break;
        if (got > 8192) { free_raw(); return T2_E_READFROMSTREAMFAILED; }
        if (!raw->append(chunk, got)) { free_raw(); return T2_E_NOFREEMEMORY; }
    }
    chunk_undo.end();
    tt_heap_free(chunk);
    chunk = nullptr;
    if (raw->size() < 12) { free_raw(); return T2_E_NOTATRUETYPEFONT; }

    const uint8_t *sfnt = nullptr;
    size_t sfnt_len = 0;
    sfnt_extract_res ex = extract_sfnt_payload((const uint8_t *)raw->data(), raw->size(), &sfnt, &sfnt_len);
    if (ex == sfnt_extract_res::bad_eot_hdr) { free_raw(); return T2_E_FONTDATAINVALID; }
    if (!is_valid_sfnt(sfnt, sfnt_len)) { free_raw(); return T2_E_NOTATRUETYPEFONT; }
    ULONG perm = sfnt_embed_type(sfnt, sfnt_len);
    free_raw();
    ULONG zero_status = 0;
    if (!tt_poke(pulPrivStatus, perm)) return T2_E_PERMISSIONSINVALID;
    if (!tt_poke(pulStatus, zero_status)) return T2_E_INVALIDPARAM;
    return T2_E_NONE;
}

static WINAPI LONG tt_TTGetNewFontName(HANDLE *phFontReference, LPWSTR wzWinFamilyName, LONG cchMaxWinName,
    LPSTR szMacFamilyName, LONG cchMaxMacName)
{
    NTSTATUS st = 0;
    HANDLE href = nullptr;
    if (!phFontReference || !tt_probe_read_range(phFontReference, sizeof(HANDLE), &st) || !tt_peek_copy(&href, phFontReference, sizeof(href)))
        return T2_E_FONTREFERENCEINVALID;
    std::u16string wname;
    std::string mname;
    {
        tt::SysvScopedLock g(t2_mu);
        auto it = t2_fonts.find((embedded_font *)href);
        if (it == t2_fonts.end()) return T2_E_FONTREFERENCEINVALID;
        if (!tt::try_str_reserve(wname, (*it)->win_family.size()) ||
            !tt::try_str_reserve(mname, (*it)->mac_family.size()))
            return T2_E_NOFREEMEMORY;
        wname = (*it)->win_family;
        mname = (*it)->mac_family;
    }
    if (wzWinFamilyName && cchMaxWinName > 0) {
        if ((size_t)cchMaxWinName > SIZE_MAX / sizeof(WCHAR) ||
            !tt_probe_write_range(wzWinFamilyName, (size_t)cchMaxWinName * sizeof(WCHAR), &st))
            return T2_E_INVALIDPARAM;
        size_t n = wname.size();
        if (n >= (size_t)cchMaxWinName) n = (size_t)cchMaxWinName - 1;
        if (n) memcpy(wzWinFamilyName, wname.data(), n * sizeof(WCHAR));
        wzWinFamilyName[n] = 0;
    }
    if (szMacFamilyName && cchMaxMacName > 0) {
        if (!tt_probe_write_range(szMacFamilyName, (size_t)cchMaxMacName, &st))
            return T2_E_INVALIDPARAM;
        size_t n = mname.size();
        if (n >= (size_t)cchMaxMacName) n = (size_t)cchMaxMacName - 1;
        if (n) memcpy(szMacFamilyName, mname.data(), n);
        szMacFamilyName[n] = 0;
    }
    return T2_E_NONE;
}

static WINAPI LONG tt_TTRunValidationTests(HDC hdc, void *pTestParam)
{
    if (!valid_dc(hdc)) return T2_E_HDCINVALID;
    NTSTATUS st = 0;
    if (!pTestParam || !tt_probe_read_range(pTestParam, sizeof(ULONG), &st)) return T2_E_INVALIDPARAM;
    UI("gdi32", GetFontData, DWORD (WINAPI *)(HDC, DWORD, DWORD, void *, DWORD));
    if (!GetFontData_) return T2_E_NOTATRUETYPEFONT;
    DWORD sz = GetFontData_(hdc, 0, 0, nullptr, 0);
    if (sz == 0xFFFFFFFFu || sz < 12) return T2_E_NOTATRUETYPEFONT;
    return T2_E_NONE;
}

static WINAPI LONG tt_TTRunValidationTestsEx(HDC hdc, void *pTestParam)
{
    return tt_TTRunValidationTests(hdc, pTestParam);
}

/* ================================================================== fontsub (1 export, CDECL!) */

static CDECL ULONG tt_CreateFontPackage(const unsigned char *src, const ULONG src_len,
    unsigned char **dest, ULONG *dest_len, ULONG *written,
    const unsigned short flags, const unsigned short face_index,
    const unsigned short format, const unsigned short lang,
    const unsigned short platform, const unsigned short encoding,
    const unsigned short *keep_list, const unsigned short keep_len,
    void *allocproc_p, void *reallocproc_p, void *freeproc_p, void *reserved)
{
    (void)flags; (void)face_index; (void)format; (void)lang; (void)platform;
    (void)encoding; (void)keep_list; (void)keep_len; (void)reallocproc_p; (void)freeproc_p; (void)reserved;
    NTSTATUS st = 0;
    if (!src || src_len < 12 || !tt_probe_read_range(src, src_len, &st)) return FS_ERR_GENERIC;
    if (!dest || !tt_probe_write_range(dest, sizeof(*dest), &st)) return FS_ERR_GENERIC;
    if (!dest_len || !tt_probe_write_range(dest_len, sizeof(*dest_len), &st)) return FS_ERR_GENERIC;
    if (!written || !tt_probe_write_range(written, sizeof(*written), &st)) return FS_ERR_GENERIC;
    if (!t2_code_ptr_ok(allocproc_p) || !t2_code_ptr_ok(reallocproc_p) || !t2_code_ptr_ok(freeproc_p)) return FS_ERR_GENERIC;
    if (!is_valid_sfnt(src, src_len)) return FS_ERR_GENERIC;

    const uint8_t *pkg_src = src;
    size_t pkg_len = src_len;
    uint8_t *extracted = nullptr;
    if ((flags & 0x0004u /* TTFCFP_FLAGS_TTC */) && be32(src) == 0x74746366u) {
        size_t ex_len = 0;
        if (!extract_ttc_face(src, src_len, face_index, &extracted, &ex_len)) return FS_ERR_GENERIC;
        pkg_src = extracted;
        pkg_len = ex_len;
    }

    tt::UnwindUndo ex_undo(extracted, free);
    cfp_alloc_t allocfn = (cfp_alloc_t)allocproc_p;
    unsigned char *out = nullptr;
    { tt::AppCall ac; out = (unsigned char *)allocfn(pkg_len); }
    if (!out || !tt_mem_writable(out, pkg_len)) { ex_undo.end(); free(extracted); return FS_ERR_MEM; }
    bool copied = extracted ? tt_poke_copy(out, pkg_src, pkg_len) : tt_copy_guest(out, pkg_src, pkg_len);
    ex_undo.end();
    free(extracted);
    ULONG out_len = (ULONG)pkg_len;
    if (!copied || !tt_poke(dest_len, out_len) || !tt_poke(written, out_len) || !tt_poke(dest, out)) {
        cfp_free_t freefn = (cfp_free_t)freeproc_p;
        { tt::AppCall ac; freefn(out); }
        return FS_ERR_GENERIC;
    }
    return 0; /* NO_ERROR */
}

/* ================================================================== fntcache (1 export) */

namespace {
struct service_status_fc {
    DWORD dwServiceType, dwCurrentState, dwControlsAccepted, dwWin32ExitCode, dwServiceSpecificExitCode, dwCheckPoint, dwWaitHint;
};
struct fntcache_ctx {
    std::atomic<HANDLE> hstat { nullptr };
};
static fntcache_ctx g_fntcache_ctx;
WINAPI DWORD fntcache_ctrl_handler(DWORD ctrl, DWORD ev_type, void *ev_data, void *ctx_p)
{
    (void)ev_type; (void)ev_data;
    fntcache_ctx *ctx = (fntcache_ctx *)ctx_p;
    HANDLE hstat = ctx ? ctx->hstat.load(std::memory_order_acquire) : nullptr;
    typedef BOOL (WINAPI *sss_t)(HANDLE, service_status_fc *);
    static void *sss_s;
    sss_t SetServiceStatus_ = (sss_t)tt_cached_builtin(&sss_s, "advapi32", "SetServiceStatus");
    if (ctrl == 1 /* SERVICE_CONTROL_STOP */ || ctrl == 5 /* SERVICE_CONTROL_SHUTDOWN */) {
        if (hstat && SetServiceStatus_) {
            service_status_fc ss = { 0x20 /* SERVICE_WIN32_SHARE_PROCESS */, 1 /* SERVICE_STOPPED */, 0, 0, 0, 0, 0 };
            SetServiceStatus_(hstat, &ss);
        }
        return 0;
    }
    return 0;
}
} /* anonymous namespace */

static WINAPI void tt_ServiceMain(DWORD argc, LPWSTR *argv)
{
    (void)argc; (void)argv;
    typedef HANDLE (WINAPI *rsch_t)(const WCHAR *, void *, void *);
    typedef BOOL (WINAPI *sss_t)(HANDLE, service_status_fc *);
    static void *rsch_s, *sss_s;
    rsch_t RegisterServiceCtrlHandlerExW_ = (rsch_t)tt_cached_builtin(&rsch_s, "advapi32", "RegisterServiceCtrlHandlerExW");
    sss_t SetServiceStatus_ = (sss_t)tt_cached_builtin(&sss_s, "advapi32", "SetServiceStatus");
    if (!RegisterServiceCtrlHandlerExW_ || !SetServiceStatus_) return;
    HANDLE hstat = RegisterServiceCtrlHandlerExW_((const WCHAR *)u"FontCache", (void *)fntcache_ctrl_handler, &g_fntcache_ctx);
    if (!hstat) return;
    g_fntcache_ctx.hstat.store(hstat, std::memory_order_release);
    service_status_fc ss = { 0x20, 4 /* SERVICE_RUNNING */, 1 /* SERVICE_ACCEPT_STOP */, 0, 0, 0, 0 };
    SetServiceStatus_(hstat, &ss);
}

/* ================================================================== Export tables (27 exports) */

TT_EXPORTS("t2embed", t2embed_mod,
    TT_X(TTCharToUnicode),
    TT_X(TTDeleteEmbeddedFont),
    TT_X(TTEmbedFont),
    TT_X(TTEmbedFontEx),
    TT_X(TTEmbedFontFromFileA),
    TT_X(TTEnableEmbeddingForFacename),
    TT_X(TTGetEmbeddedFontInfo),
    TT_X(TTGetEmbeddingType),
    TT_X(TTGetNewFontName),
    TT_X(TTIsEmbeddingEnabled),
    TT_X(TTIsEmbeddingEnabledForFacename),
    TT_X(TTLoadEmbeddedFont),
    TT_X(TTRunValidationTests),
    TT_X(TTRunValidationTestsEx),
    { "_TTCharToUnicode@24", (void *)tt_TTCharToUnicode },
    { "_TTDeleteEmbeddedFont@12", (void *)tt_TTDeleteEmbeddedFont },
    { "_TTEmbedFont@44", (void *)tt_TTEmbedFont },
    { "_TTEmbedFontFromFileA@52", (void *)tt_TTEmbedFontFromFileA },
    { "_TTEnableEmbeddingForFacename@8", (void *)tt_TTEnableEmbeddingForFacename },
    { "_TTGetEmbeddedFontInfo@28", (void *)tt_TTGetEmbeddedFontInfo },
    { "_TTGetEmbeddingType@8", (void *)tt_TTGetEmbeddingType },
    { "_TTIsEmbeddingEnabled@8", (void *)tt_TTIsEmbeddingEnabled },
    { "_TTIsEmbeddingEnabledForFacename@8", (void *)tt_TTIsEmbeddingEnabledForFacename },
    { "_TTLoadEmbeddedFont@40", (void *)tt_TTLoadEmbeddedFont },
    { "_TTRunValidationTests@8", (void *)tt_TTRunValidationTests })

TT_EXPORTS("fontsub", fontsub_mod,
    TT_X(CreateFontPackage))

TT_EXPORTS("fntcache", fntcache_mod,
    TT_X(ServiceMain))
