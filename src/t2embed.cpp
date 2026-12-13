/*
 * t2embed.dll (11 exports), fontsub.dll (1 export), fntcache.dll (1 export).
 *
 *   - t2embed: TrueType/OpenType font embedding & loading backed by GDI GetFontData,
 *     AddFontMemResourceEx / RemoveFontMemResourceEx, and OS/2 fsType permission checks.
 *   - fontsub: CreateFontPackage (cdecl) font packaging & TTC face extraction.
 *   - fntcache: Windows Font Cache Service entry point (ServiceMain).
 */
#include "titania.h"
#include "ui.h"
#include <atomic>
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
constexpr LONG T2_E_NOTATRUETYPEFONT = 0x000A;
constexpr LONG T2_E_ERRORACCESSINGFONTDATA = 0x000C;
constexpr LONG T2_E_ERRORACCESSINGFACENAME = 0x000D;
constexpr LONG T2_E_READFROMSTREAMFAILED = 0x0002;
constexpr LONG T2_E_WRITETOSTREAMFAILED = 0x0003;
constexpr LONG T2_E_INVALIDPARAM = 0x0101;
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
    std::vector<uint8_t> data;
    std::u16string win_family;
    std::string mac_family;
};

pthread_mutex_t t2_mu = PTHREAD_MUTEX_INITIALIZER;
std::set<embedded_font *> t2_fonts;
std::set<std::string> t2_disabled_faces;

std::string ascii_lower(const char *s)
{
    std::string r;
    if (!s) return r;
    for (; *s; s++) {
        char c = *s;
        if (c >= 'A' && c <= 'Z') c = (char)(c - 'A' + 'a');
        r.push_back(c);
    }
    return r;
}

uint16_t be16(const uint8_t *p) { return (uint16_t)(((uint16_t)p[0] << 8) | p[1]); }
uint32_t be32(const uint8_t *p) { return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3]; }
uint16_t le16(const uint8_t *p) { return (uint16_t)(p[0] | ((uint16_t)p[1] << 8)); }
uint32_t le32(const uint8_t *p) { return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24); }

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

/* Extract a single face from a TrueType Collection ('ttcf') into a standalone SFNT */
bool extract_ttc_face(const uint8_t *src, size_t src_len, unsigned short face_index, std::vector<uint8_t> &out)
{
    if (src_len < 16 || be32(src) != 0x74746366u) return false;
    uint32_t num_fonts = be32(src + 8);
    if (face_index >= num_fonts || (size_t)num_fonts > (src_len - 12) / 4) return false;
    size_t sfnt_off = be32(src + 12 + (size_t)face_index * 4);
    if (sfnt_off > src_len || src_len - sfnt_off < 12) return false;
    uint16_t ntables = be16(src + sfnt_off + 4);
    if (ntables == 0) return false;
    size_t dir_bytes = (size_t)ntables * 16;
    if (dir_bytes > src_len - sfnt_off - 12) return false;
    size_t hdr_size = 12 + dir_bytes;
    uint64_t total = hdr_size;
    for (uint16_t i = 0; i < ntables; i++) {
        const uint8_t *rec = src + sfnt_off + 12 + (size_t)i * 16;
        size_t toff = be32(rec + 8), tlen = be32(rec + 12);
        if (toff > src_len || tlen > src_len - toff) return false;
        uint64_t padded = ((uint64_t)tlen + 3u) & ~3ull;
        total += padded;
        if (total > 64ull * 1024ull * 1024ull) return false;
    }
    out.assign((size_t)total, 0);
    memcpy(out.data(), src + sfnt_off, 12);
    size_t cur = hdr_size;
    for (uint16_t i = 0; i < ntables; i++) {
        const uint8_t *srec = src + sfnt_off + 12 + (size_t)i * 16;
        uint8_t *drec = out.data() + 12 + (size_t)i * 16;
        size_t toff = be32(srec + 8), tlen = be32(srec + 12);
        memcpy(drec, srec, 8); /* tag + checksum */
        uint32_t new_off = (uint32_t)cur;
        drec[8] = (uint8_t)(new_off >> 24); drec[9] = (uint8_t)(new_off >> 16);
        drec[10] = (uint8_t)(new_off >> 8); drec[11] = (uint8_t)new_off;
        memcpy(drec + 12, srec + 12, 4); /* length */
        if (tlen) memcpy(out.data() + cur, src + toff, tlen);
        cur += (size_t)(((uint64_t)tlen + 3u) & ~3ull);
    }
    return true;
}

/* Extract raw SFNT bytes from either raw SFNT or an uncompressed EOT wrapper */
bool extract_sfnt_payload(const std::vector<uint8_t> &raw, const uint8_t **out_ptr, size_t *out_len)
{
    if (is_valid_sfnt(raw.data(), raw.size())) {
        *out_ptr = raw.data();
        *out_len = raw.size();
        return true;
    }
    /* Check EOT header (minimum 82 bytes, MagicNumber 0x504C at offset 34) */
    if (raw.size() >= 82 && le16(raw.data() + 34) == 0x504Cu) {
        uint32_t eot_size = le32(raw.data() + 0);
        uint32_t font_data_size = le32(raw.data() + 4);
        uint32_t ver = le32(raw.data() + 8);
        uint32_t flags = le32(raw.data() + 12);
        if ((flags & 1u) != 0) return false; /* MTX-compressed EOT not supported */
        if (font_data_size < 12 || font_data_size > raw.size()) return false;
        size_t off = 82;
        auto skip_str = [&]() -> bool {
            if (off > raw.size() || raw.size() - off < 2) return false;
            size_t sz = le16(raw.data() + off);
            off += 2;
            if (raw.size() - off < sz || raw.size() - off - sz < 2) return false; /* +2 for Padding */
            off += sz + 2;
            return true;
        };
        /* FamilyName, StyleName, VersionName, FullName (4 strings) */
        for (int i = 0; i < 4; i++) if (!skip_str()) return false;
        if (ver == 0x00020001u || ver == 0x00020002u) {
            if (!skip_str()) return false; /* RootString */
        }
        if (ver == 0x00020002u) {
            if (off > raw.size() || raw.size() - off < 12) return false;
            off += 12;
            if (!skip_str()) return false;
        }
        /* Fallback: if calculated offset doesn't match eot_size - font_data_size, use tail */
        if (off > raw.size() || raw.size() - off < font_data_size || !is_valid_sfnt(raw.data() + off, font_data_size)) {
            if (eot_size >= font_data_size && eot_size <= raw.size() &&
                is_valid_sfnt(raw.data() + (eot_size - font_data_size), font_data_size)) {
                off = eot_size - font_data_size;
            } else if (is_valid_sfnt(raw.data() + (raw.size() - font_data_size), font_data_size)) {
                off = raw.size() - font_data_size;
            } else {
                return false;
            }
        }
        *out_ptr = raw.data() + off;
        *out_len = font_data_size;
        return true;
    }
    return false;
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
    if (!facename || (probe_face && !tt_probe_read_range(facename, 1, &st)) || !*facename) return T2_E_FACENAMEINVALID;
    if (!enabled || !tt_probe_write_range(enabled, sizeof(BOOL), &st)) return T2_E_PBENABLEDINVALID;
    std::string key = ascii_lower(facename);
    tt::ScopedLock g(t2_mu);
    *enabled = t2_disabled_faces.count(key) ? FALSE : TRUE;
    return T2_E_NONE;
}

static WINAPI LONG tt_TTIsEmbeddingEnabledForFacename(LPCSTR facename, BOOL *enabled)
{
    return tt_is_embedding_enabled_facename_impl(facename, enabled, true);
}

static WINAPI LONG tt_TTEnableEmbeddingForFacename(LPCSTR facename, BOOL enable)
{
    NTSTATUS st = 0;
    if (!facename || !tt_probe_read_range(facename, 1, &st) || !*facename) return T2_E_FACENAMEINVALID;
    std::string key = ascii_lower(facename);
    tt::ScopedLock g(t2_mu);
    if (enable) t2_disabled_faces.erase(key);
    else t2_disabled_faces.insert(key);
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

static bool t2_code_ptr_ok(const void *fn)
{
    if (!fn || !tt_mem_readable(fn, 1)) return false;
    struct MBI_ { void *Base, *AllocBase; DWORD AllocProt; SIZE_T Size; DWORD State, Protect, Type; };
    MBI_ mbi = {};
    DWORD err = 0;
    if (tt_virtual_query(fn, &mbi, sizeof mbi, &err) && mbi.State == 0x1000u && (mbi.Protect & 0xF0u) == 0) return false;
    return true;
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
    std::vector<uint8_t> raw;
    uint8_t chunk[8192];
    constexpr size_t MAX_FONT_BYTES = 32u * 1024u * 1024u;
    for (;;) {
        ULONG got = reader(lpvReadStream, chunk, sizeof chunk);
        if (got == 0) break;
        if (got > sizeof chunk || got > MAX_FONT_BYTES - raw.size()) return T2_E_READFROMSTREAMFAILED;
        raw.insert(raw.end(), chunk, chunk + got);
    }
    if (raw.size() < 12) return T2_E_NOTATRUETYPEFONT;

    const uint8_t *sfnt = nullptr;
    size_t sfnt_len = 0;
    if (!extract_sfnt_payload(raw, &sfnt, &sfnt_len)) return T2_E_NOTATRUETYPEFONT;

    ULONG perm = sfnt_embed_type(sfnt, sfnt_len);
    if (perm == EMBED_NOEMBEDDING_) {
        *pulPrivStatus = perm;
        return T2_E_PERMISSIONSINVALID;
    }

    UI("gdi32", AddFontMemResourceEx, HANDLE (WINAPI *)(void *, DWORD, void *, DWORD *));
    if (!AddFontMemResourceEx_) return T2_E_ERRORACCESSINGFONTDATA;

    embedded_font *ef = new (std::nothrow) embedded_font();
    if (!ef) return T2_E_NOFREEMEMORY;
    ef->data.assign(sfnt, sfnt + sfnt_len);
    if (szWinFamilyName && tt_probe_read_range(szWinFamilyName, sizeof(WCHAR), &st)) {
        for (size_t i = 0; i < 64 && szWinFamilyName[i]; i++) ef->win_family.push_back((char16_t)szWinFamilyName[i]);
    }
    if (szMacFamilyName && tt_probe_read_range(szMacFamilyName, 1, &st)) {
        for (size_t i = 0; i < 64 && szMacFamilyName[i]; i++) ef->mac_family.push_back(szMacFamilyName[i]);
    }
    DWORD num_fonts = 0;
    ef->gdi_res = AddFontMemResourceEx_(ef->data.data(), (DWORD)ef->data.size(), nullptr, &num_fonts);
    if (!ef->gdi_res) {
        delete ef;
        return T2_E_NOTATRUETYPEFONT;
    }
    { tt::ScopedLock g(t2_mu); t2_fonts.insert(ef); }
    *phFontReference = (HANDLE)ef;
    *pulPrivStatus = perm;
    *pulStatus = 0;
    return T2_E_NONE;
}

static WINAPI LONG tt_TTDeleteEmbeddedFont(HANDLE hFontReference, ULONG flags, ULONG *status)
{
    (void)flags;
    if (status) {
        NTSTATUS st = 0;
        if (!tt_probe_write_range(status, sizeof(ULONG), &st)) return T2_E_INVALIDPARAM;
        *status = 0;
    }
    embedded_font *ef = nullptr;
    {
        tt::ScopedLock g(t2_mu);
        auto it = t2_fonts.find((embedded_font *)hFontReference);
        if (it == t2_fonts.end()) return T2_E_INVALIDPARAM;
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
    if (!lpfnWriteToStream) return T2_E_WRITETOSTREAMFAILED;

    ULONG perm = EMBED_INSTALLABLE_;
    LONG r = tt_get_embedding_type_impl(hdc, &perm, false);
    if (r != T2_E_NONE) return r;
    *pulPrivStatus = perm;
    *pulStatus = 0;
    if (perm == EMBED_NOEMBEDDING_) return T2_E_PERMISSIONSINVALID;

    UI("gdi32", GetFontData, DWORD (WINAPI *)(HDC, DWORD, DWORD, void *, DWORD));
    if (!GetFontData_) return T2_E_ERRORACCESSINGFONTDATA;
    DWORD sz = GetFontData_(hdc, 0, 0, nullptr, 0);
    if (sz == 0xFFFFFFFFu || sz < 12 || sz > 32u * 1024u * 1024u) return T2_E_NOTATRUETYPEFONT;
    std::vector<uint8_t> buf(sz);
    DWORD got = GetFontData_(hdc, 0, 0, buf.data(), sz);
    if (got == 0xFFFFFFFFu || got < 12) return T2_E_ERRORACCESSINGFONTDATA;

    write_embed_proc_t writer = (write_embed_proc_t)lpfnWriteToStream;
    size_t off = 0;
    while (off < got) {
        ULONG chunk = (ULONG)((got - off) > 8192 ? 8192 : (got - off));
        ULONG w = writer(lpvWriteStream, buf.data() + off, chunk);
        if (w == 0 || w > chunk) return T2_E_WRITETOSTREAMFAILED;
        off += w;
    }
    return T2_E_NONE;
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
    if (!szFontFileName || !tt_probe_read_range(szFontFileName, 1, &st) || !*szFontFileName) return T2_E_INVALIDPARAM;
    if (!pulPrivStatus || !tt_probe_write_range(pulPrivStatus, sizeof(ULONG), &st)) return T2_E_PERMISSIONSINVALID;
    if (!pulStatus || !tt_probe_write_range(pulStatus, sizeof(ULONG), &st)) return T2_E_INVALIDPARAM;
    if (!lpfnWriteToStream) return T2_E_WRITETOSTREAMFAILED;

    UI("kernel32", CreateFileA, HANDLE (WINAPI *)(LPCSTR, DWORD, DWORD, void *, DWORD, DWORD, HANDLE));
    UI("kernel32", GetFileSize, DWORD (WINAPI *)(HANDLE, DWORD *));
    UI("kernel32", ReadFile, BOOL (WINAPI *)(HANDLE, void *, DWORD, DWORD *, void *));
    UI("kernel32", CloseHandle, BOOL (WINAPI *)(HANDLE));
    if (!CreateFileA_ || !GetFileSize_ || !ReadFile_ || !CloseHandle_) return T2_E_ERRORACCESSINGFONTDATA;

    HANDLE hf = CreateFileA_(szFontFileName, 0x80000000u /* GENERIC_READ */, 1 /* FILE_SHARE_READ */, nullptr, 3 /* OPEN_EXISTING */, 0, nullptr);
    if (!hf || hf == (HANDLE)(LONG_PTR)-1) return T2_E_ERRORACCESSINGFONTDATA;
    DWORD hi = 0;
    DWORD fsz = GetFileSize_(hf, &hi);
    if (hi != 0 || fsz == 0xFFFFFFFFu || fsz < 12 || fsz > 32u * 1024u * 1024u) {
        CloseHandle_(hf);
        return T2_E_NOTATRUETYPEFONT;
    }
    std::vector<uint8_t> buf(fsz);
    DWORD rd = 0;
    BOOL ok = ReadFile_(hf, buf.data(), fsz, &rd, nullptr);
    CloseHandle_(hf);
    if (!ok || rd < 12) return T2_E_ERRORACCESSINGFONTDATA;
    buf.resize(rd);
    if (!is_valid_sfnt(buf.data(), buf.size())) return T2_E_NOTATRUETYPEFONT;

    const uint8_t *out_ptr = buf.data();
    size_t out_len = buf.size();
    std::vector<uint8_t> face;
    if (be32(buf.data()) == 0x74746366u) {
        if (!extract_ttc_face(buf.data(), buf.size(), usTTCIndex, face)) return T2_E_NOTATRUETYPEFONT;
        out_ptr = face.data();
        out_len = face.size();
    }

    ULONG perm = sfnt_embed_type(out_ptr, out_len);
    *pulPrivStatus = perm;
    *pulStatus = 0;
    if (perm == EMBED_NOEMBEDDING_) return T2_E_PERMISSIONSINVALID;

    write_embed_proc_t writer = (write_embed_proc_t)lpfnWriteToStream;
    size_t off = 0;
    while (off < out_len) {
        ULONG chunk = (ULONG)((out_len - off) > 8192 ? 8192 : (out_len - off));
        ULONG w = writer(lpvWriteStream, (void *)(out_ptr + off), chunk);
        if (w == 0 || w > chunk) return T2_E_WRITETOSTREAMFAILED;
        off += w;
    }
    return T2_E_NONE;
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
    if (!lpfnReadFromStream) return T2_E_READFROMSTREAMFAILED;
    *pulPrivStatus = 0;
    *pulStatus = 0;

    read_embed_proc_t reader = (read_embed_proc_t)lpfnReadFromStream;
    std::vector<uint8_t> raw;
    uint8_t chunk[8192];
    constexpr size_t MAX_FONT_BYTES = 32u * 1024u * 1024u;
    for (;;) {
        ULONG got = reader(lpvReadStream, chunk, sizeof chunk);
        if (got == 0) break;
        if (got > sizeof chunk || got > MAX_FONT_BYTES - raw.size()) return T2_E_READFROMSTREAMFAILED;
        raw.insert(raw.end(), chunk, chunk + got);
    }
    if (raw.size() < 12) return T2_E_NOTATRUETYPEFONT;

    const uint8_t *sfnt = nullptr;
    size_t sfnt_len = 0;
    if (!extract_sfnt_payload(raw, &sfnt, &sfnt_len)) return T2_E_NOTATRUETYPEFONT;
    *pulPrivStatus = sfnt_embed_type(sfnt, sfnt_len);
    *pulStatus = 0;
    return T2_E_NONE;
}

static WINAPI LONG tt_TTGetNewFontName(HANDLE *phFontReference, LPWSTR wzWinFamilyName, LONG cchMaxWinName,
    LPSTR szMacFamilyName, LONG cchMaxMacName)
{
    NTSTATUS st = 0;
    if (!phFontReference || !tt_probe_read_range(phFontReference, sizeof(HANDLE), &st)) return T2_E_INVALIDPARAM;
    std::u16string wname;
    std::string mname;
    {
        tt::ScopedLock g(t2_mu);
        auto it = t2_fonts.find((embedded_font *)(*phFontReference));
        if (it == t2_fonts.end()) return T2_E_INVALIDPARAM;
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
    if (!src || src_len < 12 || src_len > 64u * 1024u * 1024u || !tt_probe_read_range(src, src_len, &st)) return FS_ERR_GENERIC;
    if (!dest || !tt_probe_write_range(dest, sizeof(*dest), &st)) return FS_ERR_GENERIC;
    if (!dest_len || !tt_probe_write_range(dest_len, sizeof(*dest_len), &st)) return FS_ERR_GENERIC;
    if (!written || !tt_probe_write_range(written, sizeof(*written), &st)) return FS_ERR_GENERIC;
    if (!allocproc_p || !reallocproc_p || !freeproc_p) return FS_ERR_GENERIC;
    if (!is_valid_sfnt(src, src_len)) return FS_ERR_GENERIC;

    const uint8_t *pkg_src = src;
    size_t pkg_len = src_len;
    std::vector<uint8_t> extracted;
    if ((flags & 0x0004u /* TTFCFP_FLAGS_TTC */) && be32(src) == 0x74746366u) {
        if (!extract_ttc_face(src, src_len, face_index, extracted)) return FS_ERR_GENERIC;
        pkg_src = extracted.data();
        pkg_len = extracted.size();
    }

    cfp_alloc_t allocfn = (cfp_alloc_t)allocproc_p;
    unsigned char *out = (unsigned char *)allocfn(pkg_len);
    if (!out) return FS_ERR_MEM;
    memcpy(out, pkg_src, pkg_len);
    *dest = out;
    *dest_len = (ULONG)pkg_len;
    *written = (ULONG)pkg_len;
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
WINAPI DWORD fntcache_ctrl_handler(DWORD ctrl, DWORD ev_type, void *ev_data, void *ctx_p)
{
    (void)ev_type; (void)ev_data;
    fntcache_ctx *ctx = (fntcache_ctx *)ctx_p;
    HANDLE hstat = ctx ? ctx->hstat.load(std::memory_order_acquire) : nullptr;
    UI("advapi32", SetServiceStatus, BOOL (WINAPI *)(HANDLE, service_status_fc *));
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
    UI("advapi32", RegisterServiceCtrlHandlerExW, HANDLE (WINAPI *)(const WCHAR *, void *, void *));
    UI("advapi32", SetServiceStatus, BOOL (WINAPI *)(HANDLE, service_status_fc *));
    if (!RegisterServiceCtrlHandlerExW_ || !SetServiceStatus_) return;
    static fntcache_ctx *ctx = new (std::nothrow) fntcache_ctx();
    if (!ctx) return;
    HANDLE hstat = RegisterServiceCtrlHandlerExW_((const WCHAR *)u"FontCache", (void *)fntcache_ctrl_handler, ctx);
    if (!hstat) return;
    ctx->hstat.store(hstat, std::memory_order_release);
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
