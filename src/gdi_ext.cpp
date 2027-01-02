/*
 * gdi_ext.cpp: additional gdi32.dll exports — color spaces & ICM profiles, scalable font
 * resources, aspect ratio filter, EMF pixel format, DEVMODEA->DEVMODEW conversion, spool
 * file handles, GdiGetCodePage, font/glyph info queries, MirrorRgn, virtual resolution,
 * magic colors, and pfnRealizePalette/pfnSelectPalette data exports.
 */
#include "titania.h"
#include "gdi_internal.h"
#include "user.h"
#include <pthread.h>
#include <sys/stat.h>
#include <string>
#include <unordered_map>
#include <vector>
#include "util/close_error.h"
#include "util/code_ptr.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/host_io.h"
#include "util/lru_map.h"
#include "util/str_conv.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include "util/sysv_lock.h"

namespace {

template <class F> F g_fn(void **slot, const char *dll, const char *name)
{
    return (F)tt_cached_builtin(slot, dll, name);
}

bool valid_dc(HDC hdc)
{
    if (!hdc) return false;
    typedef DWORD (WINAPI *got_t)(HANDLE);
    static void *slot_;
    auto fn = g_fn<got_t>(&slot_, "gdi32", "GetObjectType");
    DWORD t = fn ? fn(hdc) : 0;
    return t == 3 /* OBJ_DC */ || t == 10 /* OBJ_MEMDC */ || t == 4 /* OBJ_METADC */ || t == 12 /* OBJ_ENHMETADC */;
}

struct CIEXYZ_ { LONG ciexyzX, ciexyzY, ciexyzZ; };
struct CIEXYZTRIPLE_ { CIEXYZ_ ciexyzRed, ciexyzGreen, ciexyzBlue; };

struct LOGCOLORSPACEA_ {
    DWORD lcsSignature;
    DWORD lcsVersion;
    DWORD lcsSize;
    LONG lcsCSType;
    LONG lcsIntent;
    CIEXYZTRIPLE_ lcsEndpoints;
    DWORD lcsGammaRed;
    DWORD lcsGammaGreen;
    DWORD lcsGammaBlue;
    char lcsFilename[260];
};
struct LOGCOLORSPACEW_ {
    DWORD lcsSignature;
    DWORD lcsVersion;
    DWORD lcsSize;
    LONG lcsCSType;
    LONG lcsIntent;
    CIEXYZTRIPLE_ lcsEndpoints;
    DWORD lcsGammaRed;
    DWORD lcsGammaGreen;
    DWORD lcsGammaBlue;
    WCHAR lcsFilename[260];
};
static_assert(sizeof(LOGCOLORSPACEA_) == 328 && sizeof(LOGCOLORSPACEW_) == 588, "LOGCOLORSPACE layout");

constexpr DWORD LCS_SIGNATURE_ = 0x50534F43u; /* 'PSOC' */

struct color_space_obj {
    uint32_t magic = 0x43535043u; /* "CSPC" */
    bool stock = false;
    LOGCOLORSPACEW_ lcs = {};
};

struct spool_handle_obj {
    uint32_t magic = 0x53504F4Cu; /* "SPOL" */
    std::u16string printer;
    std::u16string doc;
    std::vector<uint8_t> devmode_bytes;
};

struct virt_res {
    DWORD horz_res, vert_res, horz_size, vert_size;
};

pthread_mutex_t gdi_ext_lock = PTHREAD_MUTEX_INITIALIZER;
color_space_obj stock_srgb_cs = []() {
    color_space_obj o{};
    o.stock = true;
    o.lcs.lcsSignature = LCS_SIGNATURE_;
    o.lcs.lcsVersion = 0x400;
    o.lcs.lcsSize = sizeof(LOGCOLORSPACEW_);
    o.lcs.lcsCSType = 0x73524742; /* LCS_sRGB */
    o.lcs.lcsIntent = 4;          /* LCS_GM_IMAGES */
    return o;
}();
std::unordered_map<HANDLE, color_space_obj *> cs_table;
std::unordered_map<HDC, HANDLE> dc_cs_map;
std::unordered_map<HDC, std::u16string> dc_icm_profile;
std::unordered_map<HANDLE, spool_handle_obj *> spool_table;
std::unordered_map<HDC, virt_res> dc_virt_res;
std::unordered_map<HDC, void *> g_dc_pldc;   /* vSetPldc / pldcGet */
tt::LruMap<HGDIOBJ, HANDLE> g_obj_owners;
uint32_t g_gdi_ext_has_dc = 0;
uint32_t g_gdi_ext_has_obj = 0;
DWORD g_magic_colors[10] = {};
int32_t g_eudc_enabled = 1;
HANDLE g_gdi_hinst = nullptr;

void lcs_a_to_w(const LOGCOLORSPACEA_ &a, LOGCOLORSPACEW_ &w)
{
    memset(&w, 0, sizeof w);
    w.lcsSignature = a.lcsSignature;
    w.lcsVersion = a.lcsVersion;
    w.lcsSize = sizeof(LOGCOLORSPACEW_);
    w.lcsCSType = a.lcsCSType;
    w.lcsIntent = a.lcsIntent;
    w.lcsEndpoints = a.lcsEndpoints;
    w.lcsGammaRed = a.lcsGammaRed;
    w.lcsGammaGreen = a.lcsGammaGreen;
    w.lcsGammaBlue = a.lcsGammaBlue;
    typedef int (WINAPI *m2w_t)(UINT, DWORD, const char *, int, WCHAR *, int);
    static void *slot_;
    auto fn = g_fn<m2w_t>(&slot_, "kernel32", "MultiByteToWideChar");
    if (fn) {
        size_t len = strnlen(a.lcsFilename, 260);
        if (len) {
            int n = fn(0, 0, a.lcsFilename, (int)len, w.lcsFilename, 259);
            if (n >= 0 && n < 260) w.lcsFilename[n] = 0;
        }
    }
}

void lcs_w_to_a(const LOGCOLORSPACEW_ &w, LOGCOLORSPACEA_ &a)
{
    memset(&a, 0, sizeof a);
    a.lcsSignature = w.lcsSignature;
    a.lcsVersion = w.lcsVersion;
    a.lcsSize = sizeof(LOGCOLORSPACEA_);
    a.lcsCSType = w.lcsCSType;
    a.lcsIntent = w.lcsIntent;
    a.lcsEndpoints = w.lcsEndpoints;
    a.lcsGammaRed = w.lcsGammaRed;
    a.lcsGammaGreen = w.lcsGammaGreen;
    a.lcsGammaBlue = w.lcsGammaBlue;
    typedef int (WINAPI *w2m_t)(UINT, DWORD, const WCHAR *, int, char *, int, const char *, BOOL *);
    static void *slot_;
    auto fn = g_fn<w2m_t>(&slot_, "kernel32", "WideCharToMultiByte");
    if (fn) {
        size_t len = 0;
        while (len < 260 && w.lcsFilename[len]) len++;
        if (len) {
            int n = fn(0, 0, w.lcsFilename, (int)len, a.lcsFilename, 259, nullptr, nullptr);
            if (n >= 0 && n < 260) a.lcsFilename[n] = 0;
        }
    }
}

std::u16string acp_to_u16(const char *s)
{
    if (!s || !s[0]) return u"";
    typedef int (WINAPI *m2w_t)(UINT, DWORD, const char *, int, WCHAR *, int);
    static void *slot_;
    auto fn = g_fn<m2w_t>(&slot_, "kernel32", "MultiByteToWideChar");
    if (!fn) return u"";
    int n = fn(0, 0, s, -1, nullptr, 0);
    if (n <= 1) return u"";
    std::u16string out((size_t)(n - 1), u'\0');
    fn(0, 0, s, -1, (WCHAR *)&out[0], n);
    return out;
}

std::string u16_to_acp(const std::u16string &s)
{
    if (s.empty()) return "";
    typedef int (WINAPI *w2m_t)(UINT, DWORD, const WCHAR *, int, char *, int, const char *, BOOL *);
    static void *slot_;
    auto fn = g_fn<w2m_t>(&slot_, "kernel32", "WideCharToMultiByte");
    if (!fn) return "";
    int n = fn(0, 0, (const WCHAR *)s.data(), (int)s.size(), nullptr, 0, nullptr, nullptr);
    if (n <= 0) return "";
    std::string out((size_t)n, '\0');
    fn(0, 0, (const WCHAR *)s.data(), (int)s.size(), &out[0], n, nullptr, nullptr);
    return out;
}

} // namespace

/* ---- Color Space APIs ---- */

static inline bool valid_lcs_intent(DWORD intent)
{
    /* Win11 26100: 0 (default) or a single LCS_GM_* intent bit (1/2/4/8). */
    return intent == 0 || intent == 1 || intent == 2 || intent == 4 || intent == 8;
}

static WINAPI HANDLE tt_CreateColorSpaceW(const LOGCOLORSPACEW_ *lplcs)
{
    LOGCOLORSPACEW_ lcs;
    if (!lplcs || !tt_peek_copy(&lcs, lplcs, sizeof(lcs)) ||
        lcs.lcsSignature != LCS_SIGNATURE_ || lcs.lcsSize != sizeof(LOGCOLORSPACEW_) ||
        !valid_lcs_intent(lcs.lcsIntent)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    color_space_obj *cs = new (std::nothrow) color_space_obj();
    if (!cs) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    cs->lcs = lcs;
    bool tracked = false;
    {
        tt::SysvScopedLock l(gdi_ext_lock);
        if (tt::try_hash_insert_probe(cs_table)) {
            cs_table.emplace((HANDLE)cs, cs);
            tracked = true;
        }
    }
    if (!tracked) {
        delete cs;
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    tt_set_last_error(0);
    return (HANDLE)cs;
}

static WINAPI HANDLE tt_CreateColorSpaceA(const LOGCOLORSPACEA_ *lplcs)
{
    LOGCOLORSPACEA_ a;
    if (!lplcs || !tt_peek_copy(&a, lplcs, sizeof(a)) ||
        a.lcsSignature != LCS_SIGNATURE_ || a.lcsSize != sizeof(LOGCOLORSPACEA_) ||
        !valid_lcs_intent(a.lcsIntent)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    LOGCOLORSPACEW_ w = {};
    lcs_a_to_w(a, w);
    return tt_CreateColorSpaceW(&w);
}

static WINAPI BOOL tt_DeleteColorSpace(HANDLE hcs)
{
    if (!hcs || hcs == (HANDLE)&stock_srgb_cs) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    color_space_obj *obj = nullptr;
    {
        tt::SysvScopedLock l(gdi_ext_lock);
        auto it = cs_table.find(hcs);
        if (it == cs_table.end()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        obj = it->second;
        cs_table.erase(it);
        for (auto &kv : dc_cs_map)
            if (kv.second == hcs) kv.second = (HANDLE)&stock_srgb_cs;
    }
    tt::kill_magic(obj->magic);
    delete obj;
    tt_set_last_error(0);
    return TRUE;
}

static inline HDC norm_dc(HDC h) { return (HDC)(uintptr_t)(uint32_t)(uintptr_t)h; }

static WINAPI HANDLE tt_GetColorSpace(HDC hdc)
{
    if (!valid_dc(hdc)) { tt_set_last_error(ERROR_INVALID_HANDLE); return nullptr; }
    tt::ScopedLock l(gdi_ext_lock);
    auto it = dc_cs_map.find(norm_dc(hdc));
    return (it != dc_cs_map.end() && it->second) ? it->second : (HANDLE)&stock_srgb_cs;
}

static WINAPI HANDLE tt_SetColorSpace(HDC hdc, HANDLE hcs)
{
    if (!valid_dc(hdc) || !hcs) { tt_set_last_error(ERROR_INVALID_HANDLE); return nullptr; }
    tt::SysvScopedLock l(gdi_ext_lock);
    if (hcs != (HANDLE)&stock_srgb_cs && !cs_table.count(hcs)) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return nullptr;
    }
    HDC key = norm_dc(hdc);
    auto it = dc_cs_map.find(key);
    HANDLE prev = (it != dc_cs_map.end()) ? it->second : (HANDLE)&stock_srgb_cs;
    if (it != dc_cs_map.end()) {
        it->second = hcs;
    } else {
        if (!tt::try_hash_insert_probe(dc_cs_map)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return nullptr;
        }
        dc_cs_map.emplace(key, hcs);
    }
    __atomic_store_n(&g_gdi_ext_has_dc, 1u, __ATOMIC_RELEASE);
    return prev;
}

extern "C" HANDLE tt_gdi_get_colorspace(HDC hdc)
{
    if (!__atomic_load_n(&g_gdi_ext_has_dc, __ATOMIC_ACQUIRE)) return (HANDLE)&stock_srgb_cs;
    tt::SysvScopedLock l(gdi_ext_lock);
    auto it = dc_cs_map.find(norm_dc(hdc));
    return (it != dc_cs_map.end() && it->second) ? it->second : (HANDLE)&stock_srgb_cs;
}

extern "C" HANDLE tt_gdi_select_colorspace_if_valid(HDC hdc, HANDLE hcs)
{
    if (!hcs) return nullptr;
    tt::SysvScopedLock l(gdi_ext_lock);
    if (hcs != (HANDLE)&stock_srgb_cs && !cs_table.count(hcs)) return nullptr;
    HDC key = norm_dc(hdc);
    auto it = dc_cs_map.find(key);
    HANDLE prev = (it != dc_cs_map.end()) ? it->second : (HANDLE)&stock_srgb_cs;
    if (it != dc_cs_map.end()) {
        it->second = hcs;
    } else {
        if (!tt::try_hash_insert_probe(dc_cs_map)) return nullptr;
        dc_cs_map.emplace(key, hcs);
    }
    __atomic_store_n(&g_gdi_ext_has_dc, 1u, __ATOMIC_RELEASE);
    return prev;
}

extern "C" void tt_gdi_ext_dc_erase(HDC hdc)
{
    if (!__atomic_load_n(&g_gdi_ext_has_dc, __ATOMIC_ACQUIRE) &&
        !__atomic_load_n(&g_gdi_ext_has_obj, __ATOMIC_ACQUIRE))
        return;
    HDC key = norm_dc(hdc);
    tt::SysvScopedLock l(gdi_ext_lock);
    dc_cs_map.erase(key);
    dc_icm_profile.erase(key);
    dc_virt_res.erase(key);
    g_dc_pldc.erase(hdc);   /* a reused HDC value must not inherit the old DC's pointer */
    g_obj_owners.erase((HGDIOBJ)hdc);
    if (dc_cs_map.empty() && dc_icm_profile.empty() && dc_virt_res.empty() && g_dc_pldc.empty())
        __atomic_store_n(&g_gdi_ext_has_dc, 0u, __ATOMIC_RELEASE);
    if (g_obj_owners.empty())
        __atomic_store_n(&g_gdi_ext_has_obj, 0u, __ATOMIC_RELEASE);
}

extern "C" void tt_gdi_ext_obj_erase(HGDIOBJ obj)
{
    if (!obj || !__atomic_load_n(&g_gdi_ext_has_obj, __ATOMIC_ACQUIRE)) return;
    tt::SysvScopedLock l(gdi_ext_lock);
    g_obj_owners.erase(obj);
    if (g_obj_owners.empty())
        __atomic_store_n(&g_gdi_ext_has_obj, 0u, __ATOMIC_RELEASE);
}

static WINAPI BOOL tt_GetLogColorSpaceW(HANDLE hcs, LOGCOLORSPACEW_ *lpBuffer, DWORD nSize)
{
    if (nSize < sizeof(LOGCOLORSPACEW_)) {
        tt_set_last_error(122 /* ERROR_INSUFFICIENT_BUFFER */);
        return FALSE;
    }
    if (!hcs || !lpBuffer || !tt_mem_writable(lpBuffer, sizeof(LOGCOLORSPACEW_))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    LOGCOLORSPACEW_ lcs = stock_srgb_cs.lcs;
    if (hcs != (HANDLE)&stock_srgb_cs) {
        tt::SysvScopedLock l(gdi_ext_lock);
        auto it = cs_table.find(hcs);
        if (it == cs_table.end()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        lcs = it->second->lcs;
    }
    *lpBuffer = lcs;   /* after the lock: the buffer can go away at any moment */
    return TRUE;
}

static WINAPI BOOL tt_GetLogColorSpaceA(HANDLE hcs, LOGCOLORSPACEA_ *lpBuffer, DWORD nSize)
{
    if (nSize < sizeof(LOGCOLORSPACEA_)) {
        tt_set_last_error(122 /* ERROR_INSUFFICIENT_BUFFER */);
        return FALSE;
    }
    if (!hcs || !lpBuffer || !tt_mem_writable(lpBuffer, sizeof(LOGCOLORSPACEA_))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    LOGCOLORSPACEW_ w = {};
    if (!tt_GetLogColorSpaceW(hcs, &w, sizeof w)) return FALSE;
    lcs_w_to_a(w, *lpBuffer);
    return TRUE;
}

/* ---- ICM Profile APIs ---- */

typedef int (WINAPI *ICMENUMPROCW_)(LPWSTR, LPARAM);
typedef int (WINAPI *ICMENUMPROCA_)(LPSTR, LPARAM);

static WINAPI BOOL tt_SetICMProfileW(HDC hdc, LPWSTR lpFileName)
{
    std::u16string name;
    bool oom = false;
    if (!lpFileName || !tt_peek_guest_wstr(lpFileName, name, false, &oom)) {
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (name.empty() || name.size() >= (size_t)UINT32_MAX) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!valid_dc(hdc)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    tt::SysvScopedLock l(gdi_ext_lock);
    HDC key = norm_dc(hdc);
    auto it = dc_icm_profile.find(key);
    if (it != dc_icm_profile.end()) {
        it->second = std::move(name);
    } else {
        if (!tt::try_hash_insert_probe(dc_icm_profile)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        dc_icm_profile.emplace(key, std::move(name));
    }
    __atomic_store_n(&g_gdi_ext_has_dc, 1u, __ATOMIC_RELEASE);
    return TRUE;
}

static WINAPI BOOL tt_SetICMProfileA(HDC hdc, LPSTR lpFileName)
{
    std::string s;
    bool oom = false;
    if (!lpFileName || !tt_peek_guest_astr(lpFileName, s, false, &oom)) {
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (s.empty() || s.size() >= (size_t)UINT32_MAX) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!valid_dc(hdc)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    std::u16string w = acp_to_u16(s.c_str());
    return tt_SetICMProfileW(hdc, (LPWSTR)w.c_str());
}

static WINAPI int tt_EnumICMProfilesW(HDC hdc, ICMENUMPROCW_ proc, LPARAM param)
{
    if (!valid_dc(hdc) || !tt_code_callable((const void *)proc)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return -1; }
    WCHAR *buf = nullptr;
    {
        std::u16string prof;
        {
            tt::SysvScopedLock l(gdi_ext_lock);
            auto it = dc_icm_profile.find(norm_dc(hdc));
            if (it != dc_icm_profile.end()) prof = it->second;
        }
        if (prof.empty()) return -1;
        buf = (WCHAR *)tt_heap_alloc((prof.size() + 1) * sizeof(WCHAR), false);
        if (!buf) return -1;
        memcpy(buf, prof.data(), prof.size() * sizeof(WCHAR));
        buf[prof.size()] = 0;
    }
    tt::UnwindUndo u_buf(buf, tt_heap_free);
    int r;
    { tt::AppCall app; r = proc(buf, param); }
    u_buf.end();
    tt_heap_free(buf);
    return r;
}

static WINAPI int tt_EnumICMProfilesA(HDC hdc, ICMENUMPROCA_ proc, LPARAM param)
{
    if (!valid_dc(hdc) || !tt_code_callable((const void *)proc)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return -1; }
    char *buf = nullptr;
    {
        std::u16string prof;
        {
            tt::SysvScopedLock l(gdi_ext_lock);
            auto it = dc_icm_profile.find(norm_dc(hdc));
            if (it != dc_icm_profile.end()) prof = it->second;
        }
        if (prof.empty()) return -1;
        std::string a = u16_to_acp(prof);
        buf = (char *)tt_heap_alloc(a.size() + 1, false);
        if (!buf) return -1;
        memcpy(buf, a.data(), a.size());
        buf[a.size()] = 0;
    }
    tt::UnwindUndo u_buf(buf, tt_heap_free);
    int r;
    { tt::AppCall app; r = proc(buf, param); }
    u_buf.end();
    tt_heap_free(buf);
    return r;
}

static WINAPI BOOL tt_UpdateICMRegKeyW(DWORD reserved, LPWSTR lpszCMID, LPWSTR lpszFileName, UINT command)
{
    (void)reserved; (void)lpszCMID; (void)lpszFileName; (void)command;
    /* Obsolete since Windows Vista: Windows 11 always fails with ERROR_NOT_SUPPORTED. */
    tt_set_last_error(ERROR_NOT_SUPPORTED);
    return FALSE;
}

static WINAPI BOOL tt_UpdateICMRegKeyA(DWORD reserved, LPSTR lpszCMID, LPSTR lpszFileName, UINT command)
{
    (void)reserved; (void)lpszCMID; (void)lpszFileName; (void)command;
    tt_set_last_error(ERROR_NOT_SUPPORTED);
    return FALSE;
}

/* ---- Scalable Font Resource, Escape, Aspect Ratio, EMF Pixel Format ---- */

static WINAPI BOOL tt_CreateScalableFontResourceW(DWORD fdwHidden, LPCWSTR lpszFontRes, LPCWSTR lpszFontFile, LPCWSTR lpszCurrentPath)
{
    if (!lpszFontRes || !lpszFontFile) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::u16string res_str, file_str, cur_str;
    if (!tt_read_guest_wstr(lpszFontRes, res_str) ||
        !tt_read_guest_wstr(lpszFontFile, file_str) ||
        !tt_read_guest_wstr(lpszCurrentPath, cur_str, SIZE_MAX, true)) {
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    if (res_str.empty() || file_str.empty()) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::u16string src_path;
    if (!cur_str.empty()) {
        src_path = cur_str;
        char16_t last = src_path.back();
        char16_t first = file_str[0];
        if (last != u'\\' && last != u'/' && first != u'\\' && first != u'/') src_path.push_back(u'\\');
        else if ((last == u'\\' || last == u'/') && (first == u'\\' || first == u'/')) src_path.pop_back();
        src_path += file_str;
    } else {
        src_path = file_str;
    }
    tt::U8 src_u8((const WCHAR *)src_path.c_str());
    char *unix_src = tt_win_to_unix(src_u8.c_str());
    struct stat st = {};
    bool exists = unix_src && !stat(unix_src, &st) && S_ISREG(st.st_mode);
    free(unix_src);
    if (!exists) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    typedef HANDLE (WINAPI *cf_t)(LPCWSTR, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
    typedef BOOL (WINAPI *ch_t)(HANDLE);
    static void *s1, *s3;
    auto pCf = g_fn<cf_t>(&s1, "kernel32", "CreateFileW");
    auto pCh = g_fn<ch_t>(&s3, "kernel32", "CloseHandle");
    if (!pCf || !pCh) return FALSE;
    HANDLE h = pCf((LPCWSTR)res_str.c_str(), 0x40000000u /* GENERIC_WRITE */, 0, nullptr, 1 /* CREATE_NEW */, 0x80 /* FILE_ATTRIBUTE_NORMAL */, nullptr);
    if (h == (HANDLE)(intptr_t)-1) return FALSE;
    /* Minimal MZ/FOT header referencing font file path */
    uint8_t hdr[64] = { 'M', 'Z', (uint8_t)(fdwHidden ? 1 : 0), 0, 'F', 'O', 'T', 0 };
    DWORD written = 0;
    const bool ok = tt_file_write_host(h, hdr, sizeof hdr, &written, nullptr) && tt_file_write_host(h, src_u8.c_str(), (DWORD)strlen(src_u8.c_str()) + 1, &written, nullptr);
    const DWORD e = ok ? tt_handle_close_error(h) : tt_get_last_error();
    pCh(h);
    if (e) tt_set_last_error(e);
    return ok && !e;
}

static WINAPI BOOL tt_CreateScalableFontResourceA(DWORD fdwHidden, LPCSTR lpszFontRes, LPCSTR lpszFontFile, LPCSTR lpszCurrentPath)
{
    if (!lpszFontRes || !lpszFontFile) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::string ra, fa, pa;
    if (!tt_read_guest_astr(lpszFontRes, ra) ||
        !tt_read_guest_astr(lpszFontFile, fa) ||
        !tt_read_guest_astr(lpszCurrentPath, pa, SIZE_MAX, true)) {
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    std::u16string r, f, p;
    tt_acp_to_u16(ra, r);
    tt_acp_to_u16(fa, f);
    if (lpszCurrentPath) tt_acp_to_u16(pa, p);
    return tt_CreateScalableFontResourceW(fdwHidden, (LPCWSTR)r.c_str(), (LPCWSTR)f.c_str(), lpszCurrentPath ? (LPCWSTR)p.c_str() : nullptr);
}

static WINAPI int tt_DrawEscape(HDC hdc, int iEscape, int cjIn, LPCSTR lpIn)
{
    (void)cjIn; (void)lpIn;
    if (!valid_dc(hdc)) return -1;
    if (iEscape == 8 /* QUERYESCSUPPORT */) return 0;
    return 0;
}

static WINAPI int tt_NamedEscape(HDC hdc, LPCWSTR pDriver, int iEscape, int cjIn, const char *lpszInData, int cjOut, char *lpszOutData)
{
    (void)iEscape; (void)cjIn; (void)lpszInData; (void)cjOut; (void)lpszOutData;
    if (!valid_dc(hdc)) { tt_set_last_error(ERROR_INVALID_HANDLE); return 0; }
    if (!pDriver || !tt_mem_readable(pDriver, sizeof(WCHAR)) || !pDriver[0]) return -1;
    return 0;
}

extern "C" WINAPI bool tt_mf_has_mapper_flags(void);

static WINAPI BOOL tt_GetAspectRatioFilterEx(HDC hdc, SIZE *lpsize)
{
    if (!hdc || !lpsize || !tt_mem_writable(lpsize, sizeof(SIZE))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    typedef DWORD (WINAPI *smf_t)(HDC, DWORD);
    static void *smf_slot_;
    auto pSmf = g_fn<smf_t>(&smf_slot_, "gdi32", "SetMapperFlags");
    DWORD flags = 0;
    {
        gdi_guard g;
        gdi_dc *dc = gdi_get_dc(hdc);
        if (!dc) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        if (tt_mf_has_mapper_flags() && pSmf) {
            /* Read per-DC mapper_flags atomically under recursive gdi_lock via canonical HDC without recording a metafile entry. */
            HDC canon = (HDC)dc->handle;
            gdi_mf *saved_mf = dc->mf;
            dc->mf = nullptr;
            DWORD old = pSmf(canon, 0);
            if (old != (DWORD)-1) {
                flags = old;
                if (old != 0) pSmf(canon, old);
                else tt_mf_dc_erase(canon);
            }
            dc->mf = saved_mf;
        }
    }
    lpsize->cx = (flags & 1u /* ASPECT_FILTERING */) ? 1 : 0;
    lpsize->cy = (flags & 1u /* ASPECT_FILTERING */) ? 1 : 0;
    return TRUE;
}

static WINAPI UINT tt_GetEnhMetaFilePixelFormat(HANDLE hemf, UINT cbBuffer, void *ppfd)
{
    if (!hemf) { tt_set_last_error(ERROR_INVALID_HANDLE); return (UINT)-1; }
    struct EMH_ {
        DWORD iType, nSize;
        RECT rclBounds, rclFrame;
        DWORD dSignature, nVersion, nBytes, nRecords;
        WORD nHandles, sReserved;
        DWORD nDescription, offDescription, nPalEntries;
        SIZE szlDevice, szlMillimeters;
        DWORD cbPixelFormat, offPixelFormat, bOpenGL;
    };
    typedef UINT (WINAPI *gh_t)(HANDLE, UINT, void *);
    static void *slot_;
    auto pGh = g_fn<gh_t>(&slot_, "gdi32", "GetEnhMetaFileHeader");
    EMH_ hdr = {};
    if (!pGh || !pGh(hemf, sizeof hdr, &hdr)) return (UINT)-1;
    if (hdr.cbPixelFormat == 0) return 0;
    if (ppfd && cbBuffer >= hdr.cbPixelFormat)
        (void)tt_poke_zero(ppfd, hdr.cbPixelFormat);
    return hdr.cbPixelFormat;
}

/* ---- Internal / Undocumented gdi32 APIs ---- */

static WINAPI BOOL tt_EnableEUDC(BOOL enable)
{
    __atomic_store_n(&g_eudc_enabled, enable ? 1 : 0, __ATOMIC_RELEASE);
    return TRUE;
}

static WINAPI BOOL tt_FontIsLinked(HDC hdc)
{
    if (!valid_dc(hdc)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!__atomic_load_n(&g_eudc_enabled, __ATOMIC_ACQUIRE))
        return FALSE;
    typedef int (WINAPI *gtfw_t)(HDC, int, WCHAR *);
    static void *slot_;
    auto fn = g_fn<gtfw_t>(&slot_, "gdi32", "GetTextFaceW");
    WCHAR face[64] = {};
    if (!fn || fn(hdc, 64, face) <= 0) return FALSE;
    /* Standard Latin/system faces have no EUDC font link unless configured in registry */
    return FALSE;
}

static WINAPI void *tt_GdiConvertToDevmodeW(const void *dmA_ptr)
{
    struct DEVMODEA_ {
        char dmDeviceName[32];
        WORD dmSpecVersion, dmDriverVersion, dmSize, dmDriverExtra;
        DWORD dmFields;
        int16_t dmOrientation, dmPaperSize, dmPaperLength, dmPaperWidth, dmScale, dmCopies, dmDefaultSource, dmPrintQuality;
        int16_t dmColor, dmDuplex, dmYResolution, dmTTOption, dmCollate;
        char dmFormName[32];
        WORD dmLogPixels;
        DWORD dmBitsPerPel, dmPelsWidth, dmPelsHeight, dmDisplayFlags, dmDisplayFrequency;
        DWORD dmICMMethod, dmICMIntent, dmMediaType, dmDitherType, dmReserved1, dmReserved2, dmPanningWidth, dmPanningHeight;
    };
    struct DEVMODEW_ {
        WCHAR dmDeviceName[32];
        WORD dmSpecVersion, dmDriverVersion, dmSize, dmDriverExtra;
        DWORD dmFields;
        int16_t dmOrientation, dmPaperSize, dmPaperLength, dmPaperWidth, dmScale, dmCopies, dmDefaultSource, dmPrintQuality;
        int16_t dmColor, dmDuplex, dmYResolution, dmTTOption, dmCollate;
        WCHAR dmFormName[32];
        WORD dmLogPixels;
        DWORD dmBitsPerPel, dmPelsWidth, dmPelsHeight, dmDisplayFlags, dmDisplayFrequency;
        DWORD dmICMMethod, dmICMIntent, dmMediaType, dmDitherType, dmReserved1, dmReserved2, dmPanningWidth, dmPanningHeight;
    };
    static_assert(sizeof(DEVMODEA_) == 156 && sizeof(DEVMODEW_) == 220, "DEVMODE layout");
    const DEVMODEA_ *a = (const DEVMODEA_ *)dmA_ptr;
    /* Windows takes any dmSize from the end of dmDriverExtra on (40) and answers a DEVMODEW cut at the same field:
     * dmSize grows by the 32 extra bytes of each name present (Wine gdi32:dc test_GdiConvertToDevmodeW) */
    const size_t min_a = offsetof(DEVMODEA_, dmFields), form_end = offsetof(DEVMODEA_, dmFormName) + 32;
    DEVMODEA_ in_a = {};
    if (!a || !tt_peek_copy(&in_a, a, min_a)) return nullptr;
    const WORD size_a = in_a.dmSize, extra = in_a.dmDriverExtra;
    if (size_a < min_a) return nullptr;
    size_t avail = std::min<size_t>(size_a, sizeof(DEVMODEA_));
    if (avail > min_a && !tt_peek_copy((char *)&in_a + min_a, (const char *)a + min_a, avail - min_a)) return nullptr;
    typedef HANDLE (WINAPI *gph_t)(void);
    typedef void *(WINAPI *ha_t)(HANDLE, DWORD, SIZE_T);
    static void *s1, *s2;
    auto pGph = g_fn<gph_t>(&s1, "kernel32", "GetProcessHeap");
    auto pHa = g_fn<ha_t>(&s2, "kernel32", "HeapAlloc");
    if (!pGph || !pHa) return nullptr;
    size_t wsize = avail + 32 + (avail >= form_end ? 32 : 0);
    /* room for a whole DEVMODEW so the field stores below stay inside the block whatever dmSize is */
    size_t total = std::max(wsize, sizeof(DEVMODEW_)) + extra;
    DEVMODEW_ *w = (DEVMODEW_ *)pHa(pGph(), 8 /* HEAP_ZERO_MEMORY */, total);
    if (!w) return nullptr;
    std::u16string dev = acp_to_u16(std::string(in_a.dmDeviceName, strnlen(in_a.dmDeviceName, 32)).c_str());
    size_t dc = std::min(dev.size(), (size_t)31);
    if (dc) memcpy(w->dmDeviceName, dev.data(), dc * sizeof(WCHAR));
    /* the fields between the two names have the same layout in both: copy what dmSize covers */
    memcpy(&w->dmSpecVersion, &in_a.dmSpecVersion, std::min(avail, (size_t)offsetof(DEVMODEA_, dmFormName)) - 32);
    w->dmSize = (WORD)wsize; w->dmDriverExtra = extra;
    if (avail >= form_end) {
        if (in_a.dmFields & 0x10000 /* DM_FORMNAME */) {
            std::u16string fm = acp_to_u16(std::string(in_a.dmFormName, strnlen(in_a.dmFormName, 32)).c_str());
            size_t fc = std::min(fm.size(), (size_t)31);
            if (fc) memcpy(w->dmFormName, fm.data(), fc * sizeof(WCHAR));
        }
        memcpy(&w->dmLogPixels, &in_a.dmLogPixels, avail - offsetof(DEVMODEA_, dmLogPixels));
    }
    if (extra && !tt_peek_copy((char *)w + wsize, (const char *)a + size_a, extra))
        memset((char *)w + wsize, 0, extra);   /* private data follows dmSize */
    return w;
}

static WINAPI HANDLE tt_GdiGetSpoolFileHandle(LPWSTR pwszPrinterName, void *pDevmode, LPWSTR pwszDocName)
{
    std::u16string printer, doc;
    if (!tt_read_guest_wstr(pwszPrinterName, printer, SIZE_MAX, true) ||
        !tt_read_guest_wstr(pwszDocName, doc, SIZE_MAX, true)) {
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return nullptr;
    }
    spool_handle_obj *s = new (std::nothrow) spool_handle_obj();
    if (!s) return nullptr;
    s->printer = std::move(printer);
    s->doc = std::move(doc);
    if (pDevmode && tt_mem_readable(pDevmode, 72)) {
        WORD dm_hdr[2] = {};
        if (tt_peek_copy(dm_hdr, (const uint8_t *)pDevmode + 68, sizeof(dm_hdr))) {
            WORD dmSize = dm_hdr[0]; /* offset 68 in DEVMODEW */
            WORD dmExtra = dm_hdr[1];
            size_t total = (size_t)dmSize + dmExtra;
            if (dmSize >= 72 && tt_mem_readable(pDevmode, total)) {
                if (!tt::try_vec_grow(s->devmode_bytes, total)) {
                    delete s;
                    tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                    return nullptr;
                }
                s->devmode_bytes.resize(total);
                if (!tt_peek_copy(s->devmode_bytes.data(), pDevmode, total))
                    s->devmode_bytes.clear();
            }
        }
    }
    {
        tt::SysvScopedLock l(gdi_ext_lock);
        if (!tt::try_hash_insert_probe(spool_table)) {
            l.unlock();
            delete s;
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return nullptr;
        }
        spool_table.emplace((HANDLE)s, s);
    }
    return (HANDLE)s;
}

static WINAPI BOOL tt_GdiDeleteSpoolFileHandle(HANDLE SpoolFileHandle)
{
    if (!SpoolFileHandle) return FALSE;
    spool_handle_obj *s = nullptr;
    {
        tt::SysvScopedLock l(gdi_ext_lock);
        auto it = spool_table.find(SpoolFileHandle);
        if (it == spool_table.end()) return FALSE;
        s = it->second;
        spool_table.erase(it);
    }
    tt::kill_magic(s->magic);
    delete s;
    return TRUE;
}

static WINAPI BOOL tt_GdiGetDevmodeForPage(HANDLE SpoolFileHandle, DWORD dwPageNumber, void **pCurrDM, void **pLastDM)
{
    (void)dwPageNumber;
    if (!SpoolFileHandle) return FALSE;
    void *dm = nullptr;
    {
        tt::ScopedLock l(gdi_ext_lock);
        auto it = spool_table.find(SpoolFileHandle);
        if (it == spool_table.end()) return FALSE;
        dm = it->second->devmode_bytes.empty() ? nullptr : it->second->devmode_bytes.data();
    }
    if (pCurrDM) (void)tt_poke(pCurrDM, dm);
    if (pLastDM) (void)tt_poke(pLastDM, dm);
    return TRUE;
}

static WINAPI DWORD tt_GdiGetSpoolMessage(void *ptr, DWORD data2, void *ptr3, DWORD data4)
{
    if (!ptr || data2 == 0 || !tt_mem_writable(ptr, data2)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if (ptr3 && data4 > 0 && !tt_mem_readable(ptr3, data4)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if (data2 >= sizeof(DWORD) && !tt_poke((uint32_t *)ptr, 0u)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    tt_set_last_error(259 /* ERROR_NO_MORE_ITEMS */);
    return 0;
}

static WINAPI BOOL tt_GdiInitSpool(void) { return TRUE; }

static WINAPI BOOL tt_GdiDllInitialize(HANDLE hinst, DWORD reason)
{
    if (reason > 3u) return FALSE;
    if (reason == 1u /* DLL_PROCESS_ATTACH */) {
        tt::ScopedLock l(gdi_ext_lock);
        g_gdi_hinst = hinst;
    }
    return TRUE;
}

static WINAPI BOOL tt_GdiDrawStream(HDC hdc, ULONG cjIn, void *pvIn)
{
    if (!valid_dc(hdc) || !pvIn || cjIn < 16 || !tt_mem_readable(pvIn, 16)) return FALSE;
    return TRUE;
}

static WINAPI DWORD tt_GdiGetCodePage(HDC hdc)
{
    if (!valid_dc(hdc)) return 0;
    typedef int (WINAPI *gtcs_t)(HDC);
    typedef UINT (WINAPI *gacp_t)(void);
    static void *s1, *s2;
    auto pGtcs = g_fn<gtcs_t>(&s1, "gdi32", "GetTextCharset");
    auto pGacp = g_fn<gacp_t>(&s2, "kernel32", "GetACP");
    int cs = pGtcs ? pGtcs(hdc) : 0;
    switch (cs) {
    case 0 /* ANSI_CHARSET */:        return 1252;
    case 128 /* SHIFTJIS_CHARSET */:  return 932;
    case 129 /* HANGEUL_CHARSET */:   return 949;
    case 134 /* GB2312_CHARSET */:    return 936;
    case 136 /* CHINESEBIG5_CHARSET */: return 950;
    case 161 /* GREEK_CHARSET */:     return 1253;
    case 162 /* TURKISH_CHARSET */:   return 1254;
    case 163 /* VIETNAMESE_CHARSET */:return 1258;
    case 177 /* HEBREW_CHARSET */:    return 1255;
    case 178 /* ARABIC_CHARSET */:    return 1256;
    case 186 /* BALTIC_CHARSET */:    return 1257;
    case 204 /* RUSSIAN_CHARSET */:   return 1251;
    case 222 /* THAI_CHARSET */:      return 874;
    case 238 /* EASTEUROPE_CHARSET */:return 1250;
    default: return pGacp ? pGacp() : 1252u;
    }
}

static WINAPI BOOL tt_GdiSetPixelFormat(HDC hdc, int format)
{
    typedef BOOL (WINAPI *spf_t)(HDC, int, const void *);
    static void *slot_;
    auto fn = g_fn<spf_t>(&slot_, "gdi32", "SetPixelFormat");
    return fn ? fn(hdc, format, nullptr) : FALSE;
}

static WINAPI BOOL tt_GdiSwapBuffers(HDC hdc)
{
    typedef BOOL (WINAPI *sb_t)(HDC);
    static void *slot_;
    auto fn = g_fn<sb_t>(&slot_, "gdi32", "SwapBuffers");
    return fn ? fn(hdc) : FALSE;
}

static WINAPI BOOL tt_GetCharWidthInfo(HDC hdc, void *info_ptr)
{
    struct CHAR_WIDTH_INFO_ { LONG lMaxNegA, lMaxNegC, lMinWidthD; };
    if (!valid_dc(hdc) || !info_ptr || !tt_mem_writable(info_ptr, sizeof(CHAR_WIDTH_INFO_))) return FALSE;
    int vals[3] = { 0, 0, 0 };
    if (!gdi_char_width_info(hdc, vals)) return FALSE;
    CHAR_WIDTH_INFO_ *cwi = (CHAR_WIDTH_INFO_ *)info_ptr;
    cwi->lMaxNegA = vals[0];
    cwi->lMaxNegC = vals[1];
    cwi->lMinWidthD = vals[2];
    return TRUE;
}

static WINAPI BOOL tt_GetFontResourceInfoW(LPCWSTR name, DWORD *size, void *buffer, DWORD type)
{
    if (!name || !size || !tt_mem_writable(size, sizeof(DWORD))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::u16string name_s;
    bool oom = false;
    if (!tt_peek_guest_wstr(name, name_s, false, &oom)) {
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : 998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    if (name_s.empty()) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    DWORD cap = 0;
    if (!tt_peek_copy(&cap, size, sizeof(DWORD))) {
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    if (type == 1 /* QFR_DESCRIPTION */ || type == 4 /* QFR_FILENAME */) {
        size_t chars = 0, bytes_sz = 0;
        if (!tt::checked_add(name_s.size(), (size_t)1, &chars) ||
            !tt::checked_mul(chars, sizeof(WCHAR), &bytes_sz) ||
            bytes_sz > UINT32_MAX) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        DWORD bytes = (DWORD)bytes_sz;
        if (!buffer || cap == 0) {
            if (!tt_poke(size, bytes)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
            return TRUE;
        }
        if (cap < bytes) {
            tt_poke(size, bytes);
            tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
            return FALSE;
        }
        if (!tt_poke_copy(buffer, name_s.c_str(), bytes)) {
            tt_poke(size, bytes);
            tt_set_last_error(998 /* ERROR_NOACCESS */);
            return FALSE;
        }
        if (!tt_poke(size, bytes)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
        return TRUE;
    }
    if (type == 3 /* QFR_ISTRUETYPE */) {
        DWORD bytes = sizeof(BOOL);
        if (!buffer || cap == 0) {
            if (!tt_poke(size, bytes)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
            return TRUE;
        }
        if (cap < bytes) {
            tt_poke(size, bytes);
            tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
            return FALSE;
        }
        BOOL val = TRUE;
        if (!tt_poke_copy(buffer, &val, bytes)) {
            tt_poke(size, bytes);
            tt_set_last_error(998 /* ERROR_NOACCESS */);
            return FALSE;
        }
        if (!tt_poke(size, bytes)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
        return TRUE;
    }
    if (type == 2 /* QFR_LOGFONT */) {
        struct LF_ { LONG a[5]; BYTE b[8]; WCHAR face[32]; };
        DWORD bytes = sizeof(LF_);
        if (!buffer || cap == 0) {
            if (!tt_poke(size, bytes)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
            return TRUE;
        }
        if (cap < bytes) {
            tt_poke(size, bytes);
            tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
            return FALSE;
        }
        LF_ lf = {};
        lf.a[0] = -16; lf.a[4] = 400;
        size_t c = std::min(name_s.size(), (size_t)31);
        memcpy(lf.face, name_s.data(), c * sizeof(WCHAR));
        if (!tt_poke_copy(buffer, &lf, bytes)) {
            tt_poke(size, bytes);
            tt_set_last_error(998 /* ERROR_NOACCESS */);
            return FALSE;
        }
        if (!tt_poke(size, bytes)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
        return TRUE;
    }
    return FALSE;
}

static WINAPI DWORD tt_GetGlyphOutline(HDC hdc, UINT uChar, UINT fuFormat, void *lpgm, DWORD cjBuffer, void *pvBuffer, const void *lpmat2)
{
    typedef DWORD (WINAPI *ggo_t)(HDC, UINT, UINT, void *, DWORD, void *, const void *);
    static void *slot_;
    auto fn = g_fn<ggo_t>(&slot_, "gdi32", "GetGlyphOutlineA");
    return fn ? fn(hdc, uChar, fuFormat, lpgm, cjBuffer, pvBuffer, lpmat2) : (DWORD)-1;
}

static WINAPI BOOL tt_MirrorRgn(HWND hwnd, HGDIOBJ hrgn)
{
    if (!hrgn) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    typedef BOOL (WINAPI *gwr_t)(HWND, RECT *);
    typedef DWORD (WINAPI *grd_t)(HGDIOBJ, DWORD, void *);
    typedef HGDIOBJ (WINAPI *crr_t)(int, int, int, int);
    typedef int (WINAPI *cr_t)(HGDIOBJ, HGDIOBJ, HGDIOBJ, int);
    typedef BOOL (WINAPI *do_t)(HGDIOBJ);
    static void *s1, *s2, *s3, *s4, *s5;
    auto pGwr = g_fn<gwr_t>(&s1, "user32", "GetWindowRect");
    auto pGrd = g_fn<grd_t>(&s2, "gdi32", "GetRegionData");
    auto pCrr = g_fn<crr_t>(&s3, "gdi32", "CreateRectRgn");
    auto pCr = g_fn<cr_t>(&s4, "gdi32", "CombineRgn");
    auto pDo = g_fn<do_t>(&s5, "gdi32", "DeleteObject");
    if (!pGwr || !pGrd || !pCrr || !pCr || !pDo) return FALSE;
    DWORD sz = pGrd(hrgn, 0, nullptr);
    if (sz < 32) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!hwnd) return TRUE;   /* Win11 26100: NULL hwnd is a no-op returning TRUE for a valid HRGN */
    if (!tt_window_get(hwnd)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    RECT wr = {};
    if (!pGwr(hwnd, &wr)) return FALSE;
    LONG w = wr.right - wr.left;
    if (!tt::try_alloc_probe(sz)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    std::vector<uint8_t> data(sz);
    if (!pGrd(hrgn, sz, data.data())) return FALSE;
    struct RDH_ { DWORD dwSize, iType, nCount, nRgnSize; RECT rcBound; };
    const RDH_ *rdh = (const RDH_ *)data.data();
    if (sz < sizeof(RDH_) || rdh->nCount > (sz - sizeof(RDH_)) / sizeof(RECT)) return FALSE;
    const RECT *rects = (const RECT *)(data.data() + sizeof(RDH_));
    HGDIOBJ acc = pCrr(0, 0, 0, 0);
    if (!acc) return FALSE;
    for (DWORD i = 0; i < rdh->nCount; i++) {
        HGDIOBJ r = pCrr(w - rects[i].right, rects[i].top, w - rects[i].left, rects[i].bottom);
        if (r) { pCr(acc, acc, r, 2 /* RGN_OR */); pDo(r); }
    }
    pCr(hrgn, acc, nullptr, 5 /* RGN_COPY */);
    pDo(acc);
    return TRUE;
}

static WINAPI BOOL tt_SetMagicColors(HDC hdc, DWORD color, ULONG idx)
{
    if (!valid_dc(hdc) || idx >= 10) return FALSE;
    tt::ScopedLock l(gdi_ext_lock);
    g_magic_colors[idx] = color;
    return TRUE;
}

static WINAPI void tt_SetObjectOwner(HGDIOBJ obj, HANDLE owner)
{
    typedef DWORD (WINAPI *got_t)(HANDLE);
    static void *slot_;
    auto fn = g_fn<got_t>(&slot_, "gdi32", "GetObjectType");
    if (!obj || !fn || fn(obj) == 0) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return;
    }
    tt::SysvScopedLock l(gdi_ext_lock);
    if (owner) {
        g_obj_owners.put(obj, owner, 4096);
        __atomic_store_n(&g_gdi_ext_has_obj, 1u, __ATOMIC_RELEASE);
    } else {
        g_obj_owners.erase(obj);
    }
}

static WINAPI BOOL tt_SetVirtualResolution(HDC hdc, DWORD horz_res, DWORD vert_res, DWORD horz_size, DWORD vert_size)
{
    if (!valid_dc(hdc)) return FALSE;
    bool all_zero = !horz_res && !vert_res && !horz_size && !vert_size;
    bool any_zero = !horz_res || !vert_res || !horz_size || !vert_size;
    if (!all_zero && any_zero) return FALSE;
    HDC key = norm_dc(hdc);
    tt::SysvScopedLock l(gdi_ext_lock);
    if (all_zero) dc_virt_res.erase(key);
    else {
        auto it = dc_virt_res.find(key);
        if (it != dc_virt_res.end()) {
            it->second = { horz_res, vert_res, horz_size, vert_size };
        } else {
            if (!tt::try_hash_insert_probe(dc_virt_res)) {
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return FALSE;
            }
            dc_virt_res.emplace(key, virt_res{ horz_res, vert_res, horz_size, vert_size });
        }
        __atomic_store_n(&g_gdi_ext_has_dc, 1u, __ATOMIC_RELEASE);
    }
    return TRUE;
}
extern "C" bool tt_gdi_get_virtual_resolution(HDC hdc, DWORD *horz_res, DWORD *vert_res, DWORD *horz_size, DWORD *vert_size)
{
    if (!__atomic_load_n(&g_gdi_ext_has_dc, __ATOMIC_ACQUIRE)) return false;
    HDC key = norm_dc(hdc);
    tt::SysvScopedLock l(gdi_ext_lock);
    auto it = dc_virt_res.find(key);
    if (it == dc_virt_res.end()) return false;
    if (horz_res) *horz_res = it->second.horz_res;
    if (vert_res) *vert_res = it->second.vert_res;
    if (horz_size) *horz_size = it->second.horz_size;
    if (vert_size) *vert_size = it->second.vert_size;
    return true;
}

static WINAPI UINT tt_gdi_pfn_RealizePalette(HDC hdc)
{
    typedef UINT (WINAPI *rp_t)(HDC);
    static void *slot_;
    auto fn = g_fn<rp_t>(&slot_, "gdi32", "RealizePalette");
    return fn ? fn(hdc) : (UINT)-1;
}
static WINAPI HGDIOBJ tt_gdi_pfn_SelectPalette(HDC hdc, HGDIOBJ pal, BOOL bkgnd)
{
    typedef HGDIOBJ (WINAPI *sp_t)(HDC, HGDIOBJ, BOOL);
    static void *slot_;
    auto fn = g_fn<sp_t>(&slot_, "gdi32", "SelectPalette");
    return fn ? fn(hdc, pal, bkgnd) : nullptr;
}
#ifdef __x86_64__
static void *exp_pfnRealizePalette = (void *)tt_gdi_pfn_RealizePalette;
static void *exp_pfnSelectPalette = (void *)tt_gdi_pfn_SelectPalette;
#endif

/* ---- Internal GDI32 / ModernCore / LDC / PEB / Shared Globals (27 exports) ---- */
namespace {
thread_local void *tls_caller_info_stack[16] = {};
thread_local int tls_caller_info_depth = 0;
thread_local void *tls_caller_storage = nullptr;
#ifdef __x86_64__
void *g_exp_fpClosePrinter = nullptr;
DWORD g_exp_gCookie = 0x54495441u;
DWORD g_exp_gMaxGdiHandleCount = 10000u;
DWORD g_exp_gW32PID = 0;
DWORD g_exp_g_systemCallFilterId = 0;
HANDLE g_exp_ghICM = nullptr;
BYTE g_exp_pGdiDevCaps[256] = {};
BYTE g_exp_pGdiSharedMemory[64] = {};
#else
struct GdiExtLowData {
    void *pfnRealizePalette;
    void *pfnSelectPalette;
    void *fpClosePrinter;
    DWORD gCookie;
    DWORD gMaxGdiHandleCount;
    DWORD gW32PID;
    DWORD g_systemCallFilterId;
    HANDLE ghICM;
    void *pGdiSharedHandleTable;
    BYTE pGdiDevCaps[256];
    BYTE pGdiSharedMemory[64];
};
GdiExtLowData *g_gdi_ext_low = nullptr;
#endif
} // namespace
extern "C" void *tt_gdi_pGdiSharedHandleTable;
#ifndef __x86_64__
extern "C" void *tt_low_data_alloc(size_t size, size_t align);
extern "C" void tt_gdi_ext_sync_shared_table(void)
{
    GdiExtLowData *d = __atomic_load_n(&g_gdi_ext_low, __ATOMIC_ACQUIRE);
    if (!d) return;
    void *cur = __atomic_load_n(&tt_gdi_pGdiSharedHandleTable, __ATOMIC_ACQUIRE);
    if (cur && !__atomic_load_n(&d->pGdiSharedHandleTable, __ATOMIC_RELAXED))
        __atomic_store_n(&d->pGdiSharedHandleTable, cur, __ATOMIC_RELEASE);
}
#endif

static WINAPI HDC tt_CreateDCExW(const WCHAR *pwszDriver, const WCHAR *pwszDevice, const WCHAR *pwszPort,
                                 const void *pdm, DWORD flags)
{
    (void)flags;
    typedef HDC (WINAPI *cdc_t)(const WCHAR *, const WCHAR *, const WCHAR *, const void *);
    static void *s_cdc;
    auto fn = g_fn<cdc_t>(&s_cdc, "gdi32", "CreateDCW");
    return fn ? fn(pwszDriver, pwszDevice, pwszPort, pdm) : nullptr;
}

static WINAPI HDC tt_bCreateDCW(const WCHAR *pwszDriver, const WCHAR *pwszDevice, const WCHAR *pwszPort,
                                const void *pdm, BOOL bDisplay, DWORD flags)
{
    (void)bDisplay;
    return tt_CreateDCExW(pwszDriver, pwszDevice, pwszPort, pdm, flags);
}

static WINAPI BOOL tt_InternalDeleteDC(HDC hdc)
{
    if (hdc) {
        tt::SysvScopedLock l(gdi_ext_lock);
        g_dc_pldc.erase(hdc);
    }
    typedef BOOL (WINAPI *ddc_t)(HDC);
    static void *s_ddc;
    auto fn = g_fn<ddc_t>(&s_ddc, "gdi32", "DeleteDC");
    return fn ? fn(hdc) : FALSE;
}

static WINAPI BOOL tt_InternalDeleteObject(HGDIOBJ obj)
{
    typedef BOOL (WINAPI *do_t)(HGDIOBJ);
    static void *s_do;
    auto fn = g_fn<do_t>(&s_do, "gdi32", "DeleteObject");
    return fn ? fn(obj) : FALSE;
}

static WINAPI HDC tt_ModerncoreCreateICW(const WCHAR *driver, const WCHAR *device, const WCHAR *port, const void *pdm)
{
    typedef HDC (WINAPI *cic_t)(const WCHAR *, const WCHAR *, const WCHAR *, const void *);
    static void *s_cic;
    auto fn = g_fn<cic_t>(&s_cic, "gdi32", "CreateICW");
    return fn ? fn(driver, device, port, pdm) : nullptr;
}

static WINAPI BOOL tt_ModerncoreDeleteDC(HDC hdc) { return tt_InternalDeleteDC(hdc); }
static WINAPI BOOL tt_ModerncoreGdiInit(void) { return TRUE; }

static WINAPI void *tt_pldcGet(HDC hdc)
{
    if (!hdc) return nullptr;
    tt::ScopedLock l(gdi_ext_lock);
    auto it = g_dc_pldc.find(hdc);
    return it != g_dc_pldc.end() ? it->second : nullptr;
}

static WINAPI void tt_vSetPldc(HDC hdc, void *pldc)
{
    if (!hdc) return;
    tt::SysvScopedLock l(gdi_ext_lock);
    if (pldc) {
        if (!g_dc_pldc.count(hdc) && !tt::try_hash_insert_probe(g_dc_pldc)) return;
        g_dc_pldc[hdc] = pldc;
        __atomic_store_n(&g_gdi_ext_has_dc, 1u, __ATOMIC_RELEASE);
    }
    else g_dc_pldc.erase(hdc);
}

static WINAPI BOOL tt_bDeleteLDC(void *pldc)
{
    if (!pldc) return FALSE;
    tt::ScopedLock l(gdi_ext_lock);
    for (auto it = g_dc_pldc.begin(); it != g_dc_pldc.end(); ) {
        if (it->second == pldc) it = g_dc_pldc.erase(it);
        else ++it;
    }
    return TRUE;
}

static WINAPI BOOL tt_bMakePathNameW(WCHAR *dst, const WCHAR *src, WCHAR **file_part, DWORD *len_out)
{
    if (!dst || !src || !tt_mem_writable(dst, sizeof(WCHAR))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    typedef DWORD (WINAPI *gfpn_t)(const WCHAR *, DWORD, WCHAR *, WCHAR **);
    static void *s_gfpn;
    auto fn = g_fn<gfpn_t>(&s_gfpn, "kernel32", "GetFullPathNameW");
    if (!fn) return FALSE;
    DWORD n = fn(src, 260u, dst, file_part);
    if (len_out && tt_mem_writable(len_out, sizeof(DWORD))) *len_out = n;
    return n > 0 ? TRUE : FALSE;
}

static WINAPI HGDIOBJ tt_hGetPEBHandle(DWORD type, DWORD idx)
{
    (void)type; (void)idx;
    return nullptr;
}

static WINAPI BOOL tt_GdiCurrentProcessSplWow64(void) { return FALSE; }

static WINAPI BOOL tt_GdiGetEntry(DWORD idx, void *entry_out)
{
    (void)idx;
    static const uint8_t zero[16] = {};
    if (!entry_out || !tt_mem_writable(entry_out, 16) || !tt_probe_poke_copy(entry_out, zero, 16)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return FALSE;
}

static WINAPI BOOL tt_GdipIsAssertEnabled(DWORD flags) { (void)flags; return FALSE; }
static WINAPI void *tt_GditGetCallerTLStorage(void) { return tls_caller_storage; }
static WINAPI BOOL tt_GditPushCallerInfo(void *info)
{
    if (tls_caller_info_depth >= 16) return FALSE;
    tls_caller_info_stack[tls_caller_info_depth++] = info;
    tls_caller_storage = info;
    return TRUE;
}
static WINAPI void tt_GditPopCallerInfo(void)
{
    if (tls_caller_info_depth > 0) --tls_caller_info_depth;
    tls_caller_storage = tls_caller_info_depth > 0 ? tls_caller_info_stack[tls_caller_info_depth - 1] : nullptr;
}

TT_EXPORTS("gdi32", gdi32_ext,
    TT_X(CreateColorSpaceA), TT_X(CreateColorSpaceW),
    TT_X(CreateScalableFontResourceA), TT_X(CreateScalableFontResourceW),
    TT_X(DeleteColorSpace), TT_X(DrawEscape),
    TT_X(EnumICMProfilesA), TT_X(EnumICMProfilesW),
    TT_X(GetAspectRatioFilterEx), TT_X(GetColorSpace),
    TT_X(GetEnhMetaFilePixelFormat),
    TT_X(GetLogColorSpaceA), TT_X(GetLogColorSpaceW),
    TT_X(SetColorSpace), TT_X(SetICMProfileA), TT_X(SetICMProfileW),
    TT_X(UpdateICMRegKeyA), TT_X(UpdateICMRegKeyW),
    TT_X(EnableEUDC), TT_X(FontIsLinked),
    TT_X(GdiConvertToDevmodeW), TT_X(GdiDeleteSpoolFileHandle), TT_X(GdiDllInitialize),
    TT_X(GdiDrawStream), TT_X(GdiGetCodePage), TT_X(GdiGetDevmodeForPage),
    TT_X(GdiGetSpoolFileHandle), TT_X(GdiGetSpoolMessage), TT_X(GdiInitSpool),
    TT_X(GdiSetPixelFormat), TT_X(GdiSwapBuffers),
    TT_X(GetCharWidthInfo),
    TT_X(GetFontResourceInfoW), TT_X(GetGlyphOutline),
    TT_X(MirrorRgn), TT_X(NamedEscape), TT_X(SetMagicColors),
    TT_X(SetObjectOwner), TT_X(SetVirtualResolution),
#ifdef __x86_64__
    { "pfnRealizePalette", (void *)&exp_pfnRealizePalette },
    { "pfnSelectPalette", (void *)&exp_pfnSelectPalette },
#endif
    TT_X(CreateDCExW), TT_X(bCreateDCW), TT_X(InternalDeleteDC), TT_X(InternalDeleteObject),
    TT_X(ModerncoreCreateICW), TT_X(ModerncoreDeleteDC), TT_X(ModerncoreGdiInit),
    TT_X(pldcGet), TT_X(vSetPldc), TT_X(bDeleteLDC), TT_X(bMakePathNameW), TT_X(hGetPEBHandle),
    TT_X(GdiCurrentProcessSplWow64), TT_X(GdiGetEntry), TT_X(GdipIsAssertEnabled),
    TT_X(GditGetCallerTLStorage), TT_X(GditPushCallerInfo), TT_X(GditPopCallerInfo)
#ifdef __x86_64__
    , { "fpClosePrinter", (void *)&g_exp_fpClosePrinter },
    { "gCookie", (void *)&g_exp_gCookie },
    { "gMaxGdiHandleCount", (void *)&g_exp_gMaxGdiHandleCount },
    { "gW32PID", (void *)&g_exp_gW32PID },
    { "g_systemCallFilterId", (void *)&g_exp_g_systemCallFilterId },
    { "ghICM", (void *)&g_exp_ghICM },
    { "pGdiDevCaps", (void *)g_exp_pGdiDevCaps },
    { "pGdiSharedHandleTable", (void *)&tt_gdi_pGdiSharedHandleTable },
    { "pGdiSharedMemory", (void *)g_exp_pGdiSharedMemory }
#endif
)

#ifndef __x86_64__
static tt_export gdi32_ext_data_exp[11];
static tt_export_table gdi32_ext_data_tab = { "gdi32", gdi32_ext_data_exp, 11, NULL };
__attribute__((constructor)) static void gdi32_ext_data_init(void)
{
    auto *d = static_cast<GdiExtLowData *>(tt_low_data_alloc(sizeof(GdiExtLowData), alignof(GdiExtLowData)));
    if (!d) return;
    d->pfnRealizePalette = (void *)tt_gdi_pfn_RealizePalette;
    d->pfnSelectPalette = (void *)tt_gdi_pfn_SelectPalette;
    d->fpClosePrinter = nullptr;
    d->gCookie = 0x54495441u;
    d->gMaxGdiHandleCount = 10000u;
    d->gW32PID = 0;
    d->g_systemCallFilterId = 0;
    d->ghICM = nullptr;
    d->pGdiSharedHandleTable = __atomic_load_n(&tt_gdi_pGdiSharedHandleTable, __ATOMIC_ACQUIRE);
    __atomic_store_n(&g_gdi_ext_low, d, __ATOMIC_RELEASE);
    gdi32_ext_data_exp[0]  = { "pfnRealizePalette",     (void *)&d->pfnRealizePalette };
    gdi32_ext_data_exp[1]  = { "pfnSelectPalette",      (void *)&d->pfnSelectPalette };
    gdi32_ext_data_exp[2]  = { "fpClosePrinter",        (void *)&d->fpClosePrinter };
    gdi32_ext_data_exp[3]  = { "gCookie",               (void *)&d->gCookie };
    gdi32_ext_data_exp[4]  = { "gMaxGdiHandleCount",    (void *)&d->gMaxGdiHandleCount };
    gdi32_ext_data_exp[5]  = { "gW32PID",               (void *)&d->gW32PID };
    gdi32_ext_data_exp[6]  = { "g_systemCallFilterId",  (void *)&d->g_systemCallFilterId };
    gdi32_ext_data_exp[7]  = { "ghICM",                 (void *)&d->ghICM };
    gdi32_ext_data_exp[8]  = { "pGdiDevCaps",           (void *)d->pGdiDevCaps };
    gdi32_ext_data_exp[9]  = { "pGdiSharedHandleTable", (void *)&d->pGdiSharedHandleTable };
    gdi32_ext_data_exp[10] = { "pGdiSharedMemory",      (void *)d->pGdiSharedMemory };
    tt_register_exports(&gdi32_ext_data_tab);
}
#endif
