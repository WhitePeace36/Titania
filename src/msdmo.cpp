/*
 * msdmo.dll: DirectX Media Objects (DMO) runtime media-type helpers and registry
 * registration/enumeration API (dmort.h, dmoreg.h, mediaobj.h).
 *
 * Media type helpers allocate DMO_MEDIA_TYPE structs and format blocks on the COM task
 * allocator (tt_heap_alloc / tt_heap_free) and manage optional IUnknown pUnk references.
 *
 * Registration persists under Windows' HKCR\DirectShow\MediaObjects layout:
 *   HKCR\DirectShow\MediaObjects\<CLSID>
 *     (Default)   = REG_SZ     friendly name
 *     InputTypes  = REG_BINARY packed DMO_PARTIAL_MEDIATYPE array
 *     OutputTypes = REG_BINARY packed DMO_PARTIAL_MEDIATYPE array
 *     Keyed       = subkey     present when DMO_REGISTERF_IS_KEYED is set
 *   HKCR\DirectShow\MediaObjects\Categories\<CATGUID>\<CLSID>
 *
 * GUID key names use the standard 36-character brace-less form
 * XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX (matching Windows msdmo.dll).
 */
#include "titania.h"
#include "com.h"
#include <pthread.h>
#include <algorithm>
#include <cstddef>
#include <cstdio>
#include <cstring>
#include <new>
#include <string>
#include <vector>

namespace {

TT_GUID(GUID_NULL_, 0x00000000, 0x0000, 0x0000, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00);
TT_GUID(IID_IEnumDMO_, 0x2c3cd98a, 0x2bfa, 0x4a53, 0x9c, 0x27, 0x52, 0x49, 0xba, 0x64, 0xba, 0x0f);

constexpr DWORD DMO_REGISTERF_IS_KEYED_ = 1;
constexpr DWORD DMO_ENUMF_INCLUDE_KEYED_ = 1;

constexpr DWORD REG_SZ_ = 1;
constexpr DWORD REG_EXPAND_SZ_ = 2;
constexpr DWORD REG_BINARY_ = 3;
constexpr DWORD KEY_READ_ = 0x20019;
constexpr DWORD KEY_WRITE_ = 0x20006;
constexpr DWORD KEY_DELETE_ = 0x10000;
constexpr DWORD KEY_ENUMERATE_SUB_KEYS_ = 0x0008;
constexpr LONG ERROR_SUCCESS_ = 0;
constexpr LONG ERROR_MORE_DATA_ = 234;
constexpr LONG ERROR_NO_MORE_ITEMS_ = 259;

constexpr size_t MAX_BLOB_BYTES = 16u * 1024u * 1024u;
constexpr size_t MAX_NAME_CHARS = 65536u;
constexpr size_t DMO_GETNAME_CAP = 80u;

struct DMO_MEDIA_TYPE_ {
    GUID          majortype;
    GUID          subtype;
    BOOL          bFixedSizeSamples;
    BOOL          bTemporalCompression;
    ULONG         lSampleSize;
    GUID          formattype;
    tt::IUnknown *pUnk;
    ULONG         cbFormat;
    BYTE         *pbFormat;
};
static_assert(sizeof(DMO_MEDIA_TYPE_) == (TT_64 ? 88 : 72), "DMO_MEDIA_TYPE size mismatch");
static_assert(offsetof(DMO_MEDIA_TYPE_, formattype) == 44, "DMO_MEDIA_TYPE::formattype offset");
static_assert(offsetof(DMO_MEDIA_TYPE_, pUnk) == (TT_64 ? 64 : 60), "DMO_MEDIA_TYPE::pUnk offset");
static_assert(offsetof(DMO_MEDIA_TYPE_, cbFormat) == (TT_64 ? 72 : 64), "DMO_MEDIA_TYPE::cbFormat offset");
static_assert(offsetof(DMO_MEDIA_TYPE_, pbFormat) == (TT_64 ? 80 : 68), "DMO_MEDIA_TYPE::pbFormat offset");

struct DMO_PARTIAL_MEDIATYPE_ {
    GUID type;
    GUID subtype;
};
static_assert(sizeof(DMO_PARTIAL_MEDIATYPE_) == 32, "DMO_PARTIAL_MEDIATYPE size mismatch");

constexpr size_t MAX_DMO_TYPES = MAX_BLOB_BYTES / sizeof(DMO_PARTIAL_MEDIATYPE_);

} // namespace

namespace tt_msdmo_com {
struct IEnumDMO_ : tt::IUnknown {
    virtual HRESULT WINAPI Next(DWORD cItemsToFetch, GUID *pCLSID, WCHAR **Names, DWORD *pcItemsFetched) = 0;
    virtual HRESULT WINAPI Skip(DWORD cItemsToSkip) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Clone(IEnumDMO_ **ppEnum) = 0;
};
} // namespace tt_msdmo_com

namespace {
using tt_msdmo_com::IEnumDMO_;

/* ================================================================== advapi32 registry imports */

struct RegApi {
    LONG (WINAPI *RegCreateKeyExW)(HANDLE, LPCWSTR, DWORD, LPWSTR, DWORD, DWORD, void *, HANDLE *, DWORD *);
    LONG (WINAPI *RegOpenKeyExW)(HANDLE, LPCWSTR, DWORD, DWORD, HANDLE *);
    LONG (WINAPI *RegSetValueExW)(HANDLE, LPCWSTR, DWORD, DWORD, const BYTE *, DWORD);
    LONG (WINAPI *RegQueryValueExW)(HANDLE, LPCWSTR, DWORD *, DWORD *, BYTE *, DWORD *);
    LONG (WINAPI *RegDeleteTreeW)(HANDLE, LPCWSTR);
    LONG (WINAPI *RegEnumKeyExW)(HANDLE, DWORD, LPWSTR, DWORD *, DWORD *, LPWSTR, DWORD *, void *);
    LONG (WINAPI *RegCloseKey)(HANDLE);
};

static RegApi g_reg;
static pthread_once_t g_reg_once = PTHREAD_ONCE_INIT;

static void init_reg_api()
{
#define LOAD_REG(fn) g_reg.fn = (decltype(g_reg.fn))tt_builtin_lookup("advapi32", #fn)
    LOAD_REG(RegCreateKeyExW);
    LOAD_REG(RegOpenKeyExW);
    LOAD_REG(RegSetValueExW);
    LOAD_REG(RegQueryValueExW);
    LOAD_REG(RegDeleteTreeW);
    LOAD_REG(RegEnumKeyExW);
    LOAD_REG(RegCloseKey);
#undef LOAD_REG
}

static bool ensure_reg_api()
{
    pthread_once(&g_reg_once, init_reg_api);
    return g_reg.RegCreateKeyExW && g_reg.RegOpenKeyExW && g_reg.RegSetValueExW &&
           g_reg.RegQueryValueExW && g_reg.RegDeleteTreeW &&
           g_reg.RegEnumKeyExW && g_reg.RegCloseKey;
}

static inline HANDLE hkcr_handle() { return (HANDLE)(ULONG_PTR)0x80000000; }

struct RegKey {
    HANDLE h = nullptr;
    RegKey() = default;
    ~RegKey() { reset(); }
    RegKey(const RegKey &) = delete;
    RegKey &operator=(const RegKey &) = delete;
    void reset()
    {
        if (h) {
            g_reg.RegCloseKey(h);
            h = nullptr;
        }
    }
    HANDLE *put()
    {
        reset();
        return &h;
    }
    explicit operator bool() const { return h != nullptr; }
};

static inline HRESULT hresult_from_win32(LONG err)
{
    return err <= 0 ? (HRESULT)err : (HRESULT)((err & 0x0000FFFFu) | 0x80070000u);
}

static const WCHAR *wstr_u16(const char16_t *s) { return reinterpret_cast<const WCHAR *>(s); }

static void format_dmo_guid(const GUID &g, WCHAR out[37])
{
    char ascii[37];
    snprintf(ascii, sizeof(ascii), "%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X",
             g.d1, g.d2, g.d3,
             g.d4[0], g.d4[1], g.d4[2], g.d4[3],
             g.d4[4], g.d4[5], g.d4[6], g.d4[7]);
    for (int i = 0; i < 37; i++) out[i] = (WCHAR)(unsigned char)ascii[i];
}

static int hex_val(WCHAR c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

static bool parse_hex_u32(const WCHAR *s, int digits, uint32_t *out)
{
    uint32_t v = 0;
    for (int i = 0; i < digits; i++) {
        int d = hex_val(s[i]);
        if (d < 0) return false;
        v = (v << 4) | (uint32_t)d;
    }
    *out = v;
    return true;
}

static bool parse_dmo_guid(const WCHAR *s, GUID *out)
{
    if (!s || !out) return false;
    for (int i = 0; i < 36; i++)
        if (s[i] == 0) return false;
    if (s[36] != 0) return false;
    if (s[8] != '-' || s[13] != '-' || s[18] != '-' || s[23] != '-') return false;

    uint32_t d1 = 0, d2 = 0, d3 = 0, b = 0;
    if (!parse_hex_u32(s + 0, 8, &d1) ||
        !parse_hex_u32(s + 9, 4, &d2) ||
        !parse_hex_u32(s + 14, 4, &d3))
        return false;

    GUID g{};
    g.d1 = d1;
    g.d2 = (WORD)d2;
    g.d3 = (WORD)d3;

    static const int byte_off[8] = { 19, 21, 24, 26, 28, 30, 32, 34 };
    for (int i = 0; i < 8; i++) {
        if (!parse_hex_u32(s + byte_off[i], 2, &b)) return false;
        g.d4[i] = (BYTE)b;
    }
    *out = g;
    return true;
}

static LONG read_reg_blob(HANDLE key, LPCWSTR value_name, DWORD *out_type, std::vector<BYTE> &out)
{
    out.clear();
    DWORD type = 0;
    DWORD sz = 0;
    LONG err = g_reg.RegQueryValueExW(key, value_name, nullptr, &type, nullptr, &sz);
    if (err != ERROR_SUCCESS_ && err != ERROR_MORE_DATA_) return err;

    for (int attempt = 0; attempt < 4; attempt++) {
        if (sz > MAX_BLOB_BYTES) return ERROR_MORE_DATA_;
        if (sz == 0) {
            out.clear();
            if (out_type) *out_type = type;
            return ERROR_SUCCESS_;
        }
        out.resize(sz);
        DWORD cap = sz;
        err = g_reg.RegQueryValueExW(key, value_name, nullptr, &type, out.data(), &cap);
        if (err == ERROR_SUCCESS_) {
            if (cap <= out.size()) out.resize(cap);
            if (out_type) *out_type = type;
            return ERROR_SUCCESS_;
        }
        if (err != ERROR_MORE_DATA_) {
            out.clear();
            return err;
        }
        sz = cap;
    }
    out.clear();
    return ERROR_MORE_DATA_;
}

static bool read_reg_default_string(HANDLE key, std::u16string &out_str)
{
    out_str.clear();
    DWORD type = 0;
    std::vector<BYTE> buf;
    LONG err = read_reg_blob(key, nullptr, &type, buf);
    if (err != ERROR_SUCCESS_) return false;
    if (type != REG_SZ_ && type != REG_EXPAND_SZ_) return false;

    size_t nchars = buf.size() / sizeof(WCHAR);
    if (nchars == 0) return false;
    out_str.resize(nchars);
    memcpy(out_str.data(), buf.data(), nchars * sizeof(WCHAR));
    while (!out_str.empty() && out_str.back() == 0) out_str.pop_back();
    return true;
}

static bool read_reg_types(HANDLE key, LPCWSTR value_name, std::vector<DMO_PARTIAL_MEDIATYPE_> &out)
{
    out.clear();
    DWORD type = 0;
    std::vector<BYTE> buf;
    LONG err = read_reg_blob(key, value_name, &type, buf);
    if (err != ERROR_SUCCESS_ || type != REG_BINARY_) return false;
    size_t count = buf.size() / sizeof(DMO_PARTIAL_MEDIATYPE_);
    if (count > 0) {
        out.resize(count);
        memcpy(out.data(), buf.data(), count * sizeof(DMO_PARTIAL_MEDIATYPE_));
    }
    return true;
}

static bool partial_type_matches(const DMO_PARTIAL_MEDIATYPE_ &a, const DMO_PARTIAL_MEDIATYPE_ &b)
{
    bool major_ok = (a.type == b.type) || (a.type == GUID_NULL_) || (b.type == GUID_NULL_);
    bool sub_ok = (a.subtype == b.subtype) || (a.subtype == GUID_NULL_) || (b.subtype == GUID_NULL_);
    return major_ok && sub_ok;
}

static bool any_types_match(const DMO_PARTIAL_MEDIATYPE_ *a, size_t na,
                            const DMO_PARTIAL_MEDIATYPE_ *b, size_t nb)
{
    for (size_t i = 0; i < na; i++) {
        for (size_t j = 0; j < nb; j++) {
            if (partial_type_matches(a[i], b[j])) return true;
        }
    }
    return false;
}

static bool key_has_subkey(HANDLE parent, LPCWSTR name)
{
    RegKey sub;
    return g_reg.RegOpenKeyExW(parent, name, 0, KEY_READ_, sub.put()) == ERROR_SUCCESS_;
}

static bool is_dmo_referenced_in_any_category(HANDLE categories_key, const WCHAR *dmo_str)
{
    if (!categories_key) return false;
    for (DWORD idx = 0; ; idx++) {
        WCHAR cat_name[256];
        DWORD cat_len = 256;
        LONG err = g_reg.RegEnumKeyExW(categories_key, idx, cat_name, &cat_len, nullptr, nullptr, nullptr, nullptr);
        if (err == ERROR_NO_MORE_ITEMS_) break;
        if (err == ERROR_MORE_DATA_) continue;
        if (err != ERROR_SUCCESS_) break;

        RegKey cat_key;
        if (g_reg.RegOpenKeyExW(categories_key, cat_name, 0, KEY_READ_, cat_key.put()) == ERROR_SUCCESS_) {
            if (key_has_subkey(cat_key.h, dmo_str)) return true;
        }
    }
    return false;
}

/* ================================================================== IEnumDMO */

struct DmoEntry {
    GUID clsid;
    bool has_name;
    std::u16string name;
};

class EnumDMO final : public tt::Com<EnumDMO, IEnumDMO_> {
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<DmoEntry> items_;
    size_t pos_ = 0;

public:
    EnumDMO(std::vector<DmoEntry> items, size_t pos = 0) : items_(std::move(items)), pos_(pos) {}
    ~EnumDMO() { pthread_mutex_destroy(&mu_); }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_IEnumDMO_ });
    }

    HRESULT WINAPI Next(DWORD cItemsToFetch, GUID *pCLSID, WCHAR **Names, DWORD *pcItemsFetched) override
    {
        if (!pCLSID) return E_POINTER;
        if (!pcItemsFetched && cItemsToFetch > 1) return E_INVALIDARG;
        if (pcItemsFetched) *pcItemsFetched = 0;
        if (cItemsToFetch == 0) return S_OK;

        size_t start_pos = 0;
        DWORD to_copy = 0;
        {
            tt::ScopedLock lock(mu_);
            start_pos = pos_;
            size_t avail = pos_ < items_.size() ? (items_.size() - pos_) : 0;
            to_copy = (DWORD)std::min<size_t>(avail, (size_t)cItemsToFetch);
            pos_ += to_copy;
        }

        for (DWORD i = 0; i < to_copy; i++) {
            const DmoEntry &e = items_[start_pos + i];
            pCLSID[i] = e.clsid;
            if (Names) {
                if (e.has_name) {
                    WCHAR *copy = tt_co_wcsdup(reinterpret_cast<const WCHAR *>(e.name.c_str()));
                    if (!copy) {
                        for (DWORD j = 0; j < i; j++) {
                            if (Names[j]) {
                                tt_heap_free(Names[j]);
                                Names[j] = nullptr;
                            }
                        }
                        tt::ScopedLock lock(mu_);
                        if (pos_ == start_pos + to_copy) pos_ = start_pos;
                        return E_OUTOFMEMORY;
                    }
                    Names[i] = copy;
                } else {
                    Names[i] = nullptr;
                }
            }
        }

        if (pcItemsFetched) *pcItemsFetched = to_copy;
        return to_copy == cItemsToFetch ? S_OK : S_FALSE;
    }

    HRESULT WINAPI Skip(DWORD cItemsToSkip) override
    {
        tt::ScopedLock lock(mu_);
        size_t avail = pos_ < items_.size() ? (items_.size() - pos_) : 0;
        if ((size_t)cItemsToSkip <= avail) {
            pos_ += cItemsToSkip;
            return S_OK;
        }
        pos_ = items_.size();
        return S_FALSE;
    }

    HRESULT WINAPI Reset() override
    {
        tt::ScopedLock lock(mu_);
        pos_ = 0;
        return S_OK;
    }

    HRESULT WINAPI Clone(IEnumDMO_ **ppEnum) override
    {
        if (!ppEnum) return E_POINTER;
        *ppEnum = nullptr;
        return E_NOTIMPL;
    }
};

} // namespace

/* ================================================================== Media Type Runtime (dmort.h) */

static bool mo_valid_unk(tt::IUnknown *u)
{
    if (!u || !tt_mem_readable(u, sizeof(void *))) return false;
    void *vt = nullptr;
    memcpy(&vt, u, sizeof(vt));
    if (!vt || !tt_mem_readable(vt, 3 * sizeof(void *))) return false;
    void *slots[3] = {};
    memcpy(slots, vt, sizeof(slots));
    return slots[0] && slots[1] && slots[2];
}

static WINAPI HRESULT tt_MoInitMediaType(DMO_MEDIA_TYPE_ *pmt, DWORD cbFormat)
{
    if (!pmt || !tt_mem_writable(pmt, sizeof(*pmt))) return E_POINTER;
#if !TT_64
    if (cbFormat > (256u << 20)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return E_OUTOFMEMORY; }
#endif
    memset(pmt, 0, sizeof(*pmt));
    if (cbFormat > 0) {
        BYTE *buf = (BYTE *)tt_heap_alloc(cbFormat, true);
        if (!buf) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return E_OUTOFMEMORY; }
        pmt->pbFormat = buf;
        pmt->cbFormat = cbFormat;
    }
    return S_OK;
}

static WINAPI HRESULT tt_MoCreateMediaType(DMO_MEDIA_TYPE_ **ppmt, DWORD cbFormat)
{
    if (!ppmt || !tt_mem_writable(ppmt, sizeof(*ppmt))) return E_POINTER;
    *ppmt = nullptr;
    DMO_MEDIA_TYPE_ *mt = (DMO_MEDIA_TYPE_ *)tt_heap_alloc(sizeof(DMO_MEDIA_TYPE_), true);
    if (!mt) return E_OUTOFMEMORY;
    HRESULT hr = tt_MoInitMediaType(mt, cbFormat);
    if (hr < 0) {
        tt_heap_free(mt);
        return hr;
    }
    *ppmt = mt;
    return S_OK;
}

static WINAPI HRESULT tt_MoFreeMediaType(DMO_MEDIA_TYPE_ *pmt)
{
    if (!pmt || !tt_mem_writable(pmt, sizeof(*pmt))) return E_POINTER;
    if (pmt->pbFormat) {
        BYTE *pb = pmt->pbFormat;
        pmt->pbFormat = nullptr;
        if (tt_heap_size(pb) != (size_t)-1) tt_heap_free(pb);
    }
    if (pmt->pUnk) {
        tt::IUnknown *u = pmt->pUnk;
        pmt->pUnk = nullptr;
        if (mo_valid_unk(u)) u->Release();
    }
    return S_OK;
}

static WINAPI HRESULT tt_MoDeleteMediaType(DMO_MEDIA_TYPE_ *pmt)
{
    if (!pmt || !tt_mem_writable(pmt, sizeof(*pmt))) return E_POINTER;
    tt_MoFreeMediaType(pmt);
    if (tt_heap_size(pmt) != (size_t)-1) tt_heap_free(pmt);
    return S_OK;
}

static WINAPI HRESULT tt_MoCopyMediaType(DMO_MEDIA_TYPE_ *pmtDest, const DMO_MEDIA_TYPE_ *pmtSrc)
{
    if (!pmtDest || !pmtSrc || !tt_mem_writable(pmtDest, sizeof(*pmtDest)) || !tt_mem_readable(pmtSrc, sizeof(*pmtSrc)))
        return E_POINTER;
    if (pmtDest == pmtSrc) {
        if (pmtDest->cbFormat > 0 && !pmtDest->pbFormat) pmtDest->cbFormat = 0;
        return S_OK;
    }

    BYTE *fmt = nullptr;
    ULONG fmt_size = 0;
    if (pmtSrc->cbFormat > 0 && pmtSrc->pbFormat) {
        if (!tt_mem_readable(pmtSrc->pbFormat, pmtSrc->cbFormat)) return E_POINTER;
        fmt = (BYTE *)tt_heap_alloc(pmtSrc->cbFormat, false);
        if (!fmt) return E_OUTOFMEMORY;
        memcpy(fmt, pmtSrc->pbFormat, pmtSrc->cbFormat);
        fmt_size = pmtSrc->cbFormat;
    }

    tt::IUnknown *unk = pmtSrc->pUnk;
    *pmtDest = *pmtSrc;
    pmtDest->pbFormat = fmt;
    pmtDest->cbFormat = fmt_size;
    pmtDest->pUnk = unk;
    if (mo_valid_unk(unk)) unk->AddRef();
    return S_OK;
}

static WINAPI HRESULT tt_MoDuplicateMediaType(DMO_MEDIA_TYPE_ **ppmtDest, const DMO_MEDIA_TYPE_ *pmtSrc)
{
    if (!ppmtDest || !tt_mem_writable(ppmtDest, sizeof(*ppmtDest))) return E_POINTER;
    *ppmtDest = nullptr;
    if (!pmtSrc || !tt_mem_readable(pmtSrc, sizeof(*pmtSrc))) return E_POINTER;
    DMO_MEDIA_TYPE_ *mt = (DMO_MEDIA_TYPE_ *)tt_heap_alloc(sizeof(DMO_MEDIA_TYPE_), true);
    if (!mt) return E_OUTOFMEMORY;
    HRESULT hr = tt_MoCopyMediaType(mt, pmtSrc);
    if (hr < 0) {
        tt_heap_free(mt);
        return hr;
    }
    *ppmtDest = mt;
    return S_OK;
}

/* ================================================================== DMO Registry & Enumeration (dmoreg.h) */

static WINAPI HRESULT tt_DMORegister(
    LPCWSTR szName,
    const GUID *clsidDMO,
    const GUID *guidCategory,
    DWORD dwFlags,
    DWORD cInTypes,
    const DMO_PARTIAL_MEDIATYPE_ *pInTypes,
    DWORD cOutTypes,
    const DMO_PARTIAL_MEDIATYPE_ *pOutTypes)
{
    if (!szName || !clsidDMO || !guidCategory) return E_POINTER;
    if (*guidCategory == GUID_NULL_ || *clsidDMO == GUID_NULL_) return E_INVALIDARG;
    if ((cInTypes > 0 && !pInTypes) || (cOutTypes > 0 && !pOutTypes)) return E_INVALIDARG;
    if (cInTypes > MAX_DMO_TYPES || cOutTypes > MAX_DMO_TYPES) return E_INVALIDARG;

    size_t name_len = tt_wcslen(szName);
    if (name_len >= MAX_NAME_CHARS) return E_INVALIDARG;
    DWORD name_bytes = (DWORD)((name_len + 1) * sizeof(WCHAR));

    if (!ensure_reg_api()) return E_FAIL;

    RegKey root;
    LONG err = g_reg.RegCreateKeyExW(hkcr_handle(), wstr_u16(u"DirectShow\\MediaObjects"),
                                     0, nullptr, 0, KEY_WRITE_, nullptr, root.put(), nullptr);
    if (err != ERROR_SUCCESS_) return hresult_from_win32(err);

    WCHAR dmo_str[37];
    format_dmo_guid(*clsidDMO, dmo_str);

    RegKey dmo_key;
    err = g_reg.RegCreateKeyExW(root.h, dmo_str, 0, nullptr, 0, KEY_READ_ | KEY_WRITE_ | KEY_DELETE_, nullptr, dmo_key.put(), nullptr);
    if (err != ERROR_SUCCESS_) return hresult_from_win32(err);

    err = g_reg.RegSetValueExW(dmo_key.h, nullptr, 0, REG_SZ_, (const BYTE *)szName, name_bytes);
    if (err != ERROR_SUCCESS_) return hresult_from_win32(err);

    const BYTE empty_blob = 0;
    DWORD in_bytes = cInTypes * (DWORD)sizeof(DMO_PARTIAL_MEDIATYPE_);
    err = g_reg.RegSetValueExW(dmo_key.h, wstr_u16(u"InputTypes"), 0, REG_BINARY_,
                               cInTypes ? (const BYTE *)pInTypes : &empty_blob, in_bytes);
    if (err != ERROR_SUCCESS_) return hresult_from_win32(err);

    DWORD out_bytes = cOutTypes * (DWORD)sizeof(DMO_PARTIAL_MEDIATYPE_);
    err = g_reg.RegSetValueExW(dmo_key.h, wstr_u16(u"OutputTypes"), 0, REG_BINARY_,
                               cOutTypes ? (const BYTE *)pOutTypes : &empty_blob, out_bytes);
    if (err != ERROR_SUCCESS_) return hresult_from_win32(err);

    if (dwFlags & DMO_REGISTERF_IS_KEYED_) {
        RegKey keyed;
        err = g_reg.RegCreateKeyExW(dmo_key.h, wstr_u16(u"Keyed"), 0, nullptr, 0, KEY_WRITE_, nullptr, keyed.put(), nullptr);
        if (err != ERROR_SUCCESS_) return hresult_from_win32(err);
    } else {
        g_reg.RegDeleteTreeW(dmo_key.h, wstr_u16(u"Keyed"));
    }

    RegKey cats;
    err = g_reg.RegCreateKeyExW(root.h, wstr_u16(u"Categories"), 0, nullptr, 0, KEY_WRITE_, nullptr, cats.put(), nullptr);
    if (err != ERROR_SUCCESS_) return hresult_from_win32(err);

    WCHAR cat_str[37];
    format_dmo_guid(*guidCategory, cat_str);

    RegKey cat_key;
    err = g_reg.RegCreateKeyExW(cats.h, cat_str, 0, nullptr, 0, KEY_WRITE_, nullptr, cat_key.put(), nullptr);
    if (err != ERROR_SUCCESS_) return hresult_from_win32(err);

    RegKey cat_dmo;
    err = g_reg.RegCreateKeyExW(cat_key.h, dmo_str, 0, nullptr, 0, KEY_WRITE_, nullptr, cat_dmo.put(), nullptr);
    if (err != ERROR_SUCCESS_) return hresult_from_win32(err);

    return S_OK;
}

static WINAPI HRESULT tt_DMOUnregister(const GUID *clsidDMO, const GUID *guidCategory)
{
    if (!clsidDMO || !guidCategory) return E_POINTER;
    if (!ensure_reg_api()) return E_FAIL;

    RegKey root;
    if (g_reg.RegOpenKeyExW(hkcr_handle(), wstr_u16(u"DirectShow\\MediaObjects"),
                            0, KEY_READ_ | KEY_WRITE_ | KEY_DELETE_, root.put()) != ERROR_SUCCESS_)
        return S_FALSE;

    WCHAR dmo_str[37];
    format_dmo_guid(*clsidDMO, dmo_str);

    bool removed_any = false;
    RegKey cats;
    bool have_cats = (g_reg.RegOpenKeyExW(root.h, wstr_u16(u"Categories"),
                                          0, KEY_READ_ | KEY_WRITE_ | KEY_ENUMERATE_SUB_KEYS_,
                                          cats.put()) == ERROR_SUCCESS_);

    if (have_cats) {
        if (*guidCategory == GUID_NULL_) {
            for (DWORD idx = 0; ; idx++) {
                WCHAR cat_name[256];
                DWORD cat_len = 256;
                LONG err = g_reg.RegEnumKeyExW(cats.h, idx, cat_name, &cat_len, nullptr, nullptr, nullptr, nullptr);
                if (err == ERROR_NO_MORE_ITEMS_) break;
                if (err == ERROR_MORE_DATA_) continue;
                if (err != ERROR_SUCCESS_) break;

                RegKey cat_key;
                if (g_reg.RegOpenKeyExW(cats.h, cat_name, 0, KEY_READ_ | KEY_WRITE_ | KEY_DELETE_, cat_key.put()) == ERROR_SUCCESS_) {
                    if (g_reg.RegDeleteTreeW(cat_key.h, dmo_str) == ERROR_SUCCESS_)
                        removed_any = true;
                }
            }
        } else {
            WCHAR cat_str[37];
            format_dmo_guid(*guidCategory, cat_str);
            RegKey cat_key;
            if (g_reg.RegOpenKeyExW(cats.h, cat_str, 0, KEY_READ_ | KEY_WRITE_ | KEY_DELETE_, cat_key.put()) == ERROR_SUCCESS_) {
                if (g_reg.RegDeleteTreeW(cat_key.h, dmo_str) == ERROR_SUCCESS_)
                    removed_any = true;
            }
        }
    }

    if (!is_dmo_referenced_in_any_category(cats.h, dmo_str)) {
        if (g_reg.RegDeleteTreeW(root.h, dmo_str) == ERROR_SUCCESS_)
            removed_any = true;
    }

    return removed_any ? S_OK : S_FALSE;
}

static WINAPI HRESULT tt_DMOGetName(const GUID *clsidDMO, WCHAR *szName)
{
    if (!clsidDMO) return E_POINTER;
    if (!ensure_reg_api()) return E_FAIL;

    RegKey root;
    if (g_reg.RegOpenKeyExW(hkcr_handle(), wstr_u16(u"DirectShow\\MediaObjects"),
                            0, KEY_READ_, root.put()) != ERROR_SUCCESS_)
        return E_FAIL;

    WCHAR dmo_str[37];
    format_dmo_guid(*clsidDMO, dmo_str);

    RegKey dmo_key;
    if (g_reg.RegOpenKeyExW(root.h, dmo_str, 0, KEY_READ_, dmo_key.put()) != ERROR_SUCCESS_)
        return E_FAIL;

    if (!szName) return E_POINTER;

    std::u16string name;
    if (!read_reg_default_string(dmo_key.h, name)) {
        szName[0] = 0;
        return S_FALSE;
    }

    size_t copy = std::min<size_t>(name.size(), DMO_GETNAME_CAP - 1);
    if (copy > 0) memcpy(szName, name.data(), copy * sizeof(WCHAR));
    szName[copy] = 0;
    return S_OK;
}

static WINAPI HRESULT tt_DMOGetTypes(
    const GUID *clsidDMO,
    ULONG ulInputTypesRequested,
    ULONG *pulInputTypesSupplied,
    DMO_PARTIAL_MEDIATYPE_ *pInTypes,
    ULONG ulOutputTypesRequested,
    ULONG *pulOutputTypesSupplied,
    DMO_PARTIAL_MEDIATYPE_ *pOutTypes)
{
    if (!clsidDMO) return E_POINTER;
    if (ulInputTypesRequested > 0 && (!pInTypes || !pulInputTypesSupplied)) return E_POINTER;
    if (ulOutputTypesRequested > 0 && (!pOutTypes || !pulOutputTypesSupplied)) return E_POINTER;
    if (!ensure_reg_api()) return E_FAIL;

    RegKey root;
    if (g_reg.RegOpenKeyExW(hkcr_handle(), wstr_u16(u"DirectShow\\MediaObjects"),
                            0, KEY_READ_, root.put()) != ERROR_SUCCESS_)
        return E_FAIL;

    WCHAR dmo_str[37];
    format_dmo_guid(*clsidDMO, dmo_str);

    RegKey dmo_key;
    if (g_reg.RegOpenKeyExW(root.h, dmo_str, 0, KEY_READ_, dmo_key.put()) != ERROR_SUCCESS_)
        return E_FAIL;

    if (pulInputTypesSupplied) *pulInputTypesSupplied = 0;
    if (pulOutputTypesSupplied) *pulOutputTypesSupplied = 0;

    if (ulInputTypesRequested > 0) {
        std::vector<DMO_PARTIAL_MEDIATYPE_> in_types;
        if (read_reg_types(dmo_key.h, wstr_u16(u"InputTypes"), in_types) && !in_types.empty()) {
            ULONG n = (ULONG)std::min<size_t>(in_types.size(), (size_t)ulInputTypesRequested);
            memcpy(pInTypes, in_types.data(), (size_t)n * sizeof(DMO_PARTIAL_MEDIATYPE_));
            *pulInputTypesSupplied = n;
        }
    }

    if (ulOutputTypesRequested > 0) {
        std::vector<DMO_PARTIAL_MEDIATYPE_> out_types;
        if (read_reg_types(dmo_key.h, wstr_u16(u"OutputTypes"), out_types) && !out_types.empty()) {
            ULONG n = (ULONG)std::min<size_t>(out_types.size(), (size_t)ulOutputTypesRequested);
            memcpy(pOutTypes, out_types.data(), (size_t)n * sizeof(DMO_PARTIAL_MEDIATYPE_));
            *pulOutputTypesSupplied = n;
        }
    }

    return S_OK;
}

static WINAPI HRESULT tt_DMOEnum(
    const GUID *guidCategory,
    DWORD dwFlags,
    DWORD cInTypes,
    const DMO_PARTIAL_MEDIATYPE_ *pInTypes,
    DWORD cOutTypes,
    const DMO_PARTIAL_MEDIATYPE_ *pOutTypes,
    IEnumDMO_ **ppEnum)
{
    if (ppEnum) *ppEnum = nullptr;
    if (!guidCategory || !ppEnum) return E_POINTER;
    if ((cInTypes > 0 && !pInTypes) || (cOutTypes > 0 && !pOutTypes)) return E_INVALIDARG;
    if (!ensure_reg_api()) return E_FAIL;

    std::vector<DmoEntry> items;

    RegKey root;
    if (g_reg.RegOpenKeyExW(hkcr_handle(), wstr_u16(u"DirectShow\\MediaObjects"),
                            0, KEY_READ_, root.put()) == ERROR_SUCCESS_) {
        RegKey cat_key;
        HANDLE scan_key = nullptr;
        if (*guidCategory == GUID_NULL_) {
            scan_key = root.h;
        } else {
            WCHAR cat_str[37];
            format_dmo_guid(*guidCategory, cat_str);
            std::u16string sub = u"Categories\\";
            sub.append(reinterpret_cast<const char16_t *>(cat_str), 36);
            if (g_reg.RegOpenKeyExW(root.h, wstr_u16(sub.c_str()), 0, KEY_READ_, cat_key.put()) == ERROR_SUCCESS_)
                scan_key = cat_key.h;
        }

        if (scan_key) {
            std::vector<DMO_PARTIAL_MEDIATYPE_> reg_types;
            for (DWORD idx = 0; ; idx++) {
                WCHAR sub_name[256];
                DWORD sub_len = 256;
                LONG err = g_reg.RegEnumKeyExW(scan_key, idx, sub_name, &sub_len, nullptr, nullptr, nullptr, nullptr);
                if (err == ERROR_NO_MORE_ITEMS_) break;
                if (err == ERROR_MORE_DATA_) continue;
                if (err != ERROR_SUCCESS_) break;

                GUID clsid{};
                if (!parse_dmo_guid(sub_name, &clsid)) continue;

                RegKey dmo_key;
                if (g_reg.RegOpenKeyExW(root.h, sub_name, 0, KEY_READ_, dmo_key.put()) != ERROR_SUCCESS_)
                    continue;

                if (!(dwFlags & DMO_ENUMF_INCLUDE_KEYED_) && key_has_subkey(dmo_key.h, wstr_u16(u"Keyed")))
                    continue;

                if (cInTypes > 0) {
                    if (!read_reg_types(dmo_key.h, wstr_u16(u"InputTypes"), reg_types) ||
                        !any_types_match(reg_types.data(), reg_types.size(), pInTypes, cInTypes))
                        continue;
                }

                if (cOutTypes > 0) {
                    if (!read_reg_types(dmo_key.h, wstr_u16(u"OutputTypes"), reg_types) ||
                        !any_types_match(reg_types.data(), reg_types.size(), pOutTypes, cOutTypes))
                        continue;
                }

                DmoEntry entry{};
                entry.clsid = clsid;
                entry.has_name = read_reg_default_string(dmo_key.h, entry.name);
                items.push_back(std::move(entry));
            }
        }
    }

    EnumDMO *en = new (std::nothrow) EnumDMO(std::move(items), 0);
    if (!en) return E_OUTOFMEMORY;
    *ppEnum = en;
    return S_OK;
}

static bool parse_dmo_guid_any(const WCHAR *s, GUID *out)
{
    if (!s || !out) return false;
    WCHAR tmp[37];
    if (s[0] == '{') {
        for (int i = 0; i < 36; i++) {
            if (!s[1 + i]) return false;
            tmp[i] = s[1 + i];
        }
        if (s[37] != '}' || s[38] != 0) return false;
        tmp[36] = 0;
        return parse_dmo_guid(tmp, out);
    }
    return parse_dmo_guid(s, out);
}

static WINAPI HRESULT tt_DMOGuidToStrW(WCHAR *szStr, const GUID *pguid)
{
    if (!szStr || !pguid) return E_POINTER;
    if (!tt_mem_writable(szStr, 37 * sizeof(WCHAR)) || !tt_mem_readable(pguid, sizeof(GUID)))
        return E_POINTER;
    GUID g{};
    memcpy(&g, pguid, sizeof(GUID));
    format_dmo_guid(g, szStr);
    return S_OK;
}

static WINAPI HRESULT tt_DMOGuidToStrA(char *szStr, const GUID *pguid)
{
    if (!szStr || !pguid) return E_POINTER;
    if (!tt_mem_writable(szStr, 37) || !tt_mem_readable(pguid, sizeof(GUID)))
        return E_POINTER;
    GUID g{};
    memcpy(&g, pguid, sizeof(GUID));
    WCHAR w[37];
    format_dmo_guid(g, w);
    for (int i = 0; i < 37; i++) szStr[i] = (char)w[i];
    return S_OK;
}

static WINAPI HRESULT tt_DMOStrToGuidW(const WCHAR *szStr, GUID *pguid)
{
    if (!szStr || !pguid) return E_POINTER;
    if (!tt_mem_writable(pguid, sizeof(GUID))) return E_POINTER;
    WCHAR buf[40] = {};
    for (int i = 0; i < 39; i++) {
        if (!tt_mem_readable(szStr + i, sizeof(WCHAR))) return E_POINTER;
        buf[i] = szStr[i];
        if (!buf[i]) break;
    }
    buf[39] = 0;
    GUID g{};
    if (!parse_dmo_guid_any(buf, &g)) return E_INVALIDARG;
    memcpy(pguid, &g, sizeof(GUID));
    return S_OK;
}

static WINAPI HRESULT tt_DMOStrToGuidA(const char *szStr, GUID *pguid)
{
    if (!szStr || !pguid) return E_POINTER;
    if (!tt_mem_writable(pguid, sizeof(GUID))) return E_POINTER;
    WCHAR buf[40] = {};
    for (int i = 0; i < 39; i++) {
        if (!tt_mem_readable(szStr + i, 1)) return E_POINTER;
        unsigned char c = (unsigned char)szStr[i];
        buf[i] = (WCHAR)c;
        if (!c) break;
    }
    buf[39] = 0;
    GUID g{};
    if (!parse_dmo_guid_any(buf, &g)) return E_INVALIDARG;
    memcpy(pguid, &g, sizeof(GUID));
    return S_OK;
}

TT_EXPORTS("msdmo", msdmo,
    TT_X(MoInitMediaType),
    TT_X(MoCreateMediaType),
    TT_X(MoFreeMediaType),
    TT_X(MoDeleteMediaType),
    TT_X(MoCopyMediaType),
    TT_X(MoDuplicateMediaType),
    TT_X(DMORegister),
    TT_X(DMOUnregister),
    TT_X(DMOGetName),
    TT_X(DMOGetTypes),
    TT_X(DMOEnum),
    TT_X(DMOGuidToStrA),
    TT_X(DMOGuidToStrW),
    TT_X(DMOStrToGuidA),
    TT_X(DMOStrToGuidW))
