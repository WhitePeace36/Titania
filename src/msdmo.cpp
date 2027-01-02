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
#include "util/com_alloc.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/try_alloc.h"
#include "util/guid.h"
#include "util/reg_list.h"
#include "util/sysv_lock.h"
#include "util/unwind_lock.h"
#include "util/unwind_undo.h"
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
constexpr LONG ERROR_NOT_ENOUGH_MEMORY_ = 8;
constexpr LONG ERROR_MORE_DATA_ = 234;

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
    LOAD_REG(RegCloseKey);
#undef LOAD_REG
}

static bool ensure_reg_api()
{
    pthread_once(&g_reg_once, init_reg_api);
    return g_reg.RegCreateKeyExW && g_reg.RegOpenKeyExW && g_reg.RegSetValueExW &&
           g_reg.RegQueryValueExW &&
           g_reg.RegCloseKey;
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
    tt_guid_format_w(g, out, 37, true, false);
}

static bool parse_dmo_guid(const WCHAR *s, GUID *out)
{
    return tt_guid_parse_w(s, out, TT_GUID_BARE_ONLY);
}

static LONG read_reg_blob(HANDLE key, LPCWSTR value_name, DWORD *out_type, std::vector<BYTE> &out)
{
    out.clear();
    DWORD type = 0;
    DWORD sz = 0;
    LONG err = g_reg.RegQueryValueExW(key, value_name, nullptr, &type, nullptr, &sz);
    if (err != ERROR_SUCCESS_ && err != ERROR_MORE_DATA_) return err;

    for (int attempt = 0; attempt < 4; attempt++) {
        if (sz == 0) {
            out.clear();
            if (out_type) *out_type = type;
            return ERROR_SUCCESS_;
        }
        if (!tt::try_vec_grow(out, sz)) {
            out.clear();
            return ERROR_NOT_ENOUGH_MEMORY_;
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
    if (!tt::try_str_reset_resize(out_str, nchars)) return false;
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
        if (!tt::try_vec_grow(out, count)) return false;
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
    /* (a category that cannot be read may name it, and one names it also when its key there may not be opened) */
    std::vector<std::u16string> cats;
    LONG err = tt_reg_list_keys(categories_key, cats);
    if (err && !tt_reg_gone(err)) return true;
    for (const auto &cat : cats) {
        RegKey cat_key, dmo_key;
        err = g_reg.RegOpenKeyExW(categories_key, wstr_u16(cat.c_str()), 0, KEY_READ_, cat_key.put());
        if (!err) err = g_reg.RegOpenKeyExW(cat_key.h, dmo_str, 0, KEY_READ_, dmo_key.put());
        if (!tt_reg_gone(err)) return true;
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
        if (pcItemsFetched && !tt_mem_writable(pcItemsFetched, sizeof(*pcItemsFetched))) return E_POINTER;
        if (cItemsToFetch > 0 && !tt_probe_write_array(pCLSID, cItemsToFetch, sizeof(GUID))) return E_POINTER;
        if (Names && cItemsToFetch > 0 && !tt_probe_write_array(Names, cItemsToFetch, sizeof(WCHAR *))) return E_POINTER;
        DWORD zero = 0;
        if (pcItemsFetched && !tt_poke_copy(pcItemsFetched, &zero, sizeof(zero))) return E_POINTER;
        if (cItemsToFetch == 0) return S_OK;

        size_t start_pos = 0;
        DWORD to_copy = 0;
        {
            tt::SysvScopedLock lock(mu_);
            start_pos = pos_;
            size_t avail = pos_ < items_.size() ? (items_.size() - pos_) : 0;
            to_copy = (DWORD)std::min<size_t>(avail, (size_t)cItemsToFetch);
            pos_ += to_copy;
        }

        auto rollback = [&]() {
            tt::SysvScopedLock lock(mu_);
            if (pos_ == start_pos + to_copy) pos_ = start_pos;
        };

        std::vector<GUID> clsids;
        std::vector<WCHAR *> names;
        if (to_copy > 0) {
            if (!tt::try_vec_grow(clsids, to_copy) || (Names && !tt::try_vec_grow(names, to_copy))) {
                rollback();
                return E_OUTOFMEMORY;
            }
            for (DWORD i = 0; i < to_copy; i++) {
                const DmoEntry &e = items_[start_pos + i];
                clsids.push_back(e.clsid);
                if (Names) {
                    if (e.has_name) {
                        WCHAR *copy = tt_co_wcsdup(reinterpret_cast<const WCHAR *>(e.name.c_str()));
                        if (!copy) {
                            for (WCHAR *p : names) if (p) tt_CoTaskMemFree(p);
                            rollback();
                            return E_OUTOFMEMORY;
                        }
                        names.push_back(copy);
                    } else {
                        names.push_back(nullptr);
                    }
                }
            }
            if (!tt_poke_copy(pCLSID, clsids.data(), clsids.size() * sizeof(GUID)) ||
                (Names && !tt_poke_copy(Names, names.data(), names.size() * sizeof(WCHAR *)))) {
                for (WCHAR *p : names) if (p) tt_CoTaskMemFree(p);
                rollback();
                return E_POINTER;
            }
        }

        if (pcItemsFetched && !tt_poke_copy(pcItemsFetched, &to_copy, sizeof(to_copy))) {
            for (WCHAR *p : names) if (p) tt_CoTaskMemFree(p);
            rollback();
            return E_POINTER;
        }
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
        if (!tt_probe_out_ptr((void **)ppEnum)) return E_POINTER;
        return E_NOTIMPL;
    }
};

} // namespace

/* ================================================================== Media Type Runtime (dmort.h) */

static bool mo_valid_unk(tt::IUnknown *u)
{
    return tt_probe_com_iface(u, 3, true);
}

static WINAPI HRESULT tt_MoInitMediaType(DMO_MEDIA_TYPE_ *pmt, DWORD cbFormat)
{
    if (!pmt || !tt_mem_writable(pmt, sizeof(*pmt))) return E_POINTER;
    if (cbFormat > 0 && !tt::can_alloc_hw(cbFormat)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return E_OUTOFMEMORY; }
    DMO_MEDIA_TYPE_ init{};
    if (cbFormat > 0) {
        BYTE *buf = (BYTE *)tt_CoTaskMemAlloc(cbFormat);
        if (!buf) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return E_OUTOFMEMORY; }
        init.pbFormat = buf;
        init.cbFormat = cbFormat;
    }
    if (!tt_poke_copy(pmt, &init, sizeof(init))) {
        if (init.pbFormat) tt_CoTaskMemFree(init.pbFormat);
        return E_POINTER;
    }
    return S_OK;
}

static WINAPI HRESULT tt_MoCreateMediaType(DMO_MEDIA_TYPE_ **ppmt, DWORD cbFormat)
{
    if (!ppmt || !tt_mem_writable(ppmt, sizeof(*ppmt))) return E_POINTER;
    *ppmt = nullptr;
    DMO_MEDIA_TYPE_ *mt = (DMO_MEDIA_TYPE_ *)tt_CoTaskMemAlloc(sizeof(DMO_MEDIA_TYPE_));
    if (!mt) return E_OUTOFMEMORY;
    HRESULT hr = tt_MoInitMediaType(mt, cbFormat);
    if (hr < 0) {
        tt_CoTaskMemFree(mt);
        return hr;
    }
    *ppmt = mt;
    return S_OK;
}

static void unwind_mo_release(void *p)
{
    if (p && !tt_unwind_ending && mo_valid_unk(static_cast<tt::IUnknown *>(p))) {
        tt::AppCall app;
        static_cast<tt::IUnknown *>(p)->Release();
    }
}

static WINAPI HRESULT tt_MoFreeMediaType(DMO_MEDIA_TYPE_ *pmt)
{
    if (!pmt || !tt_mem_writable(pmt, sizeof(*pmt))) return E_POINTER;
    BYTE *pb = pmt->pbFormat;
    tt::IUnknown *u = pmt->pUnk;
    pmt->pbFormat = nullptr;
    pmt->pUnk = nullptr;
    if (pb) {
        if (u) {
            tt::UnwindUndo u_u(u, unwind_mo_release);
            tt_CoTaskMemFree(pb);
            u_u.end();
        } else {
            tt_CoTaskMemFree(pb);
        }
    }
    if (u && mo_valid_unk(u)) { tt::AppCall app; u->Release(); }
    return S_OK;
}

static void unwind_cotask_free(void *p) { if (p && !tt_unwind_ending) tt_CoTaskMemFree(p); }
static void unwind_free_dup_mt(void *p)
{
    if (!p || tt_unwind_ending) return;
    auto *mt = (DMO_MEDIA_TYPE_ *)p;
    BYTE *pb = mt->pbFormat;
    tt::IUnknown *u = mt->pUnk;
    mt->pbFormat = nullptr;
    mt->pUnk = nullptr;
    tt::UnwindUndo mt_u(mt, unwind_cotask_free);
    if (pb) {
        if (u) {
            tt::UnwindUndo u_u(u, unwind_mo_release);
            tt_CoTaskMemFree(pb);
            u_u.end();
        } else {
            tt_CoTaskMemFree(pb);
        }
    }
    if (u && mo_valid_unk(u)) { tt::AppCall app; u->Release(); }
    mt_u.end();
    tt_CoTaskMemFree(mt);
}

static WINAPI HRESULT tt_MoDeleteMediaType(DMO_MEDIA_TYPE_ *pmt)
{
    if (!pmt || !tt_mem_writable(pmt, sizeof(*pmt))) return E_POINTER;
    tt::UnwindUndo mt_undo(pmt, unwind_cotask_free);
    tt_MoFreeMediaType(pmt);
    mt_undo.end();
    tt_CoTaskMemFree(pmt);
    return S_OK;
}

static WINAPI HRESULT tt_MoCopyMediaType(DMO_MEDIA_TYPE_ *pmtDest, const DMO_MEDIA_TYPE_ *pmtSrc)
{
    DMO_MEDIA_TYPE_ src{};
    if (!pmtDest || !pmtSrc || !tt_mem_writable(pmtDest, sizeof(*pmtDest)) || !tt_peek_copy(&src, pmtSrc, sizeof(src)))
        return E_POINTER;
    if (pmtDest == pmtSrc) {
        if (src.cbFormat > 0 && !src.pbFormat) {
            ULONG zero = 0;
            if (!tt_poke_copy(&pmtDest->cbFormat, &zero, sizeof(zero))) return E_POINTER;
        }
        return S_OK;
    }

    BYTE *fmt = nullptr;
    ULONG fmt_size = 0;
    if (src.cbFormat > 0 && src.pbFormat) {
        if (!tt_mem_readable(src.pbFormat, src.cbFormat)) return E_POINTER;
        fmt = (BYTE *)tt_CoTaskMemAlloc(src.cbFormat);
        if (!fmt) return E_OUTOFMEMORY;
        if (!tt_peek_copy(fmt, src.pbFormat, src.cbFormat)) {
            tt_CoTaskMemFree(fmt);
            return E_POINTER;
        }
        fmt_size = src.cbFormat;
    }

    tt::IUnknown *unk = src.pUnk;
    DMO_MEDIA_TYPE_ dst = src;
    dst.pbFormat = fmt;
    dst.cbFormat = fmt_size;
    dst.pUnk = nullptr;
    if (!tt_poke_copy(pmtDest, &dst, sizeof(dst))) {
        if (fmt) tt_CoTaskMemFree(fmt);
        return E_POINTER;
    }
    if (mo_valid_unk(unk)) {
        tt::AppCall app;
        unk->AddRef();
        if (!tt_poke_copy(&pmtDest->pUnk, &unk, sizeof(unk))) {
            unk->Release();
            return E_POINTER;
        }
    } else {
        if (!tt_poke_copy(&pmtDest->pUnk, &unk, sizeof(unk))) return E_POINTER;
    }
    return S_OK;
}

static WINAPI HRESULT tt_MoDuplicateMediaType(DMO_MEDIA_TYPE_ **ppmtDest, const DMO_MEDIA_TYPE_ *pmtSrc)
{
    if (!ppmtDest || !tt_mem_writable(ppmtDest, sizeof(*ppmtDest))) return E_POINTER;
    *ppmtDest = nullptr;
    if (!pmtSrc || !tt_mem_readable(pmtSrc, sizeof(*pmtSrc))) return E_POINTER;
    DMO_MEDIA_TYPE_ *mt = (DMO_MEDIA_TYPE_ *)tt_CoTaskMemAlloc(sizeof(DMO_MEDIA_TYPE_));
    if (!mt) return E_OUTOFMEMORY;
    memset(mt, 0, sizeof(DMO_MEDIA_TYPE_));
    tt::UnwindUndo mt_undo(mt, unwind_free_dup_mt);
    HRESULT hr = tt_MoCopyMediaType(mt, pmtSrc);
    mt_undo.end();
    if (hr < 0) {
        tt_CoTaskMemFree(mt);
        return hr;
    }
    if (!tt_poke(ppmtDest, mt)) {
        tt_MoDeleteMediaType(mt);
        return E_POINTER;
    }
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
    GUID clsid{}, cat{};
    if (!tt_probe_read_guid(clsidDMO, &clsid) || !tt_probe_read_guid(guidCategory, &cat)) return E_POINTER;
    if (cat == GUID_NULL_ || clsid == GUID_NULL_) return E_INVALIDARG;
    /* Win11 26100: GUID_NULL checked first -> E_INVALIDARG (S140-RP-08); NULL szName with valid GUIDs -> E_FAIL (S147-RP-23). */
    if (!szName) return E_FAIL;
    if ((cInTypes > 0 && !pInTypes) || (cOutTypes > 0 && !pOutTypes)) return E_INVALIDARG;
    size_t in_cb = 0, out_cb = 0;
    if (!tt::checked_mul((size_t)cInTypes, sizeof(DMO_PARTIAL_MEDIATYPE_), &in_cb) || in_cb > UINT32_MAX ||
        !tt::checked_mul((size_t)cOutTypes, sizeof(DMO_PARTIAL_MEDIATYPE_), &out_cb) || out_cb > UINT32_MAX)
        return E_INVALIDARG;
    if (cInTypes > 0 && !tt_mem_readable(pInTypes, in_cb)) return E_POINTER;
    if (cOutTypes > 0 && !tt_mem_readable(pOutTypes, out_cb)) return E_POINTER;

    std::u16string name_snap;
    bool name_oom = false;
    if (!tt_peek_guest_wstr(szName, name_snap, false, &name_oom))
        return name_oom ? E_OUTOFMEMORY : E_POINTER;
    size_t name_chars_nul = 0, name_cb = 0;
    if (!tt::checked_add(name_snap.size(), (size_t)1, &name_chars_nul) ||
        !tt::checked_mul(name_chars_nul, sizeof(WCHAR), &name_cb) || name_cb > UINT32_MAX)
        return E_OUTOFMEMORY;
    DWORD name_bytes = (DWORD)name_cb;

    if (!ensure_reg_api()) return E_FAIL;

    RegKey root;
    LONG err = g_reg.RegCreateKeyExW(hkcr_handle(), wstr_u16(u"DirectShow\\MediaObjects"),
                                     0, nullptr, 0, KEY_WRITE_, nullptr, root.put(), nullptr);
    if (err != ERROR_SUCCESS_) return hresult_from_win32(err);

    WCHAR dmo_str[37];
    format_dmo_guid(clsid, dmo_str);

    RegKey dmo_key;
    err = g_reg.RegCreateKeyExW(root.h, dmo_str, 0, nullptr, 0, KEY_READ_ | KEY_WRITE_ | KEY_DELETE_, nullptr, dmo_key.put(), nullptr);
    if (err != ERROR_SUCCESS_) return hresult_from_win32(err);

    err = g_reg.RegSetValueExW(dmo_key.h, nullptr, 0, REG_SZ_, (const BYTE *)name_snap.c_str(), name_bytes);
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
        tt_reg_delete_tree(dmo_key.h, (const char16_t *)wstr_u16(u"Keyed"));
    }

    RegKey cats;
    err = g_reg.RegCreateKeyExW(root.h, wstr_u16(u"Categories"), 0, nullptr, 0, KEY_WRITE_, nullptr, cats.put(), nullptr);
    if (err != ERROR_SUCCESS_) return hresult_from_win32(err);

    WCHAR cat_str[37];
    format_dmo_guid(cat, cat_str);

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
    GUID clsid{}, cat{};
    if (!tt_probe_read_guid(clsidDMO, &clsid) || !tt_probe_read_guid(guidCategory, &cat)) return E_POINTER;
    if (!ensure_reg_api()) return E_FAIL;

    RegKey root;
    LONG root_err = g_reg.RegOpenKeyExW(hkcr_handle(), wstr_u16(u"DirectShow\\MediaObjects"),
                                        0, KEY_READ_ | KEY_WRITE_ | KEY_DELETE_, root.put());
    if (root_err != ERROR_SUCCESS_)
        return (cat != GUID_NULL_ && tt_reg_gone(root_err)) ? S_OK : S_FALSE;

    WCHAR dmo_str[37];
    format_dmo_guid(clsid, dmo_str);

    bool removed_any = false;
    bool missing_cat = false;
    RegKey cats;
    LONG cats_err = g_reg.RegOpenKeyExW(root.h, wstr_u16(u"Categories"),
                                        0, KEY_READ_ | KEY_WRITE_ | KEY_ENUMERATE_SUB_KEYS_, cats.put());
    if (cats_err != ERROR_SUCCESS_ && !tt_reg_gone(cats_err)) return S_FALSE;   /* one that cannot be read may name the DMO */
    bool have_cats = cats_err == ERROR_SUCCESS_;

    if (have_cats) {
        if (cat == GUID_NULL_) {
            std::vector<std::u16string> names;
            LONG err = tt_reg_list_keys(cats.h, names);
            if (err && !tt_reg_gone(err)) return hresult_from_win32(err);
            for (const auto &name : names) {
                RegKey cat_key;
                if (g_reg.RegOpenKeyExW(cats.h, wstr_u16(name.c_str()), 0, KEY_READ_ | KEY_WRITE_ | KEY_DELETE_, cat_key.put()) == ERROR_SUCCESS_) {
                    if (tt_reg_delete_tree(cat_key.h, (const char16_t *)dmo_str) == ERROR_SUCCESS_)
                        removed_any = true;
                }
            }
        } else {
            WCHAR cat_str[37];
            format_dmo_guid(cat, cat_str);
            RegKey cat_key;
            LONG cat_err = g_reg.RegOpenKeyExW(cats.h, cat_str, 0, KEY_READ_ | KEY_WRITE_ | KEY_DELETE_, cat_key.put());
            if (cat_err == ERROR_SUCCESS_) {
                if (tt_reg_delete_tree(cat_key.h, (const char16_t *)dmo_str) == ERROR_SUCCESS_)
                    removed_any = true;
            } else if (tt_reg_gone(cat_err)) {
                missing_cat = true;
            }
        }
    } else if (cat != GUID_NULL_) {
        missing_cat = true;
    }

    bool referenced = is_dmo_referenced_in_any_category(cats.h, dmo_str);
    if (!referenced) {
        if (tt_reg_delete_tree(root.h, (const char16_t *)dmo_str) == ERROR_SUCCESS_)
            removed_any = true;
    }

    /* Win11 26100: missing category key on unreferenced DMO returns S_OK (S147-RP-23); existing category without DMO returns S_FALSE (S140-RP-08). */
    return (removed_any || (missing_cat && !referenced)) ? S_OK : S_FALSE;
}

namespace {
constexpr GUID dmo_fourcc_guid(DWORD fcc)
{
    return { fcc, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71 } };
}
constexpr GUID kMediaTypeAudio = { 0x73647561, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71 } };
constexpr GUID kMediaTypeVideo = { 0x73646976, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71 } };
constexpr GUID kSubPCM = dmo_fourcc_guid(0x00000001);
constexpr GUID kSubFloat = dmo_fourcc_guid(0x00000003);
constexpr GUID kSubMP3 = dmo_fourcc_guid(0x00000055);
constexpr GUID kSubMSAudio1 = dmo_fourcc_guid(0x00000160);
constexpr GUID kSubWMA2 = dmo_fourcc_guid(0x00000161);
constexpr GUID kSubWMA3 = dmo_fourcc_guid(0x00000162);
constexpr GUID kSubWMALossless = dmo_fourcc_guid(0x00000163);
constexpr GUID kSubWMV1 = dmo_fourcc_guid(0x31564D57);
constexpr GUID kSubWMV2 = dmo_fourcc_guid(0x32564D57);
constexpr GUID kSubWMV3 = dmo_fourcc_guid(0x33564D57);
constexpr GUID kSubWMVA = dmo_fourcc_guid(0x41564D57);
constexpr GUID kSubWVC1 = dmo_fourcc_guid(0x31435657);
constexpr GUID kSubWMVP = dmo_fourcc_guid(0x50564D57);
constexpr GUID kSubWVP2 = dmo_fourcc_guid(0x32505657);
constexpr GUID kSubVC1S = dmo_fourcc_guid(0x53314356);
constexpr GUID kSubYV12 = dmo_fourcc_guid(0x32315659);
constexpr GUID kSubYUY2 = dmo_fourcc_guid(0x32595559);
constexpr GUID kSubUYVY = dmo_fourcc_guid(0x59565955);
constexpr GUID kSubYVYU = dmo_fourcc_guid(0x55595659);
constexpr GUID kSubNV11 = dmo_fourcc_guid(0x3131564E);
constexpr GUID kSubNV12 = dmo_fourcc_guid(0x3231564E);
constexpr GUID kSubAYUV = dmo_fourcc_guid(0x56555941);
constexpr GUID kSubI420 = dmo_fourcc_guid(0x30323449);
constexpr GUID kSubIYUV = dmo_fourcc_guid(0x56555949);
constexpr GUID kSubV216 = dmo_fourcc_guid(0x36313256);
constexpr GUID kSubV410 = dmo_fourcc_guid(0x30313456);
constexpr GUID kSubY41P = dmo_fourcc_guid(0x50313459);
constexpr GUID kSubY41T = dmo_fourcc_guid(0x54313459);
constexpr GUID kSubY42T = dmo_fourcc_guid(0x54323459);
constexpr GUID kSubYVU9 = dmo_fourcc_guid(0x39555659);
constexpr GUID kSubRGB32 = { 0xE436EB7E, 0x524F, 0x11CE, { 0x9F, 0x53, 0x00, 0x20, 0xAF, 0x0B, 0xA7, 0x70 } };
constexpr GUID kSubRGB24 = { 0xE436EB7D, 0x524F, 0x11CE, { 0x9F, 0x53, 0x00, 0x20, 0xAF, 0x0B, 0xA7, 0x70 } };
constexpr GUID kSubRGB565 = { 0xE436EB7B, 0x524F, 0x11CE, { 0x9F, 0x53, 0x00, 0x20, 0xAF, 0x0B, 0xA7, 0x70 } };
constexpr GUID kSubRGB555 = { 0xE436EB7C, 0x524F, 0x11CE, { 0x9F, 0x53, 0x00, 0x20, 0xAF, 0x0B, 0xA7, 0x70 } };
constexpr GUID kSubRGB8 = { 0xE436EB7A, 0x524F, 0x11CE, { 0x9F, 0x53, 0x00, 0x20, 0xAF, 0x0B, 0xA7, 0x70 } };

struct BuiltinDmoInfo {
    GUID clsid;
    const char16_t *name;
    GUID major;
    const GUID *in_subs;
    size_t n_in;
    const GUID *out_subs;
    size_t n_out;
};

static const GUID kDmoPcmFloat[] = { kSubPCM, kSubFloat };
static const GUID kDmoMp3In[] = { kSubMP3 };
static const GUID kDmoMp3Out[] = { kSubPCM };
static const GUID kDmoWmaIn[] = { kSubMSAudio1, kSubWMA2, kSubWMA3, kSubWMALossless };
static const GUID kDmoWmvIn[] = { kSubWMV1, kSubWMV2, kSubWMV3, kSubWMVA, kSubWVC1, kSubWMVP, kSubWVP2, kSubVC1S };
static const GUID kDmoWmvOut[] = {
    kSubYV12, kSubYUY2, kSubUYVY, kSubYVYU, kSubNV11, kSubNV12,
    kSubRGB32, kSubRGB24, kSubRGB565, kSubRGB555, kSubRGB8
};
static const GUID kDmoColorIn[] = {
    kSubYV12, kSubYUY2, kSubUYVY, kSubAYUV, kSubNV12, kSubRGB32, kSubRGB565, kSubI420,
    kSubIYUV, kSubYVYU, kSubRGB24, kSubRGB555, kSubRGB8, kSubV216, kSubV410, kSubNV11,
    kSubY41P, kSubY41T, kSubY42T, kSubYVU9
};
static const GUID kDmoColorOut[] = {
    kSubYV12, kSubYUY2, kSubUYVY, kSubAYUV, kSubNV12, kSubRGB32, kSubRGB565, kSubI420,
    kSubIYUV, kSubYVYU, kSubRGB24, kSubRGB555, kSubRGB8, kSubV216, kSubV410, kSubNV11
};
static const GUID kDmoResizerTypes[] = {
    kSubIYUV, kSubYUY2, kSubUYVY, kSubI420, kSubRGB32, kSubRGB24, kSubRGB565,
    kSubRGB8, kSubRGB555, kSubAYUV, kSubV216, kSubYV12, kSubYVU9
};

static const BuiltinDmoInfo kBuiltinDmos[] = {
    { { 0x745057C7, 0xF353, 0x4F2D, { 0xA7, 0xEE, 0x58, 0x43, 0x44, 0x77, 0x73, 0x0E } },
      u"AEC", kMediaTypeAudio, kDmoPcmFloat, 2, kDmoPcmFloat, 2 },
    { { 0xF447B69E, 0x1884, 0x4A7E, { 0x80, 0x55, 0x34, 0x6F, 0x74, 0xD6, 0xED, 0xB3 } },
      u"Resampler DMO", kMediaTypeAudio, kDmoPcmFloat, 2, kDmoPcmFloat, 2 },
    { { 0xBBEEA841, 0x0A63, 0x4F52, { 0xA7, 0xAB, 0xA9, 0xB3, 0xA8, 0x4E, 0xD3, 0x8A } },
      u"MP3 Decoder DMO", kMediaTypeAudio, kDmoMp3In, 1, kDmoMp3Out, 1 },
    { { 0x2EEB4ADF, 0x4578, 0x4D10, { 0xBC, 0xA7, 0xBB, 0x95, 0x5F, 0x56, 0x32, 0x0A } },
      u"WMAudio Decoder DMO", kMediaTypeAudio, kDmoWmaIn, 4, kDmoPcmFloat, 2 },
    { { 0x82D353DF, 0x90BD, 0x4382, { 0x8B, 0xC2, 0x3F, 0x61, 0x92, 0xB7, 0x6E, 0x34 } },
      u"WMVideo Decoder DMO", kMediaTypeVideo, kDmoWmvIn, 8, kDmoWmvOut, 11 },
    { { 0x98230571, 0x0087, 0x4204, { 0xB0, 0x20, 0x32, 0x82, 0x53, 0x8E, 0x57, 0xD3 } },
      u"Color Converter DMO", kMediaTypeVideo, kDmoColorIn, 20, kDmoColorOut, 16 },
    { { 0x1EA1EA14, 0x48F4, 0x4054, { 0xAD, 0x1A, 0xE8, 0xAE, 0xE1, 0x0A, 0xC8, 0x05 } },
      u"Resizer DMO", kMediaTypeVideo, kDmoResizerTypes, 13, kDmoResizerTypes, 13 },
};

static const BuiltinDmoInfo *find_builtin_dmo(const GUID &clsid)
{
    for (const auto &b : kBuiltinDmos)
        if (tt_guid_eq(b.clsid, clsid)) return &b;
    return nullptr;
}
} // namespace

static WINAPI HRESULT tt_DMOGetName(const GUID *clsidDMO, WCHAR *szName)
{
    GUID clsid{};
    if (!tt_probe_read_guid(clsidDMO, &clsid)) return E_POINTER;
    if (!ensure_reg_api()) return E_FAIL;

    RegKey root;
    RegKey dmo_key;
    bool have_key = g_reg.RegOpenKeyExW(hkcr_handle(), wstr_u16(u"DirectShow\\MediaObjects"),
                                        0, KEY_READ_, root.put()) == ERROR_SUCCESS_;
    if (have_key) {
        WCHAR dmo_str[37];
        format_dmo_guid(clsid, dmo_str);
        have_key = g_reg.RegOpenKeyExW(root.h, dmo_str, 0, KEY_READ_, dmo_key.put()) == ERROR_SUCCESS_;
    }
    if (!have_key) {
        const BuiltinDmoInfo *bi = find_builtin_dmo(clsid);
        if (!bi) return E_FAIL;
        if (!szName) return E_POINTER;
        size_t len = 0;
        while (bi->name[len] && len < DMO_GETNAME_CAP - 1) len++;
        if (!tt_probe_write_array(szName, len + 1, sizeof(WCHAR))) return E_POINTER;
        WCHAR nul = 0;
        if ((len && !tt_poke_copy(szName, bi->name, len * sizeof(WCHAR))) ||
            !tt_poke_copy(szName + len, &nul, sizeof(nul)))
            return E_POINTER;
        return S_OK;
    }

    if (!szName) return E_POINTER;

    std::u16string name;
    if (!read_reg_default_string(dmo_key.h, name)) {
        WCHAR nul = 0;
        if (!tt_poke_copy(szName, &nul, sizeof(nul))) return E_POINTER;
        return S_FALSE;
    }

    size_t copy = std::min<size_t>(name.size(), DMO_GETNAME_CAP - 1);
    if (!tt_probe_write_array(szName, copy + 1, sizeof(WCHAR))) return E_POINTER;
    WCHAR nul = 0;
    if ((copy > 0 && !tt_poke_copy(szName, name.data(), copy * sizeof(WCHAR))) ||
        !tt_poke_copy(szName + copy, &nul, sizeof(nul)))
        return E_POINTER;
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
    GUID clsid{};
    if (!tt_probe_read_guid(clsidDMO, &clsid)) return E_POINTER;
    if (pulInputTypesSupplied && !tt_mem_writable(pulInputTypesSupplied, sizeof(*pulInputTypesSupplied))) return E_POINTER;
    if (pulOutputTypesSupplied && !tt_mem_writable(pulOutputTypesSupplied, sizeof(*pulOutputTypesSupplied))) return E_POINTER;
    if (ulInputTypesRequested > 0 && (!pInTypes || !pulInputTypesSupplied ||
                                      !tt_probe_write_array(pInTypes, ulInputTypesRequested, sizeof(DMO_PARTIAL_MEDIATYPE_))))
        return E_POINTER;
    if (ulOutputTypesRequested > 0 && (!pOutTypes || !pulOutputTypesSupplied ||
                                       !tt_probe_write_array(pOutTypes, ulOutputTypesRequested, sizeof(DMO_PARTIAL_MEDIATYPE_))))
        return E_POINTER;
    if (!ensure_reg_api()) return E_FAIL;

    RegKey root;
    RegKey dmo_key;
    bool have_key = g_reg.RegOpenKeyExW(hkcr_handle(), wstr_u16(u"DirectShow\\MediaObjects"),
                                        0, KEY_READ_, root.put()) == ERROR_SUCCESS_;
    if (have_key) {
        WCHAR dmo_str[37];
        format_dmo_guid(clsid, dmo_str);
        have_key = g_reg.RegOpenKeyExW(root.h, dmo_str, 0, KEY_READ_, dmo_key.put()) == ERROR_SUCCESS_;
    }

    ULONG zero = 0;
    if (!have_key) {
        const BuiltinDmoInfo *bi = find_builtin_dmo(clsid);
        if (!bi) return E_FAIL;
        if (pulInputTypesSupplied && !tt_poke_copy(pulInputTypesSupplied, &zero, sizeof(zero))) return E_POINTER;
        if (pulOutputTypesSupplied && !tt_poke_copy(pulOutputTypesSupplied, &zero, sizeof(zero))) return E_POINTER;
        if (ulInputTypesRequested > 0) {
            ULONG n = (ULONG)std::min<size_t>(bi->n_in, (size_t)ulInputTypesRequested);
            for (ULONG i = 0; i < n; i++) {
                DMO_PARTIAL_MEDIATYPE_ mt{ bi->major, bi->in_subs[i] };
                if (!tt_poke_copy(pInTypes + i, &mt, sizeof(mt))) return E_POINTER;
            }
            if (!tt_poke_copy(pulInputTypesSupplied, &n, sizeof(n))) return E_POINTER;
        }
        if (ulOutputTypesRequested > 0) {
            ULONG n = (ULONG)std::min<size_t>(bi->n_out, (size_t)ulOutputTypesRequested);
            for (ULONG i = 0; i < n; i++) {
                DMO_PARTIAL_MEDIATYPE_ mt{ bi->major, bi->out_subs[i] };
                if (!tt_poke_copy(pOutTypes + i, &mt, sizeof(mt))) return E_POINTER;
            }
            if (!tt_poke_copy(pulOutputTypesSupplied, &n, sizeof(n))) return E_POINTER;
        }
        return S_OK;
    }

    if (pulInputTypesSupplied && !tt_poke_copy(pulInputTypesSupplied, &zero, sizeof(zero))) return E_POINTER;
    if (pulOutputTypesSupplied && !tt_poke_copy(pulOutputTypesSupplied, &zero, sizeof(zero))) return E_POINTER;

    if (ulInputTypesRequested > 0) {
        std::vector<DMO_PARTIAL_MEDIATYPE_> in_types;
        if (read_reg_types(dmo_key.h, wstr_u16(u"InputTypes"), in_types) && !in_types.empty()) {
            ULONG n = (ULONG)std::min<size_t>(in_types.size(), (size_t)ulInputTypesRequested);
            if (!tt_poke_copy(pInTypes, in_types.data(), (size_t)n * sizeof(DMO_PARTIAL_MEDIATYPE_)) ||
                !tt_poke_copy(pulInputTypesSupplied, &n, sizeof(n)))
                return E_POINTER;
        }
    }

    if (ulOutputTypesRequested > 0) {
        std::vector<DMO_PARTIAL_MEDIATYPE_> out_types;
        if (read_reg_types(dmo_key.h, wstr_u16(u"OutputTypes"), out_types) && !out_types.empty()) {
            ULONG n = (ULONG)std::min<size_t>(out_types.size(), (size_t)ulOutputTypesRequested);
            if (!tt_poke_copy(pOutTypes, out_types.data(), (size_t)n * sizeof(DMO_PARTIAL_MEDIATYPE_)) ||
                !tt_poke_copy(pulOutputTypesSupplied, &n, sizeof(n)))
                return E_POINTER;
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
    if (!tt_probe_out_ptr((void **)ppEnum)) return E_POINTER;
    GUID cat{};
    if (!tt_probe_read_guid(guidCategory, &cat)) return E_POINTER;
    if ((cInTypes > 0 && !pInTypes) || (cOutTypes > 0 && !pOutTypes)) return E_INVALIDARG;
    if (cInTypes > 0 && !tt_probe_read_array(pInTypes, cInTypes, sizeof(DMO_PARTIAL_MEDIATYPE_))) return E_POINTER;
    if (cOutTypes > 0 && !tt_probe_read_array(pOutTypes, cOutTypes, sizeof(DMO_PARTIAL_MEDIATYPE_))) return E_POINTER;
    std::vector<DMO_PARTIAL_MEDIATYPE_> in_snap, out_snap;
    if (cInTypes > 0) {
        if (!tt::try_vec_grow(in_snap, cInTypes)) return E_OUTOFMEMORY;
        in_snap.resize(cInTypes);
        if (!tt_peek_copy(in_snap.data(), pInTypes, (size_t)cInTypes * sizeof(DMO_PARTIAL_MEDIATYPE_))) return E_POINTER;
    }
    if (cOutTypes > 0) {
        if (!tt::try_vec_grow(out_snap, cOutTypes)) return E_OUTOFMEMORY;
        out_snap.resize(cOutTypes);
        if (!tt_peek_copy(out_snap.data(), pOutTypes, (size_t)cOutTypes * sizeof(DMO_PARTIAL_MEDIATYPE_))) return E_POINTER;
    }
    if (!ensure_reg_api()) return E_FAIL;

    std::vector<DmoEntry> items;

    RegKey root;
    if (g_reg.RegOpenKeyExW(hkcr_handle(), wstr_u16(u"DirectShow\\MediaObjects"),
                            0, KEY_READ_, root.put()) == ERROR_SUCCESS_) {
        RegKey cat_key;
        HANDLE scan_key = nullptr;
        if (cat == GUID_NULL_) {
            scan_key = root.h;
        } else {
            WCHAR cat_str[37];
            format_dmo_guid(cat, cat_str);
            std::u16string sub = u"Categories\\";
            sub.append(reinterpret_cast<const char16_t *>(cat_str), 36);
            if (g_reg.RegOpenKeyExW(root.h, wstr_u16(sub.c_str()), 0, KEY_READ_, cat_key.put()) == ERROR_SUCCESS_)
                scan_key = cat_key.h;
        }

        if (scan_key) {
            std::vector<DMO_PARTIAL_MEDIATYPE_> reg_types;
            std::vector<std::u16string> names;
            LONG err = tt_reg_list_keys(scan_key, names);
            if (err && !tt_reg_gone(err)) return hresult_from_win32(err);
            for (const auto &name : names) {
                const WCHAR *sub_name = wstr_u16(name.c_str());
                GUID clsid{};
                if (!parse_dmo_guid(sub_name, &clsid)) continue;

                RegKey dmo_key;
                if (g_reg.RegOpenKeyExW(root.h, sub_name, 0, KEY_READ_, dmo_key.put()) != ERROR_SUCCESS_)
                    continue;

                if (!(dwFlags & DMO_ENUMF_INCLUDE_KEYED_) && key_has_subkey(dmo_key.h, wstr_u16(u"Keyed")))
                    continue;

                if (cInTypes > 0) {
                    if (!read_reg_types(dmo_key.h, wstr_u16(u"InputTypes"), reg_types) ||
                        !any_types_match(reg_types.data(), reg_types.size(), in_snap.data(), cInTypes))
                        continue;
                }

                if (cOutTypes > 0) {
                    if (!read_reg_types(dmo_key.h, wstr_u16(u"OutputTypes"), reg_types) ||
                        !any_types_match(reg_types.data(), reg_types.size(), out_snap.data(), cOutTypes))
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
    IEnumDMO_ *out = en;
    if (!tt_poke_copy(ppEnum, &out, sizeof(out))) {
        en->Release();
        return E_POINTER;
    }
    return S_OK;
}

static WINAPI HRESULT tt_DMOGuidToStrW(WCHAR *szStr, const GUID *pguid)
{
    if (!szStr || !pguid) return E_POINTER;
    GUID g{};
    if (!tt_mem_writable(szStr, 37 * sizeof(WCHAR)) || !tt_peek_copy(&g, pguid, sizeof(GUID)))
        return E_POINTER;
    WCHAR w[37];
    format_dmo_guid(g, w);
    return tt_poke_copy(szStr, w, sizeof(w)) ? S_OK : E_POINTER;
}

static WINAPI HRESULT tt_DMOGuidToStrA(char *szStr, const GUID *pguid)
{
    if (!szStr || !pguid) return E_POINTER;
    GUID g{};
    if (!tt_mem_writable(szStr, 37) || !tt_peek_copy(&g, pguid, sizeof(GUID)))
        return E_POINTER;
    WCHAR w[37];
    format_dmo_guid(g, w);
    char a[37];
    for (int i = 0; i < 37; i++) a[i] = (char)w[i];
    return tt_poke_copy(szStr, a, sizeof(a)) ? S_OK : E_POINTER;
}

static WINAPI HRESULT tt_DMOStrToGuidW(const WCHAR *szStr, GUID *pguid)
{
    if (!szStr || !pguid) return E_POINTER;
    if (!tt_mem_writable(pguid, sizeof(GUID))) return E_POINTER;
    std::u16string snap;
    switch (tt_peek_cstr_u16(szStr, snap, 39, false)) {
    case TT_PROBE_STR_OK:       break;
    case TT_PROBE_STR_TOO_LONG: return E_INVALIDARG;
    case TT_PROBE_STR_OOM:      return E_OUTOFMEMORY;
    default:                    return E_POINTER;
    }
    GUID g{};
    if (!tt_guid_parse_w((const WCHAR *)snap.data(), snap.size(), &g, TT_GUID_BRACES_OPT)) return E_INVALIDARG;
    return tt_poke_copy(pguid, &g, sizeof(GUID)) ? S_OK : E_POINTER;
}

static WINAPI HRESULT tt_DMOStrToGuidA(const char *szStr, GUID *pguid)
{
    if (!szStr || !pguid) return E_POINTER;
    if (!tt_mem_writable(pguid, sizeof(GUID))) return E_POINTER;
    std::string snap;
    switch (tt_peek_cstr_u8(szStr, snap, 39, false)) {
    case TT_PROBE_STR_OK:       break;
    case TT_PROBE_STR_TOO_LONG: return E_INVALIDARG;
    case TT_PROBE_STR_OOM:      return E_OUTOFMEMORY;
    default:                    return E_POINTER;
    }
    GUID g{};
    if (!tt_guid_parse_a(snap.data(), snap.size(), &g, TT_GUID_BRACES_OPT)) return E_INVALIDARG;
    return tt_poke_copy(pguid, &g, sizeof(GUID)) ? S_OK : E_POINTER;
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
