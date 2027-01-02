/*
 * shell32: PIDL / ItemIDList manipulation, real IShellFolder/IShellFolder2 desktop and
 * filesystem namespace, SHBindTo*, IShellItem/IShellItem2/IShellItemArray, CIDA IDataObject,
 * temporary item properties, and A/W shell32 aliases.
 */
#include "shell32_ns.h"
#include "nls.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/peek_len.h"
#include "util/try_alloc.h"
#include "util/com_alloc.h"
#include "util/com_box.h"
#include "util/com_cold.h"
#include "util/com_publish.h"
#include "util/com_slots.h"
#include "util/istream_read.h"
#include "util/unwind_undo.h"
#include "util/box_vec.h"
#include "util/call_refs.h"
#include "util/k32_alloc.h"
#include "util/copy_over.h"
#include "util/sysv_lock.h"

#include <ctype.h>
#include <limits.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <wctype.h>
#include <algorithm>
#include <new>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif

/* ------------------------------------------------------------------ internal helpers */

namespace tt_shell32_pidl_com {
struct IXmlReader_s32 : tt::IUnknown {
    virtual HRESULT WINAPI SetInput(tt::IUnknown *input) = 0;
    virtual HRESULT WINAPI GetProperty(UINT property, LONG_PTR *value) = 0;
    virtual HRESULT WINAPI SetProperty(UINT property, LONG_PTR value) = 0;
    virtual HRESULT WINAPI Read(UINT *node_type) = 0;
    virtual HRESULT WINAPI GetNodeType(UINT *node_type) = 0;
    virtual HRESULT WINAPI MoveToFirstAttribute() = 0;
    virtual HRESULT WINAPI MoveToNextAttribute() = 0;
    virtual HRESULT WINAPI MoveToAttributeByName(const WCHAR *local_name, const WCHAR *namespaceUri) = 0;
    virtual HRESULT WINAPI MoveToElement() = 0;
    virtual HRESULT WINAPI GetQualifiedName(const WCHAR **qualifiedName, UINT *qualifiedName_length) = 0;
    virtual HRESULT WINAPI GetNamespaceUri(const WCHAR **namespaceUri, UINT *namespaceUri_length) = 0;
    virtual HRESULT WINAPI GetLocalName(const WCHAR **local_name, UINT *local_name_length) = 0;
    virtual HRESULT WINAPI GetPrefix(const WCHAR **prefix, UINT *prefix_length) = 0;
    virtual HRESULT WINAPI GetValue(const WCHAR **value, UINT *value_length) = 0;
    virtual HRESULT WINAPI ReadValueChunk(WCHAR *buffer, UINT chunk_size, UINT *read) = 0;
    virtual HRESULT WINAPI GetBaseUri(const WCHAR **baseUri, UINT *baseUri_length) = 0;
    virtual BOOL WINAPI IsDefault() = 0;
    virtual BOOL WINAPI IsEmptyElement() = 0;
    virtual HRESULT WINAPI GetLineNumber(UINT *lineNumber) = 0;
    virtual HRESULT WINAPI GetLinePosition(UINT *linePosition) = 0;
    virtual HRESULT WINAPI GetAttributeCount(UINT *attributeCount) = 0;
    virtual HRESULT WINAPI GetDepth(UINT *depth) = 0;
    virtual BOOL WINAPI IsEOF() = 0;
};
} // namespace tt_shell32_pidl_com

namespace {

void *sh_alloc_mem(size_t n) { return tt_CoTaskMemAlloc(n); }
void sh_free_mem(void *p) { if (p) tt_CoTaskMemFree(p); }
void rel_com_safe(void *p) { if (p && !tt_unwind_ending) tt::com_release_safe(static_cast<tt::IUnknown *>(p)); }
[[gnu::noinline, gnu::noipa, gnu::used, gnu::section(".text")]]
static bool sh_peek_wlen(const WCHAR *s, size_t *len) { return tt_peek_len(s, len); }
WCHAR *co_dup_wstr(const wstr &s)
{
    size_t bytes = 0;
    if (!tt::checked_mul(s.size() + 1, sizeof(WCHAR), &bytes)) return nullptr;
    WCHAR *p = (WCHAR *)sh_alloc_mem(bytes);
    if (p) memcpy(p, s.c_str(), bytes);
    return p;
}

size_t safe_pidl_size_bounded(const void *pidl, size_t max) { return tt_shell::pidl_size(pidl, max); }
size_t safe_pidl_size(const void *pidl) { return tt_shell::pidl_size(pidl); }

void clear_propvar(PROPVARIANT *pv)
{
    if (!pv) return;
    if (auto fn = TT_BUILTIN_FN("ole32", PropVariantClear, HRESULT, PROPVARIANT *))
        fn(pv);
    else
        memset(pv, 0, sizeof(*pv));
}

bool is_desktop_pidl(const void *pidl)
{
    if (!pidl || !tt_shell::can_read(pidl, 2)) return false;
    uint16_t cb = 0;
    memcpy(&cb, pidl, 2);
    return cb == 0;
}

void *make_desktop_pidl()
{
    BYTE *p = (BYTE *)sh_alloc_mem(2);
    if (p) { p[0] = 0; p[1] = 0; }
    return p;
}

wstr join_win_path(const wstr &base, const wstr &rel)
{
    if (base.empty()) return rel;
    if (rel.empty()) return base;
    if ((rel.size() >= 2 && rel[1] == u':') || (rel.size() >= 2 && rel[0] == u'\\' && rel[1] == u'\\'))
        return rel;
    wstr out = base;
    if (out.back() != u'\\' && out.back() != u'/') out.push_back(u'\\');
    size_t start = 0;
    while (start < rel.size() && (rel[start] == u'\\' || rel[start] == u'/')) start++;
    out.append(rel.c_str() + start);
    return out;
}

/* the file system path a list names; "" = none */
wstr pidl_to_path_w(const void *pidl)
{
    tt_shell::Loc l = tt_shell::walk(tt_shell::Loc(), pidl);
    wstr p;
    l.fs_path(p);
    return p;
}

wstr desktop_dir_w()
{
    static const GUID kFolderIdDesktop = { 0xB4BFCC3Au, 0xDB2Cu, 0x424Cu, { 0xB0, 0x29, 0x7F, 0xE9, 0x9A, 0x87, 0xC6, 0x41 } };
    auto kf = TT_BUILTIN_FN("shell32", SHGetKnownFolderPath, HRESULT, const GUID *, DWORD, HANDLE, WCHAR **);
    WCHAR *kp = nullptr;
    if (kf && kf(&kFolderIdDesktop, 0, nullptr, &kp) == S_OK && kp) {
        wstr r;
        size_t len = tt_wcslen(kp);
        if (len && tt::try_str_reset_resize(r, len)) memcpy(&r[0], kp, len * sizeof(WCHAR));
        tt_CoTaskMemFree(kp);
        return r;
    }
    auto fn = TT_BUILTIN_FN("shell32", SHGetFolderPathW, HRESULT, HWND, int, HANDLE, DWORD, WCHAR *);
    WCHAR buf[260] = { 0 };
    if (fn && fn(nullptr, 0x10 /* CSIDL_DESKTOPDIRECTORY */, nullptr, 0, buf) == S_OK && buf[0])
        return buf;
    return {};
}

wstr full_path_w(const WCHAR *path)
{
    auto fn = TT_BUILTIN_FN("kernel32", GetFullPathNameW, DWORD, const WCHAR *, DWORD, WCHAR *, WCHAR **);
    if (!fn || !path) return path ? wstr(path) : wstr{};
    WCHAR stack_buf[1024];
    DWORD n = fn(path, 1024, stack_buf, nullptr);
    if (n > 0 && n < 1024) return wstr(stack_buf, n);
    if (n >= 1024) {
        WCHAR *dyn = new (std::nothrow) WCHAR[(size_t)n + 1];
        if (dyn) {
            DWORD n2 = fn(path, n + 1, dyn, nullptr);
            wstr res = (n2 > 0 && n2 <= n) ? wstr(dyn, n2) : wstr(path);
            delete[] dyn;
            return res;
        }
    }
    return wstr(path);
}

DWORD get_file_attrs_w(const wstr &p)
{
    auto fn = TT_BUILTIN_FN("kernel32", GetFileAttributesW, DWORD, const WCHAR *);
    return (fn && !p.empty()) ? fn(p.c_str()) : 0xFFFFFFFFu;
}

wstr norm_path_cmp(const wstr &s)
{
    wstr out;
    out.reserve(s.size());
    for (WCHAR c : s) {
        if (c == u'/') c = u'\\';
        if (c >= u'A' && c <= u'Z') c = (WCHAR)(c + 32);
        else if (c > 0x7F) c = (WCHAR)tt_downcase16_hot(c);
        out.push_back(c);
    }
    while (out.size() > 1 && out.back() == u'\\' && !(out.size() == 3 && out[1] == u':'))
        out.pop_back();
    return out;
}

#define W(s) ((const WCHAR *)(s))

wstr dir_of_path(const wstr &p)
{
    wstr s = p;
    while (s.size() > 1 && (s.back() == u'\\' || s.back() == u'/') && !(s.size() == 3 && s[1] == u':'))
        s.pop_back();
    size_t pos = s.find_last_of(W(u"\\/"));
    if (pos == wstr::npos) return {};
    if (pos == 2 && s[1] == u':') return s.substr(0, 3);
    if (pos == 0) return s.substr(0, 1);
    return s.substr(0, pos);
}

wstr base_of_path(const wstr &p)
{
    wstr s = p;
    while (s.size() > 1 && (s.back() == u'\\' || s.back() == u'/') && !(s.size() == 3 && s[1] == u':'))
        s.pop_back();
    size_t pos = s.find_last_of(W(u"\\/"));
    return pos == wstr::npos ? s : s.substr(pos + 1);
}

bool safe_read_wstr(const WCHAR *p, wstr &out)
{
    std::u16string tmp;
    if (!tt_peek_guest_wstr(p, tmp)) { out.clear(); return false; }
    if (!tt::try_str_reserve(out, tmp.size())) { out.clear(); return false; }
    out.assign(reinterpret_cast<const WCHAR *>(tmp.data()), tmp.size());
    return true;
}

int wcsicmp_s32(const wstr &a, const wstr &b)
{
    size_t n = a.size() < b.size() ? a.size() : b.size();
    for (size_t i = 0; i < n; i++) {
        WCHAR x = (WCHAR)tt_downcase16_hot(a[i]), y = (WCHAR)tt_downcase16_hot(b[i]);
        if (x != y) return x < y ? -1 : 1;
    }
    return a.size() < b.size() ? -1 : (a.size() > b.size() ? 1 : 0);
}

/* Temporary property store table keyed by normalized item path (for SHSetTemporaryPropertyForItem / GetPropertyStore) */
struct TempPropBox {
    LONG refs = 1;
    uint64_t write_gen = 0; /* guarded by temp_props_lock */
    IPropertyStore_s32 *p;
    explicit TempPropBox(IPropertyStore_s32 *u) : p(u) {}
    void pin() { __atomic_add_fetch(&refs, 1, __ATOMIC_RELAXED); }
    void unpin()
    {
        if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL) == 0) {
            IPropertyStore_s32 *u = p;
            delete this;
            tt::com_release_safe(u);
        }
    }
};
class TempPropRef {
    TempPropBox *b_ = nullptr;
public:
    explicit TempPropRef(TempPropBox *b) : b_(b) {}
    TempPropRef(const TempPropRef &) = delete;
    TempPropRef &operator=(const TempPropRef &) = delete;
    ~TempPropRef() { if (b_) b_->unpin(); }
};
pthread_mutex_t temp_props_lock = PTHREAD_MUTEX_INITIALIZER;
/* Raw TempPropBox* values so process exit never runs COM Release() from a global destructor. */
std::unordered_map<std::string, TempPropBox *> temp_props_by_path;

std::string temp_prop_key(const wstr &path)
{
    wstr n = norm_path_cmp(path.empty() ? desktop_dir_w() : path);
    tt::U8 u(n.c_str());
    return u.c_str() ? std::string(u.c_str()) : std::string();
}

TempPropBox *acquire_temp_prop_box(const wstr &path, bool create, std::string *out_key = nullptr)
{
    std::string key = temp_prop_key(path);
    TempPropBox *hit = nullptr;
    {
        tt::SysvScopedLock l(temp_props_lock);
        auto it = temp_props_by_path.find(key);
        if (it != temp_props_by_path.end()) {
            hit = it->second;
            hit->pin();
            if (create) hit->write_gen++;
        }
    }
    if (hit) {
        if (out_key) *out_key = std::move(key);
        return hit;
    }
    if (!create) return nullptr;
    auto fn = TT_BUILTIN_FN("propsys", PSCreateMemoryPropertyStore, HRESULT, const GUID *, void **);
    if (!fn) return nullptr;
    IPropertyStore_s32 *ps = nullptr;
    if (fn(&IID_IPropertyStore_s32, (void **)&ps) != S_OK || !ps) return nullptr;
    TempPropBox *nb = new (std::nothrow) TempPropBox(ps);
    if (!nb) { ps->Release(); return nullptr; }
    TempPropBox *win = nullptr;
    {
        tt::SysvScopedLock l(temp_props_lock);
        auto it = temp_props_by_path.find(key);
        if (it != temp_props_by_path.end()) {
            win = it->second;
            win->pin();
            win->write_gen++;
        } else {
            size_t key_extra = key.size() > 15 ? key.size() + 1 : 0;
            if (tt::try_hash_insert_probe(temp_props_by_path, key_extra)) {
                nb->pin(); /* map owns 1 ref, caller owns 1 ref */
                nb->write_gen = 1;
                temp_props_by_path.emplace(key, nb);
                win = nb;
                nb = nullptr;
            }
        }
    }
    if (nb) nb->unpin();
    if (out_key) *out_key = std::move(key);
    return win;
}

bool temp_prop_store_is_empty(IPropertyStore_s32 *ps)
{
    DWORD cnt = 0;
    if (!ps || ps->GetCount(&cnt) != S_OK) return false;
    for (DWORD i = 0; i < cnt; i++) {
        PROPERTYKEY k = {};
        PROPVARIANT pv = {};
        if (ps->GetAt(i, &k) != S_OK) return false;
        if (ps->GetValue(&k, &pv) != S_OK) return false;
        bool nonempty = (pv.vt != VT_EMPTY);
        clear_propvar(&pv);
        if (nonempty) return false;
    }
    return true;
}

/* Reclaim map entry once all properties are VT_EMPTY and no other caller holds or wrote to it. */
void prune_temp_prop_box_if_empty(const std::string &key, TempPropBox *box)
{
    if (!box) return;
    uint64_t gen = 0;
    {
        tt::SysvScopedLock l(temp_props_lock);
        auto it = temp_props_by_path.find(key);
        if (it == temp_props_by_path.end() || it->second != box ||
            __atomic_load_n(&box->refs, __ATOMIC_ACQUIRE) != 2)
            return;
        gen = box->write_gen;
    }
    if (!temp_prop_store_is_empty(box->p)) return;
    TempPropBox *evicted = nullptr;
    {
        tt::SysvScopedLock l(temp_props_lock);
        auto it = temp_props_by_path.find(key);
        if (it != temp_props_by_path.end() && it->second == box &&
            box->write_gen == gen && __atomic_load_n(&box->refs, __ATOMIC_ACQUIRE) == 2) {
            evicted = it->second;
            temp_props_by_path.erase(it);
        }
    }
    if (evicted) evicted->unpin();
}

/* Standard Windows Shell filesystem PROPERTYKEYs (exact propkey.h GUIDs + PIDs) */
struct WIN32_FILE_ATTRIBUTE_DATA_s32 {
    DWORD dwFileAttributes;
    FILETIME_s32 ftCreationTime;
    FILETIME_s32 ftLastAccessTime;
    FILETIME_s32 ftLastWriteTime;
    DWORD nFileSizeHigh;
    DWORD nFileSizeLow;
};
static_assert(sizeof(WIN32_FILE_ATTRIBUTE_DATA_s32) == 36);

constexpr GUID FMTID_Storage_s32 = { 0xb725f130, 0x47ef, 0x101a, { 0xa5, 0xf1, 0x02, 0x60, 0x8c, 0x9e, 0xeb, 0xac } };
constexpr GUID FMTID_FileName_s32 = { 0x41cf5ae0, 0xf75a, 0x4806, { 0xbd, 0x87, 0x59, 0xc7, 0xd9, 0x24, 0x8e, 0xb9 } };
constexpr GUID FMTID_ItemPath_s32 = { 0xe3e0584c, 0xb788, 0x4a5a, { 0xbb, 0x20, 0x7f, 0x5a, 0x44, 0xc9, 0xac, 0xdd } };
constexpr GUID FMTID_ShellDetails_s32 = { 0x28636aa6, 0x953d, 0x11d2, { 0xb5, 0xd6, 0x00, 0xc0, 0x4f, 0xd9, 0x18, 0xd0 } };
constexpr GUID FMTID_FileExt_s32 = { 0xe4f10a3c, 0x49e6, 0x405d, { 0x82, 0x88, 0xa2, 0x3b, 0xd4, 0xee, 0xaa, 0x6c } };

constexpr PROPERTYKEY PKEY_ItemNameDisplay_s32       = { FMTID_Storage_s32, 10 };
constexpr PROPERTYKEY PKEY_Size_s32                  = { FMTID_Storage_s32, 12 };
constexpr PROPERTYKEY PKEY_FileAttributes_s32        = { FMTID_Storage_s32, 13 };
constexpr PROPERTYKEY PKEY_DateModified_s32          = { FMTID_Storage_s32, 14 };
constexpr PROPERTYKEY PKEY_DateCreated_s32           = { FMTID_Storage_s32, 15 };
constexpr PROPERTYKEY PKEY_DateAccessed_s32          = { FMTID_Storage_s32, 16 };
constexpr PROPERTYKEY PKEY_FileName_s32              = { FMTID_FileName_s32, 100 };
constexpr PROPERTYKEY PKEY_ItemFolderPathDisplay_s32 = { FMTID_ItemPath_s32, 6 };
constexpr PROPERTYKEY PKEY_ItemPathDisplay_s32       = { FMTID_ItemPath_s32, 7 };
constexpr PROPERTYKEY PKEY_ItemType_s32              = { FMTID_ShellDetails_s32, 11 };
constexpr PROPERTYKEY PKEY_ParsingPath_s32           = { FMTID_ShellDetails_s32, 30 };
constexpr PROPERTYKEY PKEY_FileExtension_s32         = { FMTID_FileExt_s32, 100 };

bool pkey_eq_s32(const PROPERTYKEY &a, const PROPERTYKEY &b)
{
    return a.pid == b.pid && a.fmtid == b.fmtid;
}

bool get_file_attr_data_w(const wstr &p, WIN32_FILE_ATTRIBUTE_DATA_s32 &out)
{
    memset(&out, 0, sizeof(out));
    if (p.empty()) return false;
    auto fn = TT_BUILTIN_FN("kernel32", GetFileAttributesExW, BOOL, const WCHAR *, int, void *);
    return fn && fn(p.c_str(), 0 /* GetFileExInfoStandard */, &out);
}

wstr ext_of_name(const wstr &name)
{
    size_t dot = name.find_last_of((WCHAR)u'.');
    if (dot == wstr::npos || dot == 0 || dot + 1 >= name.size()) return {};
    return name.substr(dot);
}

bool set_pv_wstr(PROPVARIANT *pv, const wstr &s)
{
    WCHAR *dup = co_dup_wstr(s);
    if (!dup) return false;
    pv->vt = VT_LPWSTR;
    pv->pwszVal = dup;
    return true;
}

void set_pv_ft(PROPVARIANT *pv, const FILETIME_s32 &ft)
{
    pv->vt = 64 /* VT_FILETIME */;
    pv->uhVal = ((ULONGLONG)ft.dwHighDateTime << 32) | (ULONGLONG)ft.dwLowDateTime;
}

/* Synthesize standard filesystem properties for eff_path into *pv (returns true if populated). */
bool synth_fs_property(const wstr &eff, const PROPERTYKEY &key, PROPVARIANT *pv)
{
    if (eff.empty()) return false;
    wstr base = base_of_path(eff);
    if (base.empty()) base = eff;

    if (pkey_eq_s32(key, PKEY_ItemNameDisplay_s32) || pkey_eq_s32(key, PKEY_FileName_s32))
        return set_pv_wstr(pv, base);
    if (pkey_eq_s32(key, PKEY_ItemPathDisplay_s32) || pkey_eq_s32(key, PKEY_ParsingPath_s32))
        return set_pv_wstr(pv, eff);
    if (pkey_eq_s32(key, PKEY_ItemFolderPathDisplay_s32))
        return set_pv_wstr(pv, dir_of_path(eff));

    WIN32_FILE_ATTRIBUTE_DATA_s32 fad = {};
    if (!get_file_attr_data_w(eff, fad)) return false;
    bool is_dir = (fad.dwFileAttributes & 0x10u /* FILE_ATTRIBUTE_DIRECTORY */) != 0;

    if (pkey_eq_s32(key, PKEY_FileAttributes_s32)) {
        pv->vt = VT_UI4;
        pv->ulVal = fad.dwFileAttributes;
        return true;
    }
    if (pkey_eq_s32(key, PKEY_DateModified_s32)) { set_pv_ft(pv, fad.ftLastWriteTime); return true; }
    if (pkey_eq_s32(key, PKEY_DateCreated_s32))  { set_pv_ft(pv, fad.ftCreationTime); return true; }
    if (pkey_eq_s32(key, PKEY_DateAccessed_s32)) { set_pv_ft(pv, fad.ftLastAccessTime); return true; }
    if (pkey_eq_s32(key, PKEY_Size_s32)) {
        if (is_dir) return false;
        pv->vt = VT_UI8;
        pv->uhVal = ((ULONGLONG)fad.nFileSizeHigh << 32) | (ULONGLONG)fad.nFileSizeLow;
        return true;
    }
    if (pkey_eq_s32(key, PKEY_FileExtension_s32)) {
        if (is_dir) return false;
        wstr ext = ext_of_name(base);
        return ext.empty() ? false : set_pv_wstr(pv, ext);
    }
    if (pkey_eq_s32(key, PKEY_ItemType_s32)) {
        if (is_dir) return set_pv_wstr(pv, wstr(W(u"Directory")));
        wstr ext = ext_of_name(base);
        return set_pv_wstr(pv, ext);
    }
    return false;
}

std::vector<PROPERTYKEY> collect_fs_keys(const wstr &eff, IPropertyStore_s32 *overlay)
{
    std::vector<PROPERTYKEY> keys;
    auto push_uniq = [&](const PROPERTYKEY &k) {
        for (const auto &e : keys) if (pkey_eq_s32(e, k)) return;
        keys.push_back(k);
    };
    if (!eff.empty()) {
        push_uniq(PKEY_ItemNameDisplay_s32);
        push_uniq(PKEY_FileName_s32);
        push_uniq(PKEY_ItemPathDisplay_s32);
        push_uniq(PKEY_ItemFolderPathDisplay_s32);
        push_uniq(PKEY_ParsingPath_s32);
        WIN32_FILE_ATTRIBUTE_DATA_s32 fad = {};
        if (get_file_attr_data_w(eff, fad)) {
            bool is_dir = (fad.dwFileAttributes & 0x10u) != 0;
            push_uniq(PKEY_FileAttributes_s32);
            push_uniq(PKEY_DateModified_s32);
            push_uniq(PKEY_DateCreated_s32);
            push_uniq(PKEY_DateAccessed_s32);
            push_uniq(PKEY_ItemType_s32);
            if (!is_dir) {
                push_uniq(PKEY_Size_s32);
                if (!ext_of_name(base_of_path(eff)).empty())
                    push_uniq(PKEY_FileExtension_s32);
            }
        }
    }
    if (overlay) {
        DWORD oc = 0;
        if (overlay->GetCount(&oc) == S_OK) {
            for (DWORD i = 0; i < oc; i++) {
                PROPERTYKEY pk = {};
                if (overlay->GetAt(i, &pk) == S_OK) push_uniq(pk);
            }
        }
    }
    return keys;
}

} /* anonymous namespace */

/* Read-through filesystem IPropertyStore (outside anon namespace per Check 10) */
static inline bool probe_out_ptr(void **p) { return tt_probe_out_ptr(p); }
static WINAPI HRESULT tt_SHCreateItemFromParsingName(const WCHAR *path, void *pbc, const GUID *riid, void **ppv);
static HRESULT create_item_from_parsing_name_host(const wstr &n, void *pbc, const GUID &riid, void **ppv);
static HRESULT create_data_object_from_pidls_host(const std::vector<uint8_t> &folder, std::vector<std::vector<uint8_t>> &&items, const GUID &riid, void **ppv);

namespace tt_shell32_pidl_com {

class FsPropertyStoreImpl final : public tt::Com<FsPropertyStoreImpl, IPropertyStore_s32> {
    wstr path_;
    wstr store_path_;
public:
    FsPropertyStoreImpl(wstr eff_path, wstr store_path)
        : path_(std::move(eff_path)), store_path_(std::move(store_path)) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_IPropertyStore_s32 });
    }
    HRESULT WINAPI GetCount(DWORD *cProps) override
    {
        if (!cProps || !tt_mem_writable(cProps, sizeof(*cProps))) return E_POINTER;
        TempPropBox *box = acquire_temp_prop_box(store_path_, false);
        TempPropRef ref(box);
        auto keys = collect_fs_keys(path_, box ? box->p : nullptr);
        return tt::com_poke_u32_ms(cProps, (uint32_t)keys.size()) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI GetAt(DWORD iProp, PROPERTYKEY *pkey) override
    {
        if (!pkey || !tt_mem_writable(pkey, sizeof(*pkey))) return E_POINTER;
        TempPropBox *box = acquire_temp_prop_box(store_path_, false);
        TempPropRef ref(box);
        auto keys = collect_fs_keys(path_, box ? box->p : nullptr);
        if (iProp >= keys.size()) return E_INVALIDARG;
        return tt_poke_copy(pkey, &keys[iProp], sizeof(PROPERTYKEY)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI GetValue(const PROPERTYKEY *key, PROPVARIANT *pv) override
    {
        if (!pv || !tt_poke_zero(pv, sizeof(*pv))) return E_POINTER;
        PROPERTYKEY k = {};
        if (!key || !tt_peek_copy(&k, key, sizeof(k))) return E_INVALIDARG;
        PROPVARIANT tmp = {};
        bool got = false;
        if (TempPropBox *box = acquire_temp_prop_box(store_path_, false)) {
            TempPropRef ref(box);
            HRESULT hr = box->p->GetValue(&k, &tmp);
            if (hr == S_OK && tmp.vt != VT_EMPTY) got = true;
            else clear_propvar(&tmp);
        }
        if (!got) synth_fs_property(path_, k, &tmp);
        if (!tt_poke_copy(pv, &tmp, sizeof(tmp))) {
            clear_propvar(&tmp);
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI SetValue(const PROPERTYKEY *key, const PROPVARIANT *pv) override
    {
        if (!key || !pv) return E_INVALIDARG;
        PROPERTYKEY k_snap = {};
        PROPVARIANT pv_snap = {};
        if (!tt_probe_peek_copy(&k_snap, key, sizeof(k_snap)) ||
            !tt_probe_peek_copy(&pv_snap, pv, sizeof(pv_snap)))
            return E_INVALIDARG;
        bool clearing = (pv_snap.vt == VT_EMPTY);
        std::string map_key;
        TempPropBox *box = acquire_temp_prop_box(store_path_, !clearing, &map_key);
        if (!box) return clearing ? S_OK : E_OUTOFMEMORY;
        TempPropRef ref(box);
        HRESULT hr = box->p->SetValue(&k_snap, &pv_snap);
        if (clearing || hr < 0) prune_temp_prop_box_if_empty(map_key, box);
        return hr;
    }
    HRESULT WINAPI Commit() override
    {
        TempPropBox *box = acquire_temp_prop_box(store_path_, false);
        TempPropRef ref(box);
        return box ? box->p->Commit() : S_OK;
    }
};

struct ITransferAdviseSink : tt::IUnknown {
    virtual HRESULT WINAPI UpdateProgress(uint64_t size_current, uint64_t size_total,
                                          int files_current, int files_total,
                                          int folders_current, int folders_total) = 0;
    virtual HRESULT WINAPI UpdateTransferState(DWORD state) = 0;
    virtual HRESULT WINAPI ConfirmOverwrite(IShellItem_s32 *source, IShellItem_s32 *dest_parent, const WCHAR *name) = 0;
    virtual HRESULT WINAPI ConfirmEncryptionLoss(IShellItem_s32 *source) = 0;
    virtual HRESULT WINAPI FileFailure(IShellItem_s32 *item, const WCHAR *itemname, HRESULT hr, WCHAR *rename, ULONG crename) = 0;
    virtual HRESULT WINAPI SubStreamFailure(IShellItem_s32 *item, const WCHAR *stream, HRESULT hr) = 0;
    virtual HRESULT WINAPI PropertyFailure(IShellItem_s32 *item, const PROPERTYKEY *key, HRESULT hr) = 0;
};

struct ITransferSource_s32 : tt::IUnknown {
    virtual HRESULT WINAPI Advise(ITransferAdviseSink *, DWORD *) = 0;
    virtual HRESULT WINAPI Unadvise(DWORD) = 0;
    virtual HRESULT WINAPI SetProperties(void *) = 0;
    virtual HRESULT WINAPI OpenItem(void *, DWORD, const GUID &, void **) = 0;
    virtual HRESULT WINAPI MoveItem(void *, void *, const WCHAR *, DWORD, void **) = 0;
    virtual HRESULT WINAPI RecycleItem(void *, void *, DWORD, void **) = 0;
    virtual HRESULT WINAPI RemoveItem(void *, DWORD) = 0;
    virtual HRESULT WINAPI RenameItem(void *, const WCHAR *, DWORD, void **) = 0;
    virtual HRESULT WINAPI LinkItem(void *, void *, const WCHAR *, DWORD, void **) = 0;
    virtual HRESULT WINAPI ApplyPropertiesToItem(void *, void **) = 0;
    virtual HRESULT WINAPI GetDefaultDestinationName(void *, void *, WCHAR **) = 0;
    virtual HRESULT WINAPI EnterFolder(void *) = 0;
    virtual HRESULT WINAPI LeaveFolder(void *) = 0;
};

struct ITransferDestination_s32 : tt::IUnknown {
    virtual HRESULT WINAPI Advise(ITransferAdviseSink *, DWORD *) = 0;
    virtual HRESULT WINAPI Unadvise(DWORD) = 0;
    virtual HRESULT WINAPI CreateItem(const WCHAR *, DWORD, uint64_t, DWORD, const GUID &, void **, const GUID &, void **) = 0;
};

static const GUID IID_ITransferAdviseSink = { 0xd594d0d8, 0x8da7, 0x457b, { 0xb3, 0xb4, 0xce, 0x5d, 0xba, 0xac, 0x0b, 0x88 } };
static const GUID IID_ITransferSource_s32 = { 0x00adb003, 0xbde9, 0x45c6, { 0x8e, 0x29, 0xd0, 0x9f, 0x93, 0x53, 0xe1, 0x08 } };
static const GUID IID_ITransferDestination_s32 = { 0x48addd32, 0x3ca5, 0x4124, { 0xab, 0xe3, 0xb5, 0xa7, 0x25, 0x31, 0xb2, 0x07 } };

class TransferStub_s32 final : public ITransferSource_s32, public ITransferDestination_s32 {
    using SinkBox = tt::ComBoxNode<ITransferAdviseSink>;
    using UnkBox = tt::ComBoxNode<tt::IUnknown>;

    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    DWORD next_cookie_ = 1;
    std::vector<std::pair<DWORD, SinkBox *>> sinks_;
    std::vector<wstr> folder_stack_;
    UnkBox *props_ = nullptr;

    std::vector<SinkBox *> snap_sinks()
    {
        std::vector<SinkBox *> out;
        tt::SysvScopedLock lk(mu_);
        size_t n = 0;
        for (auto &kv : sinks_) if (kv.second) n++;
        if (!n || !tt::try_vec_grow(out, n)) return out;
        for (auto &kv : sinks_) {
            if (kv.second) { kv.second->pin(); out.push_back(kv.second); }
        }
        return out;
    }

    static bool read_wstr_safe(const WCHAR *s, wstr &out)
    {
        out.clear();
        if (!s) return false;
        size_t len = 0, bytes = 0;
        if (!sh_peek_wlen(s, &len) || !tt::checked_mul(len, sizeof(WCHAR), &bytes) ||
            !tt::try_str_reset_resize(out, len))
            return false;
        if (len && !tt_probe_peek_copy(&out[0], s, bytes)) { out.clear(); return false; }
        return true;
    }

    struct WstrBox {
        wstr *s;
        tt::UnwindUndo undo;
        [[gnu::always_inline]] explicit WstrBox()
            : s(new (std::nothrow) wstr()),
              undo(s, [](void *x) { if (!tt_unwind_ending) delete static_cast<wstr *>(x); }) {}
        [[gnu::always_inline]] ~WstrBox() { undo.end(); delete s; }
        WstrBox(const WstrBox &) = delete;
        WstrBox &operator=(const WstrBox &) = delete;
    };

    static HRESULT item_display_name(void *psi, DWORD sigdn, wstr &out)
    {
        out.clear();
        if (!psi || !tt_probe_com_iface(psi, 6, true)) return E_INVALIDARG;
        auto *item = static_cast<IShellItem_s32 *>(psi);
        WCHAR *ws = nullptr;
        HRESULT hr = E_FAIL;
        { tt::AppCall app; hr = item->GetDisplayName(sigdn, &ws); }
        if (hr < 0 || !ws) return hr < 0 ? hr : E_FAIL;
        size_t len = 0, bytes = 0;
        bool ok = sh_peek_wlen(ws, &len) && tt::checked_mul(len, sizeof(WCHAR), &bytes) &&
                  tt::try_str_reset_resize(out, len) && (!len || tt_probe_peek_copy(&out[0], ws, bytes));
        if (!ok) out.clear();
        tt_CoTaskMemFree(ws);
        return ok && !out.empty() ? S_OK : E_FAIL;
    }

    static wstr join_path(const wstr &dir, const wstr &name)
    {
        if (dir.empty()) return name;
        wstr r = dir;
        if (r.back() != '\\' && r.back() != '/') r.push_back('\\');
        r += name;
        return r;
    }

    static wstr base_name(const wstr &p)
    {
        size_t pos = p.find_last_of((const WCHAR *)u"\\/");
        return pos == wstr::npos ? p : p.substr(pos + 1);
    }

    static wstr parent_dir(const wstr &p)
    {
        size_t pos = p.find_last_of((const WCHAR *)u"\\/");
        return pos == wstr::npos ? wstr() : p.substr(0, pos);
    }

    static HRESULT last_err_hr()
    {
        DWORD e = tt_get_last_error();
        return e ? (HRESULT)(0x80070000u | (e & 0xFFFFu)) : E_FAIL;
    }

    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<TransferStub_s32 *>(p);
        if (!self) return;
        if (!tt_unwind_ending && (!self->sinks_.empty() || self->props_)) {
            tt::UnwindUndo retry(self, destroy);
            while (!self->sinks_.empty()) {
                SinkBox *b = self->sinks_.back().second;
                self->sinks_.pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (b) b->unpin();
            }
            if (self->props_) {
                UnkBox *u = self->props_;
                self->props_ = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                u->unpin();
            }
            retry.end();
        }
        delete self;
    }

    ~TransferStub_s32()
    {
        pthread_mutex_destroy(&mu_);
    }
public:
    explicit TransferStub_s32(const wstr &initial_folder = wstr())
    {
        if (!initial_folder.empty()) folder_stack_.push_back(initial_folder);
    }
    HRESULT WINAPI __attribute__((noinline)) TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
        if (g == IID_IUnknown || g == IID_ITransferSource_s32) {
            AddRef();
            return tt_com_qi_publish_ref(out, static_cast<ITransferSource_s32 *>(this), static_cast<ITransferSource_s32 *>(this));
        }
        if (g == IID_ITransferDestination_s32) {
            AddRef();
            return tt_com_qi_publish_ref(out, static_cast<ITransferDestination_s32 *>(this), static_cast<ITransferSource_s32 *>(this));
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (r == 0) destroy(this);
        return (ULONG)r;
    }
    using SelfPin = tt::SelfPin<TransferStub_s32>;

    HRESULT WINAPI Advise(ITransferAdviseSink *psink, DWORD *pdwCookie) override
    {
        if (!tt::com_poke_u32_ms(pdwCookie, 0u)) return E_POINTER;
        if (!tt_probe_com_iface(psink, 3, true)) return E_INVALIDARG;
        SelfPin pin(this);
        ITransferAdviseSink *sink = nullptr;
        HRESULT qhr = E_NOINTERFACE;
        GUID iid_tas = IID_ITransferAdviseSink;
        { tt::AppCall app; qhr = psink->QueryInterface(iid_tas, (void **)&sink); }
        if (qhr < 0 || !sink) {
            sink = psink;
            { tt::AppCall app; sink->AddRef(); }
        } else if (!tt_probe_com_iface(sink, 3, true)) {
            tt::com_release_safe(sink);
            return E_INVALIDARG;
        }
        SinkBox *box = SinkBox::adopt(sink);
        if (!box) return E_OUTOFMEMORY;
        DWORD c = 0;
        bool oom = false;
        {
            tt::SysvScopedLock lk(mu_);
            if (!tt::try_vec_grow(sinks_, sinks_.size() + 1)) {
                oom = true;
            } else {
                c = next_cookie_++;
                sinks_.push_back({ c, box });
            }
        }
        if (oom) { box->unpin(); return E_OUTOFMEMORY; }
        if (!tt::com_poke_u32_ms(pdwCookie, c)) {
            SinkBox *drop = nullptr;
            {
                tt::SysvScopedLock lk(mu_);
                for (size_t i = 0; i < sinks_.size(); i++) {
                    if (sinks_[i].first == c && sinks_[i].second == box) {
                        drop = sinks_[i].second;
                        sinks_.erase(sinks_.begin() + (long)i);
                        break;
                    }
                }
            }
            if (drop) drop->unpin();
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI Unadvise(DWORD dwCookie) override
    {
        SinkBox *drop = nullptr;
        {
            tt::ScopedLock lk(mu_);
            for (size_t i = 0; i < sinks_.size(); i++) {
                if (sinks_[i].first == dwCookie) {
                    drop = sinks_[i].second;
                    sinks_.erase(sinks_.begin() + (long)i);
                    break;
                }
            }
        }
        if (!drop) return E_INVALIDARG;
        drop->unpin();
        return S_OK;
    }
    HRESULT WINAPI SetProperties(void *pproparray) override
    {
        if (pproparray && !tt_probe_com_iface(pproparray, 3, true)) return E_INVALIDARG;
        SelfPin pin(this);
        UnkBox *nbox = nullptr;
        if (pproparray) {
            nbox = UnkBox::retain(static_cast<tt::IUnknown *>(pproparray));
            if (!nbox) return E_OUTOFMEMORY;
        }
        UnkBox *old = nullptr;
        {
            tt::SysvScopedLock lk(mu_);
            old = props_;
            props_ = nbox;
        }
        if (old) old->unpin();
        return S_OK;
    }
    HRESULT WINAPI OpenItem(void *psi, DWORD flags, const GUID &riid, void **p) override
    {
        if (!tt::com_clear(p)) return E_POINTER;
        GUID giid{};
        if (!tt_probe_guid_ref(riid, &giid)) return E_INVALIDARG;
        if (!psi || !tt_probe_com_iface(psi, 6, true)) return E_INVALIDARG;
        if (giid == IID_IShellItem_s32 || giid == IID_IShellItem2_s32 || giid == IID_IUnknown) {
            void *obj = nullptr;
            HRESULT hr;
            { tt::AppCall app; hr = static_cast<tt::IUnknown *>(psi)->QueryInterface(giid, &obj); }
            if (hr < 0) return hr;
            return tt::com_publish_guest_owned(p, static_cast<tt::IUnknown *>(obj));
        }
        wstr path;
        HRESULT hr = item_display_name(psi, 0x80058000u /* SIGDN_FILESYSPATH */, path);
        if (hr < 0) return hr;
        auto scs = TT_BUILTIN_FN("shlwapi", SHCreateStreamOnFileW, HRESULT, const WCHAR *, DWORD, void **);
        if (!scs) return E_FAIL;
        DWORD mode = (flags & 0x0002u /* TSF_OVERWRITE_EXIST */) ? 0x00000002u /* STGM_READWRITE */ : 0u /* STGM_READ */;
        tt::IUnknown *stm = nullptr;
        hr = scs(path.c_str(), mode, (void **)&stm);
        if (hr < 0 || !stm) return hr < 0 ? hr : E_FAIL;
        void *obj = nullptr;
        hr = stm->QueryInterface(giid, &obj);
        stm->Release();
        if (hr < 0) return hr;
        return tt::com_publish_guest_owned(p, static_cast<tt::IUnknown *>(obj));
    }
    HRESULT WINAPI MoveItem(void *psi, void *psiParentDst, const WCHAR *pszNameDst, DWORD flags, void **p) override
    {
        if (p && !probe_out_ptr(p)) return E_POINTER;
        WstrBox src_box;
        if (!src_box.s) return E_OUTOFMEMORY;
        HRESULT hr = item_display_name(psi, 0x80058000u, *src_box.s);
        if (hr < 0) return hr;
        wstr dst_dir;
        hr = item_display_name(psiParentDst, 0x80058000u, dst_dir);
        if (hr < 0) return hr;
        wstr dst_name;
        if (pszNameDst) {
            if (!read_wstr_safe(pszNameDst, dst_name) || dst_name.empty()) return E_INVALIDARG;
        } else {
            dst_name = base_name(*src_box.s);
        }
        if (dst_name.find('\\') != wstr::npos || dst_name.find('/') != wstr::npos) return E_INVALIDARG;
        wstr dst = join_path(dst_dir, dst_name);
        auto mf = TT_BUILTIN_FN("kernel32", MoveFileExW, BOOL, const WCHAR *, const WCHAR *, DWORD);
        if (!mf) return E_FAIL;
        DWORD mflags = 0x2u /* MOVEFILE_COPY_ALLOWED */ | ((flags & 0x2u /* TSF_OVERWRITE_EXIST */) ? 0x1u /* MOVEFILE_REPLACE_EXISTING */ : 0u);
        if (!mf(src_box.s->c_str(), dst.c_str(), mflags)) return last_err_hr();
        if (p) {
            void *obj = nullptr;
            hr = create_item_from_parsing_name_host(dst, nullptr, IID_IShellItem_s32, &obj);
            if (hr < 0) return hr;
            if (!tt_mem_writable(p, sizeof(*p)) || !tt_probe_poke_copy(p, &obj, sizeof(obj))) {
                if (obj) static_cast<tt::IUnknown *>(obj)->Release();
                return E_POINTER;
            }
        }
        return S_OK;
    }
    HRESULT WINAPI RecycleItem(void *psiSource, void *psiParentDest, DWORD flags, void **p) override
    {
        if (p && !probe_out_ptr(p)) return E_POINTER;
        if (psiParentDest) return MoveItem(psiSource, psiParentDest, nullptr, flags, p);
        return RemoveItem(psiSource, flags);
    }
    HRESULT WINAPI RemoveItem(void *psiSource, DWORD) override
    {
        wstr src;
        HRESULT hr = item_display_name(psiSource, 0x80058000u, src);
        if (hr < 0) return hr;
        auto gfa = TT_BUILTIN_FN("kernel32", GetFileAttributesW, DWORD, const WCHAR *);
        auto rm_dir = TT_BUILTIN_FN("kernel32", RemoveDirectoryW, BOOL, const WCHAR *);
        auto del_file = TT_BUILTIN_FN("kernel32", DeleteFileW, BOOL, const WCHAR *);
        DWORD attr = gfa ? gfa(src.c_str()) : 0xFFFFFFFFu;
        if (attr == 0xFFFFFFFFu) return last_err_hr();
        BOOL ok = (attr & 0x10u /* FILE_ATTRIBUTE_DIRECTORY */) ? (rm_dir && rm_dir(src.c_str()))
                                                               : (del_file && del_file(src.c_str()));
        return ok ? S_OK : last_err_hr();
    }
    HRESULT WINAPI RenameItem(void *psiSource, const WCHAR *pszNewName, DWORD flags, void **p) override
    {
        if (p && !probe_out_ptr(p)) return E_POINTER;
        wstr src, new_name;
        HRESULT hr = item_display_name(psiSource, 0x80058000u, src);
        if (hr < 0) return hr;
        if (!read_wstr_safe(pszNewName, new_name) || new_name.empty() ||
            new_name.find('\\') != wstr::npos || new_name.find('/') != wstr::npos)
            return E_INVALIDARG;
        wstr dst = join_path(parent_dir(src), new_name);
        auto mf = TT_BUILTIN_FN("kernel32", MoveFileExW, BOOL, const WCHAR *, const WCHAR *, DWORD);
        if (!mf) return E_FAIL;
        DWORD mflags = (flags & 0x2u /* TSF_OVERWRITE_EXIST */) ? 0x1u : 0u;
        if (!mf(src.c_str(), dst.c_str(), mflags)) return last_err_hr();
        if (p) {
            void *obj = nullptr;
            hr = create_item_from_parsing_name_host(dst, nullptr, IID_IShellItem_s32, &obj);
            if (hr < 0) return hr;
            if (!tt_mem_writable(p, sizeof(*p)) || !tt_probe_poke_copy(p, &obj, sizeof(obj))) {
                if (obj) static_cast<tt::IUnknown *>(obj)->Release();
                return E_POINTER;
            }
        }
        return S_OK;
    }
    HRESULT WINAPI LinkItem(void *psiSource, void *psiParentDest, const WCHAR *pszNewName, DWORD flags, void **p) override
    {
        if (p && !probe_out_ptr(p)) return E_POINTER;
        WstrBox src_box;
        if (!src_box.s) return E_OUTOFMEMORY;
        HRESULT hr = item_display_name(psiSource, 0x80058000u, *src_box.s);
        if (hr < 0) return hr;
        wstr dst_dir;
        hr = item_display_name(psiParentDest, 0x80058000u, dst_dir);
        if (hr < 0) return hr;
        wstr nm;
        if (pszNewName) {
            if (!read_wstr_safe(pszNewName, nm) || nm.empty()) return E_INVALIDARG;
        } else {
            nm = base_name(*src_box.s) + (const WCHAR *)u".lnk";
        }
        if (nm.find('\\') != wstr::npos || nm.find('/') != wstr::npos) return E_INVALIDARG;
        wstr dst = join_path(dst_dir, nm);
        auto hl = TT_BUILTIN_FN("kernel32", CreateHardLinkW, BOOL, const WCHAR *, const WCHAR *, void *);
        auto cf = tt_copy_file_over;
        BOOL ok = (hl && hl(dst.c_str(), src_box.s->c_str(), nullptr));
        if (!ok && cf) ok = cf(src_box.s->c_str(), dst.c_str(), (flags & 0x2u) ? FALSE : TRUE);
        if (!ok) return last_err_hr();
        if (p) {
            void *obj = nullptr;
            hr = create_item_from_parsing_name_host(dst, nullptr, IID_IShellItem_s32, &obj);
            if (hr < 0) return hr;
            if (!tt_mem_writable(p, sizeof(*p)) || !tt_probe_poke_copy(p, &obj, sizeof(obj))) {
                if (obj) static_cast<tt::IUnknown *>(obj)->Release();
                return E_POINTER;
            }
        }
        return S_OK;
    }
    HRESULT WINAPI ApplyPropertiesToItem(void *psiSource, void **p) override
    {
        if (!tt::com_clear(p)) return E_POINTER;
        if (!psiSource || !tt_probe_com_iface(psiSource, 6, true)) return E_INVALIDARG;
        SelfPin pin(this);
        tt::ComBoxPin<tt::IUnknown> pr;
        {
            tt::SysvScopedLock lk(mu_);
            if (props_) { props_->pin(); pr.set(props_); }
        }
        GUID iid_ps = IID_IPropertyStore_s32;
        GUID iid_si2 = IID_IShellItem2_s32;
        GUID iid_si = IID_IShellItem_s32;
        if (pr) {
            tt::CallRefs refs;
            IPropertyStore_s32 *src_ps = nullptr;
            HRESULT qhr = E_NOINTERFACE;
            if (tt_probe_com_iface(pr.get(), 3, true)) { tt::AppCall app; qhr = pr->QueryInterface(iid_ps, (void **)&src_ps); }
            if (qhr >= 0 && src_ps) {
                refs.hold(src_ps, rel_com_safe);
                if (tt_probe_com_iface(src_ps, 8, true)) {
                    IShellItem2_s32 *si2 = nullptr;
                    { tt::AppCall app; qhr = static_cast<tt::IUnknown *>(psiSource)->QueryInterface(iid_si2, (void **)&si2); }
                    if (qhr >= 0 && si2) {
                        refs.hold(si2, rel_com_safe);
                        if (tt_probe_com_iface(si2, 9, true)) {
                            IPropertyStore_s32 *dst_ps = nullptr;
                            { tt::AppCall app; qhr = si2->GetPropertyStore(2 /* GPS_READWRITE */, iid_ps, (void **)&dst_ps); }
                            if (qhr >= 0 && dst_ps) {
                                refs.hold(dst_ps, rel_com_safe);
                                if (tt_probe_com_iface(dst_ps, 8, true)) {
                                    DWORD cnt = 0;
                                    { tt::AppCall app; (void)src_ps->GetCount(&cnt); }
                                    auto *pv = (PROPVARIANT *)tt_heap_alloc(sizeof(PROPVARIANT), true);
                                    if (pv) {
                                        refs.hold(pv, [](void *x) {
                                            auto *v = static_cast<PROPVARIANT *>(x);
                                            clear_propvar(v);
                                            tt_heap_free(v);
                                        });
                                        for (DWORD i = 0; i < cnt; i++) {
                                            PROPERTYKEY k{};
                                            HRESULT r1 = E_FAIL;
                                            { tt::AppCall app; r1 = src_ps->GetAt(i, &k); }
                                            if (r1 >= 0) {
                                                memset(pv, 0, sizeof(*pv));
                                                { tt::AppCall app; r1 = src_ps->GetValue(&k, pv); }
                                                if (r1 >= 0) {
                                                    { tt::AppCall app; (void)dst_ps->SetValue(&k, pv); }
                                                    clear_propvar(pv);
                                                }
                                            }
                                        }
                                    }
                                    { tt::AppCall app; (void)dst_ps->Commit(); }
                                }
                            }
                        }
                    }
                }
            }
        }
        void *out_obj = nullptr;
        HRESULT qhr2;
        { tt::AppCall app; qhr2 = static_cast<tt::IUnknown *>(psiSource)->QueryInterface(iid_si, &out_obj); }
        if (qhr2 < 0) return qhr2;
        return tt::com_publish_guest_owned(p, static_cast<tt::IUnknown *>(out_obj));
    }
    HRESULT WINAPI GetDefaultDestinationName(void *psiSource, void *, WCHAR **p) override
    {
        if (!tt::com_clear(p)) return E_POINTER;
        wstr name;
        HRESULT hr = item_display_name(psiSource, 0 /* SIGDN_NORMALDISPLAY */, name);
        if (hr < 0) return hr;
        size_t bytes = 0;
        if (!tt::checked_mul(name.size() + 1, sizeof(WCHAR), &bytes)) return E_OUTOFMEMORY;
        WCHAR *buf = (WCHAR *)tt_CoTaskMemAlloc(bytes);
        if (!buf) return E_OUTOFMEMORY;
        memcpy(buf, name.c_str(), bytes);
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(p), buf)) {
            tt_CoTaskMemFree(buf);
            return E_POINTER;
        }
        return S_OK;
    }
    static void drop_sink_vec(void *x)
    {
        auto *v = static_cast<std::vector<SinkBox *> *>(x);
        if (!v || tt_unwind_ending) return;
        tt::UnwindUndo retry(v, drop_sink_vec);
        while (!v->empty()) {
            SinkBox *b = v->back();
            v->pop_back();
            b->unpin();
        }
        retry.end();
        delete v;
    }
    void notify_sinks(DWORD state)
    {
        auto *ss = new (std::nothrow) std::vector<SinkBox *>(snap_sinks());
        if (!ss) return;
        tt::UnwindUndo undo_ss(ss, drop_sink_vec);
        while (!ss->empty()) {
            tt::ComBoxPin<ITransferAdviseSink> b(ss->back());
            ss->pop_back();
            if (b && tt_probe_com_iface(b.get(), 5, true)) { tt::AppCall app; b->UpdateTransferState(state); }
        }
        undo_ss.end();
        delete ss;
    }
    HRESULT WINAPI EnterFolder(void *psiChildFolderDest) override
    {
        SelfPin pin(this);
        wstr dir;
        if (psiChildFolderDest && item_display_name(psiChildFolderDest, 0x80058000u, dir) >= 0 && !dir.empty()) {
            tt::SysvScopedLock lk(mu_);
            if (!tt::try_vec_grow(folder_stack_, folder_stack_.size() + 1)) return E_OUTOFMEMORY;
            folder_stack_.push_back(std::move(dir));
        }
        notify_sinks(1 /* TS_PERFORMING */);
        return S_OK;
    }
    HRESULT WINAPI LeaveFolder(void *) override
    {
        SelfPin pin(this);
        {
            tt::SysvScopedLock lk(mu_);
            if (folder_stack_.size() > 1) folder_stack_.pop_back();
        }
        notify_sinks(0 /* TS_NONE */);
        return S_OK;
    }
    HRESULT WINAPI CreateItem(const WCHAR *pszName, DWORD dwAttributes, uint64_t ullSize, DWORD flags,
                              const GUID &riidItem, void **p1, const GUID &riidResources, void **p2) override
    {
        if ((p1 && !tt_mem_writable(p1, sizeof(*p1))) ||
            (p2 && !tt_mem_writable(p2, sizeof(*p2))))
            return E_POINTER;
        if ((p1 && !probe_out_ptr(p1)) || (p2 && !probe_out_ptr(p2)))
            return E_POINTER;
        GUID gi{}, gr{};
        if (p1 && !tt_probe_guid_ref(riidItem, &gi)) return E_INVALIDARG;
        if (p2 && !tt_probe_guid_ref(riidResources, &gr)) return E_INVALIDARG;
        wstr nm;
        if (!read_wstr_safe(pszName, nm) || nm.empty() ||
            (nm.size() == 1 && nm[0] == '.') || (nm.size() == 2 && nm[0] == '.' && nm[1] == '.') ||
            nm.find('\\') != wstr::npos || nm.find('/') != wstr::npos)
            return E_INVALIDARG;
        wstr dir;
        {
            tt::SysvScopedLock lk(mu_);
            if (!folder_stack_.empty()) dir = folder_stack_.back();
        }
        if (dir.empty()) {
            auto gcd = TT_BUILTIN_FN("kernel32", GetCurrentDirectoryW, DWORD, DWORD, WCHAR *);
            if (gcd) {
                DWORD need = gcd(0, nullptr);
                if (need > 1) {
                    size_t cbytes = 0;
                    if (!tt::checked_mul((size_t)need, sizeof(WCHAR), &cbytes)) return E_OUTOFMEMORY;
                    WCHAR *cbuf = (WCHAR *)tt_heap_alloc(cbytes, true);
                    if (!cbuf) return E_OUTOFMEMORY;
                    DWORD got = gcd(need, cbuf);
                    if (got > 0 && got < need) {
                        if (!tt::try_str_reset_resize(dir, got)) { tt_heap_free(cbuf); return E_OUTOFMEMORY; }
                        memcpy(&dir[0], cbuf, (size_t)got * sizeof(WCHAR));
                    }
                    tt_heap_free(cbuf);
                }
            }
        }
        wstr full = join_path(dir, nm);
        if (dwAttributes & 0x10u /* FILE_ATTRIBUTE_DIRECTORY */) {
            auto cd = TT_BUILTIN_FN("kernel32", CreateDirectoryW, BOOL, const WCHAR *, void *);
            if (!cd || (!cd(full.c_str(), nullptr) && tt_get_last_error() != 183 /* ERROR_ALREADY_EXISTS */))
                return last_err_hr();
        } else {
            auto cf = TT_BUILTIN_FN("kernel32", CreateFileW, HANDLE, const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
            auto ch = TT_BUILTIN_FN("kernel32", CloseHandle, BOOL, HANDLE);
            if (!cf || !ch) return E_FAIL;
            DWORD disp = (flags & 0x2u /* TSF_OVERWRITE_EXIST */) ? 2u /* CREATE_ALWAYS */ : 1u /* CREATE_NEW */;
            HANDLE hf = cf(full.c_str(), 0x40000000u /* GENERIC_WRITE */, 3u, nullptr, disp, dwAttributes ? dwAttributes : 0x80u, nullptr);
            if (hf == (HANDLE)(intptr_t)-1) return last_err_hr();
            if (ullSize > 0 && ullSize <= (uint64_t)INT64_MAX) {
                auto sfpe = TT_BUILTIN_FN("kernel32", SetFilePointerEx, BOOL, HANDLE, int64_t, int64_t *, DWORD);
                auto seof = TT_BUILTIN_FN("kernel32", SetEndOfFile, BOOL, HANDLE);
                if (sfpe && seof && sfpe(hf, (int64_t)ullSize, nullptr, 0)) seof(hf);
            }
            ch(hf);
        }
        void *out1 = nullptr;
        void *out2 = nullptr;
        if (p1) {
            HRESULT hr = create_item_from_parsing_name_host(full, nullptr, gi, &out1);
            if (hr < 0) return hr;
        }
        const bool want_res = p2 && !(dwAttributes & 0x10u);
        if (want_res) {
            auto scs = TT_BUILTIN_FN("shlwapi", SHCreateStreamOnFileW, HRESULT, const WCHAR *, DWORD, void **);
            tt::IUnknown *stm = nullptr;
            HRESULT hr = scs ? scs(full.c_str(), 2u /* STGM_READWRITE */, (void **)&stm) : E_FAIL;
            if (hr >= 0 && stm) {
                hr = stm->QueryInterface(gr, &out2);
                stm->Release();
            } else if (hr >= 0) {
                hr = E_FAIL;
            }
            if (hr < 0) {
                if (out1) static_cast<tt::IUnknown *>(out1)->Release();
                return hr;
            }
        }
        if ((p1 && !tt_mem_writable(p1, sizeof(*p1))) ||
            (p2 && !tt_mem_writable(p2, sizeof(*p2)))) {
            if (out1) static_cast<tt::IUnknown *>(out1)->Release();
            if (out2) static_cast<tt::IUnknown *>(out2)->Release();
            return E_POINTER;
        }
        if (p1 && !tt_probe_poke_copy(p1, &out1, sizeof(out1))) {
            if (out1) static_cast<tt::IUnknown *>(out1)->Release();
            if (out2) static_cast<tt::IUnknown *>(out2)->Release();
            return E_POINTER;
        }
        if (p2 && !tt_probe_poke_copy(p2, &out2, sizeof(out2))) {
            if (p1) { void *z = nullptr; (void)tt_probe_poke_copy(p1, &z, sizeof(z)); }
            if (out1) static_cast<tt::IUnknown *>(out1)->Release();
            if (out2) static_cast<tt::IUnknown *>(out2)->Release();
            return E_POINTER;
        }
        return S_OK;
    }
};

} /* namespace tt_shell32_pidl_com */

static WINAPI HRESULT tt_SHGetIDListFromObject(tt::IUnknown *obj, void **ppidl);

namespace {

/* ------------------------------------------------------------------ IShellItem2 + IPersistIDList tear-off */

class ShellItem2Impl;

class ShellItemPersistIDList final : public tt::Com<ShellItemPersistIDList, IPersistIDList_s32> {
    ShellItem2Impl *owner_;
public:
    explicit ShellItemPersistIDList(ShellItem2Impl *owner);
    ~ShellItemPersistIDList();
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    HRESULT WINAPI GetClassID(GUID *pClassID) override;
    HRESULT WINAPI SetIDList(const void *pidl) override;
    HRESULT WINAPI GetIDList(void **ppidl) override;
};

static IEnumShellItems_s32 *new_enum_shell_items(const std::vector<IShellItem_s32 *> &items);

class ShellItem2Impl final : public tt::Com<ShellItem2Impl, IShellItem2_s32> {
public:
    tt_shell::Place place_;
    explicit ShellItem2Impl(tt_shell::Pidl abs) : place_(std::move(abs)) {}
    const tt_shell::Pidl &abs() const { return place_.abs(); }
    const tt_shell::Loc &loc() const { return place_.loc(); }
    /* the file system path or "::{GUID}" name; "" = the desktop */
    const wstr &path() const { const tt_shell::Loc &l = loc(); return l.kind == tt_shell::Ns::Fs ? l.path : l.parse; }
    wstr eff_path() const { wstr p; loc().fs_path(p); return p; }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        GUID giid{};
        if (!tt_probe_guid_ref(iid, &giid)) return E_POINTER;
        if (giid == IID_IUnknown || giid == IID_IShellItem_s32 || giid == IID_IShellItem2_s32)
            return tt::com_publish(out, static_cast<IShellItem2_s32 *>(this), this);
        if (giid == IID_IPersist_s32 || giid == IID_IPersistIDList_s32)
            return tt::com_publish_owned(out, new (std::nothrow) ShellItemPersistIDList(this));
        if (giid == IID_IShellItemImageFactory_s32) {
            struct ImgFactory final : public tt::Com<ImgFactory, IShellItemImageFactory_s32> {
                ShellItem2Impl *owner_;
                explicit ImgFactory(ShellItem2Impl *o) : owner_(o) { owner_->AddRef(); }
                ~ImgFactory() { owner_->Release(); }
                HRESULT WINAPI QueryInterface(const GUID &r, void **p) override { return owner_->QueryInterface(r, p); }
                HRESULT WINAPI GetImage(SIZE_s32 sz, int, HANDLE *phbm) override
                {
                    if (!tt::com_clear(phbm)) return E_INVALIDARG;
                    if (sz.cx <= 0 || sz.cy <= 0) return E_INVALIDARG;
                    struct { DWORD sz; LONG w, h; WORD pl, bpp; DWORD comp, img; LONG x, y; DWORD clr, imp; } bmi = {};
                    bmi.sz = sizeof(bmi);
                    bmi.w = sz.cx;
                    bmi.h = -sz.cy;
                    bmi.pl = 1;
                    bmi.bpp = 32;
                    bmi.comp = 0 /* BI_RGB */;
                    void *bits = nullptr;
                    auto cds = TT_BUILTIN_FN("gdi32", CreateDIBSection, HANDLE, HANDLE, const void *, UINT, void **, HANDLE, DWORD);
                    HANDLE hbm = cds ? cds(nullptr, &bmi, 0 /* DIB_RGB_COLORS */, &bits, nullptr, 0) : nullptr;
                    if (!hbm) return E_OUTOFMEMORY;
                    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(phbm), hbm)) {
                        auto del = TT_BUILTIN_FN("gdi32", DeleteObject, BOOL, HANDLE);
                        if (del) del(hbm);
                        return E_INVALIDARG;
                    }
                    return S_OK;
                }
            };
            return tt::com_publish_owned(out, new (std::nothrow) ImgFactory(this));
        }
        return E_NOINTERFACE;
    }

    using ItemSelfPin = tt::SelfPin<ShellItem2Impl>;

    HRESULT WINAPI BindToHandler(void *pbc, const GUID &bhid, const GUID &riid, void **ppv) override
    {
        if (!ppv || !tt::com_clear(ppv)) return E_POINTER;
        return bind_to_handler_body(pbc, bhid, riid, ppv);
    }

    [[gnu::noinline]] HRESULT WINAPI TT_NOSP bind_to_handler_body(void *pbc, const GUID &bhid, const GUID &riid, void **ppv)
    {
        GUID gbhid{}, griid{};
        if (!tt_probe_guid_ref(bhid, &gbhid) || !tt_probe_guid_ref(riid, &griid)) return E_INVALIDARG;
        ItemSelfPin pin(this);
        if (gbhid == BHID_SFObject_s32) {
            if (loc().kind == tt_shell::Ns::Desktop) {
                auto *sf = tt_shell::new_folder(abs());
                if (!sf) return E_OUTOFMEMORY;
                HRESULT hr = sf->QueryInterface(griid, ppv);
                sf->Release();
                return hr;
            }
            auto *desk = tt_shell::new_folder(tt_shell::pidl_desktop());
            if (!desk) return E_OUTOFMEMORY;
            void *obj = nullptr;
            HRESULT hr;
            {
                tt::UnwindUndo undo_desk(desk, rel_com_safe);
                hr = desk->BindToObject(abs().data(), pbc, griid, &obj);
                undo_desk.end();
            }
            desk->Release();
            if (hr < 0) return hr;
            return tt::com_publish_guest_owned(ppv, static_cast<tt::IUnknown *>(obj));
        }
        if (gbhid == BHID_SFUIObject_s32 || gbhid == BHID_DataObject_s32) {
            const tt_shell::Pidl &a = abs();
            size_t asz = a.size();
            void *gpidl = tt_heap_alloc(asz ? asz : 2, asz == 0);
            if (!gpidl) return E_OUTOFMEMORY;
            if (asz) memcpy(gpidl, a.data(), asz);
            tt::UnwindUndo undo_pidl(gpidl, [](void *p) { tt_heap_free(p); }, false);
            IShellFolder_s32 *parent = nullptr;
            const void *child = nullptr;
            GUID iid_sf = IID_IShellFolder_s32;
            auto bind = TT_BUILTIN_FN("shell32", SHBindToParent, HRESULT, const void *, const GUID *, void **, const void **);
            HRESULT hr = bind ? bind(gpidl, &iid_sf, (void **)&parent, &child) : E_FAIL;
            if (hr < 0 || !parent) {
                undo_pidl.end();
                tt_heap_free(gpidl);
                return hr < 0 ? hr : E_FAIL;
            }
            if (!tt_probe_com_slots(parent, { 10 }, false)) {
                tt::com_release_safe(parent);
                undo_pidl.end();
                tt_heap_free(gpidl);
                return E_FAIL;
            }
            void *obj = nullptr;
            {
                tt::UnwindUndo undo_p(parent, rel_com_safe);
                { tt::AppCall app; hr = parent->GetUIObjectOf(nullptr, 1, &child, griid, nullptr, &obj); }
                undo_p.end();
            }
            tt::com_release_safe(parent);
            undo_pidl.end();
            tt_heap_free(gpidl);
            if (hr < 0) return hr;
            return tt::com_publish_guest_owned(ppv, static_cast<tt::IUnknown *>(obj));
        }
        static const GUID BHID_SFViewObject_s32 = { 0x3981e226, 0xf559, 0x11d3, { 0x8e, 0x3a, 0x00, 0xc0, 0x4f, 0x68, 0x37, 0xd5 } };
        if (gbhid == BHID_SFViewObject_s32) {
            IShellFolder_s32 *sf = nullptr;
            HRESULT hr = BindToHandler(pbc, BHID_SFObject_s32, IID_IShellFolder_s32, (void **)&sf);
            if (hr < 0 || !sf) return hr < 0 ? hr : E_FAIL;
            if (!tt_probe_com_slots(sf, { 8 }, false)) {
                tt::com_release_safe(sf);
                return E_FAIL;
            }
            void *obj = nullptr;
            {
                tt::UnwindUndo undo_sf(sf, rel_com_safe);
                { tt::AppCall app; hr = sf->CreateViewObject(nullptr, griid, &obj); }
                undo_sf.end();
            }
            tt::com_release_safe(sf);
            if (hr < 0) return hr;
            return tt::com_publish_guest_owned(ppv, static_cast<tt::IUnknown *>(obj));
        }
        static const GUID BHID_Storage_s32 = { 0x3981e227, 0xf559, 0x11d3, { 0x8e, 0x3a, 0x00, 0xc0, 0x4f, 0x68, 0x37, 0xd5 } };
        static const GUID BHID_Stream_s32 = { 0x1cebb3ab, 0x7c10, 0x499a, { 0xa4, 0x17, 0x92, 0xca, 0x16, 0xc4, 0xcb, 0x83 } };
        static const GUID BHID_StorageEnum_s32 = { 0x4621a4e3, 0xf0d6, 0x4773, { 0x8a, 0x9c, 0x46, 0xe7, 0x7b, 0x17, 0x48, 0x40 } };
        static const GUID BHID_EnumItems_s32 = { 0x94f60519, 0x2850, 0x4924, { 0xaa, 0x5a, 0xd1, 0x5e, 0x84, 0x86, 0x80, 0x39 } };
        static const GUID BHID_LinkTargetItem_s32 = { 0x3981e228, 0xf559, 0x11d3, { 0x8e, 0x3a, 0x00, 0xc0, 0x4f, 0x68, 0x37, 0xd5 } };
        static const GUID BHID_ThumbnailHandler_s32 = { 0x7b2e650a, 0x8e20, 0x4f4a, { 0xb0, 0x9e, 0x65, 0x97, 0xaf, 0xc7, 0x2f, 0xb0 } };
        static const GUID BHID_AssociationArray_s32 = { 0xbea9ef17, 0x82f1, 0x4f60, { 0x92, 0x84, 0x4f, 0x8d, 0xb7, 0x5c, 0x3b, 0xe9 } };
        static const GUID BHID_EnumAssocHandlers_s32 = { 0xb8ab0b9c, 0xc2ec, 0x4f7a, { 0x91, 0x8d, 0x31, 0x49, 0x00, 0xe6, 0x28, 0x0a } };
        static const GUID BHID_Transfer_s32 = { 0xd5e346a1, 0xf753, 0x4932, { 0xb4, 0x03, 0x45, 0x74, 0x80, 0x0e, 0x24, 0x98 } };
        static const GUID BHID_Filter_s32 = { 0x38d08778, 0xf557, 0x4690, { 0x9e, 0xbf, 0xba, 0x54, 0x70, 0x6a, 0xd8, 0xf7 } };
        if (gbhid == BHID_Stream_s32 && !eff_path().empty()) {
            auto gfa = TT_BUILTIN_FN("kernel32", GetFileAttributesW, DWORD, const WCHAR *);
            DWORD a = gfa ? gfa(eff_path().c_str()) : 0xFFFFFFFFu;
            if (a != 0xFFFFFFFFu && !(a & 0x10 /* FILE_ATTRIBUTE_DIRECTORY */)) {
                auto scs = TT_BUILTIN_FN("shlwapi", SHCreateStreamOnFileW, HRESULT, const WCHAR *, DWORD, void **);
                tt::IUnknown *stm = nullptr;
                if (scs && scs(eff_path().c_str(), 0 /* STGM_READ */, (void **)&stm) == S_OK && stm) {
                    void *obj = nullptr;
                    HRESULT hr = stm->QueryInterface(griid, &obj);
                    stm->Release();
                    if (hr < 0) return hr;
                    return tt::com_publish_guest_owned(ppv, static_cast<tt::IUnknown *>(obj));
                }
            }
        }
        if (gbhid == BHID_Storage_s32 || gbhid == BHID_Stream_s32) {
            IShellFolder_s32 *sf = nullptr;
            HRESULT hr = BindToHandler(pbc, BHID_SFObject_s32, IID_IShellFolder_s32, (void **)&sf);
            if (hr < 0 || !sf) return hr < 0 ? hr : E_NOINTERFACE;
            if (!tt_probe_com_slots(sf, { 0 }, false)) {
                tt::com_release_safe(sf);
                return E_NOINTERFACE;
            }
            void *obj = nullptr;
            {
                tt::UnwindUndo undo_sf(sf, rel_com_safe);
                { tt::AppCall app; hr = sf->QueryInterface(griid, &obj); }
                undo_sf.end();
            }
            tt::com_release_safe(sf);
            if (hr < 0) return hr;
            return tt::com_publish_guest_owned(ppv, static_cast<tt::IUnknown *>(obj));
        }
        if (gbhid == BHID_StorageEnum_s32 || gbhid == BHID_EnumItems_s32) {
            auto *children = new (std::nothrow) std::vector<IShellItem_s32 *>();
            if (!children) return E_OUTOFMEMORY;
            auto drop_children = [](void *x) {
                auto *v = static_cast<std::vector<IShellItem_s32 *> *>(x);
                if (!v) return;
                while (!v->empty()) {
                    auto *ci = v->back();
                    v->pop_back();
                    ci->Release();
                }
                delete v;
            };
            tt::UnwindUndo undo_ch(children, drop_children);
            bool oom = false;
            IShellFolder_s32 *sf = nullptr;
            if (BindToHandler(pbc, BHID_SFObject_s32, IID_IShellFolder_s32, (void **)&sf) == S_OK && sf) {
                tt::UnwindUndo undo_sf(sf, rel_com_safe);
                if (tt_probe_com_slots(sf, { 4 }, false)) {
                    IEnumIDList_s32 *eidl = nullptr;
                    HRESULT ehr;
                    { tt::AppCall app; ehr = sf->EnumObjects(nullptr, 0x60 /* SHCONTF_FOLDERS|SHCONTF_NONFOLDERS */, &eidl); }
                    if (ehr == S_OK && eidl) {
                        tt::UnwindUndo undo_eidl(eidl, rel_com_safe);
                        if (tt_probe_com_slots(eidl, { 3 }, false)) {
                            for (;;) {
                                void *child_pidl = nullptr;
                                ULONG got = 0;
                                HRESULT nhr;
                                { tt::AppCall app; nhr = eidl->Next(1, &child_pidl, &got); }
                                if (nhr != S_OK || got != 1 || !child_pidl) break;
                                tt_shell::Pidl full = tt_shell::pidl_concat(abs(), child_pidl);
                                sh_free_mem(child_pidl);
                                auto *ci = new (std::nothrow) ShellItem2Impl(std::move(full));
                                if (!ci || !tt::try_vec_grow(*children, children->size() + 1)) {
                                    if (ci) ci->Release();
                                    oom = true;
                                    break;
                                }
                                children->push_back(ci);
                            }
                        }
                        undo_eidl.end();
                        tt::com_release_safe(eidl);
                    }
                }
                undo_sf.end();
                tt::com_release_safe(sf);
            }
            if (oom) {
                undo_ch.end();
                drop_children(children);
                return E_OUTOFMEMORY;
            }
            IEnumShellItems_s32 *en = new_enum_shell_items(*children);
            undo_ch.end();
            drop_children(children);
            if (!en) return E_OUTOFMEMORY;
            void *out_en = nullptr;
            HRESULT hr = en->QueryInterface(griid, &out_en);
            en->Release();
            if (hr < 0) return hr;
            return tt::com_publish_guest_owned(ppv, static_cast<tt::IUnknown *>(out_en));
        }
        if (gbhid == BHID_AssociationArray_s32) {
            /* set up from the item: a file by its extension (else *), a directory, anything else a folder */
            const tt_shell::Loc &l = loc();
            wstr cls = (const WCHAR *)u"Folder";
            DWORD flags = 0x8 /* ASSOCF_INIT_DEFAULTTOFOLDER */;
            if (l.kind == tt_shell::Ns::Fs && l.dir) cls = (const WCHAR *)u"Directory";
            else if (l.kind == tt_shell::Ns::Fs) {
                size_t dot = l.path.find_last_of((const WCHAR *)u".\\");
                cls = dot != wstr::npos && l.path[dot] == '.' ? l.path.substr(dot) : wstr((const WCHAR *)u"*");
                flags = 0x4 /* ASSOCF_INIT_DEFAULTTOSTAR */;
            }
            return tt_assoc_create_inited(flags, cls.c_str(), nullptr, griid, ppv);
        }
        if (gbhid == BHID_LinkTargetItem_s32 || gbhid == BHID_EnumAssocHandlers_s32) return E_NOINTERFACE;
        if (gbhid == BHID_ThumbnailHandler_s32) return E_INVALIDARG;
        if (gbhid == BHID_Transfer_s32) {
            auto *stub = new (std::nothrow) tt_shell32_pidl_com::TransferStub_s32(eff_path());
            if (!stub) return E_OUTOFMEMORY;
            HRESULT hr = stub->QueryInterface(griid, ppv);
            stub->Release();
            return hr;
        }
        if (gbhid == BHID_Filter_s32) {
            if (griid == IID_IUnknown)
                return tt::com_publish(ppv, static_cast<IShellItem2_s32 *>(this), this);
            return E_NOINTERFACE;
        }
        if (gbhid == BHID_PropertyStore_s32) {
            if (loc().kind == tt_shell::Ns::Desktop) return E_NOINTERFACE;
            return GetPropertyStore(0, griid, ppv);
        }
        return (HRESULT)0x800401E5 /* MK_E_NOOBJECT */;
    }

    HRESULT WINAPI GetParent(IShellItem_s32 **ppsi) override
    {
        if (!tt::com_clear(ppsi)) return E_POINTER;
        if (abs().size() <= 2) return (HRESULT)0x800401E5 /* MK_E_NOOBJECT */;
        tt_shell::Pidl up = abs();
        size_t off = 0, last = 0;
        while (off + 2 < up.size()) { last = off; off += (size_t)(up[off] | up[off + 1] << 8); }
        up.resize(last);
        up.resize(last + 2, 0);
        return tt::com_publish_owned(ppsi, new (std::nothrow) ShellItem2Impl(std::move(up)));
    }

    HRESULT WINAPI GetDisplayName(DWORD sigdn, WCHAR **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        wstr t;
        HRESULT hr = tt_shell::display_name(abs().data(), sigdn, t);
        if (hr < 0) return hr;
        WCHAR *s = co_dup_wstr(t);
        if (!s) return E_OUTOFMEMORY;
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), s)) { sh_free_mem(s); return E_POINTER; }
        return S_OK;
    }

    HRESULT WINAPI GetAttributes(DWORD mask, DWORD *out) override
    {
        if (!out || !tt_shell::can_write(out, sizeof(*out))) return E_POINTER;
        DWORD v = tt_shell::attributes(loc(), mask) & mask;
        if (!tt::com_poke_u32_ms(out, v)) return E_POINTER;
        return (v == mask) ? S_OK : S_FALSE;
    }

    HRESULT WINAPI Compare(IShellItem_s32 *other, DWORD hint, int *order) override
    {
        if (!tt_probe_com_iface(other, 6, true) || !order || !tt_mem_writable(order, sizeof(*order))) return E_INVALIDARG;
        ItemSelfPin pin(this);
        WCHAR *bp = nullptr;
        HRESULT ghr = E_FAIL;
        { tt::AppCall app; ghr = other->GetDisplayName(0x80028000 /* SIGDN_DESKTOPABSOLUTEPARSING */, &bp); }
        int r = 0;
        {
            wstr a, b;
            if (ghr == S_OK && bp) {
                safe_read_wstr(bp, b);
                sh_free_mem(bp);
            }
            tt_shell::display_name(abs().data(), 0x80028000, a);
            r = wcsicmp_s32(a, b);
        }
        /* the Desktop sorts after every other item (Win11 desktop CompareIDs), unless the caller asked
         * for equal file system paths to count as equal (SICHINT_TEST_FILESYSPATH_IF_NOT_EQUAL) */
        void *op = nullptr;
        bool od = tt_SHGetIDListFromObject(other, &op) >= 0 && tt_shell::pidl_size(op, 2) == 2, me = abs().size() == 2;
        sh_free_mem(op);
        if (me != od && (r || !(hint & 0x20000000))) r = me ? 1 : -1;
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(order), (uint32_t)r)) return E_INVALIDARG;
        return r ? S_FALSE : S_OK;
    }

    /* IShellItem2 */
    HRESULT WINAPI GetPropertyStore(DWORD, const GUID &riid, void **ppv) override
    {
        if (!tt::com_clear(ppv)) return E_POINTER;
        auto *fs_ps = new (std::nothrow) tt_shell32_pidl_com::FsPropertyStoreImpl(eff_path(), path());
        if (!fs_ps) return E_OUTOFMEMORY;
        HRESULT hr = fs_ps->QueryInterface(riid, ppv);
        fs_ps->Release();
        return hr;
    }
    HRESULT WINAPI GetPropertyStoreWithCreateObject(DWORD flags, tt::IUnknown *, const GUID &riid, void **ppv) override
    {
        return GetPropertyStore(flags, riid, ppv);
    }
    HRESULT WINAPI GetPropertyStoreForKeys(const PROPERTYKEY *, UINT, DWORD flags, const GUID &riid, void **ppv) override
    {
        return GetPropertyStore(flags, riid, ppv);
    }
    HRESULT WINAPI TT_NOSP GetPropertyDescriptionList(const PROPERTYKEY &keyType, const GUID &riid, void **ppv) override
    {
        if (!tt::com_clear(ppv)) return E_POINTER;
        const PROPERTYKEY *pk = &keyType;
        __asm__("" : "+r"(pk));
        PROPERTYKEY pk_snap{};
        GUID giid{};
        if (!pk || !tt_peek_copy(&pk_snap, pk, sizeof(pk_snap)) || !tt_probe_guid_ref(riid, &giid))
            return E_INVALIDARG;
        auto fn = TT_BUILTIN_FN("propsys", PSGetPropertyDescriptionListFromString, HRESULT, const WCHAR *, const GUID *, void **);
        if (!fn) return E_FAIL;
        return fn((const WCHAR *)u"prop:System.ItemNameDisplay;System.ItemType;System.Size;System.DateModified", &giid, ppv);
    }
    HRESULT WINAPI Update(void *) override { return S_OK; }
    HRESULT WINAPI GetProperty(const PROPERTYKEY *key, PROPVARIANT *ppropvar) override
    {
        if (!ppropvar || !tt_poke_zero(ppropvar, sizeof(*ppropvar))) return E_POINTER;
        PROPERTYKEY k = {};
        if (!key || !tt_peek_copy(&k, key, sizeof(k))) return E_INVALIDARG;
        PROPVARIANT tmp = {};
        bool got = false;
        if (TempPropBox *box = acquire_temp_prop_box(path(), false)) {
            TempPropRef ref(box);
            HRESULT hr = box->p->GetValue(&k, &tmp);
            if (hr == S_OK && tmp.vt != VT_EMPTY) got = true;
            else clear_propvar(&tmp);
        }
        if (!got) synth_fs_property(eff_path(), k, &tmp);
        if (!tt_poke_copy(ppropvar, &tmp, sizeof(tmp))) {
            clear_propvar(&tmp);
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI GetCLSID(const PROPERTYKEY *key, GUID *pclsid) override
    {
        if (!pclsid || !tt_shell::can_write(pclsid, sizeof(*pclsid))) return E_POINTER;
        PROPVARIANT pv = {};
        HRESULT hr = GetProperty(key, &pv);
        if (hr != S_OK) { clear_propvar(&pv); return hr; }
        HRESULT ret = E_FAIL;
        if (pv.vt == VT_CLSID && pv.puuid) ret = tt_poke_copy(pclsid, pv.puuid, sizeof(GUID)) ? S_OK : E_POINTER;
        clear_propvar(&pv);
        return ret;
    }
    HRESULT WINAPI GetFileTime(const PROPERTYKEY *key, FILETIME_s32 *pft) override
    {
        if (!pft || !tt_shell::can_write(pft, sizeof(*pft))) return E_POINTER;
        PROPVARIANT pv = {};
        HRESULT hr = GetProperty(key, &pv);
        if (hr != S_OK) { clear_propvar(&pv); return hr; }
        HRESULT ret = E_FAIL;
        if (pv.vt == 64 /* VT_FILETIME */) {
            FILETIME_s32 ft = { (DWORD)(pv.uhVal & 0xFFFFFFFFu), (DWORD)(pv.uhVal >> 32) };
            ret = tt_poke_copy(pft, &ft, sizeof(ft)) ? S_OK : E_POINTER;
        }
        clear_propvar(&pv);
        return ret;
    }
    HRESULT WINAPI GetInt32(const PROPERTYKEY *key, int *pi) override
    {
        if (!pi || !tt_shell::can_write(pi, sizeof(*pi))) return E_POINTER;
        PROPVARIANT pv = {};
        HRESULT hr = GetProperty(key, &pv);
        if (hr != S_OK) { clear_propvar(&pv); return hr; }
        HRESULT ret = E_FAIL;
        if (pv.vt == VT_I4 || pv.vt == VT_INT)
            ret = tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pi), (uint32_t)(int)pv.lVal) ? S_OK : E_POINTER;
        clear_propvar(&pv);
        return ret;
    }
    HRESULT WINAPI GetString(const PROPERTYKEY *key, WCHAR **ppsz) override
    {
        if (!tt::com_clear(ppsz)) return E_POINTER;
        PROPVARIANT pv = {};
        HRESULT hr = GetProperty(key, &pv);
        if (hr != S_OK) { clear_propvar(&pv); return hr; }
        if (pv.vt == VT_LPWSTR && pv.pwszVal) {
            if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(ppsz), pv.pwszVal)) {
                clear_propvar(&pv);
                return E_POINTER;
            }
            return S_OK;
        }
        clear_propvar(&pv);
        return E_FAIL;
    }
    HRESULT WINAPI GetUInt32(const PROPERTYKEY *key, ULONG *pui) override
    {
        if (!pui || !tt_shell::can_write(pui, sizeof(*pui))) return E_POINTER;
        PROPVARIANT pv = {};
        HRESULT hr = GetProperty(key, &pv);
        if (hr != S_OK) { clear_propvar(&pv); return hr; }
        HRESULT ret = E_FAIL;
        if (pv.vt == VT_UI4 || pv.vt == VT_UINT)
            ret = tt::com_poke_u32_ms(pui, pv.ulVal) ? S_OK : E_POINTER;
        clear_propvar(&pv);
        return ret;
    }
    HRESULT WINAPI GetUInt64(const PROPERTYKEY *key, ULONGLONG *pull) override
    {
        if (!pull || !tt_shell::can_write(pull, sizeof(*pull))) return E_POINTER;
        PROPVARIANT pv = {};
        HRESULT hr = GetProperty(key, &pv);
        if (hr != S_OK) { clear_propvar(&pv); return hr; }
        HRESULT ret = E_FAIL;
        if (pv.vt == VT_UI8)
            ret = tt_poke_copy(pull, &pv.uhVal, sizeof(pv.uhVal)) ? S_OK : E_POINTER;
        clear_propvar(&pv);
        return ret;
    }
    HRESULT WINAPI GetBool(const PROPERTYKEY *key, BOOL *pf) override
    {
        if (!pf || !tt_shell::can_write(pf, sizeof(*pf))) return E_POINTER;
        PROPVARIANT pv = {};
        HRESULT hr = GetProperty(key, &pv);
        if (hr != S_OK) { clear_propvar(&pv); return hr; }
        HRESULT ret = E_FAIL;
        if (pv.vt == VT_BOOL)
            ret = tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pf), (uint32_t)(pv.boolVal != 0 ? TRUE : FALSE)) ? S_OK : E_POINTER;
        clear_propvar(&pv);
        return ret;
    }
};

ShellItemPersistIDList::ShellItemPersistIDList(ShellItem2Impl *owner) : owner_(owner) { owner_->AddRef(); }
ShellItemPersistIDList::~ShellItemPersistIDList() { owner_->Release(); }
HRESULT WINAPI ShellItemPersistIDList::QueryInterface(const GUID &iid, void **out) { return owner_->QueryInterface(iid, out); }
HRESULT WINAPI ShellItemPersistIDList::GetClassID(GUID *pClassID)
{
    if (!pClassID || !tt_poke_copy(pClassID, &CLSID_ShellFSFolder_s32, sizeof(GUID))) return E_POINTER;
    return S_OK;
}
HRESULT WINAPI ShellItemPersistIDList::SetIDList(const void *pidl)
{
    if (!pidl) return E_INVALIDARG;
    tt_shell::Pidl p = tt_shell::pidl_copy(pidl);
    if (p.empty()) return E_INVALIDARG;
    owner_->place_.set(std::move(p));
    return S_OK;
}
HRESULT WINAPI ShellItemPersistIDList::GetIDList(void **ppidl)
{
    if (!tt::com_clear(ppidl)) return E_POINTER;
    void *p = tt_shell::pidl_dup(owner_->abs());
    if (!p) return E_OUTOFMEMORY;
    if (!tt::com_poke_ptr_ms(ppidl, p)) { sh_free_mem(p); return E_POINTER; }
    return S_OK;
}

/* ------------------------------------------------------------------ IShellItemArray + IEnumShellItems */

class EnumShellItemsImpl final : public tt::Com<EnumShellItemsImpl, IEnumShellItems_s32> {
    std::vector<IShellItem_s32 *> items_;
    size_t idx_ = 0;
public:
    explicit EnumShellItemsImpl(std::vector<IShellItem_s32 *> &&items) noexcept : items_(std::move(items))
    {
        for (auto *it : items_) if (it) it->AddRef();
    }
    ~EnumShellItemsImpl() { for (auto *it : items_) if (it) it->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IEnumShellItems_s32 }); }
    [[gnu::noinline, gnu::cold]] static WINAPI void rollback_next_items(
        IShellItem_s32 * const *base, size_t start, ULONG count, IShellItem_s32 *extra, IShellItem_s32 **rgelt)
    {
        if (extra) extra->Release();
        while (count > 0) {
            count--;
            IShellItem_s32 *prev = base[start + count];
            (void)tt::com_clear(rgelt + count);
            if (prev) prev->Release();
        }
    }
    HRESULT WINAPI TT_NOSP Next(ULONG celt, IShellItem_s32 **rgelt, ULONG *pceltFetched) override
    {
        if (celt > 1 && !pceltFetched) return E_INVALIDARG;
        if (pceltFetched && !tt_shell::can_write(pceltFetched, sizeof(ULONG))) return E_POINTER;
        if (celt > 0) {
            if (!rgelt || (size_t)celt > SIZE_MAX / sizeof(void *) || !tt_shell::can_write(rgelt, (size_t)celt * sizeof(void *)))
                return E_POINTER;
        }
        size_t avail = items_.size() - idx_;
        ULONG got = (ULONG)(celt < avail ? celt : avail);
        IShellItem_s32 * const *base = items_.data();
        ULONG written = 0;
        for (; written < got; written++) {
            IShellItem_s32 *it = base[idx_ + written];
            if (it) it->AddRef();
            if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(rgelt + written), it)) {
                rollback_next_items(base, idx_, written, it, rgelt);
                return E_POINTER;
            }
        }
        if (pceltFetched && !tt::com_poke_u32_ms(pceltFetched, got)) {
            rollback_next_items(base, idx_, got, nullptr, rgelt);
            return E_POINTER;
        }
        idx_ += got;
        return got == celt ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Skip(ULONG celt) override
    {
        size_t rem = items_.size() - idx_;
        if (celt <= rem) { idx_ += celt; return S_OK; }
        idx_ = items_.size();
        return S_FALSE;
    }
    HRESULT WINAPI Reset() override { idx_ = 0; return S_OK; }
    HRESULT WINAPI Clone(IEnumShellItems_s32 **ppenum) override   /* not on Windows either */
    {
        if (!tt::com_clear(ppenum)) return E_POINTER;
        return E_NOTIMPL;
    }
};
static IEnumShellItems_s32 *new_enum_shell_items(const std::vector<IShellItem_s32 *> &items)
{
    std::vector<IShellItem_s32 *> copy;
    if (!tt::try_vec_grow(copy, items.size())) return nullptr;
    copy.assign(items.begin(), items.end());
    return new (std::nothrow) EnumShellItemsImpl(std::move(copy));
}

class ShellItemArrayImpl final : public tt::Com<ShellItemArrayImpl, IShellItemArray_s32> {
    std::vector<IShellItem_s32 *> items_;
public:
    /* Adopts caller's existing item references without copying the vector. */
    explicit ShellItemArrayImpl(std::vector<IShellItem_s32 *> &&items) noexcept : items_(std::move(items)) {}
    ~ShellItemArrayImpl() { for (auto *it : items_) if (it) it->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IShellItemArray_s32 }); }
    HRESULT WINAPI BindToHandler(void *pbc, const GUID &bhid, const GUID &riid, void **ppv) override
    {
        if (!tt::com_clear(ppv)) return E_POINTER;
        GUID gb{}, gr{};
        if (!tt_probe_guid_ref(bhid, &gb) || !tt_probe_guid_ref(riid, &gr))
            return E_INVALIDARG;
        static const GUID BHID_EnumItems_arr = { 0x94f60519, 0x2850, 0x4924, { 0xaa, 0x5a, 0xd1, 0x5e, 0x84, 0x86, 0x80, 0x39 } };
        if (gb == BHID_EnumItems_arr) {
            IEnumShellItems_s32 *en = nullptr;
            HRESULT hr = EnumItems(&en);
            if (hr < 0 || !en) return hr < 0 ? hr : E_FAIL;
            hr = en->QueryInterface(gr, ppv);
            en->Release();
            return hr;
        }
        if (gb == BHID_DataObject_s32 && !items_.empty()) {
            tt::CallRefs refs;
            AddRef();
            refs.hold(this);
            auto *raw_pidls = new (std::nothrow) std::vector<void *>();
            if (!raw_pidls) return E_OUTOFMEMORY;
            refs.hold(raw_pidls, [](void *p) {
                auto *v = static_cast<std::vector<void *> *>(p);
                for (void *q : *v) sh_free_mem(q);
                delete v;
            });
            for (auto *it : items_) {
                void *pidl = nullptr;
                if (it && tt_SHGetIDListFromObject(it, &pidl) >= 0 && pidl) {
                    if (!tt::try_vec_grow(*raw_pidls, raw_pidls->size() + 1)) { sh_free_mem(pidl); return E_OUTOFMEMORY; }
                    raw_pidls->push_back(pidl);
                }
            }
            if (!raw_pidls->empty()) {
                tt_shell::Pidl desk = tt_shell::pidl_desktop();
                std::vector<std::vector<uint8_t>> item_blobs;
                if (!tt::try_vec_grow(item_blobs, raw_pidls->size())) return E_OUTOFMEMORY;
                for (void *rp : *raw_pidls) {
                    size_t sz = safe_pidl_size(rp);
                    if (!sz) return E_INVALIDARG;
                    std::vector<uint8_t> blob;
                    if (!tt::try_vec_grow(blob, sz)) return E_OUTOFMEMORY;
                    blob.resize(sz);
                    if (!tt_peek_copy(blob.data(), rp, sz) || safe_pidl_size_bounded(blob.data(), sz) != sz)
                        return E_INVALIDARG;
                    item_blobs.push_back(std::move(blob));
                }
                return create_data_object_from_pidls_host(desk, std::move(item_blobs), gr, ppv);
            }
        }
        if (items_.size() == 1 && items_[0]) {
            if (!tt_probe_com_iface(items_[0], 4, true)) return E_FAIL;
            tt::CallRefs refs;
            AddRef();
            refs.hold(this);
            tt::AppCall app;
            return items_[0]->BindToHandler(pbc, gb, gr, ppv);
        }
        return (HRESULT)0x800401E5 /* MK_E_NOOBJECT */;
    }
    HRESULT WINAPI GetPropertyStore(int flags, const GUID &riid, void **ppv) override
    {
        if (!tt::com_clear(ppv)) return E_POINTER;
        GUID gr{};
        if (!tt_probe_guid_ref(riid, &gr)) return E_INVALIDARG;
        if (items_.size() == 1 && items_[0] && tt_probe_com_iface(items_[0], 3, true)) {
            tt::SelfPin<ShellItemArrayImpl> self_pin(this);
            IShellItem2_s32 *si2 = nullptr;
            HRESULT hr = E_NOINTERFACE;
            GUID iid_si2 = IID_IShellItem2_s32;
            { tt::AppCall app; hr = items_[0]->QueryInterface(iid_si2, (void **)&si2); }
            if (hr >= 0 && si2) {
                if (!tt_probe_com_iface(si2, 9, true)) {
                    tt::com_release_safe(si2);
                    return E_FAIL;
                }
                void *obj = nullptr;
                {
                    tt::UnwindUndo undo_si2(si2, rel_com_safe);
                    { tt::AppCall app; hr = si2->GetPropertyStore((DWORD)flags, gr, &obj); }
                    undo_si2.end();
                }
                tt::com_release_safe(si2);
                if (hr < 0) return hr;
                return tt::com_publish_guest_owned(ppv, static_cast<tt::IUnknown *>(obj));
            }
        }
        auto fn = TT_BUILTIN_FN("propsys", PSCreateMemoryPropertyStore, HRESULT, const GUID *, void **);
        return fn ? fn(&gr, ppv) : E_FAIL;
    }
    HRESULT WINAPI TT_NOSP GetPropertyDescriptionList(const PROPERTYKEY &keyType, const GUID &riid, void **ppv) override
    {
        if (!tt::com_clear(ppv)) return E_POINTER;
        const PROPERTYKEY *pk = &keyType;
        __asm__("" : "+r"(pk));
        PROPERTYKEY pk_snap{};
        GUID gr{};
        if (!pk || !tt_peek_copy(&pk_snap, pk, sizeof(pk_snap)) || !tt_probe_guid_ref(riid, &gr))
            return E_INVALIDARG;
        auto fn = TT_BUILTIN_FN("propsys", PSGetPropertyDescriptionListFromString, HRESULT, const WCHAR *, const GUID *, void **);
        if (!fn) return E_FAIL;
        return fn((const WCHAR *)u"prop:System.ItemNameDisplay;System.ItemType;System.Size;System.DateModified", &gr, ppv);
    }
    HRESULT WINAPI GetAttributes(int flags, DWORD mask, DWORD *out) override
    {
        if (!out || !tt_shell::can_write(out, sizeof(*out))) return E_POINTER;
        DWORD all = 0xFFFFFFFFu, any = 0;
        for (auto *it : items_) {
            DWORD a = 0;
            if (it) it->GetAttributes(mask, &a);
            all &= a;
            any |= a;
        }
        DWORD v = (flags & 2 /* SIATTRIBFLAGS_OR */) ? any : (items_.empty() ? 0 : all);
        if (!tt::com_poke_u32_ms(out, v)) return E_POINTER;
        return (v == mask) ? S_OK : S_FALSE;
    }
    HRESULT WINAPI GetCount(DWORD *pdwNumItems) override
    {
        return tt::com_poke_u32_ms(pdwNumItems, (uint32_t)items_.size()) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI GetItemAt(DWORD idx, IShellItem_s32 **ppsi) override
    {
        if (!tt::com_clear(ppsi)) return E_POINTER;
        if (idx >= items_.size()) return E_FAIL;
        IShellItem_s32 *it = items_[idx];
        if (!it) return S_OK;
        return tt::com_publish(ppsi, it);
    }
    HRESULT WINAPI EnumItems(IEnumShellItems_s32 **ppenum) override
    {
        if (!tt::com_clear(ppenum)) return E_POINTER;
        return tt::com_publish_owned(ppenum, new_enum_shell_items(items_));
    }
};

/* ------------------------------------------------------------------ IEnumFORMATETC + CIDA IDataObject */

class StdEnumFormatEtc final : public tt::Com<StdEnumFormatEtc, IEnumFORMATETC_s32> {
    std::vector<FORMATETC_s32> fmts_;
    size_t idx_ = 0;
public:
    explicit StdEnumFormatEtc(std::vector<FORMATETC_s32> fmts) : fmts_(std::move(fmts)) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IEnumFORMATETC_s32 }); }
    HRESULT WINAPI Next(ULONG celt, FORMATETC_s32 *rgelt, ULONG *pceltFetched) override
    {
        if (pceltFetched && !tt_shell::can_write(pceltFetched, sizeof(ULONG))) return E_POINTER;
        size_t rg_bytes = 0;
        if (celt > 0) {
            if (!rgelt || !tt::checked_mul((size_t)celt, sizeof(FORMATETC_s32), &rg_bytes) || !tt_shell::can_write(rgelt, rg_bytes))
                return E_POINTER;
        }
        size_t avail = fmts_.size() - idx_;
        ULONG got = (ULONG)(celt < avail ? celt : avail);
        if (got > 0 && !tt_poke_copy(rgelt, fmts_.data() + idx_, (size_t)got * sizeof(FORMATETC_s32)))
            return E_POINTER;
        if (pceltFetched && !tt::com_poke_u32_ms(pceltFetched, got))
            return E_POINTER;
        idx_ += got;
        return got == celt ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Skip(ULONG celt) override
    {
        size_t rem = fmts_.size() - idx_;
        if (celt <= rem) { idx_ += celt; return S_OK; }
        idx_ = fmts_.size();
        return S_FALSE;
    }
    HRESULT WINAPI Reset() override { idx_ = 0; return S_OK; }
    HRESULT WINAPI Clone(IEnumFORMATETC_s32 **ppenum) override
    {
        if (!tt::com_clear(ppenum)) return E_POINTER;
        std::vector<FORMATETC_s32> copy;
        if (!tt::try_vec_grow(copy, fmts_.size())) return E_OUTOFMEMORY;
        copy.resize(fmts_.size());
        if (!fmts_.empty()) memcpy(copy.data(), fmts_.data(), fmts_.size() * sizeof(FORMATETC_s32));
        return tt::com_publish_owned(ppenum, new (std::nothrow) StdEnumFormatEtc(std::move(copy)));   /* from the start, as on Windows */
    }
};

WORD clip_format(const char16_t *name)
{
    auto fn = TT_BUILTIN_FN("user32", RegisterClipboardFormatW, UINT, const WCHAR *);
    return fn ? (WORD)fn((const WCHAR *)name) : 0;
}

class CIDLDataObject final : public tt::Com<CIDLDataObject, IDataObject_s32> {
    std::vector<uint8_t> folder_pidl_;
    std::vector<std::vector<uint8_t>> item_pidls_;
    WORD cf_ida_ = clip_format(u"Shell IDList Array"), cf_name_ = clip_format(u"FileName"), cf_namew_ = clip_format(u"FileNameW");
    using SelfPin = tt::SelfPin<CIDLDataObject>;
    struct GdiBox {
        LONG refs = 1;
        HANDLE h = nullptr;
        DWORD tymed = 0;
        GdiBox(HANDLE g, DWORD tm) : h(g), tymed(tm) {}
        void pin() { __atomic_add_fetch(&refs, 1, __ATOMIC_RELAXED); }
        static void destroy_handle(HANDLE g, DWORD tm)
        {
            if (!g) return;
            if (tm == 16u /* TYMED_GDI */) {
                auto del = TT_BUILTIN_FN("gdi32", DeleteObject, BOOL, HANDLE);
                if (del) del(g);
            } else if (tm == 64u /* TYMED_ENHMF */) {
                auto del = TT_BUILTIN_FN("gdi32", DeleteEnhMetaFile, BOOL, HANDLE);
                if (del) del(g);
            }
        }
        void release()
        {
            if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL) == 0) {
                HANDLE g = h;
                DWORD tm = tymed;
                delete this;
                destroy_handle(g, tm);
            }
        }
        static GdiBox *adopt(HANDLE g, DWORD tm)
        {
            if (!g) return nullptr;
            auto *b = new (std::nothrow) GdiBox(g, tm);
            if (!b) destroy_handle(g, tm);
            return b;
        }
    };
    /* what SetData gave: supported TYMED_* (HGLOBAL, ISTREAM, ISTORAGE, GDI, ENHMF) */
    struct Extra {
        WORD cf = 0;
        DWORD tymed = 1; /* TYMED_HGLOBAL */
        std::vector<uint8_t> data;
        tt::ComBoxNode<tt::IUnknown> *unk = nullptr;
        GdiBox *gdi = nullptr;
        Extra() = default;
        Extra(const Extra &) = delete;
        Extra &operator=(const Extra &) = delete;
        Extra(Extra &&o) noexcept
            : cf(o.cf), tymed(o.tymed), data(std::move(o.data)),
              unk(o.unk), gdi(o.gdi)
        {
            o.unk = nullptr;
            o.gdi = nullptr;
        }
        Extra &operator=(Extra &&o) noexcept
        {
            if (this != &o) {
                cf = o.cf;
                tymed = o.tymed;
                data = std::move(o.data);
                unk = o.unk;
                gdi = o.gdi;
                o.unk = nullptr;
                o.gdi = nullptr;
            }
            return *this;
        }
    };
    LONG own_refs_ = 1;
    std::vector<Extra> extra_;
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    static void release_extra_resources(Extra &e)
    {
        if (e.unk) { auto *u = e.unk; e.unk = nullptr; u->release(); }
        if (e.gdi) { auto *g = e.gdi; e.gdi = nullptr; g->release(); }
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<CIDLDataObject *>(p);
        if (!self || tt_unwind_ending) return;
        tt::UnwindUndo retry(self, destroy);
        while (!self->extra_.empty()) {
            Extra &e = self->extra_.back();
            if (e.unk) {
                auto *u = e.unk;
                e.unk = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                u->release();
            }
            if (e.gdi) {
                auto *g = e.gdi;
                e.gdi = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                g->release();
            }
            self->extra_.pop_back();
        }
        retry.end();
        delete self;
    }
public:
    CIDLDataObject(std::vector<uint8_t> folder, std::vector<std::vector<uint8_t>> items)
        : folder_pidl_(std::move(folder)), item_pidls_(std::move(items))
    {
        if (paths().empty()) {  /* virtual items can only be linked to */
            Extra e;
            e.cf = clip_format(u"Preferred DropEffect");
            e.tymed = 1u;
            e.data = { 4 /* DROPEFFECT_LINK */, 0, 0, 0 };
            extra_.push_back(std::move(e));
        }
    }
    ~CIDLDataObject()
    {
        pthread_mutex_destroy(&lock_);
    }

    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDataObject_s32 }); }

    HRESULT WINAPI GetData(FORMATETC_s32 *fmt, STGMEDIUM_s32 *med) override
    {
        if (!fmt || !med) return E_INVALIDARG;
        return get_data_body(fmt, med);
    }

    [[gnu::noinline]] HRESULT WINAPI TT_NOSP get_data_body(FORMATETC_s32 *fmt, STGMEDIUM_s32 *med)
    {
        FORMATETC_s32 fcopy{};
        if (!tt_peek_copy(&fcopy, fmt, sizeof(fcopy)) || !tt_poke_zero(med, sizeof(*med)))
            return E_INVALIDARG;
        SelfPin pin(this);
        {
            Extra snap;
            bool found = false, oom = false;
            {
                tt::SysvScopedLock g(lock_);
                for (const Extra &e : extra_) {
                    if (e.cf == fcopy.cfFormat && (fcopy.tymed & e.tymed)) {
                        snap.cf = e.cf;
                        snap.tymed = e.tymed;
                        if (e.tymed == 1u /* TYMED_HGLOBAL */) {
                            if (!tt::try_vec_grow(snap.data, e.data.size())) { oom = true; break; }
                            snap.data.assign(e.data.begin(), e.data.end());
                        } else if (e.tymed == 4u /* TYMED_ISTREAM */ || e.tymed == 8u /* TYMED_ISTORAGE */) {
                            snap.unk = e.unk;
                            if (snap.unk) snap.unk->pin();
                        } else if (e.tymed == 16u /* TYMED_GDI */ || e.tymed == 64u /* TYMED_ENHMF */) {
                            snap.gdi = e.gdi;
                            if (snap.gdi) snap.gdi->pin();
                        }
                        found = true;
                        break;
                    }
                }
            }
            if (oom) return E_OUTOFMEMORY;
            if (found) {
                if (snap.tymed == 1u) return to_medium(snap.data, med);
                if (snap.tymed == 4u || snap.tymed == 8u) {
                    if (!snap.unk) return E_FAIL;
                    tt::ComBoxNode<tt::IUnknown> *node = snap.unk;
                    snap.unk = nullptr;
                    bool ok = false;
                    {
                        tt::UnwindUndo undo_u(node, [](void *x) { static_cast<tt::ComBoxNode<tt::IUnknown> *>(x)->release(); });
                        ok = tt::com_addref_safe(node->ptr);
                        undo_u.end();
                    }
                    tt::IUnknown *ptr = node->ptr;
                    node->release();
                    if (!ok) return E_FAIL;
                    STGMEDIUM_s32 out_m;
                    memset(&out_m, 0, sizeof(out_m));
                    out_m.tymed = snap.tymed;
                    out_m.hGlobal = ptr;
                    if (!tt_poke_copy(med, &out_m, sizeof(out_m))) {
                        tt::com_release_safe(ptr);
                        return E_POINTER;
                    }
                    return S_OK;
                }
                if (snap.tymed == 16u /* TYMED_GDI */) {
                    GdiBox *box = snap.gdi;
                    snap.gdi = nullptr;
                    auto copy_img = TT_BUILTIN_FN("user32", CopyImage, HANDLE, HANDLE, UINT, int, int, UINT);
                    HANDLE dup = copy_img && box && box->h ? copy_img(box->h, 0 /* IMAGE_BITMAP */, 0, 0, 0x2000u /* LR_CREATEDIBSECTION */) : nullptr;
                    if (!dup && copy_img && box && box->h) dup = copy_img(box->h, 0, 0, 0, 0);
                    if (box) box->release();
                    if (!dup) return E_OUTOFMEMORY;
                    STGMEDIUM_s32 out_m;
                    memset(&out_m, 0, sizeof(out_m));
                    out_m.tymed = 16u;
                    out_m.hGlobal = dup;
                    if (!tt_poke_copy(med, &out_m, sizeof(out_m))) {
                        GdiBox::destroy_handle(dup, 16u);
                        return E_POINTER;
                    }
                    return S_OK;
                }
                if (snap.tymed == 64u /* TYMED_ENHMF */) {
                    GdiBox *box = snap.gdi;
                    snap.gdi = nullptr;
                    auto copy_emf = TT_BUILTIN_FN("gdi32", CopyEnhMetaFileW, HANDLE, HANDLE, const WCHAR *);
                    HANDLE dup = copy_emf && box && box->h ? copy_emf(box->h, nullptr) : nullptr;
                    if (box) box->release();
                    if (!dup) return E_OUTOFMEMORY;
                    STGMEDIUM_s32 out_m;
                    memset(&out_m, 0, sizeof(out_m));
                    out_m.tymed = 64u;
                    out_m.hGlobal = dup;
                    if (!tt_poke_copy(med, &out_m, sizeof(out_m))) {
                        GdiBox::destroy_handle(dup, 64u);
                        return E_POINTER;
                    }
                    return S_OK;
                }
            }
        }
        std::vector<uint8_t> out;
        if (!(fcopy.tymed & 1 /* TYMED_HGLOBAL */) || !has(fcopy.cfFormat)) return (HRESULT)0x80040064 /* DV_E_FORMATETC */;
        if (!(fcopy.cfFormat == cf_ida_ ? id_list_array(out) : file_names(fcopy.cfFormat, out))) return E_OUTOFMEMORY;
        return to_medium(out, med);
    }

    HRESULT WINAPI GetDataHere(FORMATETC_s32 *fmt, STGMEDIUM_s32 *med) override
    {
        FORMATETC_s32 fcopy{};
        STGMEDIUM_s32 mcopy{};
        if (!fmt || !med || !tt_peek_copy(&fcopy, fmt, sizeof(fcopy)) || !tt_peek_copy(&mcopy, med, sizeof(mcopy)))
            return E_INVALIDARG;
        if ((mcopy.tymed != 1u /* TYMED_HGLOBAL */ && mcopy.tymed != 4u /* TYMED_ISTREAM */) || !(fcopy.tymed & mcopy.tymed))
            return (HRESULT)0x80040069 /* DV_E_TYMED */;
        std::vector<uint8_t> out;
        bool found = false, oom = false;
        {
            tt::SysvScopedLock g(lock_);
            for (const Extra &e : extra_) if (e.cf == fcopy.cfFormat && e.tymed == 1u) {
                if (!tt::try_vec_grow(out, e.data.size())) { oom = true; break; }
                out.assign(e.data.begin(), e.data.end());
                found = true;
                break;
            }
        }
        if (oom) return E_OUTOFMEMORY;
        if (!found) {
            if (!has(fcopy.cfFormat)) return (HRESULT)0x80040064 /* DV_E_FORMATETC */;
            if (!(fcopy.cfFormat == cf_ida_ ? id_list_array(out) : file_names(fcopy.cfFormat, out)))
                return E_OUTOFMEMORY;
        }
        if (mcopy.tymed == 1u /* TYMED_HGLOBAL */) {
            if (!mcopy.hGlobal) return E_INVALIDARG;
            size_t cap = tt_GlobalSize(mcopy.hGlobal);
            if (cap < out.size()) return (HRESULT)0x80030070 /* STG_E_MEDIUMFULL */;
            void *dst = tt_GlobalLock(mcopy.hGlobal);
            if (!dst) return E_INVALIDARG;
            bool ok = out.empty() || tt_poke_copy(dst, out.data(), out.size());
            tt_GlobalUnlock(mcopy.hGlobal);
            return ok ? S_OK : E_INVALIDARG;
        }
        if (!mcopy.hGlobal || !tt_probe_com_iface(mcopy.hGlobal, 5, true)) return E_INVALIDARG;
        SelfPin pin(this);
        tt::Box<std::vector<uint8_t>> gvec;
        if (!gvec) return E_OUTOFMEMORY;
        gvec->swap(out);
        return tt_istream_write_exact(mcopy.hGlobal, gvec->data(), gvec->size(), nullptr, (HRESULT)0x80030070 /* STG_E_MEDIUMFULL */);
    }
    HRESULT WINAPI QueryGetData(FORMATETC_s32 *fmt) override
    {
        FORMATETC_s32 fcopy{};
        if (!fmt || !tt_peek_copy(&fcopy, fmt, sizeof(fcopy))) return E_INVALIDARG;
        if ((fcopy.tymed & 1 /* TYMED_HGLOBAL */) && has(fcopy.cfFormat)) return S_OK;
        tt::SysvScopedLock g(lock_);
        for (const Extra &e : extra_) if (e.cf == fcopy.cfFormat && (fcopy.tymed & e.tymed)) return S_OK;
        return S_FALSE;
    }
    HRESULT WINAPI GetCanonicalFormatEtc(FORMATETC_s32 *, FORMATETC_s32 *out) override
    {
        if (out) (void)tt::com_clear(&out->ptd);
        return (HRESULT)0x00040130 /* DATA_S_SAMEFORMATETC */;
    }
    HRESULT WINAPI SetData(FORMATETC_s32 *fmt, STGMEDIUM_s32 *med, BOOL release) override
    {
        FORMATETC_s32 fcopy{};
        STGMEDIUM_s32 mcopy{};
        if (!fmt || !med || !tt_peek_copy(&fcopy, fmt, sizeof(fcopy)) || !tt_peek_copy(&mcopy, med, sizeof(mcopy))) return E_INVALIDARG;
        SelfPin pin(this);
        /* Win11 26100 (shellns_590.c:148): CIDLDataObj::SetData requires fRelease == TRUE. */
        if (!release) return E_NOTIMPL;
        DWORD tm = mcopy.tymed;
        if (!(fcopy.tymed & tm)) return (HRESULT)0x80040069 /* DV_E_TYMED */;
        auto relmed = TT_BUILTIN_FN("ole32", ReleaseStgMedium, void, STGMEDIUM_s32 *);
        Extra entry;
        entry.cf = fcopy.cfFormat;
        entry.tymed = tm;
        if (tm == 1u /* TYMED_HGLOBAL */) {
            const uint8_t *src = mcopy.hGlobal ? (const uint8_t *)tt_GlobalLock(mcopy.hGlobal) : nullptr;
            if (!src) return E_INVALIDARG;
            SIZE_T gsz = tt_GlobalSize(mcopy.hGlobal);
            if (gsz > 0) {
                if (!tt::try_vec_grow(entry.data, gsz)) { tt_GlobalUnlock(mcopy.hGlobal); return E_OUTOFMEMORY; }
                entry.data.resize(gsz);
                if (!tt_peek_copy(entry.data.data(), src, gsz)) { tt_GlobalUnlock(mcopy.hGlobal); return E_INVALIDARG; }
            }
            tt_GlobalUnlock(mcopy.hGlobal);
        } else if (tm == 2u /* TYMED_FILE */) {
            /* Win11 26100 CIDLDataObj::SetData rejects TYMED_FILE with E_OUTOFMEMORY without taking ownership. */
            return E_OUTOFMEMORY;
        } else if (tm == 4u /* TYMED_ISTREAM */ || tm == 8u /* TYMED_ISTORAGE */) {
            auto *u = static_cast<tt::IUnknown *>(mcopy.hGlobal);
            if (!u || !tt_probe_com_iface(u, tm == 4u ? 5u : 3u, true)) return E_INVALIDARG;
            if (!tt::com_addref_safe(u)) return E_INVALIDARG;
            entry.unk = tt::ComBoxNode<tt::IUnknown>::adopt(u);
            if (!entry.unk) return E_OUTOFMEMORY;
        } else if (tm == 16u /* TYMED_GDI */) {
            auto get_ot = TT_BUILTIN_FN("gdi32", GetObjectType, DWORD, HANDLE);
            auto copy_img = TT_BUILTIN_FN("user32", CopyImage, HANDLE, HANDLE, UINT, int, int, UINT);
            if (!mcopy.hGlobal || (get_ot && get_ot(mcopy.hGlobal) != 7u /* OBJ_BITMAP */) || !copy_img)
                return E_INVALIDARG;
            HANDLE dup = copy_img(mcopy.hGlobal, 0 /* IMAGE_BITMAP */, 0, 0, 0x2000u /* LR_CREATEDIBSECTION */);
            if (!dup) dup = copy_img(mcopy.hGlobal, 0, 0, 0, 0);
            if (!dup) return E_OUTOFMEMORY;
            entry.gdi = GdiBox::adopt(dup, tm);
            if (!entry.gdi) return E_OUTOFMEMORY;
        } else if (tm == 64u /* TYMED_ENHMF */) {
            auto copy_emf = TT_BUILTIN_FN("gdi32", CopyEnhMetaFileW, HANDLE, HANDLE, const WCHAR *);
            if (!mcopy.hGlobal || !copy_emf) return E_INVALIDARG;
            HANDLE dup = copy_emf(mcopy.hGlobal, nullptr);
            if (!dup) return E_INVALIDARG;
            entry.gdi = GdiBox::adopt(dup, tm);
            if (!entry.gdi) return E_OUTOFMEMORY;
        } else {
            return (HRESULT)0x80040069 /* DV_E_TYMED */;
        }
        Extra old_slot;
        bool has_old = false, oom = false;
        {
            tt::SysvScopedLock g(lock_);
            Extra *slot = nullptr;
            for (Extra &e : extra_) if (e.cf == fcopy.cfFormat) { slot = &e; break; }
            if (slot) {
                old_slot = std::move(*slot);
                has_old = true;
                *slot = std::move(entry);
            } else if (!tt::try_vec_grow(extra_, extra_.size() + 1)) {
                old_slot = std::move(entry);
                has_old = true;
                oom = true;
            } else {
                extra_.push_back(std::move(entry));
            }
        }
        if (has_old) release_extra_resources(old_slot);
        if (oom) return E_OUTOFMEMORY;
        if (release && relmed) relmed(med);
        return S_OK;
    }
    HRESULT WINAPI EnumFormatEtc(DWORD dwDirection, IEnumFORMATETC_s32 **ppenum) override
    {
        if (!tt::com_clear(ppenum)) return E_POINTER;
        if (dwDirection != 1 && dwDirection != 2 /* DATADIR_GET, DATADIR_SET */) return E_INVALIDARG;
        std::vector<FORMATETC_s32> all;
        std::vector<WORD> own{ cf_ida_ };
        if (!paths().empty()) own.insert(own.end(), { CF_HDROP_, cf_name_, cf_namew_ });
        for (WORD cf : own) {
            if (!tt::try_vec_grow(all, all.size() + 1)) return E_OUTOFMEMORY;
            all.emplace_back();
            FORMATETC_s32 &dst = all.back();
            memset(&dst, 0, sizeof(dst));
            dst.cfFormat = cf;
            dst.dwAspect = 1 /* DVASPECT_CONTENT */;
            dst.lindex = -1;
            dst.tymed = 1 /* TYMED_HGLOBAL */;
        }
        {
            tt::SysvScopedLock g(lock_);
            for (const Extra &e : extra_)
                if (std::find(own.begin(), own.end(), e.cf) == own.end()) {
                    if (!tt::try_vec_grow(all, all.size() + 1)) return E_OUTOFMEMORY;
                    all.emplace_back();
                    FORMATETC_s32 &dst = all.back();
                    memset(&dst, 0, sizeof(dst));
                    dst.cfFormat = e.cf;
                    dst.dwAspect = 1 /* DVASPECT_CONTENT */;
                    dst.lindex = -1;
                    dst.tymed = e.tymed;
                }
        }
        return tt::com_publish_owned(ppenum, new (std::nothrow) StdEnumFormatEtc(std::move(all)));
    }
    HRESULT WINAPI DAdvise(FORMATETC_s32 *, DWORD, void *, DWORD *) override { return (HRESULT)0x80040003 /* OLE_E_ADVISENOTSUPPORTED */; }
    HRESULT WINAPI DUnadvise(DWORD) override { return (HRESULT)0x80040003; }
    HRESULT WINAPI EnumDAdvise(void **pp) override { if (pp) (void)tt::com_clear(pp); return (HRESULT)0x80040003; }

private:
    static constexpr WORD CF_HDROP_ = 15;
    /* the items' file system paths; none when one of them has none */
    std::vector<wstr> paths() const
    {
        std::vector<wstr> all;
        tt_shell::Loc at = tt_shell::walk(tt_shell::Loc(), folder_pidl_.data());
        for (const auto &it : item_pidls_) {
            tt_shell::Loc l = tt_shell::walk(at, it.data());
            if (l.kind != tt_shell::Ns::Fs) return {};
            if (!tt::try_vec_grow(all, all.size() + 1)) return {};
            all.push_back(std::move(l.path));
        }
        return all;
    }
    bool has(WORD cf) const
    {
        return cf && (cf == cf_ida_ || ((cf == CF_HDROP_ || cf == cf_name_ || cf == cf_namew_) && !paths().empty()));
    }
    /* CF_HDROP with all paths, FileName and FileNameW with the first */
    bool file_names(WORD cf, std::vector<uint8_t> &out) const
    {
        const std::vector<wstr> ps = paths();
        size_t total_chars = 0;
        for (const wstr &p : ps) {
            if (!total_chars || cf == CF_HDROP_) {
                if (!tt::checked_add(total_chars, p.size() + 1, &total_chars)) return false;
            }
        }
        if (cf == CF_HDROP_ && !tt::checked_add(total_chars, (size_t)1, &total_chars)) return false;
        wstr text;
        if (total_chars && !tt::try_str_reserve(text, total_chars)) return false;
        for (const wstr &p : ps) {
            if (text.empty() || cf == CF_HDROP_) text.append(p.c_str(), p.size() + 1);
        }
        if (cf == cf_name_) {
            size_t cap = 0;
            if (!tt::checked_mul(text.size(), (size_t)4, &cap) || text.size() > (size_t)INT_MAX || cap > (size_t)INT_MAX) return false;
            std::vector<char> a;
            if (cap && !tt::try_vec_grow(a, cap)) return false;
            a.resize(cap);
            auto conv = TT_BUILTIN_FN("kernel32", WideCharToMultiByte, int, UINT, DWORD, const WCHAR *, int, char *, int, const char *, BOOL *);
            int n = conv && !text.empty() ? conv(0, 0, text.data(), (int)text.size(), a.data(), (int)a.size(), nullptr, nullptr) : 0;
            out.clear();
            if (n <= 0 || !tt::try_vec_grow(out, (size_t)n)) return false;
            out.assign(a.begin(), a.begin() + n);
            return true;
        }
        struct { DWORD files; LONG x, y; BOOL nc, wide; } drop = { sizeof drop, 0, 0, FALSE, TRUE };
        static_assert(sizeof drop == 20);
        out.clear();
        if (cf == CF_HDROP_) text += u'\0';
        size_t text_bytes = 0, total_bytes = 0;
        if (!tt::checked_mul(text.size(), sizeof(WCHAR), &text_bytes) ||
            !tt::checked_add(cf == CF_HDROP_ ? sizeof drop : (size_t)0, text_bytes, &total_bytes) ||
            !tt::try_vec_grow(out, total_bytes))
            return false;
        if (cf == CF_HDROP_) out.assign((uint8_t *)&drop, (uint8_t *)(&drop + 1));
        out.insert(out.end(), (const uint8_t *)text.data(), (const uint8_t *)(text.data() + text.size()));
        return true;
    }
    /* "Shell IDList Array": a CIDA */
    bool id_list_array(std::vector<uint8_t> &out) const
    {
        size_t count_plus1 = 0, hdr_bytes = 0, total = 0;
        if (!tt::checked_add(item_pidls_.size(), (size_t)1, &count_plus1) ||
            !tt::checked_mul(count_plus1, sizeof(UINT), &hdr_bytes) ||
            !tt::checked_add(sizeof(UINT), hdr_bytes, &total))
            return false;
        size_t off_cur = total;
        std::vector<UINT> offsets;
        if (!tt::try_vec_grow(offsets, count_plus1)) return false;
        if (off_cur > UINT32_MAX) return false;
        offsets.push_back((UINT)off_cur);
        if (!tt::checked_add(off_cur, folder_pidl_.size(), &off_cur) || off_cur > UINT32_MAX) return false;
        for (const auto &it : item_pidls_) {
            offsets.push_back((UINT)off_cur);
            if (!tt::checked_add(off_cur, it.size(), &off_cur) || off_cur > UINT32_MAX) return false;
        }
        out.clear();
        if (!tt::try_vec_grow(out, off_cur)) return false;
        out.resize(off_cur);
        uint8_t *dst = out.data();
        UINT cidl = (UINT)item_pidls_.size();
        memcpy(dst, &cidl, sizeof(UINT));
        memcpy(dst + sizeof(UINT), offsets.data(), offsets.size() * sizeof(UINT));
        memcpy(dst + offsets[0], folder_pidl_.data(), folder_pidl_.size());
        for (size_t i = 0; i < item_pidls_.size(); i++)
            memcpy(dst + offsets[i + 1], item_pidls_[i].data(), item_pidls_[i].size());
        return true;
    }
    static HRESULT to_medium(const std::vector<uint8_t> &data, STGMEDIUM_s32 *med)
    {
        HANDLE hg = tt_GlobalAlloc(0x0042 /* GHND */, data.size());
        void *dst = hg ? tt_GlobalLock(hg) : nullptr;
        if (!dst) {
            if (hg) tt_GlobalFree(hg);
            return E_OUTOFMEMORY;
        }
        if (!data.empty()) memcpy(dst, data.data(), data.size());
        tt_GlobalUnlock(hg);
        STGMEDIUM_s32 out_m;
        memset(&out_m, 0, sizeof(out_m));
        out_m.tymed = 1 /* TYMED_HGLOBAL */;
        out_m.hGlobal = hg;
        if (!tt_poke_copy(med, &out_m, sizeof(out_m))) {
            tt_GlobalFree(hg);
            return E_POINTER;
        }
        return S_OK;
    }
};

}   /* namespace */

/* ------------------------------------------------------------------ exported internal hook for shell_ext.cpp */

HRESULT tt_shell32_get_desktop_folder(void **out)
{
    if (!tt::com_clear(out)) return E_INVALIDARG;
    auto *sf = tt_shell::new_folder(tt_shell::pidl_desktop());
    if (!sf) return E_OUTOFMEMORY;
    HRESULT hr = sf->QueryInterface(IID_IShellFolder_s32, out);
    sf->Release();
    return hr;
}

static HRESULT create_shell_desktop(const GUID &iid, void **out)
{
    tt::IUnknown *sf = nullptr;
    HRESULT hr = tt_shell32_get_desktop_folder((void **)&sf);
    if (hr < 0) return hr;
    hr = sf->QueryInterface(iid, out);
    sf->Release();
    return hr;
}
TT_COM_CLASS(ShellDesktop, CLSID_ShellDesktop_s32, create_shell_desktop)

HRESULT tt_shell32_create_item_for_path(const WCHAR *path, const GUID &iid, void **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    tt_shell::Pidl abs = path && *path ? tt_shell::pidl_for_path(path) : tt_shell::pidl_desktop();
    if (abs.empty()) return E_INVALIDARG;
    auto *item = new (std::nothrow) ShellItem2Impl(std::move(abs));
    if (!item) return E_OUTOFMEMORY;
    HRESULT hr = item->QueryInterface(iid, out);
    item->Release();
    return hr;
}

/* comdlg.cpp: the chosen files */
void *tt_shell32_array_for_paths(const std::vector<wstr> &paths)
{
    std::vector<IShellItem_s32 *> items;
    for (const wstr &p : paths) {
        void *it = nullptr;
        if (tt_shell32_create_item_for_path(p.c_str(), IID_IShellItem_s32, &it) >= 0 && it) {
            if (!tt::try_vec_grow(items, items.size() + 1)) {
                static_cast<IShellItem_s32 *>(it)->Release();
                for (auto *i : items) i->Release();
                return nullptr;
            }
            items.push_back((IShellItem_s32 *)it);
        }
    }
    auto *a = static_cast<IShellItemArray_s32 *>(new (std::nothrow) ShellItemArrayImpl(std::move(items)));
    for (auto *i : items) i->Release();
    return a;
}

/* comdlg.cpp, shelllink.cpp, shell_ext.cpp */
void *tt_pidl_from_path(const WCHAR *path)
{
    return path && *path ? tt_shell::pidl_dup(tt_shell::pidl_for_path(path)) : nullptr;
}
wstr tt_pidl_to_path(const void *pidl) { return pidl_to_path_w(pidl); }

/* ------------------------------------------------------------------ SHAlloc / SHFree */

static WINAPI void *tt_SHAlloc(SIZE_T cb) { return sh_alloc_mem(cb); }
static WINAPI void tt_SHFree(void *pv) { sh_free_mem(pv); }

/* ------------------------------------------------------------------ PIDL helpers */

static WINAPI void *tt_ILGetNext(const void *pidl)
{
    uint16_t cb = 0;
    if (!pidl || !tt_peek_u16(pidl, &cb) || cb == 0) return nullptr;
    return (void *)((const uint8_t *)pidl + cb);
}

[[gnu::noinline]] static BOOL il_remove_last_impl(void *pidl)
{
    tt_shell::Pidl snap = tt_shell::pidl_copy(pidl);
    if (snap.size() <= 2) return FALSE;
    size_t last_off = 0, off = 0;
    bool has_item = false;
    while (off + 2 <= snap.size()) {
        uint16_t cb = 0;
        memcpy(&cb, snap.data() + off, 2);
        if (cb == 0) break;
        if (cb < 2 || cb > snap.size() - off) return FALSE;
        last_off = off;
        has_item = true;
        off += cb;
    }
    if (!has_item) return FALSE;
    return tt_poke_zero((uint8_t *)pidl + last_off, 2) ? TRUE : FALSE;
}

static WINAPI BOOL tt_ILRemoveLastID(void *pidl)
{
    if (!pidl) return FALSE;
    return il_remove_last_impl(pidl);
}

static WINAPI void *tt_ILCloneFirst(const void *pidl)
{
    uint16_t cb = 0;
    if (!pidl || !tt_peek_u16(pidl, &cb)) return nullptr;
    if (cb == 0) return make_desktop_pidl();
    if (cb < 2) return nullptr;
    BYTE *out = (BYTE *)sh_alloc_mem((size_t)cb + 2);
    if (!out) return nullptr;
    memcpy(out, &cb, 2);
    if (cb > 2 && !tt_peek_copy(out + 2, (const BYTE *)pidl + 2, (size_t)cb - 2)) { sh_free_mem(out); return nullptr; }
    out[cb] = 0;
    out[cb + 1] = 0;
    return out;
}

[[gnu::noinline]] static WINAPI void *il_combine_impl(const void *pidl1, const void *pidl2)
{
    if (!pidl1) {
        tt_shell::Pidl b2 = tt_shell::pidl_copy(pidl2);
        return b2.empty() ? nullptr : tt_shell::pidl_dup(b2);
    }
    if (!pidl2) {
        tt_shell::Pidl b1 = tt_shell::pidl_copy(pidl1);
        return b1.empty() ? nullptr : tt_shell::pidl_dup(b1);
    }
    tt_shell::Pidl b1 = tt_shell::pidl_copy(pidl1), b2 = tt_shell::pidl_copy(pidl2);
    if (b1.size() < 2 || b2.size() < 2) return nullptr;
    size_t total = 0;
    if (!tt::checked_add(b1.size() - 2, b2.size(), &total)) return nullptr;
    BYTE *out = (BYTE *)sh_alloc_mem(total);
    if (!out) return nullptr;
    if (b1.size() > 2) memcpy(out, b1.data(), b1.size() - 2);
    memcpy(out + (b1.size() - 2), b2.data(), b2.size());
    return out;
}

static WINAPI void *tt_ILCombine(const void *pidl1, const void *pidl2)
{
    if (!pidl1 && !pidl2) return nullptr;
    return il_combine_impl(pidl1, pidl2);
}

static WINAPI void *tt_ILAppendID(void *pidl, const void *pmkid, BOOL fAppend)
{
    if (!pmkid) return pidl ? pidl : make_desktop_pidl();
    uint16_t item_cb = 0;
    if (!tt_peek_u16(pmkid, &item_cb)) return nullptr;
    if (item_cb == 0) return pidl ? pidl : make_desktop_pidl();
    if (item_cb < 2) return nullptr;

    std::vector<uint8_t> item_buf;
    if (!tt::try_vec_grow(item_buf, item_cb)) return nullptr;
    item_buf.resize(item_cb);
    memcpy(item_buf.data(), &item_cb, 2);
    if (item_cb > 2 && !tt_peek_copy(item_buf.data() + 2, (const BYTE *)pmkid + 2, (size_t)item_cb - 2)) return nullptr;

    tt_shell::Pidl old_snap;
    size_t old_data = 0;
    if (pidl) {
        old_snap = tt_shell::pidl_copy(pidl);
        if (old_snap.size() < 2) return nullptr;
        old_data = old_snap.size() - 2;
    }
    size_t total = 0;
    if (!tt::checked_add(old_data, (size_t)item_cb, &total) || !tt::checked_add(total, (size_t)2, &total))
        return nullptr;
    BYTE *out = (BYTE *)sh_alloc_mem(total);
    if (!out) return nullptr;
    if (fAppend) {
        if (old_data) memcpy(out, old_snap.data(), old_data);
        memcpy(out + old_data, item_buf.data(), item_cb);
    } else {
        memcpy(out, item_buf.data(), item_cb);
        if (old_data) memcpy(out + item_cb, old_snap.data(), old_data);
    }
    out[old_data + item_cb] = 0;
    out[old_data + item_cb + 1] = 0;
    sh_free_mem(pidl);
    return out;
}

static WINAPI BOOL tt_ILIsParent(const void *pidl1, const void *pidl2, BOOL fImmediate)
{
    if (!pidl1 || !pidl2) return FALSE;
    tt_shell::Pidl b1 = tt_shell::pidl_copy(pidl1), b2 = tt_shell::pidl_copy(pidl2);
    size_t sz1 = b1.size(), sz2 = b2.size();
    if (sz1 < 2 || sz2 < 2) return FALSE;
    const uint8_t *p1 = b1.data(), *p2 = b2.data();
    size_t o1 = 0, o2 = 0;
    while (o1 + 2 <= sz1 && o2 + 2 <= sz2) {
        uint16_t cb1 = 0, cb2 = 0;
        memcpy(&cb1, p1 + o1, 2);
        memcpy(&cb2, p2 + o2, 2);
        if (cb1 == 0 || cb2 == 0) break;
        if (cb1 < 2 || cb2 < 2 || cb1 > sz1 - o1 || cb2 > sz2 - o2) return FALSE;
        if (!tt_shell::item_equal(p1 + o1, p2 + o2)) return FALSE;
        o1 += cb1;
        o2 += cb2;
    }
    if (o1 + 2 > sz1 || o2 + 2 > sz2) return FALSE;
    uint16_t rem1 = 0, rem2 = 0;
    memcpy(&rem1, p1 + o1, 2);
    memcpy(&rem2, p2 + o2, 2);
    if (rem1 != 0) return FALSE;
    if (!fImmediate) return TRUE;
    if (rem2 < 2) return FALSE; /* immediate parent requires strictly 1 child item */
    /* immediate: exactly one SHITEMID remaining in pidl2 */
    if (rem2 > sz2 - o2 || o2 + rem2 + 2 > sz2) return FALSE;
    uint16_t next2 = 0;
    memcpy(&next2, p2 + o2 + rem2, 2);
    return next2 == 0 ? TRUE : FALSE;
}

static WINAPI void *tt_ILFindChild(const void *pidlParent, const void *pidlChild)
{
    if (!pidlParent || !pidlChild) return nullptr;
    tt_shell::Pidl b1 = tt_shell::pidl_copy(pidlParent), b2 = tt_shell::pidl_copy(pidlChild);
    if (b1.size() < 2 || b2.size() < 2) return nullptr;
    if (b1.size() == 2 && b1[0] == 0 && b1[1] == 0) return (void *)pidlChild;

    const uint8_t *p1 = b1.data(), *p2 = b2.data();
    size_t sz1 = b1.size(), sz2 = b2.size(), o1 = 0, o2 = 0;
    while (o1 + 2 <= sz1 && o2 + 2 <= sz2) {
        uint16_t cb1 = 0, cb2 = 0;
        memcpy(&cb1, p1 + o1, 2);
        memcpy(&cb2, p2 + o2, 2);
        if (cb1 == 0 || cb2 == 0) break;
        if (cb1 < 2 || cb2 < 2 || cb1 > sz1 - o1 || cb2 > sz2 - o2) return nullptr;
        if (!tt_shell::item_equal(p1 + o1, p2 + o2)) return nullptr;
        o1 += cb1;
        o2 += cb2;
    }
    if (o1 + 2 > sz1 || o2 + 2 > sz2) return nullptr;
    uint16_t rem1 = 0;
    memcpy(&rem1, p1 + o1, 2);
    if (rem1 != 0) return nullptr;
    return (void *)((const uint8_t *)pidlChild + o2);
}

static WINAPI HRESULT tt_ILSaveToStream(IStream_s32 *pstm, const void *pidl)
{
    if (!tt_probe_com_iface(pstm, 5, true)) return E_INVALIDARG;
    size_t sz = pidl ? safe_pidl_size(pidl) : 0;
    if (pidl && !sz) return E_INVALIDARG;
    if (sz > 0xFFFF) return E_FAIL;
    USHORT wlen = (USHORT)sz;
    { tt::AppCall app; pstm->AddRef(); }
    HRESULT hr;
    {
        tt::UnwindUndo undo_stm(pstm, rel_com_safe);
        hr = tt_istream_write_exact(pstm, &wlen, sizeof(wlen), nullptr, (HRESULT)0x8003001D /* STG_E_WRITEFAULT */);
        if (hr >= 0 && wlen > 0)
            hr = tt_istream_write_exact(pstm, pidl, wlen, nullptr, (HRESULT)0x8003001D /* STG_E_WRITEFAULT */, true);
        undo_stm.end();
    }
    tt::com_release_safe(pstm);
    return hr >= 0 ? S_OK : hr;
}

static WINAPI HRESULT tt_ILLoadFromStreamEx(IStream_s32 *pstm, void **ppidl)
{
    if (!tt::com_clear(ppidl)) return E_POINTER;
    if (!tt_probe_com_iface(pstm, 4, true)) return E_INVALIDARG;
    { tt::AppCall app; pstm->AddRef(); }
    tt::UnwindUndo undo_stm(pstm, rel_com_safe);
    USHORT wlen = 0;
    HRESULT hr = tt_istream_read_exact(pstm, &wlen, sizeof(wlen));
    auto done = [&](HRESULT res) -> HRESULT {
        undo_stm.end();
        tt::com_release_safe(pstm);
        return res;
    };
    if (hr < 0) return done(hr);
    if (wlen == 0) return done(S_OK);
    if (wlen < 2) return done(E_FAIL);
    void *buf = sh_alloc_mem(wlen);
    if (!buf) return done(E_OUTOFMEMORY);
    {
        tt::UnwindUndo undo_buf(buf, sh_free_mem);
        hr = tt_istream_read_exact(pstm, buf, wlen);
        undo_stm.end();
        tt::com_release_safe(pstm);
        undo_buf.end();
    }
    if (hr < 0 || safe_pidl_size_bounded(buf, wlen) != wlen) {
        sh_free_mem(buf);
        return hr < 0 ? hr : E_FAIL;
    }
    if (!tt::com_poke_ptr_ms(ppidl, buf)) {
        sh_free_mem(buf);
        return E_POINTER;
    }
    return S_OK;
}

static WINAPI HRESULT tt_ILLoadFromStream(IStream_s32 *pstm, void **ppidl)
{
    return tt_ILLoadFromStreamEx(pstm, ppidl);
}

/* On Windows NT, undecorated ILCreateFromPath / SHILCreateFromPath / SHSimpleIDListFromPath are Unicode (*AW). */
static WINAPI void *tt_ILCreateFromPath(const WCHAR *pszPath)
{
    auto fn = TT_BUILTIN_FN("shell32", ILCreateFromPathW, void *, const WCHAR *);
    return fn ? fn(pszPath) : nullptr;
}

static WINAPI HRESULT tt_SHParseDisplayName(const WCHAR *name, void *pbc, void **ppidl, ULONG in, ULONG *out);
static WINAPI HRESULT tt_SHILCreateFromPath(const WCHAR *pszPath, void **ppidl, DWORD *rgfInOut)
{
    if (!ppidl || !tt_shell::can_write(ppidl, sizeof(*ppidl))) return E_INVALIDARG;
    void *zero = nullptr;
    if (!tt_poke_copy(ppidl, &zero, sizeof zero)) return E_INVALIDARG;
    if (!pszPath) return E_INVALIDARG;
    wstr path;
    if (!safe_read_wstr(pszPath, path) || path.empty()) return E_INVALIDARG;
    if (path.size() >= 2 && path[0] == u':' && path[1] == u':') {   /* "::{CLSID}": a shell folder, parsed like SHParseDisplayName */
        DWORD in_rgf = 0;
        bool attrs = rgfInOut && tt_shell::can_write(rgfInOut, sizeof(*rgfInOut)) &&
                     tt_peek_copy(&in_rgf, rgfInOut, sizeof in_rgf) && in_rgf;
        return tt_SHParseDisplayName(path.c_str(), nullptr, ppidl, attrs ? in_rgf : 0, attrs ? rgfInOut : nullptr);
    }
    wstr full = full_path_w(path.c_str());
    if (get_file_attrs_w(full) == 0xFFFFFFFFu) return (HRESULT)0x80070002;
    tt_shell::Pidl ids = tt_shell::pidl_for_path(full);
    void *p = tt_shell::pidl_dup(ids);
    if (!p) return ids.empty() ? E_INVALIDARG : E_OUTOFMEMORY;
    DWORD rgf = 0;
    if (rgfInOut && tt_shell::can_write(rgfInOut, sizeof(*rgfInOut)) &&
        tt_peek_copy(&rgf, rgfInOut, sizeof rgf) && rgf) {
        rgf &= tt_shell::attributes(tt_shell::walk(tt_shell::Loc(), ids.data()), rgf);
        (void)tt_poke_copy(rgfInOut, &rgf, sizeof rgf);
    }
    if (!tt_poke_copy(ppidl, &p, sizeof p)) { sh_free_mem(p); return E_INVALIDARG; }
    return S_OK;
}

static WINAPI void *tt_SHSimpleIDListFromPath(const WCHAR *pszPath)
{
    if (!pszPath) return nullptr;
    wstr path;
    if (!safe_read_wstr(pszPath, path) || path.empty()) return nullptr;
    return tt_shell::pidl_dup(tt_shell::pidl_for_path(full_path_w(path.c_str())));
}

static WINAPI HRESULT tt_SHGetFolderLocation(HWND hwndOwner, int nFolder, HANDLE hToken, DWORD dwReserved, void **ppidl)
{
    (void)dwReserved;
    if (!probe_out_ptr(ppidl)) return E_INVALIDARG;
    int id = nFolder & 0x00FF;
    tt_shell::Pidl ids;
    if (tt_shell::pidl_for_csidl(id, ids)) {
        void *p = tt_shell::pidl_dup(ids);
        if (!p) return E_OUTOFMEMORY;
        if (!tt_probe_poke_copy(ppidl, &p, sizeof(p))) { sh_free_mem(p); return E_INVALIDARG; }
        tt_set_last_error(0);
        return S_OK;
    }
    auto sgfp = TT_BUILTIN_FN("shell32", SHGetFolderPathW, HRESULT, HWND, int, HANDLE, DWORD, WCHAR *);
    if (!sgfp) return E_FAIL;
    WCHAR buf[1024] = { 0 };
    HRESULT hr = sgfp(hwndOwner, nFolder, hToken, 0, buf);
    if (hr < 0 || !buf[0]) return hr < 0 ? hr : E_INVALIDARG;
    void *p = tt_shell::pidl_dup(tt_shell::pidl_for_path(buf, 1));
    if (!p) return E_OUTOFMEMORY;
    if (!tt_probe_poke_copy(ppidl, &p, sizeof(p))) { sh_free_mem(p); return E_INVALIDARG; }
    tt_set_last_error(0);
    return S_OK;
}

static WINAPI void *tt_SHCloneSpecialIDList(HWND hwndOwner, int csidl, BOOL fCreate)
{
    void *pidl = nullptr;
    if (fCreate) csidl |= 0x8000 /* CSIDL_FLAG_CREATE */;
    if (tt_SHGetFolderLocation(hwndOwner, csidl, nullptr, 0, &pidl) < 0) return nullptr;
    return pidl;
}

static WINAPI HRESULT tt_SHGetFolderPathEx(const GUID *rfid, DWORD dwFlags, HANDLE hToken, WCHAR *pszPath, DWORD cchPath)
{
    GUID gf{};
    size_t out_bytes = 0;
    if (!rfid || !tt_probe_read_guid(rfid, &gf) || !pszPath || !cchPath ||
        !tt::checked_mul((size_t)cchPath, sizeof(WCHAR), &out_bytes) ||
        !tt_shell::can_write(pszPath, out_bytes))
        return E_INVALIDARG;
    auto fn = TT_BUILTIN_FN("shell32", SHGetKnownFolderPath, HRESULT, const GUID *, DWORD, HANDLE, WCHAR **);
    if (!fn) return E_FAIL;
    WCHAR *buf = nullptr;
    HRESULT hr = fn(&gf, dwFlags, hToken, &buf);
    if (hr < 0 || !buf) return hr < 0 ? hr : E_FAIL;
    size_t len = tt_wcslen(buf);
    if (len + 1 > cchPath) {
        sh_free_mem(buf);
        return (HRESULT)0x8007007A /* HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER) */;
    }
    bool ok = tt_poke_copy(pszPath, buf, (len + 1) * sizeof(WCHAR));
    sh_free_mem(buf);
    return ok ? S_OK : E_INVALIDARG;
}

[[gnu::noinline]] static WINAPI TT_NOSP HRESULT sh_get_known_folder_idlist_body(const GUID *rfid, DWORD dwFlags, HANDLE hToken, void **ppidl)
{
    GUID gf{};
    if (!tt_probe_read_guid(rfid, &gf)) return E_INVALIDARG;
    if (dwFlags & 0x80000000u /* KF_FLAG_ALIAS_ONLY */) return E_INVALIDARG;   /* Win11: rejected for every folder */
    /* KF_FLAG_NOT_PARENT_RELATIVE only constrains a returned path; an ID list ignores it */
    dwFlags &= ~0x200u;
    if (gf == FOLDERID_Desktop_s32 && !(dwFlags & 0x00001000 /* KF_FLAG_NO_ALIAS */)) {
        void *p = make_desktop_pidl();
        if (!p) return E_OUTOFMEMORY;
        if (!tt::com_poke_ptr_ms(ppidl, p)) { sh_free_mem(p); return E_INVALIDARG; }
        return S_OK;
    }
    tt_shell::Pidl ids;
    if (tt_shell::pidl_for_known(gf, ids)) {
        void *p = tt_shell::pidl_dup(ids);
        if (!p) return E_OUTOFMEMORY;
        if (!tt::com_poke_ptr_ms(ppidl, p)) { sh_free_mem(p); return E_INVALIDARG; }
        return S_OK;
    }
    auto fn = TT_BUILTIN_FN("shell32", SHGetKnownFolderPath, HRESULT, const GUID *, DWORD, HANDLE, WCHAR **);
    if (!fn) return E_FAIL;
    WCHAR *path = nullptr;
    /* Check folder GUID before hToken: unknown GUID returns ERROR_FILE_NOT_FOUND even with bad token */
    HRESULT hr = fn(&gf, dwFlags, nullptr, &path);
    if (hr == (HRESULT)0x80070002u) return hr;
    if (hToken) {
        if (path) { sh_free_mem(path); path = nullptr; }
        hr = fn(&gf, dwFlags, hToken, &path);
    }
    if (hr < 0 || !path) { if (path) sh_free_mem(path); return hr < 0 ? hr : E_FAIL; }
    void *p = tt_shell::pidl_dup(tt_shell::pidl_for_path(path, 1));
    sh_free_mem(path);
    if (!p) return E_OUTOFMEMORY;
    if (!tt::com_poke_ptr_ms(ppidl, p)) { sh_free_mem(p); return E_INVALIDARG; }
    return S_OK;
}

static WINAPI HRESULT tt_SHGetKnownFolderIDList(const GUID *rfid, DWORD dwFlags, HANDLE hToken, void **ppidl)
{
    if (!ppidl || !tt::com_clear(ppidl) || !rfid) return E_INVALIDARG;
    return sh_get_known_folder_idlist_body(rfid, dwFlags, hToken, ppidl);
}

static WINAPI HRESULT tt_SHGetSpecialFolderLocation(HWND hwnd, int csidl, void **ppidl)
{
    HRESULT hr = tt_SHGetFolderLocation(hwnd, csidl, nullptr, 0, ppidl);
    return hr;
}

static WINAPI BOOL tt_ILIsEqual(const void *a, const void *b)
{
    if (!a || !b) { tt_set_last_error(0); return a == b ? TRUE : FALSE; }
    if (a == b) return TRUE;
    tt_shell::Pidl sa = tt_shell::pidl_copy(a), sb = tt_shell::pidl_copy(b);
    if (sa.size() < 2 || sb.size() < 2) return FALSE;
    const uint8_t *x = sa.data(), *y = sb.data();
    size_t sza = sa.size(), szb = sb.size(), ox = 0, oy = 0;
    while (ox + 2 <= sza && oy + 2 <= szb) {
        uint16_t cx = 0, cy = 0;
        memcpy(&cx, x + ox, 2);
        memcpy(&cy, y + oy, 2);
        if (!cx || !cy) return cx == cy ? TRUE : FALSE;
        if (cx < 2 || cy < 2 || cx > sza - ox || cy > szb - oy) return FALSE;
        if (!tt_shell::item_equal(x + ox, y + oy)) return FALSE;
        ox += cx;
        oy += cy;
    }
    return FALSE;
}

static WINAPI HRESULT tt_SHParseDisplayName(const WCHAR *name, void *pbc, void **ppidl, ULONG in, ULONG *out)
{
    if (!ppidl || !tt_shell::can_write(ppidl, sizeof(*ppidl))) return E_INVALIDARG;
    if (out && !tt_shell::can_write(out, sizeof(*out))) return E_POINTER;
    if (!tt::com_clear(ppidl)) return E_INVALIDARG;
    if (out && !tt::com_poke_u32_ms(out, 0u)) return E_POINTER;
    wstr n;
    if (!safe_read_wstr(name, n)) return E_INVALIDARG;
    tt_shell::Pidl ids;
    HRESULT hr = tt_shell::parse_absolute(n, pbc, ids);
    if (hr < 0) return hr;
    ULONG attrs = (out && in) ? (in & tt_shell::attributes(tt_shell::walk(tt_shell::Loc(), ids.data()), in)) : 0u;
    void *p = tt_shell::pidl_dup(ids);
    if (!p) return E_OUTOFMEMORY;
    if (out && in && !tt::com_poke_u32_ms(out, attrs)) { sh_free_mem(p); return E_POINTER; }
    if (!tt::com_poke_ptr_ms(ppidl, p)) {
        if (out && in) (void)tt::com_poke_u32_ms(out, 0u);
        sh_free_mem(p);
        return E_INVALIDARG;
    }
    return S_OK;
}

/* ------------------------------------------------------------------ SHBindTo* / SHGetNameFromIDList / SHGetRealIDL */

static WINAPI HRESULT tt_SHBindToObject(IShellFolder_s32 *psf, const void *pidl, void *pbc, const GUID *riid, void **ppv)
{
    if (!tt::com_clear(ppv)) return E_INVALIDARG;
    GUID giid{};
    if (!riid || !tt_probe_read_guid(riid, &giid)) return E_INVALIDARG;
    IShellFolder_s32 *desktop = nullptr;
    bool direct_qi = !pidl || is_desktop_pidl(pidl);
    if (!psf) {
        HRESULT hr = tt_shell32_get_desktop_folder((void **)&desktop);
        if (hr < 0) return hr;
        psf = desktop;
    } else if (!tt_probe_com_iface(psf, direct_qi ? 3 : 6, true)) {
        return E_INVALIDARG;
    }
    void *obj = nullptr;
    HRESULT hr;
    {
        tt::UnwindUndo undo_desk(desktop, [](void *x) { if (x) static_cast<IShellFolder_s32 *>(x)->Release(); });
        if (direct_qi) {
            tt::AppCall app;
            hr = psf->QueryInterface(giid, &obj);
        } else {
            tt::AppCall app;
            hr = psf->BindToObject(pidl, pbc, giid, &obj);
        }
        undo_desk.end();
    }
    if (desktop) desktop->Release();
    if (hr < 0) return hr;
    return tt::com_publish_guest_owned(ppv, static_cast<tt::IUnknown *>(obj));
}

static WINAPI HRESULT tt_SHBindToFolderIDListParent(IShellFolder_s32 *psf, const void *pidl, const GUID *riid, void **ppv, const void **ppidlLast)
{
    if (!ppv || !tt_shell::can_write(ppv, sizeof(*ppv))) return E_INVALIDARG;
    if (ppidlLast && !tt_shell::can_write(ppidlLast, sizeof(*ppidlLast))) return E_POINTER;
    GUID giid{};
    if (!riid || !tt_probe_peek_copy(&giid, riid, sizeof(giid))) return E_INVALIDARG;
    /* Win11 (shell32:shlfolder) zeroes *ppv and *ppidlLast even when pidl is NULL. */
    void *nullp = nullptr;
    if (!tt_probe_poke_copy(ppv, &nullp, sizeof(nullp))) return E_INVALIDARG;
    if (ppidlLast && !tt_probe_poke_copy(ppidlLast, &nullp, sizeof(nullp))) return E_POINTER;
    if (!pidl) return E_INVALIDARG;
    tt_shell::Pidl snap = tt_shell::pidl_copy(pidl);
    if (snap.size() < 2) return E_INVALIDARG;

    size_t last_off = 0, off = 0, count = 0;
    while (off + 2 <= snap.size()) {
        uint16_t cb = 0;
        memcpy(&cb, snap.data() + off, 2);
        if (cb == 0) break;
        if (cb < 2 || cb > snap.size() - off) return E_INVALIDARG;
        last_off = off;
        off += cb;
        count++;
    }
    bool simple = (count <= 1);
    uint8_t *parent = nullptr;
    if (!simple) {
        parent = (uint8_t *)sh_alloc_mem(last_off + 2);
        if (!parent) return E_OUTOFMEMORY;
        if (last_off) memcpy(parent, snap.data(), last_off);
        parent[last_off] = 0;
        parent[last_off + 1] = 0;
    }
    snap.clear();
    snap.shrink_to_fit();
    IShellFolder_s32 *desktop = nullptr;
    if (!psf) {
        HRESULT hr = tt_shell32_get_desktop_folder((void **)&desktop);
        if (hr < 0) { sh_free_mem(parent); return hr; }
        psf = desktop;
    } else if (!tt_probe_com_iface(psf, simple ? 3 : 6, true)) {
        sh_free_mem(parent);
        return E_INVALIDARG;
    }

    void *bound = nullptr;
    HRESULT hr;
    {
        tt::UnwindUndo undo_desk(desktop, [](void *x) { if (x) static_cast<IShellFolder_s32 *>(x)->Release(); });
        if (simple) {
            tt::AppCall app;
            hr = psf->QueryInterface(giid, &bound);
        } else {
            tt::UnwindUndo undo_par(parent, sh_free_mem);
            { tt::AppCall app; hr = psf->BindToObject(parent, nullptr, giid, &bound); }
            undo_par.end();
        }
        tt::UnwindUndo undo_bound(hr >= 0 ? bound : nullptr, rel_com_safe);
        undo_desk.end();
        sh_free_mem(parent);
        if (desktop) desktop->Release();
        if (hr >= 0) {
            const void *last = (const uint8_t *)pidl + last_off;
            bool ok = tt_shell::can_write(ppv, sizeof(*ppv)) &&
                      (!ppidlLast || tt_shell::can_write(ppidlLast, sizeof(*ppidlLast)));
            if (ok) {
                ok = tt_probe_poke_copy(ppv, &bound, sizeof(bound));
                if (ok && ppidlLast && !tt_probe_poke_copy(ppidlLast, &last, sizeof(last))) {
                    void *z = nullptr;
                    (void)tt_probe_poke_copy(ppv, &z, sizeof(z));
                    ok = false;
                }
            }
            if (!ok) {
                undo_bound.end();
                tt::com_release_safe(static_cast<tt::IUnknown *>(bound));
                return E_POINTER;
            }
        }
        undo_bound.end();
    }
    return hr;
}

static WINAPI HRESULT tt_SHBindToParent(const void *pidl, const GUID *riid, void **ppv, const void **ppidlLast)
{
    return tt_SHBindToFolderIDListParent(nullptr, pidl, riid, ppv, ppidlLast);
}

static WINAPI HRESULT tt_SHGetNameFromIDList(const void *pidl, DWORD sigdnName, WCHAR **ppszName)
{
    if (!probe_out_ptr((void **)ppszName)) return E_POINTER;
    if (!pidl || !safe_pidl_size(pidl)) return E_INVALIDARG;

    wstr t;
    HRESULT known = tt_shell::display_name(pidl, sigdnName, t);
    if (known >= 0) {
        WCHAR *s = co_dup_wstr(t);
        if (!s) return E_OUTOFMEMORY;
        if (!tt_probe_poke_copy(ppszName, &s, sizeof(s))) { sh_free_mem(s); return E_POINTER; }
        return S_OK;
    }
    if (tt_shell::walk(tt_shell::Loc(), pidl).kind != tt_shell::Ns::Invalid) return known;

    /* a namespace extension's item: ask its folder */
    IShellFolder_s32 *parent = nullptr;
    const void *child = nullptr;
    HRESULT hr = tt_SHBindToParent(pidl, &IID_IShellFolder_s32, (void **)&parent, &child);
    if (hr < 0 || !parent) return hr < 0 ? hr : E_FAIL;
    if (!tt_probe_com_iface(parent, 12, true)) {
        tt::com_release_safe(parent);
        return E_FAIL;
    }
    STRRET_s32 sr = {};
    {
        tt::UnwindUndo undo_p(parent, rel_com_safe);
        { tt::AppCall app; hr = parent->GetDisplayNameOf(child, sigdnName & 0xFFFFu, &sr); }
        undo_p.end();
    }
    tt::com_release_safe(parent);
    if (hr < 0) return hr;
    WCHAR *name = nullptr;
    auto s2s = TT_BUILTIN_FN("shlwapi", StrRetToStrW, HRESULT, STRRET_s32 *, const void *, WCHAR **);
    if (s2s) hr = s2s(&sr, child, &name);
    else if (sr.uType == 0 && sr.pOleStr) { name = sr.pOleStr; hr = S_OK; }
    else hr = E_FAIL;
    if (hr < 0 || !name) return hr < 0 ? hr : E_FAIL;
    if (!tt_shell::can_write(ppszName, sizeof(*ppszName)) || !tt_poke_copy(ppszName, &name, sizeof(name))) {
        sh_free_mem(name);
        return E_POINTER;
    }
    return S_OK;
}

[[gnu::noinline]] static WINAPI HRESULT sh_get_real_idl_body(IShellFolder_s32 *psf, const void *pidlSimple, void **ppidlReal)
{
    if (!tt_probe_com_iface(psf, 12, true)) return E_INVALIDARG;
    STRRET_s32 sr = {};
    HRESULT hr;
    { tt::AppCall app; hr = psf->GetDisplayNameOf(pidlSimple, 0x8001 /* SHGDN_INFOLDER | SHGDN_FORPARSING */, &sr); }
    if (hr < 0) return hr;
    WCHAR *name = nullptr;
    auto s2s = TT_BUILTIN_FN("shlwapi", StrRetToStrW, HRESULT, STRRET_s32 *, const void *, WCHAR **);
    if (s2s) hr = s2s(&sr, pidlSimple, &name);
    else if (sr.uType == 0 && sr.pOleStr) { name = sr.pOleStr; hr = S_OK; }
    else hr = E_FAIL;
    if (hr < 0 || !name) return hr < 0 ? hr : E_FAIL;
    void *real = nullptr;
    {
        tt::UnwindUndo undo_name(name, sh_free_mem);
        { tt::AppCall app; hr = psf->ParseDisplayName(nullptr, nullptr, name, nullptr, &real, nullptr); }
        undo_name.end();
    }
    sh_free_mem(name);
    if (hr < 0) return hr;
    if (!tt::com_poke_ptr_ms(ppidlReal, real)) {
        sh_free_mem(real);
        return E_POINTER;
    }
    return hr;
}

static WINAPI HRESULT tt_SHGetRealIDL(IShellFolder_s32 *psf, const void *pidlSimple, void **ppidlReal)
{
    if (!ppidlReal || !tt::com_clear(ppidlReal)) return E_POINTER;
    if (!pidlSimple || !psf) return E_INVALIDARG;
    return sh_get_real_idl_body(psf, pidlSimple, ppidlReal);
}

static WINAPI HRESULT tt_SHGetDataFromIDListW(IShellFolder_s32 *psf, const void *pidl, int nFormat, void *pv, int cb)
{
    if (!pidl || !pv || cb <= 0 || !tt_probe_com_iface(psf, 12, true) || !tt_shell::can_write(pv, (size_t)cb)) return E_INVALIDARG;
    if (!safe_pidl_size(pidl)) return E_INVALIDARG;

    /* Resolve full parsing path through psf first (pidl is relative to psf), fallback to an absolute list */
    wstr full;
    STRRET_s32 sr = {};
    HRESULT gdn_hr = E_FAIL;
    { tt::AppCall app; gdn_hr = psf->GetDisplayNameOf(pidl, 0x8000 /* SHGDN_FORPARSING */, &sr); }
    if (gdn_hr == S_OK) {
        WCHAR *str = nullptr;
        auto s2s = TT_BUILTIN_FN("shlwapi", StrRetToStrW, HRESULT, STRRET_s32 *, const void *, WCHAR **);
        if (s2s) {
            if (s2s(&sr, pidl, &str) == S_OK && str) {
                full = str;
                sh_free_mem(str);
            }
        } else if (sr.uType == 0 && sr.pOleStr) {
            size_t len = 0, bytes = 0;
            if (tt_peek_len(sr.pOleStr, &len)) {
                if (tt::checked_mul(len, sizeof(WCHAR), &bytes) && tt::try_str_reset_resize(full, len) &&
                    len && !tt_peek_copy(&full[0], sr.pOleStr, bytes))
                    full.clear();
                sh_free_mem(sr.pOleStr);
            }
        }
    }
    if (full.empty()) full = pidl_to_path_w(pidl);

    if (nFormat == 1 /* SHGDFIL_FINDDATA */) {
        if ((size_t)cb < sizeof(WIN32_FIND_DATAW_s32)) return E_INVALIDARG;
        /* a virtual item has no find data */
        if (full.size() < 2 || full[0] == u':' || (full[1] != u':' && full[0] != u'\\')) return E_INVALIDARG;
        /* Drive roots are not valid for SHGDFIL_FINDDATA */
        if (full.size() <= 3 && full.size() >= 2 && full[1] == u':') return E_INVALIDARG;
        WIN32_FIND_DATAW_s32 fd = {};
        bool found = false;
        auto fff = TT_BUILTIN_FN("kernel32", FindFirstFileW, HANDLE, const WCHAR *, WIN32_FIND_DATAW_s32 *);
        auto fc  = TT_BUILTIN_FN("kernel32", FindClose, BOOL, HANDLE);
        if (fff && fc) {
            HANDLE h = fff(full.c_str(), &fd);
            if (h != (HANDLE)(intptr_t)-1) {
                fc(h);
                found = true;
            }
        }
        if (!found) {
            wstr base = base_of_path(full);
            size_t n = base.size() < 259 ? base.size() : 259;
            memcpy(fd.cFileName, base.c_str(), n * sizeof(WCHAR));
            fd.cFileName[n] = 0;
        }
        if (!tt_shell::can_write(pv, sizeof(fd)) || !tt_poke_copy(pv, &fd, sizeof(fd))) return E_POINTER;
        return S_OK;
    }
    if (nFormat == 3 /* SHGDFIL_DESCRIPTIONID */) {
        if ((size_t)cb < sizeof(SHDESCRIPTIONID_s32)) return E_INVALIDARG;
        SHDESCRIPTIONID_s32 did = {};
        DWORD fa = get_file_attrs_w(full);
        if (is_desktop_pidl(pidl)) {
            did.dwDescriptionId = 1 /* SHDID_ROOT_REGITEM */;
            did.clsid = CLSID_ShellDesktop_s32;
        } else if (fa != 0xFFFFFFFFu && (fa & 0x10)) {
            did.dwDescriptionId = 3 /* SHDID_FS_DIRECTORY */;
        } else {
            did.dwDescriptionId = 2 /* SHDID_FS_FILE */;
        }
        if (!tt_shell::can_write(pv, sizeof(did)) || !tt_poke_copy(pv, &did, sizeof(did))) return E_POINTER;
        return S_OK;
    }
    return E_INVALIDARG;
}

static WINAPI HRESULT tt_SHGetDataFromIDListA(IShellFolder_s32 *psf, const void *pidl, int nFormat, void *pv, int cb)
{
    if (!pidl || !pv || cb <= 0 || !tt_probe_com_iface(psf, 12, true) || !tt_shell::can_write(pv, (size_t)cb)) return E_INVALIDARG;
    if (nFormat == 1 /* SHGDFIL_FINDDATA */) {
        if ((size_t)cb < sizeof(WIN32_FIND_DATAA_s32)) return E_INVALIDARG;
        WIN32_FIND_DATAW_s32 fdw = {};
        HRESULT hr = tt_SHGetDataFromIDListW(psf, pidl, nFormat, &fdw, (int)sizeof(fdw));
        if (hr < 0) return hr;
        WIN32_FIND_DATAA_s32 fda = {};
        fda.dwFileAttributes = fdw.dwFileAttributes;
        fda.ftCreationTime = fdw.ftCreationTime;
        fda.ftLastAccessTime = fdw.ftLastAccessTime;
        fda.ftLastWriteTime = fdw.ftLastWriteTime;
        fda.nFileSizeHigh = fdw.nFileSizeHigh;
        fda.nFileSizeLow = fdw.nFileSizeLow;
        fda.dwReserved0 = fdw.dwReserved0;
        fda.dwReserved1 = fdw.dwReserved1;
        auto wc2mb = TT_BUILTIN_FN("kernel32", WideCharToMultiByte, int, UINT, DWORD, const WCHAR *, int, char *, int, const char *, BOOL *);
        if (wc2mb) {
            wc2mb(0, 0, fdw.cFileName, -1, fda.cFileName, sizeof(fda.cFileName), nullptr, nullptr);
            wc2mb(0, 0, fdw.cAlternateFileName, -1, fda.cAlternateFileName, sizeof(fda.cAlternateFileName), nullptr, nullptr);
        }
        if (!tt_shell::can_write(pv, sizeof(fda)) || !tt_poke_copy(pv, &fda, sizeof(fda))) return E_POINTER;
        return S_OK;
    }
    return tt_SHGetDataFromIDListW(psf, pidl, nFormat, pv, cb);
}

/* ------------------------------------------------------------------ ShellItem / ShellItemArray / DataObject / PropStore */

static HRESULT create_item_from_abs_pidl(const void *pidl, const GUID &riid, void **ppv)
{
    if (!tt::com_clear(ppv)) return E_POINTER;
    if (!pidl) return E_INVALIDARG;
    tt_shell::Pidl copy = tt_shell::pidl_copy(pidl);
    if (copy.empty() || tt_shell::walk(tt_shell::Loc(), copy.data()).kind == tt_shell::Ns::Invalid) return E_INVALIDARG;
    auto *item = new (std::nothrow) ShellItem2Impl(std::move(copy));
    if (!item) return E_OUTOFMEMORY;
    HRESULT hr = item->QueryInterface(riid, ppv);
    item->Release();
    return hr;
}

static HRESULT create_item_from_parsing_name_host(const wstr &n, void *pbc, const GUID &riid, void **ppv)
{
    if (!ppv) return E_INVALIDARG;
    *ppv = nullptr;
    tt_shell::Pidl ids;
    HRESULT hr = tt_shell::parse_absolute(n, pbc, ids);
    if (hr < 0) return hr;
    if (ids.empty() || !safe_pidl_size_bounded(ids.data(), ids.size())) return E_INVALIDARG;
    if (tt_shell::walk(tt_shell::Loc(), ids.data()).kind == tt_shell::Ns::Invalid) return E_INVALIDARG;
    auto *item = new (std::nothrow) ShellItem2Impl(std::move(ids));
    if (!item) return E_OUTOFMEMORY;
    GUID gi = riid;
    void *obj = nullptr;
    hr = item->QueryInterface(gi, &obj);
    item->Release();
    if (hr < 0) return hr;
    if (!tt_probe_poke_copy(ppv, &obj, sizeof obj)) {
        if (obj) static_cast<tt::IUnknown *>(obj)->Release();
        return E_POINTER;
    }
    return hr;
}

static WINAPI HRESULT tt_SHCreateItemFromParsingName(const WCHAR *path, void *pbc, const GUID *riid, void **ppv)
{
    if (!probe_out_ptr(ppv)) return E_INVALIDARG;
    wstr n;
    GUID g{};
    if (!riid || !tt_shell::can_read(riid, sizeof(GUID)) || !tt_peek_copy(&g, riid, sizeof(g)) || !safe_read_wstr(path, n))
        return E_INVALIDARG;
    void *obj = nullptr;
    HRESULT hr = create_item_from_parsing_name_host(n, pbc, g, &obj);
    if (hr < 0) return hr;
    if (!tt_shell::can_write(ppv, sizeof(*ppv)) || !tt_probe_poke_copy(ppv, &obj, sizeof(obj))) {
        if (obj) static_cast<tt::IUnknown *>(obj)->Release();
        return E_POINTER;
    }
    return hr;
}

static WINAPI TT_NOSP HRESULT tt_SHCreateItemFromIDList(const void *pidl, const GUID *riid, void **ppv)
{
    if (!ppv || !tt::com_clear(ppv)) return E_INVALIDARG;
    GUID giid{};
    if (!pidl || !riid || !tt_probe_read_guid(riid, &giid)) return E_INVALIDARG;
    return create_item_from_abs_pidl(pidl, giid, ppv);
}

static HRESULT items_from_data_object(IDataObject_s32 *pdo, std::vector<IShellItem_s32 *> &items);

[[gnu::noinline]] static WINAPI HRESULT sh_get_idlist_from_object_body(tt::IUnknown *obj, void **ppidl)
{
    if (!tt_probe_com_iface(obj, 3, true)) return E_NOINTERFACE;
    IPersistIDList_s32 *pid = nullptr;
    HRESULT qhr = E_NOINTERFACE;
    GUID iid_pid = IID_IPersistIDList_s32;
    { tt::AppCall app; qhr = obj->QueryInterface(iid_pid, (void **)&pid); }
    if (qhr >= 0 && pid) {
        if (tt_probe_com_iface(pid, 6, true)) {
            void *res = nullptr;
            HRESULT hr;
            {
                tt::UnwindUndo undo_pid(pid, rel_com_safe);
                { tt::AppCall app; hr = pid->GetIDList(&res); }
                undo_pid.end();
            }
            tt::com_release_safe(pid);
            if (hr >= 0) {
                if (!tt::com_poke_ptr_ms(ppidl, res)) { sh_free_mem(res); return E_POINTER; }
                return hr;
            }
        } else {
            tt::com_release_safe(pid);
        }
    }
    IPersistFolder2_s32 *pf = nullptr;
    GUID iid_pf = IID_IPersistFolder2_s32;
    { tt::AppCall app; qhr = obj->QueryInterface(iid_pf, (void **)&pf); }
    if (qhr >= 0 && pf) {
        if (tt_probe_com_iface(pf, 6, true)) {
            void *res = nullptr;
            HRESULT hr;
            {
                tt::UnwindUndo undo_pf(pf, rel_com_safe);
                { tt::AppCall app; hr = pf->GetCurFolder(&res); }
                undo_pf.end();
            }
            tt::com_release_safe(pf);
            if (hr >= 0) {
                if (!tt::com_poke_ptr_ms(ppidl, res)) { sh_free_mem(res); return E_POINTER; }
                return hr;
            }
        } else {
            tt::com_release_safe(pf);
        }
    }
    IDataObject_s32 *d = nullptr;
    GUID iid_do = IID_IDataObject_s32;
    { tt::AppCall app; qhr = obj->QueryInterface(iid_do, (void **)&d); }
    if (qhr >= 0 && d) {
        auto *items = new (std::nothrow) std::vector<IShellItem_s32 *>();
        if (!items) { tt::com_release_safe(d); return E_OUTOFMEMORY; }
        auto drop_items = [](void *x) {
            auto *v = static_cast<std::vector<IShellItem_s32 *> *>(x);
            for (auto *i : *v) i->Release();
            delete v;
        };
        tt::UnwindUndo undo_items(items, drop_items);
        HRESULT hr;
        {
            tt::UnwindUndo undo_d(d, rel_com_safe);
            hr = items_from_data_object(d, *items);
            undo_d.end();
        }
        tt::com_release_safe(d);
        if (hr >= 0) hr = items->size() != 1 ? E_NOINTERFACE : tt_SHGetIDListFromObject((*items)[0], ppidl);
        undo_items.end();
        drop_items(items);
        return hr;
    }
    IParentAndItem_s32 *pai = nullptr;
    GUID iid_pai = IID_IParentAndItem_s32;
    { tt::AppCall app; qhr = obj->QueryInterface(iid_pai, (void **)&pai); }
    if (qhr >= 0 && pai) {
        if (tt_probe_com_iface(pai, 5, true)) {
            void *p_parent = nullptr, *p_child = nullptr;
            HRESULT hr;
            {
                tt::UnwindUndo undo_pai(pai, rel_com_safe);
                { tt::AppCall app; hr = pai->GetParentAndItem(&p_parent, nullptr, &p_child); }
                undo_pai.end();
            }
            tt::com_release_safe(pai);
            if (hr >= 0) {
                auto comb = TT_BUILTIN_FN("shell32", ILCombine, void *, const void *, const void *);
                void *res = comb ? comb(p_parent, p_child) : nullptr;
                if (p_parent) sh_free_mem(p_parent);
                if (p_child) sh_free_mem(p_child);
                if (res) {
                    if (!tt::com_poke_ptr_ms(ppidl, res)) {
                        sh_free_mem(res);
                        return E_POINTER;
                    }
                    return S_OK;
                }
            }
        } else {
            tt::com_release_safe(pai);
        }
    }
    IFolderView_s32 *fv = nullptr;
    GUID iid_fv = IID_IFolderView_s32;
    { tt::AppCall app; qhr = obj->QueryInterface(iid_fv, (void **)&fv); }
    if (qhr >= 0 && fv) {
        if (tt_probe_com_iface(fv, 6, true)) {
            IPersistFolder2_s32 *fpf = nullptr;
            HRESULT hr;
            {
                tt::UnwindUndo undo_fv(fv, rel_com_safe);
                { tt::AppCall app; hr = fv->GetFolder(iid_pf, (void **)&fpf); }
                undo_fv.end();
            }
            tt::UnwindUndo undo_fpf((hr >= 0 && fpf) ? fpf : nullptr, rel_com_safe);
            tt::com_release_safe(fv);
            if (hr >= 0 && fpf) {
                if (tt_probe_com_iface(fpf, 6, true)) {
                    void *res = nullptr;
                    { tt::AppCall app; hr = fpf->GetCurFolder(&res); }
                    undo_fpf.end();
                    tt::com_release_safe(fpf);
                    if (hr >= 0) {
                        if (!tt::com_poke_ptr_ms(ppidl, res)) { sh_free_mem(res); return E_POINTER; }
                        return hr;
                    }
                } else {
                    undo_fpf.end();
                    tt::com_release_safe(fpf);
                }
            } else {
                undo_fpf.end();
            }
        } else {
            tt::com_release_safe(fv);
        }
    }
    return E_NOINTERFACE;
}

static WINAPI HRESULT tt_SHGetIDListFromObject(tt::IUnknown *obj, void **ppidl)
{
    if (!ppidl || !tt::com_clear(ppidl)) return E_INVALIDARG;
    if (!obj) return E_NOINTERFACE;
    return sh_get_idlist_from_object_body(obj, ppidl);
}

static WINAPI HRESULT tt_SHCreateItemWithParent(const void *pidlParent, IShellFolder_s32 *psfParent, const void *pidl, const GUID *riid, void **ppv)
{
    if (!tt::com_clear(ppv)) return E_POINTER;
    GUID giid{};
    if (!pidl || !riid || !tt_probe_read_guid(riid, &giid)) return E_INVALIDARG;
    if (!safe_pidl_size(pidl)) return E_INVALIDARG;

    void *temp_parent = nullptr;
    const void *parent_use = pidlParent;
    if (!parent_use && psfParent) {
        if (!tt_probe_com_iface(psfParent, 3, true)) return E_INVALIDARG;
        IPersistFolder2_s32 *pf2 = nullptr;
        HRESULT qhr = E_NOINTERFACE;
        GUID iid_pf2 = IID_IPersistFolder2_s32;
        { tt::AppCall app; qhr = psfParent->QueryInterface(iid_pf2, (void **)&pf2); }
        if (qhr < 0 || !pf2) return E_NOINTERFACE;
        if (!tt_probe_com_iface(pf2, 6, true)) {
            tt::com_release_safe(pf2);
            return E_FAIL;
        }
        HRESULT hr;
        {
            tt::UnwindUndo undo_pf2(pf2, rel_com_safe);
            { tt::AppCall app; hr = pf2->GetCurFolder(&temp_parent); }
            undo_pf2.end();
        }
        tt::com_release_safe(pf2);
        if (hr < 0 || !temp_parent) return hr < 0 ? hr : E_FAIL;
        parent_use = temp_parent;
    }

    void *combined = nullptr;
    if (parent_use) {
        combined = tt_ILCombine(parent_use, pidl);
        if (temp_parent) sh_free_mem(temp_parent);
        if (!combined) return E_OUTOFMEMORY;
        HRESULT hr = create_item_from_abs_pidl(combined, giid, ppv);
        sh_free_mem(combined);
        return hr;
    }
    return create_item_from_abs_pidl(pidl, giid, ppv);
}

static WINAPI HRESULT tt_SHCreateShellItem(const void *pidlParent, IShellFolder_s32 *psfParent, const void *pidl, IShellItem_s32 **ppsi)
{
    return tt_SHCreateItemWithParent(pidlParent, psfParent, pidl, &IID_IShellItem_s32, (void **)ppsi);
}

[[gnu::noinline]] static WINAPI TT_NOSP HRESULT sh_create_item_from_relative_name_body(
    IShellItem_s32 *psiParent, const WCHAR *pszName, void *pbc, const GUID *riid, void **ppv)
{
    (void)pbc;
    GUID iid{};
    if (!tt_probe_com_iface(psiParent, 6, true) || !tt_probe_read_guid(riid, &iid)) return E_INVALIDARG;
    auto *rel = new (std::nothrow) wstr();
    if (!rel) return E_OUTOFMEMORY;
    if (!safe_read_wstr(pszName, *rel) || rel->empty()) { delete rel; return E_INVALIDARG; }

    WCHAR *base_p = nullptr;
    HRESULT hr;
    {
        tt::UnwindUndo undo_rel(rel, [](void *p) { delete static_cast<wstr *>(p); });
        { tt::AppCall app; hr = psiParent->GetDisplayName(0x80058000 /* SIGDN_FILESYSPATH */, &base_p); }
    }
    wstr rel_s = std::move(*rel);
    delete rel;
    if (hr < 0 || !base_p) return hr < 0 ? hr : E_FAIL;
    wstr base_s;
    bool base_ok = safe_read_wstr(base_p, base_s);
    sh_free_mem(base_p);
    if (!base_ok) return E_FAIL;
    wstr full = full_path_w(join_win_path(base_s.c_str(), rel_s).c_str());
    if (get_file_attrs_w(full) == 0xFFFFFFFFu) return (HRESULT)0x80070002;
    tt_shell::Pidl abs = tt_shell::pidl_for_path(full);
    if (abs.empty()) return E_INVALIDARG;
    auto *item = new (std::nothrow) ShellItem2Impl(std::move(abs));
    if (!item) return E_OUTOFMEMORY;
    void *out = nullptr;
    hr = item->QueryInterface(iid, &out);
    item->Release();
    if (hr >= 0 && !tt::com_poke_ptr_ms(ppv, out)) {
        if (out) static_cast<tt::IUnknown *>(out)->Release();
        return E_INVALIDARG;
    }
    return hr;
}

static WINAPI HRESULT tt_SHCreateItemFromRelativeName(IShellItem_s32 *psiParent, const WCHAR *pszName, void *pbc, const GUID *riid, void **ppv)
{
    if (!ppv || !tt::com_clear(ppv)) return E_INVALIDARG;
    if (!psiParent || !pszName || !riid) return E_INVALIDARG;
    return sh_create_item_from_relative_name_body(psiParent, pszName, pbc, riid, ppv);
}

static WINAPI HRESULT tt_SHCreateItemInKnownFolder(const GUID *kfid, DWORD dwKFFlags, const WCHAR *pszItem, const GUID *riid, void **ppv)
{
    if (!tt::com_clear(ppv)) return E_INVALIDARG;
    GUID gk{}, gr{};
    if (!kfid || !riid || !tt_probe_read_guid(kfid, &gk) || !tt_probe_read_guid(riid, &gr))
        return E_INVALIDARG;
    void *pidl = nullptr;
    HRESULT hr = tt_SHGetKnownFolderIDList(&gk, dwKFFlags, nullptr, &pidl);
    if (hr < 0 || !pidl) return hr < 0 ? hr : E_FAIL;
    IShellItem_s32 *parent = nullptr;
    hr = create_item_from_abs_pidl(pidl, IID_IShellItem_s32, (void **)&parent);
    sh_free_mem(pidl);
    if (hr < 0 || !parent) return hr < 0 ? hr : E_FAIL;
    if (pszItem)
        hr = tt_SHCreateItemFromRelativeName(parent, pszItem, nullptr, &gr, ppv);
    else
        hr = parent->QueryInterface(gr, ppv);
    parent->Release();
    return hr;
}

static WINAPI HRESULT tt_SHGetKnownFolderItem(const GUID *rfid, DWORD flags, HANDLE hToken, const GUID *riid, void **ppv)
{
    if (!tt::com_clear(ppv)) return E_INVALIDARG;
    GUID gk{}, gr{};
    if (!rfid || !riid || !tt_probe_read_guid(rfid, &gk) || !tt_probe_read_guid(riid, &gr))
        return E_INVALIDARG;
    void *pidl = nullptr;
    HRESULT hr = tt_SHGetKnownFolderIDList(&gk, flags, hToken, &pidl);
    if (hr < 0 || !pidl) return hr < 0 ? hr : E_FAIL;
    hr = create_item_from_abs_pidl(pidl, gr, ppv);
    sh_free_mem(pidl);
    return hr;
}

static WINAPI HRESULT tt_SHGetItemFromObject(tt::IUnknown *punk, const GUID *riid, void **ppv)
{
    if (!tt::com_clear(ppv)) return E_POINTER;
    if (!punk) return E_NOINTERFACE;
    GUID want{};
    if (!riid || !tt_probe_com_iface(punk, 3, true) || !tt_probe_read_guid(riid, &want)) return E_INVALIDARG;
    /* Try direct QI first (works if punk already is an IShellItem/IShellItem2) */
    void *direct = nullptr;
    HRESULT qhr = E_NOINTERFACE;
    { tt::AppCall app; qhr = punk->QueryInterface(want, &direct); }
    if (qhr == S_OK && direct)
        return tt::com_publish_guest_owned(ppv, static_cast<tt::IUnknown *>(direct));
    /* Otherwise extract PIDL via IPersistIDList or IPersistFolder2 or SHGetIDListFromObject */
    void *pidl = nullptr;
    HRESULT hr = E_NOINTERFACE;
    IPersistIDList_s32 *pil = nullptr;
    GUID iid_pil = IID_IPersistIDList_s32;
    { tt::AppCall app; qhr = punk->QueryInterface(iid_pil, (void **)&pil); }
    if (qhr == S_OK && pil) {
        if (tt_probe_com_iface(pil, 6, true)) {
            {
                tt::UnwindUndo undo_pil(pil, rel_com_safe);
                { tt::AppCall app; hr = pil->GetIDList(&pidl); }
                undo_pil.end();
            }
            tt::com_release_safe(pil);
        } else {
            tt::com_release_safe(pil);
        }
    } else {
        IPersistFolder2_s32 *pf2 = nullptr;
        GUID iid_pf2 = IID_IPersistFolder2_s32;
        { tt::AppCall app; qhr = punk->QueryInterface(iid_pf2, (void **)&pf2); }
        if (qhr == S_OK && pf2) {
            if (tt_probe_com_iface(pf2, 6, true)) {
                {
                    tt::UnwindUndo undo_pf2(pf2, rel_com_safe);
                    { tt::AppCall app; hr = pf2->GetCurFolder(&pidl); }
                    undo_pf2.end();
                }
                tt::com_release_safe(pf2);
            } else {
                tt::com_release_safe(pf2);
            }
        } else {
            auto get_idl = TT_BUILTIN_FN("shell32", SHGetIDListFromObject, HRESULT, tt::IUnknown *, void **);
            if (get_idl) hr = get_idl(punk, &pidl);
        }
    }
    if (hr < 0 || !pidl) return hr < 0 ? hr : E_FAIL;
    hr = create_item_from_abs_pidl(pidl, want, ppv);
    sh_free_mem(pidl);
    return hr;
}

static WINAPI HRESULT tt_SHCreateShellItemArray(const void *pidlParent, IShellFolder_s32 *psf, UINT cidl, const void **ppidl, IShellItemArray_s32 **ppsiItemArray)
{
    if (!tt::com_clear(ppsiItemArray)) return E_POINTER;
    if (!pidlParent && !psf) return E_POINTER;
    if (!ppidl || !cidl) return E_INVALIDARG;
    size_t arr_bytes = 0;
    if (!tt::checked_mul((size_t)cidl, sizeof(void *), &arr_bytes) || !tt_shell::can_read(ppidl, arr_bytes)) return E_INVALIDARG;

    std::vector<IShellItem_s32 *> items;
    if (!tt::try_vec_grow(items, std::min<size_t>((size_t)cidl, 64u))) return E_OUTOFMEMORY;
    HRESULT hr = S_OK;
    for (UINT i = 0; i < cidl; i++) {
        void *el = nullptr;
        if (!tt_peek_ptr(ppidl + i, &el)) { hr = E_INVALIDARG; break; }
        IShellItem_s32 *it = nullptr;
        hr = tt_SHCreateShellItem(pidlParent, psf, el, &it);
        if (hr < 0 || !it) break;
        if (!tt::try_vec_grow(items, items.size() + 1)) { it->Release(); hr = E_OUTOFMEMORY; break; }
        items.push_back(it);
    }
    if (hr >= 0) hr = tt::com_publish_owned(ppsiItemArray, new (std::nothrow) ShellItemArrayImpl(std::move(items)));
    for (auto *it : items) it->Release();
    return hr;
}

static WINAPI HRESULT tt_SHCreateShellItemArrayFromShellItem(IShellItem_s32 *psi, const GUID *riid, void **ppv)
{
    if (!tt::com_clear(ppv)) return E_POINTER;
    GUID gr{};
    if (!riid || !tt_probe_com_iface(psi, 3, true) || !tt_probe_read_guid(riid, &gr)) return E_INVALIDARG;
    /* an item of its own, as on Windows */
    void *pidl = nullptr;
    IShellItem_s32 *item = nullptr;
    HRESULT hr = tt_SHGetIDListFromObject(psi, &pidl);
    if (hr >= 0) hr = create_item_from_abs_pidl(pidl, IID_IShellItem_s32, (void **)&item);
    sh_free_mem(pidl);
    if (hr < 0) return hr;
    std::vector<IShellItem_s32 *> one;
    if (!tt::try_vec_grow(one, 1)) { item->Release(); return E_OUTOFMEMORY; }
    one.push_back(item);
    auto *arr = new (std::nothrow) ShellItemArrayImpl(std::move(one));
    for (auto *it : one) it->Release();
    if (!arr) return E_OUTOFMEMORY;
    hr = arr->QueryInterface(gr, ppv);
    arr->Release();
    return hr;
}

static WINAPI HRESULT tt_SHCreateShellItemArrayFromIDLists(UINT cidl, const void **rgpidl, IShellItemArray_s32 **ppsiItemArray)
{
    if (!tt::com_clear(ppsiItemArray)) return E_POINTER;
    if (!cidl || !rgpidl) return E_INVALIDARG;
    size_t arr_bytes = 0;
    if (!tt::checked_mul((size_t)cidl, sizeof(void *), &arr_bytes) || !tt_shell::can_read(rgpidl, arr_bytes)) return E_INVALIDARG;
    void *first = nullptr;
    if (!tt_peek_ptr(rgpidl, &first)) return E_INVALIDARG;
    if (!first) return E_OUTOFMEMORY;
    std::vector<IShellItem_s32 *> items;
    if (!tt::try_vec_grow(items, std::min<size_t>((size_t)cidl, 64u))) return E_OUTOFMEMORY;
    HRESULT hr = S_OK;
    const tt_shell::Pidl desktop = tt_shell::pidl_desktop();
    for (UINT i = 0; i < cidl; i++) {
        void *el = nullptr;
        if (!tt_peek_ptr(rgpidl + i, &el)) { hr = E_INVALIDARG; break; }
        IShellItem_s32 *it = nullptr;
        hr = create_item_from_abs_pidl(el ? el : desktop.data(), IID_IShellItem_s32, (void **)&it);
        if (hr < 0 || !it) break;
        if (!tt::try_vec_grow(items, items.size() + 1)) { it->Release(); hr = E_OUTOFMEMORY; break; }
        items.push_back(it);
    }
    if (hr >= 0) hr = tt::com_publish_owned(ppsiItemArray, new (std::nothrow) ShellItemArrayImpl(std::move(items)));
    for (auto *it : items) it->Release();
    return hr;
}

static void drop_shell_items(std::vector<IShellItem_s32 *> *v)
{
    if (!v || tt_unwind_ending) return;
    while (!v->empty()) {
        IShellItem_s32 *it = v->back();
        v->pop_back();
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        if (it) tt::com_release_safe(it);
    }
}

/* CF_HDROP only (Wayland file drops, Win32/Electron drag sources): one item per path of the DROPFILES list */
static HRESULT items_from_hdrop(IDataObject_s32 *pdo, std::vector<IShellItem_s32 *> &items)
{
    FORMATETC_s32 fmt = { 15 /* CF_HDROP */, nullptr, 1 /* DVASPECT_CONTENT */, -1, 1 /* TYMED_HGLOBAL */ };
    STGMEDIUM_s32 med = {};
    HRESULT hr;
    { tt::AppCall app; hr = pdo->GetData(&fmt, &med); }
    if (hr < 0) return hr;
    auto rel_med = TT_BUILTIN_FN("ole32", ReleaseStgMedium, void, STGMEDIUM_s32 *);
    auto query = TT_BUILTIN_FN("shell32", DragQueryFileW, UINT, HANDLE, UINT, WCHAR *, UINT);
    UINT n = med.tymed == 1 && med.hGlobal && query ? query(med.hGlobal, ~0u, nullptr, 0) : 0;
    hr = n ? S_OK : E_FAIL;
    {
        wstr path;
        for (UINT i = 0; i < n; i++) {
            UINT len = query(med.hGlobal, i, nullptr, 0);
            if (!len || !tt::try_str_reserve(path, len)) { hr = len ? E_OUTOFMEMORY : E_FAIL; break; }
            path.assign(len, 0);
            query(med.hGlobal, i, path.data(), len + 1);
            IShellItem_s32 *it = nullptr;
            hr = create_item_from_parsing_name_host(path, nullptr, IID_IShellItem_s32, (void **)&it);
            if (hr < 0 || !it) { if (hr >= 0) hr = E_FAIL; break; }
            if (!tt::try_vec_grow(items, items.size() + 1)) { it->Release(); hr = E_OUTOFMEMORY; break; }
            items.push_back(it);
        }
    }
    if (rel_med) rel_med(&med);
    if (hr < 0) drop_shell_items(&items);
    return hr;
}

static HRESULT items_from_data_object(IDataObject_s32 *pdo, std::vector<IShellItem_s32 *> &items)
{
    if (!tt_probe_com_iface(pdo, 4, true)) return E_INVALIDARG;
    FORMATETC_s32 fmt = { clip_format(u"Shell IDList Array"), nullptr, 1 /* DVASPECT_CONTENT */, -1, 1 /* TYMED_HGLOBAL */ };
    STGMEDIUM_s32 med = {};
    HRESULT hr;
    { tt::AppCall app; hr = pdo->GetData(&fmt, &med); }
    if (hr < 0) return items_from_hdrop(pdo, items) >= 0 ? S_OK : hr;
    auto rel_med = TT_BUILTIN_FN("ole32", ReleaseStgMedium, void, STGMEDIUM_s32 *);
    if (med.tymed != 1 || !med.hGlobal) {
        if (rel_med) rel_med(&med);
        return E_FAIL;
    }
    SIZE_T gbytes = tt_GlobalSize(med.hGlobal);
    const uint8_t *base = (const uint8_t *)tt_GlobalLock(med.hGlobal);
    if (!base || gbytes < sizeof(CIDA_s32)) {
        if (base) tt_GlobalUnlock(med.hGlobal);
        if (rel_med) rel_med(&med);
        return E_FAIL;
    }
    UINT cidl = 0;
    memcpy(&cidl, base, sizeof(UINT));
    size_t n_offs = 0, need_hdr = 0;
    if (cidl == 0 || !tt::checked_add((size_t)cidl, (size_t)1u, &n_offs) ||
        !tt::checked_mul(n_offs, sizeof(UINT), &need_hdr) ||
        !tt::checked_add(sizeof(UINT), need_hdr, &need_hdr) || need_hdr > gbytes) {
        tt_GlobalUnlock(med.hGlobal);
        if (rel_med) rel_med(&med);
        return E_FAIL;
    }
    UINT parent_off = 0;
    memcpy(&parent_off, base + sizeof(UINT), sizeof(UINT));
    if (parent_off >= gbytes || !safe_pidl_size_bounded(base + parent_off, (size_t)(gbytes - parent_off))) {
        tt_GlobalUnlock(med.hGlobal);
        if (rel_med) rel_med(&med);
        return E_FAIL;
    }
    const void *parent_pidl = base + parent_off;
    hr = S_OK;
    for (UINT i = 0; i < cidl; i++) {
        UINT off = 0;
        memcpy(&off, base + sizeof(UINT) * (2 + i), sizeof(UINT));
        if (off >= gbytes || !safe_pidl_size_bounded(base + off, (size_t)(gbytes - off))) { hr = E_FAIL; break; }
        IShellItem_s32 *it = nullptr;
        hr = tt_SHCreateShellItem(parent_pidl, nullptr, base + off, &it);
        if (hr < 0 || !it) break;
        if (!tt::try_vec_grow(items, items.size() + 1)) { it->Release(); hr = E_OUTOFMEMORY; break; }
        items.push_back(it);
    }
    tt_GlobalUnlock(med.hGlobal);
    if (rel_med) rel_med(&med);
    if (hr < 0) drop_shell_items(&items);
    return hr;
}

static WINAPI HRESULT tt_SHCreateShellItemArrayFromDataObject(IDataObject_s32 *pdo, const GUID *riid, void **ppv)
{
    if (!tt::com_clear(ppv)) return E_POINTER;
    GUID gr{};
    if (!riid || !tt_probe_com_iface(pdo, 4, true) || !tt_probe_read_guid(riid, &gr)) return E_INVALIDARG;
    tt::Box<std::vector<IShellItem_s32 *>, drop_shell_items> items;
    if (!items) return E_OUTOFMEMORY;
    HRESULT hr = items_from_data_object(pdo, *items);
    if (hr < 0) return hr;
    auto *arr = new (std::nothrow) ShellItemArrayImpl(std::move(*items));
    if (!arr) return E_OUTOFMEMORY;
    hr = arr->QueryInterface(gr, ppv);
    arr->Release();
    return hr;
}

static WINAPI HRESULT tt_SHGetItemFromDataObject(IDataObject_s32 *pdtobj, DWORD dwFlags, const GUID *riid, void **ppv)
{
    if (!tt::com_clear(ppv)) return E_POINTER;
    GUID gr{};
    if (!riid || !tt_probe_com_iface(pdtobj, 4, true) || !tt_probe_read_guid(riid, &gr)) return E_INVALIDARG;
    tt::Box<std::vector<IShellItem_s32 *>, drop_shell_items> items;
    if (!items) return E_OUTOFMEMORY;
    HRESULT hr = items_from_data_object(pdtobj, *items);
    if (hr < 0 || items->empty()) return hr < 0 ? hr : E_FAIL;
    if ((dwFlags & 0x0008 /* DOGIF_ONLY_IF_ONE */) && items->size() != 1) return E_FAIL;
    return (*items)[0]->QueryInterface(gr, ppv);
}

static WINAPI HRESULT tt_SHGetPropertyStoreFromParsingName(const WCHAR *pszPath, void *pbc, DWORD flags, const GUID *riid, void **ppv)
{
    (void)pbc;
    if (!tt::com_clear(ppv)) return E_POINTER;
    GUID gr{};
    if (!pszPath || !riid || !tt_probe_read_guid(riid, &gr)) return E_INVALIDARG;
    wstr path;
    if (!safe_read_wstr(pszPath, path) || path.empty()) return E_INVALIDARG;
    wstr full = full_path_w(path.c_str());
    if (get_file_attrs_w(full) == 0xFFFFFFFFu) return (HRESULT)0x80070002;
    ShellItem2Impl item(tt_shell::pidl_for_path(full));
    return item.GetPropertyStore(flags, gr, ppv);
}

static WINAPI HRESULT tt_SHSetTemporaryPropertyForItem(IShellItem_s32 *psi, const PROPERTYKEY *propkey, const PROPVARIANT *propvar)
{
    if (!propkey || !propvar || !tt_probe_com_iface(psi, 6, true)) return E_INVALIDARG;
    if (!tt_shell::can_read(propkey, sizeof(PROPERTYKEY)) || !tt_shell::can_read(propvar, sizeof(PROPVARIANT)))
        return E_INVALIDARG;
    WCHAR *p = nullptr;
    HRESULT hr;
    { tt::AppCall app; hr = psi->GetDisplayName(0x80058000 /* SIGDN_FILESYSPATH */, &p); }
    if (hr < 0 || !p) return hr < 0 ? hr : E_FAIL;
    wstr path;
    bool path_ok = safe_read_wstr(p, path);
    sh_free_mem(p);
    if (!path_ok) return E_FAIL;
    PROPERTYKEY k_snap = {};
    PROPVARIANT pv_snap = {};
    if (!tt_probe_peek_copy(&k_snap, propkey, sizeof(k_snap)) ||
        !tt_probe_peek_copy(&pv_snap, propvar, sizeof(pv_snap)))
        return E_INVALIDARG;
    bool clearing = (pv_snap.vt == VT_EMPTY);
    std::string map_key;
    TempPropBox *box = acquire_temp_prop_box(path, !clearing, &map_key);
    if (!box) return clearing ? S_OK : E_OUTOFMEMORY;
    TempPropRef ref(box);
    hr = box->p->SetValue(&k_snap, &pv_snap);
    if (clearing || hr < 0) prune_temp_prop_box_if_empty(map_key, box);
    return hr;
}

static WINAPI HRESULT tt_SHCreateStdEnumFmtEtc(DWORD cfmt, const FORMATETC_s32 *afmt, IEnumFORMATETC_s32 **ppenumFormatEtc)
{
    if (!tt::com_clear(ppenumFormatEtc)) return E_POINTER;
    size_t bytes = 0;
    if (cfmt > 0) {
        if (!afmt || !tt::checked_mul((size_t)cfmt, sizeof(FORMATETC_s32), &bytes) || !tt_shell::can_read(afmt, bytes))
            return E_INVALIDARG;
    }
    std::vector<FORMATETC_s32> fmts;
    if (cfmt > 0) {
        if (!tt::try_vec_grow(fmts, (size_t)cfmt)) { tt_set_last_error(8 /* ERROR_NOT_ENOUGH_MEMORY */); return E_OUTOFMEMORY; }
        fmts.resize((size_t)cfmt);
        if (!tt_peek_copy(fmts.data(), afmt, bytes)) return E_INVALIDARG;
    }
    return tt::com_publish_owned(ppenumFormatEtc, new (std::nothrow) StdEnumFormatEtc(std::move(fmts)));
}

static WINAPI HRESULT tt_CIDLData_CreateFromIDArray(const void *pidlFolder, UINT cidl, const void **apidl, IDataObject_s32 **ppdtobj)
{
    if (!tt::com_clear(ppdtobj)) return E_POINTER;
    if (cidl > 0 && !apidl) return E_INVALIDARG;
    if (cidl > 0) {
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)cidl, sizeof(void *), &bytes) || !tt_shell::can_read(apidl, bytes))
            return E_INVALIDARG;
    }

    std::vector<uint8_t> folder;
    if (pidlFolder) {
        size_t sz = safe_pidl_size(pidlFolder);
        if (!sz) return E_INVALIDARG;
        if (!tt::try_vec_grow(folder, sz)) return E_OUTOFMEMORY;
        folder.resize(sz);
        if (!tt_peek_copy(folder.data(), pidlFolder, sz) || safe_pidl_size_bounded(folder.data(), sz) != sz)
            return E_INVALIDARG;
    } else {
        folder.clear();
        if (!tt::try_vec_grow(folder, 2)) return E_OUTOFMEMORY;
        folder.push_back(0);
        folder.push_back(0);
    }
    std::vector<std::vector<uint8_t>> items;
    if (cidl > 0 && !tt::try_vec_grow(items, std::min<size_t>((size_t)cidl, 64u))) return E_OUTOFMEMORY;
    for (UINT i = 0; i < cidl; i++) {
        void *el = nullptr;
        if (!tt_peek_ptr(apidl + i, &el)) return E_INVALIDARG;
        size_t sz = safe_pidl_size(el);
        if (!sz) return E_INVALIDARG;
        std::vector<uint8_t> buf;
        if (!tt::try_vec_grow(buf, sz)) return E_OUTOFMEMORY;
        buf.resize(sz);
        if (!tt_peek_copy(buf.data(), el, sz) || safe_pidl_size_bounded(buf.data(), sz) != sz)
            return E_INVALIDARG;
        if (!tt::try_vec_grow(items, items.size() + 1)) return E_OUTOFMEMORY;
        items.push_back(std::move(buf));
    }
    return tt::com_publish_owned(ppdtobj, new (std::nothrow) CIDLDataObject(std::move(folder), std::move(items)));
}

static HRESULT create_data_object_from_pidls_host(const std::vector<uint8_t> &folder, std::vector<std::vector<uint8_t>> &&items, const GUID &riid, void **ppv)
{
    if (!ppv || !tt_shell::can_write(ppv, sizeof(*ppv))) return E_POINTER;
    std::vector<uint8_t> fcopy;
    if (!folder.empty()) {
        if (!tt::try_vec_grow(fcopy, folder.size())) return E_OUTOFMEMORY;
        fcopy.assign(folder.begin(), folder.end());
    } else {
        if (!tt::try_vec_grow(fcopy, fcopy.size() + 2)) return E_OUTOFMEMORY;
        fcopy.push_back(0);
        fcopy.push_back(0);
    }
    IDataObject_s32 *obj = new (std::nothrow) CIDLDataObject(std::move(fcopy), std::move(items));
    if (!obj) return E_OUTOFMEMORY;
    GUID g = riid;
    void *res = nullptr;
    HRESULT hr = obj->QueryInterface(g, &res);
    obj->Release();
    if (hr < 0) return hr;
    if (!tt_shell::can_write(ppv, sizeof(*ppv)) || !tt_probe_poke_copy(ppv, &res, sizeof(res))) {
        if (res) static_cast<tt::IUnknown *>(res)->Release();
        return E_POINTER;
    }
    return hr;
}

static WINAPI HRESULT tt_SHCreateDataObject(const void *pidlFolder, UINT cidl, const void **apidl, IDataObject_s32 *pdtInner, const GUID *riid, void **ppv)
{
    (void)pdtInner;
    if (!tt::com_clear(ppv)) return E_POINTER;
    GUID gr{};
    if (!riid || !tt_probe_read_guid(riid, &gr)) return E_INVALIDARG;
    IDataObject_s32 *obj = nullptr;
    HRESULT hr = tt_CIDLData_CreateFromIDArray(pidlFolder, cidl, apidl, &obj);
    if (hr < 0 || !obj) return hr < 0 ? hr : E_FAIL;
    hr = obj->QueryInterface(gr, ppv);
    obj->Release();
    return hr;
}

/* ------------------------------------------------------------------ Undecorated ANSI aliases to existing shell32 exports */

static WINAPI void *tt_SHBrowseForFolder(void *bi)
{
    auto fn = TT_BUILTIN_FN("shell32", SHBrowseForFolderA, void *, void *);
    return fn ? fn(bi) : nullptr;
}
static WINAPI BOOL tt_SHGetPathFromIDList(const void *pidl, char *pszPath)
{
    auto fn = TT_BUILTIN_FN("shell32", SHGetPathFromIDListA, BOOL, const void *, char *);
    return fn ? fn(pidl, pszPath) : FALSE;
}
static WINAPI DWORD_PTR tt_SHGetFileInfo(const char *pszPath, DWORD dwFileAttributes, void *psfi, UINT cbFileInfo, UINT uFlags)
{
    auto fn = TT_BUILTIN_FN("shell32", SHGetFileInfoA, DWORD_PTR, const char *, DWORD, void *, UINT, UINT);
    return fn ? fn(pszPath, dwFileAttributes, psfi, cbFileInfo, uFlags) : 0;
}
static WINAPI UINT tt_ExtractIconEx(const char *lpszFile, int nIconIndex, HANDLE *phiconLarge, HANDLE *phiconSmall, UINT nIcons)
{
    auto fn = TT_BUILTIN_FN("shell32", ExtractIconExA, UINT, const char *, int, HANDLE *, HANDLE *, UINT);
    return fn ? fn(lpszFile, nIconIndex, phiconLarge, phiconSmall, nIcons) : 0;
}
static WINAPI BOOL tt_ShellExecuteEx(void *pExecInfo)
{
    auto fn = TT_BUILTIN_FN("shell32", ShellExecuteExA, BOOL, void *);
    return fn ? fn(pExecInfo) : FALSE;
}

/* ------------------------------------------------------------------ Win26100 PIDL / Property / Folder / StorageItem Exports (22) */

static WINAPI TT_NOSP HRESULT tt_SHBindToFolderIDListParentEx(IShellFolder_s32 *psfRoot, const void *pidl, void *pbc,
    const GUID *riid, void **ppv, const void **ppidlLast)
{
    (void)pbc;
    if (!ppv || !tt_shell::can_write(ppv, sizeof(*ppv))) return E_POINTER;
    if (ppidlLast && !tt_shell::can_write(ppidlLast, sizeof(*ppidlLast))) return E_POINTER;
    GUID gr{};
    if (!riid || !tt_probe_read_guid(riid, &gr)) return E_INVALIDARG;
    if (!tt::com_clear(ppv)) return E_POINTER;
    if (ppidlLast && !tt::com_clear(const_cast<void **>(ppidlLast))) return E_POINTER;
    return tt_SHBindToFolderIDListParent(psfRoot, pidl, &gr, ppv, ppidlLast);
}

static WINAPI HRESULT tt_SHGetPropertyStoreFromIDList(const void *pidl, DWORD flags, const GUID *riid, void **ppv)
{
    if (!tt::com_clear(ppv)) return E_POINTER;
    GUID gr{};
    if (!pidl || !riid || !tt_probe_read_guid(riid, &gr)) return E_INVALIDARG;
    wstr path = pidl_to_path_w(pidl);
    if (path.empty()) return E_INVALIDARG;
    return tt_SHGetPropertyStoreFromParsingName(path.c_str(), nullptr, flags, &gr, ppv);
}

static WINAPI HRESULT tt_SHGetTemporaryPropertyForItem(IShellItem_s32 *psi, const PROPERTYKEY *propkey, PROPVARIANT *ppropvar)
{
    PROPERTYKEY k_snap = {};
    if (!propkey || !ppropvar || !tt_probe_com_iface(psi, 6, true) ||
        !tt_peek_copy(&k_snap, propkey, sizeof(k_snap)) ||
        !tt_poke_zero(ppropvar, sizeof(*ppropvar)))
        return E_INVALIDARG;
    WCHAR *p = nullptr;
    HRESULT hr;
    { tt::AppCall app; hr = psi->GetDisplayName(0x80058000 /* SIGDN_FILESYSPATH */, &p); }
    if (hr < 0 || !p) return hr < 0 ? hr : E_FAIL;
    wstr path;
    bool path_ok = safe_read_wstr(p, path);
    sh_free_mem(p);
    if (!path_ok) return E_FAIL;
    TempPropBox *box = acquire_temp_prop_box(path, false);
    if (!box) return S_OK;
    TempPropRef ref(box);
    PROPVARIANT tmp = {};
    hr = box->p->GetValue(&k_snap, &tmp);
    if (hr < 0) { clear_propvar(&tmp); return hr; }
    if (!tt_poke_copy(ppropvar, &tmp, sizeof(tmp))) {
        clear_propvar(&tmp);
        return E_POINTER;
    }
    return hr;
}

static WINAPI HRESULT tt_SHGetAttributesFromDataObject(IDataObject_s32 *pdo, DWORD dwAttributeMask,
    DWORD *pdwAttributes, UINT *pcItems)
{
    if ((pdwAttributes && !tt_shell::can_write(pdwAttributes, sizeof(*pdwAttributes))) ||
        (pcItems && !tt_shell::can_write(pcItems, sizeof(*pcItems))))
        return E_POINTER;
    if (pdwAttributes && !tt::com_poke_u32_ms(pdwAttributes, 0u)) return E_POINTER;
    if (pcItems && !tt::com_poke_u32_ms(pcItems, 0u)) return E_POINTER;
    if (!tt_probe_com_iface(pdo, 4, true)) return E_INVALIDARG;
    IShellItemArray_s32 *arr = nullptr;
    HRESULT hr = tt_SHCreateShellItemArrayFromDataObject(pdo, &IID_IShellItemArray_s32, (void **)&arr);
    if (hr < 0 || !arr) return hr < 0 ? hr : E_FAIL;
    DWORD cnt = 0, attrs = 0;
    arr->GetCount(&cnt);
    if (pdwAttributes) arr->GetAttributes(1 /* SIATTRIBFLAGS_AND */, dwAttributeMask, &attrs);
    arr->Release();
    if (pcItems && !tt::com_poke_u32_ms(pcItems, cnt)) return E_POINTER;
    if (pdwAttributes && !tt::com_poke_u32_ms(pdwAttributes, attrs)) {
        if (pcItems) (void)tt::com_poke_u32_ms(pcItems, 0u);
        return E_POINTER;
    }
    return S_OK;
}

extern "C" HRESULT tt_kf_set_path(const GUID *id, int csidl, HANDLE tok, const WCHAR *path);
[[gnu::noinline]] static HRESULT sh_set_folder_path_w_impl(int csidl, HANDLE hToken, const WCHAR *pszPath)
{
    wstr path;
    if (!safe_read_wstr(pszPath, path)) return E_INVALIDARG;
    return tt_kf_set_path(nullptr, csidl & 0xFF, hToken, path.c_str());
}
static WINAPI HRESULT tt_SHSetFolderPathW(int csidl, HANDLE hToken, DWORD, const WCHAR *pszPath)
{
    if (!pszPath) return E_INVALIDARG;
    return sh_set_folder_path_w_impl(csidl, hToken, pszPath);
}
static WINAPI HRESULT tt_SHSetFolderPathA(int csidl, HANDLE hToken, DWORD dwFlags, const char *pszPath)
{
    size_t n = 0;
    if (!pszPath || !tt_peek_len(pszPath, &n)) return E_INVALIDARG;
    if (n > (size_t)INT_MAX) return E_OUTOFMEMORY;
    std::string snap;
    if (n > 0) {
        if (!tt::try_str_reset_resize(snap, n)) return E_OUTOFMEMORY;
        if (!tt_peek_copy(&snap[0], pszPath, n)) return E_INVALIDARG;
    }
    WCHAR *w = tt_acp2w(snap.c_str(), -1);
    if (!w) return E_OUTOFMEMORY;
    HRESULT hr = tt_SHSetFolderPathW(csidl, hToken, dwFlags, w);
    free(w);
    return hr;
}
static WINAPI HRESULT tt_SHSetKnownFolderPath(const GUID *rfid, DWORD, HANDLE hToken, const WCHAR *pszPath)
{
    GUID gf{};
    wstr path;
    if (!rfid || !tt_probe_read_guid(rfid, &gf) || !pszPath || !safe_read_wstr(pszPath, path))
        return E_INVALIDARG;
    return tt_kf_set_path(&gf, 0, hToken, path.c_str());
}

static WINAPI HRESULT tt_SHAddDefaultPropertiesByExt(const WCHAR *pszExt, IPropertyStore_s32 *pPropStore)
{
    if (!pszExt || !tt_shell::can_read(pszExt, sizeof(WCHAR)) || !tt_probe_com_iface(pPropStore, 3, true)) return E_INVALIDARG;
    return S_OK;
}
static WINAPI HRESULT tt_SHCreateDefaultPropertiesOp(IShellItem_s32 *psi, void **ppFileOp)
{
    if (!tt::com_clear(ppFileOp)) return E_POINTER;
    if (!psi || !tt_probe_com_iface(psi, 3, true)) return E_INVALIDARG;
    static constexpr GUID kCLSID_FileOperation = { 0x3ad05575, 0x8857, 0x4850, { 0x92, 0x77, 0x11, 0xb8, 0x5b, 0xdb, 0x8e, 0x09 } };
    static constexpr GUID kIID_IFileOperation = { 0x947aab5f, 0x0a5c, 0x4c13, { 0xb4, 0xd6, 0x4b, 0xf7, 0x83, 0x6f, 0xc9, 0xf8 } };
    auto cci = TT_BUILTIN_FN("ole32", CoCreateInstance, HRESULT, const GUID *, tt::IUnknown *, DWORD, const GUID *, void **);
    if (!cci) return E_FAIL;
    void *fop = nullptr;
    HRESULT hr = cci(&kCLSID_FileOperation, nullptr, 1 /* CLSCTX_INPROC_SERVER */, &kIID_IFileOperation, &fop);
    if (hr < 0 || !fop) return hr < 0 ? hr : E_FAIL;
    return tt::com_publish_guest_owned(ppFileOp, static_cast<tt::IUnknown *>(fop));
}
static WINAPI HRESULT tt_SHSetDefaultProperties(HWND hwnd, IShellItem_s32 *psi, DWORD dwFileOpFlags, void *pfops)
{
    (void)hwnd; (void)dwFileOpFlags; (void)pfops;
    if (!psi || !tt_probe_com_iface(psi, 3, true)) return E_INVALIDARG;
    return S_OK;
}
static HRESULT parse_library_stream(tt::IUnknown *stm)
{
    auto create_xr = TT_BUILTIN_FN("xmllite", CreateXmlReader, HRESULT, const GUID *, void **, void *);
    if (!create_xr) return E_FAIL;
    static constexpr GUID kIID_IXmlReader = { 0x7279FC81, 0x709D, 0x4095, { 0xB6, 0x3D, 0x69, 0xFE, 0x4B, 0x0D, 0x90, 0x30 } };
    tt_shell32_pidl_com::IXmlReader_s32 *reader = nullptr;
    HRESULT hr = create_xr(&kIID_IXmlReader, (void **)&reader, nullptr);
    if (hr < 0 || !reader) return hr < 0 ? hr : E_FAIL;

    bool saw_root = false, closed_root = false;
    int elem_depth = 0;
    hr = reader->SetInput(stm);
    if (hr >= 0) {
        static constexpr WCHAR kRootName[] = { 'l','i','b','r','a','r','y','D','e','s','c','r','i','p','t','i','o','n',0 };
        static constexpr WCHAR kRootNs[] = {
            'h','t','t','p',':','/','/','s','c','h','e','m','a','s','.','m','i','c','r','o','s','o','f','t',
            '.','c','o','m','/','w','i','n','d','o','w','s','/','2','0','0','9','/','l','i','b','r','a','r','y',0
        };
        UINT nt = 0;
        while ((hr = reader->Read(&nt)) == S_OK) {
            if (nt == 1u /* XmlNodeType_Element */) {
                if (elem_depth == 0) {
                    if (saw_root) { hr = E_FAIL; break; }
                    const WCHAR *ln = nullptr, *ns = nullptr;
                    UINT ln_len = 0, ns_len = 0;
                    if (reader->GetLocalName(&ln, &ln_len) != S_OK ||
                        reader->GetNamespaceUri(&ns, &ns_len) != S_OK ||
                        !ln || !ns ||
                        ln_len != (sizeof(kRootName) / sizeof(WCHAR) - 1) ||
                        ns_len != (sizeof(kRootNs) / sizeof(WCHAR) - 1) ||
                        memcmp(ln, kRootName, ln_len * sizeof(WCHAR)) != 0 ||
                        memcmp(ns, kRootNs, ns_len * sizeof(WCHAR)) != 0) {
                        hr = E_FAIL;
                        break;
                    }
                    saw_root = true;
                    if (reader->IsEmptyElement()) { closed_root = true; break; }
                }
                if (!reader->IsEmptyElement()) elem_depth++;
            } else if (nt == 15u /* XmlNodeType_EndElement */) {
                if (elem_depth <= 0) { hr = E_FAIL; break; }
                elem_depth--;
                if (elem_depth == 0 && saw_root) { closed_root = true; break; }
            }
        }
    }
    reader->Release();
    if (hr < 0) return hr;
    return (saw_root && closed_root) ? S_OK : E_FAIL;
}
/* Incremental O(N) scanner for </libraryDescription...> across streamed chunks (UTF-8 / UTF-16LE / UTF-16BE). */
struct LibXmlEndScan {
    enum Mode { Normal, Comment, Cdata, CloseWs } mode = Normal;
    bool init = false, is_u16 = false, is_be = false;
    size_t step = 1, pos = 0;

    size_t feed(const std::vector<uint8_t> &raw)
    {
        static constexpr char kClose[] = "</libraryDescription";
        static constexpr size_t kCloseLen = sizeof(kClose) - 1;
        if (!init) {
            if (raw.size() < 2) return 0;
            init = true;
            is_u16 = (raw[0] == 0xFF && raw[1] == 0xFE) || (raw[0] == 0xFE && raw[1] == 0xFF);
            is_be = is_u16 && raw[0] == 0xFE;
            step = is_u16 ? 2u : 1u;
            pos = is_u16 ? 2u : 0u;
        }
        auto ch_at = [&](size_t off) -> uint16_t {
            if (!is_u16) return raw[off];
            return is_be ? (uint16_t)(((uint16_t)raw[off] << 8) | raw[off + 1])
                         : (uint16_t)(raw[off] | ((uint16_t)raw[off + 1] << 8));
        };
        auto match_lit = [&](size_t off, const char *lit, size_t n) -> bool {
            for (size_t k = 0; k < n; k++)
                if (ch_at(off + k * step) != (uint8_t)lit[k]) return false;
            return true;
        };
        auto is_ws = [](uint16_t c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; };

        for (;;) {
            if (mode == Comment) {
                if (pos + 3 * step > raw.size()) return 0;
                if (match_lit(pos, "-->", 3)) { pos += 3 * step; mode = Normal; }
                else pos += step;
            } else if (mode == Cdata) {
                if (pos + 3 * step > raw.size()) return 0;
                if (match_lit(pos, "]]>", 3)) { pos += 3 * step; mode = Normal; }
                else pos += step;
            } else if (mode == CloseWs) {
                if (pos + step > raw.size()) return 0;
                uint16_t c = ch_at(pos);
                if (is_ws(c)) { pos += step; continue; }
                if (c == '>') return pos + step;
                mode = Normal;
            } else {
                if (pos + step > raw.size()) return 0;
                if (ch_at(pos) != '<') { pos += step; continue; }
                size_t avail = (raw.size() - pos) / step;
                if (avail >= 4 && match_lit(pos, "<!--", 4)) { pos += 4 * step; mode = Comment; continue; }
                if (avail >= 9 && match_lit(pos, "<![CDATA[", 9)) { pos += 9 * step; mode = Cdata; continue; }
                if (avail >= kCloseLen && match_lit(pos, kClose, kCloseLen)) {
                    pos += kCloseLen * step;
                    mode = CloseWs;
                    continue;
                }
                auto prefix_of = [&](const char *lit, size_t n) -> bool {
                    return avail < n && match_lit(pos, lit, avail);
                };
                if (prefix_of("<!--", 4) || prefix_of("<![CDATA[", 9) || prefix_of(kClose, kCloseLen))
                    return 0;
                pos += step;
            }
        }
    }
};
static bool looks_like_xml_start(const uint8_t *buf, size_t len)
{
    if (len >= 2 && ((buf[0] == 0xFF && buf[1] == 0xFE) || (buf[0] == 0xFE && buf[1] == 0xFF))) return true;
    size_t i = (len >= 3 && buf[0] == 0xEF && buf[1] == 0xBB && buf[2] == 0xBF) ? 3u : 0u;
    while (i < len && (buf[i] == ' ' || buf[i] == '\t' || buf[i] == '\r' || buf[i] == '\n')) i++;
    return i < len && buf[i] == '<';
}
static WINAPI HRESULT tt_SHResolveLibrary(IShellItem_s32 *psiLibrary)
{
    if (!psiLibrary || !tt_probe_com_iface(psiLibrary, 6, true)) return E_INVALIDARG;
    WCHAR *p = nullptr;
    HRESULT hr;
    { tt::AppCall app; hr = psiLibrary->GetDisplayName(0x80058000 /* SIGDN_FILESYSPATH */, &p); }
    if (hr < 0 || !p) return hr < 0 ? hr : E_FAIL;
    wstr path;
    bool path_ok = safe_read_wstr(p, path);
    sh_free_mem(p);
    if (!path_ok || path.empty()) return E_INVALIDARG;

    auto create_fs = TT_BUILTIN_FN("shlwapi", SHCreateStreamOnFileEx, HRESULT, const WCHAR *, DWORD, DWORD, BOOL, tt::IUnknown *, tt::IUnknown **);
    if (!create_fs) return E_FAIL;

    /* Pass 1: stream directly from disk (no whole-file copy; handles comments/CDATA/UTF-16BE natively) */
    tt::IUnknown *stm = nullptr;
    hr = create_fs(path.c_str(), 0x40u /* STGM_READ | STGM_SHARE_DENY_NONE */, 0, FALSE, nullptr, &stm);
    if (hr < 0 || !stm) return hr < 0 ? hr : E_FAIL;
    hr = parse_library_stream(stm);
    stm->Release();
    if (hr != (HRESULT)0xC00CEE02u /* MX_E_ENCODING */) return hr;

    /* Pass 2: xmllite chunk decoding failed on MX_E_ENCODING (e.g. trailing non-UTF-8 junk after
     * </libraryDescription> inside the final 64 KiB read chunk); slice right after the root close tag. */
    auto create_f = TT_BUILTIN_FN("kernel32", CreateFileW, HANDLE, const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
    auto read_f = TT_BUILTIN_FN("kernel32", ReadFile, BOOL, HANDLE, void *, DWORD, DWORD *, void *);
    auto close_h = TT_BUILTIN_FN("kernel32", CloseHandle, BOOL, HANDLE);
    auto create_ms = TT_BUILTIN_FN("shlwapi", SHCreateMemStream, tt::IUnknown *, const BYTE *, UINT);
    if (!create_f || !read_f || !close_h || !create_ms) return hr;

    HANDLE fh = create_f(path.c_str(), 0x80000000u /* GENERIC_READ */, 7u /* FILE_SHARE_ALL */, nullptr,
                         3u /* OPEN_EXISTING */, 0x80u /* FILE_ATTRIBUTE_NORMAL */, nullptr);
    if (fh == (HANDLE)(intptr_t)-1) return hr;
    std::vector<uint8_t> raw;
    BYTE chunk[2048];
    DWORD got = 0;
    size_t xml_end = 0;
    LibXmlEndScan scan;
    bool first = true, oom = false;
    for (;;) {
        if (!read_f(fh, chunk, sizeof(chunk), &got, nullptr) || got == 0) break;
        if (first) {
            first = false;
            if (!looks_like_xml_start(chunk, got)) break;
        }
        size_t raw_need = 0;
        if (!tt::checked_add(raw.size(), (size_t)got, &raw_need) || !tt::try_vec_grow(raw, raw_need)) { oom = true; break; }
        raw.insert(raw.end(), chunk, chunk + got);
        xml_end = scan.feed(raw);
        if (xml_end > 0) break;
    }
    close_h(fh);
    if (oom) return E_OUTOFMEMORY;
    if (xml_end == 0 || xml_end > UINT_MAX) return hr;

    tt::IUnknown *mstm = create_ms(raw.data(), (UINT)xml_end);
    if (!mstm) return E_OUTOFMEMORY;
    hr = parse_library_stream(mstm);
    mstm->Release();
    return hr;
}
static WINAPI HRESULT tt_SHShowManageLibraryUI(IShellItem_s32 *psiLibrary, HWND hwndOwner, const WCHAR *pszTitle,
    const WCHAR *pszInstruction, DWORD lmdOptions)
{
    (void)hwndOwner; (void)pszTitle; (void)pszInstruction; (void)lmdOptions;
    if (!psiLibrary || !tt_probe_com_iface(psiLibrary, 3, true)) return E_INVALIDARG;
    return (HRESULT)0x800704C7u; /* HRESULT_FROM_WIN32(ERROR_CANCELLED): headless runtime has no modal library dialog */
}
static WINAPI HRESULT tt_SHELL32_SHLogILFromFSIL(const void *pidlFS, void **ppidlLog)
{
    if (!tt::com_clear(ppidlLog)) return E_POINTER;
    if (!pidlFS) return S_OK;
    tt_shell::Pidl copy = tt_shell::pidl_copy(pidlFS);
    if (copy.empty()) return E_INVALIDARG;
    void *dup = tt_shell::pidl_dup(copy);
    if (!dup) return E_OUTOFMEMORY;
    if (!tt::com_poke_ptr_ms(ppidlLog, dup)) {
        sh_free_mem(dup);
        return E_POINTER;
    }
    return S_OK;
}
static WINAPI HRESULT tt_SHELL32_Printjob_GetPidl(const WCHAR *pszPrinter, void **ppidl)
{
    if (!tt::com_clear(ppidl)) return E_POINTER;
    bool oom = false;
    std::u16string prn;
    if (!tt_peek_guest_wstr(pszPrinter, prn, false, &oom)) return oom ? E_OUTOFMEMORY : E_INVALIDARG;
    if (prn.empty()) return E_INVALIDARG;
    DWORD jobId = 0;
    WCHAR jbuf[4] = { '\\', '0', 0, 0 };
    size_t prn_bytes = 0, j_bytes = 3u * sizeof(WCHAR), name_bytes = 0, item_cb = 0;
    if (!tt::checked_mul(prn.size(), sizeof(WCHAR), &prn_bytes) ||
        !tt::checked_add(prn_bytes, j_bytes, &name_bytes) ||
        !tt::checked_add(name_bytes, (size_t)6u, &item_cb) ||
        item_cb > 0xFFFFu)
        return E_INVALIDARG;
    uint8_t *buf = (uint8_t *)sh_alloc_mem(item_cb + 2);
    if (!buf) return E_OUTOFMEMORY;
    uint16_t cb16 = (uint16_t)item_cb;
    memcpy(buf, &cb16, 2);
    memcpy(buf + 2, &jobId, 4);
    memcpy(buf + 6, prn.data(), prn_bytes);
    memcpy(buf + 6 + prn_bytes, jbuf, j_bytes);
    buf[item_cb] = 0;
    buf[item_cb + 1] = 0;
    if (!tt::com_poke_ptr_ms(ppidl, buf)) {
        sh_free_mem(buf);
        return E_POINTER;
    }
    return S_OK;
}

/* ---- WinRT StorageItem bridge exports (9) ---- */
static WINAPI HRESULT tt_CStorageItem_GetValidatedStorageItemObject(tt::IUnknown *pUnk, const GUID *riid, void **ppv)
{
    if (!tt::com_clear(ppv)) return E_POINTER;
    GUID giid{};
    if (!pUnk || !tt_probe_com_iface(pUnk, 3, true) || !riid || !tt_probe_read_guid(riid, &giid))
        return E_INVALIDARG;
    void *obj = nullptr;
    HRESULT hr;
    { tt::AppCall app; hr = pUnk->QueryInterface(giid, &obj); }
    if (hr < 0) return hr;
    return tt::com_publish_guest_owned(ppv, static_cast<tt::IUnknown *>(obj));
}
static WINAPI TT_NOSP HRESULT tt_GetSystemPersistedStorageItemList(const GUID *riid, void **ppv)
{
    if (!tt::com_clear(ppv)) return E_POINTER;
    GUID giid{};
    if (!riid || !tt_probe_read_guid(riid, &giid)) return E_INVALIDARG;
    auto fn = TT_BUILTIN_FN("windows.storage", GetSystemPersistedStorageItemList, HRESULT, const GUID *, void **);
    return fn ? fn(&giid, ppv) : E_FAIL;
}
static WINAPI TT_NOSP HRESULT tt_CreateStorageItemFromPath_FullTrustCaller(const WCHAR *path, DWORD flags, const GUID *riid, void **ppv)
{
    if (!tt::com_clear(ppv)) return E_POINTER;
    GUID giid{};
    if (!path || !riid || !tt_probe_read_guid(riid, &giid)) return E_INVALIDARG;
    auto fn = TT_BUILTIN_FN("windows.storage", CreateStorageItemFromPath_FullTrustCaller, HRESULT, const WCHAR *, DWORD, const GUID *, void **);
    return fn ? fn(path, flags, &giid, ppv) : E_FAIL;
}
static WINAPI TT_NOSP HRESULT tt_CreateStorageItemFromPath_FullTrustCaller_ForPackage(const WCHAR *path, DWORD flags,
    const WCHAR *pkg, const GUID *riid, void **ppv)
{
    if (!tt::com_clear(ppv)) return E_POINTER;
    GUID giid{};
    if (!path || !riid || !tt_probe_read_guid(riid, &giid)) return E_INVALIDARG;
    auto fn = TT_BUILTIN_FN("windows.storage", CreateStorageItemFromPath_FullTrustCaller_ForPackage, HRESULT, const WCHAR *, DWORD, const WCHAR *, const GUID *, void **);
    return fn ? fn(path, flags, pkg, &giid, ppv) : E_FAIL;
}
static WINAPI TT_NOSP HRESULT tt_CreateStorageItemFromPath_PartialTrustCaller(const WCHAR *path, DWORD flags, const GUID *riid, void **ppv)
{
    return tt_CreateStorageItemFromPath_FullTrustCaller(path, flags, riid, ppv);
}
static WINAPI TT_NOSP HRESULT tt_CreateStorageItemFromShellItem_FullTrustCaller(IShellItem_s32 *psi, DWORD flags, const GUID *riid, void **ppv)
{
    if (!tt::com_clear(ppv)) return E_POINTER;
    GUID giid{};
    if (!psi || !tt_probe_com_iface(psi, 3, true) || !riid || !tt_probe_read_guid(riid, &giid)) return E_INVALIDARG;
    auto fn = TT_BUILTIN_FN("windows.storage", STORAGE_CreateStorageItemFromShellItem_FullTrustCaller, HRESULT, IShellItem_s32 *, DWORD, const GUID *, void **);
    return fn ? fn(psi, flags, &giid, ppv) : E_FAIL;
}
static WINAPI TT_NOSP HRESULT tt_CreateStorageItemFromShellItem_FullTrustCaller_ForPackage(IShellItem_s32 *psi, DWORD flags,
    const WCHAR *pkg, const GUID *riid, void **ppv)
{
    (void)pkg;
    return tt_CreateStorageItemFromShellItem_FullTrustCaller(psi, flags, riid, ppv);
}
static WINAPI TT_NOSP HRESULT tt_CreateStorageItemFromShellItem_FullTrustCaller_ForPackage_WithProcessHandle(IShellItem_s32 *psi,
    DWORD flags, const WCHAR *pkg, HANDLE hProc, const GUID *riid, void **ppv)
{
    (void)pkg; (void)hProc;
    return tt_CreateStorageItemFromShellItem_FullTrustCaller(psi, flags, riid, ppv);
}
static WINAPI TT_NOSP HRESULT tt_CreateStorageItemFromShellItem_FullTrustCaller_UseImplicitFlagsAndPackage(IShellItem_s32 *psi,
    DWORD flags, const GUID *riid, void **ppv)
{
    return tt_CreateStorageItemFromShellItem_FullTrustCaller(psi, flags, riid, ppv);
}

static WINAPI BOOL tt_StrRetToStrN(WCHAR *dst, DWORD cch, STRRET_s32 *sr, const void *pidl)
{
    if (!dst || !sr) return FALSE;
    if (!cch) return TRUE;
    uint32_t uType = 0;
    if (!tt_peek_u32(&sr->uType, &uType)) return FALSE;
    if (uType > 2) return tt_poke_zero(dst, sizeof(WCHAR)) ? TRUE : FALSE;
    auto s2b = TT_BUILTIN_FN("shlwapi", StrRetToBufW, HRESULT, STRRET_s32 *, const void *, WCHAR *, UINT);
    return s2b && s2b(sr, pidl, dst, (UINT)cch) == S_OK;
}

/* #186 (ordinal-only): the MAX_PATH display name of pidl below psfRoot (the desktop when NULL). ILGDN_FULLNAME (0)
 * is the parsing name of the whole list, ILGDN_ITEMONLY (1) / ILGDN_INFOLDER (2) the normal / in-folder name of its
 * last item, asked of the item's parent folder; other types fail */
static WINAPI BOOL tt_ILGetDisplayNameEx(IShellFolder_s32 *psfRoot, const void *pidl, WCHAR *pszName, int fType)
{
    if (!pszName || !tt_shell::can_write(pszName, 260 * sizeof(WCHAR)) || !tt_poke_zero(pszName, sizeof(WCHAR))) return FALSE;
    if (!pidl || !safe_pidl_size(pidl)) return FALSE;
    if (fType < 0 || fType > 2) return FALSE;
    bool bound = fType != 0 && !is_desktop_pidl(pidl);
    IShellFolder_s32 *root = psfRoot;
    if (!root) {
        if (tt_shell32_get_desktop_folder((void **)&root) < 0 || !root) return FALSE;
    } else if (!tt_probe_com_iface(root, bound ? 6 : 12, true)) {
        return FALSE;
    }
    IShellFolder_s32 *folder = root;
    const void *item = pidl;
    HRESULT hr = S_OK;
    DWORD gdn = fType == 0 ? 0x8000 | 0x4000 /* SHGDN_FORPARSING | SHGDN_FORADDRESSBAR */ : fType == 2 ? 1u /* SHGDN_INFOLDER */ : 0u;
    {
        tt::UnwindUndo undo_root(!psfRoot ? root : nullptr, [](void *x) { if (x) static_cast<IShellFolder_s32 *>(x)->Release(); });
        if (bound) hr = tt_SHBindToFolderIDListParent(root, pidl, &IID_IShellFolder_s32, (void **)&folder, &item);
        if (hr >= 0 && folder && tt_probe_com_iface(folder, 12, true)) {
            STRRET_s32 sr = {};
            {
                tt::UnwindUndo undo_f(bound ? folder : nullptr, [](void *x) { if (x) rel_com_safe(x); });
                { tt::AppCall app; hr = folder->GetDisplayNameOf(item, gdn, &sr); }
                undo_f.end();
            }
            if (hr >= 0 && !tt_StrRetToStrN(pszName, 260, &sr, item)) hr = E_FAIL;
            if (bound) tt::com_release_safe(folder);
        } else if (hr >= 0) {
            if (bound && folder) tt::com_release_safe(folder);
            hr = E_FAIL;
        }
        undo_root.end();
    }
    if (!psfRoot) root->Release();
    return hr >= 0;
}

TT_EXPORTS("shell32", shell32_pidl,
    { "#186", (void *)tt_ILGetDisplayNameEx },
    TT_X(SHAlloc), TT_X(SHFree), TT_X(ILIsEqual), TT_X(SHParseDisplayName), TT_X(SHGetSpecialFolderLocation),
    TT_X(StrRetToStrN),
    TT_X(SHCreateItemFromParsingName), TT_X(SHCreateItemFromIDList), TT_X(SHGetIDListFromObject),
    TT_X(ILAppendID), TT_X(ILCloneFirst), TT_X(ILCombine), TT_X(ILCreateFromPath),
    TT_X(ILFindChild), TT_X(ILGetNext), TT_X(ILIsParent), TT_X(ILRemoveLastID), TT_X(ILSaveToStream), TT_X(ILLoadFromStream), TT_X(ILLoadFromStreamEx),
    TT_X(SHILCreateFromPath), TT_X(SHSimpleIDListFromPath), TT_X(SHCloneSpecialIDList),
    TT_X(SHGetFolderLocation), TT_X(SHGetFolderPathEx), TT_X(SHGetKnownFolderIDList), TT_X(SHGetKnownFolderItem),
    TT_X(SHGetNameFromIDList), TT_X(SHGetRealIDL),
    TT_X(SHBindToFolderIDListParent), TT_X(SHBindToFolderIDListParentEx), TT_X(SHBindToObject), TT_X(SHBindToParent),
    TT_X(SHGetDataFromIDListA), TT_X(SHGetDataFromIDListW),
    TT_X(SHCreateShellItem), TT_X(SHCreateItemFromRelativeName), TT_X(SHCreateItemInKnownFolder),
    TT_X(SHCreateItemWithParent), TT_X(SHGetItemFromDataObject), TT_X(SHGetItemFromObject),
    TT_X(SHCreateShellItemArray), TT_X(SHCreateShellItemArrayFromDataObject),
    TT_X(SHCreateShellItemArrayFromIDLists), TT_X(SHCreateShellItemArrayFromShellItem),
    TT_X(SHGetPropertyStoreFromParsingName), TT_X(SHGetPropertyStoreFromIDList),
    TT_X(SHSetTemporaryPropertyForItem), TT_X(SHGetTemporaryPropertyForItem),
    TT_X(SHGetAttributesFromDataObject),
    TT_X(SHSetFolderPathA), TT_X(SHSetFolderPathW), TT_X(SHSetKnownFolderPath),
    TT_X(SHAddDefaultPropertiesByExt), TT_X(SHCreateDefaultPropertiesOp), TT_X(SHSetDefaultProperties),
    TT_X(SHResolveLibrary), TT_X(SHShowManageLibraryUI),
    TT_X(SHELL32_SHLogILFromFSIL), TT_X(SHELL32_Printjob_GetPidl),
    TT_X(CStorageItem_GetValidatedStorageItemObject), TT_X(GetSystemPersistedStorageItemList),
    TT_X(CreateStorageItemFromPath_FullTrustCaller),
    TT_X(CreateStorageItemFromPath_FullTrustCaller_ForPackage),
    TT_X(CreateStorageItemFromPath_PartialTrustCaller),
    TT_X(CreateStorageItemFromShellItem_FullTrustCaller),
    TT_X(CreateStorageItemFromShellItem_FullTrustCaller_ForPackage),
    TT_X(CreateStorageItemFromShellItem_FullTrustCaller_ForPackage_WithProcessHandle),
    TT_X(CreateStorageItemFromShellItem_FullTrustCaller_UseImplicitFlagsAndPackage),
    TT_X(CIDLData_CreateFromIDArray), TT_X(SHCreateDataObject), TT_X(SHCreateStdEnumFmtEtc),
    TT_X(SHBrowseForFolder), TT_X(SHGetPathFromIDList), TT_X(SHGetFileInfo),
    TT_X(ExtractIconEx), TT_X(ShellExecuteEx))
