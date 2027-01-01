/*
 * wmiutils.dll builtin: WMI object path parser/builder (CLSID_WbemDefPath: IWbemPath + IWbemPathKeyList)
 * and WMI status code text formatter (CLSID_WbemStatusCode: IWbemStatusCodeText).
 */
#include "wmi_internal.h"
#define TT_CACHED_FN(dll, name) ({ static void *slot_ = nullptr; tt_cached_builtin(&slot_, "" dll, "" name); })
#include "fingerprint.h"
#include "util/guest_probe.h"
#include "util/guest_copy.h"
#include "util/keep_errno.h"
#include "util/try_alloc.h"
#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string>
#include <unordered_set>
#include <vector>
#include <new>

using namespace ttwmi;

namespace {

TT_GUID(IID_IMarshal_, 0x00000003, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);

static bool read_wstr_unbounded(const WCHAR *p, std::u16string &out)
{
    return tt_peek_guest_wstr(p, out);
}

static HRESULT copy_out_u16(const std::u16string &s, ULONG *len, LPWSTR buf)
{
    ULONG cap = 0;
    if (!len || !tt_mem_writable(len, sizeof(ULONG)) || !tt_peek_u32(len, &cap)) return WBEM_E_INVALID_PARAMETER;
    if (cap > 0 && !buf) return WBEM_E_INVALID_PARAMETER;
    if (s.size() >= UINT32_MAX) return WBEM_E_OUT_OF_MEMORY;
    ULONG need = (ULONG)s.size() + 1;
    if (!buf && cap == 0) { return tt_poke(len, need) ? S_OK : WBEM_E_INVALID_PARAMETER; }
    if (cap < need) { return tt_poke(len, need) ? WBEM_E_BUFFER_TOO_SMALL : WBEM_E_INVALID_PARAMETER; }
    if (!tt_probe_write_array(buf, need, sizeof(WCHAR)) || !tt_poke_copy(buf, s.c_str(), (size_t)need * sizeof(WCHAR)))
        return WBEM_E_INVALID_PARAMETER;
    return tt_poke(len, need) ? S_OK : WBEM_E_INVALID_PARAMETER;
}

struct path_key {
    std::u16string name;
    ULONG cim = CIM_STRING;
    std::u16string str_val;
    ULONGLONG num_val = 0;
    bool quoted = false;
};

static std::u16string escape_key_str(const std::u16string &s)
{
    std::u16string out; out.reserve(s.size() + 4);
    for (char16_t c : s) {
        if (c == u'\\' || c == u'"') out += u'\\';
        out += c;
    }
    return out;
}

static bool is_signed_cim(ULONG cim)
{
    return cim == CIM_SINT8 || cim == CIM_SINT16 || cim == CIM_SINT32 || cim == CIM_SINT64;
}

static bool parse_numeric_key(const std::u16string &v, path_key &k)
{
    if (v.empty()) return false;
    tt::KeepErrno ke;
    std::string s = u8((const WCHAR *)v.c_str());
    if (s.empty()) return false;
    k.str_val = v;
    if (s[0] == '-') {
        if (s.size() < 2 || s[1] < '0' || s[1] > '9') return false;
        errno = 0;
        char *end = nullptr;
        long long sv = strtoll(s.c_str(), &end, 0);
        if (end == s.c_str() || *end != '\0' || errno == ERANGE) return false;
        k.num_val = (ULONGLONG)sv;
        k.cim = (sv >= INT32_MIN && sv <= INT32_MAX) ? (ULONG)CIM_SINT32 : (ULONG)CIM_SINT64;
        return true;
    }
    size_t dpos = (s[0] == '+') ? 1 : 0;
    if (dpos >= s.size() || s[dpos] < '0' || s[dpos] > '9') return false;
    errno = 0;
    char *end = nullptr;
    unsigned long long uv = strtoull(s.c_str() + dpos, &end, 0);
    if (end == s.c_str() + dpos || *end != '\0' || errno == ERANGE) return false;
    k.num_val = (ULONGLONG)uv;
    k.cim = (uv <= UINT32_MAX) ? (ULONG)CIM_UINT32 : (ULONG)CIM_UINT64;
    return true;
}

static bool try_append_u16(std::u16string &out, const char16_t *p, size_t n) noexcept
{
    if (!n) return true;
    size_t need = 0;
    if (!tt::checked_add(out.size(), n, &need) || !tt::try_str_reserve(out, need)) return false;
    out.append(p, n);
    return true;
}

static bool try_append_u16(std::u16string &out, const std::u16string &s) noexcept
{
    return try_append_u16(out, s.data(), s.size());
}

static bool try_append_u16_lit(std::u16string &out, const char16_t *lit) noexcept
{
    size_t n = 0;
    while (lit[n]) n++;
    return try_append_u16(out, lit, n);
}

static bool try_append_keys(std::u16string &out, const std::vector<path_key> &keys, bool singleton) noexcept
{
    if (singleton) return try_append_u16_lit(out, u"=@");
    if (keys.empty()) return true;
    for (size_t i = 0; i < keys.size(); i++) {
        const path_key &k = keys[i];
        if (!try_append_u16_lit(out, i == 0 ? (k.name.empty() ? u"=" : u".") : u",")) return false;
        if (!k.name.empty()) {
            if (!try_append_u16(out, k.name) || !try_append_u16_lit(out, u"=")) return false;
        }
        if (k.cim == CIM_STRING || k.cim == CIM_DATETIME || k.cim == CIM_REFERENCE || k.quoted) {
            if (!try_append_u16_lit(out, u"\"")) return false;
            for (char16_t c : k.str_val) {
                if ((c == u'\\' || c == u'"') && !try_append_u16_lit(out, u"\\")) return false;
                if (!try_append_u16(out, &c, 1)) return false;
            }
            if (!try_append_u16_lit(out, u"\"")) return false;
        } else if (k.cim == CIM_BOOLEAN) {
            if (!try_append_u16_lit(out, k.num_val ? u"TRUE" : u"FALSE")) return false;
        } else {
            char buf[32];
            int n = is_signed_cim(k.cim)
                ? snprintf(buf, sizeof buf, "%lld", (long long)(LONGLONG)k.num_val)
                : snprintf(buf, sizeof buf, "%llu", (unsigned long long)k.num_val);
            if (n < 0) return false;
            char16_t wbuf[32];
            size_t wn = (size_t)n < 32 ? (size_t)n : 31;
            for (size_t j = 0; j < wn; j++) wbuf[j] = (char16_t)(unsigned char)buf[j];
            if (!try_append_u16(out, wbuf, wn)) return false;
        }
    }
    return true;
}

static bool is_wmi_ident_first(char16_t c)
{
    return (c >= u'A' && c <= u'Z') || (c >= u'a' && c <= u'z') || c == u'_' || c >= 0x80;
}

static bool is_wmi_ident_char(char16_t c)
{
    return is_wmi_ident_first(c) || (c >= u'0' && c <= u'9');
}

static bool is_valid_wmi_ident(const std::u16string &s)
{
    if (s.empty() || !is_wmi_ident_first(s[0])) return false;
    for (size_t i = 1; i < s.size(); i++)
        if (!is_wmi_ident_char(s[i])) return false;
    return true;
}

static bool is_valid_wmi_server(const std::u16string &s)
{
    if (s.empty()) return false;
    for (char16_t c : s)
        if (c <= 0x20 || c == 0x7F) return false;
    return true;
}

static bool parse_key_list(const std::u16string &text, std::vector<path_key> &out, bool &singleton)
{
    out.clear();
    singleton = false;
    if (text.empty()) return true;
    size_t i = 0, n = text.size();
    auto ws = [&]() { while (i < n && (text[i] == u' ' || text[i] == u'\t')) i++; };

    if (text[0] == u'=') {
        i = 1; ws();
        if (i < n && text[i] == u'@') {
            i++; ws();
            if (i != n) return false;
            singleton = true;
            return true;
        }
        /* implied single key: Class="val" or Class=123 */
        path_key k;
        if (i >= n) return false;
        if (text[i] == u'"' || text[i] == u'\'') {
            char16_t q = text[i++];
            k.cim = CIM_STRING; k.quoted = true;
            while (i < n && text[i] != q) {
                if (text[i] == u'\\' && i + 1 < n) i++;
                k.str_val += text[i++];
            }
            if (i >= n || text[i] != q) return false;
            i++; ws();
            if (i != n) return false;
        } else {
            size_t s = i;
            while (i < n && text[i] != u' ' && text[i] != u'\t') i++;
            std::u16string v = text.substr(s, i - s);
            ws(); if (i != n || v.empty()) return false;
            if (ieq_u16(v, u"true") || ieq_u16(v, u"false")) {
                k.cim = CIM_BOOLEAN; k.num_val = ieq_u16(v, u"true") ? 1 : 0;
            } else {
                if (!parse_numeric_key(v, k)) return false;
            }
        }
        out.push_back(std::move(k));
        return true;
    }

    if (text[0] != u'.') return false;
    i = 1;
    while (i < n) {
        ws();
        size_t ns = i;
        while (i < n && text[i] != u'=' && text[i] != u' ' && text[i] != u'\t' && text[i] != u',') i++;
        std::u16string kname = text.substr(ns, i - ns);
        if (!is_valid_wmi_ident(kname) || i >= n || text[i] != u'=') return false;
        i++;
        if (i >= n || text[i] == u' ' || text[i] == u'\t') return false;
        path_key k; k.name = std::move(kname);
        if (text[i] == u'"' || text[i] == u'\'') {
            char16_t q = text[i++];
            k.cim = CIM_STRING; k.quoted = true;
            while (i < n && text[i] != q) {
                if (text[i] == u'\\' && i + 1 < n) i++;
                k.str_val += text[i++];
            }
            if (i >= n || text[i] != q) return false;
            i++;
        } else {
            size_t vs = i;
            while (i < n && text[i] != u',' && text[i] != u' ' && text[i] != u'\t') i++;
            std::u16string v = text.substr(vs, i - vs);
            if (v.empty()) return false;
            if (ieq_u16(v, u"true") || ieq_u16(v, u"false")) {
                k.cim = CIM_BOOLEAN; k.num_val = ieq_u16(v, u"true") ? 1 : 0;
            } else {
                if (!parse_numeric_key(v, k)) return false;
            }
        }
        out.push_back(std::move(k));
        ws();
        if (i < n) {
            if (text[i] != u',') return false;
            i++;
            if (i >= n) return false;
        }
    }
    return !out.empty();
}

struct path_scope {
    std::u16string cls;
    std::vector<path_key> keys;
    bool singleton = false;
};

class WbemDefPath;

class PathKeyList final : public tt::Com<PathKeyList, IWbemPathKeyList> {
    WbemDefPath *owner_;
    int scope_idx_;   /* -1 = main class keys, >= 0 = scope index */
    std::vector<path_key> *keys_locked();
    bool *singleton_locked();
    void lock();
    void unlock();
public:
    PathKeyList(WbemDefPath *owner, int scope_idx = -1);
    ~PathKeyList();

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IWbemPathKeyList }); }
    HRESULT WINAPI GetCount(ULONG *count) override;
    HRESULT WINAPI SetKey(LPCWSTR name, ULONG flags, ULONG cim_type, void *val) override;
    HRESULT WINAPI SetKey2(LPCWSTR name, ULONG flags, ULONG cim_type, VARIANT *val) override;
    HRESULT WINAPI GetKey(ULONG idx, ULONG flags, ULONG *name_len, LPWSTR name, ULONG *val_len, void *val, ULONG *cim_type) override;
    HRESULT WINAPI GetKey2(ULONG idx, ULONG flags, ULONG *name_len, LPWSTR name, VARIANT *val, ULONG *cim_type) override;
    HRESULT WINAPI RemoveKey(LPCWSTR name, ULONG flags) override;
    HRESULT WINAPI RemoveAllKeys(ULONG flags) override;
    HRESULT WINAPI MakeSingleton(BYTE set) override;
    HRESULT WINAPI GetInfo(ULONG req, ULONGLONG *resp) override;
    HRESULT WINAPI GetText(LONG flags, ULONG *len, LPWSTR text) override;
};

class WbemDefPath final : public tt::Com<WbemDefPath, IWbemPath> {
    friend class PathKeyList;
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    std::u16string orig_;
    std::u16string server_;
    bool has_server_ = false;
    std::vector<std::u16string> namespaces_;
    std::vector<path_scope> scopes_;
    std::u16string cls_;
    std::vector<path_key> keys_;
    bool singleton_ = false;
    tt::IUnknown *ftm_ = nullptr;

    void clear_locked()
    {
        orig_.clear(); server_.clear(); has_server_ = false;
        namespaces_.clear(); scopes_.clear(); cls_.clear(); keys_.clear(); singleton_ = false;
    }

    bool ns_text_locked(std::u16string &out) const noexcept
    {
        for (size_t i = 0; i < namespaces_.size(); i++) {
            if (i && !try_append_u16_lit(out, u"\\")) return false;
            if (!try_append_u16(out, namespaces_[i])) return false;
        }
        return true;
    }

    bool rel_text_locked(std::u16string &out) const noexcept
    {
        for (const auto &sc : scopes_) {
            if (!try_append_u16(out, sc.cls) ||
                !try_append_keys(out, sc.keys, sc.singleton) ||
                !try_append_u16_lit(out, u":"))
                return false;
        }
        if (!try_append_u16(out, cls_)) return false;
        if (!cls_.empty() && !try_append_keys(out, keys_, singleton_)) return false;
        return true;
    }

public:
    WbemDefPath() = default;
    ~WbemDefPath()
    {
        if (ftm_) ftm_->Release();
        pthread_mutex_destroy(&lock_);
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        const GUID *riid = tt_refiid_ptr(iid);
        if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
        *out = nullptr;
        if (!riid || !tt_mem_readable(riid, sizeof(GUID))) return E_INVALIDARG;
        if (*riid == IID_IMarshal_) {
            tt::IUnknown *ftm = __atomic_load_n(&ftm_, __ATOMIC_ACQUIRE);
            if (!ftm) {
                auto fn = (HRESULT (WINAPI *)(tt::IUnknown *, tt::IUnknown **))TT_CACHED_FN("ole32", "CoCreateFreeThreadedMarshaler");
                tt::IUnknown *created = nullptr;
                if (fn && SUCCEEDED(fn(static_cast<IWbemPath *>(this), &created)) && created) {
                    tt::IUnknown *expected = nullptr;
                    if (!__atomic_compare_exchange_n(&ftm_, &expected, created, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
                        created->Release();
                        ftm = expected;
                    } else {
                        ftm = created;
                    }
                }
            }
            if (ftm) return ftm->QueryInterface(*riid, out);
            return E_OUTOFMEMORY;
        }
        return qi(*riid, out, { &IID_IWbemPath });
    }

    HRESULT WINAPI SetText(ULONG mode, LPCWSTR path) override
    {
        if (!path || mode == 0 || (mode & ~0xFu) != 0) return WBEM_E_INVALID_PARAMETER;
        if ((mode & (WBEMPATH_CREATE_ACCEPT_RELATIVE | WBEMPATH_CREATE_ACCEPT_ABSOLUTE | WBEMPATH_CREATE_ACCEPT_ALL)) == 0)
            return WBEM_E_INVALID_PARAMETER;

        std::u16string s;
        if (!read_wstr_unbounded(path, s)) return WBEM_E_INVALID_PARAMETER;
        bool accept_all = (mode & WBEMPATH_CREATE_ACCEPT_ALL) != 0;
        bool accept_rel = (mode & WBEMPATH_CREATE_ACCEPT_RELATIVE) != 0;
        bool accept_abs = (mode & WBEMPATH_CREATE_ACCEPT_ABSOLUTE) != 0;
        bool single_ns = (mode & WBEMPATH_TREAT_SINGLE_IDENT_AS_NS) != 0;

        std::u16string server;
        bool has_server = false;
        std::vector<std::u16string> namespaces;
        std::u16string cls;
        std::vector<path_key> keys;
        bool singleton = false;

        size_t i = 0, n = s.size();
        bool leading_sep = false;
        if (n >= 2 && ((s[0] == u'\\' && s[1] == u'\\') || (s[0] == u'/' && s[1] == u'/'))) {
            has_server = true;
            i = 2;
            size_t ss = i;
            while (i < n && s[i] != u'\\' && s[i] != u'/' && s[i] != u':') i++;
            if (i < n && s[i] == u':') return WBEM_E_INVALID_PARAMETER;
            server = s.substr(ss, i - ss);
            if (!is_valid_wmi_server(server)) return WBEM_E_INVALID_PARAMETER;
            if (i < n) i++;
        } else if (n >= 1 && (s[0] == u'\\' || s[0] == u'/')) {
            /* reject mixed leading "/\" or "\/" */
            if (n >= 2 && (s[1] == u'\\' || s[1] == u'/') && s[0] != s[1]) {
                if (!accept_all) return WBEM_E_INVALID_PARAMETER;
            }
            if (accept_abs && !accept_rel && !accept_all) return WBEM_E_INVALID_PARAMETER;
            leading_sep = true;
            i = 1;
        }

        std::u16string rest = s.substr(i);
        /* find ':' or namespace separator before any '.', '=', '"', '\'' */
        size_t colon = std::u16string::npos;
        bool has_slash = false;
        bool has_key_sep = false;
        for (size_t k = 0; k < rest.size(); k++) {
            char16_t c = rest[k];
            if (c == u':') { colon = k; break; }
            if (c == u'.' || c == u'=' || c == u'"' || c == u'\'') { has_key_sep = true; break; }
            if (c == u'\\' || c == u'/') has_slash = true;
        }

        std::u16string ns_part, cls_part;
        if (colon != std::u16string::npos) {
            ns_part = rest.substr(0, colon);
            cls_part = rest.substr(colon + 1);
            if (cls_part.empty()) return WBEM_E_INVALID_PARAMETER;
        } else if (has_server || leading_sep || has_slash || (single_ns && !has_key_sep)) {
            ns_part = rest;
        } else {
            cls_part = rest;
        }

        /* split ns_part on '\' or '/' and validate each WMI identifier segment */
        if (!ns_part.empty()) {
            size_t p = 0;
            while (true) {
                size_t e = p;
                while (e < ns_part.size() && ns_part[e] != u'\\' && ns_part[e] != u'/') e++;
                std::u16string seg = ns_part.substr(p, e - p);
                if (!is_valid_wmi_ident(seg)) return WBEM_E_INVALID_PARAMETER;
                namespaces.push_back(std::move(seg));
                if (e >= ns_part.size()) break;
                p = e + 1;
            }
        }

        if (!cls_part.empty()) {
            size_t sep = cls_part.find_first_of(u".=");
            if (sep == std::u16string::npos) {
                if (!is_valid_wmi_ident(cls_part)) return WBEM_E_INVALID_PARAMETER;
                cls = cls_part;
            } else {
                cls = cls_part.substr(0, sep);
                if (!is_valid_wmi_ident(cls)) return WBEM_E_INVALID_PARAMETER;
                if (!parse_key_list(cls_part.substr(sep), keys, singleton))
                    return WBEM_E_INVALID_PARAMETER;
            }
        }

        pthread_mutex_lock(&lock_);
        clear_locked();
        orig_ = std::move(s);
        server_ = std::move(server);
        has_server_ = has_server;
        namespaces_ = std::move(namespaces);
        cls_ = std::move(cls);
        keys_ = std::move(keys);
        singleton_ = singleton;
        pthread_mutex_unlock(&lock_);
        /* Win11 26100 updates parsed state before returning WBEM_E_INVALID_PARAMETER (wave_1202). */
        if (accept_abs && !accept_rel && !accept_all && !has_server)
            return WBEM_E_INVALID_PARAMETER;
        return S_OK;
    }

    HRESULT WINAPI GetText(LONG flags, ULONG *len, LPWSTR text) override
    {
        if (!len || !tt_mem_writable(len, sizeof(ULONG))) return WBEM_E_INVALID_PARAMETER;
        if (*len > 0 && !text) return WBEM_E_INVALID_PARAMETER;
        pthread_mutex_lock(&lock_);
        std::u16string out;
        bool ok = true;
        if (flags == WBEMPATH_GET_ORIGINAL) {
            ok = try_append_u16(out, orig_);
        } else if (flags == WBEMPATH_GET_RELATIVE_ONLY) {
            ok = rel_text_locked(out);
        } else if (flags == WBEMPATH_GET_NAMESPACE_ONLY) {
            ok = ns_text_locked(out);
        } else if (flags == WBEMPATH_GET_SERVER_AND_NAMESPACE_ONLY) {
            std::u16string ns;
            ok = ns_text_locked(ns);
            if (ok && (has_server_ || !ns.empty())) {
                ok = try_append_u16_lit(out, u"\\\\") &&
                     (server_.empty() ? try_append_u16_lit(out, u".") : try_append_u16(out, server_)) &&
                     (ns.empty() || (try_append_u16_lit(out, u"\\") && try_append_u16(out, ns)));
            }
        } else if (flags == WBEMPATH_GET_SERVER_TOO) {
            std::u16string ns, rel;
            ok = ns_text_locked(ns) && rel_text_locked(rel);
            if (ok && (has_server_ || !ns.empty() || !rel.empty())) {
                if (has_server_ || !ns.empty()) {
                    ok = try_append_u16_lit(out, u"\\\\") &&
                         (server_.empty() ? try_append_u16_lit(out, u".") : try_append_u16(out, server_)) &&
                         (ns.empty() || (try_append_u16_lit(out, u"\\") && try_append_u16(out, ns))) &&
                         (rel.empty() || (try_append_u16_lit(out, u":") && try_append_u16(out, rel)));
                } else {
                    out = std::move(rel);
                }
            }
        } else {
            /* 0 or WBEMPATH_COMPRESSED */
            std::u16string ns, rel;
            ok = ns_text_locked(ns) && rel_text_locked(rel);
            if (ok) {
                if (!ns.empty() && !rel.empty()) {
                    out = std::move(ns);
                    ok = try_append_u16_lit(out, u":") && try_append_u16(out, rel);
                } else if (!ns.empty()) {
                    out = std::move(ns);
                } else {
                    out = std::move(rel);
                }
            }
        }
        pthread_mutex_unlock(&lock_);
        if (!ok) return WBEM_E_OUT_OF_MEMORY;
        return copy_out_u16(out, len, text);
    }

    HRESULT WINAPI GetInfo(ULONG req, ULONGLONG *resp) override
    {
        if (!resp || req != 0 || !tt_mem_writable(resp, sizeof(ULONGLONG))) return WBEM_E_INVALID_PARAMETER;
        pthread_mutex_lock(&lock_);
        ULONGLONG f = 0;
        if (has_server_) {
            f |= WBEMPATH_INFO_PATH_HAD_SERVER;
            if (server_.empty() || server_ == u".") f |= WBEMPATH_INFO_ANON_LOCAL_MACHINE;
            else f |= WBEMPATH_INFO_HAS_MACHINE_NAME;
        } else {
            f |= WBEMPATH_INFO_ANON_LOCAL_MACHINE;
        }
        if (!cls_.empty()) {
            f |= WBEMPATH_INFO_HAS_SUBSCOPES | WBEMPATH_INFO_V2_COMPLIANT | WBEMPATH_INFO_CIM_COMPLIANT;
            if (singleton_) {
                f |= WBEMPATH_INFO_IS_INST_REF | WBEMPATH_INFO_IS_SINGLETON | WBEMPATH_INFO_CONTAINS_SINGLETON;
            } else if (!keys_.empty()) {
                f |= WBEMPATH_INFO_IS_INST_REF;
                if (keys_.size() == 1 && keys_[0].name.empty()) f |= WBEMPATH_INFO_HAS_IMPLIED_KEY;
            } else {
                f |= WBEMPATH_INFO_IS_CLASS_REF;
            }
        } else {
            f |= WBEMPATH_INFO_SERVER_NAMESPACE_ONLY;
            if (has_server_ || !namespaces_.empty())
                f |= WBEMPATH_INFO_V1_COMPLIANT | WBEMPATH_INFO_V2_COMPLIANT | WBEMPATH_INFO_CIM_COMPLIANT;
        }
        pthread_mutex_unlock(&lock_);
        *resp = f;
        return S_OK;
    }

    HRESULT WINAPI SetServer(LPCWSTR name) override
    {
        std::u16string s;
        if (name && !read_wstr_unbounded(name, s)) return WBEM_E_INVALID_PARAMETER;
        pthread_mutex_lock(&lock_);
        if (!name) { server_.clear(); has_server_ = false; }
        else { server_ = std::move(s); has_server_ = true; }
        pthread_mutex_unlock(&lock_);
        return S_OK;
    }

    HRESULT WINAPI GetServer(ULONG *len, LPWSTR name) override
    {
        if (!len || !tt_mem_writable(len, sizeof(ULONG)) || (*len > 0 && !name)) return WBEM_E_INVALID_PARAMETER;
        pthread_mutex_lock(&lock_);
        if (!has_server_ && server_.empty()) { pthread_mutex_unlock(&lock_); return WBEM_E_NOT_AVAILABLE; }
        std::u16string s = server_;
        pthread_mutex_unlock(&lock_);
        return copy_out_u16(s, len, name);
    }

    HRESULT WINAPI GetNamespaceCount(ULONG *count) override
    {
        if (!count || !tt_mem_writable(count, sizeof(ULONG))) return WBEM_E_INVALID_PARAMETER;
        pthread_mutex_lock(&lock_);
        ULONG n = (ULONG)namespaces_.size();
        pthread_mutex_unlock(&lock_);
        *count = n;
        return S_OK;
    }

    HRESULT WINAPI SetNamespaceAt(ULONG idx, LPCWSTR name) override
    {
        std::u16string s;
        if (!name || !read_wstr_unbounded(name, s) || s.empty()) return WBEM_E_INVALID_PARAMETER;
        pthread_mutex_lock(&lock_);
        if (idx > namespaces_.size()) { pthread_mutex_unlock(&lock_); return WBEM_E_INVALID_PARAMETER; }
        if (!tt::try_vec_grow(namespaces_, namespaces_.size() + 1u)) { pthread_mutex_unlock(&lock_); return WBEM_E_OUT_OF_MEMORY; }
        if (idx == namespaces_.size()) namespaces_.push_back(std::move(s));
        else namespaces_.insert(namespaces_.begin() + (ptrdiff_t)idx, std::move(s));
        pthread_mutex_unlock(&lock_);
        return S_OK;
    }

    HRESULT WINAPI GetNamespaceAt(ULONG idx, ULONG *len, LPWSTR name) override
    {
        if (!len || !tt_mem_writable(len, sizeof(ULONG))) return WBEM_E_INVALID_PARAMETER;
        pthread_mutex_lock(&lock_);
        if (idx >= namespaces_.size()) { pthread_mutex_unlock(&lock_); return WBEM_E_INVALID_PARAMETER; }
        std::u16string s;
        bool ok = try_append_u16(s, namespaces_[idx]);
        pthread_mutex_unlock(&lock_);
        if (!ok) return WBEM_E_OUT_OF_MEMORY;
        return copy_out_u16(s, len, name);
    }

    HRESULT WINAPI RemoveNamespaceAt(ULONG idx) override
    {
        pthread_mutex_lock(&lock_);
        if (idx >= namespaces_.size()) { pthread_mutex_unlock(&lock_); return WBEM_E_INVALID_PARAMETER; }
        namespaces_.erase(namespaces_.begin() + (ptrdiff_t)idx);
        pthread_mutex_unlock(&lock_);
        return S_OK;
    }

    HRESULT WINAPI RemoveAllNamespaces() override
    {
        pthread_mutex_lock(&lock_);
        namespaces_.clear();
        pthread_mutex_unlock(&lock_);
        return S_OK;
    }

    HRESULT WINAPI GetScopeCount(ULONG *count) override
    {
        if (!count || !tt_mem_writable(count, sizeof(ULONG))) return WBEM_E_INVALID_PARAMETER;
        pthread_mutex_lock(&lock_);
        ULONG n = (ULONG)scopes_.size();
        pthread_mutex_unlock(&lock_);
        *count = n;
        return S_OK;
    }

    HRESULT WINAPI SetScope(ULONG idx, LPWSTR cls) override
    {
        std::u16string s;
        if (!cls || !read_wstr_unbounded(cls, s) || s.empty()) return WBEM_E_INVALID_PARAMETER;
        pthread_mutex_lock(&lock_);
        if (idx > scopes_.size()) { pthread_mutex_unlock(&lock_); return WBEM_E_INVALID_PARAMETER; }
        path_scope sc; sc.cls = std::move(s);
        if (idx == scopes_.size()) {
            if (!tt::try_vec_grow(scopes_, scopes_.size() + 1u)) { pthread_mutex_unlock(&lock_); return WBEM_E_OUT_OF_MEMORY; }
            scopes_.push_back(std::move(sc));
        } else {
            scopes_[idx] = std::move(sc);
        }
        pthread_mutex_unlock(&lock_);
        return S_OK;
    }

    HRESULT WINAPI SetScopeFromText(ULONG idx, LPWSTR text) override
    {
        std::u16string s;
        if (!text || !read_wstr_unbounded(text, s) || s.empty()) return WBEM_E_INVALID_PARAMETER;
        path_scope sc;
        size_t sep = s.find_first_of(u".=");
        if (sep == std::u16string::npos) {
            if (!is_valid_wmi_ident(s)) return WBEM_E_INVALID_PARAMETER;
            sc.cls = s;
        } else {
            sc.cls = s.substr(0, sep);
            if (!is_valid_wmi_ident(sc.cls)) return WBEM_E_INVALID_PARAMETER;
            if (!parse_key_list(s.substr(sep), sc.keys, sc.singleton)) return WBEM_E_INVALID_PARAMETER;
        }
        pthread_mutex_lock(&lock_);
        if (idx > scopes_.size()) { pthread_mutex_unlock(&lock_); return WBEM_E_INVALID_PARAMETER; }
        if (idx == scopes_.size()) {
            if (!tt::try_vec_grow(scopes_, scopes_.size() + 1u)) { pthread_mutex_unlock(&lock_); return WBEM_E_OUT_OF_MEMORY; }
            scopes_.push_back(std::move(sc));
        } else {
            scopes_[idx] = std::move(sc);
        }
        pthread_mutex_unlock(&lock_);
        return S_OK;
    }

    HRESULT WINAPI GetScope(ULONG idx, ULONG *cls_len, LPWSTR cls, IWbemPathKeyList **keys) override
    {
        if (cls_len && !tt_mem_writable(cls_len, sizeof(ULONG))) return WBEM_E_INVALID_PARAMETER;
        if (keys && !tt_mem_writable(keys, sizeof(*keys))) return WBEM_E_INVALID_PARAMETER;
        pthread_mutex_lock(&lock_);
        if (idx >= scopes_.size()) { pthread_mutex_unlock(&lock_); return WBEM_E_INVALID_PARAMETER; }
        std::u16string sc;
        bool ok = try_append_u16(sc, scopes_[idx].cls);
        pthread_mutex_unlock(&lock_);
        if (!ok) return WBEM_E_OUT_OF_MEMORY;
        if (cls_len) {
            HRESULT hr = copy_out_u16(sc, cls_len, cls);
            if (FAILED(hr)) return hr;
        }
        if (keys) {
            IWbemPathKeyList *kl = new (std::nothrow) PathKeyList(this, (int)idx);
            if (!kl) return WBEM_E_OUT_OF_MEMORY;
            if (!tt_poke_copy(keys, &kl, sizeof(kl))) { kl->Release(); return WBEM_E_INVALID_PARAMETER; }
        }
        return S_OK;
    }

    HRESULT WINAPI GetScopeAsText(ULONG idx, ULONG *len, LPWSTR text) override
    {
        if (!len || !tt_mem_writable(len, sizeof(ULONG))) return WBEM_E_INVALID_PARAMETER;
        pthread_mutex_lock(&lock_);
        if (idx >= scopes_.size()) { pthread_mutex_unlock(&lock_); return WBEM_E_INVALID_PARAMETER; }
        std::u16string s;
        bool ok = try_append_u16(s, scopes_[idx].cls) && try_append_keys(s, scopes_[idx].keys, scopes_[idx].singleton);
        pthread_mutex_unlock(&lock_);
        if (!ok) return WBEM_E_OUT_OF_MEMORY;
        return copy_out_u16(s, len, text);
    }

    HRESULT WINAPI RemoveScope(ULONG idx) override
    {
        pthread_mutex_lock(&lock_);
        if (idx >= scopes_.size()) { pthread_mutex_unlock(&lock_); return WBEM_E_INVALID_PARAMETER; }
        scopes_.erase(scopes_.begin() + (ptrdiff_t)idx);
        pthread_mutex_unlock(&lock_);
        return S_OK;
    }

    HRESULT WINAPI RemoveAllScopes() override
    {
        pthread_mutex_lock(&lock_);
        scopes_.clear();
        pthread_mutex_unlock(&lock_);
        return S_OK;
    }

    HRESULT WINAPI SetClassName(LPCWSTR name) override
    {
        std::u16string s;
        if (!name || !read_wstr_unbounded(name, s)) return WBEM_E_INVALID_PARAMETER;
        pthread_mutex_lock(&lock_);
        cls_ = std::move(s);
        pthread_mutex_unlock(&lock_);
        return S_OK;
    }

    HRESULT WINAPI GetClassName(ULONG *len, LPWSTR name) override
    {
        if (!len || !tt_mem_writable(len, sizeof(ULONG)) || (*len > 0 && !name)) return WBEM_E_INVALID_PARAMETER;
        pthread_mutex_lock(&lock_);
        std::u16string s = cls_;
        pthread_mutex_unlock(&lock_);
        if (s.empty()) return WBEM_E_INVALID_OBJECT_PATH;
        return copy_out_u16(s, len, name);
    }

    HRESULT WINAPI GetKeyList(IWbemPathKeyList **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return WBEM_E_INVALID_PARAMETER;
        *out = nullptr;
        pthread_mutex_lock(&lock_);
        bool has_cls = !cls_.empty();
        pthread_mutex_unlock(&lock_);
        if (!has_cls) return WBEM_E_INVALID_PARAMETER;
        IWbemPathKeyList *kl = new (std::nothrow) PathKeyList(this, -1);
        if (!kl) return WBEM_E_OUT_OF_MEMORY;
        if (!tt_poke_copy(out, &kl, sizeof(kl))) { kl->Release(); return WBEM_E_INVALID_PARAMETER; }
        return S_OK;
    }

    HRESULT WINAPI CreateClassPart(LONG flags, LPCWSTR name) override
    {
        std::u16string s;
        if (flags != 0 || !name || !read_wstr_unbounded(name, s) || s.empty()) return WBEM_E_INVALID_PARAMETER;
        pthread_mutex_lock(&lock_);
        cls_ = std::move(s);
        keys_.clear();
        singleton_ = false;
        pthread_mutex_unlock(&lock_);
        return S_OK;
    }

    HRESULT WINAPI DeleteClassPart(LONG flags) override
    {
        if (flags != 0) return WBEM_E_INVALID_PARAMETER;
        pthread_mutex_lock(&lock_);
        cls_.clear();
        keys_.clear();
        singleton_ = false;
        pthread_mutex_unlock(&lock_);
        return S_OK;
    }

    BOOL WINAPI IsRelative(LPWSTR machine, LPWSTR ns) override
    {
        std::u16string mach_s, ns_s;
        if (machine && !read_wstr_unbounded(machine, mach_s)) return FALSE;
        if (ns && !read_wstr_unbounded(ns, ns_s)) return FALSE;
        for (char16_t &c : ns_s) if (c == u'/') c = u'\\';
        pthread_mutex_lock(&lock_);
        bool ok = true;
        if (has_server_ && !server_.empty() && server_ != u".") {
            if (!machine || !ieq_u16(server_, mach_s)) ok = false;
        }
        if (ok && !namespaces_.empty()) {
            std::u16string mine;
            if (!ns_text_locked(mine) || !ieq_u16(mine, ns_s)) ok = false;
        }
        pthread_mutex_unlock(&lock_);
        return ok ? TRUE : FALSE;
    }

    BOOL WINAPI IsRelativeOrChild(LPWSTR machine, LPWSTR ns, LONG flags) override
    {
        (void)flags;
        std::u16string mach_s, ns_s;
        if (machine && !read_wstr_unbounded(machine, mach_s)) return FALSE;
        if (ns && !read_wstr_unbounded(ns, ns_s)) return FALSE;
        for (char16_t &c : ns_s) if (c == u'/') c = u'\\';
        pthread_mutex_lock(&lock_);
        bool ok = true;
        if (has_server_ && !server_.empty() && server_ != u".") {
            if (!machine || !ieq_u16(server_, mach_s)) ok = false;
        }
        if (ok && !namespaces_.empty()) {
            std::u16string mine;
            if (ns_s.empty() || !ns_text_locked(mine)) ok = false;
            else if (!ieq_u16(mine, ns_s)) {
                if (mine.size() <= ns_s.size() || mine[ns_s.size()] != u'\\' ||
                    !std::equal(ns_s.begin(), ns_s.end(), mine.begin(), [](char16_t a, char16_t b) {
                        if (a >= u'A' && a <= u'Z') a = (char16_t)(a + 32);
                        if (b >= u'A' && b <= u'Z') b = (char16_t)(b + 32);
                        return a == b;
                    }))
                    ok = false;
            }
        }
        pthread_mutex_unlock(&lock_);
        return ok ? TRUE : FALSE;
    }

    BOOL WINAPI IsLocal(LPCWSTR machine) override
    {
        if (!machine) return TRUE;
        std::u16string m;
        if (!read_wstr_unbounded(machine, m)) return FALSE;
        if (m.empty() || m == u"." || ieq_u16(m, u"localhost")) return TRUE;
        std::u16string host = u16(tt_fp::computer_name());
        return ieq_u16(m, host) ? TRUE : FALSE;
    }

    BOOL WINAPI IsSameClassName(LPCWSTR cls) override
    {
        std::u16string s;
        if (!cls || !read_wstr_unbounded(cls, s)) return FALSE;
        pthread_mutex_lock(&lock_);
        bool same = !cls_.empty() && ieq_u16(cls_, s);
        pthread_mutex_unlock(&lock_);
        return same ? TRUE : FALSE;
    }
};

PathKeyList::PathKeyList(WbemDefPath *owner, int scope_idx) : owner_(owner), scope_idx_(scope_idx) { owner_->AddRef(); }
PathKeyList::~PathKeyList() { owner_->Release(); }
void PathKeyList::lock() { pthread_mutex_lock(&owner_->lock_); }
void PathKeyList::unlock() { pthread_mutex_unlock(&owner_->lock_); }
std::vector<path_key> *PathKeyList::keys_locked()
{
    if (scope_idx_ < 0) return &owner_->keys_;
    if ((size_t)scope_idx_ >= owner_->scopes_.size()) return nullptr;
    return &owner_->scopes_[(size_t)scope_idx_].keys;
}
bool *PathKeyList::singleton_locked()
{
    if (scope_idx_ < 0) return &owner_->singleton_;
    if ((size_t)scope_idx_ >= owner_->scopes_.size()) return nullptr;
    return &owner_->scopes_[(size_t)scope_idx_].singleton;
}

HRESULT WINAPI PathKeyList::GetCount(ULONG *count)
{
    if (!count || !tt_mem_writable(count, sizeof(ULONG))) return WBEM_E_INVALID_PARAMETER;
    lock();
    auto *ks = keys_locked();
    ULONG n = ks ? (ULONG)ks->size() : 0;
    unlock();
    *count = n;
    return S_OK;
}

HRESULT WINAPI PathKeyList::SetKey(LPCWSTR name, ULONG flags, ULONG cim_type, void *val)
{
    if (flags != 0 || !val) return WBEM_E_INVALID_PARAMETER;
    path_key k;
    if (name && !read_wstr_unbounded(name, k.name)) return WBEM_E_INVALID_PARAMETER;
    k.cim = cim_type;
    switch (cim_type) {
    case CIM_STRING: case CIM_DATETIME: case CIM_REFERENCE:
        if (!read_wstr_unbounded((const WCHAR *)val, k.str_val)) return WBEM_E_INVALID_PARAMETER;
        k.quoted = true;
        break;
    case CIM_BOOLEAN: {
        USHORT b = 0;
        if (!tt_peek_copy(&b, val, 2)) return WBEM_E_INVALID_PARAMETER;
        k.num_val = b ? 1 : 0;
        break;
    }
    case CIM_UINT8: {
        BYTE b = 0;
        if (!tt_peek_copy(&b, val, 1)) return WBEM_E_INVALID_PARAMETER;
        k.num_val = b;
        break;
    }
    case CIM_SINT8: {
        int8_t b = 0;
        if (!tt_peek_copy(&b, val, 1)) return WBEM_E_INVALID_PARAMETER;
        k.num_val = (ULONGLONG)(LONGLONG)b;
        break;
    }
    case CIM_UINT16: {
        USHORT v = 0;
        if (!tt_peek_copy(&v, val, 2)) return WBEM_E_INVALID_PARAMETER;
        k.num_val = v;
        break;
    }
    case CIM_SINT16: {
        int16_t v = 0;
        if (!tt_peek_copy(&v, val, 2)) return WBEM_E_INVALID_PARAMETER;
        k.num_val = (ULONGLONG)(LONGLONG)v;
        break;
    }
    case CIM_UINT32: {
        DWORD v = 0;
        if (!tt_peek_copy(&v, val, 4)) return WBEM_E_INVALID_PARAMETER;
        k.num_val = v;
        break;
    }
    case CIM_SINT32: {
        int32_t v = 0;
        if (!tt_peek_copy(&v, val, 4)) return WBEM_E_INVALID_PARAMETER;
        k.num_val = (ULONGLONG)(LONGLONG)v;
        break;
    }
    case CIM_UINT64: case CIM_SINT64: {
        ULONGLONG v = 0;
        if (!tt_peek_copy(&v, val, 8)) return WBEM_E_INVALID_PARAMETER;
        k.num_val = v;
        break;
    }
    default:
        return WBEM_E_INVALID_PARAMETER;
    }
    lock();
    if (scope_idx_ < 0 && owner_->cls_.empty()) { unlock(); return WBEM_E_INVALID_PARAMETER; }
    auto *ks = keys_locked();
    if (!ks) { unlock(); return WBEM_E_FAILED; }
    *singleton_locked() = false;
    for (auto &ex : *ks) {
        if (ieq_u16(ex.name, k.name)) { ex = std::move(k); unlock(); return S_OK; }
    }
    ks->push_back(std::move(k));
    unlock();
    return S_OK;
}

HRESULT WINAPI PathKeyList::SetKey2(LPCWSTR name, ULONG flags, ULONG cim_type, VARIANT *val)
{
    if (flags != 0 || !val || !tt_mem_readable(val, sizeof(VARIANT))) return WBEM_E_INVALID_PARAMETER;
    path_key k;
    if (name && !read_wstr_unbounded(name, k.name)) return WBEM_E_INVALID_PARAMETER;
    VARIANT snap;
    if (!tt_probe_peek_copy(&snap, val, sizeof snap)) return WBEM_E_INVALID_PARAMETER;
    const void *first = nullptr;
    std::unordered_set<const void *> seen;
    while (snap.vt == (VT_VARIANT | VT_BYREF)) {
        const VARIANT *next = snap.pvarVal;
        if (!next) return WBEM_E_INVALID_PARAMETER;
        if (!first) {
            first = next;
        } else if (next == first || seen.find(next) != seen.end()) {
            return WBEM_E_INVALID_PARAMETER;
        } else {
            if (!tt::try_hash_insert_probe(seen)) return WBEM_E_OUT_OF_MEMORY;
            seen.insert(next);
        }
        if (!tt_probe_peek_copy(&snap, next, sizeof snap)) return WBEM_E_INVALID_PARAMETER;
    }
    VARTYPE base_vt = snap.vt & ~VT_BYREF;
    bool byref = (snap.vt & VT_BYREF) != 0;
    if (byref && !snap.byref) return WBEM_E_INVALID_PARAMETER;
    auto read_byref = [&](auto *dst) -> bool {
        return tt_peek_copy(dst, snap.byref, sizeof(*dst));
    };
    switch (base_vt) {
    case VT_BSTR: {
        BSTR bs = snap.bstrVal;
        if (byref && !read_byref(&bs)) return WBEM_E_INVALID_PARAMETER;
        k.cim = cim_type ? cim_type : (ULONG)CIM_STRING;
        if (bs && !read_wstr_unbounded(bs, k.str_val)) return WBEM_E_INVALID_PARAMETER;
        k.quoted = true;
        break;
    }
    case VT_BOOL: {
        VARIANT_BOOL bv = snap.boolVal;
        if (byref && !read_byref(&bv)) return WBEM_E_INVALID_PARAMETER;
        k.cim = cim_type ? cim_type : (ULONG)CIM_BOOLEAN;
        k.num_val = bv ? 1 : 0;
        break;
    }
    case VT_I1: {
        int8_t v = (int8_t)snap.cVal;
        if (byref && !read_byref(&v)) return WBEM_E_INVALID_PARAMETER;
        k.cim = cim_type ? cim_type : (ULONG)CIM_SINT8;
        k.num_val = (ULONGLONG)(LONGLONG)v;
        break;
    }
    case VT_UI1: {
        BYTE v = snap.bVal;
        if (byref && !read_byref(&v)) return WBEM_E_INVALID_PARAMETER;
        k.cim = cim_type ? cim_type : (ULONG)CIM_UINT8;
        k.num_val = v;
        break;
    }
    case VT_I2: {
        SHORT v = snap.iVal;
        if (byref && !read_byref(&v)) return WBEM_E_INVALID_PARAMETER;
        k.cim = cim_type ? cim_type : (ULONG)CIM_SINT16;
        k.num_val = (ULONGLONG)(LONGLONG)v;
        break;
    }
    case VT_UI2: {
        USHORT v = snap.uiVal;
        if (byref && !read_byref(&v)) return WBEM_E_INVALID_PARAMETER;
        k.cim = cim_type ? cim_type : (ULONG)CIM_UINT16;
        k.num_val = v;
        break;
    }
    case VT_I4: case VT_INT: {
        LONG v = snap.lVal;
        if (byref && !read_byref(&v)) return WBEM_E_INVALID_PARAMETER;
        k.cim = cim_type ? cim_type : (ULONG)CIM_SINT32;
        k.num_val = (ULONGLONG)(LONGLONG)v;
        break;
    }
    case VT_UI4: case VT_UINT: {
        ULONG v = snap.ulVal;
        if (byref && !read_byref(&v)) return WBEM_E_INVALID_PARAMETER;
        k.cim = cim_type ? cim_type : (ULONG)CIM_UINT32;
        k.num_val = v;
        break;
    }
    case VT_I8: {
        LONGLONG v = snap.llVal;
        if (byref && !read_byref(&v)) return WBEM_E_INVALID_PARAMETER;
        k.cim = cim_type ? cim_type : (ULONG)CIM_SINT64;
        k.num_val = (ULONGLONG)v;
        break;
    }
    case VT_UI8: {
        ULONGLONG v = snap.ullVal;
        if (byref && !read_byref(&v)) return WBEM_E_INVALID_PARAMETER;
        k.cim = cim_type ? cim_type : (ULONG)CIM_UINT64;
        k.num_val = v;
        break;
    }
    default:
        return WBEM_E_INVALID_PARAMETER;
    }
    lock();
    if (scope_idx_ < 0 && owner_->cls_.empty()) { unlock(); return WBEM_E_INVALID_PARAMETER; }
    auto *ks = keys_locked();
    if (!ks) { unlock(); return WBEM_E_FAILED; }
    *singleton_locked() = false;
    for (auto &ex : *ks) {
        if (ieq_u16(ex.name, k.name)) { ex = std::move(k); unlock(); return S_OK; }
    }
    ks->push_back(std::move(k));
    unlock();
    return S_OK;
}

HRESULT WINAPI PathKeyList::GetKey(ULONG idx, ULONG flags, ULONG *name_len, LPWSTR name, ULONG *val_len, void *val, ULONG *cim_type)
{
    if (flags != 0) return WBEM_E_INVALID_PARAMETER;
    if (cim_type && !tt_mem_writable(cim_type, sizeof(ULONG))) return WBEM_E_INVALID_PARAMETER;
    if (name_len && !tt_mem_writable(name_len, sizeof(ULONG))) return WBEM_E_INVALID_PARAMETER;
    if (val_len && !tt_mem_writable(val_len, sizeof(ULONG))) return WBEM_E_INVALID_PARAMETER;
    lock();
    auto *ks = keys_locked();
    if (!ks || idx >= ks->size()) { unlock(); return WBEM_E_INVALID_PARAMETER; }
    path_key k = (*ks)[idx];
    unlock();

    if (cim_type && !tt_poke_copy(cim_type, &k.cim, sizeof(k.cim))) return WBEM_E_INVALID_PARAMETER;
    if (name_len) {
        HRESULT hr = copy_out_u16(k.name, name_len, name);
        if (FAILED(hr)) return hr;
    }
    if (val_len) {
        ULONG vcap = 0;
        if (!tt_peek_copy(&vcap, val_len, sizeof(vcap))) return WBEM_E_INVALID_PARAMETER;
        if (vcap > 0 && !val) return WBEM_E_INVALID_PARAMETER;
        auto write_val = [&](const void *src, ULONG need) -> HRESULT {
            if (!val && vcap == 0) { return tt_poke_copy(val_len, &need, sizeof(need)) ? S_OK : WBEM_E_INVALID_PARAMETER; }
            if (vcap < need) { return tt_poke_copy(val_len, &need, sizeof(need)) ? WBEM_E_BUFFER_TOO_SMALL : WBEM_E_INVALID_PARAMETER; }
            if (!tt_poke_copy(val, src, need) || !tt_poke_copy(val_len, &need, sizeof(need))) return WBEM_E_INVALID_PARAMETER;
            return S_OK;
        };
        if (k.cim == CIM_STRING || k.cim == CIM_DATETIME || k.cim == CIM_REFERENCE || k.quoted) {
            return write_val(k.str_val.c_str(), (ULONG)((k.str_val.size() + 1) * sizeof(WCHAR)));
        } else if (k.cim == CIM_BOOLEAN) {
            USHORT b = k.num_val ? 0xFFFF : 0;
            return write_val(&b, 2);
        } else if (k.cim == CIM_UINT8 || k.cim == CIM_SINT8) {
            BYTE b = (BYTE)k.num_val;
            return write_val(&b, 1);
        } else if (k.cim == CIM_UINT16 || k.cim == CIM_SINT16) {
            USHORT w = (USHORT)k.num_val;
            return write_val(&w, 2);
        } else if (k.cim == CIM_UINT64 || k.cim == CIM_SINT64) {
            return write_val(&k.num_val, 8);
        } else {
            DWORD d = (DWORD)k.num_val;
            return write_val(&d, 4);
        }
    }
    return S_OK;
}

HRESULT WINAPI PathKeyList::GetKey2(ULONG idx, ULONG flags, ULONG *name_len, LPWSTR name, VARIANT *val, ULONG *cim_type)
{
    if (flags != 0 || !val || !tt_mem_writable(val, sizeof(VARIANT))) return WBEM_E_INVALID_PARAMETER;
    if (cim_type && !tt_mem_writable(cim_type, sizeof(ULONG))) return WBEM_E_INVALID_PARAMETER;
    if (name_len && !tt_mem_writable(name_len, sizeof(ULONG))) return WBEM_E_INVALID_PARAMETER;
    lock();
    auto *ks = keys_locked();
    if (!ks || idx >= ks->size()) { unlock(); return WBEM_E_INVALID_PARAMETER; }
    path_key k = (*ks)[idx];
    unlock();

    if (cim_type && !tt_poke_copy(cim_type, &k.cim, sizeof(k.cim))) return WBEM_E_INVALID_PARAMETER;
    if (name_len) {
        HRESULT hr = copy_out_u16(k.name, name_len, name);
        if (FAILED(hr)) return hr;
    }
    VARIANT out_v;
    tt_VariantInit(&out_v);
    if (k.cim == CIM_STRING || k.cim == CIM_DATETIME || k.cim == CIM_REFERENCE || k.quoted) {
        out_v.vt = VT_BSTR; out_v.bstrVal = bstr(k.str_val);
    } else if (k.cim == CIM_BOOLEAN) {
        out_v.vt = VT_BOOL; out_v.boolVal = k.num_val ? VARIANT_TRUE : VARIANT_FALSE;
    } else if (k.cim == CIM_SINT64) {
        out_v.vt = VT_BSTR; out_v.bstrVal = bstr_u8(std::to_string((LONGLONG)k.num_val));
    } else if (k.cim == CIM_UINT64) {
        out_v.vt = VT_BSTR; out_v.bstrVal = bstr_u8(std::to_string(k.num_val));
    } else {
        out_v.vt = VT_I4; out_v.lVal = (LONG)k.num_val;
    }
    if (!tt_poke_copy(val, &out_v, sizeof(out_v))) {
        if (out_v.vt == VT_BSTR && out_v.bstrVal) tt_SysFreeString(out_v.bstrVal);
        return WBEM_E_INVALID_PARAMETER;
    }
    return S_OK;
}

HRESULT WINAPI PathKeyList::RemoveKey(LPCWSTR name, ULONG flags)
{
    std::u16string key;
    if (flags != 0 || !name || !read_wstr_unbounded(name, key)) return WBEM_E_INVALID_PARAMETER;
    lock();
    auto *ks = keys_locked();
    if (!ks) { unlock(); return WBEM_E_FAILED; }
    for (auto it = ks->begin(); it != ks->end(); ++it) {
        if (ieq_u16(it->name, key)) { ks->erase(it); unlock(); return S_OK; }
    }
    unlock();
    return WBEM_E_NOT_FOUND;
}

HRESULT WINAPI PathKeyList::RemoveAllKeys(ULONG flags)
{
    if (flags != 0) return WBEM_E_INVALID_PARAMETER;
    lock();
    auto *ks = keys_locked();
    if (ks) ks->clear();
    if (auto *s = singleton_locked()) *s = false;
    unlock();
    return S_OK;
}

HRESULT WINAPI PathKeyList::MakeSingleton(BYTE set)
{
    lock();
    auto *ks = keys_locked();
    auto *sg = singleton_locked();
    if (!ks || !sg) { unlock(); return WBEM_E_FAILED; }
    *sg = (set != 0);
    if (*sg) ks->clear();
    unlock();
    return S_OK;
}

HRESULT WINAPI PathKeyList::GetInfo(ULONG req, ULONGLONG *resp)
{
    if (!resp || req != 0 || !tt_mem_writable(resp, sizeof(ULONGLONG))) return WBEM_E_INVALID_PARAMETER;
    lock();
    auto *ks = keys_locked();
    auto *sg = singleton_locked();
    ULONGLONG f = 0;
    if (sg && *sg) f |= WBEMPATH_INFO_IS_SINGLETON;
    if (ks && ks->size() == 1 && (*ks)[0].name.empty()) f |= WBEMPATH_INFO_HAS_IMPLIED_KEY;
    if (ks && ks->size() > 1) f |= WBEMPATH_INFO_IS_COMPOUND;
    unlock();
    *resp = f;
    return S_OK;
}

HRESULT WINAPI PathKeyList::GetText(LONG flags, ULONG *len, LPWSTR text)
{
    (void)flags;
    if (!len || !tt_mem_writable(len, sizeof(ULONG))) return WBEM_E_INVALID_PARAMETER;
    lock();
    auto *ks = keys_locked();
    auto *sg = singleton_locked();
    std::u16string s;
    if (sg && *sg) s = u"@";
    else if (ks) {
        for (size_t i = 0; i < ks->size(); i++) {
            if (i) s += u",";
            if (!(*ks)[i].name.empty()) s += (*ks)[i].name + u"=";
            if ((*ks)[i].cim == CIM_STRING || (*ks)[i].cim == CIM_DATETIME || (*ks)[i].cim == CIM_REFERENCE || (*ks)[i].quoted)
                s += u"\"" + escape_key_str((*ks)[i].str_val) + u"\"";
            else if ((*ks)[i].cim == CIM_BOOLEAN)
                s += (*ks)[i].num_val ? u"TRUE" : u"FALSE";
            else if (is_signed_cim((*ks)[i].cim))
                s += u16(std::to_string((LONGLONG)(*ks)[i].num_val));
            else
                s += u16(std::to_string((*ks)[i].num_val));
        }
    }
    unlock();
    return copy_out_u16(s, len, text);
}

/* ------------------------------------------------------------------ IWbemStatusCodeText */

static const char *wbem_error_text(HRESULT hr)
{
    switch ((ULONG)hr) {
    case 0x00000000: return "No error";
    case 0x00000001: return "False";
    case 0x00040004: return "Timed out";
    case 0x00040005: return "No more data";
    case 0x00040006: return "Operation cancelled";
    case 0x80041001: return "Generic failure";
    case 0x80041002: return "Not found";
    case 0x80041003: return "Access denied";
    case 0x80041004: return "Provider failure";
    case 0x80041005: return "Type mismatch";
    case 0x80041006: return "Out of memory";
    case 0x80041007: return "Invalid context";
    case 0x80041008: return "Invalid parameter";
    case 0x80041009: return "Not available";
    case 0x8004100a: return "Critical error";
    case 0x8004100c: return "Not supported";
    case 0x8004100e: return "Invalid namespace";
    case 0x8004100f: return "Invalid object";
    case 0x80041010: return "Invalid class";
    case 0x80041016: return "Invalid operation";
    case 0x80041017: return "Invalid query";
    case 0x80041018: return "Invalid query type";
    case 0x80041019: return "Already exists";
    case 0x80041021: return "Invalid syntax";
    case 0x80041023: return "Read only";
    case 0x80041030: return "System property";
    case 0x80041031: return "Invalid property";
    case 0x80041032: return "Call cancelled";
    case 0x8004103a: return "Invalid object path";
    case 0x8004103c: return "Buffer too small";
    case 0x80041055: return "Method not implemented";
    case 0x80041069: return "Timed out";
    case 0x80041072: return "Invalid handle request";
    default: return nullptr;
    }
}

class WbemStatusCodeText final : public tt::Com<WbemStatusCodeText, IWbemStatusCodeText> {
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IWbemStatusCodeText }); }
    HRESULT WINAPI GetErrorCodeText(HRESULT res, LCID lcid, LONG flags, BSTR *text) override
    {
        if (!text || !tt_mem_writable(text, sizeof(BSTR))) return WBEM_E_INVALID_PARAMETER;
        if (lcid != 0 || (flags & ~1L) != 0) return WBEM_E_INVALID_PARAMETER;
        const char *msg = wbem_error_text(res);
        char buf[64];
        if (!msg) { snprintf(buf, sizeof buf, "Error code: 0x%08x", (unsigned)res); msg = buf; }
        BSTR b = bstr_u8(msg);
        if (!b) return WBEM_E_OUT_OF_MEMORY;
        if (!tt_poke_copy(text, &b, sizeof(b))) { tt_SysFreeString(b); return WBEM_E_INVALID_PARAMETER; }
        return S_OK;
    }
    HRESULT WINAPI GetFacilityCodeText(HRESULT res, LCID lcid, LONG flags, BSTR *text) override
    {
        if (!text || !tt_mem_writable(text, sizeof(BSTR))) return WBEM_E_INVALID_PARAMETER;
        if (lcid != 0 || flags != 0) return WBEM_E_INVALID_PARAMETER;
        ULONG u = (ULONG)res;
        ULONG fac = (u >> 16) & 0x1fff;
        const char *msg = nullptr;
        if ((u >= 0x80041000u && u <= 0x80044fffu) || (u >= 0x00040001u && u <= 0x00040020u)) msg = "WMI";
        else if (fac == 0) msg = "General";
        else if (fac == 4) msg = "Interface";
        else if (fac == 7) msg = "Win32";
        else if (fac == 1) msg = "RPC";
        char buf[64];
        if (!msg) { snprintf(buf, sizeof buf, "Facility code: 0x%04x", (unsigned)fac); msg = buf; }
        BSTR b = bstr_u8(msg);
        if (!b) return WBEM_E_OUT_OF_MEMORY;
        if (!tt_poke_copy(text, &b, sizeof(b))) { tt_SysFreeString(b); return WBEM_E_INVALID_PARAMETER; }
        return S_OK;
    }
};

template <class T>
HRESULT create_wmiutils(const GUID &iid, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
    *out = nullptr;
    const GUID *riid = tt_refiid_ptr(iid);
    if (!riid || !tt_mem_readable(riid, sizeof(GUID))) return E_INVALIDARG;
    T *o = new (std::nothrow) T();
    if (!o) return E_OUTOFMEMORY;
    HRESULT hr = o->QueryInterface(*riid, out);
    o->Release();
    return hr;
}
} // anonymous namespace

TT_COM_CLASS(WbemDefPath, CLSID_WbemDefPath, create_wmiutils<WbemDefPath>)
TT_COM_CLASS(WbemStatusCode, CLSID_WbemStatusCode, create_wmiutils<WbemStatusCodeText>)

WINAPI HRESULT tt_com_builtin_class_object(const GUID &clsid, const GUID &iid, void **out);
static WINAPI HRESULT tt_wmiutils_DllGetClassObject(const GUID *clsid, const GUID *iid, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
    *out = nullptr;
    GUID c, i;
    if (!tt_probe_read_guid(clsid, &c) || !tt_probe_read_guid(iid, &i)) return E_INVALIDARG;
    if (!(c == CLSID_WbemDefPath) && !(c == CLSID_WbemStatusCode))
        return (HRESULT)0x80040111;   /* CLASS_E_CLASSNOTAVAILABLE */
    return tt_com_builtin_class_object(c, i, out);
}
static WINAPI HRESULT tt_wmiutils_DllCanUnloadNow(void) { return S_FALSE; }
static WINAPI HRESULT tt_wmiutils_DllRegisterServer(void) { return S_OK; }

TT_EXPORTS("wmiutils", wmiutils,
    { "DllGetClassObject", (void *)tt_wmiutils_DllGetClassObject },
    { "DllCanUnloadNow", (void *)tt_wmiutils_DllCanUnloadNow },
    { "DllRegisterServer", (void *)tt_wmiutils_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_wmiutils_DllRegisterServer })
