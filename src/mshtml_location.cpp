/*
 * MSHTML IHTMLLocation, IHTMLWindow2/5/6, and IHTMLStorage (localStorage / sessionStorage).
 * Modular counterpart to src/p2_web_mshtml_classes.cpp.
 */
#include "mshtml_internal.h"
#include "util/ascii.h"
#include "util/str_conv.h"
#include "util/com_box.h"

#include <cstring>
#include <new>
#include <pthread.h>
#include <unordered_map>
#include <utility>
#include <vector>

namespace tt_mshtml {

#define MSHTML_GUID(name, l, w1, w2, b0,b1,b2,b3,b4,b5,b6,b7) \
    static constexpr GUID name = { l, w1, w2, { b0,b1,b2,b3,b4,b5,b6,b7 } }

MSHTML_GUID(IID_IDispatch_loc,            0x00020400, 0x0000, 0x0000, 0xC0,0x00, 0x00,0x00,0x00,0x00,0x00,0x46);
MSHTML_GUID(IID_IHTMLDocument2_loc,       0x332C4425, 0x26CB, 0x11D0, 0xB4,0x83, 0x00,0xC0,0x4F,0xD9,0x01,0x19);
MSHTML_GUID(IID_IHTMLLocation_m,          0x163BB1E0, 0x6E00, 0x11CF, 0x83,0x7A, 0x48,0xDC,0x04,0xC1,0x00,0x00);
MSHTML_GUID(IID_IHTMLFramesCollection2_m, 0x332C4426, 0x26CB, 0x11D0, 0xB4,0x83, 0x00,0xC0,0x4F,0xD9,0x01,0x19);
MSHTML_GUID(IID_IHTMLWindow2_m,           0x332C4427, 0x26CB, 0x11D0, 0xB4,0x83, 0x00,0xC0,0x4F,0xD9,0x01,0x19);
MSHTML_GUID(IID_IHTMLWindow5_m,           0x3051040E, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
MSHTML_GUID(IID_IHTMLWindow6_m,           0x30510453, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
MSHTML_GUID(IID_IHTMLStorage_m,           0x30510474, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);

/* ================================================================== URL Parsing */

static const char16_t *default_port_for_scheme(const std::u16string &scheme_lo)
{
    if (scheme_lo == u"http" || scheme_lo == u"ws")   return u"80";
    if (scheme_lo == u"https" || scheme_lo == u"wss") return u"443";
    if (scheme_lo == u"ftp")                          return u"21";
    if (scheme_lo == u"gopher")                       return u"70";
    return nullptr;
}

static bool is_hierarchical_scheme(const std::u16string &scheme_lo)
{
    return scheme_lo == u"http" || scheme_lo == u"https" || scheme_lo == u"ftp" ||
           scheme_lo == u"ws" || scheme_lo == u"wss" || scheme_lo == u"gopher" ||
           scheme_lo == u"file";
}

MshtmlParsedUrl tt_mshtml_parse_url(const std::u16string &raw_url)
{
    MshtmlParsedUrl r;
    if (raw_url.empty()) {
        r.href     = u"about:blank";
        r.protocol = u"about:";
        r.pathname = u"blank";
        return r;
    }

    size_t colon = raw_url.find(u':');
    if (colon == std::u16string::npos || colon == 0) {
        r.href = raw_url;
        r.pathname = raw_url;
        return r;
    }

    std::u16string scheme = tt_u16_ascii_lower(raw_url.substr(0, colon));
    r.protocol = scheme + u":";
    std::u16string rest = raw_url.substr(colon + 1);

    /* Extract #hash and ?search first (hash always comes after search) */
    size_t hash_pos = rest.find(u'#');
    if (hash_pos != std::u16string::npos) {
        r.hash = rest.substr(hash_pos);
        r.has_hash = true;
        rest.resize(hash_pos);
    }
    size_t query_pos = rest.find(u'?');
    if (query_pos != std::u16string::npos) {
        r.search = rest.substr(query_pos);
        r.has_search = true;
        rest.resize(query_pos);
    }

    if (is_hierarchical_scheme(scheme) && rest.size() >= 2 && rest[0] == u'/' && rest[1] == u'/') {
        r.hierarchical = true;
        std::u16string after_slashes = rest.substr(2);
        std::u16string authority, path;
        if (scheme == u"file" && after_slashes.size() >= 2 &&
            ((after_slashes[0] >= u'A' && after_slashes[0] <= u'Z') ||
             (after_slashes[0] >= u'a' && after_slashes[0] <= u'z')) &&
            (after_slashes[1] == u':' || after_slashes[1] == u'|')) {
            /* Windows URLMoniker canonicalizes file:///C:/... to file://c:\... */
            path = u"/" + after_slashes;
            for (char16_t &ch : path) if (ch == u'\\') ch = u'/';
        } else {
            size_t path_pos = after_slashes.find(u'/');
            authority = (path_pos == std::u16string::npos) ? after_slashes : after_slashes.substr(0, path_pos);
            path = (path_pos == std::u16string::npos) ? std::u16string(u"/") : after_slashes.substr(path_pos);
        }

        /* Strip userinfo@ if present */
        size_t at_pos = authority.rfind(u'@');
        std::u16string hostport = (at_pos == std::u16string::npos) ? authority : authority.substr(at_pos + 1);

        std::u16string hostname, explicit_port;
        if (!hostport.empty() && hostport[0] == u'[') {
            size_t rb = hostport.find(u']');
            if (rb != std::u16string::npos) {
                hostname = hostport.substr(0, rb + 1);
                if (rb + 1 < hostport.size() && hostport[rb + 1] == u':')
                    explicit_port = hostport.substr(rb + 2);
            } else {
                hostname = hostport;
            }
        } else {
            size_t pcol = hostport.rfind(u':');
            if (pcol != std::u16string::npos) {
                hostname = hostport.substr(0, pcol);
                explicit_port = hostport.substr(pcol + 1);
            } else {
                hostname = hostport;
            }
        }
        hostname = tt_u16_ascii_lower(hostname);

        const char16_t *def_port = default_port_for_scheme(scheme);
        std::u16string eff_port = !explicit_port.empty() ? explicit_port : (def_port ? std::u16string(def_port) : std::u16string());

        if (!hostname.empty()) {
            r.has_host = true;
            r.hostname = hostname;
            if (!eff_port.empty()) {
                r.has_port = true;
                r.port = eff_port;
                r.host = hostname + u":" + eff_port;
            } else {
                r.host = hostname;
            }
        }

        /* IE11/Win11 IHTMLLocation::get_pathname strips the single leading '/' on hierarchical URLs */
        r.pathname = (!path.empty() && path[0] == u'/') ? path.substr(1) : path;

        /* Reconstruct canonical href (omitting default port unless explicitly non-default) */
        std::u16string href_auth = authority;
        if (at_pos != std::u16string::npos) {
            href_auth = authority.substr(0, at_pos + 1) + hostname;
        } else {
            href_auth = hostname;
        }
        if (!explicit_port.empty() && (!def_port || explicit_port != def_port)) {
            href_auth += u":" + explicit_port;
        }
        r.href = r.protocol + u"//" + href_auth + path;
        if (r.has_search) r.href += r.search;
        if (r.has_hash)   r.href += r.hash;
        return r;
    }

    /* Non-hierarchical URL (about:, javascript:, etc.) */
    r.pathname = rest;
    r.href = r.protocol + rest;
    if (r.has_search) r.href += r.search;
    if (r.has_hash)   r.href += r.hash;
    return r;
}

std::u16string tt_mshtml_storage_origin_key(const std::u16string &raw_url)
{
    MshtmlParsedUrl p = tt_mshtml_parse_url(raw_url);
    std::u16string scheme = p.protocol;
    if (!scheme.empty() && scheme.back() == u':') scheme.pop_back();
    /* IE/Win11 shares WebStorage between http and https on the same domain */
    if (scheme == u"https") scheme = u"http";
    return scheme + u"://" + p.hostname;
}

static bool is_valid_port_str(const std::u16string &s)
{
    if (s.empty() || s.size() > 5) return false;
    uint32_t v = 0;
    for (char16_t c : s) {
        if (c < u'0' || c > u'9') return false;
        v = v * 10u + (uint32_t)(c - u'0');
        if (v > 65535u) return false;
    }
    return true;
}

static std::u16string rebuild_url(const MshtmlParsedUrl &p)
{
    if (p.hierarchical) {
        std::u16string scheme = p.protocol;
        if (!scheme.empty() && scheme.back() == u':') scheme.pop_back();
        const char16_t *def_port = default_port_for_scheme(scheme);
        std::u16string u = p.protocol + u"//";
        if (p.has_host) {
            u += p.hostname;
            if (p.has_port && !p.port.empty() && (!def_port || p.port != def_port))
                u += u":" + p.port;
        }
        u += u"/";
        if (!p.pathname.empty() && p.pathname[0] == u'/')
            u += p.pathname.substr(1);
        else
            u += p.pathname;
        if (p.has_search) u += p.search;
        if (p.has_hash)   u += p.hash;
        return u;
    }
    std::u16string u = p.protocol + p.pathname;
    if (p.has_search) u += p.search;
    if (p.has_hash)   u += p.hash;
    return u;
}

static bool read_bstr_safe(BSTR b, std::u16string &out)
{
    out.clear();
    if (!b) return true;
    return tt_read_guest_wstr(reinterpret_cast<const WCHAR *>(b), out, 65536);
}

/* ================================================================== IHTMLLocation */

struct IHTMLLocation_m : IDispatch {
    virtual HRESULT WINAPI put_href(BSTR v) = 0;
    virtual HRESULT WINAPI get_href(BSTR *p) = 0;
    virtual HRESULT WINAPI put_protocol(BSTR v) = 0;
    virtual HRESULT WINAPI get_protocol(BSTR *p) = 0;
    virtual HRESULT WINAPI put_host(BSTR v) = 0;
    virtual HRESULT WINAPI get_host(BSTR *p) = 0;
    virtual HRESULT WINAPI put_hostname(BSTR v) = 0;
    virtual HRESULT WINAPI get_hostname(BSTR *p) = 0;
    virtual HRESULT WINAPI put_port(BSTR v) = 0;
    virtual HRESULT WINAPI get_port(BSTR *p) = 0;
    virtual HRESULT WINAPI put_pathname(BSTR v) = 0;
    virtual HRESULT WINAPI get_pathname(BSTR *p) = 0;
    virtual HRESULT WINAPI put_search(BSTR v) = 0;
    virtual HRESULT WINAPI get_search(BSTR *p) = 0;
    virtual HRESULT WINAPI put_hash(BSTR v) = 0;
    virtual HRESULT WINAPI get_hash(BSTR *p) = 0;
    virtual HRESULT WINAPI reload(VARIANT_BOOL flag) = 0;
    virtual HRESULT WINAPI replace(BSTR bstr) = 0;
    virtual HRESULT WINAPI assign(BSTR bstr) = 0;
    virtual HRESULT WINAPI toString(BSTR *String) = 0;
};

class HtmlLocationObj final : public IHTMLLocation_m {
    LONG refs_ = 1;
    IMshtmlDocumentHost *host_;

    MshtmlParsedUrl current() const { return tt_mshtml_parse_url(host_->host_get_url()); }

    ~HtmlLocationObj()
    {
        if (host_) host_->host_release();
    }

public:
    explicit HtmlLocationObj(IMshtmlDocumentHost *host) : host_(host)
    {
        if (host_) host_->host_addref();
    }

    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        HRESULT err = E_NOINTERFACE;
        GUID giid{};
        if (!mshtml_probe_qi(tt_refiid_ptr(riid), ppv, &giid, &err)) return err;
        if (giid == IID_IUnknown || giid == IID_IDispatch_loc || giid == IID_IHTMLLocation_m) {
            AddRef(); *ppv = static_cast<IHTMLLocation_m *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (r == 0) delete this;
        return (ULONG)r;
    }

    /* IDispatch */
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override
    {
        if (!n || !tt_mem_writable(n, sizeof(UINT))) return E_POINTER;
        *n = 0;
        return S_OK;
    }
    HRESULT WINAPI GetTypeInfo(UINT, LCID, ::ITypeInfo **ti) override
    {
        if (ti && tt_mem_writable(ti, sizeof(void *))) *ti = nullptr;
        return E_NOTIMPL;
    }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT cNames, LCID, DISPID *ids) override
    {
        if (!names || !ids || cNames == 0 || cNames > 32) return E_INVALIDARG;
        if (!tt_mem_readable(names, (size_t)cNames * sizeof(WCHAR *)) ||
            !tt_mem_writable(ids, (size_t)cNames * sizeof(DISPID))) return E_POINTER;
        for (UINT i = 0; i < cNames; i++) ids[i] = -1;
        std::u16string nm;
        if (!tt_read_guest_wstr(names[0], nm, 128)) return DISP_E_UNKNOWNNAME;
        struct Entry { const char *k; DISPID id; };
        static const Entry kMap[] = {
            { "href", 0 }, { "protocol", 1 }, { "host", 2 }, { "hostname", 3 },
            { "port", 4 }, { "pathname", 5 }, { "search", 6 }, { "hash", 7 },
            { "reload", 8 }, { "replace", 9 }, { "assign", 10 }, { "toString", 11 },
        };
        for (const auto &e : kMap) {
            if (tt_u16_ascii_ieq(nm, e.k)) {
                ids[0] = e.id;
                return (cNames == 1) ? S_OK : DISP_E_UNKNOWNNAME;
            }
        }
        return DISP_E_UNKNOWNNAME;
    }
    HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID, WORD flags, DISPPARAMS *dp,
                          VARIANT *res, EXCEPINFO *, UINT *) override
    {
        if (res && !tt_mem_writable(res, sizeof(VARIANT))) return E_POINTER;
        if (res) tt_VariantInit(res);
        if ((flags & (1 /* DISPATCH_METHOD */ | 2 /* DISPATCH_PROPERTYGET */)) && id >= 0 && id <= 11 && id != 8 && id != 9 && id != 10) {
            BSTR b = nullptr;
            HRESULT hr = DISP_E_MEMBERNOTFOUND;
            switch (id) {
            case 0:  hr = get_href(&b); break;
            case 1:  hr = get_protocol(&b); break;
            case 2:  hr = get_host(&b); break;
            case 3:  hr = get_hostname(&b); break;
            case 4:  hr = get_port(&b); break;
            case 5:  hr = get_pathname(&b); break;
            case 6:  hr = get_search(&b); break;
            case 7:  hr = get_hash(&b); break;
            case 11: hr = toString(&b); break;
            default: break;
            }
            if (hr >= 0 && res) {
                res->vt = VT_BSTR;
                res->bstrVal = b;
            } else if (b) {
                tt_SysFreeString(b);
            }
            return hr;
        }
        if ((flags & 4 /* DISPATCH_PROPERTYPUT */) && dp && tt_mem_readable(dp, sizeof(DISPPARAMS)) && dp->cArgs >= 1) {
            if (!dp->rgvarg || !tt_mem_readable(dp->rgvarg, sizeof(VARIANT))) return E_POINTER;
            VARIANT v{};
            memcpy(&v, &dp->rgvarg[0], sizeof(v));
            BSTR b = (v.vt == VT_BSTR) ? v.bstrVal : nullptr;
            switch (id) {
            case 0: return put_href(b);
            case 1: return put_protocol(b);
            case 2: return put_host(b);
            case 3: return put_hostname(b);
            case 4: return put_port(b);
            case 5: return put_pathname(b);
            case 6: return put_search(b);
            case 7: return put_hash(b);
            default: break;
            }
        }
        return DISP_E_MEMBERNOTFOUND;
    }

    /* IHTMLLocation */
    HRESULT WINAPI put_href(BSTR v) override
    {
        std::u16string s;
        if (!read_bstr_safe(v, s)) return E_INVALIDARG;
        if (s.empty()) return S_OK;
        MshtmlParsedUrl p = tt_mshtml_parse_url(s);
        host_->host_set_url(p.href);
        return S_OK;
    }
    HRESULT WINAPI get_href(BSTR *p) override
    {
        MshtmlParsedUrl u = current();
        return mshtml_alloc_bstr(u.href, p);
    }
    HRESULT WINAPI put_protocol(BSTR v) override
    {
        std::u16string s;
        if (!read_bstr_safe(v, s)) return E_INVALIDARG;
        if (s.empty()) return E_INVALIDARG;
        s = tt_u16_ascii_lower(s);
        if (s.back() != u':') s.push_back(u':');
        MshtmlParsedUrl u = current();
        u.protocol = s;
        host_->host_set_url(rebuild_url(u));
        return S_OK;
    }
    HRESULT WINAPI get_protocol(BSTR *p) override
    {
        MshtmlParsedUrl u = current();
        return mshtml_alloc_bstr(u.protocol, p);
    }
    HRESULT WINAPI put_host(BSTR v) override
    {
        std::u16string s;
        if (!read_bstr_safe(v, s)) return E_INVALIDARG;
        MshtmlParsedUrl u = current();
        if (!u.has_host) return E_FAIL;
        size_t col = s.rfind(u':');
        if (col != std::u16string::npos && (s.empty() || s[0] != u'[' || s.find(u']') < col)) {
            std::u16string port_part = s.substr(col + 1);
            if (!port_part.empty() && !is_valid_port_str(port_part)) return E_INVALIDARG;
            u.hostname = tt_u16_ascii_lower(s.substr(0, col));
            u.port = std::move(port_part);
            u.has_port = !u.port.empty();
        } else {
            u.hostname = tt_u16_ascii_lower(s);
            u.port.clear();
            u.has_port = false;
        }
        host_->host_set_url(rebuild_url(u));
        return S_OK;
    }
    HRESULT WINAPI get_host(BSTR *p) override
    {
        MshtmlParsedUrl u = current();
        return mshtml_alloc_bstr_opt(u.host, u.has_host, p);
    }
    HRESULT WINAPI put_hostname(BSTR v) override
    {
        std::u16string s;
        if (!read_bstr_safe(v, s)) return E_INVALIDARG;
        MshtmlParsedUrl u = current();
        if (!u.has_host) return E_FAIL;
        u.hostname = tt_u16_ascii_lower(s);
        host_->host_set_url(rebuild_url(u));
        return S_OK;
    }
    HRESULT WINAPI get_hostname(BSTR *p) override
    {
        MshtmlParsedUrl u = current();
        return mshtml_alloc_bstr_opt(u.hostname, u.has_host, p);
    }
    HRESULT WINAPI put_port(BSTR v) override
    {
        std::u16string s;
        if (!read_bstr_safe(v, s)) return E_INVALIDARG;
        if (!s.empty() && !is_valid_port_str(s)) return E_INVALIDARG;
        MshtmlParsedUrl u = current();
        if (!u.has_host) return E_FAIL;
        u.port = s;
        u.has_port = !s.empty();
        host_->host_set_url(rebuild_url(u));
        return S_OK;
    }
    HRESULT WINAPI get_port(BSTR *p) override
    {
        MshtmlParsedUrl u = current();
        return mshtml_alloc_bstr_opt(u.port, u.has_port, p);
    }
    HRESULT WINAPI put_pathname(BSTR v) override
    {
        std::u16string s;
        if (!read_bstr_safe(v, s)) return E_INVALIDARG;
        MshtmlParsedUrl u = current();
        u.pathname = (!s.empty() && s[0] == u'/' && u.hierarchical) ? s.substr(1) : s;
        host_->host_set_url(rebuild_url(u));
        return S_OK;
    }
    HRESULT WINAPI get_pathname(BSTR *p) override
    {
        MshtmlParsedUrl u = current();
        return mshtml_alloc_bstr(u.pathname, p);
    }
    HRESULT WINAPI put_search(BSTR v) override
    {
        std::u16string s;
        if (!read_bstr_safe(v, s)) return E_INVALIDARG;
        MshtmlParsedUrl u = current();
        if (s.empty()) {
            u.search.clear();
            u.has_search = false;
        } else {
            u.search = (s[0] == u'?') ? s : (std::u16string(u"?") + s);
            u.has_search = true;
        }
        host_->host_set_url(rebuild_url(u));
        return S_OK;
    }
    HRESULT WINAPI get_search(BSTR *p) override
    {
        MshtmlParsedUrl u = current();
        return mshtml_alloc_bstr_opt(u.search, u.has_search, p);
    }
    HRESULT WINAPI put_hash(BSTR v) override
    {
        std::u16string s;
        if (!read_bstr_safe(v, s)) return E_INVALIDARG;
        MshtmlParsedUrl u = current();
        if (s.empty()) {
            u.hash.clear();
            u.has_hash = false;
        } else {
            u.hash = (s[0] == u'#') ? s : (std::u16string(u"#") + s);
            u.has_hash = true;
        }
        host_->host_set_url(rebuild_url(u));
        return S_OK;
    }
    HRESULT WINAPI get_hash(BSTR *p) override
    {
        MshtmlParsedUrl u = current();
        return mshtml_alloc_bstr_opt(u.hash, u.has_hash, p);
    }
    HRESULT WINAPI reload(VARIANT_BOOL) override
    {
        host_->host_fire_readystate_notify();
        return S_OK;
    }
    HRESULT WINAPI replace(BSTR bstr) override { return put_href(bstr); }
    HRESULT WINAPI assign(BSTR bstr) override  { return put_href(bstr); }
    HRESULT WINAPI toString(BSTR *String) override { return get_href(String); }
};

HRESULT tt_mshtml_create_location(IMshtmlDocumentHost *host, const GUID &iid, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
    *ppv = nullptr;
    if (!host) return E_INVALIDARG;
    auto *obj = new (std::nothrow) HtmlLocationObj(host);
    if (!obj) return E_OUTOFMEMORY;
    HRESULT hr = obj->QueryInterface(iid, ppv);
    obj->Release();
    return hr;
}

/* ================================================================== IHTMLStorage (localStorage / sessionStorage) */

struct IHTMLStorage_m : IDispatch {
    virtual HRESULT WINAPI get_length(LONG *p) = 0;
    virtual HRESULT WINAPI get_remainingSpace(LONG *p) = 0;
    virtual HRESULT WINAPI key(LONG lIndex, BSTR *pbstr) = 0;
    virtual HRESULT WINAPI getItem(BSTR bstrKey, VARIANT *pvar) = 0;
    virtual HRESULT WINAPI setItem(BSTR bstrKey, BSTR bstrValue) = 0;
    virtual HRESULT WINAPI removeItem(BSTR bstrKey) = 0;
    virtual HRESULT WINAPI clear() = 0;
};

struct StorageBucket {
    std::vector<std::pair<std::u16string, std::u16string>> entries;
};

static constexpr LONG kMaxStorageSpace = 5000000;
static pthread_mutex_t g_storage_mu = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<std::u16string, StorageBucket> g_local_storage;
static std::unordered_map<std::u16string, StorageBucket> g_session_storage;

class HtmlStorageObj final : public IHTMLStorage_m {
    LONG refs_ = 1;
    std::u16string origin_;
    bool is_local_;

    std::unordered_map<std::u16string, StorageBucket> &store_map() const
    {
        return is_local_ ? g_local_storage : g_session_storage;
    }

    ~HtmlStorageObj() = default;

public:
    HtmlStorageObj(std::u16string origin, bool is_local)
        : origin_(std::move(origin)), is_local_(is_local) {}

    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        HRESULT err = E_NOINTERFACE;
        GUID giid{};
        if (!mshtml_probe_qi(tt_refiid_ptr(riid), ppv, &giid, &err)) return err;
        if (giid == IID_IUnknown || giid == IID_IDispatch_loc || giid == IID_IHTMLStorage_m) {
            AddRef(); *ppv = static_cast<IHTMLStorage_m *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (r == 0) delete this;
        return (ULONG)r;
    }

    HRESULT WINAPI GetTypeInfoCount(UINT *n) override
    {
        if (!n || !tt_mem_writable(n, sizeof(UINT))) return E_POINTER;
        *n = 0;
        return S_OK;
    }
    HRESULT WINAPI GetTypeInfo(UINT, LCID, ::ITypeInfo **ti) override
    {
        if (ti && tt_mem_writable(ti, sizeof(void *))) *ti = nullptr;
        return E_NOTIMPL;
    }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT cNames, LCID, DISPID *ids) override
    {
        if (!names || !ids || cNames == 0 || cNames > 32) return E_INVALIDARG;
        if (!tt_mem_readable(names, (size_t)cNames * sizeof(WCHAR *)) ||
            !tt_mem_writable(ids, (size_t)cNames * sizeof(DISPID))) return E_POINTER;
        for (UINT i = 0; i < cNames; i++) ids[i] = -1;
        return DISP_E_UNKNOWNNAME;
    }
    HRESULT WINAPI Invoke(DISPID, const GUID &, LCID, WORD, DISPPARAMS *, VARIANT *res, EXCEPINFO *, UINT *) override
    {
        if (res && tt_mem_writable(res, sizeof(VARIANT))) tt_VariantInit(res);
        return DISP_E_MEMBERNOTFOUND;
    }

    HRESULT WINAPI get_length(LONG *p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER;
        *p = 0;
        tt::ScopedLock l(g_storage_mu);
        auto &m = store_map();
        auto it = m.find(origin_);
        if (it != m.end()) *p = (LONG)it->second.entries.size();
        return S_OK;
    }

    HRESULT WINAPI get_remainingSpace(LONG *p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER;
        *p = kMaxStorageSpace;
        tt::ScopedLock l(g_storage_mu);
        auto &m = store_map();
        auto it = m.find(origin_);
        if (it != m.end()) {
            size_t used = 0;
            for (const auto &kv : it->second.entries) used += kv.first.size() + kv.second.size();
            *p = (used >= (size_t)kMaxStorageSpace) ? 0 : (LONG)(kMaxStorageSpace - used);
        }
        return S_OK;
    }

    HRESULT WINAPI key(LONG lIndex, BSTR *pbstr) override
    {
        if (!pbstr || !tt_mem_writable(pbstr, sizeof(BSTR))) return E_POINTER;
        *pbstr = nullptr;
        if (lIndex < 0) return E_INVALIDARG;
        std::u16string out;
        {
            tt::ScopedLock l(g_storage_mu);
            auto &m = store_map();
            auto it = m.find(origin_);
            if (it == m.end() || (size_t)lIndex >= it->second.entries.size())
                return E_INVALIDARG;
            out = it->second.entries[(size_t)lIndex].first;
        }
        return mshtml_alloc_bstr(out, pbstr);
    }

    HRESULT WINAPI getItem(BSTR bstrKey, VARIANT *pvar) override
    {
        if (!pvar || !tt_mem_writable(pvar, sizeof(VARIANT))) return E_POINTER;
        tt_VariantInit(pvar);
        std::u16string k;
        if (!read_bstr_safe(bstrKey, k)) return E_INVALIDARG;
        std::u16string val;
        bool found = false;
        {
            tt::ScopedLock l(g_storage_mu);
            auto &m = store_map();
            auto it = m.find(origin_);
            if (it != m.end()) {
                for (const auto &kv : it->second.entries) {
                    if (kv.first == k) { val = kv.second; found = true; break; }
                }
            }
        }
        tt_VariantInit(pvar);
        if (!found) {
            pvar->vt = VT_NULL;
            return S_OK;
        }
        BSTR b = tt_SysAllocStringLen(reinterpret_cast<const WCHAR *>(val.c_str()), (UINT)val.size());
        if (!b) return E_OUTOFMEMORY;
        pvar->vt = VT_BSTR;
        pvar->bstrVal = b;
        return S_OK;
    }

    HRESULT WINAPI setItem(BSTR bstrKey, BSTR bstrValue) override
    {
        std::u16string k, v;
        if (!read_bstr_safe(bstrKey, k) || !read_bstr_safe(bstrValue, v)) return E_INVALIDARG;
        tt::ScopedLock l(g_storage_mu);
        auto &m = store_map();
        auto it = m.find(origin_);
        size_t used = 0;
        if (it != m.end()) {
            for (const auto &kv : it->second.entries) used += kv.first.size() + kv.second.size();
            for (auto &kv : it->second.entries) {
                if (kv.first == k) {
                    if (v.size() > (size_t)kMaxStorageSpace || used - kv.second.size() > (size_t)kMaxStorageSpace - v.size())
                        return E_OUTOFMEMORY;
                    kv.second = std::move(v);
                    return S_OK;
                }
            }
        }
        if (k.size() > (size_t)kMaxStorageSpace || v.size() > (size_t)kMaxStorageSpace - k.size() ||
            used > (size_t)kMaxStorageSpace - k.size() - v.size())
            return E_OUTOFMEMORY;
        m[origin_].entries.emplace_back(std::move(k), std::move(v));
        return S_OK;
    }

    HRESULT WINAPI removeItem(BSTR bstrKey) override
    {
        std::u16string k;
        if (!read_bstr_safe(bstrKey, k)) return E_INVALIDARG;
        tt::ScopedLock l(g_storage_mu);
        auto &m = store_map();
        auto it = m.find(origin_);
        if (it != m.end()) {
            auto &vec = it->second.entries;
            for (size_t i = 0; i < vec.size(); i++) {
                if (vec[i].first == k) {
                    vec.erase(vec.begin() + (long)i);
                    break;
                }
            }
            if (vec.empty()) m.erase(it);
        }
        return S_OK;
    }

    HRESULT WINAPI clear() override
    {
        tt::ScopedLock l(g_storage_mu);
        auto &m = store_map();
        auto it = m.find(origin_);
        if (it != m.end()) m.erase(it);
        return S_OK;
    }
};

/* ================================================================== IHTMLWindow2 / 5 / 6 */

struct IHTMLFramesCollection2_m : IDispatch {
    virtual HRESULT WINAPI item(VARIANT *pvarIndex, VARIANT *pvarResult) = 0;
    virtual HRESULT WINAPI get_length(LONG *p) = 0;
};

struct IHTMLWindow2_m : IHTMLFramesCollection2_m {
    virtual HRESULT WINAPI get_frames(IHTMLFramesCollection2_m **p) = 0;
    virtual HRESULT WINAPI put_defaultStatus(BSTR v) = 0;
    virtual HRESULT WINAPI get_defaultStatus(BSTR *p) = 0;
    virtual HRESULT WINAPI put_status(BSTR v) = 0;
    virtual HRESULT WINAPI get_status(BSTR *p) = 0;
    virtual HRESULT WINAPI setTimeout(BSTR expression, LONG msec, VARIANT *language, LONG *timerID) = 0;
    virtual HRESULT WINAPI clearTimeout(LONG timerID) = 0;
    virtual HRESULT WINAPI alert(BSTR message) = 0;
    virtual HRESULT WINAPI confirm(BSTR message, VARIANT_BOOL *confirmed) = 0;
    virtual HRESULT WINAPI prompt(BSTR message, BSTR defstr, VARIANT *textdata) = 0;
    virtual HRESULT WINAPI get_Image(void **p) = 0;
    virtual HRESULT WINAPI get_location(void **p) = 0;
    virtual HRESULT WINAPI get_history(void **p) = 0;
    virtual HRESULT WINAPI close() = 0;
    virtual HRESULT WINAPI put_opener(VARIANT v) = 0;
    virtual HRESULT WINAPI get_opener(VARIANT *p) = 0;
    virtual HRESULT WINAPI get_navigator(void **p) = 0;
    virtual HRESULT WINAPI put_name(BSTR v) = 0;
    virtual HRESULT WINAPI get_name(BSTR *p) = 0;
    virtual HRESULT WINAPI get_parent(IHTMLWindow2_m **p) = 0;
    virtual HRESULT WINAPI open(BSTR url, BSTR name, BSTR features, VARIANT_BOOL replace, IHTMLWindow2_m **pomWindowResult) = 0;
    virtual HRESULT WINAPI get_self(IHTMLWindow2_m **p) = 0;
    virtual HRESULT WINAPI get_top(IHTMLWindow2_m **p) = 0;
    virtual HRESULT WINAPI get_window(IHTMLWindow2_m **p) = 0;
    virtual HRESULT WINAPI navigate(BSTR url) = 0;
    virtual HRESULT WINAPI put_onfocus(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onfocus(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onblur(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onblur(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onload(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onload(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onbeforeunload(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onbeforeunload(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onunload(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onunload(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onhelp(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onhelp(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onerror(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onerror(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onresize(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onresize(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onscroll(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onscroll(VARIANT *p) = 0;
    virtual HRESULT WINAPI get_document(void **p) = 0;
    virtual HRESULT WINAPI get_event(void **p) = 0;
    virtual HRESULT WINAPI get__newEnum(tt::IUnknown **p) = 0;
    virtual HRESULT WINAPI showModalDialog(BSTR dialog, VARIANT *varArgIn, VARIANT *varOptions, VARIANT *varArgOut) = 0;
    virtual HRESULT WINAPI showHelp(BSTR helpURL, VARIANT helpArg, BSTR features) = 0;
    virtual HRESULT WINAPI get_screen(void **p) = 0;
    virtual HRESULT WINAPI get_Option(void **p) = 0;
    virtual HRESULT WINAPI focus() = 0;
    virtual HRESULT WINAPI get_closed(VARIANT_BOOL *p) = 0;
    virtual HRESULT WINAPI blur() = 0;
    virtual HRESULT WINAPI scroll(LONG x, LONG y) = 0;
    virtual HRESULT WINAPI get_clientInformation(void **p) = 0;
    virtual HRESULT WINAPI setInterval(BSTR expression, LONG msec, VARIANT *language, LONG *timerID) = 0;
    virtual HRESULT WINAPI clearInterval(LONG timerID) = 0;
    virtual HRESULT WINAPI put_offscreenBuffering(VARIANT v) = 0;
    virtual HRESULT WINAPI get_offscreenBuffering(VARIANT *p) = 0;
    virtual HRESULT WINAPI execScript(BSTR scode, BSTR language, VARIANT *pvarRet) = 0;
    virtual HRESULT WINAPI toString(BSTR *String) = 0;
    virtual HRESULT WINAPI scrollBy(LONG x, LONG y) = 0;
    virtual HRESULT WINAPI scrollTo(LONG x, LONG y) = 0;
    virtual HRESULT WINAPI moveTo(LONG x, LONG y) = 0;
    virtual HRESULT WINAPI moveBy(LONG x, LONG y) = 0;
    virtual HRESULT WINAPI resizeTo(LONG x, LONG y) = 0;
    virtual HRESULT WINAPI resizeBy(LONG x, LONG y) = 0;
    virtual HRESULT WINAPI get_external(IDispatch **p) = 0;
};

struct IHTMLWindow5_m : IDispatch {
    virtual HRESULT WINAPI put_XMLHttpRequest(VARIANT v) = 0;
    virtual HRESULT WINAPI get_XMLHttpRequest(VARIANT *p) = 0;
};

struct IHTMLWindow6_m : IDispatch {
    virtual HRESULT WINAPI put_XDomainRequest(VARIANT v) = 0;
    virtual HRESULT WINAPI get_XDomainRequest(VARIANT *p) = 0;
    virtual HRESULT WINAPI get_sessionStorage(IHTMLStorage_m **p) = 0;
    virtual HRESULT WINAPI get_localStorage(IHTMLStorage_m **p) = 0;
    virtual HRESULT WINAPI put_onhashchange(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onhashchange(VARIANT *p) = 0;
    virtual HRESULT WINAPI get_maxConnectionsPerServer(LONG *p) = 0;
    virtual HRESULT WINAPI postMessage(BSTR msg, VARIANT targetOrigin) = 0;
    virtual HRESULT WINAPI toStaticHTML(BSTR bstrHTML, BSTR *pbstrStaticHTML) = 0;
    virtual HRESULT WINAPI put_onmessage(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onmessage(VARIANT *p) = 0;
    virtual HRESULT WINAPI msWriteProfilerMark(BSTR bstrProfilerMarkName) = 0;
};

class HtmlWindowObj final : public IHTMLWindow2_m {
    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    IMshtmlDocumentHost *host_;
    std::u16string name_;
    std::u16string status_;
    std::u16string default_status_;

    struct Win5Sub final : public IHTMLWindow5_m {
        HtmlWindowObj *o_;
        explicit Win5Sub(HtmlWindowObj *o) : o_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return o_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }
        HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return o_->GetTypeInfoCount(n); }
        HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ::ITypeInfo **t) override { return o_->GetTypeInfo(i, l, t); }
        HRESULT WINAPI GetIDsOfNames(const GUID &r, WCHAR **n, UINT c, LCID l, DISPID *d) override { return o_->GetIDsOfNames(r, n, c, l, d); }
        HRESULT WINAPI Invoke(DISPID id, const GUID &r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *vr, EXCEPINFO *ei, UINT *ae) override { return o_->Invoke(id, r, l, f, dp, vr, ei, ae); }
        HRESULT WINAPI put_XMLHttpRequest(VARIANT) override { return S_OK; }
        HRESULT WINAPI get_XMLHttpRequest(VARIANT *p) override
        {
            if (!p || !tt_mem_writable(p, sizeof(VARIANT))) return E_POINTER;
            tt_VariantInit(p);
            void *disp = nullptr;
            HRESULT hr = tt_mshtml_create_xhr_factory(o_->host_, &disp);
            if (hr < 0) return hr;
            p->vt = VT_DISPATCH;
            p->pdispVal = static_cast<IDispatch *>(disp);
            return S_OK;
        }
    };

    struct Win6Sub final : public IHTMLWindow6_m {
        HtmlWindowObj *o_;
        explicit Win6Sub(HtmlWindowObj *o) : o_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return o_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }
        HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return o_->GetTypeInfoCount(n); }
        HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ::ITypeInfo **t) override { return o_->GetTypeInfo(i, l, t); }
        HRESULT WINAPI GetIDsOfNames(const GUID &r, WCHAR **n, UINT c, LCID l, DISPID *d) override { return o_->GetIDsOfNames(r, n, c, l, d); }
        HRESULT WINAPI Invoke(DISPID id, const GUID &r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *vr, EXCEPINFO *ei, UINT *ae) override { return o_->Invoke(id, r, l, f, dp, vr, ei, ae); }
        HRESULT WINAPI put_XDomainRequest(VARIANT) override { return S_OK; }
        HRESULT WINAPI get_XDomainRequest(VARIANT *p) override
        {
            if (!p || !tt_mem_writable(p, sizeof(VARIANT))) return E_POINTER;
            tt_VariantInit(p);
            void *disp = nullptr;
            HRESULT hr = tt_mshtml_create_xdr_factory(o_->host_, &disp);
            if (hr < 0) return hr;
            p->vt = VT_DISPATCH;
            p->pdispVal = static_cast<IDispatch *>(disp);
            return S_OK;
        }
        HRESULT WINAPI get_sessionStorage(IHTMLStorage_m **p) override
        {
            if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER;
            *p = nullptr;
            std::u16string orig = tt_mshtml_storage_origin_key(o_->host_->host_get_url());
            auto *st = new (std::nothrow) HtmlStorageObj(std::move(orig), false);
            if (!st) return E_OUTOFMEMORY;
            *p = st;
            return S_OK;
        }
        HRESULT WINAPI get_localStorage(IHTMLStorage_m **p) override
        {
            if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER;
            *p = nullptr;
            std::u16string orig = tt_mshtml_storage_origin_key(o_->host_->host_get_url());
            auto *st = new (std::nothrow) HtmlStorageObj(std::move(orig), true);
            if (!st) return E_OUTOFMEMORY;
            *p = st;
            return S_OK;
        }
        HRESULT WINAPI put_onhashchange(VARIANT) override { return S_OK; }
        HRESULT WINAPI get_onhashchange(VARIANT *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT))) return E_POINTER; tt_VariantInit(p); p->vt = VT_NULL; return S_OK; }
        HRESULT WINAPI get_maxConnectionsPerServer(LONG *p) override { if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER; *p = 6; return S_OK; }
        HRESULT WINAPI postMessage(BSTR, VARIANT) override { return S_OK; }
        HRESULT WINAPI toStaticHTML(BSTR bstrHTML, BSTR *pbstrStaticHTML) override
        {
            std::u16string s;
            if (!read_bstr_safe(bstrHTML, s)) return E_INVALIDARG;
            return mshtml_alloc_bstr(s, pbstrStaticHTML);
        }
        HRESULT WINAPI put_onmessage(VARIANT) override { return S_OK; }
        HRESULT WINAPI get_onmessage(VARIANT *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT))) return E_POINTER; tt_VariantInit(p); p->vt = VT_NULL; return S_OK; }
        HRESULT WINAPI msWriteProfilerMark(BSTR) override { return S_OK; }
    };

    Win5Sub win5_{ this };
    Win6Sub win6_{ this };

    ~HtmlWindowObj()
    {
        if (host_) host_->host_release();
        pthread_mutex_destroy(&mu_);
    }

public:
    explicit HtmlWindowObj(IMshtmlDocumentHost *host) : host_(host)
    {
        if (host_) host_->host_addref();
    }

    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        HRESULT err = E_NOINTERFACE;
        GUID giid{};
        if (!mshtml_probe_qi(tt_refiid_ptr(riid), ppv, &giid, &err)) return err;
        if (giid == IID_IUnknown || giid == IID_IDispatch_loc ||
            giid == IID_IHTMLFramesCollection2_m || giid == IID_IHTMLWindow2_m) {
            AddRef(); *ppv = static_cast<IHTMLWindow2_m *>(this); return S_OK;
        }
        if (giid == IID_IHTMLWindow5_m) {
            AddRef(); *ppv = static_cast<IHTMLWindow5_m *>(&win5_); return S_OK;
        }
        if (giid == IID_IHTMLWindow6_m) {
            AddRef(); *ppv = static_cast<IHTMLWindow6_m *>(&win6_); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (r == 0) delete this;
        return (ULONG)r;
    }

    /* IDispatch */
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { if (!n || !tt_mem_writable(n, sizeof(UINT))) return E_POINTER; *n = 0; return S_OK; }
    HRESULT WINAPI GetTypeInfo(UINT, LCID, ::ITypeInfo **ti) override { if (ti && tt_mem_writable(ti, sizeof(void *))) *ti = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT cNames, LCID, DISPID *ids) override
    {
        if (!names || !ids || cNames == 0 || cNames > 32) return E_INVALIDARG;
        if (!tt_mem_readable(names, (size_t)cNames * sizeof(WCHAR *)) ||
            !tt_mem_writable(ids, (size_t)cNames * sizeof(DISPID))) return E_POINTER;
        for (UINT i = 0; i < cNames; i++) ids[i] = -1;
        return DISP_E_UNKNOWNNAME;
    }
    HRESULT WINAPI Invoke(DISPID, const GUID &, LCID, WORD, DISPPARAMS *, VARIANT *res, EXCEPINFO *, UINT *) override
    {
        if (res && tt_mem_writable(res, sizeof(VARIANT))) tt_VariantInit(res);
        return DISP_E_MEMBERNOTFOUND;
    }

    /* IHTMLFramesCollection2 */
    HRESULT WINAPI item(VARIANT *, VARIANT *pvarResult) override
    {
        if (!pvarResult || !tt_mem_writable(pvarResult, sizeof(VARIANT))) return E_POINTER;
        tt_VariantInit(pvarResult);
        return DISP_E_MEMBERNOTFOUND;
    }
    HRESULT WINAPI get_length(LONG *p) override { if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER; *p = 0; return S_OK; }

    /* IHTMLWindow2 */
    HRESULT WINAPI get_frames(IHTMLFramesCollection2_m **p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER;
        AddRef(); *p = static_cast<IHTMLFramesCollection2_m *>(this); return S_OK;
    }
    HRESULT WINAPI put_defaultStatus(BSTR v) override
    {
        std::u16string s; if (!read_bstr_safe(v, s)) return E_INVALIDARG;
        tt::ScopedLock l(mu_); default_status_ = std::move(s); return S_OK;
    }
    HRESULT WINAPI get_defaultStatus(BSTR *p) override
    {
        std::u16string s; { tt::ScopedLock l(mu_); s = default_status_; }
        return mshtml_alloc_bstr(s, p);
    }
    HRESULT WINAPI put_status(BSTR v) override
    {
        std::u16string s; if (!read_bstr_safe(v, s)) return E_INVALIDARG;
        tt::ScopedLock l(mu_); status_ = std::move(s); return S_OK;
    }
    HRESULT WINAPI get_status(BSTR *p) override
    {
        std::u16string s; { tt::ScopedLock l(mu_); s = status_; }
        return mshtml_alloc_bstr(s, p);
    }
    HRESULT WINAPI setTimeout(BSTR, LONG, VARIANT *, LONG *timerID) override
    {
        if (!timerID || !tt_mem_writable(timerID, sizeof(LONG))) return E_POINTER;
        *timerID = 0; return E_NOTIMPL;
    }
    HRESULT WINAPI clearTimeout(LONG) override { return S_OK; }
    HRESULT WINAPI alert(BSTR) override { return S_OK; }
    HRESULT WINAPI confirm(BSTR, VARIANT_BOOL *confirmed) override
    {
        if (!confirmed || !tt_mem_writable(confirmed, sizeof(VARIANT_BOOL))) return E_POINTER;
        *confirmed = VARIANT_FALSE; return S_OK;
    }
    HRESULT WINAPI prompt(BSTR, BSTR, VARIANT *textdata) override
    {
        if (!textdata || !tt_mem_writable(textdata, sizeof(VARIANT))) return E_POINTER;
        tt_VariantInit(textdata); textdata->vt = VT_NULL; return S_OK;
    }
    HRESULT WINAPI get_Image(void **p) override { if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER; *p = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI get_location(void **p) override { return tt_mshtml_create_location(host_, IID_IHTMLLocation_m, p); }
    HRESULT WINAPI get_history(void **p) override { if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER; *p = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI close() override { return S_OK; }
    HRESULT WINAPI put_opener(VARIANT) override { return S_OK; }
    HRESULT WINAPI get_opener(VARIANT *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT))) return E_POINTER; tt_VariantInit(p); p->vt = VT_EMPTY; return S_OK; }
    HRESULT WINAPI get_navigator(void **p) override { if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER; *p = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI put_name(BSTR v) override
    {
        std::u16string s; if (!read_bstr_safe(v, s)) return E_INVALIDARG;
        tt::ScopedLock l(mu_); name_ = std::move(s); return S_OK;
    }
    HRESULT WINAPI get_name(BSTR *p) override
    {
        std::u16string s; { tt::ScopedLock l(mu_); s = name_; }
        return mshtml_alloc_bstr(s, p);
    }
    HRESULT WINAPI get_parent(IHTMLWindow2_m **p) override { if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER; AddRef(); *p = this; return S_OK; }
    HRESULT WINAPI open(BSTR, BSTR, BSTR, VARIANT_BOOL, IHTMLWindow2_m **pomWindowResult) override
    {
        if (pomWindowResult) { if (!tt_mem_writable(pomWindowResult, sizeof(void *))) return E_POINTER; *pomWindowResult = nullptr; }
        return E_NOTIMPL;
    }
    HRESULT WINAPI get_self(IHTMLWindow2_m **p) override   { if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER; AddRef(); *p = this; return S_OK; }
    HRESULT WINAPI get_top(IHTMLWindow2_m **p) override    { if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER; AddRef(); *p = this; return S_OK; }
    HRESULT WINAPI get_window(IHTMLWindow2_m **p) override { if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER; AddRef(); *p = this; return S_OK; }
    HRESULT WINAPI navigate(BSTR url) override
    {
        std::u16string s; if (!read_bstr_safe(url, s)) return E_INVALIDARG;
        if (!s.empty()) host_->host_set_url(tt_mshtml_parse_url(s).href);
        return S_OK;
    }
    HRESULT WINAPI put_onfocus(VARIANT) override { return S_OK; }
    HRESULT WINAPI get_onfocus(VARIANT *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT))) return E_POINTER; tt_VariantInit(p); p->vt = VT_NULL; return S_OK; }
    HRESULT WINAPI put_onblur(VARIANT) override { return S_OK; }
    HRESULT WINAPI get_onblur(VARIANT *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT))) return E_POINTER; tt_VariantInit(p); p->vt = VT_NULL; return S_OK; }
    HRESULT WINAPI put_onload(VARIANT) override { return S_OK; }
    HRESULT WINAPI get_onload(VARIANT *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT))) return E_POINTER; tt_VariantInit(p); p->vt = VT_NULL; return S_OK; }
    HRESULT WINAPI put_onbeforeunload(VARIANT) override { return S_OK; }
    HRESULT WINAPI get_onbeforeunload(VARIANT *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT))) return E_POINTER; tt_VariantInit(p); p->vt = VT_NULL; return S_OK; }
    HRESULT WINAPI put_onunload(VARIANT) override { return S_OK; }
    HRESULT WINAPI get_onunload(VARIANT *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT))) return E_POINTER; tt_VariantInit(p); p->vt = VT_NULL; return S_OK; }
    HRESULT WINAPI put_onhelp(VARIANT) override { return S_OK; }
    HRESULT WINAPI get_onhelp(VARIANT *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT))) return E_POINTER; tt_VariantInit(p); p->vt = VT_NULL; return S_OK; }
    HRESULT WINAPI put_onerror(VARIANT) override { return S_OK; }
    HRESULT WINAPI get_onerror(VARIANT *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT))) return E_POINTER; tt_VariantInit(p); p->vt = VT_NULL; return S_OK; }
    HRESULT WINAPI put_onresize(VARIANT) override { return S_OK; }
    HRESULT WINAPI get_onresize(VARIANT *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT))) return E_POINTER; tt_VariantInit(p); p->vt = VT_NULL; return S_OK; }
    HRESULT WINAPI put_onscroll(VARIANT) override { return S_OK; }
    HRESULT WINAPI get_onscroll(VARIANT *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT))) return E_POINTER; tt_VariantInit(p); p->vt = VT_NULL; return S_OK; }
    HRESULT WINAPI get_document(void **p) override { return host_->host_qi_doc(IID_IHTMLDocument2_loc, p); }
    HRESULT WINAPI get_event(void **p) override { if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER; *p = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI get__newEnum(tt::IUnknown **p) override { if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER; *p = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI showModalDialog(BSTR, VARIANT *, VARIANT *, VARIANT *varArgOut) override
    {
        if (varArgOut && tt_mem_writable(varArgOut, sizeof(VARIANT))) tt_VariantInit(varArgOut);
        return E_NOTIMPL;
    }
    HRESULT WINAPI showHelp(BSTR, VARIANT, BSTR) override { return E_NOTIMPL; }
    HRESULT WINAPI get_screen(void **p) override { if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER; *p = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI get_Option(void **p) override { if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER; *p = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI focus() override { return S_OK; }
    HRESULT WINAPI get_closed(VARIANT_BOOL *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT_BOOL))) return E_POINTER; *p = VARIANT_FALSE; return S_OK; }
    HRESULT WINAPI blur() override { return S_OK; }
    HRESULT WINAPI scroll(LONG, LONG) override { return S_OK; }
    HRESULT WINAPI get_clientInformation(void **p) override { if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER; *p = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI setInterval(BSTR, LONG, VARIANT *, LONG *timerID) override { if (!timerID || !tt_mem_writable(timerID, sizeof(LONG))) return E_POINTER; *timerID = 0; return E_NOTIMPL; }
    HRESULT WINAPI clearInterval(LONG) override { return S_OK; }
    HRESULT WINAPI put_offscreenBuffering(VARIANT) override { return S_OK; }
    HRESULT WINAPI get_offscreenBuffering(VARIANT *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT))) return E_POINTER; tt_VariantInit(p); return S_OK; }
    HRESULT WINAPI execScript(BSTR, BSTR, VARIANT *pvarRet) override { if (pvarRet && tt_mem_writable(pvarRet, sizeof(VARIANT))) tt_VariantInit(pvarRet); return E_NOTIMPL; }
    HRESULT WINAPI toString(BSTR *String) override { return mshtml_alloc_bstr(u"[object Window]", String); }
    HRESULT WINAPI scrollBy(LONG, LONG) override { return S_OK; }
    HRESULT WINAPI scrollTo(LONG, LONG) override { return S_OK; }
    HRESULT WINAPI moveTo(LONG, LONG) override { return S_OK; }
    HRESULT WINAPI moveBy(LONG, LONG) override { return S_OK; }
    HRESULT WINAPI resizeTo(LONG, LONG) override { return S_OK; }
    HRESULT WINAPI resizeBy(LONG, LONG) override { return S_OK; }
    HRESULT WINAPI get_external(IDispatch **p) override { if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER; *p = nullptr; return E_NOTIMPL; }
};

HRESULT tt_mshtml_create_window(IMshtmlDocumentHost *host, const GUID &iid, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
    *ppv = nullptr;
    if (!host) return E_INVALIDARG;
    auto *obj = new (std::nothrow) HtmlWindowObj(host);
    if (!obj) return E_OUTOFMEMORY;
    HRESULT hr = obj->QueryInterface(iid, ppv);
    obj->Release();
    return hr;
}

} // namespace tt_mshtml
