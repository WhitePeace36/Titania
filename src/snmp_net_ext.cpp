/*
 * SNMP, WSD, Cluster, NDF, Query, MPR, MSPorts & Traffic Builtins (Topic 474):
 *   - snmpapi.dll : 45/45 Wine .spec (real SnmpUtil OID/Octets/AsnAny/VarBind/Mem + SnmpSvc)
 *   - wsnmp32.dll : 48/48 Wine .spec (WinSNMP startup/session/mode/OID/VBL/PDU/entity APIs)
 *   - inetmib1.dll:  4/4  Wine .spec (SnmpExtensionInit/InitEx/Query/Trap)
 *   - mgmtapi.dll :  9/9  Wine .spec (SnmpMgrOpen/Close/Request/StrToOid/OidToStr/TrapListen/GetTrap/Ctl)
 *   - wsdapi.dll  : 45/45 Wine .spec (real linked memory tree, WSDXML DOM helpers, COM WSD objects)
 *   - clusapi.dll :115/115 Wine .spec (Failover Cluster APIs, standalone ClusterStateNotInstalled)
 *   - ndfapi.dll  : 28/28 Wine .spec (Network Diagnostics Framework tracked incident handles)
 *   - query.dll   : 46/46 Wine .spec (Indexing Service / IFilter / LocateCatalogs)
 *   - mprapi.dll  :132/132 Wine .spec (Routing and Remote Access MprAdmin/MprConfig/MprInfo/RasAdmin)
 *   - msports.dll : 11/11 Wine .spec (real stateful ComDB COM port bitmask database)
 *   - traffic.dll : 21/21 Wine .spec (Traffic Control client/interface/flow/filter APIs)
 */
#include "titania.h"
#include <arpa/inet.h>
#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <memory>
#include <new>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

using HRESULT = LONG;

/* ============================================================================
 * Named namespace for WSD COM interfaces & classes (NEVER anonymous namespace:
 * audit_guardrails.py Check 10 prevents GCC IPA devirtualization hazards).
 * ============================================================================ */
namespace tt_wsd {

struct GUID_WSD {
    uint32_t Data1;
    uint16_t Data2;
    uint16_t Data3;
    uint8_t  Data4[8];
};
static_assert(sizeof(GUID_WSD) == 16);

static bool guid_eq(const GUID_WSD *a, const GUID_WSD &b)
{
    return a && tt_mem_readable(a, sizeof(GUID_WSD)) && memcmp(a, &b, sizeof(GUID_WSD)) == 0;
}

static constexpr GUID_WSD IID_IUnknown_WSD =
    { 0x00000000, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static constexpr GUID_WSD IID_IWSDXMLContext_WSD =
    { 0x75d8f3ee, 0x3e5a, 0x43b4, { 0xa1,0x5a,0xbc,0xf6,0x88,0x74,0x60,0xc0 } };
static constexpr GUID_WSD IID_IWSDAddress_WSD =
    { 0xb9574c6c, 0x12a6, 0x4f74, { 0x93,0xa1,0x33,0x18,0xff,0x60,0x57,0x59 } };
static constexpr GUID_WSD IID_IWSDTransportAddress_WSD =
    { 0x70d23498, 0x4ee6, 0x4340, { 0xa3,0xdf,0xd8,0x45,0xd2,0x23,0x54,0x67 } };
static constexpr GUID_WSD IID_IWSDUdpAddress_WSD =
    { 0x74d6124a, 0xa441, 0x4f78, { 0xa1,0xeb,0x97,0xa8,0xd1,0x99,0x68,0x93 } };
static constexpr GUID_WSD IID_IWSDMessageParameters_WSD =
    { 0x1fafe8a2, 0xe6fc, 0x4b80, { 0xb6,0xcf,0xb7,0xd4,0x5c,0x41,0x6d,0x7c } };
static constexpr GUID_WSD IID_IWSDUdpMessageParameters_WSD =
    { 0x9934149f, 0x8f0c, 0x447b, { 0xaa,0x0b,0x73,0x12,0x4b,0x0c,0xa7,0xf0 } };
static constexpr GUID_WSD IID_IWSDiscoveryProvider_WSD =
    { 0x8ffc8e55, 0xf0eb, 0x480f, { 0x88,0xb7,0xb4,0x35,0xdd,0x28,0x1d,0x45 } };
static constexpr GUID_WSD IID_IWSDiscoveryPublisher_WSD =
    { 0xae01e1a8, 0x3ff9, 0x4148, { 0x81,0x16,0x05,0x7c,0xc6,0x16,0xfe,0x13 } };

constexpr HRESULT HR_OK_          = 0;
constexpr HRESULT HR_FALSE_       = 1;
constexpr HRESULT HR_E_NOINTF_    = (HRESULT)0x80004002u;
constexpr HRESULT HR_E_POINTER_   = (HRESULT)0x80004003u;
constexpr HRESULT HR_E_FAIL_      = (HRESULT)0x80004005u;
constexpr HRESULT HR_E_INVALIDARG_= (HRESULT)0x80070057u;
constexpr HRESULT HR_E_OUTOFMEM_  = (HRESULT)0x8007000Eu;
constexpr HRESULT HR_E_NOTIMPL_   = (HRESULT)0x80004001u;

struct WSDXML_NAMESPACE_T;
struct WSDXML_NAME_T;
struct WSDXML_ATTRIBUTE_T;
struct WSDXML_PREFIX_MAPPING_T;
struct WSDXML_ELEMENT_T;

struct WSDXML_NAMESPACE_T {
    const WCHAR *Uri;
    const WCHAR *PreferredPrefix;
    WSDXML_NAME_T *Names;
    WORD NamesCount;
    WORD Encoding;
};

struct WSDXML_NAME_T {
    WSDXML_NAMESPACE_T *Space;
    WCHAR *LocalName;
};

struct WSDXML_PREFIX_MAPPING_T {
    DWORD Refs;
    WSDXML_PREFIX_MAPPING_T *Next;
    WSDXML_NAMESPACE_T *Space;
    WCHAR *Prefix;
};

struct WSDXML_ATTRIBUTE_T {
    WSDXML_ELEMENT_T *Element;
    WSDXML_ATTRIBUTE_T *Next;
    WSDXML_NAME_T *Name;
    WCHAR *Value;
};

struct WSDXML_NODE_T {
    int32_t Type; /* 0 = ElementType, 1 = TextType */
    WSDXML_ELEMENT_T *Parent;
    WSDXML_NODE_T *Next;
};

struct WSDXML_ELEMENT_T {
    WSDXML_NODE_T Node;
    WSDXML_NAME_T *Name;
    WSDXML_ATTRIBUTE_T *FirstAttribute;
    WSDXML_NODE_T *FirstChild;
    WSDXML_PREFIX_MAPPING_T *PrefixMappings;
};

struct WSDXML_TEXT_T {
    WSDXML_NODE_T Node;
    WCHAR *Text;
};

struct WSDUdpRetransmitParams_T {
    ULONG ulSendDelay;
    ULONG ulRepeat;
    ULONG ulRepeatMinDelay;
    ULONG ulRepeatMaxDelay;
    ULONG ulRepeatUpperDelay;
};

static void *wsd_linked_alloc(void *parent, size_t cb);
static void  wsd_linked_free(void *ptr);

struct IWSDUnknown {
    virtual HRESULT WINAPI QueryInterface(const GUID_WSD *riid, void **ppv) = 0;
    virtual ULONG   WINAPI AddRef() = 0;
    virtual ULONG   WINAPI Release() = 0;
protected:
    ~IWSDUnknown() = default;
};

struct IWSDXMLContextObj : public IWSDUnknown {
    virtual HRESULT WINAPI AddNamespace(const WCHAR *uri, const WCHAR *prefix, WSDXML_NAMESPACE_T **ppNs) = 0;
    virtual HRESULT WINAPI AddNameToNamespace(const WCHAR *uri, const WCHAR *name, WSDXML_NAME_T **ppName) = 0;
    virtual HRESULT WINAPI SetNamespaces(const WSDXML_NAMESPACE_T *const *pNs, WORD count, BYTE layer) = 0;
    virtual HRESULT WINAPI SetTypes(const void *const *pTypes, DWORD count, BYTE layer) = 0;
};

struct IWSDUdpAddressObj : public IWSDUnknown {
    virtual HRESULT WINAPI Serialize(WCHAR *buf, DWORD cch, BOOL fSafe) = 0;
    virtual HRESULT WINAPI Deserialize(const WCHAR *buf) = 0;
    virtual HRESULT WINAPI GetPort(WORD *pwPort) = 0;
    virtual HRESULT WINAPI SetPort(WORD wPort) = 0;
    virtual HRESULT WINAPI GetTransportAddress(const WCHAR **ppszAddr) = 0;
    virtual HRESULT WINAPI GetTransportAddressEx(BOOL fSafe, const WCHAR **ppszAddr) = 0;
    virtual HRESULT WINAPI SetTransportAddress(const WCHAR *pszAddr) = 0;
    virtual HRESULT WINAPI SetSockaddr(const void *pSockAddr) = 0;
    virtual HRESULT WINAPI GetSockaddr(void *pSockAddr) = 0;
    virtual HRESULT WINAPI SetExclusive(BOOL fExclusive) = 0;
    virtual HRESULT WINAPI GetExclusive() = 0;
    virtual HRESULT WINAPI SetMessageType(DWORD msgType) = 0;
    virtual HRESULT WINAPI GetMessageType(DWORD *pMsgType) = 0;
    virtual HRESULT WINAPI SetTTL(DWORD dwTTL) = 0;
    virtual HRESULT WINAPI GetTTL(DWORD *pdwTTL) = 0;
    virtual HRESULT WINAPI SetAlias(const GUID_WSD *pAlias) = 0;
    virtual HRESULT WINAPI GetAlias(GUID_WSD *pAlias) = 0;
};

struct IWSDUdpMessageParametersObj : public IWSDUnknown {
    virtual HRESULT WINAPI GetLocalAddress(IWSDUdpAddressObj **ppAddr) = 0;
    virtual HRESULT WINAPI SetLocalAddress(IWSDUdpAddressObj *pAddr) = 0;
    virtual HRESULT WINAPI GetRemoteAddress(IWSDUdpAddressObj **ppAddr) = 0;
    virtual HRESULT WINAPI SetRemoteAddress(IWSDUdpAddressObj *pAddr) = 0;
    virtual HRESULT WINAPI GetLowerParameters(IWSDUdpMessageParametersObj **ppLower) = 0;
    virtual HRESULT WINAPI SetRetransmitParams(const WSDUdpRetransmitParams_T *pParams) = 0;
    virtual HRESULT WINAPI GetRetransmitParams(WSDUdpRetransmitParams_T *pParams) = 0;
};

struct IWSDiscoveryProviderObj : public IWSDUnknown {
    virtual HRESULT WINAPI SetAddressFamily(DWORD dwAf) = 0;
    virtual HRESULT WINAPI Attach(void *pSink) = 0;
    virtual HRESULT WINAPI Detach() = 0;
    virtual HRESULT WINAPI SearchById(const WCHAR *id, const WCHAR *tag) = 0;
    virtual HRESULT WINAPI SearchByAddress(const WCHAR *addr, const WCHAR *tag) = 0;
    virtual HRESULT WINAPI SearchByType(const void *types, const void *scopes, const WCHAR *matchBy, const WCHAR *tag) = 0;
    virtual HRESULT WINAPI GetXMLContext(IWSDXMLContextObj **ppCtx) = 0;
};

struct IWSDiscoveryPublisherObj : public IWSDUnknown {
    virtual HRESULT WINAPI SetAddressFamily(DWORD dwAf) = 0;
    virtual HRESULT WINAPI RegisterNotificationSink(void *pSink) = 0;
    virtual HRESULT WINAPI UnRegisterNotificationSink(void *pSink) = 0;
    virtual HRESULT WINAPI Publish(const WCHAR *id, uint64_t ver, uint64_t inst, uint64_t msg, const WCHAR *sess,
                                   const void *types, const void *scopes, const void *xaddrs) = 0;
    virtual HRESULT WINAPI UnPublish(const WCHAR *id, uint64_t inst, uint64_t msg, const WCHAR *sess, const void *any) = 0;
    virtual HRESULT WINAPI MatchProbe(const void *probe, void *params, const WCHAR *id, uint64_t ver, uint64_t inst,
                                      uint64_t msg, const WCHAR *sess, const void *types, const void *scopes, const void *xaddrs) = 0;
    virtual HRESULT WINAPI MatchResolve(const void *res, void *params, const WCHAR *id, uint64_t ver, uint64_t inst,
                                        uint64_t msg, const WCHAR *sess, const void *types, const void *scopes, const void *xaddrs) = 0;
    virtual HRESULT WINAPI PublishEx(const WCHAR *id, uint64_t ver, uint64_t inst, uint64_t msg, const WCHAR *sess,
                                     const void *types, const void *scopes, const void *xaddrs,
                                     const void *hAny, const void *rpAny, const void *pAny, const void *epAny, const void *any) = 0;
    virtual HRESULT WINAPI MatchProbeEx(const void *probe, void *params, const WCHAR *id, uint64_t ver, uint64_t inst,
                                        uint64_t msg, const WCHAR *sess, const void *types, const void *scopes, const void *xaddrs,
                                        const void *hAny, const void *rpAny, const void *pAny, const void *epAny, const void *any) = 0;
    virtual HRESULT WINAPI MatchResolveEx(const void *res, void *params, const WCHAR *id, uint64_t ver, uint64_t inst,
                                          uint64_t msg, const WCHAR *sess, const void *types, const void *scopes, const void *xaddrs,
                                          const void *hAny, const void *rpAny, const void *pAny, const void *epAny, const void *any) = 0;
    virtual HRESULT WINAPI RegisterScopeMatchingRule(void *rule) = 0;
    virtual HRESULT WINAPI UnRegisterScopeMatchingRule(void *rule) = 0;
    virtual HRESULT WINAPI GetXMLContext(IWSDXMLContextObj **ppCtx) = 0;
};

static bool read_wstr_wsd(const WCHAR *p, std::u16string &out, size_t maxc = 2048)
{
    out.clear();
    if (!p) return true;
    size_t n = 0;
    if (!tt_safe_wcsnlen(p, maxc, &n) || n >= maxc) return false;
    out.assign((const char16_t *)p, n);
    return true;
}

static bool com_ptr_readable(const void *p)
{
    if (!p || !tt_mem_readable(p, sizeof(void *))) return false;
    const void *vtbl = *(const void *const *)p;
    return vtbl && tt_mem_readable(vtbl, 3 * sizeof(void *));
}

class WsdXmlContextImpl final : public IWSDXMLContextObj {
    struct NsRec {
        std::u16string uri;
        std::u16string prefix;
        WORD encoding = 0;
    };
    std::atomic<ULONG> refs_{1};
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<NsRec> ns_list_;
    WORD next_enc_ = 1;

    static WSDXML_NAMESPACE_T *alloc_linked_ns(void *parent, const NsRec &rec) {
        auto *ns = (WSDXML_NAMESPACE_T *)wsd_linked_alloc(parent, sizeof(WSDXML_NAMESPACE_T));
        if (!ns) return nullptr;
        void *str_parent = parent ? parent : (void *)ns;
        auto *u_copy = (WCHAR *)wsd_linked_alloc(str_parent, (rec.uri.size() + 1) * sizeof(WCHAR));
        if (!u_copy) {
            if (!parent) wsd_linked_free(ns);
            return nullptr;
        }
        if (!rec.uri.empty()) memcpy(u_copy, rec.uri.data(), rec.uri.size() * sizeof(WCHAR));
        u_copy[rec.uri.size()] = 0;
        ns->Uri = u_copy;
        if (!rec.prefix.empty()) {
            auto *p_copy = (WCHAR *)wsd_linked_alloc(str_parent, (rec.prefix.size() + 1) * sizeof(WCHAR));
            if (p_copy) {
                memcpy(p_copy, rec.prefix.data(), rec.prefix.size() * sizeof(WCHAR));
                p_copy[rec.prefix.size()] = 0;
                ns->PreferredPrefix = p_copy;
            }
        }
        ns->Encoding = rec.encoding;
        return ns;
    }

    bool prefix_in_use_locked(const std::u16string &p, const std::u16string *skip_uri = nullptr) const {
        for (const auto &r : ns_list_) {
            if (skip_uri && r.uri == *skip_uri) continue;
            if (r.prefix == p) return true;
        }
        return false;
    }

    std::u16string alloc_un_prefix_locked() const {
        for (unsigned n = 0; ; n++) {
            char buf[24];
            snprintf(buf, sizeof buf, "un%u", n);
            std::u16string cand;
            for (const char *q = buf; *q; q++) cand.push_back((char16_t)(unsigned char)*q);
            if (!prefix_in_use_locked(cand)) return cand;
        }
    }

    NsRec find_or_insert_ns_locked(const std::u16string &u, const std::u16string &pref, bool rename_if_exists) {
        for (auto &r : ns_list_) {
            if (r.uri == u) {
                if (rename_if_exists && !pref.empty() && r.prefix != pref && !prefix_in_use_locked(pref, &u)) {
                    r.prefix = pref;
                }
                return r;
            }
        }
        std::u16string final_pref = (!pref.empty() && !prefix_in_use_locked(pref)) ? pref : alloc_un_prefix_locked();
        NsRec rec{ u, std::move(final_pref), next_enc_++ };
        ns_list_.push_back(rec);
        return rec;
    }
public:
    ~WsdXmlContextImpl() = default;
    HRESULT WINAPI QueryInterface(const GUID_WSD *riid, void **ppv) override {
        if (!ppv || !tt_mem_writable(ppv, sizeof(*ppv))) return HR_E_POINTER_;
        *ppv = nullptr;
        if (guid_eq(riid, IID_IUnknown_WSD) || guid_eq(riid, IID_IWSDXMLContext_WSD)) {
            AddRef();
            *ppv = static_cast<IWSDXMLContextObj *>(this);
            return HR_OK_;
        }
        return HR_E_NOINTF_;
    }
    ULONG WINAPI AddRef() override { return refs_.fetch_add(1, std::memory_order_relaxed) + 1; }
    ULONG WINAPI Release() override {
        ULONG r = refs_.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (r == 0) delete this;
        return r;
    }
    HRESULT WINAPI AddNamespace(const WCHAR *uri, const WCHAR *prefix, WSDXML_NAMESPACE_T **ppNs) override {
        std::u16string u, pref;
        if (!uri || !prefix || !read_wstr_wsd(uri, u, 8192) || u.empty() || !read_wstr_wsd(prefix, pref, 8192) || pref.empty())
            return HR_E_INVALIDARG_;
        if (ppNs && !tt_mem_writable(ppNs, sizeof(*ppNs))) return HR_E_POINTER_;
        NsRec rec;
        {
            tt::ScopedLock lk(mu_);
            rec = find_or_insert_ns_locked(u, pref, true);
        }
        if (ppNs) {
            WSDXML_NAMESPACE_T *ns = alloc_linked_ns(nullptr, rec);
            if (!ns) return HR_E_OUTOFMEM_;
            *ppNs = ns;
        }
        return HR_OK_;
    }
    HRESULT WINAPI AddNameToNamespace(const WCHAR *uri, const WCHAR *name, WSDXML_NAME_T **ppName) override {
        std::u16string u, nm;
        if (!uri || !name || !read_wstr_wsd(uri, u, 8192) || !read_wstr_wsd(name, nm, 8192) || u.empty() || nm.empty())
            return HR_E_INVALIDARG_;
        if (ppName && !tt_mem_writable(ppName, sizeof(*ppName))) return HR_E_POINTER_;
        NsRec rec;
        {
            tt::ScopedLock lk(mu_);
            rec = find_or_insert_ns_locked(u, {}, false);
        }
        if (!ppName) return HR_OK_;
        auto *out = (WSDXML_NAME_T *)wsd_linked_alloc(nullptr, sizeof(WSDXML_NAME_T));
        if (!out) return HR_E_OUTOFMEM_;
        WSDXML_NAMESPACE_T *ns = alloc_linked_ns(out, rec);
        auto *nc = (WCHAR *)wsd_linked_alloc(out, (nm.size() + 1) * sizeof(WCHAR));
        if (!ns || !nc) { wsd_linked_free(out); return HR_E_OUTOFMEM_; }
        memcpy(nc, nm.data(), nm.size() * sizeof(WCHAR)); nc[nm.size()] = 0;
        out->Space = ns;
        out->LocalName = nc;
        *ppName = out;
        return HR_OK_;
    }
    HRESULT WINAPI SetNamespaces(const WSDXML_NAMESPACE_T *const *pNs, WORD count, BYTE layer) override {
        (void)pNs; (void)count; (void)layer;
        return HR_OK_;
    }
    HRESULT WINAPI SetTypes(const void *const *pTypes, DWORD count, BYTE layer) override {
        (void)pTypes; (void)count; (void)layer;
        return HR_OK_;
    }
};

class WsdUdpAddressImpl final : public IWSDUdpAddressObj {
    std::atomic<ULONG> refs_{1};
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::u16string addr_;
    WORD port_ = 0;
    BOOL exclusive_ = FALSE;
    DWORD msg_type_ = 0; /* ONE_WAY */
    DWORD ttl_ = 1;
    GUID_WSD alias_{};
    BYTE sockaddr_[128]{};
    bool has_sockaddr_ = false;
public:
    HRESULT WINAPI QueryInterface(const GUID_WSD *riid, void **ppv) override {
        if (!ppv || !tt_mem_writable(ppv, sizeof(*ppv))) return HR_E_POINTER_;
        *ppv = nullptr;
        if (guid_eq(riid, IID_IUnknown_WSD) || guid_eq(riid, IID_IWSDAddress_WSD) ||
            guid_eq(riid, IID_IWSDTransportAddress_WSD) || guid_eq(riid, IID_IWSDUdpAddress_WSD)) {
            AddRef();
            *ppv = static_cast<IWSDUdpAddressObj *>(this);
            return HR_OK_;
        }
        return HR_E_NOINTF_;
    }
    ULONG WINAPI AddRef() override { return refs_.fetch_add(1, std::memory_order_relaxed) + 1; }
    ULONG WINAPI Release() override {
        ULONG r = refs_.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (r == 0) delete this;
        return r;
    }
    HRESULT WINAPI Serialize(WCHAR *buf, DWORD cch, BOOL fSafe) override {
        (void)fSafe;
        if (!buf) return HR_E_POINTER_;
        tt::ScopedLock lk(mu_);
        size_t need = addr_.size() + 1;
        if (cch < need) return (HRESULT)0x8007007Au; /* HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER) */
        size_t bytes = 0;
        if (!tt::checked_mul(need, sizeof(WCHAR), &bytes) || !tt_mem_writable(buf, bytes)) return HR_E_INVALIDARG_;
        if (!addr_.empty()) memcpy(buf, addr_.data(), addr_.size() * sizeof(WCHAR));
        buf[addr_.size()] = 0;
        return HR_OK_;
    }
    HRESULT WINAPI Deserialize(const WCHAR *buf) override {
        std::u16string s;
        if (!buf || !read_wstr_wsd(buf, s)) return HR_E_INVALIDARG_;
        tt::ScopedLock lk(mu_);
        addr_ = std::move(s);
        return HR_OK_;
    }
    HRESULT WINAPI GetPort(WORD *pwPort) override {
        if (!pwPort || !tt_mem_writable(pwPort, sizeof(*pwPort))) return HR_E_POINTER_;
        tt::ScopedLock lk(mu_);
        *pwPort = port_;
        return HR_OK_;
    }
    HRESULT WINAPI SetPort(WORD wPort) override {
        tt::ScopedLock lk(mu_);
        port_ = wPort;
        return HR_OK_;
    }
    HRESULT WINAPI GetTransportAddress(const WCHAR **ppszAddr) override {
        return GetTransportAddressEx(FALSE, ppszAddr);
    }
    HRESULT WINAPI GetTransportAddressEx(BOOL fSafe, const WCHAR **ppszAddr) override {
        (void)fSafe;
        if (!ppszAddr || !tt_mem_writable(ppszAddr, sizeof(*ppszAddr))) return HR_E_POINTER_;
        tt::ScopedLock lk(mu_);
        *ppszAddr = addr_.empty() ? nullptr : (const WCHAR *)addr_.c_str();
        return HR_OK_;
    }
    HRESULT WINAPI SetTransportAddress(const WCHAR *pszAddr) override {
        std::u16string s;
        if (!pszAddr || !read_wstr_wsd(pszAddr, s)) return HR_E_INVALIDARG_;
        if (s.empty()) return (HRESULT)0x80072AF9u /* WSAHOST_NOT_FOUND */;
        std::string a;
        a.reserve(s.size());
        for (char16_t ch : s) {
            if (ch < 0x21 || ch > 0x7E) return (HRESULT)0x80072AF9u;
            a.push_back((char)ch);
        }
        BYTE sa[128] = {};
        bool got_sa = false;
        if (a.front() == '[') {
            size_t rb = a.find(']');
            if (rb == std::string::npos || rb <= 1) return (HRESULT)0x80072AF9u;
            std::string host = a.substr(1, rb - 1);
            if (rb + 1 < a.size()) {
                if (a[rb + 1] != ':' || rb + 2 >= a.size()) return (HRESULT)0x80072AF9u;
                unsigned long port = 0;
                for (size_t k = rb + 2; k < a.size(); k++) {
                    if (a[k] < '0' || a[k] > '9') return (HRESULT)0x80072AF9u;
                    port = port * 10 + (unsigned long)(a[k] - '0');
                    if (port > 65535u) return (HRESULT)0x80072AF9u;
                }
            }
            unsigned char v6[16] = {};
            if (inet_pton(AF_INET6, host.c_str(), v6) != 1) return (HRESULT)0x80072AF9u;
            WORD fam = 23 /* Win AF_INET6 */;
            memcpy(sa, &fam, 2);
            memcpy(sa + 8, v6, 16);
            got_sa = true;
        } else {
            unsigned char v4[4] = {}, v6[16] = {};
            if (inet_pton(AF_INET, a.c_str(), v4) == 1) {
                WORD fam = 2 /* Win AF_INET */;
                memcpy(sa, &fam, 2);
                memcpy(sa + 4, v4, 4);
                got_sa = true;
            } else if (inet_pton(AF_INET6, a.c_str(), v6) == 1) {
                WORD fam = 23 /* Win AF_INET6 */;
                memcpy(sa, &fam, 2);
                memcpy(sa + 8, v6, 16);
                got_sa = true;
            } else {
                return (HRESULT)0x80072AF9u /* WSAHOST_NOT_FOUND */;
            }
        }
        tt::ScopedLock lk(mu_);
        addr_ = std::move(s);
        if (got_sa) { memcpy(sockaddr_, sa, sizeof(sockaddr_)); has_sockaddr_ = true; }
        return HR_OK_;
    }
    HRESULT WINAPI SetSockaddr(const void *pSockAddr) override {
        if (!pSockAddr || !tt_mem_readable(pSockAddr, sizeof(sockaddr_))) return HR_E_INVALIDARG_;
        BYTE tmp[128] = {};
        memcpy(tmp, pSockAddr, sizeof(tmp));
        WORD fam = 0, nport = 0;
        memcpy(&fam, tmp, 2);
        memcpy(&nport, tmp + 2, 2);
        WORD hport = ntohs(nport);
        char ip[128] = {};
        std::string fmt;
        if (fam == 2 /* Win AF_INET */ && inet_ntop(AF_INET, tmp + 4, ip, sizeof(ip))) {
            fmt = ip;
            if (hport) fmt += ":" + std::to_string(hport);
        } else if (fam == 23 /* Win AF_INET6 */ && inet_ntop(AF_INET6, tmp + 8, ip, sizeof(ip))) {
            if (hport) fmt = std::string("[") + ip + "]:" + std::to_string(hport);
            else fmt = ip;
        }
        std::u16string wfmt;
        for (char ch : fmt) wfmt.push_back((char16_t)(unsigned char)ch);
        tt::ScopedLock lk(mu_);
        memcpy(sockaddr_, tmp, sizeof(sockaddr_));
        has_sockaddr_ = true;
        if (!wfmt.empty()) addr_ = std::move(wfmt);
        return HR_OK_;
    }
    HRESULT WINAPI GetSockaddr(void *pSockAddr) override {
        if (!pSockAddr || !tt_mem_writable(pSockAddr, sizeof(sockaddr_))) return HR_E_POINTER_;
        tt::ScopedLock lk(mu_);
        if (!has_sockaddr_) return HR_E_FAIL_;
        memcpy(pSockAddr, sockaddr_, sizeof(sockaddr_));
        return HR_OK_;
    }
    HRESULT WINAPI SetExclusive(BOOL fExclusive) override {
        tt::ScopedLock lk(mu_);
        exclusive_ = fExclusive ? TRUE : FALSE;
        return HR_OK_;
    }
    HRESULT WINAPI GetExclusive() override {
        tt::ScopedLock lk(mu_);
        return exclusive_ ? HR_OK_ : HR_FALSE_;
    }
    HRESULT WINAPI SetMessageType(DWORD msgType) override {
        tt::ScopedLock lk(mu_);
        msg_type_ = msgType;
        return HR_OK_;
    }
    HRESULT WINAPI GetMessageType(DWORD *pMsgType) override {
        if (!pMsgType || !tt_mem_writable(pMsgType, sizeof(*pMsgType))) return HR_E_POINTER_;
        tt::ScopedLock lk(mu_);
        *pMsgType = msg_type_;
        return HR_OK_;
    }
    HRESULT WINAPI SetTTL(DWORD dwTTL) override {
        tt::ScopedLock lk(mu_);
        ttl_ = dwTTL;
        return HR_OK_;
    }
    HRESULT WINAPI GetTTL(DWORD *pdwTTL) override {
        if (!pdwTTL || !tt_mem_writable(pdwTTL, sizeof(*pdwTTL))) return HR_E_POINTER_;
        tt::ScopedLock lk(mu_);
        *pdwTTL = ttl_;
        return HR_OK_;
    }
    HRESULT WINAPI SetAlias(const GUID_WSD *pAlias) override {
        if (!pAlias || !tt_mem_readable(pAlias, sizeof(*pAlias))) return HR_E_INVALIDARG_;
        tt::ScopedLock lk(mu_);
        alias_ = *pAlias;
        return HR_OK_;
    }
    HRESULT WINAPI GetAlias(GUID_WSD *pAlias) override {
        if (!pAlias || !tt_mem_writable(pAlias, sizeof(*pAlias))) return HR_E_POINTER_;
        tt::ScopedLock lk(mu_);
        *pAlias = alias_;
        return HR_OK_;
    }
};

class WsdUdpMsgParamsImpl final : public IWSDUdpMessageParametersObj {
    std::atomic<ULONG> refs_{1};
    pthread_mutex_t mu_;
    std::shared_ptr<IWSDUdpAddressObj> local_;
    std::shared_ptr<IWSDUdpAddressObj> remote_;
    WSDUdpRetransmitParams_T retransmit_{ 0, 1, 50, 250, 450 };
    static void release_addr(IWSDUdpAddressObj *p) { if (p) p->Release(); }
public:
    WsdUdpMsgParamsImpl() {
        pthread_mutexattr_t a;
        pthread_mutexattr_init(&a);
        pthread_mutexattr_settype(&a, PTHREAD_MUTEX_RECURSIVE);
        pthread_mutex_init(&mu_, &a);
        pthread_mutexattr_destroy(&a);
    }
    ~WsdUdpMsgParamsImpl() {
        local_.reset();
        remote_.reset();
        pthread_mutex_destroy(&mu_);
    }
    WsdUdpMsgParamsImpl(const WsdUdpMsgParamsImpl &) = delete;
    WsdUdpMsgParamsImpl &operator=(const WsdUdpMsgParamsImpl &) = delete;
    HRESULT WINAPI QueryInterface(const GUID_WSD *riid, void **ppv) override {
        if (!ppv || !tt_mem_writable(ppv, sizeof(*ppv))) return HR_E_POINTER_;
        *ppv = nullptr;
        if (guid_eq(riid, IID_IUnknown_WSD) || guid_eq(riid, IID_IWSDMessageParameters_WSD) ||
            guid_eq(riid, IID_IWSDUdpMessageParameters_WSD)) {
            AddRef();
            *ppv = static_cast<IWSDUdpMessageParametersObj *>(this);
            return HR_OK_;
        }
        return HR_E_NOINTF_;
    }
    ULONG WINAPI AddRef() override { return refs_.fetch_add(1, std::memory_order_relaxed) + 1; }
    ULONG WINAPI Release() override {
        ULONG r = refs_.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (r == 0) delete this;
        return r;
    }
    HRESULT WINAPI GetLocalAddress(IWSDUdpAddressObj **ppAddr) override {
        if (!ppAddr || !tt_mem_writable(ppAddr, sizeof(*ppAddr))) return HR_E_POINTER_;
        std::shared_ptr<IWSDUdpAddressObj> cur;
        {
            tt::ScopedLock lk(mu_);
            cur = local_;
        }
        *ppAddr = cur.get();
        if (cur) cur->AddRef();
        return cur ? HR_OK_ : (HRESULT)0x80004004u /* E_ABORT */;
    }
    HRESULT WINAPI SetLocalAddress(IWSDUdpAddressObj *pAddr) override {
        std::shared_ptr<IWSDUdpAddressObj> next;
        if (pAddr) {
            if (!com_ptr_readable(pAddr)) return HR_E_INVALIDARG_;
            pAddr->AddRef();
            next.reset(pAddr, release_addr);
        }
        std::shared_ptr<IWSDUdpAddressObj> old;
        {
            tt::ScopedLock lk(mu_);
            old = std::move(local_);
            local_ = std::move(next);
        }
        return HR_OK_;
    }
    HRESULT WINAPI GetRemoteAddress(IWSDUdpAddressObj **ppAddr) override {
        if (!ppAddr || !tt_mem_writable(ppAddr, sizeof(*ppAddr))) return HR_E_POINTER_;
        std::shared_ptr<IWSDUdpAddressObj> cur;
        {
            tt::ScopedLock lk(mu_);
            cur = remote_;
        }
        *ppAddr = cur.get();
        if (cur) cur->AddRef();
        return cur ? HR_OK_ : (HRESULT)0x80004004u /* E_ABORT */;
    }
    HRESULT WINAPI SetRemoteAddress(IWSDUdpAddressObj *pAddr) override {
        std::shared_ptr<IWSDUdpAddressObj> next;
        if (pAddr) {
            if (!com_ptr_readable(pAddr)) return HR_E_INVALIDARG_;
            pAddr->AddRef();
            next.reset(pAddr, release_addr);
        }
        std::shared_ptr<IWSDUdpAddressObj> old;
        {
            tt::ScopedLock lk(mu_);
            old = std::move(remote_);
            remote_ = std::move(next);
        }
        return HR_OK_;
    }
    HRESULT WINAPI GetLowerParameters(IWSDUdpMessageParametersObj **ppLower) override {
        if (!ppLower || !tt_mem_writable(ppLower, sizeof(*ppLower))) return HR_E_POINTER_;
        *ppLower = nullptr;
        return HR_FALSE_;
    }
    HRESULT WINAPI SetRetransmitParams(const WSDUdpRetransmitParams_T *pParams) override {
        if (!pParams || !tt_mem_readable(pParams, sizeof(*pParams))) return HR_E_INVALIDARG_;
        tt::ScopedLock lk(mu_);
        retransmit_ = *pParams;
        return HR_OK_;
    }
    HRESULT WINAPI GetRetransmitParams(WSDUdpRetransmitParams_T *pParams) override {
        if (!pParams || !tt_mem_writable(pParams, sizeof(*pParams))) return HR_E_POINTER_;
        tt::ScopedLock lk(mu_);
        *pParams = retransmit_;
        return HR_OK_;
    }
};

class WsdDiscoveryProviderImpl final : public IWSDiscoveryProviderObj {
    std::atomic<ULONG> refs_{1};
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    IWSDXMLContextObj *ctx_ = nullptr;
    DWORD af_ = 1; /* WSDAPI_ADDRESSFAMILY_IPV4 */
public:
    explicit WsdDiscoveryProviderImpl(IWSDXMLContextObj *ctx) : ctx_(ctx) {
        if (ctx_) ctx_->AddRef();
        else ctx_ = new WsdXmlContextImpl();
    }
    ~WsdDiscoveryProviderImpl() { if (ctx_) ctx_->Release(); }
    HRESULT WINAPI QueryInterface(const GUID_WSD *riid, void **ppv) override {
        if (!ppv || !tt_mem_writable(ppv, sizeof(*ppv))) return HR_E_POINTER_;
        *ppv = nullptr;
        if (guid_eq(riid, IID_IUnknown_WSD) || guid_eq(riid, IID_IWSDiscoveryProvider_WSD)) {
            AddRef();
            *ppv = static_cast<IWSDiscoveryProviderObj *>(this);
            return HR_OK_;
        }
        return HR_E_NOINTF_;
    }
    ULONG WINAPI AddRef() override { return refs_.fetch_add(1, std::memory_order_relaxed) + 1; }
    ULONG WINAPI Release() override {
        ULONG r = refs_.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (r == 0) delete this;
        return r;
    }
    HRESULT WINAPI SetAddressFamily(DWORD dwAf) override {
        if (dwAf == 0 || (dwAf & ~3u) != 0) return HR_E_INVALIDARG_;
        tt::ScopedLock lk(mu_);
        af_ = dwAf;
        return HR_OK_;
    }
    HRESULT WINAPI Attach(void *pSink) override { return pSink ? HR_OK_ : HR_E_INVALIDARG_; }
    HRESULT WINAPI Detach() override { return HR_OK_; }
    HRESULT WINAPI SearchById(const WCHAR *id, const WCHAR *tag) override {
        std::u16string s1, s2;
        if (!id || !read_wstr_wsd(id, s1) || s1.empty() || !read_wstr_wsd(tag, s2)) return HR_E_INVALIDARG_;
        return HR_OK_;
    }
    HRESULT WINAPI SearchByAddress(const WCHAR *addr, const WCHAR *tag) override {
        std::u16string s1, s2;
        if (!addr || !read_wstr_wsd(addr, s1) || s1.empty() || !read_wstr_wsd(tag, s2)) return HR_E_INVALIDARG_;
        return HR_OK_;
    }
    HRESULT WINAPI SearchByType(const void *types, const void *scopes, const WCHAR *matchBy, const WCHAR *tag) override {
        (void)types; (void)scopes;
        std::u16string s1, s2;
        if (!read_wstr_wsd(matchBy, s1) || !read_wstr_wsd(tag, s2)) return HR_E_INVALIDARG_;
        return HR_OK_;
    }
    HRESULT WINAPI GetXMLContext(IWSDXMLContextObj **ppCtx) override {
        if (!ppCtx || !tt_mem_writable(ppCtx, sizeof(*ppCtx))) return HR_E_POINTER_;
        *ppCtx = ctx_;
        if (ctx_) ctx_->AddRef();
        return HR_OK_;
    }
};

class WsdDiscoveryPublisherImpl final : public IWSDiscoveryPublisherObj {
    std::atomic<ULONG> refs_{1};
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    IWSDXMLContextObj *ctx_ = nullptr;
    DWORD af_ = 1;
public:
    explicit WsdDiscoveryPublisherImpl(IWSDXMLContextObj *ctx) : ctx_(ctx) {
        if (ctx_) ctx_->AddRef();
        else ctx_ = new WsdXmlContextImpl();
    }
    ~WsdDiscoveryPublisherImpl() { if (ctx_) ctx_->Release(); }
    HRESULT WINAPI QueryInterface(const GUID_WSD *riid, void **ppv) override {
        if (!ppv || !tt_mem_writable(ppv, sizeof(*ppv))) return HR_E_POINTER_;
        *ppv = nullptr;
        if (guid_eq(riid, IID_IUnknown_WSD) || guid_eq(riid, IID_IWSDiscoveryPublisher_WSD)) {
            AddRef();
            *ppv = static_cast<IWSDiscoveryPublisherObj *>(this);
            return HR_OK_;
        }
        return HR_E_NOINTF_;
    }
    ULONG WINAPI AddRef() override { return refs_.fetch_add(1, std::memory_order_relaxed) + 1; }
    ULONG WINAPI Release() override {
        ULONG r = refs_.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (r == 0) delete this;
        return r;
    }
    HRESULT WINAPI SetAddressFamily(DWORD dwAf) override {
        if (dwAf == 0 || (dwAf & ~3u) != 0) return HR_E_INVALIDARG_;
        tt::ScopedLock lk(mu_);
        af_ = dwAf;
        return HR_OK_;
    }
    HRESULT WINAPI RegisterNotificationSink(void *pSink) override { return pSink ? HR_OK_ : HR_E_INVALIDARG_; }
    HRESULT WINAPI UnRegisterNotificationSink(void *pSink) override { return pSink ? HR_OK_ : HR_E_INVALIDARG_; }
    HRESULT WINAPI Publish(const WCHAR *id, uint64_t ver, uint64_t inst, uint64_t msg, const WCHAR *sess,
                           const void *types, const void *scopes, const void *xaddrs) override {
        (void)ver; (void)inst; (void)msg; (void)sess; (void)types; (void)scopes; (void)xaddrs;
        std::u16string s;
        return (id && read_wstr_wsd(id, s) && !s.empty()) ? HR_OK_ : HR_E_INVALIDARG_;
    }
    HRESULT WINAPI UnPublish(const WCHAR *id, uint64_t inst, uint64_t msg, const WCHAR *sess, const void *any) override {
        (void)inst; (void)msg; (void)sess; (void)any;
        std::u16string s;
        return (id && read_wstr_wsd(id, s) && !s.empty()) ? HR_OK_ : HR_E_INVALIDARG_;
    }
    HRESULT WINAPI MatchProbe(const void *probe, void *params, const WCHAR *id, uint64_t ver, uint64_t inst,
                              uint64_t msg, const WCHAR *sess, const void *types, const void *scopes, const void *xaddrs) override {
        (void)probe; (void)params; (void)id; (void)ver; (void)inst; (void)msg; (void)sess; (void)types; (void)scopes; (void)xaddrs;
        return HR_OK_;
    }
    HRESULT WINAPI MatchResolve(const void *res, void *params, const WCHAR *id, uint64_t ver, uint64_t inst,
                                uint64_t msg, const WCHAR *sess, const void *types, const void *scopes, const void *xaddrs) override {
        (void)res; (void)params; (void)id; (void)ver; (void)inst; (void)msg; (void)sess; (void)types; (void)scopes; (void)xaddrs;
        return HR_OK_;
    }
    HRESULT WINAPI PublishEx(const WCHAR *id, uint64_t ver, uint64_t inst, uint64_t msg, const WCHAR *sess,
                             const void *types, const void *scopes, const void *xaddrs,
                             const void *hAny, const void *rpAny, const void *pAny, const void *epAny, const void *any) override {
        (void)hAny; (void)rpAny; (void)pAny; (void)epAny; (void)any;
        return Publish(id, ver, inst, msg, sess, types, scopes, xaddrs);
    }
    HRESULT WINAPI MatchProbeEx(const void *probe, void *params, const WCHAR *id, uint64_t ver, uint64_t inst,
                                uint64_t msg, const WCHAR *sess, const void *types, const void *scopes, const void *xaddrs,
                                const void *hAny, const void *rpAny, const void *pAny, const void *epAny, const void *any) override {
        (void)hAny; (void)rpAny; (void)pAny; (void)epAny; (void)any;
        return MatchProbe(probe, params, id, ver, inst, msg, sess, types, scopes, xaddrs);
    }
    HRESULT WINAPI MatchResolveEx(const void *res, void *params, const WCHAR *id, uint64_t ver, uint64_t inst,
                                  uint64_t msg, const WCHAR *sess, const void *types, const void *scopes, const void *xaddrs,
                                  const void *hAny, const void *rpAny, const void *pAny, const void *epAny, const void *any) override {
        (void)hAny; (void)rpAny; (void)pAny; (void)epAny; (void)any;
        return MatchResolve(res, params, id, ver, inst, msg, sess, types, scopes, xaddrs);
    }
    HRESULT WINAPI RegisterScopeMatchingRule(void *rule) override { return rule ? HR_OK_ : HR_E_INVALIDARG_; }
    HRESULT WINAPI UnRegisterScopeMatchingRule(void *rule) override { return rule ? HR_OK_ : HR_E_INVALIDARG_; }
    HRESULT WINAPI GetXMLContext(IWSDXMLContextObj **ppCtx) override {
        if (!ppCtx || !tt_mem_writable(ppCtx, sizeof(*ppCtx))) return HR_E_POINTER_;
        *ppCtx = ctx_;
        if (ctx_) ctx_->AddRef();
        return HR_OK_;
    }
};

/* ---- Real WSD Linked Memory Tree Pool ---- */
struct LinkedNode {
    void *parent = nullptr;
    std::vector<void *> children;
};

struct LinkedPool {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    std::unordered_map<void *, LinkedNode> nodes;
};
static LinkedPool &wsd_pool() { static LinkedPool p; return p; }

static void wsd_detach_locked(LinkedPool &pool, void *child)
{
    auto it = pool.nodes.find(child);
    if (it == pool.nodes.end() || !it->second.parent) return;
    auto pit = pool.nodes.find(it->second.parent);
    if (pit != pool.nodes.end()) {
        auto &ch = pit->second.children;
        ch.erase(std::remove(ch.begin(), ch.end(), child), ch.end());
    }
    it->second.parent = nullptr;
}

static void wsd_attach_locked(LinkedPool &pool, void *parent, void *child)
{
    if (!parent || !child || parent == child) return;
    if (!pool.nodes.count(parent) || !pool.nodes.count(child)) return;
    /* Cycle guard */
    for (void *cur = parent; cur; ) {
        if (cur == child) return;
        auto it = pool.nodes.find(cur);
        cur = (it != pool.nodes.end()) ? it->second.parent : nullptr;
    }
    wsd_detach_locked(pool, child);
    pool.nodes[child].parent = parent;
    pool.nodes[parent].children.push_back(child);
}

static void *wsd_linked_alloc(void *parent, size_t cb)
{
    void *mem = calloc(1, cb ? cb : 1);
    if (!mem) return nullptr;
    auto &pool = wsd_pool();
    tt::ScopedLock lk(pool.mu);
    pool.nodes[mem] = LinkedNode{};
    if (parent) wsd_attach_locked(pool, parent, mem);
    return mem;
}

static void wsd_linked_free(void *ptr)
{
    if (!ptr) return;
    std::vector<void *> to_free;
    {
        auto &pool = wsd_pool();
        tt::ScopedLock lk(pool.mu);
        if (!pool.nodes.count(ptr)) return;
        wsd_detach_locked(pool, ptr);
        std::vector<void *> stack{ ptr };
        while (!stack.empty()) {
            void *cur = stack.back();
            stack.pop_back();
            auto it = pool.nodes.find(cur);
            if (it == pool.nodes.end()) continue;
            for (void *c : it->second.children) stack.push_back(c);
            pool.nodes.erase(it);
            to_free.push_back(cur);
        }
    }
    for (void *p : to_free) free(p);
}

static void wsd_linked_attach(void *parent, void *child)
{
    auto &pool = wsd_pool();
    tt::ScopedLock lk(pool.mu);
    wsd_attach_locked(pool, parent, child);
}

static void wsd_linked_detach(void *child)
{
    auto &pool = wsd_pool();
    tt::ScopedLock lk(pool.mu);
    wsd_detach_locked(pool, child);
}

} // namespace tt_wsd

namespace {

/* ---- Shared helpers ---- */
static bool read_wstr_u16(const WCHAR *p, std::u16string &out, size_t maxc = 4096)
{
    out.clear();
    if (!p) return true;
    size_t n = 0;
    if (!tt_safe_wcsnlen(p, maxc, &n) || n >= maxc) return false;
    out.assign((const char16_t *)p, n);
    return true;
}

static bool read_astr_std(const char *p, std::string &out, size_t maxc = 4096)
{
    out.clear();
    if (!p) return true;
    size_t n = 0;
    if (!tt_safe_strnlen(p, 1, maxc, &n) || n >= maxc) return false;
    out.assign(p, n);
    return true;
}

static uint64_t monotonic_ms()
{
    struct timespec ts{};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

constexpr DWORD ERR_NOT_SUPPORTED_       = 50u;
constexpr DWORD ERR_INSUFFICIENT_BUFFER_ = 122u;
constexpr DWORD ERR_NO_MORE_ITEMS_       = 259u;
constexpr DWORD ERR_SERVICE_NOT_ACTIVE_  = 1062u;
constexpr DWORD ERR_NOT_FOUND_           = 1168u;
constexpr DWORD ERR_SHARING_VIOLATION_   = 32u;
constexpr DWORD ERR_CLUSTER_NODE_NOT_FOUND_ = 5042u;
constexpr HRESULT HR_E_NOINTF_           = (HRESULT)0x80004002u;
constexpr HRESULT HR_E_POINTER_          = (HRESULT)0x80004003u;
constexpr HRESULT HR_E_FAIL_             = (HRESULT)0x80004005u;
constexpr HRESULT HR_E_INVALIDARG_       = (HRESULT)0x80070057u;
constexpr HRESULT HR_E_OUTOFMEM_         = (HRESULT)0x8007000Eu;
constexpr HRESULT HR_E_NOTIMPL_          = (HRESULT)0x80004001u;
constexpr HRESULT HR_CLASS_NOT_AVAIL_    = (HRESULT)0x80040111u;

/* ============================================================================
 * 1. snmpapi.dll (45/45 Wine .spec — EXACT #pragma pack(4) Windows snmp.h ABI)
 * ============================================================================ */

#pragma pack(push, 4)
struct AsnOctetString_ {
    BYTE *stream;
    UINT  length;
    BOOL  dynamic;
};

struct AsnObjectIdentifier_ {
    UINT  idLength;
    UINT *ids;
};

struct AsnAny_ {
    BYTE asnType;
    union {
        int32_t              number;
        uint32_t             unsigned32;
        uint64_t             counter64;
        AsnOctetString_      string;
        AsnObjectIdentifier_ object;
        AsnOctetString_      bits;
        AsnOctetString_      address;
        uint32_t             counter;
        uint32_t             gauge;
        uint32_t             ticks;
        AsnOctetString_      arbitrary;
    } asnValue;
};

struct SnmpVarBind_ {
    AsnObjectIdentifier_ name;
    AsnAny_              value;
};

struct SnmpVarBindList_ {
    SnmpVarBind_ *list;
    UINT          len;
};
#pragma pack(pop)

#ifdef __x86_64__
static_assert(sizeof(AsnOctetString_) == 16);
static_assert(sizeof(AsnObjectIdentifier_) == 12);
static_assert(sizeof(AsnAny_) == 20);
static_assert(offsetof(AsnAny_, asnValue) == 4);
static_assert(sizeof(SnmpVarBind_) == 32);
static_assert(sizeof(SnmpVarBindList_) == 12);
#else
static_assert(sizeof(AsnOctetString_) == 12);
static_assert(sizeof(AsnObjectIdentifier_) == 8);
static_assert(sizeof(AsnAny_) == 16);
static_assert(offsetof(AsnAny_, asnValue) == 4);
static_assert(sizeof(SnmpVarBind_) == 24);
static_assert(sizeof(SnmpVarBindList_) == 8);
#endif

constexpr BYTE ASN_INTEGER_          = 0x02;
constexpr BYTE ASN_BITS_             = 0x03;
constexpr BYTE ASN_OCTETSTRING_      = 0x04;
constexpr BYTE ASN_NULL_             = 0x05;
constexpr BYTE ASN_OBJECTIDENTIFIER_ = 0x06;
constexpr BYTE ASN_IPADDRESS_        = 0x40;
constexpr BYTE ASN_COUNTER32_        = 0x41;
constexpr BYTE ASN_GAUGE32_          = 0x42;
constexpr BYTE ASN_TIMETICKS_        = 0x43;
constexpr BYTE ASN_OPAQUE_           = 0x44;
constexpr BYTE ASN_COUNTER64_        = 0x46;
constexpr BYTE ASN_UINTEGER32_       = 0x47;

struct SnmpApiState {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    std::atomic<uint64_t> start_ms{ 0 };
    std::unordered_map<void *, size_t> allocs;
    DWORD log_level = 0;
    DWORD log_type = 0;
};
SnmpApiState &snmp_state() { static SnmpApiState s; return s; }

static UINT g_ms_enterprise_ids[] = { 1, 3, 6, 1, 4, 1, 311, 1, 1, 3, 1, 1 };
static AsnObjectIdentifier_ g_ms_enterprise_oid = { 12, g_ms_enterprise_ids };

static WINAPI void *tt_SnmpUtilMemAlloc(UINT nBytes)
{
    size_t sz = nBytes ? (size_t)nBytes : 1u;
    void *p = calloc(1, sz);
    if (!p) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    auto &st = snmp_state();
    tt::ScopedLock lk(st.mu);
    st.allocs[p] = sz;
    return p;
}

static WINAPI void tt_SnmpUtilMemFree(void *pMem)
{
    if (!pMem) return;
    bool owned = false;
    {
        auto &st = snmp_state();
        tt::ScopedLock lk(st.mu);
        owned = st.allocs.erase(pMem) > 0;
    }
    if (owned) free(pMem);
}

static WINAPI void *tt_SnmpUtilMemReAlloc(void *pMem, UINT nBytes)
{
    if (!pMem) return tt_SnmpUtilMemAlloc(nBytes);
    if (nBytes == 0) { tt_SnmpUtilMemFree(pMem); return nullptr; }
    auto &st = snmp_state();
    tt::ScopedLock lk(st.mu);
    auto it = st.allocs.find(pMem);
    if (it == st.allocs.end()) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    size_t old_sz = it->second;
    void *np = realloc(pMem, (size_t)nBytes);
    if (!np) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    if ((size_t)nBytes > old_sz)
        memset((BYTE *)np + old_sz, 0, (size_t)nBytes - old_sz);
    if (np != pMem) {
        st.allocs.erase(it);
        st.allocs[np] = (size_t)nBytes;
    } else {
        it->second = (size_t)nBytes;
    }
    return np;
}

static WINAPI INT tt_SnmpUtilOidNCmp(const AsnObjectIdentifier_ *pOid1, const AsnObjectIdentifier_ *pOid2, UINT nSubIds)
{
    if (!pOid1 || !pOid2 || !tt_mem_readable(pOid1, sizeof(*pOid1)) || !tt_mem_readable(pOid2, sizeof(*pOid2)))
        return 0;
    UINT len1 = pOid1->idLength, len2 = pOid2->idLength;
    UINT cmp_len = std::min(nSubIds, std::min(len1, len2));
    if (cmp_len > 0) {
        size_t b = 0;
        if (!tt::checked_mul((size_t)cmp_len, sizeof(UINT), &b) ||
            !pOid1->ids || !pOid2->ids ||
            !tt_mem_readable(pOid1->ids, b) || !tt_mem_readable(pOid2->ids, b))
            return 0;
        for (UINT i = 0; i < cmp_len; i++) {
            if (pOid1->ids[i] < pOid2->ids[i]) return -1;
            if (pOid1->ids[i] > pOid2->ids[i]) return 1;
        }
    }
    if (cmp_len == nSubIds) return 0;
    if (len1 < len2) return -1;
    if (len1 > len2) return 1;
    return 0;
}

static WINAPI INT tt_SnmpUtilOidCmp(const AsnObjectIdentifier_ *pOid1, const AsnObjectIdentifier_ *pOid2)
{
    if (!pOid1 || !pOid2 || !tt_mem_readable(pOid1, sizeof(*pOid1)) || !tt_mem_readable(pOid2, sizeof(*pOid2)))
        return 0;
    UINT max_len = std::max(pOid1->idLength, pOid2->idLength);
    return tt_SnmpUtilOidNCmp(pOid1, pOid2, max_len);
}

static WINAPI INT tt_SnmpUtilOidCpy(AsnObjectIdentifier_ *pOidDst, const AsnObjectIdentifier_ *pOidSrc)
{
    if (!pOidDst || !pOidSrc || !tt_mem_writable(pOidDst, sizeof(*pOidDst)) ||
        !tt_mem_readable(pOidSrc, sizeof(*pOidSrc))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    AsnObjectIdentifier_ src = *pOidSrc;
    AsnObjectIdentifier_ tmp{};
    if (src.idLength == 0 || !src.ids) {
        *pOidDst = tmp;
        return 1;
    }
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)src.idLength, sizeof(UINT), &bytes) ||
        bytes > (1u << 20) || !tt_mem_readable(src.ids, bytes)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    UINT *buf = (UINT *)tt_SnmpUtilMemAlloc((UINT)bytes);
    if (!buf) return 0;
    memcpy(buf, src.ids, bytes);
    tmp.ids = buf;
    tmp.idLength = src.idLength;
    *pOidDst = tmp;
    return 1;
}

static WINAPI INT tt_SnmpUtilOidAppend(AsnObjectIdentifier_ *pOidDst, const AsnObjectIdentifier_ *pOidSrc)
{
    if (!pOidDst || !pOidSrc || !tt_mem_readable(pOidSrc, sizeof(*pOidSrc))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if (pOidSrc->idLength == 0 || !pOidSrc->ids) return 1;
    if (!tt_mem_writable(pOidDst, sizeof(*pOidDst))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    size_t src_bytes = 0, dst_bytes = 0, new_len = 0, total_bytes = 0;
    if (!tt::checked_mul((size_t)pOidSrc->idLength, sizeof(UINT), &src_bytes) ||
        !tt_mem_readable(pOidSrc->ids, src_bytes) ||
        !tt::checked_add((size_t)pOidDst->idLength, (size_t)pOidSrc->idLength, &new_len) ||
        !tt::checked_mul(new_len, sizeof(UINT), &total_bytes) || total_bytes > (1u << 20)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if (pOidDst->idLength > 0) {
        if (!pOidDst->ids || !tt::checked_mul((size_t)pOidDst->idLength, sizeof(UINT), &dst_bytes) ||
            !tt_mem_readable(pOidDst->ids, dst_bytes)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
    }
    UINT *nb = (UINT *)tt_SnmpUtilMemAlloc((UINT)total_bytes);
    if (!nb) return 0;
    if (dst_bytes) memcpy(nb, pOidDst->ids, dst_bytes);
    memcpy(nb + pOidDst->idLength, pOidSrc->ids, src_bytes);
    if (pOidDst->ids) tt_SnmpUtilMemFree(pOidDst->ids);
    pOidDst->ids = nb;
    pOidDst->idLength = (UINT)new_len;
    return 1;
}

static WINAPI void tt_SnmpUtilOidFree(AsnObjectIdentifier_ *pOid)
{
    if (!pOid || !tt_mem_writable(pOid, sizeof(*pOid))) return;
    if (pOid->ids) tt_SnmpUtilMemFree(pOid->ids);
    pOid->ids = nullptr;
    pOid->idLength = 0;
}

static thread_local std::string g_tls_oid_str;

static WINAPI char *tt_SnmpUtilIdsToA(const UINT *ids, UINT idLength)
{
    g_tls_oid_str.clear();
    if (!ids || idLength == 0) {
        g_tls_oid_str = "<null oid>";
        return &g_tls_oid_str[0];
    }
    if (idLength > 257) idLength = 257;
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)idLength, sizeof(UINT), &bytes) || !tt_mem_readable(ids, bytes)) {
        g_tls_oid_str = "<null oid>";
        return &g_tls_oid_str[0];
    }
    char num[24];
    for (UINT i = 0; i < idLength; i++) {
        if (i) g_tls_oid_str.push_back('.');
        snprintf(num, sizeof(num), "%d", (INT)ids[i]);
        g_tls_oid_str += num;
    }
    return &g_tls_oid_str[0];
}

static WINAPI char *tt_SnmpUtilOidToA(const AsnObjectIdentifier_ *pOid)
{
    if (!pOid || !tt_mem_readable(pOid, sizeof(*pOid))) return tt_SnmpUtilIdsToA(nullptr, 0);
    return tt_SnmpUtilIdsToA(pOid->ids, pOid->idLength);
}

static WINAPI INT tt_SnmpUtilOctetsNCmp(const AsnOctetString_ *p1, const AsnOctetString_ *p2, UINT nChars)
{
    if (!p1 || !p2 || !tt_mem_readable(p1, sizeof(*p1)) || !tt_mem_readable(p2, sizeof(*p2))) return 0;
    UINT c = std::min(nChars, std::min(p1->length, p2->length));
    if (c > 0) {
        if (!p1->stream || !p2->stream || !tt_mem_readable(p1->stream, c) || !tt_mem_readable(p2->stream, c))
            return 0;
        for (UINT i = 0; i < c; i++) {
            if (p1->stream[i] != p2->stream[i])
                return (INT)p1->stream[i] - (INT)p2->stream[i];
        }
    }
    if (c == nChars) return 0;
    if (p1->length < p2->length) return -1;
    if (p1->length > p2->length) return 1;
    return 0;
}

static WINAPI INT tt_SnmpUtilOctetsCmp(const AsnOctetString_ *p1, const AsnOctetString_ *p2)
{
    if (!p1 || !p2 || !tt_mem_readable(p1, sizeof(*p1)) || !tt_mem_readable(p2, sizeof(*p2))) return 0;
    return tt_SnmpUtilOctetsNCmp(p1, p2, std::max(p1->length, p2->length));
}

static WINAPI INT tt_SnmpUtilOctetsCpy(AsnOctetString_ *pDst, const AsnOctetString_ *pSrc)
{
    if (!pDst || !tt_mem_writable(pDst, sizeof(*pDst))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if (!pSrc) {
        AsnOctetString_ empty{};
        *pDst = empty;
        return 1;
    }
    if (!tt_mem_readable(pSrc, sizeof(*pSrc))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    AsnOctetString_ src = *pSrc;
    AsnOctetString_ tmp{};
    if (src.length == 0) {
        *pDst = tmp;
        return 1;
    }
    if (!src.stream || src.length > (1u << 22) || !tt_mem_readable(src.stream, src.length)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    BYTE *buf = (BYTE *)tt_SnmpUtilMemAlloc(src.length);
    if (!buf) return 0;
    memcpy(buf, src.stream, src.length);
    tmp.stream = buf;
    tmp.length = src.length;
    tmp.dynamic = TRUE;
    *pDst = tmp;
    return 1;
}

static WINAPI void tt_SnmpUtilOctetsFree(AsnOctetString_ *pOct)
{
    if (!pOct || !tt_mem_writable(pOct, sizeof(*pOct))) return;
    if (pOct->dynamic && pOct->stream) tt_SnmpUtilMemFree(pOct->stream);
    pOct->stream = nullptr;
    pOct->length = 0;
    pOct->dynamic = FALSE;
}

static WINAPI INT tt_SnmpUtilAsnAnyCpy(AsnAny_ *pDst, const AsnAny_ *pSrc)
{
    if (!pDst || !pSrc || !tt_mem_writable(pDst, sizeof(*pDst)) || !tt_mem_readable(pSrc, sizeof(*pSrc))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    AsnAny_ src = *pSrc;
    AsnAny_ tmp{};
    tmp.asnType = src.asnType;
    switch (src.asnType) {
    case ASN_INTEGER_:
    case ASN_COUNTER32_:
    case ASN_GAUGE32_:
    case ASN_TIMETICKS_:
    case ASN_UINTEGER32_:
        tmp.asnValue.unsigned32 = src.asnValue.unsigned32;
        break;
    case ASN_COUNTER64_:
        tmp.asnValue.counter64 = src.asnValue.counter64;
        break;
    case ASN_OCTETSTRING_:
    case ASN_BITS_:
    case ASN_IPADDRESS_:
    case ASN_OPAQUE_:
        if (!tt_SnmpUtilOctetsCpy(&tmp.asnValue.string, &src.asnValue.string)) return 0;
        break;
    case ASN_OBJECTIDENTIFIER_:
        if (!tt_SnmpUtilOidCpy(&tmp.asnValue.object, &src.asnValue.object)) return 0;
        break;
    case ASN_NULL_:
    default:
        break;
    }
    *pDst = tmp;
    return 1;
}

static WINAPI void tt_SnmpUtilAsnAnyFree(AsnAny_ *pAny)
{
    if (!pAny || !tt_mem_writable(pAny, sizeof(*pAny))) return;
    switch (pAny->asnType) {
    case ASN_OCTETSTRING_:
    case ASN_BITS_:
    case ASN_IPADDRESS_:
    case ASN_OPAQUE_:
        tt_SnmpUtilOctetsFree(&pAny->asnValue.string);
        break;
    case ASN_OBJECTIDENTIFIER_:
        tt_SnmpUtilOidFree(&pAny->asnValue.object);
        break;
    default:
        break;
    }
    pAny->asnType = ASN_NULL_;
}

static WINAPI INT tt_SnmpUtilVarBindCpy(SnmpVarBind_ *pDst, const SnmpVarBind_ *pSrc)
{
    if (!pDst || !pSrc || !tt_mem_writable(pDst, sizeof(*pDst)) || !tt_mem_readable(pSrc, sizeof(*pSrc))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    SnmpVarBind_ src = *pSrc;
    SnmpVarBind_ tmp{};
    if (!tt_SnmpUtilOidCpy(&tmp.name, &src.name)) return 0;
    if (!tt_SnmpUtilAsnAnyCpy(&tmp.value, &src.value)) {
        tt_SnmpUtilOidFree(&tmp.name);
        return 0;
    }
    *pDst = tmp;
    return 1;
}

static WINAPI void tt_SnmpUtilVarBindFree(SnmpVarBind_ *pVb)
{
    if (!pVb || !tt_mem_writable(pVb, sizeof(*pVb))) return;
    tt_SnmpUtilOidFree(&pVb->name);
    tt_SnmpUtilAsnAnyFree(&pVb->value);
}

static WINAPI INT tt_SnmpUtilVarBindListCpy(SnmpVarBindList_ *pDst, const SnmpVarBindList_ *pSrc)
{
    if (!pDst || !pSrc || !tt_mem_writable(pDst, sizeof(*pDst)) || !tt_mem_readable(pSrc, sizeof(*pSrc))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    SnmpVarBindList_ src = *pSrc;
    SnmpVarBindList_ tmp{};
    if (src.len == 0) {
        *pDst = tmp;
        return 1;
    }
    size_t bytes = 0;
    if (!src.list || !tt::checked_mul((size_t)src.len, sizeof(SnmpVarBind_), &bytes) ||
        bytes > (1u << 22) || !tt_mem_readable(src.list, bytes)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    auto *arr = (SnmpVarBind_ *)tt_SnmpUtilMemAlloc((UINT)bytes);
    if (!arr) return 0;
    for (UINT i = 0; i < src.len; i++) {
        if (!tt_SnmpUtilVarBindCpy(&arr[i], &src.list[i])) {
            for (UINT j = 0; j < i; j++) tt_SnmpUtilVarBindFree(&arr[j]);
            tt_SnmpUtilMemFree(arr);
            return 0;
        }
    }
    tmp.list = arr;
    tmp.len = src.len;
    *pDst = tmp;
    return 1;
}

static WINAPI void tt_SnmpUtilVarBindListFree(SnmpVarBindList_ *pVbl)
{
    if (!pVbl || !tt_mem_writable(pVbl, sizeof(*pVbl))) return;
    if (pVbl->list) {
        size_t bytes = 0;
        if (tt::checked_mul((size_t)pVbl->len, sizeof(SnmpVarBind_), &bytes) &&
            tt_mem_writable(pVbl->list, bytes)) {
            for (UINT i = 0; i < pVbl->len; i++) tt_SnmpUtilVarBindFree(&pVbl->list[i]);
        }
        tt_SnmpUtilMemFree(pVbl->list);
    }
    pVbl->list = nullptr;
    pVbl->len = 0;
}

static WINAPI void tt_SnmpUtilPrintOid(const AsnObjectIdentifier_ *pOid) { (void)pOid; }
static WINAPI void tt_SnmpUtilPrintAsnAny(const AsnAny_ *pAny) { (void)pAny; }
static CDECL void tt_SnmpUtilDbgPrint(INT nLogLevel, const char *szFormat, ...)
{ (void)nLogLevel; (void)szFormat; }

static WINAPI DWORD tt_SnmpSvcGetUptime(void)
{
    auto &st = snmp_state();
    uint64_t now = monotonic_ms();
    uint64_t start = st.start_ms.load(std::memory_order_relaxed);
    return (DWORD)((now >= start ? (now - start) : 0u) / 10u); /* centiseconds */
}
static WINAPI void tt_SnmpSvcInitUptime(void)
{
    auto &st = snmp_state();
    st.start_ms.store(monotonic_ms(), std::memory_order_relaxed);
}
static WINAPI AsnObjectIdentifier_ *tt_SnmpSvcGetEnterpriseOID(void) { return &g_ms_enterprise_oid; }
static WINAPI void tt_SnmpSvcSetLogLevel(INT level)
{ auto &st = snmp_state(); tt::ScopedLock lk(st.mu); st.log_level = (DWORD)level; }
static WINAPI void tt_SnmpSvcSetLogType(INT type)
{ auto &st = snmp_state(); tt::ScopedLock lk(st.mu); st.log_type = (DWORD)type; }

static WINAPI void tt_SnmpSvcBufRevInPlace(BYTE *buf, UINT len)
{
    if (!buf || len <= 1 || !tt_mem_writable(buf, len)) return;
    for (UINT i = 0; i < len / 2; i++) std::swap(buf[i], buf[len - 1 - i]);
}
static WINAPI void tt_SnmpSvcBufRevAndCpy(BYTE *dst, const BYTE *src, UINT len)
{
    if (!dst || !src || len == 0 || !tt_mem_readable(src, len) || !tt_mem_writable(dst, len)) return;
    for (UINT i = 0; i < len; i++) dst[i] = src[len - 1 - i];
}
static WINAPI BOOL tt_SnmpSvcAddrIsIpx(const char *addr, char *netNum, char *nodeNum)
{ (void)addr; (void)netNum; (void)nodeNum; return FALSE; }
static WINAPI BOOL tt_SnmpSvcAddrToSocket(const char *addr, void *sockAddr)
{ (void)addr; (void)sockAddr; return FALSE; }
static WINAPI DWORD tt_SnmpSvcDecodeMessage(DWORD *a1, void *a2, void *a3, void *a4, void *a5)
{ (void)a1; (void)a2; (void)a3; (void)a4; (void)a5; return 0; }
static WINAPI DWORD tt_SnmpSvcEncodeMessage(DWORD a1, void *a2, void *a3, void *a4)
{ (void)a1; (void)a2; (void)a3; (void)a4; return 0; }
static WINAPI void  tt_SnmpSvcReleaseMessage(void *msg) { (void)msg; }
static WINAPI BOOL  tt_SnmpSvcGenerateAuthFailTrap(DWORD a1) { (void)a1; return FALSE; }
static WINAPI BOOL  tt_SnmpSvcGenerateColdStartTrap(DWORD a1) { (void)a1; return FALSE; }
static WINAPI BOOL  tt_SnmpSvcGenerateWarmStartTrap(DWORD a1) { (void)a1; return FALSE; }
static WINAPI BOOL  tt_SnmpSvcGenerateLinkDownTrap(DWORD a1, DWORD a2) { (void)a1; (void)a2; return FALSE; }
static WINAPI BOOL  tt_SnmpSvcGenerateLinkUpTrap(DWORD a1, DWORD a2) { (void)a1; (void)a2; return FALSE; }
static WINAPI BOOL  tt_SnmpSvcGenerateTrap(void *a1, DWORD a2, DWORD a3, DWORD a4, void *a5)
{ (void)a1; (void)a2; (void)a3; (void)a4; (void)a5; return FALSE; }
static WINAPI void  tt_SnmpSvcReportEvent(DWORD a1, DWORD a2, void *a3, DWORD a4)
{ (void)a1; (void)a2; (void)a3; (void)a4; }

static WINAPI DWORD tt_SnmpUtilStrlenW(const WCHAR *s)
{
    size_t n = 0;
    if (!s || !tt_safe_wcsnlen(s, 65536, &n)) return 0;
    return (DWORD)n;
}

static WINAPI INT tt_SnmpUtilAnsiToUnicode(WCHAR **ppDst, const char *pSrc, BOOL bAlloc)
{
    std::string a;
    if (!ppDst || !pSrc || !tt_mem_writable(ppDst, sizeof(*ppDst)) || !read_astr_std(pSrc, a, 32768))
        return -1;
    int need = a.empty() ? 0 : tt_acp_to_utf16(a.c_str(), (int)a.size(), nullptr, 0);
    if (need < 0) return -1;
    WCHAR *out = *ppDst;
    if (bAlloc) {
        out = (WCHAR *)tt_SnmpUtilMemAlloc((UINT)((need + 1) * sizeof(WCHAR)));
        if (!out) return -1;
        *ppDst = out;
    } else if (!out || !tt_mem_writable(out, (size_t)(need + 1) * sizeof(WCHAR))) {
        return -1;
    }
    if (need > 0) tt_acp_to_utf16(a.c_str(), (int)a.size(), out, need);
    out[need] = 0;
    return 0;
}

static WINAPI INT tt_SnmpUtilUnicodeToAnsi(char **ppDst, const WCHAR *pSrc, BOOL bAlloc)
{
    std::u16string w;
    if (!ppDst || !pSrc || !tt_mem_writable(ppDst, sizeof(*ppDst)) || !read_wstr_u16(pSrc, w, 32768))
        return -1;
    int need = w.empty() ? 0 : tt_utf16_to_acp((const WCHAR *)w.data(), (int)w.size(), nullptr, 0);
    if (need < 0) return -1;
    char *out = *ppDst;
    if (bAlloc) {
        out = (char *)tt_SnmpUtilMemAlloc((UINT)(need + 1));
        if (!out) return -1;
        *ppDst = out;
    } else if (!out || !tt_mem_writable(out, (size_t)(need + 1))) {
        return -1;
    }
    if (need > 0) tt_utf16_to_acp((const WCHAR *)w.data(), (int)w.size(), out, need);
    out[need] = 0;
    return 0;
}

/* ============================================================================
 * 2. wsnmp32.dll (48/48 Wine .spec)
 * ============================================================================ */

constexpr DWORD SNMPAPI_FAILURE_ = 0u;
constexpr DWORD SNMPAPI_SUCCESS_ = 1u;
constexpr DWORD SNMPAPI_ALLOC_ERROR_ = 2u;
constexpr DWORD SNMPAPI_OTHER_ERROR_ = 99u;
constexpr DWORD SNMPAPI_NOOP_        = 8u;
constexpr DWORD SNMPAPI_MODE_INVALID_= 16u;
constexpr DWORD SNMPAPI_OID_INVALID_ = 9u;
constexpr DWORD SNMPAPI_SESSION_INVALID_ = 13u;
constexpr DWORD SNMPAPI_SIZE_INVALID_ = 17u;

struct smiOID_ {
    uint32_t  len;
    uint32_t *ptr;
};

struct smiVENDORINFO_ {
    char     vendorName[64];
    char     vendorContact[64];
    char     vendorVersionId[32];
    char     vendorVersionDate[32];
    uint32_t vendorEnterprise;
};

struct WsnmpState {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    DWORD translate_mode = 0;  /* SNMPAPI_TRANSLATED */
    DWORD retransmit_mode = 1; /* SNMPAPI_ON */
    DWORD last_error = 0;
    uintptr_t next_sess = 0x5A00001u;
    std::unordered_set<HANDLE> sessions;
};
WsnmpState &wsnmp_state() { static WsnmpState s; return s; }

static bool parse_oid_str(const char *s, std::vector<uint32_t> &out)
{
    out.clear();
    if (!s || !*s) return false;
    const char *p = s;
    if (*p == '.') p++;
    while (*p) {
        if (*p < '0' || *p > '9') return false;
        uint64_t v = 0;
        while (*p >= '0' && *p <= '9') {
            v = v * 10u + (uint64_t)(*p - '0');
            if (v > 0xFFFFFFFFull) return false;
            p++;
        }
        out.push_back((uint32_t)v);
        if (*p == '.') { p++; if (!*p) return false; }
        else if (*p != 0) return false;
    }
    return !out.empty();
}

static WINAPI DWORD tt_SnmpStartup(DWORD *nMajor, DWORD *nMinor, DWORD *nLevel, DWORD *nTranslate, DWORD *nRetransmit)
{
    if ((nMajor && !tt_mem_writable(nMajor, 4)) ||
        (nMinor && !tt_mem_writable(nMinor, 4)) ||
        (nLevel && !tt_mem_writable(nLevel, 4)) ||
        (nTranslate && !tt_mem_writable(nTranslate, 4)) ||
        (nRetransmit && !tt_mem_writable(nRetransmit, 4)))
        return SNMPAPI_FAILURE_;
    auto &st = wsnmp_state();
    tt::ScopedLock lk(st.mu);
    if (nMajor) *nMajor = 2;
    if (nMinor) *nMinor = 0;
    if (nLevel) *nLevel = 2;
    if (nTranslate) *nTranslate = st.translate_mode;
    if (nRetransmit) *nRetransmit = st.retransmit_mode;
    return SNMPAPI_SUCCESS_;
}

static WINAPI DWORD tt_SnmpCleanup(void)
{
    auto &st = wsnmp_state();
    tt::ScopedLock lk(st.mu);
    st.sessions.clear();
    return SNMPAPI_SUCCESS_;
}

static WINAPI DWORD tt_SnmpGetTranslateMode(DWORD *mode)
{
    if (!mode || !tt_mem_writable(mode, 4)) return SNMPAPI_FAILURE_;
    auto &st = wsnmp_state();
    tt::ScopedLock lk(st.mu);
    *mode = st.translate_mode;
    return SNMPAPI_SUCCESS_;
}

static WINAPI DWORD tt_SnmpSetTranslateMode(DWORD mode)
{
    auto &st = wsnmp_state();
    tt::ScopedLock lk(st.mu);
    if (mode > 2) { st.last_error = SNMPAPI_MODE_INVALID_; return SNMPAPI_FAILURE_; }
    st.translate_mode = mode;
    return SNMPAPI_SUCCESS_;
}

static WINAPI DWORD tt_SnmpGetRetransmitMode(DWORD *mode)
{
    if (!mode || !tt_mem_writable(mode, 4)) return SNMPAPI_FAILURE_;
    auto &st = wsnmp_state();
    tt::ScopedLock lk(st.mu);
    *mode = st.retransmit_mode;
    return SNMPAPI_SUCCESS_;
}

static WINAPI DWORD tt_SnmpSetRetransmitMode(DWORD mode)
{
    auto &st = wsnmp_state();
    tt::ScopedLock lk(st.mu);
    if (mode > 1) { st.last_error = SNMPAPI_MODE_INVALID_; return SNMPAPI_FAILURE_; }
    st.retransmit_mode = mode;
    return SNMPAPI_SUCCESS_;
}

static WINAPI HANDLE tt_SnmpOpen(HANDLE hWnd, DWORD wMsg)
{
    (void)hWnd; (void)wMsg;
    auto &st = wsnmp_state();
    tt::ScopedLock lk(st.mu);
    HANDLE h = (HANDLE)(st.next_sess++);
    st.sessions.insert(h);
    return h;
}

static WINAPI HANDLE tt_SnmpCreateSession(HANDLE hWnd, DWORD wMsg, void *cb, void *cbData)
{
    (void)cb; (void)cbData;
    return tt_SnmpOpen(hWnd, wMsg);
}

static WINAPI DWORD tt_SnmpClose(HANDLE sess)
{
    auto &st = wsnmp_state();
    tt::ScopedLock lk(st.mu);
    if (st.sessions.erase(sess)) return SNMPAPI_SUCCESS_;
    st.last_error = SNMPAPI_SESSION_INVALID_;
    return SNMPAPI_FAILURE_;
}

static WINAPI DWORD tt_SnmpGetVendorInfo(smiVENDORINFO_ *vi)
{
    if (!vi || !tt_mem_writable(vi, sizeof(*vi))) return SNMPAPI_FAILURE_;
    memset(vi, 0, sizeof(*vi));
    snprintf(vi->vendorName, sizeof(vi->vendorName), "Microsoft Corporation");
    snprintf(vi->vendorContact, sizeof(vi->vendorContact), "Microsoft");
    snprintf(vi->vendorVersionId, sizeof(vi->vendorVersionId), "2.0");
    snprintf(vi->vendorVersionDate, sizeof(vi->vendorVersionDate), "01/01/2020");
    vi->vendorEnterprise = 311;
    return SNMPAPI_SUCCESS_;
}

static WINAPI DWORD tt_SnmpStrToOid(const char *str, smiOID_ *dst)
{
    std::string s;
    if (!str || !dst || !read_astr_std(str, s, 2048) || !tt_mem_writable(dst, sizeof(*dst)))
        return SNMPAPI_FAILURE_;
    std::vector<uint32_t> ids;
    if (!parse_oid_str(s.c_str(), ids)) {
        auto &st = wsnmp_state(); tt::ScopedLock lk(st.mu); st.last_error = SNMPAPI_OID_INVALID_;
        return SNMPAPI_FAILURE_;
    }
    uint32_t *buf = (uint32_t *)tt_SnmpUtilMemAlloc((UINT)(ids.size() * sizeof(uint32_t)));
    if (!buf) return SNMPAPI_FAILURE_;
    memcpy(buf, ids.data(), ids.size() * sizeof(uint32_t));
    dst->len = (uint32_t)ids.size();
    dst->ptr = buf;
    return dst->len;
}

static WINAPI DWORD tt_SnmpOidToStr(const smiOID_ *src, DWORD size, char *str)
{
    if (!src || !str || size == 0 || !tt_mem_readable(src, sizeof(*src)) || !tt_mem_writable(str, size))
        return SNMPAPI_FAILURE_;
    if (src->len == 0 || !src->ptr) return SNMPAPI_FAILURE_;
    size_t rbytes = 0;
    if (!tt::checked_mul((size_t)src->len, sizeof(uint32_t), &rbytes) || !tt_mem_readable(src->ptr, rbytes))
        return SNMPAPI_FAILURE_;
    std::string out;
    char num[24];
    for (uint32_t i = 0; i < src->len; i++) {
        if (i) out.push_back('.');
        snprintf(num, sizeof(num), "%u", src->ptr[i]);
        out += num;
    }
    if (out.size() + 1 > size) {
        auto &st = wsnmp_state(); tt::ScopedLock lk(st.mu); st.last_error = SNMPAPI_SIZE_INVALID_;
        return SNMPAPI_FAILURE_;
    }
    memcpy(str, out.c_str(), out.size() + 1);
    return (DWORD)(out.size() + 1);
}

static WINAPI DWORD tt_SnmpOidCopy(const smiOID_ *src, smiOID_ *dst)
{
    if (!src || !dst || !tt_mem_readable(src, sizeof(*src)) || !tt_mem_writable(dst, sizeof(*dst)))
        return SNMPAPI_FAILURE_;
    if (src->len == 0 || !src->ptr) { dst->len = 0; dst->ptr = nullptr; return SNMPAPI_FAILURE_; }
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)src->len, sizeof(uint32_t), &bytes) || bytes > (1u << 20) ||
        !tt_mem_readable(src->ptr, bytes))
        return SNMPAPI_FAILURE_;
    uint32_t *buf = (uint32_t *)tt_SnmpUtilMemAlloc((UINT)bytes);
    if (!buf) return SNMPAPI_FAILURE_;
    memcpy(buf, src->ptr, bytes);
    dst->len = src->len;
    dst->ptr = buf;
    return dst->len;
}

static WINAPI DWORD tt_SnmpOidCompare(const smiOID_ *x, const smiOID_ *y, DWORD maxlen, int32_t *result)
{
    if (!x || !y || !result || !tt_mem_readable(x, sizeof(*x)) || !tt_mem_readable(y, sizeof(*y)) ||
        !tt_mem_writable(result, sizeof(*result))) {
        auto &st = wsnmp_state(); tt::ScopedLock lk(st.mu); st.last_error = SNMPAPI_OID_INVALID_;
        return SNMPAPI_FAILURE_;
    }
    uint32_t lim = maxlen ? std::min(maxlen, std::min(x->len, y->len)) : std::min(x->len, y->len);
    if (lim > 0) {
        size_t bytes = 0;
        if (!x->ptr || !y->ptr || !tt::checked_mul((size_t)lim, sizeof(uint32_t), &bytes) ||
            !tt_mem_readable(x->ptr, bytes) || !tt_mem_readable(y->ptr, bytes)) {
            auto &st = wsnmp_state(); tt::ScopedLock lk(st.mu); st.last_error = SNMPAPI_OID_INVALID_;
            return SNMPAPI_FAILURE_;
        }
        for (uint32_t i = 0; i < lim; i++) {
            if (x->ptr[i] != y->ptr[i]) { *result = (x->ptr[i] < y->ptr[i]) ? -1 : 1; return SNMPAPI_SUCCESS_; }
        }
    }
    if (maxlen && lim == maxlen) { *result = 0; return SNMPAPI_SUCCESS_; }
    *result = (x->len < y->len) ? -1 : ((x->len > y->len) ? 1 : 0);
    return SNMPAPI_SUCCESS_;
}

static WINAPI DWORD tt_SnmpFreeDescriptor(DWORD syntax, void *desc)
{
    (void)syntax;
    if (!desc || !tt_mem_writable(desc, sizeof(smiOID_))) return SNMPAPI_FAILURE_;
    auto *d = (smiOID_ *)desc;
    if (d->ptr) tt_SnmpUtilMemFree(d->ptr);
    d->ptr = nullptr;
    d->len = 0;
    return SNMPAPI_SUCCESS_;
}

static WINAPI DWORD tt_SnmpGetLastError(HANDLE sess)
{ (void)sess; auto &st = wsnmp_state(); tt::ScopedLock lk(st.mu); return st.last_error; }

static WINAPI DWORD tt_SnmpGetTimeout(HANDLE ent, DWORD *pol, DWORD *adj)
{
    (void)ent;
    if (pol && tt_mem_writable(pol, 4)) *pol = 100;
    if (adj && tt_mem_writable(adj, 4)) *adj = 100;
    return SNMPAPI_SUCCESS_;
}
static WINAPI DWORD tt_SnmpSetTimeout(HANDLE ent, DWORD to) { (void)ent; (void)to; return SNMPAPI_SUCCESS_; }
static WINAPI DWORD tt_SnmpSetRetry(HANDLE ent, DWORD r) { (void)ent; (void)r; return SNMPAPI_SUCCESS_; }
static WINAPI DWORD tt_SnmpGetRetry(HANDLE ent, DWORD *pol, DWORD *act)
{
    (void)ent;
    if (pol && tt_mem_writable(pol, 4)) *pol = 3;
    if (act && tt_mem_writable(act, 4)) *act = 3;
    return SNMPAPI_SUCCESS_;
}
static WINAPI DWORD tt_wsnmp_ConveyAgentAddress(DWORD mode) { (void)mode; return SNMPAPI_SUCCESS_; }
static WINAPI DWORD tt_wsnmp_SetAgentAddress(const char *addr) { (void)addr; return SNMPAPI_SUCCESS_; }
static WINAPI DWORD tt_SnmpSendMsg(HANDLE s, HANDLE src, HANDLE dst, HANDLE ctx, HANDLE pdu)
{ (void)s; (void)src; (void)dst; (void)ctx; (void)pdu; return SNMPAPI_FAILURE_; }
static WINAPI DWORD tt_SnmpRecvMsg(HANDLE s, HANDLE *src, HANDLE *dst, HANDLE *ctx, HANDLE *pdu)
{ (void)s; (void)src; (void)dst; (void)ctx; (void)pdu; return SNMPAPI_FAILURE_; }
static WINAPI DWORD tt_SnmpRegister(HANDLE s, HANDLE src, HANDLE dst, HANDLE ctx, void *notf, DWORD state)
{ (void)s; (void)src; (void)dst; (void)ctx; (void)notf; (void)state; return SNMPAPI_FAILURE_; }
static WINAPI DWORD tt_SnmpListen(HANDLE ent, DWORD st) { (void)ent; (void)st; return SNMPAPI_FAILURE_; }
static WINAPI DWORD tt_SnmpCancelMsg(HANDLE s, DWORD req) { (void)s; (void)req; return SNMPAPI_NOOP_; }
static WINAPI HANDLE tt_SnmpStrToEntity(HANDLE s, const char *str) { (void)s; (void)str; return nullptr; }
static WINAPI DWORD tt_SnmpEntityToStr(HANDLE ent, DWORD sz, char *str) { (void)ent; (void)sz; (void)str; return SNMPAPI_FAILURE_; }
static WINAPI DWORD tt_SnmpFreeEntity(HANDLE ent) { (void)ent; return SNMPAPI_SUCCESS_; }
static WINAPI DWORD tt_SnmpSetPort(HANDLE ent, DWORD port) { (void)ent; (void)port; return SNMPAPI_SUCCESS_; }
static WINAPI HANDLE tt_SnmpStrToContext(HANDLE s, const void *str) { (void)s; (void)str; return nullptr; }
static WINAPI DWORD tt_SnmpContextToStr(HANDLE ctx, void *str) { (void)ctx; (void)str; return SNMPAPI_FAILURE_; }
static WINAPI DWORD tt_SnmpFreeContext(HANDLE ctx) { (void)ctx; return SNMPAPI_SUCCESS_; }
static WINAPI HANDLE tt_SnmpCreatePdu(HANDLE s, DWORD t, DWORD req, DWORD err, DWORD idx, HANDLE vbl)
{ (void)s; (void)t; (void)req; (void)err; (void)idx; (void)vbl; return nullptr; }
static WINAPI DWORD tt_SnmpGetPduData(HANDLE pdu, DWORD *t, DWORD *req, DWORD *err, DWORD *idx, HANDLE *vbl)
{ (void)pdu; (void)t; (void)req; (void)err; (void)idx; (void)vbl; return SNMPAPI_FAILURE_; }
static WINAPI DWORD tt_SnmpSetPduData(HANDLE pdu, const DWORD *t, const DWORD *req, const DWORD *err, const DWORD *idx, const HANDLE *vbl)
{ (void)pdu; (void)t; (void)req; (void)err; (void)idx; (void)vbl; return SNMPAPI_FAILURE_; }
static WINAPI HANDLE tt_SnmpDuplicatePdu(HANDLE s, HANDLE pdu) { (void)s; (void)pdu; return nullptr; }
static WINAPI DWORD tt_SnmpFreePdu(HANDLE pdu) { (void)pdu; return SNMPAPI_SUCCESS_; }
static WINAPI HANDLE tt_SnmpCreateVbl(HANDLE s, const void *name, const void *val) { (void)s; (void)name; (void)val; return nullptr; }
static WINAPI HANDLE tt_SnmpDuplicateVbl(HANDLE s, HANDLE vbl) { (void)s; (void)vbl; return nullptr; }
static WINAPI DWORD tt_SnmpFreeVbl(HANDLE vbl) { (void)vbl; return SNMPAPI_SUCCESS_; }
static WINAPI DWORD tt_SnmpCountVbl(HANDLE vbl) { (void)vbl; return 0; }
static WINAPI DWORD tt_SnmpGetVb(HANDLE vbl, DWORD idx, void *name, void *val) { (void)vbl; (void)idx; (void)name; (void)val; return SNMPAPI_FAILURE_; }
static WINAPI DWORD tt_SnmpSetVb(HANDLE vbl, DWORD idx, const void *name, const void *val) { (void)vbl; (void)idx; (void)name; (void)val; return SNMPAPI_FAILURE_; }
static WINAPI DWORD tt_SnmpDeleteVb(HANDLE vbl, DWORD idx) { (void)vbl; (void)idx; return SNMPAPI_FAILURE_; }
static WINAPI DWORD tt_SnmpEncodeMsg(HANDLE s, HANDLE src, HANDLE dst, HANDLE ctx, HANDLE pdu, void *buf)
{ (void)s; (void)src; (void)dst; (void)ctx; (void)pdu; (void)buf; return SNMPAPI_FAILURE_; }
static WINAPI DWORD tt_SnmpDecodeMsg(HANDLE s, HANDLE *src, HANDLE *dst, HANDLE *ctx, HANDLE *pdu, const void *buf)
{ (void)s; (void)src; (void)dst; (void)ctx; (void)pdu; (void)buf; return SNMPAPI_FAILURE_; }

/* ============================================================================
 * 3. inetmib1.dll (4/4) & 4. mgmtapi.dll (9/9)
 * ============================================================================ */

static UINT g_mib2_ids[] = { 1, 3, 6, 1, 2, 1 };

static WINAPI BOOL tt_SnmpExtensionInit(DWORD dwUptimeReference, HANDLE *phTrapEvent, AsnObjectIdentifier_ *pFirstRegion)
{
    (void)dwUptimeReference;
    if (phTrapEvent) {
        if (!tt_mem_writable(phTrapEvent, sizeof(*phTrapEvent))) return FALSE;
        *phTrapEvent = nullptr;
    }
    if (pFirstRegion) {
        if (!tt_mem_writable(pFirstRegion, sizeof(*pFirstRegion))) return FALSE;
        pFirstRegion->idLength = 6;
        pFirstRegion->ids = g_mib2_ids;
    }
    return TRUE;
}

static WINAPI BOOL tt_SnmpExtensionInitEx(AsnObjectIdentifier_ *pNextRegion)
{
    (void)pNextRegion;
    return FALSE; /* no additional regions */
}

static WINAPI BOOL tt_SnmpExtensionQuery(BYTE bPduType, SnmpVarBindList_ *pVarBindList,
                                         int32_t *pErrorStatus, int32_t *pErrorIndex)
{
    (void)bPduType; (void)pVarBindList;
    if (!pErrorStatus || !pErrorIndex || !tt_mem_writable(pErrorStatus, 4) || !tt_mem_writable(pErrorIndex, 4))
        return FALSE;
    *pErrorStatus = 2; /* SNMP_ERRORSTATUS_NOSUCHNAME */
    *pErrorIndex = 1;
    return TRUE;
}

static WINAPI BOOL tt_SnmpExtensionTrap(AsnObjectIdentifier_ *ent, int32_t *gen, int32_t *spec,
                                        uint32_t *ts, SnmpVarBindList_ *vbl)
{ (void)ent; (void)gen; (void)spec; (void)ts; (void)vbl; return FALSE; }

struct MgmtState {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    uintptr_t next_h = 0x4600001u;
    std::unordered_set<HANDLE> sessions;
};
MgmtState &mgmt_state() { static MgmtState s; return s; }

static WINAPI HANDLE tt_SnmpMgrOpen(const char *agent, const char *community, INT timeout, INT retries)
{
    (void)timeout; (void)retries;
    std::string a, c;
    if (!agent || !read_astr_std(agent, a, 512) || a.empty() || !read_astr_std(community, c, 512)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    auto &st = mgmt_state();
    tt::ScopedLock lk(st.mu);
    HANDLE h = (HANDLE)(st.next_h++);
    st.sessions.insert(h);
    return h;
}

static WINAPI BOOL tt_SnmpMgrClose(HANDLE session)
{
    auto &st = mgmt_state();
    tt::ScopedLock lk(st.mu);
    if (st.sessions.erase(session)) return TRUE;
    tt_set_last_error(ERROR_INVALID_HANDLE);
    return FALSE;
}

static WINAPI BOOL tt_SnmpMgrRequest(HANDLE session, BYTE reqType, SnmpVarBindList_ *vbl, int32_t *errStatus, int32_t *errIndex)
{
    (void)reqType; (void)vbl;
    bool valid = false;
    {
        auto &st = mgmt_state(); tt::ScopedLock lk(st.mu);
        valid = st.sessions.count(session) > 0;
    }
    if (!valid) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (errStatus && tt_mem_writable(errStatus, 4)) *errStatus = 0;
    if (errIndex && tt_mem_writable(errIndex, 4)) *errIndex = 0;
    tt_set_last_error(40 /* SNMP_MGMTAPI_TIMEOUT */);
    return FALSE;
}

static WINAPI BOOL tt_SnmpMgrStrToOid(const char *str, AsnObjectIdentifier_ *oid)
{
    std::string s;
    if (!str || !oid || !read_astr_std(str, s, 2048) || !tt_mem_writable(oid, sizeof(*oid))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::vector<uint32_t> ids;
    if (!parse_oid_str(s.c_str(), ids)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    UINT *buf = (UINT *)tt_SnmpUtilMemAlloc((UINT)(ids.size() * sizeof(UINT)));
    if (!buf) return FALSE;
    memcpy(buf, ids.data(), ids.size() * sizeof(UINT));
    oid->idLength = (UINT)ids.size();
    oid->ids = buf;
    return TRUE;
}

static WINAPI BOOL tt_SnmpMgrOidToStr(const AsnObjectIdentifier_ *oid, char **ppStr)
{
    if (!oid || !ppStr || !tt_mem_readable(oid, sizeof(*oid)) || !tt_mem_writable(ppStr, sizeof(*ppStr))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    *ppStr = nullptr;
    size_t rbytes = 0;
    if (oid->idLength == 0 || !oid->ids ||
        !tt::checked_mul((size_t)oid->idLength, sizeof(UINT), &rbytes) ||
        rbytes > (1u << 20) || !tt_mem_readable(oid->ids, rbytes)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    const char *s = tt_SnmpUtilOidToA(oid);
    size_t len = strlen(s) + 1;
    char *out = (char *)tt_SnmpUtilMemAlloc((UINT)len);
    if (!out) return FALSE;
    memcpy(out, s, len);
    *ppStr = out;
    return TRUE;
}

static WINAPI BOOL tt_SnmpMgrTrapListen(HANDLE *phTrapEvent)
{
    if (!phTrapEvent || !tt_mem_writable(phTrapEvent, sizeof(*phTrapEvent))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    *phTrapEvent = nullptr;
    tt_set_last_error(ERR_SERVICE_NOT_ACTIVE_);
    return FALSE;
}

static WINAPI BOOL tt_SnmpMgrGetTrap(void *a1, void *a2, void *a3, void *a4, void *a5, void *a6)
{ (void)a1; (void)a2; (void)a3; (void)a4; (void)a5; (void)a6; tt_set_last_error(ERR_NO_MORE_ITEMS_); return FALSE; }
static WINAPI BOOL tt_SnmpMgrGetTrapEx(void *a1, void *a2, void *a3, void *a4, void *a5, void *a6, void *a7, void *a8)
{ (void)a1; (void)a2; (void)a3; (void)a4; (void)a5; (void)a6; (void)a7; (void)a8; tt_set_last_error(ERR_NO_MORE_ITEMS_); return FALSE; }
static WINAPI BOOL tt_SnmpMgrCtl(HANDLE s, DWORD code, void *inB, DWORD inL, void *outB, DWORD outL, DWORD *ret)
{ (void)s; (void)code; (void)inB; (void)inL; (void)outB; (void)outL; if (ret && tt_mem_writable(ret, 4)) *ret = 0; return FALSE; }

/* ============================================================================
 * 5. wsdapi.dll (45/45 Wine .spec — real linked memory pool + WSDXML + COM)
 * ============================================================================ */

static pthread_mutex_t g_wsd_cfg_mu = PTHREAD_MUTEX_INITIALIZER;
static DWORD g_wsd_max_inbound = 32768u;

static WINAPI void *tt_WSDAllocateLinkedMemory(void *pParent, size_t cbSize)
{ return tt_wsd::wsd_linked_alloc(pParent, cbSize); }
static WINAPI void tt_WSDFreeLinkedMemory(void *pVoid)
{ tt_wsd::wsd_linked_free(pVoid); }
static WINAPI void tt_WSDAttachLinkedMemory(void *pParent, void *pChild)
{ tt_wsd::wsd_linked_attach(pParent, pChild); }
static WINAPI void tt_WSDDetachLinkedMemory(void *pVoid)
{ tt_wsd::wsd_linked_detach(pVoid); }

static WINAPI HRESULT tt_WSDXMLCreateContext(void **ppContext)
{
    if (!ppContext || !tt_mem_writable(ppContext, sizeof(*ppContext))) return HR_E_POINTER_;
    *ppContext = nullptr;
    auto *obj = new (std::nothrow) tt_wsd::WsdXmlContextImpl();
    if (!obj) return HR_E_OUTOFMEM_;
    *ppContext = static_cast<tt_wsd::IWSDXMLContextObj *>(obj);
    return 0;
}

static WINAPI HRESULT tt_WSDCreateUdpAddress(void **ppAddress)
{
    if (!ppAddress || !tt_mem_writable(ppAddress, sizeof(*ppAddress))) return HR_E_POINTER_;
    *ppAddress = nullptr;
    auto *obj = new (std::nothrow) tt_wsd::WsdUdpAddressImpl();
    if (!obj) return HR_E_OUTOFMEM_;
    *ppAddress = static_cast<tt_wsd::IWSDUdpAddressObj *>(obj);
    return 0;
}

static WINAPI HRESULT tt_WSDCreateUdpMessageParameters(void **ppTxParams)
{
    if (!ppTxParams || !tt_mem_writable(ppTxParams, sizeof(*ppTxParams))) return HR_E_POINTER_;
    *ppTxParams = nullptr;
    auto *obj = new (std::nothrow) tt_wsd::WsdUdpMsgParamsImpl();
    if (!obj) return HR_E_OUTOFMEM_;
    *ppTxParams = static_cast<tt_wsd::IWSDUdpMessageParametersObj *>(obj);
    return 0;
}

static WINAPI HRESULT tt_WSDCreateDiscoveryProvider(void *pContext, void **ppProvider)
{
    if (!ppProvider || !tt_mem_writable(ppProvider, sizeof(*ppProvider))) return HR_E_POINTER_;
    *ppProvider = nullptr;
    if (pContext && !tt_wsd::com_ptr_readable(pContext)) return HR_E_INVALIDARG_;
    auto *obj = new (std::nothrow) tt_wsd::WsdDiscoveryProviderImpl((tt_wsd::IWSDXMLContextObj *)pContext);
    if (!obj) return HR_E_OUTOFMEM_;
    *ppProvider = static_cast<tt_wsd::IWSDiscoveryProviderObj *>(obj);
    return 0;
}

static WINAPI HRESULT tt_WSDCreateDiscoveryProvider2(void *pContext, void *cfg, DWORD cfgCnt, void **ppProvider)
{ (void)cfg; (void)cfgCnt; return tt_WSDCreateDiscoveryProvider(pContext, ppProvider); }

static WINAPI HRESULT tt_WSDCreateDiscoveryPublisher(void *pContext, void **ppPublisher)
{
    if (!ppPublisher || !tt_mem_writable(ppPublisher, sizeof(*ppPublisher))) return HR_E_POINTER_;
    *ppPublisher = nullptr;
    if (pContext && !tt_wsd::com_ptr_readable(pContext)) return HR_E_INVALIDARG_;
    auto *obj = new (std::nothrow) tt_wsd::WsdDiscoveryPublisherImpl((tt_wsd::IWSDXMLContextObj *)pContext);
    if (!obj) return HR_E_OUTOFMEM_;
    *ppPublisher = static_cast<tt_wsd::IWSDiscoveryPublisherObj *>(obj);
    return 0;
}

static WINAPI HRESULT tt_WSDCreateDiscoveryPublisher2(void *pContext, void *cfg, DWORD cfgCnt, void **ppPublisher)
{ (void)cfg; (void)cfgCnt; return tt_WSDCreateDiscoveryPublisher(pContext, ppPublisher); }

static WINAPI HRESULT tt_WSDXMLAddChild(tt_wsd::WSDXML_ELEMENT_T *pParent, tt_wsd::WSDXML_ELEMENT_T *pChild)
{
    if (!pParent || !pChild || pParent == pChild ||
        !tt_mem_writable(pParent, sizeof(*pParent)) || !tt_mem_writable(pChild, sizeof(*pChild)))
        return HR_E_INVALIDARG_;
    if (pChild->Node.Parent) return HR_E_INVALIDARG_;
    if (!pParent->FirstChild) {
        pChild->Node.Parent = pParent;
        pParent->FirstChild = &pChild->Node;
    } else {
        tt_wsd::WSDXML_NODE_T *cur = pParent->FirstChild;
        tt_wsd::WSDXML_NODE_T *slow = cur;
        size_t steps = 0;
        while (true) {
            if (++steps > 65536u || !tt_mem_readable(cur, sizeof(*cur))) return HR_E_INVALIDARG_;
            if (cur == &pChild->Node) return HR_E_INVALIDARG_;
            if (!cur->Next) break;
            cur = cur->Next;
            if ((steps & 1u) == 0u) slow = slow->Next;
            if (cur == slow) return HR_E_INVALIDARG_;
        }
        if (!tt_mem_writable(cur, sizeof(*cur))) return HR_E_INVALIDARG_;
        pChild->Node.Parent = pParent;
        cur->Next = &pChild->Node;
    }
    return 0;
}

static WINAPI HRESULT tt_WSDXMLAddSibling(tt_wsd::WSDXML_ELEMENT_T *pFirst, tt_wsd::WSDXML_ELEMENT_T *pSecond)
{
    if (!pFirst || !pSecond || pFirst == pSecond ||
        !tt_mem_writable(pFirst, sizeof(*pFirst)) || !tt_mem_writable(pSecond, sizeof(*pSecond)))
        return HR_E_INVALIDARG_;
    if (!pFirst->Node.Parent || pSecond->Node.Parent) return HR_E_INVALIDARG_;
    tt_wsd::WSDXML_NODE_T *cur = &pFirst->Node;
    tt_wsd::WSDXML_NODE_T *slow = cur;
    size_t steps = 0;
    while (cur->Next) {
        if (++steps > 65536u || !tt_mem_readable(cur->Next, sizeof(*cur))) return HR_E_INVALIDARG_;
        if (cur->Next == &pSecond->Node) return HR_E_INVALIDARG_;
        cur = cur->Next;
        if ((steps & 1u) == 0u) slow = slow->Next;
        if (cur == slow) return HR_E_INVALIDARG_;
    }
    if (!tt_mem_writable(cur, sizeof(*cur))) return HR_E_INVALIDARG_;
    pSecond->Node.Parent = pFirst->Node.Parent;
    cur->Next = &pSecond->Node;
    return 0;
}

static WINAPI HRESULT tt_WSDXMLBuildAnyForSingleElement(tt_wsd::WSDXML_NAME_T *pElementName, const WCHAR *pszText,
                                                        tt_wsd::WSDXML_ELEMENT_T **ppAny)
{
    if (!pElementName || !tt_mem_readable(pElementName, sizeof(*pElementName))) return HR_E_INVALIDARG_;
    if (!ppAny || !tt_mem_writable(ppAny, sizeof(*ppAny))) return HR_E_POINTER_;
    *ppAny = nullptr;
    std::u16string txt, local, uri, pref;
    if (pszText && !read_wstr_u16(pszText, txt, 8192)) return HR_E_INVALIDARG_;
    if (pElementName->LocalName && !read_wstr_u16(pElementName->LocalName, local, 8192)) return HR_E_INVALIDARG_;
    bool has_space = false;
    WORD enc = 0;
    if (pElementName->Space) {
        if (!tt_mem_readable(pElementName->Space, sizeof(*pElementName->Space))) return HR_E_INVALIDARG_;
        has_space = true;
        enc = pElementName->Space->Encoding;
        if (pElementName->Space->Uri && !read_wstr_u16(pElementName->Space->Uri, uri, 8192)) return HR_E_INVALIDARG_;
        if (pElementName->Space->PreferredPrefix && !read_wstr_u16(pElementName->Space->PreferredPrefix, pref, 8192))
            return HR_E_INVALIDARG_;
    }

    auto *el = (tt_wsd::WSDXML_ELEMENT_T *)tt_WSDAllocateLinkedMemory(nullptr, sizeof(tt_wsd::WSDXML_ELEMENT_T));
    if (!el) return HR_E_OUTOFMEM_;
    auto *nm = (tt_wsd::WSDXML_NAME_T *)tt_WSDAllocateLinkedMemory(el, sizeof(tt_wsd::WSDXML_NAME_T));
    if (!nm) { tt_WSDFreeLinkedMemory(el); return HR_E_OUTOFMEM_; }
    if (pElementName->LocalName) {
        auto *lc = (WCHAR *)tt_WSDAllocateLinkedMemory(el, (local.size() + 1) * sizeof(WCHAR));
        if (!lc) { tt_WSDFreeLinkedMemory(el); return HR_E_OUTOFMEM_; }
        if (!local.empty()) memcpy(lc, local.data(), local.size() * sizeof(WCHAR));
        lc[local.size()] = 0;
        nm->LocalName = lc;
    }
    if (has_space) {
        auto *sp = (tt_wsd::WSDXML_NAMESPACE_T *)tt_WSDAllocateLinkedMemory(el, sizeof(tt_wsd::WSDXML_NAMESPACE_T));
        if (!sp) { tt_WSDFreeLinkedMemory(el); return HR_E_OUTOFMEM_; }
        sp->Encoding = enc;
        if (pElementName->Space->Uri) {
            auto *uc = (WCHAR *)tt_WSDAllocateLinkedMemory(el, (uri.size() + 1) * sizeof(WCHAR));
            if (!uc) { tt_WSDFreeLinkedMemory(el); return HR_E_OUTOFMEM_; }
            if (!uri.empty()) memcpy(uc, uri.data(), uri.size() * sizeof(WCHAR));
            uc[uri.size()] = 0;
            sp->Uri = uc;
        }
        if (pElementName->Space->PreferredPrefix) {
            auto *pc = (WCHAR *)tt_WSDAllocateLinkedMemory(el, (pref.size() + 1) * sizeof(WCHAR));
            if (!pc) { tt_WSDFreeLinkedMemory(el); return HR_E_OUTOFMEM_; }
            if (!pref.empty()) memcpy(pc, pref.data(), pref.size() * sizeof(WCHAR));
            pc[pref.size()] = 0;
            sp->PreferredPrefix = pc;
        }
        nm->Space = sp;
    }
    el->Node.Type = 0; /* ElementType */
    el->Name = nm;
    if (pszText) {
        auto *tn = (tt_wsd::WSDXML_TEXT_T *)tt_WSDAllocateLinkedMemory(el, sizeof(tt_wsd::WSDXML_TEXT_T));
        auto *tc = (WCHAR *)tt_WSDAllocateLinkedMemory(el, (txt.size() + 1) * sizeof(WCHAR));
        if (!tn || !tc) { tt_WSDFreeLinkedMemory(el); return HR_E_OUTOFMEM_; }
        memcpy(tc, txt.data(), txt.size() * sizeof(WCHAR));
        tc[txt.size()] = 0;
        tn->Node.Type = 1; /* TextType */
        tn->Node.Parent = el;
        tn->Text = tc;
        el->FirstChild = &tn->Node;
    }
    *ppAny = el;
    return 0;
}

static WINAPI HRESULT tt_WSDXMLCleanupElement(tt_wsd::WSDXML_ELEMENT_T *pAny)
{
    if (!pAny) return HR_E_INVALIDARG_;
    tt_WSDFreeLinkedMemory(pAny);
    return 0;
}

static WINAPI HRESULT tt_WSDXMLGetValueFromAny(const WCHAR *pszNs, const WCHAR *pszName,
                                               tt_wsd::WSDXML_ELEMENT_T *pAny, const WCHAR **ppszValue)
{
    if (!pAny) return HR_E_INVALIDARG_;
    if (!ppszValue || !tt_mem_writable(ppszValue, sizeof(*ppszValue))) return HR_E_POINTER_;
    if (!pszNs || !pszName) return HR_E_INVALIDARG_;
    std::u16string ns, nm;
    if (!read_wstr_u16(pszNs, ns, 8192) || !read_wstr_u16(pszName, nm, 8192)) return HR_E_INVALIDARG_;
    tt_wsd::WSDXML_NODE_T *cur = &pAny->Node;
    tt_wsd::WSDXML_NODE_T *slow = cur;
    size_t steps = 0;
    while (cur) {
        if (++steps > 65536u || !tt_mem_readable(cur, sizeof(*cur))) break;
        tt_wsd::WSDXML_NODE_T *next = cur->Next;
        if (cur->Type == 0) {
            auto *el = (tt_wsd::WSDXML_ELEMENT_T *)cur;
            if (!tt_mem_readable(el, sizeof(*el))) break;
            if (el->Name && tt_mem_readable(el->Name, sizeof(*el->Name))) {
                std::u16string ens, enm;
                bool ok = true;
                if (el->Name->Space) {
                    if (!tt_mem_readable(el->Name->Space, sizeof(*el->Name->Space)) ||
                        !read_wstr_u16(el->Name->Space->Uri, ens))
                        ok = false;
                }
                if (ok && !read_wstr_u16(el->Name->LocalName, enm)) ok = false;
                if (ok && ens == ns && enm == nm) {
                    if (el->FirstChild && tt_mem_readable(el->FirstChild, sizeof(tt_wsd::WSDXML_TEXT_T)) &&
                        el->FirstChild->Type == 1) {
                        *ppszValue = ((tt_wsd::WSDXML_TEXT_T *)el->FirstChild)->Text;
                        return 0;
                    }
                    return HR_E_FAIL_;
                }
            }
        }
        cur = next;
        if ((steps & 1u) == 0u && slow) slow = slow->Next;
        if (cur && cur == slow) break;
    }
    return HR_E_FAIL_;
}

static WINAPI HRESULT tt_WSDXMLCompareNames(const tt_wsd::WSDXML_NAME_T *n1, const tt_wsd::WSDXML_NAME_T *n2)
{
    if (!n1 || !n2 || !tt_mem_readable(n1, sizeof(*n1)) || !tt_mem_readable(n2, sizeof(*n2)))
        return HR_E_INVALIDARG_;
    std::u16string l1, l2, u1, u2;
    if (!read_wstr_u16(n1->LocalName, l1) || !read_wstr_u16(n2->LocalName, l2))
        return HR_E_INVALIDARG_;
    if (n1->Space) {
        if (!tt_mem_readable(n1->Space, sizeof(*n1->Space)) || !read_wstr_u16(n1->Space->Uri, u1))
            return HR_E_INVALIDARG_;
    }
    if (n2->Space) {
        if (!tt_mem_readable(n2->Space, sizeof(*n2->Space)) || !read_wstr_u16(n2->Space->Uri, u2))
            return HR_E_INVALIDARG_;
    }
    return (l1 == l2 && u1 == u2) ? 0 : 1 /* S_FALSE */;
}

static WINAPI HRESULT tt_WSDGetConfigurationOption(DWORD opt, void *buf, DWORD cb)
{
    if (!buf || cb < 4 || !tt_mem_writable(buf, cb)) return HR_E_INVALIDARG_;
    tt::ScopedLock lk(g_wsd_cfg_mu);
    if (opt == 1u /* WSDAPI_OPTION_MAX_INBOUND_MESSAGE_SIZE */) {
        *(DWORD *)buf = g_wsd_max_inbound;
        return 0;
    }
    return HR_E_INVALIDARG_;
}

static WINAPI HRESULT tt_WSDSetConfigurationOption(DWORD opt, void *buf, DWORD cb)
{
    if (!buf || cb < 4 || !tt_mem_readable(buf, cb)) return HR_E_INVALIDARG_;
    tt::ScopedLock lk(g_wsd_cfg_mu);
    if (opt == 1u) {
        g_wsd_max_inbound = *(const DWORD *)buf;
        return 0;
    }
    return HR_E_INVALIDARG_;
}

static WINAPI DWORD tt_WSDGenerateRandomDelay(DWORD minDelay, DWORD maxDelay)
{
    if (minDelay >= maxDelay) return minDelay;
    uint64_t span = (uint64_t)maxDelay - (uint64_t)minDelay + 1ull;
    return (DWORD)((uint64_t)minDelay + (monotonic_ms() % span));
}

static WINAPI HRESULT tt_WSDAddFirewallCheck(void *a1) { (void)a1; return 0; }
static WINAPI HRESULT tt_WSDRemoveFirewallCheck(void *a1) { (void)a1; return 0; }
static WINAPI HRESULT tt_WSDNotifyNetworkChange(void *a1, void *a2) { (void)a1; (void)a2; return HR_E_NOTIMPL_; }
static WINAPI HRESULT tt_WSDCancelNetworkChangeNotify(void *a1) { (void)a1; return 0; }
static WINAPI HRESULT tt_WSDCopyNameList(const void *src, void **dst)
{ if (dst && tt_mem_writable(dst, sizeof(*dst))) *dst = nullptr; (void)src; return HR_E_NOTIMPL_; }
static WINAPI HRESULT tt_WSDCompareEndpoints(const void *e1, const void *e2) { (void)e1; (void)e2; return 1; }
static WINAPI HRESULT tt_WSDCopyEndpoint(const void *src, void **dst)
{ if (dst && tt_mem_writable(dst, sizeof(*dst))) *dst = nullptr; (void)src; return HR_E_NOTIMPL_; }
static WINAPI HRESULT tt_WSDCreateDeviceHost(const WCHAR *id, void *ctx, void **ppHost)
{ (void)id; (void)ctx; if (ppHost && tt_mem_writable(ppHost, sizeof(*ppHost))) *ppHost = nullptr; return HR_E_NOTIMPL_; }
static WINAPI HRESULT tt_WSDCreateDeviceHost2(const WCHAR *id, void *ctx, void *cfg, DWORD cnt, void **ppHost)
{ (void)id; (void)ctx; (void)cfg; (void)cnt; if (ppHost && tt_mem_writable(ppHost, sizeof(*ppHost))) *ppHost = nullptr; return HR_E_NOTIMPL_; }
static WINAPI HRESULT tt_WSDCreateDeviceHostAdvanced(const WCHAR *id, void *ctx, void *addrs, DWORD cnt, void **ppHost)
{ (void)id; (void)ctx; (void)addrs; (void)cnt; if (ppHost && tt_mem_writable(ppHost, sizeof(*ppHost))) *ppHost = nullptr; return HR_E_NOTIMPL_; }
static WINAPI HRESULT tt_WSDCreateDeviceProxy(const WCHAR *did, const WCHAR *lid, void *ctx, void **ppProxy)
{ (void)did; (void)lid; (void)ctx; if (ppProxy && tt_mem_writable(ppProxy, sizeof(*ppProxy))) *ppProxy = nullptr; return HR_E_NOTIMPL_; }
static WINAPI HRESULT tt_WSDCreateDeviceProxy2(const WCHAR *did, const WCHAR *lid, void *ctx, void *cfg, DWORD cnt, void **ppProxy)
{ (void)did; (void)lid; (void)ctx; (void)cfg; (void)cnt; if (ppProxy && tt_mem_writable(ppProxy, sizeof(*ppProxy))) *ppProxy = nullptr; return HR_E_NOTIMPL_; }
static WINAPI HRESULT tt_WSDCreateDeviceProxyAdvanced(const WCHAR *did, void *addr, const WCHAR *lid, void *ctx, void **ppProxy)
{ (void)did; (void)addr; (void)lid; (void)ctx; if (ppProxy && tt_mem_writable(ppProxy, sizeof(*ppProxy))) *ppProxy = nullptr; return HR_E_NOTIMPL_; }
static WINAPI HRESULT tt_WSDCreateHttpAddress(void **pp) { if (pp && tt_mem_writable(pp, sizeof(*pp))) *pp = nullptr; return HR_E_NOTIMPL_; }
static WINAPI HRESULT tt_WSDCreateHttpMessageParameters(void **pp) { if (pp && tt_mem_writable(pp, sizeof(*pp))) *pp = nullptr; return HR_E_NOTIMPL_; }
static WINAPI HRESULT tt_WSDCreateHttpTransport(void *addr, void **pp) { (void)addr; if (pp && tt_mem_writable(pp, sizeof(*pp))) *pp = nullptr; return HR_E_NOTIMPL_; }
static WINAPI HRESULT tt_WSDCreateMetadataAgent(void *a1, void *a2, void **pp) { (void)a1; (void)a2; if (pp && tt_mem_writable(pp, sizeof(*pp))) *pp = nullptr; return HR_E_NOTIMPL_; }
static WINAPI HRESULT tt_WSDCreateOutboundAttachment(void **pp) { if (pp && tt_mem_writable(pp, sizeof(*pp))) *pp = nullptr; return HR_E_NOTIMPL_; }
static WINAPI HRESULT tt_WSDCreateUdpTransport(void **pp) { if (pp && tt_mem_writable(pp, sizeof(*pp))) *pp = nullptr; return HR_E_NOTIMPL_; }
static WINAPI HRESULT tt_WSDGenerateFault(const WCHAR *code, const WCHAR *sub, const WCHAR *reason, const WCHAR *detail, void *ctx, void **ppFault)
{ (void)code; (void)sub; (void)reason; (void)detail; (void)ctx; if (ppFault && tt_mem_writable(ppFault, sizeof(*ppFault))) *ppFault = nullptr; return HR_E_NOTIMPL_; }
static WINAPI HRESULT tt_WSDGenerateFaultEx(void *code, void *sub, void *reasons, const WCHAR *detail, void **ppFault)
{ (void)code; (void)sub; (void)reasons; (void)detail; if (ppFault && tt_mem_writable(ppFault, sizeof(*ppFault))) *ppFault = nullptr; return HR_E_NOTIMPL_; }
static WINAPI HRESULT tt_WSDProcessFault(const void *fault, void *ctx, void **ppFault)
{ (void)fault; (void)ctx; if (ppFault && tt_mem_writable(ppFault, sizeof(*ppFault))) *ppFault = nullptr; return HR_E_NOTIMPL_; }
static WINAPI HRESULT tt_WSDUriDecode(const WCHAR *src, DWORD cch, WCHAR **dst, DWORD *cchDst)
{ (void)src; (void)cch; if (dst && tt_mem_writable(dst, sizeof(*dst))) *dst = nullptr; if (cchDst && tt_mem_writable(cchDst, 4)) *cchDst = 0; return HR_E_NOTIMPL_; }
static WINAPI HRESULT tt_WSDUriEncode(const WCHAR *src, DWORD cch, WCHAR **dst, DWORD *cchDst)
{ (void)src; (void)cch; if (dst && tt_mem_writable(dst, sizeof(*dst))) *dst = nullptr; if (cchDst && tt_mem_writable(cchDst, 4)) *cchDst = 0; return HR_E_NOTIMPL_; }
static WINAPI HRESULT tt_WSDXMLGetNameFromBuiltinNamespace(const WCHAR *ns, const WCHAR *name, void **ppName)
{ (void)ns; (void)name; if (ppName && tt_mem_writable(ppName, sizeof(*ppName))) *ppName = nullptr; return HR_E_NOTIMPL_; }

/* ============================================================================
 * 6. clusapi.dll (115/115 Wine .spec — standalone non-clustered host)
 * ============================================================================ */

static WINAPI DWORD tt_GetNodeClusterState(const WCHAR *nodeName, DWORD *pdwState)
{
    std::u16string s;
    if (!read_wstr_u16(nodeName, s, 512) || !pdwState || !tt_mem_writable(pdwState, sizeof(*pdwState)))
        return ERROR_INVALID_PARAMETER;
    if (!s.empty()) {
        tt_set_last_error(ERROR_SUCCESS);
        return 53u /* ERROR_BAD_NETPATH */;
    }
    *pdwState = 0u; /* ClusterStateNotInstalled */
    tt_set_last_error(1060u /* ERROR_SERVICE_DOES_NOT_EXIST */);
    return ERROR_SUCCESS;
}

static WINAPI HANDLE tt_OpenCluster(const WCHAR *name)
{
    std::u16string s;
    if (!read_wstr_u16(name, s, 512)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    tt_set_last_error(s.empty() ? 1753u /* EPT_S_NOT_REGISTERED */ : 11001u /* WSAHOST_NOT_FOUND */);
    return nullptr;
}

static WINAPI BOOL tt_CloseCluster(HANDLE h)
{
    (void)h;
    tt_set_last_error(ERROR_INVALID_HANDLE);
    return FALSE;
}
static WINAPI HANDLE tt_ClusterOpenEnum(HANDLE h, DWORD type)
{
    tt_set_last_error((!h && !type) ? ERROR_INVALID_PARAMETER : ERROR_INVALID_HANDLE);
    return nullptr;
}
static WINAPI DWORD tt_ClusterCloseEnum(HANDLE h) { (void)h; return ERROR_INVALID_HANDLE; }
static WINAPI DWORD tt_ClusterEnum(HANDLE h, DWORD idx, DWORD *type, WCHAR *name, DWORD *cch)
{ (void)h; (void)idx; (void)type; (void)name; (void)cch; return ERROR_INVALID_HANDLE; }
static WINAPI DWORD tt_GetClusterInformation(HANDLE h, WCHAR *name, DWORD *cch, void *info)
{ (void)h; (void)name; (void)cch; (void)info; return ERROR_INVALID_HANDLE; }

/* Helpers for remaining clusapi exports with exact i386 @N byte counts */
static WINAPI DWORD clus_err1(void *a1) { (void)a1; return ERROR_INVALID_HANDLE; }
static WINAPI DWORD clus_err2(void *a1, void *a2) { (void)a1; (void)a2; return ERROR_INVALID_HANDLE; }
static WINAPI DWORD clus_err3(void *a1, void *a2, void *a3) { (void)a1; (void)a2; (void)a3; return ERROR_INVALID_HANDLE; }
static WINAPI DWORD clus_err4(void *a1, void *a2, void *a3, void *a4) { (void)a1; (void)a2; (void)a3; (void)a4; return ERROR_INVALID_HANDLE; }
static WINAPI DWORD clus_err5(void *a1, void *a2, void *a3, void *a4, void *a5) { (void)a1; (void)a2; (void)a3; (void)a4; (void)a5; return ERROR_INVALID_HANDLE; }
static WINAPI DWORD clus_err6(void *a1, void *a2, void *a3, void *a4, void *a5, void *a6) { (void)a1; (void)a2; (void)a3; (void)a4; (void)a5; (void)a6; return ERROR_INVALID_HANDLE; }
static WINAPI DWORD clus_err7(void *a1, void *a2, void *a3, void *a4, void *a5, void *a6, void *a7) { (void)a1; (void)a2; (void)a3; (void)a4; (void)a5; (void)a6; (void)a7; return ERROR_INVALID_HANDLE; }
static WINAPI DWORD clus_err8(void *a1, void *a2, void *a3, void *a4, void *a5, void *a6, void *a7, void *a8) { (void)a1; (void)a2; (void)a3; (void)a4; (void)a5; (void)a6; (void)a7; (void)a8; return ERROR_INVALID_HANDLE; }
static WINAPI DWORD clus_err9(void *a1, void *a2, void *a3, void *a4, void *a5, void *a6, void *a7, void *a8, void *a9) { (void)a1; (void)a2; (void)a3; (void)a4; (void)a5; (void)a6; (void)a7; (void)a8; (void)a9; return ERROR_INVALID_HANDLE; }
static WINAPI BOOL  clus_false1(void *a1) { (void)a1; tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
static WINAPI BOOL  clus_false2(void *a1, void *a2) { (void)a1; (void)a2; tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
static WINAPI BOOL  clus_false3(void *a1, void *a2, void *a3) { (void)a1; (void)a2; (void)a3; tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
static WINAPI HANDLE clus_null1(void *a1) { (void)a1; tt_set_last_error(ERROR_INVALID_HANDLE); return nullptr; }
static WINAPI HANDLE clus_null2(void *a1, void *a2) { (void)a1; (void)a2; tt_set_last_error(ERROR_INVALID_HANDLE); return nullptr; }
static WINAPI HANDLE clus_null3(void *a1, void *a2, void *a3) { (void)a1; (void)a2; (void)a3; tt_set_last_error(ERROR_INVALID_HANDLE); return nullptr; }
static WINAPI HANDLE clus_null4(void *a1, void *a2, void *a3, void *a4) { (void)a1; (void)a2; (void)a3; (void)a4; tt_set_last_error(ERROR_INVALID_HANDLE); return nullptr; }
static WINAPI DWORD clus_state1(void *a1) { (void)a1; tt_set_last_error(ERROR_INVALID_HANDLE); return 0xFFFFFFFFu; }
static WINAPI DWORD clus_state3(void *a1, void *a2, void *a3) { (void)a1; (void)a2; (void)a3; tt_set_last_error(ERROR_INVALID_HANDLE); return 0xFFFFFFFFu; }
static WINAPI DWORD clus_state5(void *a1, void *a2, void *a3, void *a4, void *a5) { (void)a1; (void)a2; (void)a3; (void)a4; (void)a5; tt_set_last_error(ERROR_INVALID_HANDLE); return 0xFFFFFFFFu; }
static WINAPI DWORD clus_cnt1(void *a1) { (void)a1; tt_set_last_error(ERROR_INVALID_HANDLE); return 0u; }

/* ============================================================================
 * 7. ndfapi.dll (28/28 Wine .spec — tracked NDF incident handles)
 * ============================================================================ */

struct NdfState {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    uintptr_t next_h = 0x2DF0001u;
    std::unordered_set<HANDLE> incidents;
};
NdfState &ndf_state() { static NdfState s; return s; }

static HRESULT ndf_alloc_incident(HANDLE *ph)
{
    if (!ph || !tt_mem_writable(ph, sizeof(*ph))) return HR_E_INVALIDARG_;
    auto &st = ndf_state();
    tt::ScopedLock lk(st.mu);
    HANDLE h = (HANDLE)(st.next_h++);
    st.incidents.insert(h);
    *ph = h;
    return 0;
}

static bool ndf_valid(HANDLE h)
{
    auto &st = ndf_state();
    tt::ScopedLock lk(st.mu);
    return st.incidents.count(h) > 0;
}

static WINAPI HRESULT tt_NdfCreateConnectivityIncident(HANDLE *ph) { return ndf_alloc_incident(ph); }
static WINAPI HRESULT tt_NdfCreateWebIncident(const WCHAR *url, HANDLE *ph)
{
    std::u16string s;
    if (!url || !read_wstr_u16(url, s) || s.empty()) return HR_E_INVALIDARG_;
    return ndf_alloc_incident(ph);
}
static WINAPI HRESULT tt_NdfCreateWebIncidentEx(const WCHAR *url, BOOL winhttp, const WCHAR *mod, HANDLE *ph)
{
    (void)winhttp;
    std::u16string s, m;
    if (!url || !read_wstr_u16(url, s) || s.empty() || !read_wstr_u16(mod, m)) return HR_E_INVALIDARG_;
    return ndf_alloc_incident(ph);
}
static WINAPI HRESULT tt_NdfCreateDNSIncident(const WCHAR *host, WORD qtype, HANDLE *ph)
{
    (void)qtype;
    std::u16string s;
    if (!host || !read_wstr_u16(host, s) || s.empty()) return HR_E_INVALIDARG_;
    return ndf_alloc_incident(ph);
}
static WINAPI HRESULT tt_NdfCreateSharingIncident(const WCHAR *unc, HANDLE *ph)
{
    std::u16string s;
    if (!unc || !read_wstr_u16(unc, s) || s.empty()) return HR_E_INVALIDARG_;
    return ndf_alloc_incident(ph);
}
static WINAPI HRESULT tt_NdfCreateWinSockIncident(HANDLE sock, const WCHAR *host, USHORT port,
                                                  const WCHAR *appId, void *userId, HANDLE *ph)
{
    (void)sock; (void)port; (void)userId;
    std::u16string h, a;
    if (!read_wstr_u16(host, h) || !read_wstr_u16(appId, a)) return HR_E_INVALIDARG_;
    return ndf_alloc_incident(ph);
}
static WINAPI HRESULT tt_NdfCreateIncident(const WCHAR *helper, ULONG cAttrs, void *pAttrs, HANDLE *ph)
{
    (void)cAttrs; (void)pAttrs;
    std::u16string s;
    if (!helper || !read_wstr_u16(helper, s) || s.empty()) return HR_E_INVALIDARG_;
    return ndf_alloc_incident(ph);
}
static WINAPI HRESULT tt_NdfCreateGroupingIncident(const WCHAR *cloud, const WCHAR *grp, const WCHAR *id,
                                                   const WCHAR *inv, void *addr, const WCHAR *app, HANDLE *ph)
{ (void)cloud; (void)grp; (void)id; (void)inv; (void)addr; (void)app; return ndf_alloc_incident(ph); }
static WINAPI HRESULT tt_NdfCreateInboundIncident(const WCHAR *app, const WCHAR *svc, void *sid, void *addr,
                                                  DWORD proto, DWORD flags, HANDLE *ph)
{ (void)app; (void)svc; (void)sid; (void)addr; (void)proto; (void)flags; return ndf_alloc_incident(ph); }
static WINAPI HRESULT tt_NdfCreateNetConnectionIncident(HANDLE *ph, tt_wsd::GUID_WSD id)
{ (void)id; return ndf_alloc_incident(ph); }
static WINAPI HRESULT tt_NdfCreatePnrpIncident(const WCHAR *cloud, const WCHAR *peer, BOOL diag, const WCHAR *app, HANDLE *ph)
{ (void)cloud; (void)peer; (void)diag; (void)app; return ndf_alloc_incident(ph); }

static WINAPI HRESULT tt_NdfCloseIncident(HANDLE h)
{
    auto &st = ndf_state();
    tt::ScopedLock lk(st.mu);
    return st.incidents.erase(h) ? 0 : HR_E_INVALIDARG_;
}
static WINAPI HRESULT tt_NdfCancelIncident(HANDLE h) { return ndf_valid(h) ? 0 : HR_E_INVALIDARG_; }
static WINAPI HRESULT tt_NdfExecuteDiagnosis(HANDLE h, HANDLE hwnd)
{ (void)hwnd; return ndf_valid(h) ? 0 : HR_E_INVALIDARG_; }
static WINAPI HRESULT tt_NdfDiagnoseIncident(HANDLE h, ULONG *pCount, void **ppRootCause, DWORD wait, DWORD flags)
{
    (void)wait; (void)flags;
    if (!ndf_valid(h)) return HR_E_INVALIDARG_;
    if (pCount && tt_mem_writable(pCount, 4)) *pCount = 0;
    if (ppRootCause && tt_mem_writable(ppRootCause, sizeof(*ppRootCause))) *ppRootCause = nullptr;
    return 0;
}
static WINAPI HRESULT tt_NdfRepairIncident(HANDLE h, void *repair, DWORD wait)
{ (void)repair; (void)wait; return ndf_valid(h) ? 0 : HR_E_INVALIDARG_; }
static WINAPI HRESULT tt_NdfRepairIncidentEx(HANDLE h, void *repair, DWORD wait, DWORD flags)
{ (void)repair; (void)wait; (void)flags; return ndf_valid(h) ? 0 : HR_E_INVALIDARG_; }
static WINAPI HRESULT tt_NdfGetTraceFile(HANDLE h, WCHAR **ppPath)
{
    if (ppPath && tt_mem_writable(ppPath, sizeof(*ppPath))) *ppPath = nullptr;
    return ndf_valid(h) ? HR_E_FAIL_ : HR_E_INVALIDARG_;
}
static WINAPI void tt_NdfRunDll4(HANDLE hwnd, HANDLE hinst, const WCHAR *cmd, int show)
{ (void)hwnd; (void)hinst; (void)cmd; (void)show; }
static WINAPI HRESULT tt_ndf_DllCanUnloadNow(void) { return 0; }
static WINAPI HRESULT tt_ndf_DllGetClassObject(const void *c, const void *i, void **p)
{ (void)c; (void)i; if (p && tt_mem_writable(p, sizeof(*p))) *p = nullptr; return HR_CLASS_NOT_AVAIL_; }
static WINAPI HRESULT tt_ndf_DllRegisterServer(void) { return 0; }
static WINAPI HRESULT tt_ndf_DllUnregisterServer(void) { return 0; }

/* ============================================================================
 * 8. query.dll (46/46 Wine .spec)
 * ============================================================================ */

static WINAPI HRESULT tt_CIState(const WCHAR *cat, const WCHAR *mach, void *state)
{
    std::u16string c, m;
    if (!read_wstr_u16(cat, c) || !read_wstr_u16(mach, m) || !state || !tt_mem_writable(state, 4))
        return HR_E_INVALIDARG_;
    return (HRESULT)0x80070426u; /* HRESULT_FROM_WIN32(ERROR_SERVICE_NOT_ACTIVE) */
}

static WINAPI HRESULT tt_LoadIFilter(const WCHAR *path, void *pUnkOuter, void **ppIUnk)
{
    if (ppIUnk && tt_mem_writable(ppIUnk, sizeof(*ppIUnk))) *ppIUnk = nullptr;
    (void)pUnkOuter;
    std::u16string p;
    if (!path || !read_wstr_u16(path, p) || p.empty() || !ppIUnk) return HR_E_INVALIDARG_;
    return HR_E_FAIL_;
}

static WINAPI HRESULT tt_BindIFilterFromStorage(void *pStg, void *pUnk, void **pp)
{ (void)pStg; (void)pUnk; if (pp && tt_mem_writable(pp, sizeof(*pp))) *pp = nullptr; return HR_E_FAIL_; }
static WINAPI HRESULT tt_BindIFilterFromStream(void *pStm, void *pUnk, void **pp)
{ (void)pStm; (void)pUnk; if (pp && tt_mem_writable(pp, sizeof(*pp))) *pp = nullptr; return HR_E_FAIL_; }
static WINAPI HRESULT tt_LoadBinaryFilter(const WCHAR *path, void **pp)
{ (void)path; if (pp && tt_mem_writable(pp, sizeof(*pp))) *pp = nullptr; return HR_E_FAIL_; }
static WINAPI HRESULT tt_LoadTextFilter(const WCHAR *path, void **pp)
{ (void)path; if (pp && tt_mem_writable(pp, sizeof(*pp))) *pp = nullptr; return HR_E_FAIL_; }

static WINAPI HRESULT tt_LocateCatalogsW(const WCHAR *scope, ULONG idx, WCHAR *mach, ULONG *cchMach, WCHAR *cat, ULONG *cchCat)
{
    (void)scope; (void)idx; (void)mach; (void)cat;
    if (cchMach && tt_mem_writable(cchMach, 4)) *cchMach = 0;
    if (cchCat && tt_mem_writable(cchCat, 4)) *cchCat = 0;
    return 1 /* S_FALSE: no catalogs */;
}
static WINAPI HRESULT tt_LocateCatalogsA(const char *scope, ULONG idx, char *mach, ULONG *cchMach, char *cat, ULONG *cchCat)
{
    (void)scope; (void)idx; (void)mach; (void)cat;
    if (cchMach && tt_mem_writable(cchMach, 4)) *cchMach = 0;
    if (cchCat && tt_mem_writable(cchCat, 4)) *cchCat = 0;
    return 1 /* S_FALSE */;
}

static WINAPI HRESULT qry_hr0(void) { return 0; }
static WINAPI HRESULT qry_hr1(void *a1) { (void)a1; return HR_E_NOTIMPL_; }
static WINAPI HRESULT qry_hr2(void *a1, void *a2) { (void)a1; (void)a2; return HR_E_NOTIMPL_; }
static WINAPI HRESULT qry_hr3(void *a1, void *a2, void *a3) { (void)a1; (void)a2; (void)a3; return HR_E_NOTIMPL_; }
static WINAPI HRESULT qry_hr4(void *a1, void *a2, void *a3, void *a4) { (void)a1; (void)a2; (void)a3; (void)a4; return HR_E_NOTIMPL_; }
static WINAPI HRESULT qry_hr5(void *a1, void *a2, void *a3, void *a4, void *a5) { (void)a1; (void)a2; (void)a3; (void)a4; (void)a5; return HR_E_NOTIMPL_; }
static WINAPI HRESULT qry_hr6(void *a1, void *a2, void *a3, void *a4, void *a5, void *a6) { (void)a1; (void)a2; (void)a3; (void)a4; (void)a5; (void)a6; return HR_E_NOTIMPL_; }
static WINAPI HRESULT qry_hr7(void *a1, void *a2, void *a3, void *a4, void *a5, void *a6, void *a7) { (void)a1; (void)a2; (void)a3; (void)a4; (void)a5; (void)a6; (void)a7; return HR_E_NOTIMPL_; }
static WINAPI HRESULT qry_hr8(void *a1, void *a2, void *a3, void *a4, void *a5, void *a6, void *a7, void *a8) { (void)a1; (void)a2; (void)a3; (void)a4; (void)a5; (void)a6; (void)a7; (void)a8; return HR_E_NOTIMPL_; }
static WINAPI HRESULT qry_hr9(void *a1, void *a2, void *a3, void *a4, void *a5, void *a6, void *a7, void *a8, void *a9) { (void)a1; (void)a2; (void)a3; (void)a4; (void)a5; (void)a6; (void)a7; (void)a8; (void)a9; return HR_E_NOTIMPL_; }

/* ============================================================================
 * 9. mprapi.dll (132/132 Wine .spec — exact i386 @N byte counts)
 * ============================================================================ */

struct MprState {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    uintptr_t next_cfg = 0x4900001u;
    std::unordered_set<HANDLE> cfg_handles;
    std::unordered_set<void *> bufs;
};
MprState &mprapi_state() { static MprState s; return s; }

static WINAPI BOOL tt_MprAdminIsServiceRunning(const WCHAR *server)
{
    std::u16string s;
    if (!read_wstr_u16(server, s, 512)) return FALSE;
    return FALSE;
}

static WINAPI DWORD tt_MprAdminGetErrorString(DWORD dwError, WCHAR **lplpwsErrorString)
{
    if (!lplpwsErrorString || !tt_mem_writable(lplpwsErrorString, sizeof(*lplpwsErrorString)))
        return ERROR_INVALID_PARAMETER;
    char tmp[64];
    snprintf(tmp, sizeof(tmp), "RRAS error %u", (unsigned)dwError);
    size_t len = strlen(tmp) + 1;
    using local_alloc_t = void *(WINAPI *)(UINT, size_t);
    auto pLA = (local_alloc_t)tt_builtin_lookup("kernel32", "LocalAlloc");
    WCHAR *buf = pLA ? (WCHAR *)pLA(0x0040u /* LPTR */, len * sizeof(WCHAR)) : (WCHAR *)calloc(len, sizeof(WCHAR));
    if (!buf) return ERROR_NOT_ENOUGH_MEMORY;
    for (size_t i = 0; i < len; i++) buf[i] = (WCHAR)(unsigned char)tmp[i];
    *lplpwsErrorString = buf;
    return ERROR_SUCCESS;
}

static WINAPI DWORD tt_MprConfigServerConnect(const WCHAR *server, HANDLE *phMprConfig)
{
    if (!phMprConfig || !tt_mem_writable(phMprConfig, sizeof(*phMprConfig))) return ERROR_INVALID_PARAMETER;
    std::u16string s;
    if (!read_wstr_u16(server, s, 512)) return ERROR_INVALID_PARAMETER;
    auto &st = mprapi_state();
    tt::ScopedLock lk(st.mu);
    HANDLE h = (HANDLE)(st.next_cfg++);
    st.cfg_handles.insert(h);
    *phMprConfig = h;
    return ERROR_SUCCESS;
}

static WINAPI void tt_MprConfigServerDisconnect(HANDLE hMprConfig)
{
    auto &st = mprapi_state();
    tt::ScopedLock lk(st.mu);
    st.cfg_handles.erase(hMprConfig);
}

static WINAPI DWORD tt_MprAdminBufferFree(void *p)
{
    if (!p) return ERROR_SUCCESS;
    auto &st = mprapi_state();
    tt::ScopedLock lk(st.mu);
    if (st.bufs.erase(p)) free(p);
    return ERROR_SUCCESS;
}

struct RTR_INFO_BLOCK_HEADER_ {
    DWORD Version;
    DWORD Size;
    DWORD TocEntriesCount;
    DWORD TocEntry[4]; /* RTR_TOC_ENTRY (16 bytes) */
};
static_assert(sizeof(RTR_INFO_BLOCK_HEADER_) == 28);

static WINAPI DWORD tt_MprInfoCreate(DWORD version, void **ppHeader)
{
    if (!ppHeader || !tt_mem_writable(ppHeader, sizeof(*ppHeader))) return ERROR_INVALID_PARAMETER;
    auto *h = (RTR_INFO_BLOCK_HEADER_ *)calloc(1, sizeof(RTR_INFO_BLOCK_HEADER_));
    if (!h) return ERROR_NOT_ENOUGH_MEMORY;
    h->Version = version;
    h->Size = sizeof(RTR_INFO_BLOCK_HEADER_);
    h->TocEntriesCount = 0;
    { auto &st = mprapi_state(); tt::ScopedLock lk(st.mu); st.bufs.insert(h); }
    *ppHeader = h;
    return ERROR_SUCCESS;
}

static WINAPI DWORD tt_MprInfoDelete(void *pHeader) { return tt_MprAdminBufferFree(pHeader); }

static WINAPI DWORD tt_MprInfoBlockQuerySize(void *pHeader)
{
    if (!pHeader || !tt_mem_readable(pHeader, 8)) return 0;
    return ((const DWORD *)pHeader)[1];
}

static WINAPI DWORD tt_MprInfoDuplicate(void *pSrc, void **ppDst)
{
    if (!pSrc || !ppDst || !tt_mem_readable(pSrc, sizeof(RTR_INFO_BLOCK_HEADER_)) || !tt_mem_writable(ppDst, sizeof(*ppDst)))
        return ERROR_INVALID_PARAMETER;
    DWORD sz = ((const DWORD *)pSrc)[1];
    if (sz < sizeof(RTR_INFO_BLOCK_HEADER_) || sz > (1u << 20) || !tt_mem_readable(pSrc, sz)) return ERROR_INVALID_PARAMETER;
    void *cp = malloc(sz);
    if (!cp) return ERROR_NOT_ENOUGH_MEMORY;
    memcpy(cp, pSrc, sz);
    { auto &st = mprapi_state(); tt::ScopedLock lk(st.mu); st.bufs.insert(cp); }
    *ppDst = cp;
    return ERROR_SUCCESS;
}

static WINAPI DWORD tt_MprInfoRemoveAll(void *pHeader, void **ppNew)
{
    if (!pHeader || !ppNew || !tt_mem_readable(pHeader, 12) || !tt_mem_writable(ppNew, sizeof(*ppNew)))
        return ERROR_INVALID_PARAMETER;
    return tt_MprInfoCreate(((const DWORD *)pHeader)[0], ppNew);
}

static WINAPI DWORD mpr_err1(void *a1) { (void)a1; return ERR_SERVICE_NOT_ACTIVE_; }
static WINAPI DWORD mpr_err2(void *a1, void *a2) { (void)a1; (void)a2; return ERR_SERVICE_NOT_ACTIVE_; }
static WINAPI DWORD mpr_err3(void *a1, void *a2, void *a3) { (void)a1; (void)a2; (void)a3; return ERR_SERVICE_NOT_ACTIVE_; }
static WINAPI DWORD mpr_err4(void *a1, void *a2, void *a3, void *a4) { (void)a1; (void)a2; (void)a3; (void)a4; return ERR_SERVICE_NOT_ACTIVE_; }
static WINAPI DWORD mpr_err5(void *a1, void *a2, void *a3, void *a4, void *a5) { (void)a1; (void)a2; (void)a3; (void)a4; (void)a5; return ERR_SERVICE_NOT_ACTIVE_; }
static WINAPI DWORD mpr_err6(void *a1, void *a2, void *a3, void *a4, void *a5, void *a6) { (void)a1; (void)a2; (void)a3; (void)a4; (void)a5; (void)a6; return ERR_SERVICE_NOT_ACTIVE_; }
static WINAPI DWORD mpr_err7(void *a1, void *a2, void *a3, void *a4, void *a5, void *a6, void *a7) { (void)a1; (void)a2; (void)a3; (void)a4; (void)a5; (void)a6; (void)a7; return ERR_SERVICE_NOT_ACTIVE_; }
static WINAPI DWORD mpr_err8(void *a1, void *a2, void *a3, void *a4, void *a5, void *a6, void *a7, void *a8) { (void)a1; (void)a2; (void)a3; (void)a4; (void)a5; (void)a6; (void)a7; (void)a8; return ERR_SERVICE_NOT_ACTIVE_; }
static WINAPI DWORD mpr_err9(void *a1, void *a2, void *a3, void *a4, void *a5, void *a6, void *a7, void *a8, void *a9) { (void)a1; (void)a2; (void)a3; (void)a4; (void)a5; (void)a6; (void)a7; (void)a8; (void)a9; return ERR_SERVICE_NOT_ACTIVE_; }
static WINAPI void  mpr_void1(void *a1) { (void)a1; }

/* ============================================================================
 * 10. msports.dll (11/11 Wine .spec — real stateful COM port bitmask database)
 * ============================================================================ */

constexpr DWORD CDB_REPORT_BITS_  = 0u;
constexpr DWORD CDB_REPORT_BYTES_ = 1u;
constexpr DWORD COMDB_MIN_PORTS_  = 256u;
constexpr DWORD COMDB_MAX_PORTS_  = 4096u;

struct ComDbState {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    uintptr_t next_h = 0xC0DB001u;
    std::unordered_set<HANDLE> handles;
    DWORD db_size = COMDB_MIN_PORTS_;
    std::vector<uint8_t> bits = std::vector<uint8_t>(COMDB_MIN_PORTS_ / 8u, 0u);
};
ComDbState &comdb_state() { static ComDbState s; return s; }

static WINAPI LONG tt_ComDBOpen(HANDLE *phComDB)
{
    if (!phComDB || !tt_mem_writable(phComDB, sizeof(*phComDB))) return (LONG)ERROR_INVALID_PARAMETER;
    auto &st = comdb_state();
    tt::ScopedLock lk(st.mu);
    HANDLE h = (HANDLE)(st.next_h++);
    st.handles.insert(h);
    *phComDB = h;
    return ERROR_SUCCESS;
}

static WINAPI LONG tt_ComDBClose(HANDLE hComDB)
{
    auto &st = comdb_state();
    tt::ScopedLock lk(st.mu);
    return st.handles.erase(hComDB) ? ERROR_SUCCESS : (LONG)ERROR_INVALID_HANDLE;
}

static WINAPI LONG tt_ComDBGetCurrentPortUsage(HANDLE hComDB, BYTE *Buffer, DWORD BufferSize,
                                               ULONG ReportType, DWORD *MaxPortsReported)
{
    if (MaxPortsReported && !tt_mem_writable(MaxPortsReported, sizeof(*MaxPortsReported)))
        return (LONG)ERROR_INVALID_PARAMETER;
    auto &st = comdb_state();
    tt::ScopedLock lk(st.mu);
    if (!st.handles.count(hComDB)) return (LONG)ERROR_INVALID_HANDLE;

    if (!Buffer) {
        if (MaxPortsReported) *MaxPortsReported = st.db_size;
        return ERROR_SUCCESS;
    }
    if (ReportType != CDB_REPORT_BITS_ && ReportType != CDB_REPORT_BYTES_) return (LONG)ERROR_INVALID_PARAMETER;
    if (BufferSize == 0 || !tt_mem_writable(Buffer, BufferSize)) return (LONG)ERROR_INVALID_PARAMETER;

    if (ReportType == CDB_REPORT_BITS_) {
        DWORD max_bytes = st.db_size / 8u;
        DWORD copy_bytes = std::min(BufferSize, max_bytes);
        memcpy(Buffer, st.bits.data(), copy_bytes);
        if (BufferSize > copy_bytes) memset(Buffer + copy_bytes, 0, BufferSize - copy_bytes);
        if (MaxPortsReported) *MaxPortsReported = copy_bytes * 8u;
    } else {
        DWORD copy_ports = std::min(BufferSize, st.db_size);
        for (DWORD i = 0; i < copy_ports; i++)
            Buffer[i] = (st.bits[i / 8u] & (1u << (i % 8u))) ? 1u : 0u;
        if (BufferSize > copy_ports) memset(Buffer + copy_ports, 0, BufferSize - copy_ports);
        if (MaxPortsReported) *MaxPortsReported = copy_ports;
    }
    return ERROR_SUCCESS;
}

static WINAPI LONG tt_ComDBClaimPort(HANDLE hComDB, DWORD ComNumber, BOOL ForceClaim, BOOL *Forced)
{
    if (Forced && !tt_mem_writable(Forced, sizeof(*Forced))) return (LONG)ERROR_INVALID_PARAMETER;
    if (Forced) *Forced = FALSE;
    auto &st = comdb_state();
    tt::ScopedLock lk(st.mu);
    if (!st.handles.count(hComDB)) return (LONG)ERROR_INVALID_HANDLE;
    if (ComNumber < 1u || ComNumber > st.db_size) return (LONG)ERROR_INVALID_PARAMETER;
    DWORD idx = ComNumber - 1u;
    uint8_t mask = (uint8_t)(1u << (idx % 8u));
    if (st.bits[idx / 8u] & mask) {
        if (!ForceClaim) return (LONG)ERR_SHARING_VIOLATION_;
        if (Forced) *Forced = TRUE;
    }
    st.bits[idx / 8u] |= mask;
    return ERROR_SUCCESS;
}

static WINAPI LONG tt_ComDBReleasePort(HANDLE hComDB, DWORD ComNumber)
{
    auto &st = comdb_state();
    tt::ScopedLock lk(st.mu);
    if (!st.handles.count(hComDB)) return (LONG)ERROR_INVALID_HANDLE;
    if (ComNumber < 1u || ComNumber > st.db_size) return (LONG)ERROR_INVALID_PARAMETER;
    DWORD idx = ComNumber - 1u;
    st.bits[idx / 8u] &= (uint8_t)~(1u << (idx % 8u));
    return ERROR_SUCCESS;
}

static WINAPI LONG tt_ComDBClaimNextFreePort(HANDLE hComDB, DWORD *ComNumber)
{
    if (!ComNumber || !tt_mem_writable(ComNumber, sizeof(*ComNumber))) return (LONG)ERROR_INVALID_PARAMETER;
    *ComNumber = 0;
    auto &st = comdb_state();
    tt::ScopedLock lk(st.mu);
    if (!st.handles.count(hComDB)) return (LONG)ERROR_INVALID_HANDLE;
    for (DWORD idx = 0; idx < st.db_size; idx++) {
        uint8_t mask = (uint8_t)(1u << (idx % 8u));
        if (!(st.bits[idx / 8u] & mask)) {
            st.bits[idx / 8u] |= mask;
            *ComNumber = idx + 1u;
            return ERROR_SUCCESS;
        }
    }
    return (LONG)ERR_NO_MORE_ITEMS_;
}

static WINAPI LONG tt_ComDBResizeDatabase(HANDLE hComDB, DWORD NewSize)
{
    auto &st = comdb_state();
    tt::ScopedLock lk(st.mu);
    if (!st.handles.count(hComDB)) return (LONG)ERROR_INVALID_HANDLE;
    if (NewSize < st.db_size || NewSize > COMDB_MAX_PORTS_ || (NewSize % 256u) != 0)
        return (LONG)ERROR_INVALID_PARAMETER;
    st.db_size = NewSize;
    st.bits.resize(NewSize / 8u, 0u);
    return ERROR_SUCCESS;
}

static WINAPI BOOL  tt_ParallelPortPropPageProvider(void *a1, void *a2, LPARAM a3) { (void)a1; (void)a2; (void)a3; return FALSE; }
static WINAPI BOOL  tt_SerialPortPropPageProvider(void *a1, void *a2, LPARAM a3) { (void)a1; (void)a2; (void)a3; return FALSE; }
static WINAPI DWORD tt_PortsClassInstaller(UINT fn, void *set, void *data) { (void)fn; (void)set; (void)data; return 0xE000020Eu; /* ERROR_DI_DO_DEFAULT */ }
static WINAPI LONG  tt_SerialDisplayAdvancedSettings(HANDLE hwnd, void *set, void *data) { (void)hwnd; (void)set; (void)data; return (LONG)ERR_NOT_SUPPORTED_; }

/* ============================================================================
 * 11. traffic.dll (21/21 Wine .spec — Traffic Control APIs)
 * ============================================================================ */

struct TcState {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    uintptr_t next_client = 0x7C00001u;
    std::unordered_set<HANDLE> clients;
};
TcState &tc_state() { static TcState s; return s; }

static WINAPI ULONG tt_TcRegisterClient(ULONG TciVersion, HANDLE ClRegCtx, void *HandlerList, HANDLE *pClientHandle)
{
    (void)ClRegCtx;
    if (!pClientHandle || !tt_mem_writable(pClientHandle, sizeof(*pClientHandle))) return ERROR_INVALID_PARAMETER;
    *pClientHandle = nullptr;
    if (TciVersion != 2u /* CURRENT_TCI_VERSION */) return 7501u /* ERROR_INCOMPATIBLE_TCI_VERSION */;
    if (!HandlerList || !tt_mem_readable(HandlerList, sizeof(void *))) return ERROR_INVALID_PARAMETER;
    auto &st = tc_state();
    tt::ScopedLock lk(st.mu);
    HANDLE h = (HANDLE)(st.next_client++);
    st.clients.insert(h);
    *pClientHandle = h;
    return ERROR_SUCCESS;
}

static WINAPI ULONG tt_TcDeregisterClient(HANDLE ClientHandle)
{
    auto &st = tc_state();
    tt::ScopedLock lk(st.mu);
    return st.clients.erase(ClientHandle) ? ERROR_SUCCESS : ERROR_INVALID_HANDLE;
}

static WINAPI ULONG tt_TcEnumerateInterfaces(HANDLE ClientHandle, ULONG *pBufferSize, void *InterfaceBuffer)
{
    (void)InterfaceBuffer;
    if (!pBufferSize || !tt_mem_writable(pBufferSize, sizeof(*pBufferSize))) return ERROR_INVALID_PARAMETER;
    bool valid = false;
    {
        auto &st = tc_state(); tt::ScopedLock lk(st.mu);
        valid = st.clients.count(ClientHandle) > 0;
    }
    if (!valid) return ERROR_INVALID_HANDLE;
    *pBufferSize = 0;
    return ERROR_SUCCESS;
}

static WINAPI ULONG tt_TcOpenInterfaceW(const WCHAR *name, HANDLE client, HANDLE ctx, HANDLE *pIfc)
{
    (void)ctx;
    if (pIfc && tt_mem_writable(pIfc, sizeof(*pIfc))) *pIfc = nullptr;
    std::u16string s;
    if (!name || !read_wstr_u16(name, s) || !pIfc) return ERROR_INVALID_PARAMETER;
    auto &st = tc_state(); tt::ScopedLock lk(st.mu);
    return st.clients.count(client) ? ERR_NOT_FOUND_ : ERROR_INVALID_HANDLE;
}
static WINAPI ULONG tt_TcOpenInterfaceA(const char *name, HANDLE client, HANDLE ctx, HANDLE *pIfc)
{
    (void)ctx;
    if (pIfc && tt_mem_writable(pIfc, sizeof(*pIfc))) *pIfc = nullptr;
    std::string s;
    if (!name || !read_astr_std(name, s) || !pIfc) return ERROR_INVALID_PARAMETER;
    auto &st = tc_state(); tt::ScopedLock lk(st.mu);
    return st.clients.count(client) ? ERR_NOT_FOUND_ : ERROR_INVALID_HANDLE;
}
static WINAPI ULONG tt_TcCloseInterface(HANDLE h) { (void)h; return ERROR_INVALID_HANDLE; }
static WINAPI ULONG tt_TcAddFlow(HANDLE ifc, HANDLE ctx, ULONG flags, void *flow, HANDLE *pFlow)
{ (void)ifc; (void)ctx; (void)flags; (void)flow; if (pFlow && tt_mem_writable(pFlow, sizeof(*pFlow))) *pFlow = nullptr; return ERROR_INVALID_HANDLE; }
static WINAPI ULONG tt_TcModifyFlow(HANDLE flow, void *gen) { (void)flow; (void)gen; return ERROR_INVALID_HANDLE; }
static WINAPI ULONG tt_TcDeleteFlow(HANDLE flow) { (void)flow; return ERROR_INVALID_HANDLE; }
static WINAPI ULONG tt_TcAddFilter(HANDLE flow, void *flt, HANDLE *pFlt)
{ (void)flow; (void)flt; if (pFlt && tt_mem_writable(pFlt, sizeof(*pFlt))) *pFlt = nullptr; return ERROR_INVALID_HANDLE; }
static WINAPI ULONG tt_TcDeleteFilter(HANDLE flt) { (void)flt; return ERROR_INVALID_HANDLE; }
static WINAPI ULONG tt_TcAddClassMap(HANDLE flow, void *cm, HANDLE *pCm)
{ (void)flow; (void)cm; if (pCm && tt_mem_writable(pCm, sizeof(*pCm))) *pCm = nullptr; return ERROR_INVALID_HANDLE; }
static WINAPI ULONG tt_TcEnumerateFlows(HANDLE ifc, HANDLE *pEnum, ULONG *pCnt, ULONG *pBufSz, void *buf)
{ (void)ifc; (void)pEnum; (void)buf; if (pCnt && tt_mem_writable(pCnt, 4)) *pCnt = 0; if (pBufSz && tt_mem_writable(pBufSz, 4)) *pBufSz = 0; return ERROR_INVALID_HANDLE; }
static WINAPI ULONG tt_TcGetFlowNameA(HANDLE flow, ULONG sz, char *name) { (void)flow; (void)sz; (void)name; return ERROR_INVALID_HANDLE; }
static WINAPI ULONG tt_TcGetFlowNameW(HANDLE flow, ULONG sz, WCHAR *name) { (void)flow; (void)sz; (void)name; return ERROR_INVALID_HANDLE; }
static WINAPI ULONG tt_TcQueryFlowA(const char *name, void *guid, ULONG *pSz, void *buf) { (void)name; (void)guid; (void)pSz; (void)buf; return ERR_NOT_FOUND_; }
static WINAPI ULONG tt_TcQueryFlowW(const WCHAR *name, void *guid, ULONG *pSz, void *buf) { (void)name; (void)guid; (void)pSz; (void)buf; return ERR_NOT_FOUND_; }
static WINAPI ULONG tt_TcSetFlowA(const char *name, void *guid, ULONG sz, void *buf) { (void)name; (void)guid; (void)sz; (void)buf; return ERR_NOT_FOUND_; }
static WINAPI ULONG tt_TcSetFlowW(const WCHAR *name, void *guid, ULONG sz, void *buf) { (void)name; (void)guid; (void)sz; (void)buf; return ERR_NOT_FOUND_; }
static WINAPI ULONG tt_TcQueryInterface(HANDLE ifc, void *guid, BYTE notify, ULONG *pSz, void *buf)
{ (void)ifc; (void)guid; (void)notify; (void)pSz; (void)buf; return ERROR_INVALID_HANDLE; }
static WINAPI ULONG tt_TcSetInterface(HANDLE ifc, void *guid, ULONG sz, void *buf)
{ (void)ifc; (void)guid; (void)sz; (void)buf; return ERROR_INVALID_HANDLE; }

} // anonymous namespace

/* ============================================================================
 * Export Tables (11 DLLs, 100% Wine .spec coverage)
 * ============================================================================ */

TT_EXPORTS("snmpapi", snmpapi_api,
    TT_X(SnmpSvcAddrIsIpx),
    TT_X(SnmpSvcAddrToSocket),
    TT_X(SnmpSvcBufRevAndCpy),
    TT_X(SnmpSvcBufRevInPlace),
    TT_X(SnmpSvcDecodeMessage),
    TT_X(SnmpSvcEncodeMessage),
    TT_X(SnmpSvcGenerateAuthFailTrap),
    TT_X(SnmpSvcGenerateColdStartTrap),
    TT_X(SnmpSvcGenerateLinkDownTrap),
    TT_X(SnmpSvcGenerateLinkUpTrap),
    TT_X(SnmpSvcGenerateTrap),
    TT_X(SnmpSvcGenerateWarmStartTrap),
    TT_X(SnmpSvcGetEnterpriseOID),
    TT_X(SnmpSvcGetUptime),
    TT_X(SnmpSvcInitUptime),
    TT_X(SnmpSvcReleaseMessage),
    TT_X(SnmpSvcReportEvent),
    TT_X(SnmpSvcSetLogLevel),
    TT_X(SnmpSvcSetLogType),
    TT_X(SnmpUtilAnsiToUnicode),
    TT_X(SnmpUtilAsnAnyCpy),
    TT_X(SnmpUtilAsnAnyFree),
    TT_X(SnmpUtilDbgPrint),
    TT_X(SnmpUtilIdsToA),
    TT_X(SnmpUtilMemAlloc),
    TT_X(SnmpUtilMemFree),
    TT_X(SnmpUtilMemReAlloc),
    TT_X(SnmpUtilOctetsCmp),
    TT_X(SnmpUtilOctetsCpy),
    TT_X(SnmpUtilOctetsFree),
    TT_X(SnmpUtilOctetsNCmp),
    TT_X(SnmpUtilOidAppend),
    TT_X(SnmpUtilOidCmp),
    TT_X(SnmpUtilOidCpy),
    TT_X(SnmpUtilOidFree),
    TT_X(SnmpUtilOidNCmp),
    TT_X(SnmpUtilOidToA),
    TT_X(SnmpUtilPrintAsnAny),
    TT_X(SnmpUtilPrintOid),
    TT_X(SnmpUtilStrlenW),
    TT_X(SnmpUtilUnicodeToAnsi),
    TT_X(SnmpUtilVarBindCpy),
    TT_X(SnmpUtilVarBindFree),
    TT_X(SnmpUtilVarBindListCpy),
    TT_X(SnmpUtilVarBindListFree))

TT_EXPORTS("wsnmp32", wsnmp32_api,
    TT_X(SnmpGetTranslateMode),
    TT_X(SnmpSetTranslateMode),
    TT_X(SnmpGetRetransmitMode),
    TT_X(SnmpSetRetransmitMode),
    TT_X(SnmpGetTimeout),
    TT_X(SnmpSetTimeout),
    TT_X(SnmpSetRetry),
    TT_X(SnmpGetRetry),
    { "_SnmpConveyAgentAddress@4", (void *)tt_wsnmp_ConveyAgentAddress },
    { "_SnmpSetAgentAddress@4",    (void *)tt_wsnmp_SetAgentAddress },
    TT_X(SnmpGetVendorInfo),
    TT_X(SnmpStartup),
    TT_X(SnmpCleanup),
    TT_X(SnmpOpen),
    TT_X(SnmpClose),
    TT_X(SnmpSendMsg),
    TT_X(SnmpRecvMsg),
    TT_X(SnmpRegister),
    TT_X(SnmpCreateSession),
    TT_X(SnmpListen),
    TT_X(SnmpCancelMsg),
    TT_X(SnmpStrToEntity),
    TT_X(SnmpEntityToStr),
    TT_X(SnmpFreeEntity),
    TT_X(SnmpSetPort),
    TT_X(SnmpStrToContext),
    TT_X(SnmpContextToStr),
    TT_X(SnmpFreeContext),
    TT_X(SnmpCreatePdu),
    TT_X(SnmpGetPduData),
    TT_X(SnmpSetPduData),
    TT_X(SnmpDuplicatePdu),
    TT_X(SnmpFreePdu),
    TT_X(SnmpCreateVbl),
    TT_X(SnmpDuplicateVbl),
    TT_X(SnmpFreeVbl),
    TT_X(SnmpCountVbl),
    TT_X(SnmpGetVb),
    TT_X(SnmpSetVb),
    TT_X(SnmpDeleteVb),
    TT_X(SnmpFreeDescriptor),
    TT_X(SnmpEncodeMsg),
    TT_X(SnmpDecodeMsg),
    TT_X(SnmpStrToOid),
    TT_X(SnmpOidToStr),
    TT_X(SnmpOidCopy),
    TT_X(SnmpOidCompare),
    TT_X(SnmpGetLastError))

TT_EXPORTS("inetmib1", inetmib1_api,
    TT_X(SnmpExtensionInit),
    TT_X(SnmpExtensionInitEx),
    TT_X(SnmpExtensionQuery),
    TT_X(SnmpExtensionTrap))

TT_EXPORTS("mgmtapi", mgmtapi_api,
    TT_X(SnmpMgrClose),
    TT_X(SnmpMgrCtl),
    TT_X(SnmpMgrGetTrap),
    TT_X(SnmpMgrGetTrapEx),
    TT_X(SnmpMgrOidToStr),
    TT_X(SnmpMgrOpen),
    TT_X(SnmpMgrRequest),
    TT_X(SnmpMgrStrToOid),
    TT_X(SnmpMgrTrapListen))

TT_EXPORTS("wsdapi", wsdapi_api,
    TT_X(WSDAddFirewallCheck),
    TT_X(WSDAllocateLinkedMemory),
    TT_X(WSDAttachLinkedMemory),
    TT_X(WSDCancelNetworkChangeNotify),
    TT_X(WSDCompareEndpoints),
    TT_X(WSDCopyEndpoint),
    TT_X(WSDCopyNameList),
    TT_X(WSDCreateDeviceHost),
    TT_X(WSDCreateDeviceHost2),
    TT_X(WSDCreateDeviceHostAdvanced),
    TT_X(WSDCreateDeviceProxy),
    TT_X(WSDCreateDeviceProxy2),
    TT_X(WSDCreateDeviceProxyAdvanced),
    TT_X(WSDCreateDiscoveryProvider),
    TT_X(WSDCreateDiscoveryProvider2),
    TT_X(WSDCreateDiscoveryPublisher),
    TT_X(WSDCreateDiscoveryPublisher2),
    TT_X(WSDCreateHttpAddress),
    TT_X(WSDCreateHttpMessageParameters),
    TT_X(WSDCreateHttpTransport),
    TT_X(WSDCreateMetadataAgent),
    TT_X(WSDCreateOutboundAttachment),
    TT_X(WSDCreateUdpAddress),
    TT_X(WSDCreateUdpMessageParameters),
    TT_X(WSDCreateUdpTransport),
    TT_X(WSDDetachLinkedMemory),
    TT_X(WSDFreeLinkedMemory),
    TT_X(WSDGenerateFault),
    TT_X(WSDGenerateFaultEx),
    TT_X(WSDGenerateRandomDelay),
    TT_X(WSDGetConfigurationOption),
    TT_X(WSDNotifyNetworkChange),
    TT_X(WSDProcessFault),
    TT_X(WSDRemoveFirewallCheck),
    TT_X(WSDSetConfigurationOption),
    TT_X(WSDUriDecode),
    TT_X(WSDUriEncode),
    TT_X(WSDXMLAddChild),
    TT_X(WSDXMLAddSibling),
    TT_X(WSDXMLBuildAnyForSingleElement),
    TT_X(WSDXMLCleanupElement),
    TT_X(WSDXMLCompareNames),
    TT_X(WSDXMLCreateContext),
    TT_X(WSDXMLGetNameFromBuiltinNamespace),
    TT_X(WSDXMLGetValueFromAny))

TT_EXPORTS("clusapi", clusapi_api,
    { "AddClusterResourceDependency",   (void *)clus_err2 },
    { "AddClusterResourceNode",         (void *)clus_err2 },
    { "BackupClusterDatabase",          (void *)clus_err2 },
    { "CanResourceBeDependent",         (void *)clus_false2 },
    { "ChangeClusterResourceGroup",     (void *)clus_err2 },
    TT_X(CloseCluster),
    { "CloseClusterGroup",              (void *)clus_false1 },
    { "CloseClusterNetInterface",       (void *)clus_false1 },
    { "CloseClusterNetwork",            (void *)clus_false1 },
    { "CloseClusterNode",               (void *)clus_false1 },
    { "CloseClusterNotifyPort",         (void *)clus_false1 },
    { "CloseClusterResource",           (void *)clus_false1 },
    TT_X(ClusterCloseEnum),
    { "ClusterControl",                 (void *)clus_err8 },
    TT_X(ClusterEnum),
    { "ClusterGetEnumCount",            (void *)clus_cnt1 },
    { "ClusterGroupCloseEnum",          (void *)clus_err1 },
    { "ClusterGroupControl",            (void *)clus_err8 },
    { "ClusterGroupEnum",               (void *)clus_err5 },
    { "ClusterGroupGetEnumCount",       (void *)clus_cnt1 },
    { "ClusterGroupOpenEnum",           (void *)clus_null2 },
    { "ClusterNetInterfaceControl",     (void *)clus_err8 },
    { "ClusterNetworkCloseEnum",        (void *)clus_err1 },
    { "ClusterNetworkControl",          (void *)clus_err8 },
    { "ClusterNetworkEnum",             (void *)clus_err5 },
    { "ClusterNetworkGetEnumCount",     (void *)clus_cnt1 },
    { "ClusterNetworkOpenEnum",         (void *)clus_null2 },
    { "ClusterNodeCloseEnum",           (void *)clus_err1 },
    { "ClusterNodeControl",             (void *)clus_err8 },
    { "ClusterNodeEnum",                (void *)clus_err5 },
    { "ClusterNodeGetEnumCount",        (void *)clus_cnt1 },
    { "ClusterNodeOpenEnum",            (void *)clus_null2 },
    TT_X(ClusterOpenEnum),
    { "ClusterRegCloseKey",             (void *)clus_err1 },
    { "ClusterRegCreateKey",            (void *)clus_err7 },
    { "ClusterRegDeleteKey",            (void *)clus_err2 },
    { "ClusterRegDeleteValue",          (void *)clus_err2 },
    { "ClusterRegEnumKey",              (void *)clus_err5 },
    { "ClusterRegEnumValue",            (void *)clus_err7 },
    { "ClusterRegGetKeySecurity",       (void *)clus_err4 },
    { "ClusterRegOpenKey",              (void *)clus_err4 },
    { "ClusterRegQueryInfoKey",         (void *)clus_err8 },
    { "ClusterRegQueryValue",           (void *)clus_err5 },
    { "ClusterRegSetKeySecurity",       (void *)clus_err3 },
    { "ClusterRegSetValue",             (void *)clus_err5 },
    { "ClusterResourceCloseEnum",       (void *)clus_err1 },
    { "ClusterResourceControl",         (void *)clus_err8 },
    { "ClusterResourceEnum",            (void *)clus_err5 },
    { "ClusterResourceGetEnumCount",    (void *)clus_cnt1 },
    { "ClusterResourceOpenEnum",        (void *)clus_null2 },
    { "ClusterResourceTypeCloseEnum",   (void *)clus_err1 },
    { "ClusterResourceTypeControl",     (void *)clus_err9 },
    { "ClusterResourceTypeEnum",        (void *)clus_err5 },
    { "ClusterResourceTypeGetEnumCount",(void *)clus_cnt1 },
    { "ClusterResourceTypeOpenEnum",    (void *)clus_null3 },
    { "CreateClusterGroup",             (void *)clus_null2 },
    { "CreateClusterNotifyPort",        (void *)clus_null4 },
    { "CreateClusterResource",          (void *)clus_null4 },
    { "CreateClusterResourceType",      (void *)clus_err6 },
    { "DeleteClusterGroup",             (void *)clus_err1 },
    { "DeleteClusterResource",          (void *)clus_err1 },
    { "DeleteClusterResourceType",      (void *)clus_err2 },
    { "EvictClusterNode",               (void *)clus_err1 },
    { "EvictClusterNodeEx",             (void *)clus_err3 },
    { "FailClusterResource",            (void *)clus_err1 },
    { "GetClusterFromGroup",            (void *)clus_null1 },
    { "GetClusterFromNetInterface",     (void *)clus_null1 },
    { "GetClusterFromNetwork",          (void *)clus_null1 },
    { "GetClusterFromNode",             (void *)clus_null1 },
    { "GetClusterFromResource",         (void *)clus_null1 },
    { "GetClusterGroupKey",             (void *)clus_null2 },
    { "GetClusterGroupState",           (void *)clus_state3 },
    TT_X(GetClusterInformation),
    { "GetClusterKey",                  (void *)clus_null2 },
    { "GetClusterNetInterface",         (void *)clus_err5 },
    { "GetClusterNetInterfaceKey",      (void *)clus_null2 },
    { "GetClusterNetInterfaceState",    (void *)clus_state1 },
    { "GetClusterNetworkId",            (void *)clus_err3 },
    { "GetClusterNetworkKey",           (void *)clus_null2 },
    { "GetClusterNetworkState",         (void *)clus_state1 },
    { "GetClusterNodeId",               (void *)clus_err3 },
    { "GetClusterNodeKey",              (void *)clus_null2 },
    { "GetClusterNodeState",            (void *)clus_state1 },
    { "GetClusterNotify",               (void *)clus_err6 },
    { "GetClusterQuorumResource",       (void *)clus_err6 },
    { "GetClusterResourceKey",          (void *)clus_null2 },
    { "GetClusterResourceNetworkName",  (void *)clus_false3 },
    { "GetClusterResourceState",        (void *)clus_state5 },
    { "GetClusterResourceTypeKey",      (void *)clus_null3 },
    TT_X(GetNodeClusterState),
    { "MoveClusterGroup",               (void *)clus_err2 },
    { "OfflineClusterGroup",            (void *)clus_err1 },
    { "OfflineClusterResource",         (void *)clus_err1 },
    { "OnlineClusterGroup",             (void *)clus_err2 },
    { "OnlineClusterResource",          (void *)clus_err1 },
    TT_X(OpenCluster),
    { "OpenClusterGroup",               (void *)clus_null2 },
    { "OpenClusterNetInterface",        (void *)clus_null2 },
    { "OpenClusterNetwork",             (void *)clus_null2 },
    { "OpenClusterNode",                (void *)clus_null2 },
    { "OpenClusterResource",            (void *)clus_null2 },
    { "PauseClusterNode",               (void *)clus_err1 },
    { "RegisterClusterNotify",          (void *)clus_err4 },
    { "RemoveClusterResourceDependency",(void *)clus_err2 },
    { "RemoveClusterResourceNode",      (void *)clus_err2 },
    { "RestoreClusterDatabase",         (void *)clus_err3 },
    { "ResumeClusterNode",              (void *)clus_err1 },
    { "SetClusterGroupName",            (void *)clus_err2 },
    { "SetClusterGroupNodeList",        (void *)clus_err3 },
    { "SetClusterName",                 (void *)clus_err2 },
    { "SetClusterNetworkName",          (void *)clus_err2 },
    { "SetClusterNetworkPriorityOrder", (void *)clus_err3 },
    { "SetClusterQuorumResource",       (void *)clus_err3 },
    { "SetClusterResourceName",         (void *)clus_err2 },
    { "SetClusterServiceAccountPassword",(void *)clus_err5 }
)

TT_EXPORTS("ndfapi", ndfapi_api,
    { "DllCanUnloadNow",    (void *)tt_ndf_DllCanUnloadNow },
    { "DllGetClassObject",  (void *)tt_ndf_DllGetClassObject },
    { "DllRegisterServer",  (void *)tt_ndf_DllRegisterServer },
    { "DllUnregisterServer",(void *)tt_ndf_DllUnregisterServer },
    TT_X(NdfCancelIncident),
    TT_X(NdfCloseIncident),
    TT_X(NdfCreateConnectivityIncident),
    TT_X(NdfCreateDNSIncident),
    TT_X(NdfCreateGroupingIncident),
    TT_X(NdfCreateInboundIncident),
    TT_X(NdfCreateIncident),
    TT_X(NdfCreateNetConnectionIncident),
    TT_X(NdfCreatePnrpIncident),
    TT_X(NdfCreateSharingIncident),
    TT_X(NdfCreateWebIncident),
    TT_X(NdfCreateWebIncidentEx),
    TT_X(NdfCreateWinSockIncident),
    TT_X(NdfDiagnoseIncident),
    TT_X(NdfExecuteDiagnosis),
    TT_X(NdfGetTraceFile),
    TT_X(NdfRepairIncident),
    TT_X(NdfRepairIncidentEx),
    { "NdfRunDllDiagnoseIncident",              (void *)tt_NdfRunDll4 },
    { "NdfRunDllDiagnoseNetConnectionIncident", (void *)tt_NdfRunDll4 },
    { "NdfRunDllDiagnoseWithAnswerFile",        (void *)tt_NdfRunDll4 },
    { "NdfRunDllDuplicateIPDefendingSystem",    (void *)tt_NdfRunDll4 },
    { "NdfRunDllDuplicateIPOffendingSystem",    (void *)tt_NdfRunDll4 },
    { "NdfRunDllHelpTopic",                     (void *)tt_NdfRunDll4 }
)

TT_EXPORTS("query", query_api,
    { "_AbortMerges@16",                (void *)qry_hr4 },
    { "BeginCacheTransaction",          (void *)qry_hr2 },
    TT_X(BindIFilterFromStorage),
    TT_X(BindIFilterFromStream),
    { "CIBuildQueryNode",               (void *)qry_hr7 },
    { "CIBuildQueryTree",               (void *)qry_hr5 },
    { "CICreateCommand",                (void *)qry_hr5 },
    { "CIGetGlobalPropertyList",        (void *)qry_hr1 },
    { "CIMakeICommand",                 (void *)qry_hr6 },
    { "CIRestrictionToFullTree",        (void *)qry_hr8 },
    TT_X(CIState),
    { "CITextToFullTree",               (void *)qry_hr8 },
    { "CITextToFullTreeEx",             (void *)qry_hr9 },
    { "CITextToSelectTree",             (void *)qry_hr5 },
    { "CITextToSelectTreeEx",           (void *)qry_hr6 },
    { "CiSvcMain",                      (void *)qry_hr2 },
    { "CollectCIISAPIPerformanceData",  (void *)qry_hr4 },
    { "CollectCIPerformanceData",       (void *)qry_hr4 },
    { "CollectFILTERPerformanceData",   (void *)qry_hr4 },
    { "CreateSecurityStore",            (void *)qry_hr2 },
    { "DllCanUnloadNow",                (void *)tt_ndf_DllCanUnloadNow },
    { "DllGetClassObject",              (void *)tt_ndf_DllGetClassObject },
    { "DllRegisterServer",              (void *)tt_ndf_DllRegisterServer },
    { "DllUnregisterServer",            (void *)tt_ndf_DllUnregisterServer },
    { "DoneCIISAPIPerformanceData",     (void *)qry_hr0 },
    { "DoneCIPerformanceData",          (void *)qry_hr0 },
    { "DoneFILTERPerformanceData",      (void *)qry_hr0 },
    { "EndCacheTransaction",            (void *)qry_hr2 },
    { "_ForceMasterMerge@16",           (void *)qry_hr4 },
    { "FsCiShutdown",                   (void *)qry_hr0 },
    { "InitializeCIISAPIPerformanceData",(void *)qry_hr1 },
    { "InitializeCIPerformanceData",    (void *)qry_hr1 },
    { "InitializeFILTERPerformanceData",(void *)qry_hr1 },
    { "_LoadBHIFilter@16",              (void *)qry_hr4 },
    TT_X(LoadBinaryFilter),
    TT_X(LoadIFilter),
    TT_X(LoadTextFilter),
    { "LocateCatalogs",                 (void *)tt_LocateCatalogsW },
    TT_X(LocateCatalogsA),
    TT_X(LocateCatalogsW),
    { "SetCatalogState",                (void *)qry_hr4 },
    { "SetupCache",                     (void *)qry_hr5 },
    { "SetupCacheEx",                   (void *)qry_hr6 },
    { "_StartFWCiSvcWork@12",           (void *)qry_hr3 },
    { "_StopFWCiSvcWork@16",            (void *)qry_hr4 },
    { "SvcEntry_CiSvc",                 (void *)qry_hr2 }
)

TT_EXPORTS("mprapi", mprapi_api,
    { "CompressPhoneNumber",                            (void *)mpr_err2 },
    TT_X(MprAdminBufferFree),
    { "MprAdminConnectionClearStats",                   (void *)mpr_err2 },
    { "MprAdminConnectionEnum",                         (void *)mpr_err7 },
    { "MprAdminConnectionGetInfo",                      (void *)mpr_err4 },
    { "MprAdminDeregisterConnectionNotification",       (void *)mpr_err2 },
    { "MprAdminDeviceEnum",                             (void *)mpr_err4 },
    { "MprAdminEstablishDomainRasServer",               (void *)mpr_err3 },
    TT_X(MprAdminGetErrorString),
    { "MprAdminGetPDCServer",                           (void *)mpr_err3 },
    { "MprAdminInterfaceConnect",                       (void *)mpr_err4 },
    { "MprAdminInterfaceCreate",                        (void *)mpr_err4 },
    { "MprAdminInterfaceDelete",                        (void *)mpr_err2 },
    { "MprAdminInterfaceDeviceGetInfo",                 (void *)mpr_err5 },
    { "MprAdminInterfaceDeviceSetInfo",                 (void *)mpr_err5 },
    { "MprAdminInterfaceDisconnect",                    (void *)mpr_err2 },
    { "MprAdminInterfaceEnum",                          (void *)mpr_err7 },
    { "MprAdminInterfaceGetCredentials",                (void *)mpr_err5 },
    { "MprAdminInterfaceGetCredentialsEx",              (void *)mpr_err4 },
    { "MprAdminInterfaceGetHandle",                     (void *)mpr_err4 },
    { "MprAdminInterfaceGetInfo",                       (void *)mpr_err4 },
    { "MprAdminInterfaceQueryUpdateResult",             (void *)mpr_err4 },
    { "MprAdminInterfaceSetCredentials",                (void *)mpr_err5 },
    { "MprAdminInterfaceSetCredentialsEx",              (void *)mpr_err4 },
    { "MprAdminInterfaceSetInfo",                       (void *)mpr_err4 },
    { "MprAdminInterfaceTransportAdd",                  (void *)mpr_err5 },
    { "MprAdminInterfaceTransportGetInfo",              (void *)mpr_err5 },
    { "MprAdminInterfaceTransportRemove",               (void *)mpr_err3 },
    { "MprAdminInterfaceTransportSetInfo",              (void *)mpr_err5 },
    { "MprAdminInterfaceUpdatePhonebookInfo",           (void *)mpr_err2 },
    { "MprAdminInterfaceUpdateRoutes",                  (void *)mpr_err4 },
    { "MprAdminIsDomainRasServer",                      (void *)mpr_err3 },
    TT_X(MprAdminIsServiceRunning),
    { "MprAdminMIBBufferFree",                          (void *)tt_MprAdminBufferFree },
    { "MprAdminMIBEntryCreate",                         (void *)mpr_err5 },
    { "MprAdminMIBEntryDelete",                         (void *)mpr_err5 },
    { "MprAdminMIBEntryGet",                            (void *)mpr_err7 },
    { "MprAdminMIBEntryGetFirst",                       (void *)mpr_err7 },
    { "MprAdminMIBEntryGetNext",                        (void *)mpr_err7 },
    { "MprAdminMIBEntrySet",                            (void *)mpr_err5 },
    { "MprAdminMIBServerConnect",                       (void *)mpr_err2 },
    { "MprAdminMIBServerDisconnect",                    (void *)mpr_void1 },
    { "MprAdminPortClearStats",                         (void *)mpr_err2 },
    { "MprAdminPortDisconnect",                         (void *)mpr_err2 },
    { "MprAdminPortEnum",                               (void *)mpr_err8 },
    { "MprAdminPortGetInfo",                            (void *)mpr_err4 },
    { "MprAdminPortReset",                              (void *)mpr_err2 },
    { "MprAdminRegisterConnectionNotification",         (void *)mpr_err2 },
    { "MprAdminSendUserMessage",                        (void *)mpr_err3 },
    { "MprAdminServerConnect",                          (void *)mpr_err2 },
    { "MprAdminServerDisconnect",                       (void *)mpr_void1 },
    { "MprAdminServerGetCredentials",                   (void *)mpr_err3 },
    { "MprAdminServerGetInfo",                          (void *)mpr_err3 },
    { "MprAdminServerSetCredentials",                   (void *)mpr_err3 },
    { "MprAdminTransportCreate",                        (void *)mpr_err8 },
    { "MprAdminTransportGetInfo",                       (void *)mpr_err6 },
    { "MprAdminTransportSetInfo",                       (void *)mpr_err6 },
    { "MprAdminUpgradeUsers",                           (void *)mpr_err2 },
    { "MprAdminUserClose",                              (void *)mpr_err1 },
    { "MprAdminUserGetInfo",                            (void *)mpr_err4 },
    { "MprAdminUserOpen",                               (void *)mpr_err3 },
    { "MprAdminUserRead",                               (void *)mpr_err3 },
    { "MprAdminUserReadProfFlags",                      (void *)mpr_err2 },
    { "MprAdminUserServerConnect",                      (void *)mpr_err3 },
    { "MprAdminUserServerDisconnect",                   (void *)mpr_void1 },
    { "MprAdminUserSetInfo",                            (void *)mpr_err4 },
    { "MprAdminUserWrite",                              (void *)mpr_err3 },
    { "MprAdminUserWriteProfFlags",                     (void *)mpr_err2 },
    { "MprConfigBufferFree",                            (void *)tt_MprAdminBufferFree },
    { "MprConfigGetFriendlyName",                       (void *)mpr_err4 },
    { "MprConfigGetGuidName",                           (void *)mpr_err4 },
    { "MprConfigInterfaceCreate",                       (void *)mpr_err4 },
    { "MprConfigInterfaceDelete",                       (void *)mpr_err2 },
    { "MprConfigInterfaceEnum",                         (void *)mpr_err7 },
    { "MprConfigInterfaceGetHandle",                    (void *)mpr_err3 },
    { "MprConfigInterfaceGetInfo",                      (void *)mpr_err5 },
    { "MprConfigInterfaceSetInfo",                      (void *)mpr_err4 },
    { "MprConfigInterfaceTransportAdd",                 (void *)mpr_err7 },
    { "MprConfigInterfaceTransportEnum",                (void *)mpr_err8 },
    { "MprConfigInterfaceTransportGetHandle",           (void *)mpr_err4 },
    { "MprConfigInterfaceTransportGetInfo",             (void *)mpr_err5 },
    { "MprConfigInterfaceTransportRemove",              (void *)mpr_err3 },
    { "MprConfigInterfaceTransportSetInfo",             (void *)mpr_err5 },
    { "MprConfigServerBackup",                          (void *)mpr_err2 },
    TT_X(MprConfigServerConnect),
    TT_X(MprConfigServerDisconnect),
    { "MprConfigServerGetInfo",                         (void *)mpr_err3 },
    { "MprConfigServerInstall",                         (void *)mpr_err2 },
    { "MprConfigServerRefresh",                         (void *)mpr_err1 },
    { "MprConfigServerRestore",                         (void *)mpr_err2 },
    { "MprConfigTransportCreate",                       (void *)mpr_err9 },
    { "MprConfigTransportDelete",                       (void *)mpr_err2 },
    { "MprConfigTransportEnum",                         (void *)mpr_err7 },
    { "MprConfigTransportGetHandle",                    (void *)mpr_err3 },
    { "MprConfigTransportGetInfo",                      (void *)mpr_err7 },
    { "MprConfigTransportSetInfo",                      (void *)mpr_err7 },
    { "MprDomainQueryAccess",                           (void *)mpr_err2 },
    { "MprDomainQueryRasServer",                        (void *)mpr_err3 },
    { "MprDomainRegisterRasServer",                     (void *)mpr_err3 },
    { "MprDomainSetAccess",                             (void *)mpr_err2 },
    { "MprGetUsrParams",                                (void *)mpr_err3 },
    { "MprInfoBlockAdd",                                (void *)mpr_err6 },
    { "MprInfoBlockFind",                               (void *)mpr_err5 },
    TT_X(MprInfoBlockQuerySize),
    { "MprInfoBlockRemove",                             (void *)mpr_err3 },
    { "MprInfoBlockSet",                                (void *)mpr_err6 },
    TT_X(MprInfoCreate),
    TT_X(MprInfoDelete),
    TT_X(MprInfoDuplicate),
    TT_X(MprInfoRemoveAll),
    { "MprPortSetUsage",                                (void *)mpr_err1 },
    { "MprSetupIpInIpInterfaceFriendlyNameCreate",      (void *)mpr_err2 },
    { "MprSetupIpInIpInterfaceFriendlyNameDelete",      (void *)mpr_err2 },
    { "MprSetupIpInIpInterfaceFriendlyNameEnum",        (void *)mpr_err3 },
    { "MprSetupIpInIpInterfaceFriendlyNameFree",        (void *)tt_MprAdminBufferFree },
    { "RasAdminBufferFree",                             (void *)tt_MprAdminBufferFree },
    { "RasAdminConnectionClearStats",                   (void *)mpr_err2 },
    { "RasAdminConnectionEnum",                         (void *)mpr_err7 },
    { "RasAdminConnectionGetInfo",                      (void *)mpr_err4 },
    { "RasAdminGetErrorString",                         (void *)mpr_err3 },
    { "RasAdminGetPDCServer",                           (void *)mpr_err3 },
    { "RasAdminIsServiceRunning",                       (void *)tt_MprAdminIsServiceRunning },
    { "RasAdminPortClearStats",                         (void *)mpr_err2 },
    { "RasAdminPortDisconnect",                         (void *)mpr_err2 },
    { "RasAdminPortEnum",                               (void *)mpr_err8 },
    { "RasAdminPortGetInfo",                            (void *)mpr_err4 },
    { "RasAdminPortReset",                              (void *)mpr_err2 },
    { "RasAdminServerConnect",                          (void *)mpr_err2 },
    { "RasAdminServerDisconnect",                       (void *)mpr_void1 },
    { "RasAdminUserGetInfo",                            (void *)mpr_err3 },
    { "RasAdminUserSetInfo",                            (void *)mpr_err3 },
    { "RasPrivilegeAndCallBackNumber",                  (void *)mpr_err2 }
)

TT_EXPORTS("msports", msports_api,
    TT_X(ComDBClaimNextFreePort),
    TT_X(ComDBClaimPort),
    TT_X(ComDBClose),
    TT_X(ComDBGetCurrentPortUsage),
    TT_X(ComDBOpen),
    TT_X(ComDBReleasePort),
    TT_X(ComDBResizeDatabase),
    TT_X(ParallelPortPropPageProvider),
    TT_X(PortsClassInstaller),
    TT_X(SerialDisplayAdvancedSettings),
    TT_X(SerialPortPropPageProvider)
)

TT_EXPORTS("traffic", traffic_api,
    TT_X(TcAddClassMap),
    TT_X(TcAddFilter),
    TT_X(TcAddFlow),
    TT_X(TcCloseInterface),
    TT_X(TcDeleteFilter),
    TT_X(TcDeleteFlow),
    TT_X(TcDeregisterClient),
    TT_X(TcEnumerateFlows),
    TT_X(TcEnumerateInterfaces),
    TT_X(TcGetFlowNameA),
    TT_X(TcGetFlowNameW),
    TT_X(TcModifyFlow),
    TT_X(TcOpenInterfaceA),
    TT_X(TcOpenInterfaceW),
    TT_X(TcQueryFlowA),
    TT_X(TcQueryFlowW),
    TT_X(TcQueryInterface),
    TT_X(TcRegisterClient),
    TT_X(TcSetFlowA),
    TT_X(TcSetFlowW),
    TT_X(TcSetInterface)
)
