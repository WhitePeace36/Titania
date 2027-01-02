/*
 * crypt32 certificate chains: chain engines, CertGetCertificateChain (path building over the
 * engine's stores with Windows' per-element trust status bits), CertVerifyCertificateChainPolicy
 * (BASE, AUTHENTICODE, AUTHENTICODE_TS, SSL with RFC 2818/6125 name matching, BASIC_CONSTRAINTS,
 * NT_AUTH, MICROSOFT_ROOT, EV), CertFindChainInStore and CRL-based revocation
 * (CertVerifyRevocation). Revocation data comes from the stores (CRLs added by the program or in
 * the CA/Root/MY system stores), else from the certificate's CRL distribution points through cryptnet
 * (http(s), its disk cache); certificates whose status needs a CRL or OCSP responder that is not at
 * hand report what Windows reports offline:
 * CRYPT_E_REVOCATION_OFFLINE (CERT_TRUST_REVOCATION_STATUS_UNKNOWN | IS_OFFLINE_REVOCATION).
 */
#include "crypt_int.h"
#include "util/code_ptr.h"
#include "util/idn.h"
#include "util/rwlock.h"
#include "seh_diag.h"
#include "authroot_ctl.h"
#include "authroot_certs.h"
#include "http.h"
#include "util/file_url.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/guest_raise.h"
#include "util/host_clock.h"
#include "util/peek_len.h"
#include "util/reg_internal.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include "util/sysv_lock.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <algorithm>
#include <memory>
#include <new>
#include <unordered_set>

using namespace cr;

#define CHAIN_API(dll, name, ...) ({ static void *tt_slot_ = nullptr; (__VA_ARGS__)tt_cached_builtin(&tt_slot_, "" dll, "" name); })

namespace {

enum : DWORD {
    T_NOT_TIME_VALID = 0x1, T_REVOKED = 0x4, T_NOT_SIGNATURE_VALID = 0x8, T_NOT_VALID_FOR_USAGE = 0x10, T_UNTRUSTED_ROOT = 0x20,
    T_REV_UNKNOWN = 0x40, T_CYCLIC = 0x80, T_INVALID_EXTENSION = 0x100, T_INVALID_POLICY = 0x200, T_INVALID_BASIC_CONSTRAINTS = 0x400,
    T_INVALID_NAME_CONSTRAINTS = 0x800, T_EXCLUDED_NC = 0x8000, T_NOT_PERMITTED_NC = 0x4000,
    T_PARTIAL = 0x10000, T_OFFLINE_REV = 0x1000000, T_EXPLICIT_DISTRUST = 0x4000000,
    T_UNSUPPORTED_CRITICAL = 0x8000000, T_HAS_WEAK_SIGNATURE = 0x100000,
    I_EXACT = 0x1, I_KEY = 0x2, I_NAME = 0x4, I_SELF_SIGNED = 0x8, I_PREFERRED = 0x100, I_VALID_NC = 0x400, I_PEER_TRUSTED = 0x800, I_EXCLUSIVE = 0x2000,
    I_CA_TRUSTED = 0x4000,
};
struct TRUST_STATUS { DWORD dwErrorStatus, dwInfoStatus; };
struct REV_INFO { DWORD cbSize, dwRevocationResult; const char *pszRevocationOid; void *pvOidSpecificInfo; BOOL fHasFreshnessTime; DWORD dwFreshnessTime; void *pCrlInfo; };
struct ELEMENT { DWORD cbSize; const CERT_CONTEXT *pCertContext; TRUST_STATUS TrustStatus; REV_INFO *pRevocationInfo; USAGE *pIssuanceUsage, *pApplicationUsage; const WCHAR *pwszExtendedErrorInfo; };
struct SIMPLE { DWORD cbSize; TRUST_STATUS TrustStatus; DWORD cElement; ELEMENT **rgpElement; void *pTrustListInfo; BOOL fHasRevocationFreshnessTime; DWORD dwRevocationFreshnessTime; };
struct GUID_ { DWORD a; WORD b, c; BYTE d[8]; };
struct CHAIN { DWORD cbSize; TRUST_STATUS TrustStatus; DWORD cChain; SIMPLE **rgpChain; DWORD cLowerQualityChainContext; void *rgpLowerQualityChainContext;
               BOOL fHasRevocationFreshnessTime; DWORD dwRevocationFreshnessTime; DWORD dwCreateFlags; GUID_ ChainId; };
struct USAGE_MATCH { DWORD dwType; USAGE Usage; };
struct CHAIN_PARA { DWORD cbSize; USAGE_MATCH RequestedUsage; USAGE_MATCH RequestedIssuancePolicy; DWORD dwUrlRetrievalTimeout; BOOL fCheckRevocationFreshnessTime;
                    DWORD dwRevocationFreshnessTime; FT *pftCacheResync; void *pStrongSignPara; DWORD dwStrongSignFlags; };
struct ENGINE_CONFIG { DWORD cbSize; void *hRestrictedRoot, *hRestrictedTrust, *hRestrictedOther; DWORD cAdditionalStore; void **rghAdditionalStore;
                       DWORD dwFlags, dwUrlRetrievalTimeout, MaximumCachedCertificates, CycleDetectionModulus; void *hExclusiveRoot, *hExclusiveTrustedPeople; DWORD dwExclusiveFlags; };
constexpr size_t ENGINE_CONFIG_V1 = offsetof(ENGINE_CONFIG, hExclusiveRoot);

/* the stores a chain is built from */
constexpr DWORD ENGINE_MAGIC = 0x454E4743;
struct engine {
    DWORD magic = ENGINE_MAGIC;
    LONG refs = 1;
    void *roots = nullptr;        /* trusted roots */
    void *world = nullptr;        /* where issuers are found */
    void *exclusive_roots = nullptr, *exclusive_peers = nullptr;
    void *peers = nullptr, *disallowed = nullptr;
    DWORD flags = 0, timeout = 15000;
    bool permanent = false, auto_update = true;   /* automatic root update: not over a restricted root store */
};
engine *make_engine(bool machine, const ENGINE_CONFIG *cfg)
{
    engine *e = new (std::nothrow) engine();
    if (!e) return nullptr;
    const char *mloc = nullptr; (void)mloc;
    e->roots = cfg && cfg->hRestrictedRoot ? store_dup(cfg->hRestrictedRoot) : system_store_open_loc("Root", machine);
    e->world = store_collection();
    store_coll_add(e->world, e->roots);
    void *ca = system_store_open_loc("CA", machine), *my = system_store_open_loc("MY", machine);
    if (cfg && cfg->hRestrictedOther) store_coll_add(e->world, cfg->hRestrictedOther);
    else { store_coll_add(e->world, ca); store_coll_add(e->world, my); }
    store_close(ca); store_close(my);
    e->peers = system_store_open_loc("TrustedPeople", machine);
    e->disallowed = system_store_open_loc("Disallowed", machine);
    if (cfg) {
        for (DWORD i = 0; i < cfg->cAdditionalStore; i++) if (cfg->rghAdditionalStore && store_is(cfg->rghAdditionalStore[i])) store_coll_add(e->world, cfg->rghAdditionalStore[i]);
        e->flags = cfg->dwFlags;
        if (cfg->hRestrictedRoot || (cfg->dwFlags & 0x100 /* CERT_CHAIN_DISABLE_AUTH_ROOT_AUTO_UPDATE */)) e->auto_update = false;
        if (cfg->dwUrlRetrievalTimeout) e->timeout = cfg->dwUrlRetrievalTimeout;
        if (cfg->cbSize > ENGINE_CONFIG_V1) {
            if (cfg->hExclusiveRoot && store_is(cfg->hExclusiveRoot)) { e->exclusive_roots = store_dup(cfg->hExclusiveRoot); store_coll_add(e->world, e->exclusive_roots); }
            if (cfg->cbSize > offsetof(ENGINE_CONFIG, hExclusiveTrustedPeople) && cfg->hExclusiveTrustedPeople && store_is(cfg->hExclusiveTrustedPeople)) e->exclusive_peers = store_dup(cfg->hExclusiveTrustedPeople);
        }
    }
    return e;
}
void engine_release(engine *e)
{
    if (!e || e->permanent || __atomic_sub_fetch(&e->refs, 1, __ATOMIC_ACQ_REL)) return;
    for (void *s : { e->roots, e->world, e->exclusive_roots, e->exclusive_peers, e->peers, e->disallowed }) if (s) store_close(s);
    tt::kill_magic(e->magic);
    delete e;
}
/* a root's restrictions and the distrusted certificates must be known, or nothing can be called trusted */
DWORD engine_load_error(const engine *e)
{
    store_load_error(e->world, false); store_load_error(e->peers, false);   /* (without them a chain is only less trusted) */
    DWORD err = store_load_error(e->disallowed);
    return err ? err : store_load_error(e->roots);
}
engine *default_engines[3];
pthread_rwlock_t engine_lock = PTHREAD_RWLOCK_INITIALIZER;
std::unordered_set<void *> *live_engines;
bool engine_register(engine *e)
{
    tt::SysvScopedWrLock l(engine_lock);
    if (!live_engines) live_engines = new (std::nothrow) std::unordered_set<void *>();
    if (!live_engines || !tt::try_hash_insert_probe(*live_engines)) return false;
    live_engines->insert(e);
    return true;
}
/* HCCE_CURRENT_USER (NULL), HCCE_LOCAL_MACHINE (1), HCCE_SERIAL_LOCAL_MACHINE (2), or an engine */
engine *get_engine(void *h, bool use_machine, DWORD *err)
{
    uintptr_t id = (uintptr_t)h;
    if (id > 2) {
        tt::SysvScopedRdLock l(engine_lock);
        if (!live_engines || !live_engines->count(h)) { *err = E_INVALIDARG_; return nullptr; }
        engine *e = (engine *)h;
        __atomic_add_fetch(&e->refs, 1, __ATOMIC_ACQ_REL);
        return e;
    }
    if (use_machine && !id) id = 1;
    if (engine *e = __atomic_load_n(&default_engines[id], __ATOMIC_ACQUIRE)) return e;
    tt::SysvScopedWrLock l(engine_lock);
    engine *e = default_engines[id];
    if (!e) {
        e = make_engine(id != 0, nullptr);
        if (!e) { *err = ERROR_NOT_ENOUGH_MEMORY; return nullptr; }
        e->permanent = true;
        __atomic_store_n(&default_engines[id], e, __ATOMIC_RELEASE);
    }
    return e;
}

bool name_eq(const BLOB &a, const BLOB &b)
{
    return cr::name_eq_canon(a, b);
}
const EXT *find_ext(const CERT_INFO *ci, const char *oid)
{
    for (DWORD i = 0; i < ci->cExtension; i++) if (ci->rgExtension[i].pszObjId && !strcmp(ci->rgExtension[i].pszObjId, oid)) return &ci->rgExtension[i];
    return nullptr;
}
template <class T> T *decode_ext(const EXT *e, int type) { DWORD err; return e ? (T *)decode_alloc(x509_type(type), e->Value.pbData, e->Value.cbData, &err) : nullptr; }
bool int_eq(const BLOB &a, const BLOB &b)
{
    DWORD na = a.cbData, nb = b.cbData;
    while (na && !a.pbData[na - 1]) na--;
    while (nb && !b.pbData[nb - 1]) nb--;
    return na == nb && (!na || !memcmp(a.pbData, b.pbData, na));
}
bool cr_sig_ok(const CERT_CONTEXT *subject, const CERT_CONTEXT *issuer)
{
    DWORD err;
    return verify_signed_blob(subject->pbCertEncoded, subject->cbCertEncoded, &issuer->pCertInfo->SubjectPublicKeyInfo, &err);
}
bool time_ok(const CERT_CONTEXT *c, uint64_t t) { return t >= ft64(c->pCertInfo->NotBefore) && t <= ft64(c->pCertInfo->NotAfter); }
std::vector<BYTE> key_id(const CERT_CONTEXT *c) { std::vector<BYTE> v; cert_get_prop(c, 20, v); return v; }
/* how a candidate issuer matches the subject's authority key identifier: I_EXACT, I_KEY or I_NAME (0: no match) */
DWORD issuer_match(const CERT_CONTEXT *subject, const CERT_CONTEXT *cand)
{
    if (!name_eq(subject->pCertInfo->Issuer, cand->pCertInfo->Subject)) return 0;
    AKI2 *a = decode_ext<AKI2>(find_ext(subject->pCertInfo, "2.5.29.35"), 31);
    if (!a) {
        AKI *a1 = decode_ext<AKI>(find_ext(subject->pCertInfo, "2.5.29.1"), 9);
        if (!a1) return I_NAME;
        /* the old identifier (2.5.29.1) names the issuer's issuer and serial number, and often a key
         * identifier too: the issuer and serial decide, as in the current form below. Microsoft's
         * certificates of 1997-2011 carry a 16-byte key identifier (an MD5) that no certificate has as
         * its own (bug: it was compared first, so "Microsoft Code Signing PCA" never found its issuer
         * "Microsoft Root Authority" and those chains stayed partial). */
        DWORD r = I_NAME;
        if (a1->CertSerialNumber.cbData) r = int_eq(a1->CertSerialNumber, cand->pCertInfo->SerialNumber) && name_eq(a1->CertIssuer, cand->pCertInfo->Issuer) ? (DWORD)I_EXACT : 0u;
        else if (a1->KeyId.cbData) { std::vector<BYTE> k = key_id(cand); r = k.size() == a1->KeyId.cbData && !memcmp(k.data(), a1->KeyId.pbData, k.size()) ? (DWORD)I_KEY : 0u; }
        tt_heap_free(a1);
        return r;
    }
    DWORD r = I_NAME;
    if (a->AuthorityCertSerialNumber.cbData && int_eq(a->AuthorityCertSerialNumber, cand->pCertInfo->SerialNumber)) r = I_EXACT;
    else if (a->KeyId.cbData) {
        std::vector<BYTE> k = key_id(cand);
        r = k.size() == a->KeyId.cbData && !memcmp(k.data(), a->KeyId.pbData, k.size()) ? (DWORD)I_KEY : 0u;
    } else if (a->AuthorityCertSerialNumber.cbData) r = 0u;
    tt_heap_free(a);
    return r;
}
bool self_issued(const CERT_CONTEXT *c) { return name_eq(c->pCertInfo->Subject, c->pCertInfo->Issuer); }
/* the info status of a self-signed certificate (0 when it is not self-signed) */
DWORD self_signed_status(const CERT_CONTEXT *c)
{
    if (!self_issued(c)) return 0;
    DWORD m = issuer_match(c, c);
    if (!m) return 0;
    return m | I_SELF_SIGNED;
}
/* the possible issuers of subject (issuer_match != 0), key-identifier matches first */
std::vector<const CERT_CONTEXT *> candidates(const CERT_CONTEXT *subject, const std::vector<void *> &stores)
{
    std::vector<const CERT_CONTEXT *> key, name;
    typedef const CERT_CONTEXT *(WINAPI *find_t)(void *, DWORD, DWORD, DWORD, const void *, const CERT_CONTEXT *);
    find_t find = CHAIN_API("crypt32", "CertFindCertificateInStore", find_t);
    auto dup = CHAIN_API("crypt32", "CertDuplicateCertificateContext", const CERT_CONTEXT *(WINAPI *)(const CERT_CONTEXT *));
    for (void *s : stores) {
        if (!s) continue;
        const CERT_CONTEXT *c = nullptr;
        while ((c = find(s, 1, 0, (2u << 16) | 7 /* CERT_FIND_SUBJECT_NAME */, &subject->pCertInfo->Issuer, c))) {
            DWORD m = issuer_match(subject, c);
            if (!m) continue;
            bool same = false;
            for (auto *x : key) if (cert_same(x, c)) { same = true; break; }
            if (!same) for (auto *x : name) if (cert_same(x, c)) { same = true; break; }
            if (same) continue;
            auto &dst = (m != I_NAME) ? key : name;
            if (!tt::try_vec_grow(dst, dst.size() + 1)) { cert_free(c); break; }
            dst.push_back(dup(c));
        }
    }
    size_t total = 0;
    if (tt::checked_add(key.size(), name.size(), &total) && tt::try_vec_grow(key, total)) {
        key.insert(key.end(), name.begin(), name.end());
    } else {
        for (auto *x : name) cert_free(x);
    }
    return key;
}
const char *const supported_critical[] = { "2.5.29.15", "2.5.29.19", "2.5.29.10", "2.5.29.17", "2.5.29.18", "2.5.29.30", "2.5.29.32",
    "2.5.29.37", "2.5.29.35", "2.5.29.14", "1.3.6.1.4.1.311.21.10", "1.3.6.1.4.1.311.21.7", "1.3.6.1.4.1.311.10.2",
    "1.3.6.1.4.1.311.21.1", "2.16.840.1.113730.1.1", "1.3.6.1.5.5.7.1.1", "2.5.29.31", "2.5.29.7", "2.5.29.8" };
bool critical_ok(const CERT_CONTEXT *c)
{
    for (DWORD i = 0; i < c->pCertInfo->cExtension; i++) {
        const EXT &e = c->pCertInfo->rgExtension[i];
        if (!e.fCritical) continue;
        bool ok = false;
        for (const char *s : supported_critical) if (!strcmp(s, e.pszObjId)) ok = true;
        if (!ok) return false;
    }
    return true;
}
/* EKUs: empty + all=true means any usage */
void cert_ekus(const CERT_CONTEXT *c, std::vector<std::string> &out, bool *all, bool with_prop = true)
{
    *all = true;
    if (USAGE *u = decode_ext<USAGE>(find_ext(c->pCertInfo, "2.5.29.37"), 36)) {
        *all = false;
        for (DWORD i = 0; i < u->cUsageIdentifier; i++) { if (!strcmp(u->rgpszUsageIdentifier[i], "2.5.29.37.0")) *all = true; out.push_back(u->rgpszUsageIdentifier[i]); }
        tt_heap_free(u);
    }
    std::vector<BYTE> p;   /* CERT_ENHKEY_USAGE_PROP_ID restricts too (roots) */
    if (with_prop && cert_get_prop(c, 9, p)) {
        DWORD err;
        if (USAGE *u = (USAGE *)decode_alloc(x509_type(36), p.data(), p.size(), &err)) {
            std::vector<std::string> pr(u->rgpszUsageIdentifier, u->rgpszUsageIdentifier + u->cUsageIdentifier);
            if (*all) { out = pr; *all = false; }
            else { std::vector<std::string> k; for (auto &x : out) if (std::find(pr.begin(), pr.end(), x) != pr.end()) k.push_back(x); out = k; }
            tt_heap_free(u);
        }
    }
}
bool usage_ok(const CERT_CONTEXT *c, const USAGE_MATCH *want, bool with_prop = true)
{
    if (!want || !want->Usage.cUsageIdentifier) return true;
    std::vector<std::string> have; bool all;
    cert_ekus(c, have, &all, with_prop);
    if (all) return true;
    auto has = [&](const char *o) { return std::find(have.begin(), have.end(), o) != have.end(); };
    if (want->dwType == 1 /* USAGE_MATCH_TYPE_OR */) { for (DWORD i = 0; i < want->Usage.cUsageIdentifier; i++) if (has(want->Usage.rgpszUsageIdentifier[i])) return true; return false; }
    for (DWORD i = 0; i < want->Usage.cUsageIdentifier; i++) if (!has(want->Usage.rgpszUsageIdentifier[i])) return false;
    return true;
}

/* ---- the Microsoft Root Program and the disallowed list (src/authroot_ctl.h, from authroot.stl and
 * disallowedcert.stl, both signature-checked by gen/gen_authroot.py) ----
 * Windows trusts a root that the program lists even when it is not yet in the Root store: automatic
 * root update installs it into the machine's AuthRoot store on first use. Roots in hand (the
 * signature or an additional store carries them) are installed directly; a chain whose top issuer is
 * missing gets its root from the compiled-in copies (src/authroot_certs.h: the roots that may anchor
 * code signatures and timestamps, what an up-to-date Windows has cached), else by thumbprint from
 * <RootDirUrl>/<SHA-1>.crt (HKLM\...\AuthRoot\AutoUpdate RootDirUrl, default Microsoft's
 * ctldl.windowsupdate.com), checked against the list's SHA-1 and SHA-256 thumbprints. Off with the
 * policy value DisableRootAutoUpdate, CERT_CHAIN_DISABLE_AUTH_ROOT_AUTO_UPDATE, or a restricted/exclusive
 * root store; CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL keeps it off the network.
 * The list stays the authority for a listed root on every use (a later list that disables or narrows it
 * applies to a root installed earlier, as Windows re-applies its current CTL): its usages, its disable
 * date (CERT_DISALLOWED_FILETIME_PROP_ID) and its NotBefore cut-off (CERT_NOT_BEFORE_FILETIME_PROP_ID,
 * for the usages in CERT_NOT_BEFORE_ENHKEY_USAGE_PROP_ID). Roots in the Root stores people manage carry
 * these as properties of their context instead. */
const authroot_entry *authroot_by_sha1(const BYTE *h)
{
    size_t lo = 0, hi = sizeof authroot_entries / sizeof authroot_entries[0];
    while (lo < hi) {
        size_t mid = (lo + hi) / 2;
        int r = memcmp(authroot_entries[mid].sha1, h, 20);
        if (!r) return &authroot_entries[mid];
        if (r < 0) lo = mid + 1; else hi = mid;
    }
    return nullptr;
}
/* the encoding is the listed one: SHA-1 and SHA-256 thumbprints both (a SHA-1 collision is not enough) */
bool authroot_match(const BYTE *der, size_t n, const authroot_entry *a)
{
    BYTE h[32]; unsigned l = 0;
    EVP_Digest(der, n, h, &l, EVP_sha1(), NULL);
    if (l != 20 || memcmp(h, a->sha1, 20)) return false;
    EVP_Digest(der, n, h, &l, EVP_sha256(), NULL);
    return l == 32 && !memcmp(h, a->sha256, 32);
}
const authroot_entry *authroot_of(const CERT_CONTEXT *c)
{
    BYTE h[20]; unsigned l = 0;
    EVP_Digest(c->pbCertEncoded, c->cbCertEncoded, h, &l, EVP_sha1(), NULL);   /* not CERT_SHA1_HASH_PROP_ID: a program can set that */
    const authroot_entry *a = l == 20 ? authroot_by_sha1(h) : nullptr;
    return a && authroot_match(c->pbCertEncoded, c->cbCertEncoded, a) ? a : nullptr;
}
bool usage_wants(const CHAIN_PARA *para, const char *oid)
{
    if (!para || para->cbSize < offsetof(CHAIN_PARA, RequestedIssuancePolicy)) return false;
    for (DWORD i = 0; i < para->RequestedUsage.Usage.cUsageIdentifier; i++) if (!strcmp(para->RequestedUsage.Usage.rgpszUsageIdentifier[i], oid)) return true;
    return false;
}
/* a root's restrictions: from the list, or from the properties of the root's context */
struct root_rules {
    uint64_t disabled_ft = 0, notbefore_ft = 0;
    bool has_eku = false, has_nbeku = false;   /* without: no usage restriction / the cut-off applies to all usages */
    std::vector<BYTE> eku, nbeku;
};
root_rules rules_of(const authroot_entry *a)
{
    root_rules r;
    r.disabled_ft = a->disabled_ft; r.notbefore_ft = a->notbefore_ft;
    if ((r.has_eku = a->eku_len >= 0)) r.eku.assign(authroot_blob + a->eku_off, authroot_blob + a->eku_off + a->eku_len);
    if ((r.has_nbeku = a->nbeku_len >= 0)) r.nbeku.assign(authroot_blob + a->nbeku_off, authroot_blob + a->nbeku_off + a->nbeku_len);
    return r;
}
root_rules rules_of(const CERT_CONTEXT *c)   /* CERT_ENHKEY_USAGE_PROP_ID itself is cert_ekus' (every element) */
{
    root_rules r;
    std::vector<BYTE> v;
    if (cert_get_prop(c, 104 /* CERT_DISALLOWED_FILETIME_PROP_ID */, v) && v.size() == 8) memcpy(&r.disabled_ft, v.data(), 8);
    if (cert_get_prop(c, 126 /* CERT_NOT_BEFORE_FILETIME_PROP_ID */, v) && v.size() == 8) memcpy(&r.notbefore_ft, v.data(), 8);
    if (cert_get_prop(c, 127 /* CERT_NOT_BEFORE_ENHKEY_USAGE_PROP_ID */, v)) { r.has_nbeku = true; r.nbeku = v; }
    return r;
}
/* whether an encoded CERT_ENHKEY_USAGE grants the requested usage (match type AND/OR as asked) */
bool eku_grants(const std::vector<BYTE> &eku, const USAGE_MATCH *want)
{
    if (!want || !want->Usage.cUsageIdentifier) return true;
    DWORD err;
    USAGE *u = (USAGE *)decode_alloc(x509_type(36), eku.data(), eku.size(), &err);
    if (!u) return false;
    auto has = [&](const char *o) { for (DWORD i = 0; i < u->cUsageIdentifier; i++) if (!strcmp(u->rgpszUsageIdentifier[i], o)) return true; return false; };
    bool ok = want->dwType != 1;
    for (DWORD i = 0; i < want->Usage.cUsageIdentifier; i++) {
        bool h = has(want->Usage.rgpszUsageIdentifier[i]);
        if (want->dwType == 1 /* OR */ && h) { ok = true; break; }
        if (want->dwType != 1 && !h) { ok = false; break; }
    }
    tt_heap_free(u);
    return ok;
}
/* whether an encoded CERT_ENHKEY_USAGE names one of the requested usages */
bool eku_meets(const std::vector<BYTE> &eku, const CHAIN_PARA *para)
{
    if (!para || para->cbSize < offsetof(CHAIN_PARA, RequestedIssuancePolicy)) return false;
    DWORD err;
    USAGE *u = (USAGE *)decode_alloc(x509_type(36), eku.data(), eku.size(), &err);
    if (!u) return true;   /* undecodable: as if it named them (fail closed) */
    bool any = false;
    for (DWORD i = 0; i < u->cUsageIdentifier && !any; i++) any = usage_wants(para, u->rgpszUsageIdentifier[i]);
    tt_heap_free(u);
    return any;
}
/* a disabled root anchors only what a timestamp proves older than the date: the chain is judged at the
 * timestamp's time (CERT_CHAIN_TIMESTAMP_TIME: WinVerifyTrust passes a verified timestamp so) before the
 * date, and every certificate under the root was issued before it. `below`: the certificates under it */
bool disabled_ok(uint64_t disabled_ft, const std::vector<const CERT_CONTEXT *> &path, size_t below, uint64_t when, DWORD flags)
{
    if (!disabled_ft) return true;
    if (!(flags & 0x200 /* CERT_CHAIN_TIMESTAMP_TIME */) || when >= disabled_ft) return false;
    for (size_t i = 0; i < below && i < path.size(); i++) if (ft64(path[i]->pCertInfo->NotBefore) >= disabled_ft) return false;
    return true;
}
/* the NotBefore cut-off: certificates under the root issued at or after it are not trusted (for the
 * cut-off's usages when it names some; a chain that asks only for other usages is not affected) */
bool notbefore_ok(const root_rules &r, const std::vector<const CERT_CONTEXT *> &path, size_t below, const CHAIN_PARA *para)
{
    /* a chain that asks for no usage asks for all of them: the cut-off applies (as on Windows) */
    bool any_usage = !para || para->cbSize < offsetof(CHAIN_PARA, RequestedIssuancePolicy) || !para->RequestedUsage.Usage.cUsageIdentifier;
    if (!r.notbefore_ft || (r.has_nbeku && !any_usage && !eku_meets(r.nbeku, para))) return true;
    for (size_t i = 0; i < below && i < path.size(); i++) if (ft64(path[i]->pCertInfo->NotBefore) >= r.notbefore_ft) return false;
    return true;
}
bool is_ms_root(const CERT_CONTEXT *c);
pthread_mutex_t auto_lock = PTHREAD_MUTEX_INITIALIZER;
void *auto_roots;                          /* the roots installed or fetched by this process */
void *aia_certs;                           /* intermediate CAs fetched via AIA caIssuers (never trusted roots) */
struct FailedCache {
    static constexpr size_t HALF_CAP = 256;
    std::unordered_set<std::string> hot, warm;
    bool has(const std::string &k)
    {
        if (hot.find(k) != hot.end()) return true;
        auto wit = warm.find(k);
        if (wit == warm.end()) return false;
        auto node = warm.extract(wit);
        if (hot.size() >= HALF_CAP) { warm.clear(); hot.swap(warm); }
        hot.insert(std::move(node));
        return true;
    }
    void add(const std::string &k)
    {
        if (hot.find(k) != hot.end()) return;
        if (auto wit = warm.find(k); wit != warm.end()) {
            auto node = warm.extract(wit);
            if (hot.size() >= HALF_CAP) { warm.clear(); hot.swap(warm); }
            hot.insert(std::move(node));
            return;
        }
        if (hot.size() >= HALF_CAP) { warm.clear(); hot.swap(warm); }
        if (tt::try_hash_insert_probe(hot, k.size() + 32u)) hot.insert(k);
    }
};
FailedCache *auto_failed;                  /* thumbprints/AIA URLs whose retrieval failed (bounded 2-gen negative cache) */
void auto_failed_add_locked(const std::string &k)
{
    if (k.empty()) return;
    if (!auto_failed) {
        auto *fc = new (std::nothrow) FailedCache();
        if (!fc) return;
        constexpr size_t bucket_probe = FailedCache::HALF_CAP * 3u * sizeof(void *);
        if (!tt::try_alloc_probe(bucket_probe)) { delete fc; return; }
        fc->hot.reserve(FailedCache::HALF_CAP);
        if (!tt::try_alloc_probe(bucket_probe)) { delete fc; return; }
        fc->warm.reserve(FailedCache::HALF_CAP);
        auto_failed = fc;
    }
    auto_failed->add(k);
}
struct auto_resolv_stamp {
    bool valid = false, exists = false;
    dev_t dev = 0; ino_t ino = 0; off_t size = 0;
    int64_t mtime_sec = 0, ctime_sec = 0; long mtime_nsec = 0, ctime_nsec = 0;
    bool eq(const auto_resolv_stamp &o) const {
        return exists == o.exists && dev == o.dev && ino == o.ino && size == o.size &&
               mtime_sec == o.mtime_sec && mtime_nsec == o.mtime_nsec &&
               ctime_sec == o.ctime_sec && ctime_nsec == o.ctime_nsec;
    }
};
auto_resolv_stamp stat_auto_resolv()
{
    struct stat st;
    auto_resolv_stamp r; r.valid = true;
    if (stat("/etc/resolv.conf", &st) == 0) {
        r.exists = true; r.dev = st.st_dev; r.ino = st.st_ino; r.size = st.st_size;
        r.mtime_sec = (int64_t)st.st_mtim.tv_sec; r.mtime_nsec = st.st_mtim.tv_nsec;
        r.ctime_sec = (int64_t)st.st_ctim.tv_sec; r.ctime_nsec = st.st_ctim.tv_nsec;
    }
    return r;
}
uint64_t auto_offline_until;               /* RootDirUrl unreachable: no network attempt before this (CLOCK_BOOTTIME ms) */
auto_resolv_stamp auto_offline_resolv;
void *auto_store()
{
    tt::SysvScopedLock l(auto_lock);
    if (!auto_roots) auto_roots = store_new_memory();
    return auto_roots;
}
void *aia_store()
{
    tt::SysvScopedLock l(auto_lock);
    if (!aia_certs) aia_certs = store_new_memory();
    return aia_certs;
}
uint64_t mono_ms() { struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts); return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000; }
uint64_t boottime_ms() { return tt_host_boottime_100ns() / 10000ull; }
bool auto_update_disabled()
{
    DWORD v = 0, n = sizeof v;
    return !tt_reg_internal_get_value((HANDLE)(ULONG_PTR)0x80000002, u"Software\\Policies\\Microsoft\\SystemCertificates\\AuthRoot",
                                      u"DisableRootAutoUpdate", 0x10 /* RRF_RT_REG_DWORD */, nullptr, &v, &n) && v;
}
/* put a listed root into the process's set and, unless Microsoft has disabled it by now (the caller's
 * pTime plays no part), the machine's AuthRoot store with the list's usages */
void auto_install(const BYTE *der, size_t n, const authroot_entry *a)
{
    store_add_der(auto_store(), der, n);
    trust_changed();
    if (a->disabled_ft && now_ft() >= a->disabled_ft) return;
    typedef void *(WINAPI *open_t)(const char *, DWORD, ULONG_PTR, DWORD, const void *);
    typedef BOOL (WINAPI *add_t)(void *, DWORD, const BYTE *, DWORD, DWORD, const CERT_CONTEXT **);
    typedef BOOL (WINAPI *setp_t)(const CERT_CONTEXT *, DWORD, DWORD, const void *);
    void *s = CHAIN_API("crypt32", "CertOpenStore", open_t)((const char *)10 /* SYSTEM_W */, 0, 0, 2u << 16 /* LOCAL_MACHINE */, u"AuthRoot");
    if (!s) return;
    const CERT_CONTEXT *c = nullptr;
    if (CHAIN_API("crypt32", "CertAddEncodedCertificateToStore", add_t)(s, 1, der, (DWORD)n, 2 /* USE_EXISTING */, &c) && c) {
        if (a->eku_len >= 0) { BLOB b = { (DWORD)a->eku_len, (BYTE *)authroot_blob + a->eku_off }; CHAIN_API("crypt32", "CertSetCertificateContextProperty", setp_t)(c, 9, 0, &b); }
        cert_free(c);
    }
    store_close(s);
    TT_TRACE("crypt32: automatic root update installed a Microsoft Root Program root\n");
}
/* RootDirUrl, without a trailing separator */
std::string root_dir_url()
{
    WCHAR dir[1024]; DWORD n = sizeof dir;
    std::string base = "http://ctldl.windowsupdate.com/msdownload/update/v3/static/trustedr/en";
    if (!tt_reg_internal_get_value((HANDLE)(ULONG_PTR)0x80000002, u"Software\\Microsoft\\SystemCertificates\\AuthRoot\\AutoUpdate",
                                   u"RootDirUrl", 0x2 /* RRF_RT_REG_SZ */, nullptr, dir, &n) && dir[0]) base = w2u(dir);
    while (!base.empty() && (base.back() == '/' || base.back() == '\\')) base.pop_back();
    return base;
}
std::string url_host(const std::string &u)   /* "scheme://host[:port]" in lower case */
{
    size_t p = u.find("://");
    if (p == std::string::npos) return "";
    size_t e = u.find_first_of("/?#", p + 3);
    std::string h = u.substr(0, e);
    for (char &c : h) c = (char)tolower((unsigned char)c);
    return h;
}
enum fetch_result { FETCH_OK, FETCH_FAILED, FETCH_UNREACHABLE };
/* a file from RootDirUrl within the deadline (absolute, mono_ms): http(s) through the host's libcurl, a
 * redirect followed at most twice and only on the same scheme and host; otherwise a path (file:// URL
 * or Windows path) */
fetch_result fetch_root_file(const std::string &url0, uint64_t deadline, tt::TryBuf &out)
{
    out = {};
    char buf[2048];
    if (__builtin_expect(tt_debug >= 2, 0)) TT_TRACE("fetch_root_file: %s\n", url0.c_str());
    if (!strncasecmp(url0.c_str(), "http://", 7) || !strncasecmp(url0.c_str(), "https://", 8)) {
        std::string url = url0, origin = url_host(url0);
        for (int hop = 0; hop < 3; hop++) {
            uint64_t now = mono_ms();
            if (now >= deadline) return FETCH_UNREACHABLE;
            tt_http_req r;
            r.url = url; r.cookies = false; r.follow = false;
            r.connect_ms = r.recv_ms = r.total_ms = (long)(deadline - now);
            if (!tt_http_start(&r)) return FETCH_FAILED;
            if (!tt_http_wait_headers(&r)) {
                tt_http_err e = tt_http_get_err(&r);
                tt_http_stop(&r);
                return e == TT_HTTP_RESOLVE || e == TT_HTTP_CONNECT || e == TT_HTTP_TIMEOUT ? FETCH_UNREACHABLE : FETCH_FAILED;
            }
            long st = tt_http_status(&r);
            if (st == 301 || st == 302 || st == 303 || st == 307 || st == 308) {
                std::string loc, v;
                DWORD idx = 0;
                while (!tt_http_query(&r, 33 /* Location */, "", &idx, v)) loc = v;
                tt_http_stop(&r);
                if (!loc.empty() && loc[0] == '/') loc = origin + loc;
                if (url_host(loc) != origin || hop == 2) return FETCH_FAILED;
                url = loc;
                continue;
            }
            bool ok = st == 200;
            long got = 0;
            while (ok && (got = tt_http_read(&r, buf, sizeof buf, false)) > 0) {
                if (!out.append(buf, (size_t)got)) ok = false;
            }
            bool timed_out = got < 0 && tt_http_get_err(&r) == TT_HTTP_TIMEOUT;
            tt_http_stop(&r);
            if (ok && got == 0) return FETCH_OK;
            return timed_out ? FETCH_UNREACHABLE : FETCH_FAILED;
        }
        return FETCH_FAILED;
    }
    std::string dec, raw;
    bool is_file = false;
    if (!tt_file_url_to_win_path_u8(url0, &dec, &raw, &is_file)) return FETCH_FAILED;
    const std::string &p = is_file ? dec : raw;
    if (p.empty()) return FETCH_FAILED;
    char *u = tt_win_to_unix(p.c_str());
    if (!u) return FETCH_FAILED;
    int fd;
    do { fd = open(u, O_RDONLY | O_NONBLOCK | O_CLOEXEC); } while (fd < 0 && errno == EINTR);
    free(u);
    if (fd < 0) return FETCH_FAILED;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0) {
        close(fd);
        return FETCH_FAILED;
    }
    { int fl = fcntl(fd, F_GETFL); if (fl >= 0 && (fl & O_NONBLOCK)) (void)fcntl(fd, F_SETFL, fl & ~O_NONBLOCK); }
    ssize_t got = 0;
    bool ok = true;
    while (ok) {
        got = read(fd, buf, sizeof buf);
        if (got < 0 && errno == EINTR) continue;
        if (got <= 0) break;
        if (!out.append(buf, (size_t)got)) ok = false;
    }
    close(fd);
    return ok && got == 0 ? FETCH_OK : FETCH_FAILED;
}
/* the compiled-in copy of a listed root (base64 in src/authroot_certs.h) */
bool authroot_cert(const authroot_entry *a, std::vector<BYTE> &der)
{
    if (a->cert_len <= 0) return false;
    der.resize((size_t)a->cert_len / 4 * 3);
    int n = EVP_DecodeBlock(der.data(), (const unsigned char *)authroot_cert_b64 + a->cert_off, a->cert_len);
    if (n < 0) return false;
    for (int i = a->cert_len - 1; i >= 0 && authroot_cert_b64[a->cert_off + i] == '='; i--) n--;
    der.resize((size_t)n);
    return authroot_match(der.data(), der.size(), a);
}
/* automatic root update for a chain whose top certificate's issuer is nowhere: the listed roots with
 * that subject (and key identifier), compiled in or fetched by thumbprint. The network part has one
 * deadline for the whole chain (the URL retrieval timeout, as Windows bounds it), tries at most three
 * roots, never asks twice for a thumbprint that failed in this process, and after an unreachable server
 * stays off the network for five minutes. True when a root was added. */
/* O(1) lookup indices over the compiled-in authroot_entries (545 roots) by name_md5 and kid */
struct Md5Key {
    BYTE b[16];
    bool operator==(const Md5Key &o) const { return memcmp(b, o.b, 16) == 0; }
};
struct Md5Hash {
    size_t operator()(const Md5Key &k) const noexcept {
        uint64_t a, b; memcpy(&a, k.b, 8); memcpy(&b, k.b + 8, 8);
        uint64_t x = a ^ (b * 0x9e3779b97f4a7c15ull);
        return (size_t)(x ^ (x >> 30));
    }
};
struct AuthrootIndex {
    std::unordered_map<Md5Key, std::vector<size_t>, Md5Hash> by_md5;
    std::unordered_map<uint64_t, std::vector<size_t>> by_kid;
};
pthread_once_t authroot_idx_once = PTHREAD_ONCE_INIT;
AuthrootIndex *authroot_idx = nullptr;
uint64_t kid_fnv1a(const BYTE *p, size_t n)
{
    uint64_t h = 0xcbf29ce484222325ull;
    for (size_t i = 0; i < n; i++) { h ^= p[i]; h *= 0x100000001b3ull; }
    return h;
}
void authroot_idx_init()
{
    auto *idx = new (std::nothrow) AuthrootIndex();
    if (!idx) return;
    constexpr size_t N = sizeof authroot_entries / sizeof authroot_entries[0];
    idx->by_md5.reserve(N);
    idx->by_kid.reserve(N);
    for (size_t i = 0; i < N; i++) {
        const authroot_entry &a = authroot_entries[i];
        Md5Key mk; memcpy(mk.b, a.name_md5, 16);
        idx->by_md5[mk].push_back(i);
        if (a.kid_len > 0) idx->by_kid[kid_fnv1a(authroot_blob + a.kid_off, (size_t)a.kid_len)].push_back(i);
    }
    authroot_idx = idx;
}
bool auto_retrieve_issuer(const CERT_CONTEXT *top, const std::vector<const CERT_CONTEXT *> &path, size_t below, uint64_t when, DWORD flags, bool network, uint64_t deadline)
{
    BYTE md[16]; unsigned ml = 0;
    EVP_Digest(top->pCertInfo->Issuer.pbData, top->pCertInfo->Issuer.cbData, md, &ml, EVP_md5(), NULL);
    std::vector<BYTE> kid;
    if (AKI2 *a = decode_ext<AKI2>(find_ext(top->pCertInfo, "2.5.29.35"), 31)) { kid.assign(a->KeyId.pbData, a->KeyId.pbData + a->KeyId.cbData); tt_heap_free(a); }
    pthread_once(&authroot_idx_once, authroot_idx_init);
    std::vector<size_t> cand_indices;
    if (authroot_idx) {
        Md5Key mk; memcpy(mk.b, md, 16);
        auto mit = authroot_idx->by_md5.find(mk);
        if (mit != authroot_idx->by_md5.end())
            cand_indices.insert(cand_indices.end(), mit->second.begin(), mit->second.end());
        if (!kid.empty()) {
            auto kit = authroot_idx->by_kid.find(kid_fnv1a(kid.data(), kid.size()));
            if (kit != authroot_idx->by_kid.end())
                cand_indices.insert(cand_indices.end(), kit->second.begin(), kit->second.end());
        }
        if (cand_indices.size() > 1) {
            std::sort(cand_indices.begin(), cand_indices.end());
            cand_indices.erase(std::unique(cand_indices.begin(), cand_indices.end()), cand_indices.end());
        }
    } else {
        constexpr size_t N = sizeof authroot_entries / sizeof authroot_entries[0];
        cand_indices.resize(N);
        for (size_t i = 0; i < N; i++) cand_indices[i] = i;
    }
    bool checked_policy = false, added = false;
    int tries = 0;
    std::string base;
    for (size_t idx_i : cand_indices) {
        const authroot_entry &a = authroot_entries[idx_i];
        bool md_match = !memcmp(a.name_md5, md, 16);
        bool kid_match = !kid.empty() && a.kid_len && (size_t)a.kid_len == kid.size() &&
                         !memcmp(authroot_blob + a.kid_off, kid.data(), kid.size());
        if (md_match) {
            if (!kid.empty() && a.kid_len && !kid_match) continue;
        } else {
            if (!kid_match) continue;
        }
        if (!disabled_ok(a.disabled_ft, path, below, when, flags)) continue;   /* it would not anchor this chain */
        if (!checked_policy) { if (auto_update_disabled()) return false; checked_policy = true; }
        std::vector<BYTE> der;
        if (authroot_cert(&a, der)) {
            const CERT_CONTEXT *cand = cert_create(der.data(), der.size());
            bool skip = !cand || (!md_match && !name_eq(top->pCertInfo->Issuer, cand->pCertInfo->Subject)) || store_has_cert(auto_store(), cand);
            if (cand) cert_free(cand);
            if (skip) continue;
            auto_install(der.data(), der.size(), &a);
            added = true;
            continue;
        }
        if (!md_match || !network) continue;
        char hex[41]; for (int i = 0; i < 20; i++) snprintf(hex + 2 * i, 3, "%02X", a.sha1[i]);
        std::string hex_key;
        if (tt::try_str_reserve(hex_key, 40)) hex_key.assign(hex, 40);
        {
            uint64_t off_until = 0;
            {
                tt::SysvScopedLock l(auto_lock);
                off_until = auto_offline_until;
                if (off_until && boottime_ms() >= off_until) { auto_offline_until = 0; off_until = 0; }
                if (!off_until && auto_failed && !hex_key.empty() && auto_failed->has(hex_key)) continue;
            }
            if (off_until) {
                auto_resolv_stamp cur = stat_auto_resolv();
                tt::SysvScopedLock l(auto_lock);
                if (auto_offline_until) {
                    if (boottime_ms() >= auto_offline_until || (auto_offline_resolv.valid && !auto_offline_resolv.eq(cur))) {
                        auto_offline_until = 0;
                    } else {
                        return added;
                    }
                }
                if (auto_failed && !hex_key.empty() && auto_failed->has(hex_key)) continue;
            }
        }
        if (++tries > 3 || mono_ms() >= deadline) break;
        if (base.empty()) base = root_dir_url();
        std::string url = base + "/" + hex + ".crt";
        auto_resolv_stamp pre_resolv = stat_auto_resolv();
        tt::TryBuf fetched;
        fetch_result fr = fetch_root_file(url, deadline, fetched);
        if (fr == FETCH_OK && fetched.size() && authroot_match((const BYTE *)fetched.data(), fetched.size(), &a)) { auto_install((const BYTE *)fetched.data(), fetched.size(), &a); added = true; continue; }
        TT_TRACE("crypt32: automatic root update: %s not retrieved or not the listed certificate\n", url.c_str());
        tt::SysvScopedLock l(auto_lock);
        if (fr == FETCH_UNREACHABLE) { auto_offline_until = boottime_ms() + 5 * 60 * 1000; auto_offline_resolv = pre_resolv; break; }
        auto_failed_add_locked(hex_key);
    }
    return added;
}
/* AIA caIssuers (1.3.6.1.5.5.7.48.2): fetch missing intermediate CA certificates into aia_store()
 * independently of AuthRoot auto-update (suppressed only by CACHE_ONLY_URL_RETRIEVAL / DISABLE_AIA) */
bool auto_retrieve_aia(const CERT_CONTEXT *top, uint64_t deadline)
{
    bool added = false;
    if (AIA *aia = decode_ext<AIA>(find_ext(top->pCertInfo, "1.3.6.1.5.5.7.1.1"), 32)) {
        typedef const CERT_CONTEXT *(WINAPI *ccc_t)(DWORD, const BYTE *, DWORD);
        typedef BOOL (WINAPI *add_t)(void *, DWORD, const BYTE *, DWORD, DWORD, const CERT_CONTEXT **);
        auto pCCC = CHAIN_API("crypt32", "CertCreateCertificateContext", ccc_t);
        auto pAdd = CHAIN_API("crypt32", "CertAddEncodedCertificateToStore", add_t);
        int tries = 0;
        for (DWORD i = 0; i < aia->cAccDescr && tries < 3 && mono_ms() < deadline; i++) {
            const ACCESS_DESC &ad = aia->rgAccDescr[i];
            if (!ad.pszAccessMethod || strcmp(ad.pszAccessMethod, "1.3.6.1.5.5.7.48.2")) continue;
            if (ad.AccessLocation.dwAltNameChoice != 7 /* CERT_ALT_NAME_URL */ || !ad.AccessLocation.pwsz) continue;
            std::string url = w2u(ad.AccessLocation.pwsz);
            if (strncasecmp(url.c_str(), "http://", 7) && strncasecmp(url.c_str(), "https://", 8)) continue;
            {
                tt::SysvScopedLock l(auto_lock);
                if (auto_failed && auto_failed->has(url)) continue;
            }
            ++tries;
            tt::TryBuf der;
            fetch_result fr = fetch_root_file(url, deadline, der);
            if (fr == FETCH_OK && der.size() && pCCC && pAdd) {
                /* Strip PEM armor if present */
                if (der.size() > 15 && der.size() <= (size_t)INT_MAX && !memcmp(der.data(), "-----BEGIN ", 11)) {
                    if (BIO *b = BIO_new_mem_buf(der.data(), (int)der.size())) {
                        char *nm = nullptr, *hd = nullptr; unsigned char *d = nullptr; long l = 0;
                        if (PEM_read_bio(b, &nm, &hd, &d, &l) == 1 && d && l > 0) {
                            tt::TryBuf dec_der;
                            if (dec_der.append(d, (size_t)l)) der = std::move(dec_der);
                        }
                        OPENSSL_free(nm); OPENSSL_free(hd); OPENSSL_free(d); BIO_free(b);
                    }
                }
                if (der.size() <= UINT32_MAX) {
                    const BYTE *dp = (const BYTE *)der.data();
                    void *dst = aia_store();
                    if (const CERT_CONTEXT *cand = pCCC(1 /* X509_ASN_ENCODING */, dp, (DWORD)der.size())) {
                        if (dst && issuer_match(top, cand) && !store_has_cert(dst, cand) &&
                            pAdd(dst, 1, dp, (DWORD)der.size(), 3 /* CERT_STORE_ADD_REPLACE_EXISTING */, nullptr))
                            added = true;
                        cert_free(cand);
                        if (added) break;
                    } else if (auto pOpen = CHAIN_API("crypt32", "CertOpenStore", void *(WINAPI *)(const char *, DWORD, ULONG_PTR, DWORD, const void *))) {
                        /* RFC 5280 §4.2.2.1: AIA caIssuers may serve a certs-only PKCS#7 (.p7c/.p7b) bag */
                        BLOB pb = { (DWORD)der.size(), (BYTE *)dp };
                        if (void *p7st = pOpen((const char *)5 /* CERT_STORE_PROV_PKCS7 */, 0x10001, 0, 0, &pb)) {
                            for (const CERT_CONTEXT *cand : store_certs(p7st)) {
                                if (!added && dst && issuer_match(top, cand) && !store_has_cert(dst, cand) &&
                                    pAdd(dst, 1, cand->pbCertEncoded, cand->cbCertEncoded, 3, nullptr))
                                    added = true;
                                cert_free(cand);
                            }
                            store_close(p7st);
                            if (added) break;
                        }
                    }
                }
            }
            tt::SysvScopedLock l(auto_lock);
            auto_failed_add_locked(url);
        }
        tt_heap_free(aia);
    }
    return added;
}
/* Microsoft's disallowed list. The CTL names CERT_SIGNATURE_HASH_PROP_ID as its identifier, but its
 * 16-byte entries are the MD5 of the certificate's public key (the subjectPublicKey BIT STRING contents):
 * both "Microsoft Enforced Licensing Intermediate PCA" certificates of 2012 match so, and no form of
 * signature hash does. The six 48-byte entries are matched as SHA-384 of the same key bits and as the
 * signature hash of SHA-384-signed certificates (no listed certificate of that size was at hand; neither
 * form can match anything else). A context's CERT_SIGNATURE_HASH_PROP_ID is compared as the CTL says. */
bool ms_disallowed(const CERT_CONTEXT *c)
{
    const BITBLOB &key = c->pCertInfo->SubjectPublicKeyInfo.PublicKey;
    BYTE k5[16], k384[48]; unsigned l = 0;
    EVP_Digest(key.pbData, key.cbData, k5, &l, EVP_md5(), NULL);
    bool have384 = false;
    std::vector<BYTE> sh;
    cert_get_prop(c, 15, sh);
    for (const disallowed_entry &d : disallowed_entries) {
        if (d.len == sh.size() && !memcmp(d.hash, sh.data(), d.len)) return true;
        if (d.len == 16 && !memcmp(d.hash, k5, 16)) return true;
        if (d.len == 48) {
            if (!have384) { EVP_Digest(key.pbData, key.cbData, k384, &l, EVP_sha384(), NULL); have384 = true; }
            if (!memcmp(d.hash, k384, 48)) return true;
        }
    }
    return false;
}
/* MD2/MD4/MD5 certificate signatures (RSA; the OIW forms too) */
int weak_hash(const CERT_CONTEXT *c)   /* 0, 2 (MD2/MD4), 5 (MD5) */
{
    const char *o = c->pCertInfo->SignatureAlgorithm.pszObjId;
    if (!o) return 0;
    if (!strcmp(o, "1.2.840.113549.1.1.4") || !strcmp(o, "1.3.14.3.2.3") || !strcmp(o, "1.3.14.3.2.25")) return 5;
    if (!strcmp(o, "1.2.840.113549.1.1.2") || !strcmp(o, "1.2.840.113549.1.1.3") || !strcmp(o, "1.3.14.3.2.2") || !strcmp(o, "1.3.14.3.2.4")) return 2;
    return 0;
}

/* the weak-signature setting for MD5 below every root (Windows: certutil -setreg chain\Default\WeakMd5AllFlags):
 * CERT_CHAIN_ENABLE_WEAK_SETTINGS_FLAG with CERT_CHAIN_DISABLE_ALL_EKU_WEAK_FLAG, or the server
 * authentication / code signing flag when the chain asks for that usage */
int md5_weak_everywhere(const CHAIN_PARA *para)
{
    DWORD v = 0, n = sizeof v;
    if (tt_reg_internal_get_value((HANDLE)(ULONG_PTR)0x80000002,
            u"Software\\Microsoft\\Cryptography\\OID\\EncodingType 0\\CertDllCreateCertificateChainEngine\\Config\\Default",
            u"WeakMd5AllFlags", 0x10 /* RRF_RT_REG_DWORD */, nullptr, &v, &n) || !(v & 0x80000000)) return 0;
    return (v & 0x10000) || ((v & 0x100000) && usage_wants(para, "1.3.6.1.5.5.7.3.1")) || ((v & 0x400000) && usage_wants(para, "1.3.6.1.5.5.7.3.3"));
}

/* ---- revocation ---- */
struct rev_result { DWORD error = 0, reason = 0; bool checked = false; };
bool has_rev_pointers(const CERT_CONTEXT *c)
{
    if (find_ext(c->pCertInfo, "2.5.29.31") || find_ext(c->pCertInfo, "2.5.29.46")) return true;
    if (AIA *a = decode_ext<AIA>(find_ext(c->pCertInfo, "1.3.6.1.5.5.7.1.1"), 32)) {
        bool ocsp = false;
        for (DWORD i = 0; i < a->cAccDescr; i++) if (!strcmp(a->rgAccDescr[i].pszAccessMethod, "1.3.6.1.5.5.7.48.1")) ocsp = true;
        tt_heap_free(a);
        return ocsp;
    }
    return false;
}
/* the status of one certificate from the CRLs of its issuer in these stores, else via cryptnet
 * (OCSP responder or CRL distribution point, with disk cache; cache_only keeps it off the wire) */
rev_result check_revocation(const CERT_CONTEXT *c, const CERT_CONTEXT *issuer, const std::vector<void *> &stores, uint64_t when,
                            DWORD fetch_ms = 0, bool cache_only = false)
{
    rev_result r;
    if (!issuer) { r.error = has_rev_pointers(c) ? E_REVOCATION_OFFLINE : E_NO_REVOCATION_CHECK; return r; }
    bool found_crl = false;
    for (void *s : stores) {
        if (!s) continue;
        /* signature checks: a crafted message may carry thousands of CRLs of one issuer name. Per store, so junk
         * CRLs in the additional store never hide the CA's real CRL in a system store (REVOKED -> OFFLINE) */
        int sig_budget = 16;
        for (const CRL_CONTEXT *crl : store_crls(s)) {
            const CRL_INFO *ci = crl->pCrlInfo;
            DWORD err;
            if (!r.checked && sig_budget > 0 && name_eq(ci->Issuer, issuer->pCertInfo->Subject) && sig_budget-- &&
                verify_signed_blob(crl->pbCrlEncoded, crl->cbCrlEncoded, &issuer->pCertInfo->SubjectPublicKeyInfo, &err)) {
                bool fresh = !ft64(ci->NextUpdate) || when <= ft64(ci->NextUpdate);
                if (fresh) {
                    found_crl = true;
                    for (DWORD i = 0; i < ci->cCRLEntry; i++) if (int_eq(ci->rgCRLEntry[i].SerialNumber, c->pCertInfo->SerialNumber) && ft64(ci->rgCRLEntry[i].RevocationDate) <= when) {
                        r.error = E_REVOKED; r.checked = true;
                        for (DWORD k = 0; k < ci->rgCRLEntry[i].cExtension; k++) if (!strcmp(ci->rgCRLEntry[i].rgExtension[k].pszObjId, "2.5.29.21")) {
                            int *v = (int *)decode_alloc(x509_type(29), ci->rgCRLEntry[i].rgExtension[k].Value.pbData, ci->rgCRLEntry[i].rgExtension[k].Value.cbData, &err);
                            if (v) { r.reason = (DWORD)*v; tt_heap_free(v); }
                        }
                    }
                }
            }
            crl_free(crl);
        }
    }
    if (r.checked) return r;
    if (found_crl) { r.checked = true; return r; }
    if ((fetch_ms || cache_only) && has_rev_pointers(c)) {
        struct REV_PARA_ { DWORD cbSize; const CERT_CONTEXT *pIssuerCert; DWORD cCertStore; void **rgCertStore; void *hCrlStore; FT *pftTimeToUse; DWORD dwUrlRetrievalTimeout; BOOL fCheckFreshnessTime; DWORD dwFreshnessTime; FT *pftCurrentTime; };
        struct REV_STATUS_ { DWORD cbSize, dwIndex, dwError, dwReason; BOOL fHasFreshnessTime; DWORD dwFreshnessTime; };
        typedef BOOL (WINAPI *verify_rev_t)(DWORD, DWORD, DWORD, void **, DWORD, REV_PARA_ *, REV_STATUS_ *);
        if (auto pRev = CHAIN_API("cryptnet", "CertDllVerifyRevocation", verify_rev_t)) {
            FT ft_when = ft_of(when);
            REV_PARA_ rp{}; rp.cbSize = sizeof rp; rp.pIssuerCert = issuer; rp.pftTimeToUse = &ft_when; rp.dwUrlRetrievalTimeout = fetch_ms;
            REV_STATUS_ rs{}; rs.cbSize = sizeof rs;
            void *pv = (void *)c;
            if (pRev(1 /* X509_ASN_ENCODING */, 1 /* CERT_CONTEXT_REVOCATION_TYPE */, 1, &pv,
                     cache_only ? 2u /* CERT_VERIFY_CACHE_ONLY_BASED_REVOCATION */ : 0u, &rp, &rs)) {
                r.error = 0; r.checked = true;
                return r;
            }
            r.error = rs.dwError ? rs.dwError : E_REVOCATION_OFFLINE;
            r.reason = rs.dwReason;
            if (r.error == E_REVOKED) r.checked = true;
            return r;
        }
    }
    r.error = has_rev_pointers(c) ? E_REVOCATION_OFFLINE : E_NO_REVOCATION_CHECK;
    return r;
}

/* ---- the chain context ---- */
constexpr DWORD CHAIN_MAGIC = 0x43484E43;
struct chain_holder {
    CHAIN ctx; SIMPLE simple; SIMPLE *simple_p;
    ELEMENT *elems; ELEMENT **elem_p; REV_INFO *revs;
    char rev_oid[24];
    size_t n_elems;
    LONG refs;
    DWORD magic;
};
pthread_rwlock_t g_chains_lock = PTHREAD_RWLOCK_INITIALIZER;
std::unordered_set<chain_holder *> g_chains;
chain_holder *holder_of_safe(const CHAIN *c) {
    if (!c) return nullptr;
    chain_holder *h = (chain_holder *)c;
    tt::SysvScopedRdLock l(g_chains_lock);
    if (!g_chains.count(h) || h->magic != CHAIN_MAGIC) return nullptr;
    __atomic_add_fetch(&h->refs, 1, __ATOMIC_ACQ_REL);   /* caller drops temporary pin via tt_CertFreeCertificateChain */
    return h;
}

const CERT_CONTEXT *dupc(const CERT_CONTEXT *c) { return CHAIN_API("crypt32", "CertDuplicateCertificateContext", const CERT_CONTEXT *(WINAPI *)(const CERT_CONTEXT *))(c); }

/* build: the path from the leaf up, then the status bits */
chain_holder *build_chain(engine *e, const CERT_CONTEXT *leaf, uint64_t when, void *additional, const CHAIN_PARA *para, DWORD flags)
{
    std::vector<void *> stores = { additional && store_is(additional) ? additional : nullptr, e->exclusive_roots ? e->exclusive_roots : e->world };
    void *trusted = e->exclusive_roots ? e->exclusive_roots : e->roots;
    /* automatic root update (see authroot_of): only over the default root stores */
    bool authroot = !e->exclusive_roots && e->auto_update && !(flags & 0x100 /* CERT_CHAIN_DISABLE_AUTH_ROOT_AUTO_UPDATE */);
    if (!((flags | e->flags) & 0x2000u /* CERT_CHAIN_DISABLE_AIA */)) stores.push_back(aia_store());
    if (authroot) stores.push_back(auto_store());
    DWORD timeout = para && para->cbSize > offsetof(CHAIN_PARA, dwUrlRetrievalTimeout) && para->dwUrlRetrievalTimeout ? para->dwUrlRetrievalTimeout : e->timeout;
    uint64_t deadline = mono_ms() + timeout;   /* all URL retrieval of this chain together */
    int retries = 0;
    /* signature checks are most of a chain's cost (4096-bit roots): each subject/issuer pair once,
     * keyed by the certificates' encodings (not thumbprints: a SHA-1 collision must not pass) */
    struct sig_memo { std::vector<BYTE> s, i; bool ok; };
    std::vector<sig_memo> memo;
    auto sig_ok = [&](const CERT_CONTEXT *subj, const CERT_CONTEXT *iss) {
        auto same = [](const std::vector<BYTE> &v, const CERT_CONTEXT *c) { return v.size() == c->cbCertEncoded && !memcmp(v.data(), c->pbCertEncoded, v.size()); };
        for (auto &m : memo) if (same(m.s, subj) && same(m.i, iss)) return m.ok;
        bool ok = cr_sig_ok(subj, iss);
        std::vector<BYTE> sv, iv;
        if (tt::try_vec_grow(sv, subj->cbCertEncoded) && tt::try_vec_grow(iv, iss->cbCertEncoded) &&
            tt::try_vec_grow(memo, memo.size() + 1)) {
            sv.assign(subj->pbCertEncoded, subj->pbCertEncoded + subj->cbCertEncoded);
            iv.assign(iss->pbCertEncoded, iss->pbCertEncoded + iss->cbCertEncoded);
            memo.push_back({ std::move(sv), std::move(iv), ok });
        }
        return ok;
    };
again:
    std::vector<const CERT_CONTEXT *> path = { dupc(leaf) };
    std::vector<DWORD> info(1, 0);
    DWORD chain_err = 0;
    bool cyclic = false, peer = false;
    /* TrustedPeople only with CERT_CHAIN_ENABLE_PEER_TRUST; an engine's exclusive peers always */
    void *peers = e->exclusive_peers ? e->exclusive_peers : (flags & 0x400) ? e->peers : nullptr;
    if (peers && store_has_cert(peers, leaf) && !self_issued(leaf)) peer = true;
    while (!peer) {
        const CERT_CONTEXT *cur = path.back();
        if (self_signed_status(cur)) break;
        std::vector<const CERT_CONTEXT *> cands = candidates(cur, stores);
        const CERT_CONTEXT *best = nullptr; int best_score = -1000; DWORD best_match = 0;
        for (const CERT_CONTEXT *c : cands) {
            DWORD m = issuer_match(cur, c);
            if (!m) continue;
            int score = 0;
            if (sig_ok(cur, c)) score += 16;
            if (store_has_cert(trusted, c) || (authroot && store_has_cert(auto_store(), c) && authroot_of(c))) score += 8;
            if (time_ok(c, when)) score += 2;
            if (m != I_NAME) score += 1;
            if (self_signed_status(c)) score += 1;
            bool in_path = false;
            for (auto *p : path) if (cert_same(p, c)) in_path = true;
            if (in_path) score -= 64;
            if (score > best_score) { best = c; best_score = score; best_match = m; }
        }
        if (best) {
            bool in_path = false;
            for (auto *p : path) if (cert_same(p, best)) in_path = true;
            if (!tt::try_vec_grow(path, path.size() + 1) || !tt::try_vec_grow(info, info.size() + 1)) {
                best = nullptr;
            } else if (in_path) {
                info.back() |= best_match;
                path.push_back(dupc(best)); info.push_back(best_match); cyclic = true;
            } else {
                info.back() |= best_match;
                path.push_back(dupc(best)); info.push_back(0);
            }
        }
        for (auto *c : cands) cert_free(c);
        if (!best || cyclic) break;
    }
    /* the top is not trusted: a root of the Microsoft Root Program in hand is installed; a missing
     * issuer that the program lists is taken from the compiled-in copies or fetched, and the path built again */
    const authroot_entry *top_entry = nullptr;
    bool auto_trusted = false, in_trusted = false;
    if (!peer && !cyclic) {
        const CERT_CONTEXT *top = path.back();
        top_entry = authroot_of(top);
        in_trusted = store_has_cert(trusted, top);
        bool ss = self_signed_status(top) && sig_ok(top, top);
        if (!in_trusted) {
            bool retrieved = false;
            if (authroot && ss && top_entry) {
                if (store_has_cert(auto_roots, top) || !auto_update_disabled()) {
                    if (!store_has_cert(auto_roots, top)) auto_install(top->pbCertEncoded, top->cbCertEncoded, top_entry);
                    auto_trusted = true;
                }
            } else if (!ss && retries < 4) {
                bool allow_net = !((flags | e->flags) & 0x4 /* CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL (chain or engine) */);
                if (authroot) {
                    /* Check compiled-in authroot_entries for every cert in the partial path (handles 3-element
                     * cross-signed chains where [1]->Issuer is a known self-signed root while [2]->Issuer is unknown);
                     * only perform network AuthRoot retrieval for the top element. */
                    for (size_t i = path.size(); i-- > 0; ) {
                        if (auto_retrieve_issuer(path[i], path, i + 1, when, flags, allow_net && i == path.size() - 1, deadline)) {
                            retrieved = true;
                            break;
                        }
                    }
                }
                if (!retrieved && allow_net && !((flags | e->flags) & 0x2000u /* CERT_CHAIN_DISABLE_AIA */)) {
                    retrieved = auto_retrieve_aia(top, deadline);
                }
            }
            if (retrieved) {
                for (auto *c : path) cert_free(c);
                retries++;
                goto again;
            }
        }
    }
    size_t n = path.size();
    std::vector<DWORD> errs(n, 0);
    /* the list governs a listed root unless people put it into a Root store themselves; Microsoft's own
     * roots are in every Windows' Root store from the start (two are in the list, disabled) */
    bool gov = top_entry && !e->exclusive_roots && !peer && !cyclic && !is_ms_root(path[n - 1]) && !root_in_user_store(path[n - 1]);
    bool not_anchor = false;   /* a disabled root outside what a timestamp allows: untrusted */
    for (size_t i = 0; i < n; i++) {
        const CERT_CONTEXT *c = path[i];
        if (!time_ok(c, when)) errs[i] |= T_NOT_TIME_VALID;
        if (i + 1 < n && !sig_ok(c, path[i + 1])) errs[i] |= T_NOT_SIGNATURE_VALID;
        if (!critical_ok(c)) errs[i] |= T_INVALID_EXTENSION | T_UNSUPPORTED_CRITICAL;
        /* a listed root's usages are the list's (below), whatever an installed copy's property says */
        if (para && para->cbSize >= offsetof(CHAIN_PARA, RequestedIssuancePolicy) && !usage_ok(c, &para->RequestedUsage, !(gov && i == n - 1))) errs[i] |= T_NOT_VALID_FOR_USAGE;
        if (store_has_cert(e->disallowed, c) || ms_disallowed(c)) errs[i] |= T_EXPLICIT_DISTRUST;
    }
    /* a trusted root's restrictions: for a root of the program (not one of the Root stores people manage,
     * not an engine's exclusive roots) the current list's, for every other root its context's properties
     * in the trusted store: its usages, its disable date, its NotBefore cut-off */
    if (!peer && !cyclic && (in_trusted || auto_trusted)) {
        root_rules rr;
        const CERT_CONTEXT *tc = nullptr;
        if (gov) rr = rules_of(top_entry);
        else if ((tc = store_find_cert(trusted, path[n - 1]))) { rr = rules_of(tc); cert_free(tc); }
        size_t below = self_issued(path[n - 1]) ? n - 1 : n;
        if (gov && rr.has_eku && para && para->cbSize >= offsetof(CHAIN_PARA, RequestedIssuancePolicy) && !eku_grants(rr.eku, &para->RequestedUsage))
            errs[n - 1] |= T_NOT_VALID_FOR_USAGE;
        if (!notbefore_ok(rr, path, below, para)) errs[n - 1] |= T_NOT_VALID_FOR_USAGE;
        if (!disabled_ok(rr.disabled_ft, path, below, when, flags)) not_anchor = true;
    }
    /* basic constraints and key usage of the CA certificates, with the path length limits */
    int64_t max_path = -1;
    size_t max_path_owner = 0;
    for (size_t k = n; k-- > 1;) {
        const CERT_CONTEXT *c = path[k];
        bool is_root = k == n - 1 && self_issued(c);
        const EXT *bce = find_ext(c->pCertInfo, "2.5.29.19");
        BASIC2 *bc = decode_ext<BASIC2>(bce, 15);
        bool ca = bc ? bc->fCA : false;
        if (!bce) {
            if (BASIC1 *b1 = decode_ext<BASIC1>(find_ext(c->pCertInfo, "2.5.29.10"), 13)) { ca = b1->SubjectType.cbData && (b1->SubjectType.pbData[0] & 0x80); tt_heap_free(b1); }
            /* a root without basic constraints acts as a CA, whatever its version: the roots of the
             * 1990s are v1, or v3 without the extension (bug: only v1/v2 counted, so every chain to
             * "Microsoft Root Authority", a v3 certificate of 1997, had invalid basic constraints) */
            else ca = is_root;
        }
        if (bce && !bc) errs[k] |= T_INVALID_BASIC_CONSTRAINTS;
        else if (!ca) errs[k] |= T_INVALID_BASIC_CONSTRAINTS;
        if (max_path == 0 && !is_root) { errs[k] |= T_INVALID_BASIC_CONSTRAINTS; errs[max_path_owner] |= T_INVALID_BASIC_CONSTRAINTS; }
        if (max_path > 0 && !(self_issued(c) && !is_root)) max_path--;
        if (bc && bc->fPathLenConstraint && (max_path < 0 || (int64_t)bc->dwPathLenConstraint < max_path)) { max_path = (int64_t)bc->dwPathLenConstraint; max_path_owner = k; }
        if (bc) tt_heap_free(bc);
        if (const EXT *kue = find_ext(c->pCertInfo, "2.5.29.15")) {
            BITBLOB *ku = decode_ext<BITBLOB>(kue, 14);
            if (!ku || !ku->cbData || !(ku->pbData[0] & 0x04 /* keyCertSign */)) {
                errs[k] |= T_NOT_VALID_FOR_USAGE;
                if (!ku) errs[k] |= T_INVALID_EXTENSION;
            }
            if (ku) tt_heap_free(ku);
        }
    }
    if (n >= 1) {   /* the end certificate's basic constraints and key usage must decode; CA:FALSE + keyCertSign violates RFC 5280 §4.2.1.3 */
        const EXT *bce = find_ext(path[0]->pCertInfo, "2.5.29.19");
        bool leaf_ca = false;
        if (bce) {
            BASIC2 *b = decode_ext<BASIC2>(bce, 15);
            if (!b) errs[0] |= T_INVALID_BASIC_CONSTRAINTS;
            else { leaf_ca = b->fCA != 0; tt_heap_free(b); }
        } else if (n == 1 && self_issued(path[0])) {
            leaf_ca = true;
        }
        if (const EXT *kue = find_ext(path[0]->pCertInfo, "2.5.29.15")) {
            BITBLOB *ku = decode_ext<BITBLOB>(kue, 14);
            if (!ku) errs[0] |= T_INVALID_EXTENSION;
            else {
                if (!leaf_ca && ku->cbData && (ku->pbData[0] & 0x04 /* keyCertSign */))
                    errs[0] |= T_NOT_VALID_FOR_USAGE;
                tt_heap_free(ku);
            }
        }
    }
    /* RFC 5280 Name Constraints (2.5.29.30) on CA certificates */
    auto nc_dns_match = [](const std::string &name, const std::string &sub) -> bool {
        if (sub.empty()) return true;
        std::string n = name, s = sub;
        for (char &ch : n) ch = (char)tolower((unsigned char)ch);
        for (char &ch : s) ch = (char)tolower((unsigned char)ch);
        if (s[0] == '.') return n.size() > s.size() && !n.compare(n.size() - s.size(), s.size(), s);
        return n == s || (n.size() > s.size() && n[n.size() - s.size() - 1] == '.' && !n.compare(n.size() - s.size(), s.size(), s));
    };
    auto nc_email_match = [](const std::string &email, const std::string &sub) -> bool {
        if (sub.empty()) return true;
        std::string e = email, s = sub;
        for (char &ch : e) ch = (char)tolower((unsigned char)ch);
        for (char &ch : s) ch = (char)tolower((unsigned char)ch);
        if (s.find('@') != std::string::npos) return e == s;
        size_t at = e.find('@');
        if (at == std::string::npos) return false;
        std::string dom = e.substr(at + 1);
        if (s[0] == '.') return dom.size() > s.size() && !dom.compare(dom.size() - s.size(), s.size(), s);
        return dom == s;
    };
    auto nc_url_host = [](const std::string &url) -> std::string {
        size_t p = url.find("://");
        if (p == std::string::npos) return "";
        p += 3;
        size_t e = url.find_first_of("/?#", p);
        std::string auth = e == std::string::npos ? url.substr(p) : url.substr(p, e - p);
        size_t at = auth.rfind('@');
        if (at != std::string::npos) auth = auth.substr(at + 1);
        size_t col = auth.rfind(':');
        if (col != std::string::npos) auth = auth.substr(0, col);
        return auth;
    };
    auto nc_dn_prefix = [](const BLOB &name_b, const BLOB &sub_b) -> bool {
        DWORD err = 0;
        NAME_INFO *ni = (NAME_INFO *)decode_alloc(x509_type(20), name_b.pbData, name_b.cbData, &err);
        NAME_INFO *si = (NAME_INFO *)decode_alloc(x509_type(20), sub_b.pbData, sub_b.cbData, &err);
        bool ok = false;
        if (ni && si && si->cRDN <= ni->cRDN) {
            ok = true;
            for (DWORD r = 0; r < si->cRDN && ok; r++) {
                if (si->rgRDN[r].cRDNAttr != ni->rgRDN[r].cRDNAttr) { ok = false; break; }
                for (DWORD a = 0; a < si->rgRDN[r].cRDNAttr && ok; a++) {
                    const RDN_ATTR &sa = si->rgRDN[r].rgRDNAttr[a], &na = ni->rgRDN[r].rgRDNAttr[a];
                    if (strcmp(sa.pszObjId, na.pszObjId) != 0) { ok = false; break; }
                    std::string sv = sa.Value.pbData ? w2u((const WCHAR *)sa.Value.pbData) : "";
                    std::string nv = na.Value.pbData ? w2u((const WCHAR *)na.Value.pbData) : "";
                    if (strcasecmp(sv.c_str(), nv.c_str()) != 0) ok = false;
                }
            }
        }
        if (ni) tt_heap_free(ni);
        if (si) tt_heap_free(si);
        return ok;
    };
    auto nc_match = [&](const ALT_ENTRY &name, const ALT_ENTRY &constr) -> bool {
        if (name.dwAltNameChoice != constr.dwAltNameChoice) return false;
        switch (name.dwAltNameChoice) {
        case 2: return name.pwsz && constr.pwsz && nc_email_match(w2u(name.pwsz), w2u(constr.pwsz));
        case 3: return name.pwsz && constr.pwsz && nc_dns_match(w2u(name.pwsz), w2u(constr.pwsz));
        case 5: return nc_dn_prefix(name.blob, constr.blob);
        case 7: return name.pwsz && constr.pwsz && nc_dns_match(nc_url_host(w2u(name.pwsz)), w2u(constr.pwsz));
        case 8: {
            DWORD l = name.blob.cbData;
            if ((l != 4 && l != 16) || constr.blob.cbData != l * 2) return false;
            for (DWORD i = 0; i < l; i++)
                if ((name.blob.pbData[i] & constr.blob.pbData[l + i]) != (constr.blob.pbData[i] & constr.blob.pbData[l + i])) return false;
            return true;
        }
        default: return false;
        }
    };
    auto nc_choice_supported = [](DWORD ch) -> bool { return ch == 2 || ch == 3 || ch == 5 || ch == 7 || ch == 8; };
    auto nc_cn_is_dns = [](const WCHAR *wp, size_t wlen) -> bool {
        if (!wlen) return false;
        for (size_t i = 0; i < wlen; i++) {
            WCHAR ch = wp[i];
            if (ch == 0 || ch > 0x7F) return false;
            bool ok = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
                      (ch >= '0' && ch <= '9') || ch == '.' || ch == '-' || ch == '_' || ch == '*';
            if (!ok) return false;
        }
        return true;
    };
    for (size_t k = n; k-- > 1;) {
        const EXT *nce = find_ext(path[k]->pCertInfo, "2.5.29.30");
        if (!nce) continue;
        NAME_CONSTR *nc = decode_ext<NAME_CONSTR>(nce, 55);
        if (!nc) { errs[k] |= T_INVALID_NAME_CONSTRAINTS | T_INVALID_EXTENSION; continue; }
        bool nc_bad = false;
        for (DWORD x = 0; x < nc->cExcludedSubtree; x++) {
            const auto &st = nc->rgExcludedSubtree[x];
            if (st.Base.dwAltNameChoice == 0 || st.dwMinimum != 0 || st.fMaximum) {
                errs[k] |= T_INVALID_NAME_CONSTRAINTS; nc_bad = true;
            }
        }
        for (DWORD x = 0; x < nc->cPermittedSubtree; x++) {
            const auto &st = nc->rgPermittedSubtree[x];
            if (st.Base.dwAltNameChoice == 0 || st.dwMinimum != 0 || st.fMaximum) {
                errs[k] |= T_INVALID_NAME_CONSTRAINTS; nc_bad = true;
            }
        }
        for (size_t j = 0; j < k; j++) {
            const CERT_CONTEXT *sub = path[j];
            std::vector<ALT_ENTRY> names;
            std::vector<std::vector<WCHAR>> owned_w;
            if (sub->pCertInfo->Subject.cbData > 2) {
                ALT_ENTRY dn{}; dn.dwAltNameChoice = 5; dn.blob = sub->pCertInfo->Subject;
                names.push_back(dn);
            }
            const EXT *san = find_ext(sub->pCertInfo, "2.5.29.17");
            if (!san) san = find_ext(sub->pCertInfo, "2.5.29.7");
            ALT_INFO *ai = nullptr;
            bool has_san_dns = false;
            if (san) {
                ai = decode_ext<ALT_INFO>(san, 12);
                if (!ai) { errs[k] |= T_INVALID_NAME_CONSTRAINTS | T_INVALID_EXTENSION; nc_bad = true; }
                else {
                    for (DWORD e = 0; e < ai->cAltEntry; e++) {
                        if (ai->rgAltEntry[e].dwAltNameChoice == 3) has_san_dns = true;
                        names.push_back(ai->rgAltEntry[e]);
                    }
                }
            }
            DWORD err_dn = 0;
            NAME_INFO *dni = (NAME_INFO *)decode_alloc(x509_type(20), sub->pCertInfo->Subject.pbData, sub->pCertInfo->Subject.cbData, &err_dn);
            if (dni) {
                for (DWORD r = 0; r < dni->cRDN; r++)
                    for (DWORD a = 0; a < dni->rgRDN[r].cRDNAttr; a++) {
                        const RDN_ATTR &ra = dni->rgRDN[r].rgRDNAttr[a];
                        if (!strcmp(ra.pszObjId, "1.2.840.113549.1.9.1") && ra.Value.pbData && ra.Value.cbData) {
                            const WCHAR *wp = (const WCHAR *)ra.Value.pbData;
                            owned_w.emplace_back(wp, wp + ra.Value.cbData / 2);
                            owned_w.back().push_back(0);
                            ALT_ENTRY em{}; em.dwAltNameChoice = 2; em.pwsz = owned_w.back().data();
                            names.push_back(em);
                        } else if (j == 0 && !has_san_dns && !strcmp(ra.pszObjId, "2.5.4.3") && ra.Value.pbData && ra.Value.cbData) {
                            const WCHAR *wp = (const WCHAR *)ra.Value.pbData;
                            size_t wlen = ra.Value.cbData / 2;
                            if (wlen && wp[wlen - 1] == 0) wlen--;
                            bool emb_nul = false;
                            for (size_t q = 0; q < wlen; q++) if (wp[q] == 0) { emb_nul = true; break; }
                            if (emb_nul) {
                                errs[k] |= T_INVALID_NAME_CONSTRAINTS | T_INVALID_EXTENSION;
                                nc_bad = true;
                            } else if (nc_cn_is_dns(wp, wlen)) {
                                owned_w.emplace_back(wp, wp + wlen);
                                owned_w.back().push_back(0);
                                ALT_ENTRY cn{}; cn.dwAltNameChoice = 3; cn.pwsz = owned_w.back().data();
                                names.push_back(cn);
                            }
                        }
                    }
                tt_heap_free(dni);
            }
            for (const ALT_ENTRY &nm : names) {
                for (DWORD x = 0; x < nc->cExcludedSubtree; x++) {
                    const ALT_ENTRY &ex = nc->rgExcludedSubtree[x].Base;
                    if (nm.dwAltNameChoice == ex.dwAltNameChoice &&
                        (!nc_choice_supported(ex.dwAltNameChoice) || nc_match(nm, ex))) {
                        errs[k] |= T_EXCLUDED_NC; nc_bad = true;
                    }
                }
                if (nc->cPermittedSubtree > 0) {
                    bool any_same_type = false, matched = false;
                    for (DWORD x = 0; x < nc->cPermittedSubtree; x++) {
                        const ALT_ENTRY &pm = nc->rgPermittedSubtree[x].Base;
                        if (pm.dwAltNameChoice == nm.dwAltNameChoice) {
                            any_same_type = true;
                            if (nc_choice_supported(nm.dwAltNameChoice) && nc_match(nm, pm)) matched = true;
                        }
                    }
                    if (any_same_type && !matched) { errs[k] |= T_NOT_PERMITTED_NC; nc_bad = true; }
                }
            }
            if (ai) tt_heap_free(ai);
        }
        if (!nc_bad) info[k] |= I_VALID_NC;
        tt_heap_free(nc);
    }
    /* the top: trusted, untrusted, partial, cyclic */
    const CERT_CONTEXT *top = path.back();
    bool trusted_top = false;
    if (peer) { info[0] |= I_PEER_TRUSTED; trusted_top = true; }
    else if (cyclic) { errs[n - 1] |= T_CYCLIC | T_INVALID_BASIC_CONSTRAINTS; chain_err |= T_PARTIAL; }
    else if (DWORD ss = self_signed_status(top)) {
        info[n - 1] |= ss;
        if (!sig_ok(top, top)) errs[n - 1] |= T_NOT_SIGNATURE_VALID;
        if ((in_trusted || auto_trusted) && !not_anchor) { trusted_top = true; if (e->exclusive_roots) info[n - 1] |= I_EXCLUSIVE; }
        else errs[n - 1] |= T_UNTRUSTED_ROOT;
    } else {
        /* no issuer to be found: a partial chain; a trusted intermediate (CA trust) ends it too */
        if (in_trusted && !not_anchor) { trusted_top = true; info[n - 1] |= I_CA_TRUSTED; }
        else { chain_err |= T_PARTIAL; if (!info[n - 1]) info[n - 1] |= I_NAME; }
    }
    /* weak signatures (Windows' defaults since KB2862973): MD5 below a third-party root of the Microsoft
     * Root Program in chains for server authentication, code signing or time stamping; for code signing
     * and time stamping not in certificates issued before 1 March 2009 or chains judged at a timestamp
     * before then (WeakMd5ThirdPartyAfterTime). Microsoft's own roots are not third party (two of them are
     * in the list). MD2/MD4 below such a root, and anywhere with CERT_CHAIN_DISABLE_MD2_MD4. The roots'
     * own signatures do not count; self-made and enterprise roots keep their MD5 chains. */
    bool third_party = trusted_top && !peer && top_entry && self_issued(top) && !is_ms_root(top);
    bool md5_usage = usage_wants(para, "1.3.6.1.5.5.7.3.1") || usage_wants(para, "1.3.6.1.5.5.7.3.3") || usage_wants(para, "1.3.6.1.5.5.7.3.8");
    bool md5_dated = !usage_wants(para, "1.3.6.1.5.5.7.3.1");   /* code signing / time stamping only: the date exemption */
    constexpr uint64_t MARCH_2009 = 128803392000000000ull;
    int md5_all = -1;   /* the weak-signature setting WeakMd5AllFlags, read when an MD5 signature is there */
    for (size_t i = 0; i + 1 < n; i++) {
        int w = weak_hash(path[i]);
        bool weak = w == 2 && (third_party || (flags & 0x1000 /* CERT_CHAIN_DISABLE_MD2_MD4 */));
        if (w == 5) {
            bool old = ft64(path[i]->pCertInfo->NotBefore) < MARCH_2009 || ((flags & 0x200 /* CERT_CHAIN_TIMESTAMP_TIME */) && when < MARCH_2009);
            weak = third_party && md5_usage && !(md5_dated && old);
            if (!weak) { if (md5_all < 0) md5_all = md5_weak_everywhere(para); weak = md5_all > 0; }
        }
        if (weak) errs[i] |= T_NOT_SIGNATURE_VALID | T_HAS_WEAK_SIGNATURE;
    }
    /* revocation */
    DWORD rflags = flags & 0xF0000000;
    std::vector<rev_result> revs(n);
    if (rflags & 0x70000000) {
        std::vector<void *> rstores = stores;
        rstores.push_back(e->roots);
        for (size_t i = 0; i < n; i++) {
            bool want = (rflags & 0x10000000 /* END_CERT */) ? i == 0 : (rflags & 0x40000000 /* EXCLUDE_ROOT */) ? i + 1 < n || !self_issued(path[i]) : true;
            if (!want) continue;
            if (i == n - 1 && self_issued(path[i]) && !(rflags & 0x10000000)) continue;   /* a root has nothing above it to revoke it */
            uint64_t now_ms = mono_ms();
            revs[i] = check_revocation(path[i], i + 1 < n ? path[i + 1] : nullptr, rstores, when, now_ms < deadline ? (DWORD)(deadline - now_ms) : 0,
                                       ((flags | e->flags) & (0x80000000 /* REVOCATION_CHECK_CACHE_ONLY */ | 0x4 /* CACHE_ONLY_URL_RETRIEVAL */)) ||
                                       now_ms >= deadline /* out of time: the disk cache still answers */);
            if (revs[i].error == E_REVOKED) errs[i] |= T_REVOKED;
            else if (revs[i].error) errs[i] |= T_REV_UNKNOWN | T_OFFLINE_REV;
            revs[i].checked = true;
        }
    }
    auto align8 = [](size_t v, size_t *out_v) {
        if (v > SIZE_MAX - 7u) return false;
        *out_v = (v + 7u) & ~(size_t)7u;
        return true;
    };
    size_t off_el = 0, off_ep = 0, off_rv = 0, b_el = 0, b_ep = 0, b_rv = 0, tmp = 0, total = 0;
    if (!align8(sizeof(chain_holder), &off_el) ||
        !tt::checked_mul(n, sizeof(ELEMENT), &b_el) ||
        !tt::checked_add(off_el, b_el, &tmp) || !align8(tmp, &off_ep) ||
        !tt::checked_mul(n, sizeof(ELEMENT *), &b_ep) ||
        !tt::checked_add(off_ep, b_ep, &tmp) || !align8(tmp, &off_rv) ||
        !tt::checked_mul(n, sizeof(REV_INFO), &b_rv) ||
        !tt::checked_add(off_rv, b_rv, &total)) {
        for (const CERT_CONTEXT *p : path) cert_free(p);
        return nullptr;
    }
    BYTE *slab = static_cast<BYTE *>(tt_heap_alloc(total, true));
    if (!slab) {
        for (const CERT_CONTEXT *p : path) cert_free(p);
        return nullptr;
    }
    chain_holder *h = reinterpret_cast<chain_holder *>(slab);
    h->elems = n ? reinterpret_cast<ELEMENT *>(slab + off_el) : nullptr;
    h->elem_p = n ? reinterpret_cast<ELEMENT **>(slab + off_ep) : nullptr;
    h->revs = n ? reinterpret_cast<REV_INFO *>(slab + off_rv) : nullptr;
    h->n_elems = n;
    h->refs = 1;
    h->magic = CHAIN_MAGIC;
    static const char kCrlRevOid[] = "1.3.6.1.4.1.311.10.1.1";
    memcpy(h->rev_oid, kCrlRevOid, sizeof(kCrlRevOid));
    DWORD all_err = chain_err, all_info = 0;
    for (size_t i = 0; i < n; i++) {
        ELEMENT &el = h->elems[i];
        el.cbSize = sizeof el;
        el.pCertContext = path[i];
        if (trusted_top && !(errs[i] & ~T_REV_UNKNOWN & ~T_OFFLINE_REV)) info[i] |= I_PREFERRED;
        el.TrustStatus.dwErrorStatus = errs[i];
        el.TrustStatus.dwInfoStatus = info[i];
        if (revs[i].checked) {
            REV_INFO &ri = h->revs[i];
            ri.cbSize = sizeof ri;
            ri.dwRevocationResult = revs[i].error;
            ri.pszRevocationOid = h->rev_oid;   /* CRL-based (cryptnet's) */
            el.pRevocationInfo = &ri;
        }
        h->elem_p[i] = &el;
        all_err |= errs[i];
        all_info |= info[i] & 0xFFFFFFF0;   /* the low nibble is per element */
    }
    h->simple.cbSize = sizeof h->simple; h->simple.TrustStatus = { all_err, all_info }; h->simple.cElement = (DWORD)n; h->simple.rgpElement = h->elem_p;
    h->simple_p = &h->simple;
    h->ctx.cbSize = sizeof h->ctx; h->ctx.TrustStatus = { all_err, all_info }; h->ctx.cChain = 1; h->ctx.rgpChain = &h->simple_p; h->ctx.dwCreateFlags = flags;
    if (RAND_bytes((unsigned char *)&h->ctx.ChainId, sizeof h->ctx.ChainId) != 1) {
        ERR_clear_error();
        for (const CERT_CONTEXT *p : path) cert_free(p);
        tt_heap_free(h);
        return nullptr;
    }
    bool ins_ok = false;
    {
        tt::SysvScopedWrLock l(g_chains_lock);
        if (tt::try_hash_insert_probe(g_chains)) {
            g_chains.insert(h);
            ins_ok = true;
        }
    }
    if (!ins_ok) {
        for (const CERT_CONTEXT *p : path) cert_free(p);
        tt_heap_free(h);
        return nullptr;
    }
    return h;
}
} // namespace

static WINAPI void tt_CertFreeCertificateChain(const CHAIN *c);
static WINAPI BOOL tt_CertCreateCertificateChainEngine(ENGINE_CONFIG *cfg, void **out)
{
    if (!cfg || !out || !tt_mem_writable(out, sizeof(*out))) {
        if (__builtin_expect(tt_debug, 0)) TT_TRACE("CertCreateCertificateChainEngine: invalid arg (cfg=%p out=%p)\n", (void *)cfg, (void *)out);
        return fail(E_INVALIDARG_);
    }
    auto poke_null = [&]() { void *z = nullptr; tt_poke_copy(out, &z, sizeof z); };
    DWORD cb = 0;
    if (!tt_peek_copy(&cb, cfg, sizeof cb)) {
        poke_null();
        return fail(E_INVALIDARG_);
    }
    /* the pre-Windows 7, Windows 7 (up to hExclusiveTrustedPeople) and Windows 8 sizes (bug: the Windows 7 size was rejected) */
    if ((cb != ENGINE_CONFIG_V1 && cb != offsetof(ENGINE_CONFIG, dwExclusiveFlags) && cb != sizeof(ENGINE_CONFIG)) ||
        !tt_mem_readable(cfg, cb)) {
        if (__builtin_expect(tt_debug, 0)) TT_TRACE("CertCreateCertificateChainEngine: unsupported cbSize=%u (expected %zu/%zu/%zu)\n",
                               (unsigned)cb, (size_t)ENGINE_CONFIG_V1,
                               (size_t)offsetof(ENGINE_CONFIG, dwExclusiveFlags), sizeof(ENGINE_CONFIG));
        poke_null();
        return fail(E_INVALIDARG_);
    }
    ENGINE_CONFIG snap = {};
    if (!tt_peek_copy(&snap, cfg, cb)) {
        poke_null();
        return fail(E_INVALIDARG_);
    }
    snap.cbSize = cb;
    tt::TryBuf add_stores;
    if (snap.cAdditionalStore) {
        size_t sbytes = 0;
        if (!snap.rghAdditionalStore ||
            !tt::checked_mul((size_t)snap.cAdditionalStore, sizeof(void *), &sbytes) ||
            !tt_mem_readable(snap.rghAdditionalStore, sbytes)) {
            poke_null();
            return fail(E_INVALIDARG_);
        }
        BYTE chunk[2048];
        for (size_t off = 0; off < sbytes;) {
            size_t take = std::min<size_t>(sbytes - off, sizeof chunk);
            if (!tt_peek_copy(chunk, (const BYTE *)snap.rghAdditionalStore + off, take)) {
                poke_null();
                return fail(E_INVALIDARG_);
            }
            if (!add_stores.append(chunk, take)) {
                poke_null();
                return fail(ERROR_NOT_ENOUGH_MEMORY);
            }
            off += take;
        }
        snap.rghAdditionalStore = (void **)add_stores.data();
    }
    if (snap.hRestrictedRoot && store_is(snap.hRestrictedRoot)) {
        void *sys_root = system_store_open_loc("Root", snap.dwFlags & 8);
        typedef const CERT_CONTEXT *(WINAPI *enum_t)(void *, const CERT_CONTEXT *);
        auto en = CHAIN_API("crypt32", "CertEnumCertificatesInStore", enum_t);
        bool missing = false;
        if (sys_root && en) {
            const CERT_CONTEXT *c = nullptr;
            while ((c = en(snap.hRestrictedRoot, c))) {
                if (!store_has_cert(sys_root, c)) { cert_free(c); missing = true; break; }
            }
        }
        if (sys_root) store_close(sys_root);
        if (missing) { poke_null(); return fail(ERROR_FILE_NOT_FOUND); }
    }
    engine *e = make_engine(snap.dwFlags & 8 /* CERT_CHAIN_USE_LOCAL_MACHINE_STORE */, &snap);
    if (!e) return fail(ERROR_NOT_ENOUGH_MEMORY);
    __atomic_add_fetch(&e->refs, 1, __ATOMIC_ACQ_REL);   /* pin across register+poke for ABA-safe rollback */
    if (!engine_register(e)) {
        engine_release(e);
        engine_release(e);
        return fail(ERROR_NOT_ENOUGH_MEMORY);
    }
    void *ep = e;
    if (!tt_poke_copy(out, &ep, sizeof ep)) {
        engine *drop = nullptr;
        {
            tt::SysvScopedWrLock l(engine_lock);
            if (live_engines) {
                auto it = live_engines->find(e);
                if (it != live_engines->end()) {
                    live_engines->erase(it);
                    drop = e;
                }
            }
        }
        if (drop) engine_release(drop);
        engine_release(e);
        return fail(E_INVALIDARG_);
    }
    engine_release(e);
    if (__builtin_expect(tt_debug >= 2, 0)) TT_TRACE("CertCreateCertificateChainEngine: ok eng=%p cbSize=%u flags=%#x\n",
                                ep, (unsigned)snap.cbSize, (unsigned)snap.dwFlags);
    return TRUE;
}
static WINAPI void tt_CertFreeCertificateChainEngine(void *h)
{
    if ((uintptr_t)h <= 2) return;
    engine *drop = nullptr;
    {
        tt::SysvScopedWrLock l(engine_lock);
        if (live_engines) {
            auto it = live_engines->find(h);
            if (it != live_engines->end()) {
                live_engines->erase(it);
                drop = (engine *)h;
            }
        }
    }
    if (drop) engine_release(drop);
}
static WINAPI BOOL tt_CertResyncCertificateChainEngine(void *h) { (void)h; return TRUE; }

static WINAPI BOOL tt_CertGetCertificateChain(void *eng, const CERT_CONTEXT *leaf, const FT *time, void *additional, const CHAIN_PARA *para, DWORD flags, void *res, const CHAIN **out)
{
    if (out) {
        if (!tt_mem_writable(out, sizeof *out)) return fail(E_INVALIDARG_);
        *out = nullptr;
    }
    if (!leaf || !out || !para || res) {
        if (__builtin_expect(tt_debug, 0)) TT_TRACE("CertGetCertificateChain: invalid arg (leaf=%p out=%p para=%p res=%p)\n",
                               (const void *)leaf, (void *)out, (const void *)para, res);
        return fail(E_INVALIDARG_);
    }
    CERT_CONTEXT leaf_snap{};
    if (!tt_peek_copy(&leaf_snap, leaf, sizeof leaf_snap)) return fail(E_INVALIDARG_);
    if (!leaf_snap.pCertInfo || !tt_mem_readable(leaf_snap.pCertInfo, sizeof *leaf_snap.pCertInfo) ||
        !leaf_snap.pbCertEncoded || !leaf_snap.cbCertEncoded ||
        !tt_mem_readable(leaf_snap.pbCertEncoded, leaf_snap.cbCertEncoded)) return fail(ERROR_INVALID_DATA);
    DWORD para_cb = 0;
    if (!tt_peek_copy(&para_cb, para, sizeof para_cb)) return fail(E_INVALIDARG_);
    size_t para_copy = std::min<size_t>(para_cb, sizeof(CHAIN_PARA));
    CHAIN_PARA para_snap{};
    if (para_copy && !tt_peek_copy(&para_snap, para, para_copy)) return fail(E_INVALIDARG_);
    para_snap.cbSize = para_cb;
    std::unique_ptr<tt::TryBuf[]> req_oids;
    tt::TryBuf req_ptrs;
    if (para_cb >= offsetof(CHAIN_PARA, RequestedIssuancePolicy) && para_snap.RequestedUsage.Usage.cUsageIdentifier) {
        DWORD nu = para_snap.RequestedUsage.Usage.cUsageIdentifier;
        size_t ub = 0;
        if (!para_snap.RequestedUsage.Usage.rgpszUsageIdentifier ||
            !tt::checked_mul((size_t)nu, sizeof(char *), &ub) ||
            !tt_mem_readable(para_snap.RequestedUsage.Usage.rgpszUsageIdentifier, ub)) return fail(E_INVALIDARG_);
        req_oids.reset(new (std::nothrow) tt::TryBuf[nu]);
        if (!req_oids) return fail(ERROR_NOT_ENOUGH_MEMORY);
        for (DWORD i = 0; i < nu; i++) {
            const char *op = nullptr;
            size_t olen = 0;
            if (!tt_peek_copy(&op, para_snap.RequestedUsage.Usage.rgpszUsageIdentifier + i, sizeof op) ||
                !op || !tt_peek_len(op, &olen)) return fail(E_INVALIDARG_);
            char chunk[2048];
            for (size_t off = 0; off < olen;) {
                size_t take = std::min<size_t>(olen - off, sizeof chunk);
                if (!tt_peek_copy(chunk, op + off, take)) return fail(E_INVALIDARG_);
                if (!req_oids[i].append(chunk, take)) return fail(ERROR_NOT_ENOUGH_MEMORY);
                off += take;
            }
            char z = 0;
            if (!req_oids[i].append(&z, 1)) return fail(ERROR_NOT_ENOUGH_MEMORY);
            char *p = (char *)req_oids[i].data();
            if (!req_ptrs.append(&p, sizeof p)) return fail(ERROR_NOT_ENOUGH_MEMORY);
        }
        para_snap.RequestedUsage.Usage.rgpszUsageIdentifier = (char **)req_ptrs.data();
    }
    FT time_snap{};
    if (time && !tt_peek_copy(&time_snap, time, sizeof time_snap)) return fail(E_INVALIDARG_);
    {
        DWORD derr = 0;
        void *sc = decode_alloc(x509_type(1 /* X509_CERT */), leaf_snap.pbCertEncoded, leaf_snap.cbCertEncoded, &derr);
        if (!sc) return fail(ERROR_INVALID_DATA);
        tt_heap_free(sc);
    }
    /* cbSize is not validated on Windows: a zeroed CHAIN_PARA (cbSize 0) asks for no usage (bug: it was
     * E_INVALIDARG, and the VC++ 2010 setup engine, which passes one, refused its own signed cabinet);
     * build_chain reads only the members cbSize covers */
    if (__builtin_expect(tt_debug >= 2, 0)) TT_TRACE("CertGetCertificateChain: enter eng=%p leaf=%p flags=%#x para.cbSize=%u\n",
                                eng, (const void *)leaf, (unsigned)flags, (unsigned)para_snap.cbSize);
    DWORD err = 0;
    engine *e = get_engine(eng, flags & 8, &err);
    if (!e) {
        if (__builtin_expect(tt_debug, 0)) TT_TRACE("CertGetCertificateChain: get_engine(%p) failed err=%#x\n", eng, (unsigned)err);
        return fail(err);
    }
    if ((err = engine_load_error(e))) {
        if (__builtin_expect(tt_debug, 0)) TT_TRACE("CertGetCertificateChain: the Root or Disallowed store cannot be read: %u\n", (unsigned)err);
        engine_release(e);
        return fail(err);
    }
    uint64_t when = time ? ft64(time_snap) : now_ft();
    chain_holder *h = build_chain(e, leaf, when, additional, &para_snap, flags);
    engine_release(e);
    if (!h) return fail(ERROR_NOT_ENOUGH_MEMORY);
    const CHAIN *ctx_p = &h->ctx;
    if (!tt_probe_poke_copy(out, &ctx_p, sizeof ctx_p)) {
        tt_CertFreeCertificateChain(ctx_p);
        return fail(E_INVALIDARG_);
    }
    if (__builtin_expect(tt_debug, 0)) TT_TRACE("CertGetCertificateChain: %u elements, error %#x info %#x\n", h->simple.cElement, h->ctx.TrustStatus.dwErrorStatus, h->ctx.TrustStatus.dwInfoStatus);
    return TRUE;
}
/* unreadable stores: every certificate may be in them */
static WINAPI BOOL tt_I_CertChainEngineIsDisallowedCertificate(void *eng, const CERT_CONTEXT *cert)
{
    if (!cert_is(cert)) return FALSE;
    DWORD err = 0;
    engine *e = get_engine(eng, false, &err);
    if (!e) return fail(err);
    BOOL bad = store_load_error(e->disallowed) || store_has_cert(e->disallowed, cert) || ms_disallowed(cert);
    engine_release(e);
    return bad;
}
static WINAPI void tt_CertFreeCertificateChain(const CHAIN *c)
{
    if (!c) return;
    chain_holder *h = (chain_holder *)c;
    {
        tt::SysvScopedWrLock l(g_chains_lock);
        if (!g_chains.count(h) || h->magic != CHAIN_MAGIC) return;
        if (__atomic_sub_fetch(&h->refs, 1, __ATOMIC_ACQ_REL)) return;
        g_chains.erase(h);
        h->magic = 0;
    }
    for (size_t i = 0; i < h->n_elems; i++) cert_free(h->elems[i].pCertContext);
    tt_heap_free(h);
}
static WINAPI const CHAIN *tt_CertDuplicateCertificateChain(const CHAIN *c)
{
    if (!c) return nullptr;
    chain_holder *h = (chain_holder *)c;
    tt::ScopedRdLock l(g_chains_lock);
    if (g_chains.count(h) && h->magic == CHAIN_MAGIC) __atomic_add_fetch(&h->refs, 1, __ATOMIC_ACQ_REL);
    return c;
}

/* ================================================================== policies */
namespace {
struct POLICY_PARA { DWORD cbSize, dwFlags; void *pvExtraPolicyPara; };
struct POLICY_STATUS { DWORD cbSize, dwError; LONG lChainIndex, lElementIndex; void *pvExtraPolicyStatus; };
struct SSL_EXTRA { DWORD cbSize, dwAuthType, fdwChecks; WCHAR *pwszServerName; };
struct EV_EXTRA { DWORD cbSize, dwRootProgramQualifierFlags; };
struct EV_STATUS { DWORD cbSize, dwQualifiers, dwIssuanceUsageIndex; };
constexpr DWORD CERT_E_EXPIRED_ = 0x800B0101, CERT_E_UNTRUSTEDROOT_ = 0x800B0109, CERT_E_CHAINING_ = 0x800B010A, CERT_E_CN_NO_MATCH_ = 0x800B010F,
                CERT_E_WRONG_USAGE_ = 0x800B0110, CERT_E_CRITICAL_ = 0x800B0105, TRUST_E_CERT_SIGNATURE_ = 0x80096004, TRUST_E_BASIC_CONSTRAINTS_ = 0x80096019,
                TRUST_E_EXPLICIT_DISTRUST_ = 0x800B0111, CERT_E_UNTRUSTEDTESTROOT_ = 0x800B010D, CERT_E_REVOKED_ = 0x800B010C, CERT_E_UNTRUSTEDCA_ = 0x800B0112,
                CERT_E_INVALID_NAME_ = 0x800B0114;
constexpr DWORD F_IGNORE_TIME = 0x7, F_ALLOW_UNKNOWN_CA = 0x10, F_IGNORE_WRONG_USAGE = 0x20, F_IGNORE_INVALID_NAME = 0x40, F_IGNORE_END_REV = 0x100, F_IGNORE_CTL_SIGNER_REV = 0x200,
                F_IGNORE_CA_REV = 0x400, F_IGNORE_ROOT_REV = 0x800, F_IGNORE_CRITICAL = 0x2000, F_IGNORE_BASIC_CONSTRAINTS = 0x8 /* bug: was 0x80, IGNORE_INVALID_POLICY */,
                F_IGNORE_EXPLICIT_DISTRUST = 0x10000, F_IGNORE_WEAK_SIGNATURE = 0x08000000;
bool find_err(const CHAIN *c, DWORD bit, LONG *ci, LONG *ei)
{
    for (DWORD i = 0; i < c->cChain; i++) {
        if (!c->rgpChain || !c->rgpChain[i]) continue;
        for (DWORD j = 0; j < c->rgpChain[i]->cElement; j++) {
            if (!c->rgpChain[i]->rgpElement || !c->rgpChain[i]->rgpElement[j]) continue;
            if (c->rgpChain[i]->rgpElement[j]->TrustStatus.dwErrorStatus & bit) { *ci = (LONG)i; *ei = (LONG)j; return true; }
        }
    }
    return false;
}
/* every element with a bad signature has it only for its weak hash (CERT_CHAIN_POLICY_IGNORE_WEAK_SIGNATURE_FLAG) */
bool only_weak(const CHAIN *c)
{
    for (DWORD i = 0; i < c->cChain; i++) {
        if (!c->rgpChain || !c->rgpChain[i]) continue;
        for (DWORD j = 0; j < c->rgpChain[i]->cElement; j++) {
            if (!c->rgpChain[i]->rgpElement || !c->rgpChain[i]->rgpElement[j]) continue;
            DWORD e = c->rgpChain[i]->rgpElement[j]->TrustStatus.dwErrorStatus;
            if ((e & T_NOT_SIGNATURE_VALID) && !(e & T_HAS_WEAK_SIGNATURE)) return false;
        }
    }
    return true;
}
void set_err(const CHAIN *c, POLICY_STATUS *st, DWORD bit, DWORD code) { st->dwError = code; find_err(c, bit, &st->lChainIndex, &st->lElementIndex); }
/* revocation errors that the flags do not ignore: end, CA and root elements separately */
bool rev_unknown(const CHAIN *c, DWORD flags, LONG *ci, LONG *ei)
{
    for (DWORD i = 0; i < c->cChain; i++) {
        if (!c->rgpChain || !c->rgpChain[i]) continue;
        DWORD n = c->rgpChain[i]->cElement;
        for (DWORD j = 0; j < n; j++) {
            if (!c->rgpChain[i]->rgpElement || !c->rgpChain[i]->rgpElement[j]) continue;
            if (!(c->rgpChain[i]->rgpElement[j]->TrustStatus.dwErrorStatus & T_REV_UNKNOWN)) continue;
            DWORD ign = j == 0 ? F_IGNORE_END_REV : j == n - 1 ? F_IGNORE_ROOT_REV : F_IGNORE_CA_REV;
            if (flags & ign) continue;
            *ci = (LONG)i; *ei = (LONG)j;
            return true;
        }
    }
    return false;
}
struct GuestChainSnap {
    struct CertSnap {
        CERT_CONTEXT ctx{};
        CERT_INFO info{};
        tt::TryBuf encoded;
        tt::TryBuf subject;
        std::unique_ptr<EXT[]> exts;
        std::unique_ptr<tt::TryBuf[]> oids;
        std::unique_ptr<tt::TryBuf[]> ext_vals;
    };
    struct SimpleSnap {
        std::unique_ptr<ELEMENT[]> elems;
        std::unique_ptr<ELEMENT *[]> elem_ptrs;
        std::unique_ptr<std::unique_ptr<CertSnap>[]> certs;
    };
    CHAIN ctx{};
    std::unique_ptr<SIMPLE[]> simples;
    std::unique_ptr<SIMPLE *[]> simple_ptrs;
    std::unique_ptr<SimpleSnap[]> chain_snaps;
};
DWORD snapshot_guest_blob(const BYTE *src, DWORD len, tt::TryBuf &dst)
{
    if (!len) return 0;
    if (!src) return E_INVALIDARG_;
    BYTE chunk[2048];
    for (DWORD off = 0; off < len;) {
        size_t take = std::min<size_t>((size_t)(len - off), sizeof chunk);
        if (!tt_peek_copy(chunk, src + off, take)) return E_INVALIDARG_;
        if (!dst.append(chunk, take)) return ERROR_NOT_ENOUGH_MEMORY;
        off += (DWORD)take;
    }
    return 0;
}
DWORD snapshot_chain_context(const CHAIN *c, GuestChainSnap &snap)
{
    if (!tt_peek_copy(&snap.ctx, c, sizeof snap.ctx)) return E_INVALIDARG_;
    if (snap.ctx.cChain == 0) {
        snap.ctx.rgpChain = nullptr;
        return 0;
    }
    size_t chain_bytes = 0;
    if (!snap.ctx.rgpChain ||
        !tt::checked_mul((size_t)snap.ctx.cChain, sizeof(SIMPLE *), &chain_bytes) ||
        !tt_mem_readable(snap.ctx.rgpChain, chain_bytes)) return E_INVALIDARG_;
    SIMPLE **guest_chains = snap.ctx.rgpChain;
    snap.simples.reset(new (std::nothrow) SIMPLE[snap.ctx.cChain]);
    snap.simple_ptrs.reset(new (std::nothrow) SIMPLE *[snap.ctx.cChain]);
    snap.chain_snaps.reset(new (std::nothrow) GuestChainSnap::SimpleSnap[snap.ctx.cChain]);
    if (!snap.simples || !snap.simple_ptrs || !snap.chain_snaps) return ERROR_NOT_ENOUGH_MEMORY;
    for (DWORD i = 0; i < snap.ctx.cChain; i++) {
        SIMPLE *sp = nullptr;
        if (!tt_peek_copy(&sp, guest_chains + i, sizeof sp) || !sp) return E_INVALIDARG_;
        if (!tt_peek_copy(&snap.simples[i], sp, sizeof(SIMPLE))) return E_INVALIDARG_;
        snap.simple_ptrs[i] = &snap.simples[i];
        DWORD nel = snap.simples[i].cElement;
        if (nel == 0) {
            snap.simples[i].rgpElement = nullptr;
            continue;
        }
        size_t el_bytes = 0;
        if (!snap.simples[i].rgpElement ||
            !tt::checked_mul((size_t)nel, sizeof(ELEMENT *), &el_bytes) ||
            !tt_mem_readable(snap.simples[i].rgpElement, el_bytes)) return E_INVALIDARG_;
        ELEMENT **guest_els = snap.simples[i].rgpElement;
        auto &csnap = snap.chain_snaps[i];
        csnap.elems.reset(new (std::nothrow) ELEMENT[nel]);
        csnap.elem_ptrs.reset(new (std::nothrow) ELEMENT *[nel]);
        csnap.certs.reset(new (std::nothrow) std::unique_ptr<GuestChainSnap::CertSnap>[nel]);
        if (!csnap.elems || !csnap.elem_ptrs || !csnap.certs) return ERROR_NOT_ENOUGH_MEMORY;
        for (DWORD j = 0; j < nel; j++) {
            ELEMENT *ep = nullptr;
            if (!tt_peek_copy(&ep, guest_els + j, sizeof ep) || !ep) return E_INVALIDARG_;
            if (!tt_peek_copy(&csnap.elems[j], ep, sizeof(ELEMENT))) return E_INVALIDARG_;
            csnap.elem_ptrs[j] = &csnap.elems[j];
            const CERT_CONTEXT *gcc = csnap.elems[j].pCertContext;
            if (!gcc) continue;
            auto cs = std::unique_ptr<GuestChainSnap::CertSnap>(new (std::nothrow) GuestChainSnap::CertSnap());
            if (!cs) return ERROR_NOT_ENOUGH_MEMORY;
            if (!tt_peek_copy(&cs->ctx, gcc, sizeof cs->ctx)) return E_INVALIDARG_;
            if (DWORD e = snapshot_guest_blob(cs->ctx.pbCertEncoded, cs->ctx.cbCertEncoded, cs->encoded))
                return e;
            cs->ctx.pbCertEncoded = cs->ctx.cbCertEncoded ? (BYTE *)cs->encoded.data() : nullptr;
            cs->ctx.hCertStore = nullptr;
            if (cs->ctx.pCertInfo) {
                if (!tt_peek_copy(&cs->info, cs->ctx.pCertInfo, sizeof cs->info)) return E_INVALIDARG_;
                if (DWORD e = snapshot_guest_blob(cs->info.Subject.pbData, cs->info.Subject.cbData, cs->subject))
                    return e;
                cs->info.Subject.pbData = cs->info.Subject.cbData ? (BYTE *)cs->subject.data() : nullptr;
                cs->info.Issuer = {};
                DWORD next = cs->info.cExtension;
                if (next) {
                    size_t ext_bytes = 0;
                    if (!cs->info.rgExtension ||
                        !tt::checked_mul((size_t)next, sizeof(EXT), &ext_bytes) ||
                        !tt_mem_readable(cs->info.rgExtension, ext_bytes)) return E_INVALIDARG_;
                    EXT *guest_exts = cs->info.rgExtension;
                    cs->exts.reset(new (std::nothrow) EXT[next]);
                    cs->oids.reset(new (std::nothrow) tt::TryBuf[next]);
                    cs->ext_vals.reset(new (std::nothrow) tt::TryBuf[next]);
                    if (!cs->exts || !cs->oids || !cs->ext_vals) return ERROR_NOT_ENOUGH_MEMORY;
                    for (DWORD k = 0; k < next; k++) {
                        if (!tt_peek_copy(&cs->exts[k], guest_exts + k, sizeof(EXT))) return E_INVALIDARG_;
                        if (cs->exts[k].pszObjId) {
                            size_t ol = 0;
                            if (!tt_peek_len(cs->exts[k].pszObjId, &ol)) return E_INVALIDARG_;
                            char obuf[1024];
                            for (size_t off = 0; off < ol;) {
                                size_t take = std::min<size_t>(ol - off, sizeof obuf);
                                if (!tt_peek_copy(obuf, cs->exts[k].pszObjId + off, take)) return E_INVALIDARG_;
                                if (!cs->oids[k].append(obuf, take)) return ERROR_NOT_ENOUGH_MEMORY;
                                off += take;
                            }
                            char z = 0;
                            if (!cs->oids[k].append(&z, 1)) return ERROR_NOT_ENOUGH_MEMORY;
                            cs->exts[k].pszObjId = (char *)cs->oids[k].data();
                        }
                        if (DWORD e = snapshot_guest_blob(cs->exts[k].Value.pbData, cs->exts[k].Value.cbData, cs->ext_vals[k]))
                            return e;
                        cs->exts[k].Value.pbData = cs->exts[k].Value.cbData ? (BYTE *)cs->ext_vals[k].data() : nullptr;
                    }
                    cs->info.rgExtension = cs->exts.get();
                } else {
                    cs->info.rgExtension = nullptr;
                }
                cs->ctx.pCertInfo = &cs->info;
            }
            csnap.elems[j].pCertContext = &cs->ctx;
            csnap.certs[j] = std::move(cs);
        }
        snap.simples[i].rgpElement = csnap.elem_ptrs.get();
    }
    snap.ctx.rgpChain = snap.simple_ptrs.get();
    return 0;
}
void base_policy(const CHAIN *c, DWORD flags, POLICY_STATUS *st)
{
    DWORD e = c->TrustStatus.dwErrorStatus;
    st->dwError = 0; st->lChainIndex = st->lElementIndex = -1;
    if ((e & T_EXPLICIT_DISTRUST) && !(flags & F_IGNORE_EXPLICIT_DISTRUST)) set_err(c, st, T_EXPLICIT_DISTRUST, TRUST_E_EXPLICIT_DISTRUST_);
    else if ((e & T_NOT_SIGNATURE_VALID) && !((flags & F_IGNORE_WEAK_SIGNATURE) && only_weak(c))) set_err(c, st, T_NOT_SIGNATURE_VALID, TRUST_E_CERT_SIGNATURE_);
    else if (e & T_CYCLIC) { set_err(c, st, T_CYCLIC, CERT_E_CHAINING_); st->lElementIndex = -1; }
    else if ((e & T_UNTRUSTED_ROOT) && !(flags & F_ALLOW_UNKNOWN_CA)) set_err(c, st, T_UNTRUSTED_ROOT, CERT_E_UNTRUSTEDROOT_);
    else if (e & T_PARTIAL) { st->dwError = CERT_E_CHAINING_; st->lChainIndex = 0; st->lElementIndex = (c->cChain && c->rgpChain && c->rgpChain[0] && c->rgpChain[0]->cElement) ? (LONG)c->rgpChain[0]->cElement - 1 : -1; }
    else if ((e & T_NOT_TIME_VALID) && !(flags & F_IGNORE_TIME)) set_err(c, st, T_NOT_TIME_VALID, CERT_E_EXPIRED_);
    else if ((e & T_NOT_VALID_FOR_USAGE) && !(flags & F_IGNORE_WRONG_USAGE)) set_err(c, st, T_NOT_VALID_FOR_USAGE, CERT_E_WRONG_USAGE_);
    else if ((e & T_INVALID_BASIC_CONSTRAINTS) && !(flags & F_IGNORE_BASIC_CONSTRAINTS)) set_err(c, st, T_INVALID_BASIC_CONSTRAINTS, TRUST_E_BASIC_CONSTRAINTS_);
    else if ((e & (T_INVALID_NAME_CONSTRAINTS | T_EXCLUDED_NC | T_NOT_PERMITTED_NC)) && !(flags & F_IGNORE_INVALID_NAME)) set_err(c, st, T_INVALID_NAME_CONSTRAINTS | T_EXCLUDED_NC | T_NOT_PERMITTED_NC, CERT_E_INVALID_NAME_);
    else if ((e & T_UNSUPPORTED_CRITICAL) && !(flags & F_IGNORE_CRITICAL)) set_err(c, st, T_UNSUPPORTED_CRITICAL, CERT_E_CRITICAL_);
    else if (e & T_REVOKED) set_err(c, st, T_REVOKED, E_REVOKED);
    else if ((e & T_REV_UNKNOWN) && rev_unknown(c, flags, &st->lChainIndex, &st->lElementIndex)) st->dwError = E_REVOCATION_OFFLINE;
}
/* ---- SSL server name matching (RFC 6125): DNS names of the alternative names, else the CNs ---- */
bool label_match(const std::string &pat, const std::string &host, bool first)
{
    if (pat.find('*') == std::string::npos) return !strcasecmp(pat.c_str(), host.c_str());
    if (!first) return false;   /* wildcards only in the left-most label */
    if (pat.size() >= 4 && !strncasecmp(pat.c_str(), "xn--", 4)) return false;
    if (pat != "*" && host.size() >= 4 && !strncasecmp(host.c_str(), "xn--", 4)) return false;
    size_t star = pat.find('*');
    if (pat.find('*', star + 1) != std::string::npos) return false;
    std::string pre = pat.substr(0, star), post = pat.substr(star + 1);
    if (host.size() < pre.size() + post.size()) return false;
    return !strncasecmp(host.c_str(), pre.c_str(), pre.size()) && !strcasecmp(host.c_str() + host.size() - post.size(), post.c_str()) && host.size() > 0;
}
bool dns_match(const std::string &pattern, const std::string &host0)
{
    std::string host = host0;
    if (!host.empty() && host.back() == '.') host.pop_back();
    std::string p = pattern;
    if (!p.empty() && p.back() == '.') p.pop_back();
    std::vector<std::string> pl, hl;
    auto split = [](const std::string &s, std::vector<std::string> &o) { size_t a = 0; for (;;) { size_t d = s.find('.', a); o.push_back(s.substr(a, d == std::string::npos ? std::string::npos : d - a)); if (d == std::string::npos) break; a = d + 1; } };
    split(p, pl); split(host, hl);
    if (pl.size() != hl.size() || pl.empty()) return false;
    if (pl[0].find('*') != std::string::npos && pl.size() < 3) return false;   /* "*.com" and "f*.com" match nothing */
    for (size_t i = 0; i < pl.size(); i++) if (!label_match(pl[i], hl[i], i == 0)) return false;
    return true;
}
bool ip_of(const std::string &s, BYTE *out, size_t *n)
{
    std::string h = s;
    if (h.size() > 2 && h.front() == '[' && h.back() == ']') h = h.substr(1, h.size() - 2);
    if (inet_pton(AF_INET, h.c_str(), out) == 1) { *n = 4; return true; }
    if (inet_pton(AF_INET6, h.c_str(), out) == 1) { *n = 16; return true; }
    return false;
}
bool name_matches(const CERT_CONTEXT *c, const std::string &host0)
{
    if (!c || !c->pCertInfo) return false;
    BYTE ip[16]; size_t ipn = 0;
    bool is_ip = ip_of(host0, ip, &ipn);
    std::string host;
    if (!is_ip) {
        if (!tt_idn_to_ascii_u8(host0, host)) return false;
    } else {
        host = host0;
    }
    const EXT *san = find_ext(c->pCertInfo, "2.5.29.17");
    if (!san) san = find_ext(c->pCertInfo, "2.5.29.7");
    if (san) {
        /* If a SAN extension is present (even if undecodable / NUL-injected), NEVER fall back to Subject CN. */
        ALT_INFO *a = decode_ext<ALT_INFO>(san, 12);
        bool m = false;
        for (DWORD i = 0; a && i < a->cAltEntry && !m; i++) {
            const ALT_ENTRY &en = a->rgAltEntry[i];
            if (en.dwAltNameChoice == 3 && !is_ip) m = dns_match(w2u(en.pwsz), host);
            else if (en.dwAltNameChoice == 8 && is_ip) m = en.blob.cbData == ipn && !memcmp(en.blob.pbData, ip, ipn);
        }
        if (a) tt_heap_free(a);
        return m;
    }
    /* no alternative names: the subject's common names (or all its domain components) */
    DWORD err;
    NAME_INFO *ni = (NAME_INFO *)decode_alloc(x509_type(20), c->pCertInfo->Subject.pbData, c->pCertInfo->Subject.cbData, &err);
    if (!ni) return false;
    bool m = false;
    for (DWORD i = 0; i < ni->cRDN && !m; i++)
        for (DWORD k = 0; k < ni->rgRDN[i].cRDNAttr && !m; k++)
            if (!strcmp(ni->rgRDN[i].rgRDNAttr[k].pszObjId, "2.5.4.3")) {
                const BLOB &v = ni->rgRDN[i].rgRDNAttr[k].Value;   /* UTF-16 of cbData bytes: a NUL inside never matches */
                const WCHAR *w = (const WCHAR *)v.pbData; size_t wl = 0;
                while (wl < v.cbData / 2 && w[wl]) wl++;
                if (wl != v.cbData / 2) continue;
                std::string cn = w2u(w);
                if (is_ip) {
                    BYTE cn_ip[16]; size_t cn_ipn = 0;
                    m = ip_of(cn, cn_ip, &cn_ipn) && cn_ipn == ipn && !memcmp(cn_ip, ip, ipn);
                } else {
                    m = dns_match(cn, host);
                }
            }
    tt_heap_free(ni);
    return m;
}
bool is_ms_policy_root(const CERT_CONTEXT *c, bool app_root_only)
{
    static const char *const ms_std[] = {
        "cdd4eeae6000ac7f40c3802c171e30148030c072", "a43489159a520f0d93d032ccaf37e7fe20a8b419",
        "3b1efd3a66ea28b16697394703a72ca340a05bd5", "245c97df7514e7cf2df8be72ae957b9e04741e85", "df3c24f9bfd666761b268073fe06d1cc8d4f82a4" };
    static const char *const ms_app[] = { "8f43288ad272f3103b6fb1428485ea3014c0bcfe" };
    BYTE h[20]; unsigned l = 0;
    if (!c || !c->pbCertEncoded || !c->cbCertEncoded || !EVP_Digest(c->pbCertEncoded, c->cbCertEncoded, h, &l, EVP_sha1(), NULL) || l != 20) return false;
    char hex[41]; for (int i = 0; i < 20; i++) snprintf(hex + 2 * i, 3, "%02x", h[i]);
    if (app_root_only) { for (const char *r : ms_app) if (!strcmp(r, hex)) return true; return false; }
    for (const char *r : ms_std) if (!strcmp(r, hex)) return true;
    return false;
}
bool is_ms_root(const CERT_CONTEXT *c)
{
    return is_ms_policy_root(c, false) || is_ms_policy_root(c, true);
}
bool read_ssl_extra(const POLICY_PARA *para, SSL_EXTRA *out, bool *bad_ptr = nullptr)
{
    if (bad_ptr) *bad_ptr = false;
    if (!para) return false;
    const void *extra = para->pvExtraPolicyPara;
    if (!extra) return false;
    DWORD cb = 0;
    if (!tt_probe_peek_copy(&cb, extra, sizeof cb)) {
        if (bad_ptr) *bad_ptr = true;
        return false;
    }
    if (cb < sizeof(SSL_EXTRA)) return false;
    SSL_EXTRA snap{};
    if (!tt_probe_peek_copy(&snap, extra, sizeof snap)) {
        if (bad_ptr) *bad_ptr = true;
        return false;
    }
    if (snap.cbSize < sizeof(SSL_EXTRA)) return false;
    *out = snap;
    return true;
}
}
bool cr::ssl_name_matches(const CERT_CONTEXT *c, const std::string &host) { return name_matches(c, host); }
static WINAPI BOOL tt_CertVerifyCertificateChainPolicy(const char *policy, const CHAIN *c, const POLICY_PARA *para, POLICY_STATUS *st)
{
    uintptr_t id = (uintptr_t)policy;
    if (id >> 16) {
        static const struct { const char *oid; uintptr_t id; } named[] = { { "1.3.6.1.4.1.311.10.3.1", 0 } };
        (void)named;
        if (__builtin_expect(tt_debug, 0)) {
            char oid[128];
            if (tt_seh_safe_cstr((uintptr_t)policy, oid, sizeof oid) && oid[0])
                tt_log("CertVerifyCertificateChainPolicy: unsupported policy OID %s\n", oid);
            else
                tt_log("CertVerifyCertificateChainPolicy: unsupported policy OID %p\n", (const void *)policy);
        }
        return fail(ERROR_FILE_NOT_FOUND);
    }
    if (id < 1 || id > 9) { TT_TRACE("CertVerifyCertificateChainPolicy: unknown policy %lu\n", (unsigned long)id); return fail(ERROR_FILE_NOT_FOUND); }
    if (!c || !st || !tt_mem_writable(st, sizeof *st)) return fail(E_INVALIDARG_);
    chain_holder *holder = holder_of_safe(c);
    struct ChainPin { const CHAIN *p; ~ChainPin() { if (p) tt_CertFreeCertificateChain(p); } } chain_pin{ holder ? c : nullptr };
    GuestChainSnap gsnap;
    if (!holder) {
        if (DWORD serr = snapshot_chain_context(c, gsnap)) return fail(serr);
    }
    const CHAIN *use_c = holder ? c : &gsnap.ctx;
    POLICY_PARA para_snap{};
    const POLICY_PARA *para_use = nullptr;
    if (para) {
        if (!tt_probe_peek_copy(&para_snap, para, sizeof para_snap)) return fail(E_INVALIDARG_);
        para_use = &para_snap;
    }
    auto first_cert = [&]() -> const CERT_CONTEXT * {
        if (!use_c->cChain || !use_c->rgpChain || !use_c->rgpChain[0] || !use_c->rgpChain[0]->cElement ||
            !use_c->rgpChain[0]->rgpElement || !use_c->rgpChain[0]->rgpElement[0]) return nullptr;
        return use_c->rgpChain[0]->rgpElement[0]->pCertContext;
    };
    DWORD flags = para_use ? para_use->dwFlags : 0;
    SSL_EXTRA ssl_x = {};
    bool have_ssl_x = false;
    switch (id) {
    case 1: /* BASE */ base_policy(use_c, flags, st); break;
    case 2: case 3: {   /* AUTHENTICODE, AUTHENTICODE_TS */
        base_policy(use_c, flags, st);
        if (st->dwError == CERT_E_UNTRUSTEDROOT_ &&
            st->lChainIndex >= 0 && st->lElementIndex >= 0 &&
            (DWORD)st->lChainIndex < use_c->cChain && use_c->rgpChain && use_c->rgpChain[st->lChainIndex] &&
            (DWORD)st->lElementIndex < use_c->rgpChain[st->lChainIndex]->cElement &&
            use_c->rgpChain[st->lChainIndex]->rgpElement &&
            use_c->rgpChain[st->lChainIndex]->rgpElement[st->lElementIndex]) {
            const CERT_CONTEXT *root = use_c->rgpChain[st->lChainIndex]->rgpElement[st->lElementIndex]->pCertContext;
            if (root) {
                std::vector<BYTE> h;
                if (holder) cert_get_prop(root, 3, h);
                if (h.size() != 20 && root->pbCertEncoded && root->cbCertEncoded) {
                    BYTE sha1[20]; unsigned sl = 0;
                    if (EVP_Digest(root->pbCertEncoded, root->cbCertEncoded, sha1, &sl, EVP_sha1(), nullptr) && sl == 20)
                        h.assign(sha1, sha1 + 20);
                }
                static const BYTE test_root[20] = { 0x2b, 0xd6, 0x3d, 0x28, 0xd7, 0xbc, 0xd0, 0xe2, 0x51, 0x19, 0x5a, 0xeb, 0x51, 0x92, 0x43, 0xc1, 0x31, 0x42, 0xeb, 0xc3 };
                if (h.size() == 20 && !memcmp(h.data(), test_root, 20)) st->dwError = CERT_E_UNTRUSTEDTESTROOT_;
            }
        }
        /* no EKU check of its own: Windows passes a server-auth-only chain (the usage is the chain's RequestedUsage) */
        break;
    }
    case 4: case 9: {   /* SSL (and SSL_F12) */
        bool bad_extra = false;
        have_ssl_x = read_ssl_extra(para_use, &ssl_x, &bad_extra);
        if (bad_extra) return fail(E_INVALIDARG_);
        DWORD checks = have_ssl_x ? ssl_x.fdwChecks : 0;
        DWORD bflags = flags | F_IGNORE_CA_REV | F_IGNORE_ROOT_REV;   /* SSL: an unknown revocation status counts on the end certificate only */
        if (checks & 0x100 /* SECURITY_FLAG_IGNORE_UNKNOWN_CA */) bflags |= F_ALLOW_UNKNOWN_CA;
        if (checks & 0x2000 /* IGNORE_CERT_DATE_INVALID */) bflags |= F_IGNORE_TIME;
        if (checks & 0x200 /* IGNORE_WRONG_USAGE */) bflags |= F_IGNORE_WRONG_USAGE;
        if (checks & 0x80 /* IGNORE_REVOCATION */) bflags |= F_IGNORE_END_REV | F_IGNORE_CA_REV | F_IGNORE_ROOT_REV;
        base_policy(use_c, bflags, st);
        if (st->dwError == CERT_E_CHAINING_ && (use_c->TrustStatus.dwErrorStatus & T_CYCLIC)) st->dwError = CERT_E_UNTRUSTEDROOT_;
        if ((checks & 0x80) && (st->dwError == E_REVOKED || st->dwError == E_REVOCATION_OFFLINE)) { st->dwError = 0; st->lChainIndex = st->lElementIndex = -1; }
        if (st->dwError == E_REVOKED) st->dwError = E_REVOKED;
        if (!st->dwError && have_ssl_x && ssl_x.dwAuthType == 2 /* AUTHTYPE_SERVER */ && ssl_x.pwszServerName &&
            !(checks & 0x1000 /* IGNORE_CERT_CN_INVALID */)) {
            if (const CERT_CONTEXT *leaf = first_cert()) {
                size_t sn = 0;
                if (!tt_peek_len(ssl_x.pwszServerName, &sn)) return fail(E_INVALIDARG_);
                tt::TryBuf sname;
                WCHAR chunk[512];
                for (size_t off = 0; off < sn;) {
                    size_t take = std::min<size_t>(sn - off, sizeof(chunk) / sizeof(WCHAR));
                    if (!tt_peek_copy(chunk, ssl_x.pwszServerName + off, take * sizeof(WCHAR))) return fail(E_INVALIDARG_);
                    if (!sname.append(chunk, take * sizeof(WCHAR))) return fail(ERROR_NOT_ENOUGH_MEMORY);
                    off += take;
                }
                WCHAR z = 0;
                if (!sname.append(&z, sizeof z)) return fail(ERROR_NOT_ENOUGH_MEMORY);
                if (!name_matches(leaf, w2u((const WCHAR *)sname.data()))) { st->dwError = CERT_E_CN_NO_MATCH_; st->lChainIndex = 0; st->lElementIndex = 0; }
            }
        }
        break;
    }
    case 5: {   /* BASIC_CONSTRAINTS */
        st->dwError = 0; st->lChainIndex = st->lElementIndex = -1;
        if (use_c->TrustStatus.dwErrorStatus & T_INVALID_BASIC_CONSTRAINTS) set_err(use_c, st, T_INVALID_BASIC_CONSTRAINTS, TRUST_E_BASIC_CONSTRAINTS_);
        break;
    }
    case 6: {   /* NT_AUTH: base, then the CA must be in NTAuth (none here) */
        base_policy(use_c, flags, st);
        if (!st->dwError) { st->dwError = CERT_E_UNTRUSTEDCA_; st->lChainIndex = 0; st->lElementIndex = (use_c->cChain && use_c->rgpChain && use_c->rgpChain[0] && use_c->rgpChain[0]->cElement) ? (LONG)use_c->rgpChain[0]->cElement - 1 : -1; }
        break;
    }
    case 7: {   /* MICROSOFT_ROOT: base checks without honoring MICROSOFT_ROOT_* bits as BASE ignore flags; Windows
                 * does not check the time (an expired Microsoft-signed chain passes) */
        base_policy(use_c, F_IGNORE_TIME, st);
        bool app_root = (flags & 0x20000 /* MICROSOFT_ROOT_CERT_CHAIN_POLICY_CHECK_APPLICATION_ROOT_FLAG */) != 0;
        if (!st->dwError) {
            const CERT_CONTEXT *root = (use_c->cChain && use_c->rgpChain && use_c->rgpChain[0] && use_c->rgpChain[0]->cElement &&
                                        use_c->rgpChain[0]->rgpElement && use_c->rgpChain[0]->rgpElement[use_c->rgpChain[0]->cElement - 1])
                                           ? use_c->rgpChain[0]->rgpElement[use_c->rgpChain[0]->cElement - 1]->pCertContext
                                           : nullptr;
            if (!root || !is_ms_policy_root(root, app_root)) {
                st->dwError = CERT_E_UNTRUSTEDROOT_; st->lChainIndex = 0; st->lElementIndex = (use_c->cChain && use_c->rgpChain && use_c->rgpChain[0] && use_c->rgpChain[0]->cElement) ? (LONG)use_c->rgpChain[0]->cElement - 1 : -1;
            } else {
                st->lChainIndex = 0; st->lElementIndex = 0;
            }
        }
        break;
    }
    case 8: {   /* EV: a trusted chain whose end certificate carries the CA/B Forum EV policy */
        void *ev_ptr = st->pvExtraPolicyStatus;
        EV_STATUS es = {};
        bool have_es = false;
        if (ev_ptr) {
            if (!tt_mem_readable(ev_ptr, sizeof(DWORD))) return fail(E_INVALIDARG_);
            DWORD cb = 0;
            memcpy(&cb, ev_ptr, sizeof cb);
            if (cb >= sizeof(EV_STATUS)) {
                if (!tt_mem_writable(ev_ptr, sizeof(EV_STATUS))) return fail(E_INVALIDARG_);
                memcpy(&es, ev_ptr, sizeof es);
                es.dwQualifiers = 0;
                es.dwIssuanceUsageIndex = 0;
                have_es = true;
            }
        }
        base_policy(use_c, flags, st);
        if (!st->dwError) {
            bool ev = false;
            const CERT_CONTEXT *leaf = first_cert();
            if (leaf && leaf->pCertInfo) {
                if (POLICIES *p = decode_ext<POLICIES>(find_ext(leaf->pCertInfo, "2.5.29.32"), 16)) {
                    for (DWORD i = 0; i < p->cPolicyInfo; i++) if (!strcmp(p->rgPolicyInfo[i].pszPolicyIdentifier, "2.23.140.1.1")) ev = true;
                    tt_heap_free(p);
                }
            }
            if (!ev) { st->dwError = CERT_E_CHAINING_; st->lChainIndex = 0; st->lElementIndex = 0; }
            else if (have_es) es.dwQualifiers = 0x80 /* CERT_ROOT_PROGRAM_FLAG_ORG */;
        }
        if (have_es) memcpy(ev_ptr, &es, sizeof es);
        break;
    }
    }
    if (__builtin_expect(tt_debug, 0) && st->dwError) {
        char host[256] = "";
        if ((id == 4 || id == 9) && have_ssl_x && ssl_x.dwAuthType == 2 /* AUTHTYPE_SERVER */ && ssl_x.pwszServerName)
            tt_seh_safe_wstr((uintptr_t)ssl_x.pwszServerName, host, sizeof host);
        tt_log("CertVerifyCertificateChainPolicy(policy=%lu%s%s): error %#x at chain %ld elem %ld (chain err=%#x)\n",
               (unsigned long)id, host[0] ? " host=" : "", host,
               (unsigned)st->dwError, (long)st->lChainIndex, (long)st->lElementIndex,
               (unsigned)use_c->TrustStatus.dwErrorStatus);
    }
    return TRUE;
}

/* ================================================================== CertFindChainInStore */
namespace {
typedef BOOL (WINAPI *find_cb)(const CERT_CONTEXT *, void *);
struct FIND_BY_ISSUER { DWORD cbSize; const char *pszUsageIdentifier; DWORD dwKeySpec, dwAcquirePrivateKeyFlags, cIssuer; BLOB *rgIssuer; find_cb pfnFindCallback; void *pvFindArg;
                        DWORD *pdwIssuerChainIndex, *pdwIssuerElementIndex; };
}
static WINAPI const CHAIN *tt_CertFindChainInStore(void *s, DWORD enc, DWORD flags, DWORD type, const void *para, const CHAIN *prev)
{
    (void)enc;
    const CERT_CONTEXT *start = nullptr;
    if (prev) {
        chain_holder *ph = holder_of_safe(prev);
        if (!ph)
            return (const CHAIN *)(intptr_t)fail(!s ? E_NOT_FOUND : E_INVALIDARG_);
        if (!ph->ctx.cChain || !ph->ctx.rgpChain[0]->cElement) {
            tt_CertFreeCertificateChain(prev);   /* drop temporary pin */
            return (const CHAIN *)(intptr_t)fail(!s ? E_NOT_FOUND : E_INVALIDARG_);
        }
        start = dupc(ph->ctx.rgpChain[0]->rgpElement[0]->pCertContext);
        tt_CertFreeCertificateChain(prev);   /* drop temporary pin */
        tt_CertFreeCertificateChain(prev);   /* consume caller's prev reference */
    }
    if (!s) { if (start) cert_free(start); return (const CHAIN *)(intptr_t)fail(E_NOT_FOUND); }
    if (type != 1 /* CERT_CHAIN_FIND_BY_ISSUER */ || !para || !tt_mem_readable(para, sizeof(DWORD))) {
        if (start) cert_free(start);
        return (const CHAIN *)(intptr_t)fail(E_INVALIDARG_);
    }
    DWORD fbi_cb = 0;
    memcpy(&fbi_cb, para, sizeof fbi_cb);
    if (fbi_cb < offsetof(FIND_BY_ISSUER, pdwIssuerChainIndex)) { if (start) cert_free(start); return (const CHAIN *)(intptr_t)fail(E_INVALIDARG_); }
    size_t copy_n = fbi_cb < sizeof(FIND_BY_ISSUER) ? fbi_cb : sizeof(FIND_BY_ISSUER);
    if (!tt_mem_readable(para, copy_n)) { if (start) cert_free(start); return (const CHAIN *)(intptr_t)fail(E_INVALIDARG_); }
    FIND_BY_ISSUER fbi = {};
    memcpy(&fbi, para, copy_n);
    struct FindIssuerSnap {
        tt::TryBuf usage_s;
        std::unique_ptr<tt::TryBuf[]> issuer_bufs;
        std::unique_ptr<BLOB[]> issuer_blobs;
    };
    auto *snap = new (std::nothrow) FindIssuerSnap();
    if (!snap) { if (start) cert_free(start); return (const CHAIN *)(intptr_t)fail(ERROR_NOT_ENOUGH_MEMORY); }
    tt::UnwindUndo snap_undo(snap, [](void *p) { delete (FindIssuerSnap *)p; });
    auto free_snap = [&]() { snap_undo.end(); delete snap; };
    if (fbi.pszUsageIdentifier) {
        size_t ulen = 0;
        if (!tt_peek_len(fbi.pszUsageIdentifier, &ulen)) {
            free_snap(); if (start) cert_free(start);
            return (const CHAIN *)(intptr_t)fail(E_INVALIDARG_);
        }
        char ubuf[2048];
        for (size_t off = 0; off < ulen;) {
            size_t take = std::min<size_t>(ulen - off, sizeof ubuf);
            if (!tt_peek_copy(ubuf, fbi.pszUsageIdentifier + off, take)) {
                free_snap(); if (start) cert_free(start);
                return (const CHAIN *)(intptr_t)fail(E_INVALIDARG_);
            }
            if (!snap->usage_s.append(ubuf, take)) {
                free_snap(); if (start) cert_free(start);
                return (const CHAIN *)(intptr_t)fail(ERROR_NOT_ENOUGH_MEMORY);
            }
            off += take;
        }
        char z = 0;
        if (!snap->usage_s.append(&z, 1)) {
            free_snap(); if (start) cert_free(start);
            return (const CHAIN *)(intptr_t)fail(ERROR_NOT_ENOUGH_MEMORY);
        }
    }
    if (fbi.cIssuer) {
        size_t ib = 0;
        if (!fbi.rgIssuer ||
            !tt::checked_mul((size_t)fbi.cIssuer, sizeof(BLOB), &ib) ||
            !tt_mem_readable(fbi.rgIssuer, ib)) {
            free_snap(); if (start) cert_free(start);
            return (const CHAIN *)(intptr_t)fail(E_INVALIDARG_);
        }
        snap->issuer_bufs.reset(new (std::nothrow) tt::TryBuf[fbi.cIssuer]);
        snap->issuer_blobs.reset(new (std::nothrow) BLOB[fbi.cIssuer]);
        if (!snap->issuer_bufs || !snap->issuer_blobs) {
            free_snap(); if (start) cert_free(start);
            return (const CHAIN *)(intptr_t)fail(ERROR_NOT_ENOUGH_MEMORY);
        }
        for (DWORD k = 0; k < fbi.cIssuer; k++) {
            BLOB b{};
            if (!tt_peek_copy(&b, fbi.rgIssuer + k, sizeof b) ||
                (b.cbData && (!b.pbData || !tt_mem_readable(b.pbData, b.cbData)))) {
                free_snap(); if (start) cert_free(start);
                return (const CHAIN *)(intptr_t)fail(E_INVALIDARG_);
            }
            if (b.cbData) {
                if (DWORD e = snapshot_guest_blob(b.pbData, b.cbData, snap->issuer_bufs[k])) {
                    free_snap(); if (start) cert_free(start);
                    return (const CHAIN *)(intptr_t)fail(e);
                }
            }
            snap->issuer_blobs[k] = { (DWORD)snap->issuer_bufs[k].size(),
                                      snap->issuer_bufs[k].size() ? (BYTE *)snap->issuer_bufs[k].data() : nullptr };
        }
    }
    if (!store_is(s)) { free_snap(); if (start) cert_free(start); return (const CHAIN *)(intptr_t)fail(E_INVALIDARG_); }
    typedef const CERT_CONTEXT *(WINAPI *enum_t)(void *, const CERT_CONTEXT *);
    enum_t en = CHAIN_API("crypt32", "CertEnumCertificatesInStore", enum_t);
    /* the prev chain's end certificate is not necessarily a context of s: find its position */
    const CERT_CONTEXT *c = nullptr;
    if (start) {
        while ((c = en(s, c))) if (cert_same(c, start)) break;
        cert_free(start);
        if (!c) { free_snap(); return (const CHAIN *)(intptr_t)fail(E_NOT_FOUND); }
    }
    void *eng = flags & 0x8 /* CERT_CHAIN_FIND_BY_ISSUER_LOCAL_MACHINE_FLAG (bug: tested 0x8000, CACHE_ONLY) */ ? (void *)1 : nullptr;
    while ((c = en(s, c))) {
        tt::UnwindUndo c_undo((void *)c, [](void *p) { cert_free((const CERT_CONTEXT *)p); });
        {
            std::vector<BYTE> v;
            bool key = cert_get_prop(c, 2, v) || cert_get_prop(c, 5, v) || cert_get_prop(c, 78, v);
            if (!key && !(flags & 0x4000 /* NO_KEY_FLAG */)) continue;
            if (fbi.dwKeySpec && key && cert_get_prop(c, 6, v) && v.size() == 4) {
                DWORD ks = 0; memcpy(&ks, v.data(), sizeof ks);
                if (ks != fbi.dwKeySpec) continue;
            }
        }
        CHAIN_PARA cp; memset(&cp, 0, sizeof cp); cp.cbSize = offsetof(CHAIN_PARA, RequestedIssuancePolicy);
        char *usage = fbi.pszUsageIdentifier ? (char *)snap->usage_s.data() : nullptr;
        if (usage) { cp.RequestedUsage.Usage.cUsageIdentifier = 1; cp.RequestedUsage.Usage.rgpszUsageIdentifier = &usage; }
        const CHAIN *ch = nullptr;
        DWORD cflags = flags & 0x8 ? 8 : 0;
        if (!tt_CertGetCertificateChain(eng, c, nullptr, s, &cp, cflags, nullptr, &ch)) continue;
        tt::UnwindUndo ch_undo((void *)ch, [](void *p) { tt_CertFreeCertificateChain((const CHAIN *)p); });
        bool ok = !(usage && (ch->TrustStatus.dwErrorStatus & T_NOT_VALID_FOR_USAGE));
        DWORD ci = 0, ei = 0;
        if (ok && fbi.cIssuer) {
            ok = false;
            for (DWORD i = 0; i < ch->cChain && !ok; i++)
                for (DWORD j = 0; j < ch->rgpChain[i]->cElement && !ok; j++)
                    for (DWORD k = 0; k < fbi.cIssuer && !ok; k++) {
                        const CERT_CONTEXT *el = ch->rgpChain[i]->rgpElement[j]->pCertContext;
                        if (el && el->pCertInfo && name_eq(el->pCertInfo->Issuer, snap->issuer_blobs[k])) { ok = true; ci = i; ei = j; }
                    }
            if (!ok && (flags & 1 /* COMPARE_KEY_FLAG */)) ok = false;
        }
        if (ok && fbi.pfnFindCallback) {
            if (!tt_code_callable((const void *)fbi.pfnFindCallback)) ok = false;   /* a bad callback rejects, never faults */
            else { tt::AppCall app; ok = fbi.pfnFindCallback(c, fbi.pvFindArg) != FALSE; }
        }
        if (ok && (flags & 0x8000 /* CERT_CHAIN_FIND_BY_ISSUER_CACHE_ONLY_FLAG (bug: was 0x2000) */) == 0 && (ch->TrustStatus.dwErrorStatus & (T_NOT_SIGNATURE_VALID))) ok = false;
        if (ok) {
            if (fbi.cbSize >= sizeof(FIND_BY_ISSUER)) {
                /* Win11 raises STATUS_ACCESS_VIOLATION on unwritable index out-pointers; UnwindUndo cleans up ch/c/snap */
                if (fbi.pdwIssuerChainIndex) tt_guest_write(fbi.pdwIssuerChainIndex, &ci, sizeof ci);
                if (fbi.pdwIssuerElementIndex) tt_guest_write(fbi.pdwIssuerElementIndex, &ei, sizeof ei);
            }
            ch_undo.end();
            c_undo.end();
            cert_free(c);
            free_snap();
            return ch;
        }
        ch_undo.end();
        tt_CertFreeCertificateChain(ch);
    }
    free_snap();
    return (const CHAIN *)(intptr_t)fail(E_NOT_FOUND);
}

/* ================================================================== CertVerifyRevocation */
namespace {
struct REV_PARA { DWORD cbSize; const CERT_CONTEXT *pIssuerCert; DWORD cCertStore; void **rgCertStore; void *hCrlStore; FT *pftTimeToUse; DWORD dwUrlRetrievalTimeout; };
struct REV_STATUS { DWORD cbSize, dwIndex, dwError, dwReason; BOOL fHasFreshnessTime; DWORD dwFreshnessTime; };
}
static WINAPI BOOL tt_CertVerifyRevocation(DWORD enc, DWORD type, DWORD n, void **contexts, DWORD flags, REV_PARA *para, REV_STATUS *st)
{
    DWORD st_cb = 0;
    if (!st || !tt_peek_copy(&st_cb, st, sizeof st_cb)) return fail(E_INVALIDARG_);
    constexpr size_t kMinRevStatus = offsetof(REV_STATUS, fHasFreshnessTime);
    if (st_cb < kMinRevStatus || !tt_mem_writable(st, kMinRevStatus))
        return fail(E_INVALIDARG_);
    DWORD z3[3] = { 0, 0, 0 };
    if (!tt_poke_copy(&st->dwIndex, z3, sizeof z3)) return fail(E_INVALIDARG_);
    if (!n) return TRUE;
    if ((enc & 0xFFFF) != 1 || type != 1 /* CERT_CONTEXT_REVOCATION_TYPE */) {
        DWORD err = E_NO_REVOCATION_DLL;
        tt_poke_copy(&st->dwError, &err, sizeof err);
        return fail(E_NO_REVOCATION_DLL);
    }
    size_t ctx_bytes = 0;
    if (!contexts || !tt::checked_mul<size_t>(n, sizeof(void *), &ctx_bytes) || !tt_mem_readable(contexts, ctx_bytes))
        return fail(E_INVALIDARG_);
    std::vector<const CERT_CONTEXT *> ctxs;
    if (!tt::try_vec_grow(ctxs, std::min<DWORD>(n, 64))) return fail(ERROR_NOT_ENOUGH_MEMORY);
    for (DWORD i = 0; i < n; i++) {
        const CERT_CONTEXT *c = nullptr;
        if (!tt_peek_copy(&c, &contexts[i], sizeof c) || !c) return fail(E_INVALIDARG_);
        CERT_CONTEXT csnap{};
        if (!tt_peek_copy(&csnap, c, sizeof csnap) || !csnap.pCertInfo) return fail(E_INVALIDARG_);
        CERT_INFO cisnap{};
        if (!tt_peek_copy(&cisnap, csnap.pCertInfo, sizeof cisnap)) return fail(E_INVALIDARG_);
        if (!tt::try_vec_grow(ctxs, ctxs.size() + 1)) return fail(ERROR_NOT_ENOUGH_MEMORY);
        ctxs.push_back(c);
    }
    REV_PARA psnap{};
    DWORD para_cb = 0;
    if (para) {
        if (!tt_peek_copy(&para_cb, para, sizeof para_cb)) return fail(E_INVALIDARG_);
        size_t copy_cb = std::min<size_t>(para_cb, sizeof(REV_PARA));
        if (copy_cb && !tt_peek_copy(&psnap, para, copy_cb)) return fail(E_INVALIDARG_);
    }
    uint64_t when = now_ft();
    if (para_cb >= offsetof(REV_PARA, pftTimeToUse) + sizeof(void *) && psnap.pftTimeToUse) {
        FT ft_snap{};
        if (!tt_peek_copy(&ft_snap, psnap.pftTimeToUse, sizeof ft_snap)) return fail(E_INVALIDARG_);
        when = ft64(ft_snap);
    }
    const CERT_CONTEXT *para_issuer = nullptr;
    if (para_cb >= offsetof(REV_PARA, pIssuerCert) + sizeof(void *) && psnap.pIssuerCert) {
        CERT_CONTEXT isnap{};
        CERT_INFO icisnap{};
        if (!tt_peek_copy(&isnap, psnap.pIssuerCert, sizeof isnap) || !isnap.pCertInfo ||
            !tt_peek_copy(&icisnap, isnap.pCertInfo, sizeof icisnap))
            return fail(E_INVALIDARG_);
        para_issuer = psnap.pIssuerCert;
    }
    std::vector<void *> stores;
    if (para_cb >= offsetof(REV_PARA, hCrlStore) + sizeof(void *) && psnap.hCrlStore) {
        if (!tt::try_vec_grow(stores, stores.size() + 1)) return fail(ERROR_NOT_ENOUGH_MEMORY);
        stores.push_back(psnap.hCrlStore);
    }
    if (para_cb >= offsetof(REV_PARA, rgCertStore) + sizeof(void *) && psnap.cCertStore) {
        size_t st_bytes = 0;
        if (!psnap.rgCertStore || !tt::checked_mul<size_t>(psnap.cCertStore, sizeof(void *), &st_bytes) ||
            !tt_mem_readable(psnap.rgCertStore, st_bytes))
            return fail(E_INVALIDARG_);
        for (DWORD i = 0; i < psnap.cCertStore; i++) {
            void *sh = nullptr;
            if (!tt_peek_copy(&sh, &psnap.rgCertStore[i], sizeof sh)) return fail(E_INVALIDARG_);
            if (!tt::try_vec_grow(stores, stores.size() + 1)) return fail(ERROR_NOT_ENOUGH_MEMORY);
            stores.push_back(sh);
        }
    }
    DWORD fetch_ms = (para_cb >= offsetof(REV_PARA, dwUrlRetrievalTimeout) + sizeof(DWORD) && psnap.dwUrlRetrievalTimeout)
        ? psnap.dwUrlRetrievalTimeout : 15000;
    void *ca = system_store_open("CA"), *root = system_store_open("Root");
    if (!tt::try_vec_grow(stores, stores.size() + 2)) { store_close(ca); store_close(root); return fail(ERROR_NOT_ENOUGH_MEMORY); }
    stores.push_back(ca); stores.push_back(root);
    BOOL ok = TRUE;
    for (DWORD i = 0; i < n && ok; i++) {
        const CERT_CONTEXT *c = ctxs[i];
        if (c->hCertStore && store_is(c->hCertStore)) {
            if (!tt::try_vec_grow(stores, stores.size() + 1)) { store_close(ca); store_close(root); return fail(ERROR_NOT_ENOUGH_MEMORY); }
            stores.push_back(c->hCertStore);
        }
        const CERT_CONTEXT *issuer = nullptr;
        bool own = false;
        if ((flags & 1 /* CERT_VERIFY_REV_CHAIN_FLAG */) && i + 1 < n) issuer = ctxs[i + 1];
        else if (para_issuer && i == 0) issuer = para_issuer;
        else {
            for (void *s : stores) {
                std::vector<const CERT_CONTEXT *> cands = candidates(c, { s });
                for (auto *x : cands) { if (!issuer && issuer_match(c, x) && cr_sig_ok(c, x)) { issuer = x; own = true; } else cert_free(x); }
                if (issuer) break;
            }
        }
        rev_result r = check_revocation(c, issuer, stores, when, fetch_ms, flags & 2 /* CERT_VERIFY_CACHE_ONLY_BASED_REVOCATION */);
        if (own) cert_free(issuer);
        if (r.error) {
            DWORD out_st[3] = { i, r.error, r.reason };
            tt_poke_copy(&st->dwIndex, out_st, sizeof out_st);
            ok = FALSE;
            tt_set_last_error(r.error);
        }
    }
    store_close(ca); store_close(root);
    return ok;
}
/* a TLS server's certificates (as it sent them, its own first), the root not asked: 0, or the CRYPT_E_* of one that is revoked,
 * else of the first whose list cannot be had, unless the caller lets that pass. chain_flags: CERT_CHAIN_REVOCATION_CHECK_*.
 * For any thread that holds no lock.
 * shortcut: it may wait for the CA's server (15 s) and a cancelled request waits with it; hand the cancel down when that matters */
DWORD tt_tls_revocation(const std::vector<std::string> &ders, DWORD chain_flags, bool no_list_ok, bool offline_ok)
{
    ::tt_ensure_thread();
    const CERT_CONTEXT *leaf = ders.empty() ? nullptr : cert_create((const BYTE *)ders[0].data(), ders[0].size());
    if (!leaf) return E_NO_REVOCATION_CHECK;
    void *sent = store_new_memory();
    for (size_t i = 1; i < ders.size(); i++) store_add_der(sent, (const BYTE *)ders[i].data(), ders[i].size());
    CHAIN_PARA para{};
    para.cbSize = offsetof(CHAIN_PARA, RequestedIssuancePolicy);
    const CHAIN *ch = nullptr;
    DWORD res = 0;
    if (!tt_CertGetCertificateChain(nullptr, leaf, nullptr, sent, &para, chain_flags, nullptr, &ch) || !ch)
        res = E_NO_REVOCATION_CHECK;
    else {
        const SIMPLE *s = ch->rgpChain[0];
        for (DWORD i = 0; i < s->cElement && res != E_REVOKED; i++) {
            const REV_INFO *ri = s->rgpElement[i]->pRevocationInfo;
            const DWORD e = ri ? ri->dwRevocationResult : 0;
            const bool own_root = s->rgpElement[i]->TrustStatus.dwInfoStatus & I_SELF_SIGNED;   /* nobody else could revoke it; not recorded */
            const bool pass = !e || (own_root && e != E_REVOKED) || (e == E_NO_REVOCATION_CHECK && no_list_ok) || (e == E_REVOCATION_OFFLINE && offline_ok);
            if (!pass && (!res || e == E_REVOKED)) res = e;
        }
        tt_CertFreeCertificateChain(ch);
    }
    cert_free(leaf);
    store_close(sent);
    return res;
}
/* as WinHTTP and webservices.dll ask: one that names no list counts as good (q1440.revoke.no_list.*; Schannel refuses it) */
DWORD tt_tls_revocation(const std::vector<std::string> &ders)
{
    return tt_tls_revocation(ders, 0x40000000 /* CERT_CHAIN_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT */, true, false);
}

TT_EXPORTS("crypt32", crypt32_chain, TT_X(I_CertChainEngineIsDisallowedCertificate),
    TT_X(CertCreateCertificateChainEngine), TT_X(CertFreeCertificateChainEngine), TT_X(CertResyncCertificateChainEngine),
    TT_X(CertGetCertificateChain), TT_X(CertFreeCertificateChain), TT_X(CertDuplicateCertificateChain), TT_X(CertVerifyCertificateChainPolicy),
    TT_X(CertFindChainInStore), TT_X(CertVerifyRevocation))
