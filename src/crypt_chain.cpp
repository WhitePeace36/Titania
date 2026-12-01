/*
 * crypt32 certificate chains: chain engines, CertGetCertificateChain (path building over the
 * engine's stores with Windows' per-element trust status bits), CertVerifyCertificateChainPolicy
 * (BASE, AUTHENTICODE, AUTHENTICODE_TS, SSL with RFC 2818/6125 name matching, BASIC_CONSTRAINTS,
 * NT_AUTH, MICROSOFT_ROOT, EV), CertFindChainInStore and CRL-based revocation
 * (CertVerifyRevocation). Revocation data comes from the stores (CRLs added by the program or in
 * the CA/Root/MY system stores); nothing is fetched from the network, so certificates whose
 * status needs a CRL or OCSP responder that is not at hand report what Windows reports offline:
 * CRYPT_E_REVOCATION_OFFLINE (CERT_TRUST_REVOCATION_STATUS_UNKNOWN | IS_OFFLINE_REVOCATION).
 */
#include "crypt_int.h"
#include <arpa/inet.h>
#include <openssl/rand.h>
#include <algorithm>

using namespace cr;

template <class F> static F api(const char *dll, const char *n) { return (F)tt_builtin_lookup(dll, n); }

namespace {

enum : DWORD {
    T_NOT_TIME_VALID = 0x1, T_REVOKED = 0x4, T_NOT_SIGNATURE_VALID = 0x8, T_NOT_VALID_FOR_USAGE = 0x10, T_UNTRUSTED_ROOT = 0x20,
    T_REV_UNKNOWN = 0x40, T_CYCLIC = 0x80, T_INVALID_EXTENSION = 0x100, T_INVALID_POLICY = 0x200, T_INVALID_BASIC_CONSTRAINTS = 0x400,
    T_INVALID_NAME_CONSTRAINTS = 0x800, T_PARTIAL = 0x10000, T_OFFLINE_REV = 0x1000000, T_EXPLICIT_DISTRUST = 0x4000000,
    T_UNSUPPORTED_CRITICAL = 0x8000000,
    I_EXACT = 0x1, I_KEY = 0x2, I_NAME = 0x4, I_SELF_SIGNED = 0x8, I_PREFERRED = 0x100, I_PEER_TRUSTED = 0x800, I_EXCLUSIVE = 0x2000,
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
    bool permanent = false;
};
engine *make_engine(bool machine, const ENGINE_CONFIG *cfg)
{
    engine *e = new engine();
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
    e->magic = 0;
    delete e;
}
engine *default_engines[3];
pthread_mutex_t engine_lock = PTHREAD_MUTEX_INITIALIZER;
/* HCCE_CURRENT_USER (NULL), HCCE_LOCAL_MACHINE (1), HCCE_SERIAL_LOCAL_MACHINE (2), or an engine */
engine *get_engine(void *h, bool use_machine, DWORD *err)
{
    uintptr_t id = (uintptr_t)h;
    if (id > 2) {
        engine *e = (engine *)h;
        if (e->magic != ENGINE_MAGIC) { *err = E_INVALIDARG_; return nullptr; }
        __atomic_add_fetch(&e->refs, 1, __ATOMIC_ACQ_REL);
        return e;
    }
    if (use_machine && !id) id = 1;
    tt::ScopedLock l(engine_lock);
    engine *&e = default_engines[id];
    if (!e) { e = make_engine(id != 0, nullptr); e->permanent = true; }
    return e;
}

bool blob_eq(const BLOB &a, const BLOB &b) { return a.cbData == b.cbData && (!a.cbData || !memcmp(a.pbData, b.pbData, a.cbData)); }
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
bool sig_ok(const CERT_CONTEXT *subject, const CERT_CONTEXT *issuer)
{
    DWORD err;
    return verify_signed_blob(subject->pbCertEncoded, subject->cbCertEncoded, &issuer->pCertInfo->SubjectPublicKeyInfo, &err);
}
bool time_ok(const CERT_CONTEXT *c, uint64_t t) { return t >= ft64(c->pCertInfo->NotBefore) && t <= ft64(c->pCertInfo->NotAfter); }
std::vector<BYTE> key_id(const CERT_CONTEXT *c) { std::vector<BYTE> v; cert_get_prop(c, 20, v); return v; }
/* how a candidate issuer matches the subject's authority key identifier: I_EXACT, I_KEY or I_NAME (0: no match) */
DWORD issuer_match(const CERT_CONTEXT *subject, const CERT_CONTEXT *cand)
{
    if (!blob_eq(subject->pCertInfo->Issuer, cand->pCertInfo->Subject)) return 0;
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
        if (a1->CertSerialNumber.cbData) r = int_eq(a1->CertSerialNumber, cand->pCertInfo->SerialNumber) && blob_eq(a1->CertIssuer, cand->pCertInfo->Issuer) ? (DWORD)I_EXACT : 0u;
        else if (a1->KeyId.cbData) { std::vector<BYTE> k = key_id(cand); r = k.size() == a1->KeyId.cbData && !memcmp(k.data(), a1->KeyId.pbData, k.size()) ? (DWORD)I_KEY : 0u; }
        tt_heap_free(a1);
        return r;
    }
    DWORD r = I_NAME;
    if (a->AuthorityCertSerialNumber.cbData) r = int_eq(a->AuthorityCertSerialNumber, cand->pCertInfo->SerialNumber) ? (DWORD)I_EXACT : 0u;
    else if (a->KeyId.cbData) { std::vector<BYTE> k = key_id(cand); r = k.size() == a->KeyId.cbData && !memcmp(k.data(), a->KeyId.pbData, k.size()) ? (DWORD)I_KEY : 0u; }
    tt_heap_free(a);
    return r;
}
bool self_issued(const CERT_CONTEXT *c) { return blob_eq(c->pCertInfo->Subject, c->pCertInfo->Issuer); }
/* the info status of a self-signed certificate (0 when it is not self-signed) */
DWORD self_signed_status(const CERT_CONTEXT *c)
{
    if (!self_issued(c)) return 0;
    DWORD m = issuer_match(c, c);
    if (!m) return 0;
    return m | I_SELF_SIGNED;
}
std::vector<const CERT_CONTEXT *> candidates(const CERT_CONTEXT *subject, const std::vector<void *> &stores)
{
    std::vector<const CERT_CONTEXT *> v;
    typedef const CERT_CONTEXT *(WINAPI *find_t)(void *, DWORD, DWORD, DWORD, const void *, const CERT_CONTEXT *);
    find_t find = api<find_t>("crypt32", "CertFindCertificateInStore");
    for (void *s : stores) {
        if (!s) continue;
        const CERT_CONTEXT *c = nullptr;
        while ((c = find(s, 1, 0, (2u << 16) | 7 /* CERT_FIND_SUBJECT_NAME */, &subject->pCertInfo->Issuer, c))) {
            bool dup = false;
            for (auto *x : v) if (cert_same(x, c)) dup = true;
            if (!dup) v.push_back(api<const CERT_CONTEXT *(WINAPI *)(const CERT_CONTEXT *)>("crypt32", "CertDuplicateCertificateContext")(c));
        }
    }
    return v;
}
const char *const supported_critical[] = { "2.5.29.15", "2.5.29.19", "2.5.29.10", "2.5.29.17", "2.5.29.18", "2.5.29.30", "2.5.29.32", "2.5.29.33",
    "2.5.29.36", "2.5.29.37", "2.5.29.54", "2.5.29.35", "2.5.29.14", "1.3.6.1.4.1.311.21.10", "1.3.6.1.4.1.311.21.7", "1.3.6.1.4.1.311.10.2",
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
void cert_ekus(const CERT_CONTEXT *c, std::vector<std::string> &out, bool *all)
{
    *all = true;
    if (USAGE *u = decode_ext<USAGE>(find_ext(c->pCertInfo, "2.5.29.37"), 36)) {
        *all = false;
        for (DWORD i = 0; i < u->cUsageIdentifier; i++) { if (!strcmp(u->rgpszUsageIdentifier[i], "2.5.29.37.0")) *all = true; out.push_back(u->rgpszUsageIdentifier[i]); }
        tt_heap_free(u);
    }
    std::vector<BYTE> p;   /* CERT_ENHKEY_USAGE_PROP_ID restricts too (roots) */
    if (cert_get_prop(c, 9, p)) {
        DWORD err;
        if (USAGE *u = (USAGE *)decode_alloc(x509_type(36), p.data(), p.size(), &err)) {
            std::vector<std::string> pr(u->rgpszUsageIdentifier, u->rgpszUsageIdentifier + u->cUsageIdentifier);
            if (*all) { out = pr; *all = false; }
            else { std::vector<std::string> k; for (auto &x : out) if (std::find(pr.begin(), pr.end(), x) != pr.end()) k.push_back(x); out = k; }
            tt_heap_free(u);
        }
    }
}
bool usage_ok(const CERT_CONTEXT *c, const USAGE_MATCH *want)
{
    if (!want || !want->Usage.cUsageIdentifier) return true;
    std::vector<std::string> have; bool all;
    cert_ekus(c, have, &all);
    if (all) return true;
    auto has = [&](const char *o) { return std::find(have.begin(), have.end(), o) != have.end(); };
    if (want->dwType == 1 /* USAGE_MATCH_TYPE_OR */) { for (DWORD i = 0; i < want->Usage.cUsageIdentifier; i++) if (has(want->Usage.rgpszUsageIdentifier[i])) return true; return false; }
    for (DWORD i = 0; i < want->Usage.cUsageIdentifier; i++) if (!has(want->Usage.rgpszUsageIdentifier[i])) return false;
    return true;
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
/* the status of one certificate from the CRLs of its issuer in these stores */
rev_result check_revocation(const CERT_CONTEXT *c, const CERT_CONTEXT *issuer, const std::vector<void *> &stores, uint64_t when)
{
    rev_result r;
    if (!issuer) { r.error = E_NO_REVOCATION_CHECK; return r; }
    bool found_crl = false;
    for (void *s : stores) {
        if (!s) continue;
        for (const CRL_CONTEXT *crl : store_crls(s)) {
            const CRL_INFO *ci = crl->pCrlInfo;
            DWORD err;
            if (!r.checked && blob_eq(ci->Issuer, issuer->pCertInfo->Subject) &&
                verify_signed_blob(crl->pbCrlEncoded, crl->cbCrlEncoded, &issuer->pCertInfo->SubjectPublicKeyInfo, &err)) {
                bool fresh = !ft64(ci->NextUpdate) || when <= ft64(ci->NextUpdate);
                if (fresh) found_crl = true;
                for (DWORD i = 0; i < ci->cCRLEntry; i++) if (int_eq(ci->rgCRLEntry[i].SerialNumber, c->pCertInfo->SerialNumber) && ft64(ci->rgCRLEntry[i].RevocationDate) <= when) {
                    r.error = E_REVOKED; r.checked = true;
                    for (DWORD k = 0; k < ci->rgCRLEntry[i].cExtension; k++) if (!strcmp(ci->rgCRLEntry[i].rgExtension[k].pszObjId, "2.5.29.21")) {
                        int *v = (int *)decode_alloc(x509_type(29), ci->rgCRLEntry[i].rgExtension[k].Value.pbData, ci->rgCRLEntry[i].rgExtension[k].Value.cbData, &err);
                        if (v) { r.reason = (DWORD)*v; tt_heap_free(v); }
                    }
                }
            }
            crl_free(crl);
        }
    }
    if (r.checked) return r;
    if (found_crl) { r.checked = true; return r; }
    r.error = has_rev_pointers(c) ? E_REVOCATION_OFFLINE : E_NO_REVOCATION_CHECK;
    return r;
}

/* ---- the chain context ---- */
struct chain_holder {
    CHAIN ctx; SIMPLE simple; SIMPLE *simple_p;
    std::vector<ELEMENT> elems; std::vector<ELEMENT *> elem_p; std::vector<REV_INFO> revs;
    LONG refs = 1;
};
chain_holder *holder_of(const CHAIN *c) { return (chain_holder *)c; }

const CERT_CONTEXT *dupc(const CERT_CONTEXT *c) { return api<const CERT_CONTEXT *(WINAPI *)(const CERT_CONTEXT *)>("crypt32", "CertDuplicateCertificateContext")(c); }

/* build: the path from the leaf up, then the status bits */
chain_holder *build_chain(engine *e, const CERT_CONTEXT *leaf, uint64_t when, void *additional, const CHAIN_PARA *para, DWORD flags)
{
    std::vector<void *> stores = { additional && store_is(additional) ? additional : nullptr, e->exclusive_roots ? e->exclusive_roots : e->world };
    if (leaf->hCertStore && store_is(leaf->hCertStore)) stores.push_back(leaf->hCertStore);
    void *trusted = e->exclusive_roots ? e->exclusive_roots : e->roots;
    std::vector<const CERT_CONTEXT *> path = { dupc(leaf) };
    std::vector<DWORD> info(1, 0);
    DWORD chain_err = 0;
    bool cyclic = false, peer = false;
    /* TrustedPeople only with CERT_CHAIN_ENABLE_PEER_TRUST; an engine's exclusive peers always */
    void *peers = e->exclusive_peers ? e->exclusive_peers : (flags & 0x400) ? e->peers : nullptr;
    if (peers && store_has_cert(peers, leaf) && !self_issued(leaf)) peer = true;
    while (!peer && path.size() < 20) {
        const CERT_CONTEXT *cur = path.back();
        if (self_signed_status(cur) && sig_ok(cur, cur)) break;
        std::vector<const CERT_CONTEXT *> cands = candidates(cur, stores);
        const CERT_CONTEXT *best = nullptr; int best_score = -1; DWORD best_match = 0;
        for (const CERT_CONTEXT *c : cands) {
            DWORD m = issuer_match(cur, c);
            if (!m) continue;
            int score = 0;
            if (sig_ok(cur, c)) score += 8;
            if (store_has_cert(trusted, c)) score += 4;
            if (time_ok(c, when)) score += 2;
            if (m != I_NAME) score += 1;
            bool in_path = false;
            for (auto *p : path) if (cert_same(p, c)) in_path = true;
            if (in_path) score -= 32;
            if (score > best_score) { best = c; best_score = score; best_match = m; }
        }
        if (best) {
            bool in_path = false;
            for (auto *p : path) if (cert_same(p, best)) in_path = true;
            info.back() |= best_match;
            if (in_path) { cyclic = true; }
            else { path.push_back(dupc(best)); info.push_back(0); }
        }
        for (auto *c : cands) cert_free(c);
        if (!best || cyclic) break;
    }
    size_t n = path.size();
    std::vector<DWORD> errs(n, 0);
    for (size_t i = 0; i < n; i++) {
        const CERT_CONTEXT *c = path[i];
        if (!time_ok(c, when)) errs[i] |= T_NOT_TIME_VALID;
        if (i + 1 < n && !sig_ok(c, path[i + 1])) errs[i] |= T_NOT_SIGNATURE_VALID;
        if (!critical_ok(c)) errs[i] |= T_INVALID_EXTENSION | T_UNSUPPORTED_CRITICAL;
        if (para && para->cbSize >= offsetof(CHAIN_PARA, RequestedIssuancePolicy) && !usage_ok(c, &para->RequestedUsage)) errs[i] |= T_NOT_VALID_FOR_USAGE;
        if (store_has_cert(e->disallowed, c)) errs[i] |= T_EXPLICIT_DISTRUST;
    }
    /* basic constraints and key usage of the CA certificates, with the path length limits */
    int max_path = -1;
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
        if (max_path == 0 && !is_root) errs[k] |= T_INVALID_BASIC_CONSTRAINTS;
        if (max_path > 0 && !(self_issued(c) && !is_root)) max_path--;
        if (bc && bc->fPathLenConstraint && (max_path < 0 || (int)bc->dwPathLenConstraint < max_path)) max_path = (int)bc->dwPathLenConstraint;
        if (bc) tt_heap_free(bc);
        if (BITBLOB *ku = decode_ext<BITBLOB>(find_ext(c->pCertInfo, "2.5.29.15"), 14)) {
            if (ku->cbData && !(ku->pbData[0] & 0x04 /* keyCertSign */)) errs[k] |= T_NOT_VALID_FOR_USAGE;
            tt_heap_free(ku);
        }
    }
    if (n >= 1) {   /* the end certificate's basic constraints must decode */
        const EXT *bce = find_ext(path[0]->pCertInfo, "2.5.29.19");
        if (bce) { BASIC2 *b = decode_ext<BASIC2>(bce, 15); if (!b) errs[0] |= T_INVALID_BASIC_CONSTRAINTS; else tt_heap_free(b); }
    }
    /* the top: trusted, untrusted, partial, cyclic */
    const CERT_CONTEXT *top = path.back();
    bool trusted_top = false;
    if (peer) { info[0] |= I_PEER_TRUSTED; trusted_top = true; }
    else if (cyclic) { errs[n - 1] |= T_CYCLIC | T_INVALID_BASIC_CONSTRAINTS; chain_err |= T_PARTIAL; }
    else if (DWORD ss = self_signed_status(top)) {
        info[n - 1] |= ss;
        if (!sig_ok(top, top)) errs[n - 1] |= T_NOT_SIGNATURE_VALID;
        if (store_has_cert(trusted, top)) { trusted_top = true; if (e->exclusive_roots) info[n - 1] |= I_EXCLUSIVE; }
        else errs[n - 1] |= T_UNTRUSTED_ROOT;
    } else {
        /* no issuer to be found: a partial chain; a trusted intermediate (CA trust) ends it too */
        if (store_has_cert(trusted, top)) { trusted_top = true; info[n - 1] |= I_CA_TRUSTED; }
        else errs[n - 1] |= T_PARTIAL;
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
            revs[i] = check_revocation(path[i], i + 1 < n ? path[i + 1] : nullptr, rstores, when);
            if (revs[i].error == E_REVOKED) errs[i] |= T_REVOKED;
            else if (revs[i].error) errs[i] |= T_REV_UNKNOWN | T_OFFLINE_REV;
            revs[i].checked = true;
        }
    }
    chain_holder *h = new chain_holder();
    h->elems.resize(n); h->elem_p.resize(n); h->revs.resize(n);
    DWORD all_err = chain_err, all_info = 0;
    for (size_t i = 0; i < n; i++) {
        ELEMENT &el = h->elems[i];
        memset(&el, 0, sizeof el);
        el.cbSize = sizeof el;
        el.pCertContext = path[i];
        if (trusted_top && !(errs[i] & ~T_REV_UNKNOWN & ~T_OFFLINE_REV)) info[i] |= I_PREFERRED;
        el.TrustStatus.dwErrorStatus = errs[i];
        el.TrustStatus.dwInfoStatus = info[i];
        if (revs[i].checked) {
            REV_INFO &ri = h->revs[i];
            memset(&ri, 0, sizeof ri);
            ri.cbSize = sizeof ri;
            ri.dwRevocationResult = revs[i].error;
            ri.pszRevocationOid = "1.3.6.1.4.1.311.10.1.1";   /* CRL-based (cryptnet's) */
            el.pRevocationInfo = &ri;
        }
        h->elem_p[i] = &el;
        all_err |= errs[i];
        all_info |= info[i] & 0xFFFFFFF0;   /* the low nibble is per element */
    }
    if (all_err & T_PARTIAL) h->elems[n - 1].TrustStatus.dwErrorStatus |= T_PARTIAL;
    memset(&h->simple, 0, sizeof h->simple);
    h->simple.cbSize = sizeof h->simple; h->simple.TrustStatus = { all_err, all_info }; h->simple.cElement = (DWORD)n; h->simple.rgpElement = h->elem_p.data();
    h->simple_p = &h->simple;
    memset(&h->ctx, 0, sizeof h->ctx);
    h->ctx.cbSize = sizeof h->ctx; h->ctx.TrustStatus = { all_err, all_info }; h->ctx.cChain = 1; h->ctx.rgpChain = &h->simple_p; h->ctx.dwCreateFlags = flags;
    RAND_bytes((unsigned char *)&h->ctx.ChainId, sizeof h->ctx.ChainId);
    return h;
}
} // namespace

static WINAPI BOOL tt_CertCreateCertificateChainEngine(ENGINE_CONFIG *cfg, void **out)
{
    if (!cfg || !out) return fail(E_INVALIDARG_);
    /* the pre-Windows 7, Windows 7 (up to hExclusiveTrustedPeople) and Windows 8 sizes (bug: the Windows 7 size was rejected) */
    if (cfg->cbSize != ENGINE_CONFIG_V1 && cfg->cbSize != offsetof(ENGINE_CONFIG, dwExclusiveFlags) && cfg->cbSize != sizeof(ENGINE_CONFIG)) {
        *out = nullptr;
        return fail(E_INVALIDARG_);
    }
    *out = make_engine(cfg->dwFlags & 8 /* CERT_CHAIN_USE_LOCAL_MACHINE_STORE */, cfg);
    return TRUE;
}
static WINAPI void tt_CertFreeCertificateChainEngine(void *h) { if ((uintptr_t)h > 2) engine_release((engine *)h); }
static WINAPI BOOL tt_CertResyncCertificateChainEngine(void *h) { (void)h; return TRUE; }

static WINAPI BOOL tt_CertGetCertificateChain(void *eng, const CERT_CONTEXT *leaf, const FT *time, void *additional, const CHAIN_PARA *para, DWORD flags, void *res, const CHAIN **out)
{
    if (out) *out = nullptr;
    if (!leaf || !out || !para || res) return fail(E_INVALIDARG_);
    /* cbSize is not validated on Windows: a zeroed CHAIN_PARA (cbSize 0) asks for no usage (bug: it was
     * E_INVALIDARG, and the VC++ 2010 setup engine, which passes one, refused its own signed cabinet);
     * build_chain reads only the members cbSize covers */
    DWORD err = 0;
    engine *e = get_engine(eng, flags & 8, &err);
    if (!e) return fail(err);
    uint64_t when = time ? ft64(*time) : now_ft();
    chain_holder *h = build_chain(e, leaf, when, additional, para, flags);
    engine_release(e);
    *out = &h->ctx;
    if (tt_debug) TT_TRACE("CertGetCertificateChain: %u elements, error %#x info %#x\n", h->simple.cElement, h->ctx.TrustStatus.dwErrorStatus, h->ctx.TrustStatus.dwInfoStatus);
    return TRUE;
}
static WINAPI void tt_CertFreeCertificateChain(const CHAIN *c)
{
    if (!c) return;
    chain_holder *h = holder_of(c);
    if (__atomic_sub_fetch(&h->refs, 1, __ATOMIC_ACQ_REL)) return;
    for (auto &el : h->elems) cert_free(el.pCertContext);
    delete h;
}
static WINAPI const CHAIN *tt_CertDuplicateCertificateChain(const CHAIN *c) { if (c) __atomic_add_fetch(&holder_of(c)->refs, 1, __ATOMIC_ACQ_REL); return c; }

/* ================================================================== policies */
namespace {
struct POLICY_PARA { DWORD cbSize, dwFlags; void *pvExtraPolicyPara; };
struct POLICY_STATUS { DWORD cbSize, dwError; LONG lChainIndex, lElementIndex; void *pvExtraPolicyStatus; };
struct SSL_EXTRA { DWORD cbSize, dwAuthType, fdwChecks; WCHAR *pwszServerName; };
struct EV_EXTRA { DWORD cbSize, dwRootProgramQualifierFlags; };
struct EV_STATUS { DWORD cbSize, dwQualifiers, dwIssuanceUsageIndex; };
constexpr DWORD CERT_E_EXPIRED_ = 0x800B0101, CERT_E_UNTRUSTEDROOT_ = 0x800B0109, CERT_E_CHAINING_ = 0x800B010A, CERT_E_CN_NO_MATCH_ = 0x800B010F,
                CERT_E_WRONG_USAGE_ = 0x800B0110, CERT_E_CRITICAL_ = 0x800B0105, TRUST_E_CERT_SIGNATURE_ = 0x80096004, TRUST_E_BASIC_CONSTRAINTS_ = 0x80096019,
                TRUST_E_EXPLICIT_DISTRUST_ = 0x800B0111, CERT_E_UNTRUSTEDTESTROOT_ = 0x800B010D, CERT_E_REVOKED_ = 0x800B010C, CERT_E_UNTRUSTEDCA_ = 0x800B0112;
constexpr DWORD F_IGNORE_TIME = 0x7, F_ALLOW_UNKNOWN_CA = 0x10, F_IGNORE_WRONG_USAGE = 0x20, F_IGNORE_END_REV = 0x100, F_IGNORE_CTL_SIGNER_REV = 0x200,
                F_IGNORE_CA_REV = 0x400, F_IGNORE_ROOT_REV = 0x800, F_IGNORE_CRITICAL = 0x2000, F_IGNORE_BASIC_CONSTRAINTS = 0x8 /* bug: was 0x80, IGNORE_INVALID_POLICY */,
                F_IGNORE_EXPLICIT_DISTRUST = 0x10000;
bool find_err(const CHAIN *c, DWORD bit, LONG *ci, LONG *ei)
{
    for (DWORD i = 0; i < c->cChain; i++)
        for (DWORD j = 0; j < c->rgpChain[i]->cElement; j++)
            if (c->rgpChain[i]->rgpElement[j]->TrustStatus.dwErrorStatus & bit) { *ci = (LONG)i; *ei = (LONG)j; return true; }
    return false;
}
void set_err(const CHAIN *c, POLICY_STATUS *st, DWORD bit, DWORD code) { st->dwError = code; find_err(c, bit, &st->lChainIndex, &st->lElementIndex); }
/* revocation errors that the flags do not ignore: end, CA and root elements separately */
bool rev_unknown(const CHAIN *c, DWORD flags, LONG *ci, LONG *ei)
{
    for (DWORD i = 0; i < c->cChain; i++) {
        DWORD n = c->rgpChain[i]->cElement;
        for (DWORD j = 0; j < n; j++) {
            if (!(c->rgpChain[i]->rgpElement[j]->TrustStatus.dwErrorStatus & T_REV_UNKNOWN)) continue;
            DWORD ign = j == 0 ? F_IGNORE_END_REV : j == n - 1 ? F_IGNORE_ROOT_REV : F_IGNORE_CA_REV;
            if (flags & ign) continue;
            *ci = (LONG)i; *ei = (LONG)j;
            return true;
        }
    }
    return false;
}
void base_policy(const CHAIN *c, DWORD flags, POLICY_STATUS *st)
{
    DWORD e = c->TrustStatus.dwErrorStatus;
    st->dwError = 0; st->lChainIndex = st->lElementIndex = -1;
    if ((e & T_EXPLICIT_DISTRUST) && !(flags & F_IGNORE_EXPLICIT_DISTRUST)) set_err(c, st, T_EXPLICIT_DISTRUST, TRUST_E_EXPLICIT_DISTRUST_);
    else if (e & T_NOT_SIGNATURE_VALID) set_err(c, st, T_NOT_SIGNATURE_VALID, TRUST_E_CERT_SIGNATURE_);
    else if (e & T_CYCLIC) { set_err(c, st, T_CYCLIC, CERT_E_CHAINING_); st->lElementIndex = -1; }
    else if ((e & T_UNTRUSTED_ROOT) && !(flags & F_ALLOW_UNKNOWN_CA)) set_err(c, st, T_UNTRUSTED_ROOT, CERT_E_UNTRUSTEDROOT_);
    else if (e & T_PARTIAL) set_err(c, st, T_PARTIAL, CERT_E_CHAINING_);
    else if ((e & T_NOT_TIME_VALID) && !(flags & F_IGNORE_TIME)) set_err(c, st, T_NOT_TIME_VALID, CERT_E_EXPIRED_);
    else if ((e & T_NOT_VALID_FOR_USAGE) && !(flags & F_IGNORE_WRONG_USAGE)) set_err(c, st, T_NOT_VALID_FOR_USAGE, CERT_E_WRONG_USAGE_);
    else if ((e & T_INVALID_BASIC_CONSTRAINTS) && !(flags & F_IGNORE_BASIC_CONSTRAINTS)) set_err(c, st, T_INVALID_BASIC_CONSTRAINTS, TRUST_E_BASIC_CONSTRAINTS_);
    else if ((e & T_UNSUPPORTED_CRITICAL) && !(flags & F_IGNORE_CRITICAL)) set_err(c, st, T_UNSUPPORTED_CRITICAL, CERT_E_CRITICAL_);
    else if (e & T_REVOKED) set_err(c, st, T_REVOKED, E_REVOKED);
    else if ((e & T_REV_UNKNOWN) && rev_unknown(c, flags, &st->lChainIndex, &st->lElementIndex)) st->dwError = E_REVOCATION_OFFLINE;
}
/* ---- SSL server name matching (RFC 6125): DNS names of the alternative names, else the CNs ---- */
bool label_match(const std::string &pat, const std::string &host, bool first)
{
    if (pat.find('*') == std::string::npos) return !strcasecmp(pat.c_str(), host.c_str());
    if (!first) return false;   /* wildcards only in the left-most label */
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
    if (pl[0] == "*" && pl.size() < 3) return false;   /* "*.com" matches nothing */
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
bool name_matches(const CERT_CONTEXT *c, const std::string &host)
{
    BYTE ip[16]; size_t ipn = 0;
    bool is_ip = ip_of(host, ip, &ipn);
    const EXT *san = find_ext(c->pCertInfo, "2.5.29.17");
    if (!san) san = find_ext(c->pCertInfo, "2.5.29.7");
    if (san) {
        ALT_INFO *a = decode_ext<ALT_INFO>(san, 12);
        /* dNSNames with a NUL byte never match (bug: "good.com\0.evil.com" matched good.com: the decoded
         * string ends at the NUL); the raw GeneralNames in the decoded entries' order */
        std::vector<bool> nul;
        tlv seq, g; DWORD err;
        if (a && der_read(san->Value.pbData, san->Value.cbData, seq, &err)) {
            der_reader r(seq.v, seq.len);
            while (r.more() && r.next(g)) nul.push_back(g.tag == 0x82 && memchr(g.v, 0, g.len));
        }
        bool m = false;
        for (DWORD i = 0; a && i < a->cAltEntry && !m; i++) {
            const ALT_ENTRY &en = a->rgAltEntry[i];
            if (en.dwAltNameChoice == 3 && !is_ip) m = (i >= nul.size() || !nul[i]) && dns_match(w2u(en.pwsz), host);
            else if (en.dwAltNameChoice == 8 && is_ip) m = en.blob.cbData == ipn && !memcmp(en.blob.pbData, ip, ipn);
        }
        if (a) tt_heap_free(a);
        if (m || a) return m;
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
                m = is_ip ? cn == host : dns_match(cn, host);
            }
    tt_heap_free(ni);
    return m;
}
bool is_ms_root(const CERT_CONTEXT *c)
{
    static const char *const ms_roots[] = {   /* SHA-1 thumbprints of Microsoft's root CAs */
        "cdd4eeae6000ac7f40c3802c171e30148030c072", "8f43288ad272f3103b6fb1428485ea3014c0bcfe", "a43489159a520f0d93d032ccaf37e7fe20a8b419",
        "3b1efd3a66ea28b16697394703a72ca340a05bd5", "245c97df7514e7cf2df8be72ae957b9e04741e85", "df3c24f9bfd666761b268073fe06d1cc8d4f82a4" };
    std::vector<BYTE> h;
    if (!cert_get_prop(c, 3, h)) return false;
    char hex[41]; for (int i = 0; i < 20; i++) snprintf(hex + 2 * i, 3, "%02x", h[i]);
    for (const char *r : ms_roots) if (!strcmp(r, hex)) return true;
    return false;
}
}
static WINAPI BOOL tt_CertVerifyCertificateChainPolicy(const char *policy, const CHAIN *c, const POLICY_PARA *para, POLICY_STATUS *st)
{
    if (!c || !st) return fail(E_INVALIDARG_);
    uintptr_t id = (uintptr_t)policy;
    if (id >> 16) {
        static const struct { const char *oid; uintptr_t id; } named[] = { { "1.3.6.1.4.1.311.10.3.1", 0 } };
        (void)named;
        return fail(ERROR_FILE_NOT_FOUND);
    }
    if (id < 1 || id > 9) return fail(ERROR_FILE_NOT_FOUND);
    DWORD flags = para ? para->dwFlags : 0;
    switch (id) {
    case 1: /* BASE */ base_policy(c, flags, st); break;
    case 2: case 3: {   /* AUTHENTICODE, AUTHENTICODE_TS */
        base_policy(c, flags, st);
        if (st->dwError == CERT_E_UNTRUSTEDROOT_) {
            const CERT_CONTEXT *root = c->rgpChain[st->lChainIndex]->rgpElement[st->lElementIndex]->pCertContext;
            std::vector<BYTE> h; cert_get_prop(root, 3, h);
            static const BYTE test_root[20] = { 0x2b, 0xd6, 0x3d, 0x28, 0xd7, 0xbc, 0xd0, 0xe2, 0x51, 0x19, 0x5a, 0xeb, 0x51, 0x92, 0x43, 0xc1, 0x31, 0x42, 0xeb, 0xc3 };
            if (h.size() == 20 && !memcmp(h.data(), test_root, 20)) st->dwError = CERT_E_UNTRUSTEDTESTROOT_;
        }
        /* code signing usage: an end certificate with EKUs must list code signing (timestamping for _TS) */
        if (!st->dwError && c->cChain && c->rgpChain[0]->cElement && !(flags & F_IGNORE_WRONG_USAGE)) {
            USAGE_MATCH um = { 0, { 1, nullptr } };
            char oid_cs[] = "1.3.6.1.5.5.7.3.3", oid_ts[] = "1.3.6.1.5.5.7.3.8";
            char *one = id == 2 ? oid_cs : oid_ts;
            um.Usage.rgpszUsageIdentifier = &one;
            if (!usage_ok(c->rgpChain[0]->rgpElement[0]->pCertContext, &um)) { st->dwError = CERT_E_WRONG_USAGE_; st->lChainIndex = 0; st->lElementIndex = 0; }
        }
        break;
    }
    case 4: case 9: {   /* SSL (and SSL_F12) */
        const SSL_EXTRA *x = para && para->pvExtraPolicyPara ? (const SSL_EXTRA *)para->pvExtraPolicyPara : nullptr;
        DWORD checks = x && x->cbSize >= sizeof(SSL_EXTRA) ? x->fdwChecks : 0;
        DWORD bflags = flags;
        if (checks & 0x100 /* SECURITY_FLAG_IGNORE_UNKNOWN_CA */) bflags |= F_ALLOW_UNKNOWN_CA;
        if (checks & 0x2000 /* IGNORE_CERT_DATE_INVALID */) bflags |= F_IGNORE_TIME;
        if (checks & 0x200 /* IGNORE_WRONG_USAGE */) bflags |= F_IGNORE_WRONG_USAGE;
        if (checks & 0x80 /* IGNORE_REVOCATION */) bflags |= F_IGNORE_END_REV | F_IGNORE_CA_REV | F_IGNORE_ROOT_REV;
        base_policy(c, bflags, st);
        if ((checks & 0x80) && (st->dwError == E_REVOKED || st->dwError == E_REVOCATION_OFFLINE)) { st->dwError = 0; st->lChainIndex = st->lElementIndex = -1; }
        if (st->dwError == E_REVOKED) st->dwError = E_REVOKED;
        if (!st->dwError && x && x->cbSize >= sizeof(SSL_EXTRA) && x->dwAuthType == 2 /* AUTHTYPE_SERVER */ && x->pwszServerName &&
            !(checks & 0x1000 /* IGNORE_CERT_CN_INVALID */) && c->cChain && c->rgpChain[0]->cElement) {
            if (!name_matches(c->rgpChain[0]->rgpElement[0]->pCertContext, w2u(x->pwszServerName))) { st->dwError = CERT_E_CN_NO_MATCH_; st->lChainIndex = 0; st->lElementIndex = 0; }
        }
        break;
    }
    case 5: {   /* BASIC_CONSTRAINTS */
        st->dwError = 0; st->lChainIndex = st->lElementIndex = -1;
        if (c->TrustStatus.dwErrorStatus & T_INVALID_BASIC_CONSTRAINTS) set_err(c, st, T_INVALID_BASIC_CONSTRAINTS, TRUST_E_BASIC_CONSTRAINTS_);
        break;
    }
    case 6: {   /* NT_AUTH: base, then the CA must be in NTAuth (none here) */
        base_policy(c, flags, st);
        if (!st->dwError) { st->dwError = CERT_E_UNTRUSTEDCA_; st->lChainIndex = 0; st->lElementIndex = c->cChain ? (LONG)c->rgpChain[0]->cElement - 1 : -1; }
        break;
    }
    case 7: {   /* MICROSOFT_ROOT */
        st->dwError = 0; st->lChainIndex = st->lElementIndex = -1;
        if (!c->cChain || !c->rgpChain[0]->cElement || !is_ms_root(c->rgpChain[0]->rgpElement[c->rgpChain[0]->cElement - 1]->pCertContext)) {
            st->dwError = CERT_E_UNTRUSTEDROOT_; st->lChainIndex = 0; st->lElementIndex = c->cChain ? (LONG)c->rgpChain[0]->cElement - 1 : -1;
        }
        break;
    }
    case 8: {   /* EV: a trusted chain whose end certificate carries the CA/B Forum EV policy */
        base_policy(c, flags, st);
        EV_STATUS *es = st->pvExtraPolicyStatus && ((EV_STATUS *)st->pvExtraPolicyStatus)->cbSize >= sizeof(EV_STATUS) ? (EV_STATUS *)st->pvExtraPolicyStatus : nullptr;
        if (es) { es->dwQualifiers = 0; es->dwIssuanceUsageIndex = 0; }
        if (!st->dwError) {
            bool ev = false;
            if (POLICIES *p = decode_ext<POLICIES>(find_ext(c->rgpChain[0]->rgpElement[0]->pCertContext->pCertInfo, "2.5.29.32"), 16)) {
                for (DWORD i = 0; i < p->cPolicyInfo; i++) if (!strcmp(p->rgPolicyInfo[i].pszPolicyIdentifier, "2.23.140.1.1")) ev = true;
                tt_heap_free(p);
            }
            if (!ev) { st->dwError = CERT_E_CHAINING_; st->lChainIndex = 0; st->lElementIndex = 0; }
            else if (es) es->dwQualifiers = 0x1 /* CERT_ROOT_PROGRAM_FLAG_ORG */;
        }
        break;
    }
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
    if (prev) { start = dupc(prev->rgpChain[0]->rgpElement[0]->pCertContext); tt_CertFreeCertificateChain(prev); }
    if (type != 1 /* CERT_CHAIN_FIND_BY_ISSUER */ || !para || !store_is(s)) { if (start) cert_free(start); return (const CHAIN *)(intptr_t)fail(E_INVALIDARG_); }
    const FIND_BY_ISSUER *p = (const FIND_BY_ISSUER *)para;
    if (p->cbSize < offsetof(FIND_BY_ISSUER, pdwIssuerChainIndex)) { if (start) cert_free(start); return (const CHAIN *)(intptr_t)fail(E_INVALIDARG_); }
    typedef const CERT_CONTEXT *(WINAPI *enum_t)(void *, const CERT_CONTEXT *);
    enum_t en = api<enum_t>("crypt32", "CertEnumCertificatesInStore");
    /* the prev chain's end certificate is not necessarily a context of s: find its position */
    const CERT_CONTEXT *c = nullptr;
    if (start) {
        while ((c = en(s, c))) if (cert_same(c, start)) break;
        cert_free(start);
        if (!c) return (const CHAIN *)(intptr_t)fail(E_NOT_FOUND);
    }
    void *eng = flags & 0x8 /* CERT_CHAIN_FIND_BY_ISSUER_LOCAL_MACHINE_FLAG (bug: tested 0x8000, CACHE_ONLY) */ ? (void *)1 : nullptr;
    while ((c = en(s, c))) {
        std::vector<BYTE> v;
        bool key = cert_get_prop(c, 2, v) || cert_get_prop(c, 5, v) || cert_get_prop(c, 78, v);
        if (!key && !(flags & 0x4000 /* NO_KEY_FLAG */)) continue;
        if (p->dwKeySpec && key && cert_get_prop(c, 6, v) && v.size() == 4 && *(DWORD *)v.data() != p->dwKeySpec) continue;
        CHAIN_PARA cp; memset(&cp, 0, sizeof cp); cp.cbSize = offsetof(CHAIN_PARA, RequestedIssuancePolicy);
        char *usage = (char *)p->pszUsageIdentifier;
        if (usage) { cp.RequestedUsage.Usage.cUsageIdentifier = 1; cp.RequestedUsage.Usage.rgpszUsageIdentifier = &usage; }
        const CHAIN *ch = nullptr;
        DWORD cflags = flags & 0x8 ? 8 : 0;
        if (!tt_CertGetCertificateChain(eng, c, nullptr, s, &cp, cflags, nullptr, &ch)) continue;
        bool ok = !(usage && (ch->TrustStatus.dwErrorStatus & T_NOT_VALID_FOR_USAGE));
        DWORD ci = 0, ei = 0;
        if (ok && p->cIssuer) {
            ok = false;
            for (DWORD i = 0; i < ch->cChain && !ok; i++)
                for (DWORD j = 0; j < ch->rgpChain[i]->cElement && !ok; j++)
                    for (DWORD k = 0; k < p->cIssuer && !ok; k++) {
                        const CERT_CONTEXT *el = ch->rgpChain[i]->rgpElement[j]->pCertContext;
                        if (blob_eq(el->pCertInfo->Issuer, p->rgIssuer[k])) { ok = true; ci = i; ei = j; }
                    }
            if (!ok && (flags & 1 /* COMPARE_KEY_FLAG */)) ok = false;
        }
        if (ok && p->pfnFindCallback) ok = p->pfnFindCallback(c, p->pvFindArg) != FALSE;
        if (ok && (flags & 0x8000 /* CERT_CHAIN_FIND_BY_ISSUER_CACHE_ONLY_FLAG (bug: was 0x2000) */) == 0 && (ch->TrustStatus.dwErrorStatus & (T_NOT_SIGNATURE_VALID))) ok = false;
        if (ok) {
            if (p->cbSize >= sizeof(FIND_BY_ISSUER)) { if (p->pdwIssuerChainIndex) *p->pdwIssuerChainIndex = ci; if (p->pdwIssuerElementIndex) *p->pdwIssuerElementIndex = ei; }
            cert_free(c);
            return ch;
        }
        tt_CertFreeCertificateChain(ch);
    }
    return (const CHAIN *)(intptr_t)fail(E_NOT_FOUND);
}

/* ================================================================== CertVerifyRevocation */
namespace {
struct REV_PARA { DWORD cbSize; const CERT_CONTEXT *pIssuerCert; DWORD cCertStore; void **rgCertStore; void *hCrlStore; FT *pftTimeToUse; };
struct REV_STATUS { DWORD cbSize, dwIndex, dwError, dwReason; BOOL fHasFreshnessTime; DWORD dwFreshnessTime; };
}
static WINAPI BOOL tt_CertVerifyRevocation(DWORD enc, DWORD type, DWORD n, void **contexts, DWORD flags, REV_PARA *para, REV_STATUS *st)
{
    if (!st || st->cbSize < offsetof(REV_STATUS, fHasFreshnessTime)) return fail(E_INVALIDARG_);
    st->dwIndex = 0; st->dwError = 0; st->dwReason = 0;
    if (!n) return TRUE;
    if ((enc & 0xFFFF) != 1 || type != 1 /* CERT_CONTEXT_REVOCATION_TYPE */) { st->dwError = E_NO_REVOCATION_DLL; return fail(E_NO_REVOCATION_DLL); }
    uint64_t when = para && para->cbSize >= offsetof(REV_PARA, pftTimeToUse) + sizeof(void *) && para->pftTimeToUse ? ft64(*para->pftTimeToUse) : now_ft();
    std::vector<void *> stores;
    if (para && para->cbSize >= offsetof(REV_PARA, hCrlStore) + sizeof(void *) && para->hCrlStore) stores.push_back(para->hCrlStore);
    if (para && para->cbSize >= offsetof(REV_PARA, rgCertStore) + sizeof(void *)) for (DWORD i = 0; i < para->cCertStore; i++) stores.push_back(para->rgCertStore[i]);
    void *ca = system_store_open("CA"), *root = system_store_open("Root");
    stores.push_back(ca); stores.push_back(root);
    BOOL ok = TRUE;
    for (DWORD i = 0; i < n && ok; i++) {
        const CERT_CONTEXT *c = (const CERT_CONTEXT *)contexts[i];
        if (c->hCertStore && store_is(c->hCertStore)) stores.push_back(c->hCertStore);
        const CERT_CONTEXT *issuer = nullptr;
        bool own = false;
        if ((flags & 1 /* CERT_VERIFY_REV_CHAIN_FLAG */) && i + 1 < n) issuer = (const CERT_CONTEXT *)contexts[i + 1];
        else if (para && para->cbSize >= offsetof(REV_PARA, pIssuerCert) + sizeof(void *) && para->pIssuerCert && i == 0) issuer = para->pIssuerCert;
        else {
            for (void *s : stores) {
                std::vector<const CERT_CONTEXT *> cands = candidates(c, { s });
                for (auto *x : cands) { if (!issuer && issuer_match(c, x) && sig_ok(c, x)) { issuer = x; own = true; } else cert_free(x); }
                if (issuer) break;
            }
        }
        rev_result r = check_revocation(c, issuer, stores, when);
        if (own) cert_free(issuer);
        if (r.error) { st->dwIndex = i; st->dwError = r.error; st->dwReason = r.reason; ok = FALSE; tt_set_last_error(r.error); }
    }
    store_close(ca); store_close(root);
    return ok;
}

TT_EXPORTS("crypt32", crypt32_chain,
    TT_X(CertCreateCertificateChainEngine), TT_X(CertFreeCertificateChainEngine), TT_X(CertResyncCertificateChainEngine),
    TT_X(CertGetCertificateChain), TT_X(CertFreeCertificateChain), TT_X(CertDuplicateCertificateChain), TT_X(CertVerifyCertificateChainPolicy),
    TT_X(CertFindChainInStore), TT_X(CertVerifyRevocation))
