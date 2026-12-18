/* CryptoAPI providers, key containers and RSA keys (included by crypto.cpp).
 *
 * A provider handle without CRYPT_VERIFYCONTEXT opens a key container: its AT_KEYEXCHANGE and
 * AT_SIGNATURE RSA key pairs persist in $PREFIX/crypto/capi/{user,machine}/<hex(name)>/<spec>.key
 * (PKCS#8, sealed with the prefix's DPAPI key). RSA keys export and import as PUBLICKEYBLOB and
 * PRIVATEKEYBLOB (little-endian, as rsaenh writes them), wrap session keys as SIMPLEBLOB
 * (PKCS#1 v1.5), encrypt/decrypt (PKCS#1 v1.5 or OAEP) and sign hashes (PKCS#1 v1.5 with the
 * DigestInfo, or without it for CRYPT_NOHASHOID). Signatures and ciphertext are little-endian. */
#include <dirent.h>
#include <sys/stat.h>

namespace {
constexpr DWORD CALG_RSA_KEYX_ = 0xA400, CALG_RSA_SIGN_ = 0x2400, AT_KEYEXCHANGE_ = 1, AT_SIGNATURE_ = 2;
constexpr DWORD CRYPT_VERIFYCONTEXT_ = 0xF0000000, CRYPT_NEWKEYSET_ = 8, CRYPT_DELETEKEYSET_ = 0x10, CRYPT_MACHINE_KEYSET_ = 0x20, CRYPT_SILENT_ = 0x40,
                CRYPT_DEFAULT_CONTAINER_OPTIONAL_ = 0x80;
constexpr DWORD NTE_BAD_KEYSET__ = 0x80090016, NTE_EXISTS__ = 0x8009000F, NTE_KEYSET_NOT_DEF__ = 0x80090019, NTE_BAD_PROV_TYPE__ = 0x80090014,
                NTE_PROV_TYPE_NO_MATCH__ = 0x8009001B, NTE_NO_KEY__ = 0x8009000D, NTE_BAD_SIGNATURE__ = 0x80090006, NTE_BAD_KEYSET_PARAM__ = 0x8009001F,
                NTE_PERM__ = 0x80090010, NTE_BAD_PUBLIC_KEY__ = 0x80090015, NTE_BAD_VER__ = 0x80090007;
const struct { const char *name; DWORD type; } prov_names[] = {
    { "Microsoft Base Cryptographic Provider v1.0", 1 },
    { "Microsoft Enhanced Cryptographic Provider v1.0", 1 },
    { "Microsoft Strong Cryptographic Provider", 1 },
    { "Microsoft RSA Signature Cryptographic Provider", 2 },
    { "Microsoft Base DSS Cryptographic Provider", 3 },
    { "Microsoft RSA SChannel Cryptographic Provider", 12 },
    { "Microsoft Base DSS and Diffie-Hellman Cryptographic Provider", 13 },
    { "Microsoft Enhanced DSS and Diffie-Hellman Cryptographic Provider", 13 },
    { "Microsoft DH SChannel Cryptographic Provider", 18 },
    { "Microsoft Enhanced RSA and AES Cryptographic Provider", 24 },
    { "Microsoft Enhanced RSA and AES Cryptographic Provider (Prototype)", 24 },
};
std::string user_container()
{
    char name[256]; DWORD n = sizeof name;
    typedef BOOL (WINAPI *gun_t)(char *, DWORD *);
    gun_t f = (gun_t)tt_builtin_lookup("advapi32", "GetUserNameA");
    if (f && f(name, &n)) return name;
    return "user";
}
bool is_long_container(const std::string &name) { return name.size() > 100; }
std::string container_dir_leaf(const std::string &name)
{
    if (!is_long_container(name)) return cr::hex_name(name);
    unsigned char d[32] = {}; unsigned dl = 0;
    EVP_Digest(name.data(), name.size(), d, &dl, EVP_sha256(), NULL);
    static const char hx[] = "0123456789abcdef";
    std::string o = "h_";
    o.reserve(66);
    for (unsigned i = 0; i < 32; i++) { o += hx[d[i] >> 4]; o += hx[d[i] & 15]; }
    return o;
}
std::string container_dir(const std::string &name, bool machine) { return cr::key_dir("capi", machine) + "/" + container_dir_leaf(name); }
std::string key_file(capi_prov *p, DWORD spec) { return container_dir(p->container, p->machine) + "/" + (spec == AT_KEYEXCHANGE_ ? "1.key" : "2.key"); }
bool dir_exists(const std::string &d) { struct stat st; return !stat(d.c_str(), &st) && S_ISDIR(st.st_mode); }
void rm_tree(const std::string &d)
{
    if (DIR *dd = opendir(d.c_str())) {
        while (dirent *e = readdir(dd)) if (strcmp(e->d_name, ".") && strcmp(e->d_name, "..")) unlink((d + "/" + e->d_name).c_str());
        closedir(dd);
    }
    rmdir(d.c_str());
}
void load_keys(capi_prov *p)
{
    for (DWORD spec : { AT_KEYEXCHANGE_, AT_SIGNATURE_ }) {
        DWORD fl = 0;
        if (EVP_PKEY *k = cr::pkey_load_file(key_file(p, spec), &fl)) { p->keys[spec] = k; p->exportable[spec] = fl & 1; }
    }
}
/* little-endian <-> big-endian */
std::vector<BYTE> rev(const BYTE *d, size_t n) { return std::vector<BYTE>(std::reverse_iterator<const BYTE *>(d + n), std::reverse_iterator<const BYTE *>(d)); }
std::vector<BYTE> bn_le(EVP_PKEY *k, const char *name, size_t width)
{
    BIGNUM *b = nullptr;
    std::vector<BYTE> v(width, 0);
    if (!EVP_PKEY_get_bn_param(k, name, &b)) return v;
    BN_bn2lebinpad(b, v.data(), (int)width);
    BN_clear_free(b);
    return v;
}
DWORD rsa_bits(EVP_PKEY *k) { return k ? (((DWORD)EVP_PKEY_get_bits(k) + 7u) & ~7u) : 0; }
DWORD rsa_pubexp(EVP_PKEY *k) { BIGNUM *e = nullptr; DWORD v = 0; if (EVP_PKEY_get_bn_param(k, OSSL_PKEY_PARAM_RSA_E, &e)) { v = (DWORD)BN_get_word(e); BN_free(e); } return v; }
std::vector<BYTE> blob_header(BYTE type, DWORD algid, DWORD magic, DWORD bits, DWORD exp)
{
    std::vector<BYTE> b(20);
    b[0] = type; b[1] = 2; b[2] = b[3] = 0;
    memcpy(&b[4], &algid, 4); memcpy(&b[8], &magic, 4); memcpy(&b[12], &bits, 4); memcpy(&b[16], &exp, 4);
    return b;
}
std::vector<BYTE> private_blob(EVP_PKEY *k, DWORD algid)
{
    DWORD bits = rsa_bits(k); size_t ml = (bits + 7) / 8, hl = (ml + 1) / 2;
    std::vector<BYTE> b = blob_header(7 /* PRIVATEKEYBLOB */, algid, 0x32415352, bits, rsa_pubexp(k));
    for (auto &x : { std::make_pair(OSSL_PKEY_PARAM_RSA_N, ml), std::make_pair(OSSL_PKEY_PARAM_RSA_FACTOR1, hl), std::make_pair(OSSL_PKEY_PARAM_RSA_FACTOR2, hl),
                     std::make_pair(OSSL_PKEY_PARAM_RSA_EXPONENT1, hl), std::make_pair(OSSL_PKEY_PARAM_RSA_EXPONENT2, hl),
                     std::make_pair(OSSL_PKEY_PARAM_RSA_COEFFICIENT1, hl), std::make_pair(OSSL_PKEY_PARAM_RSA_D, ml) }) {
        std::vector<BYTE> v = bn_le(k, x.first, x.second);
        b.insert(b.end(), v.begin(), v.end());
    }
    return b;
}
/* PRIVATEKEYBLOB -> key pair (the primes give the rest) */
EVP_PKEY *from_private_blob(const BYTE *d, size_t n, DWORD *err)
{
    if (n < 20) { *err = NTE_BAD_DATA_; return nullptr; }
    DWORD magic, bits, exp; memcpy(&magic, d + 8, 4); memcpy(&bits, d + 12, 4); memcpy(&exp, d + 16, 4);
    if (magic != 0x32415352 || bits < 8 || bits > 16384 || (bits % 8) != 0) { *err = NTE_BAD_DATA_; return nullptr; }
    size_t ml = (size_t)bits / 8, hl = (ml + 1) / 2;
    if (20 + ml + 5 * hl > n) { *err = NTE_BAD_DATA_; return nullptr; }
    std::vector<BYTE> N = rev(d + 20, ml), P = rev(d + 20 + ml, hl), Q = rev(d + 20 + ml + hl, hl);
    BYTE E[4] = { (BYTE)(exp >> 24), (BYTE)(exp >> 16), (BYTE)(exp >> 8), (BYTE)exp };
    EVP_PKEY *k = rsa_from(E, 4, N.data(), (ULONG)ml, P.data(), (ULONG)hl, Q.data(), (ULONG)hl);
    if (!k) *err = NTE_BAD_DATA_;
    return k;
}
capi_key *rsa_key(EVP_PKEY *pk, DWORD algid, DWORD flags, capi_prov *p)
{
    capi_key *k = new capi_key();
    EVP_PKEY_up_ref(pk);
    k->pk = pk; k->algid = algid; k->flags = flags; k->prov_id = p ? p->id : 0;
    return capi_reg(k);
}
bool has_private(EVP_PKEY *k) { BIGNUM *d = nullptr; bool r = EVP_PKEY_get_bn_param(k, OSSL_PKEY_PARAM_RSA_D, &d); BN_clear_free(d); return r; }
DWORD spec_of_alg(DWORD a) { return a == CALG_RSA_SIGN_ || a == AT_SIGNATURE_ ? AT_SIGNATURE_ : AT_KEYEXCHANGE_; }
bool store_pair(capi_prov *p, DWORD spec, EVP_PKEY *k, bool exportable, DWORD *err)
{
    tt::ScopedLock l(p->lock);
    if (p->keys[spec]) EVP_PKEY_free(p->keys[spec]);
    EVP_PKEY_up_ref(k);
    p->keys[spec] = k; p->exportable[spec] = exportable;
    if (!p->verify && !cr::pkey_store_file(key_file(p, spec), k, exportable ? 1 : 0)) { *err = NTE_PERM__; return false; }
    return true;
}
/* PKCS#1 v1.5 / OAEP with the RSA key; in and out big-endian */
bool rsa_op(EVP_PKEY *k, bool enc, bool oaep, const BYTE *in, size_t n, std::vector<BYTE> &out)
{
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new(k, NULL);
    size_t ol = 0;
    bool ok = c && (enc ? EVP_PKEY_encrypt_init(c) : EVP_PKEY_decrypt_init(c)) > 0 &&
              EVP_PKEY_CTX_set_rsa_padding(c, oaep ? RSA_PKCS1_OAEP_PADDING : RSA_PKCS1_PADDING) > 0 &&
              (enc ? EVP_PKEY_encrypt(c, NULL, &ol, in, n) : EVP_PKEY_decrypt(c, NULL, &ol, in, n)) > 0;
    if (ok) { out.resize(ol); ok = (enc ? EVP_PKEY_encrypt(c, out.data(), &ol, in, n) : EVP_PKEY_decrypt(c, out.data(), &ol, in, n)) > 0; out.resize(ol); }
    EVP_PKEY_CTX_free(c);
    return ok;
}
} // namespace

/* ---- the internal interface for crypt32/ncrypt ---- */
namespace cr {
std::string key_dir(const char *kind, bool machine)
{
    std::string d = std::string(tt_prefix) + "/crypto";
    mkdir(d.c_str(), 0700);
    d += std::string("/") + kind; mkdir(d.c_str(), 0700);
    d += machine ? "/machine" : "/user"; mkdir(d.c_str(), 0700);
    return d;
}
std::string hex_name(const std::string &s) { static const char hx[] = "0123456789abcdef"; std::string o; for (unsigned char c : s) { o += hx[c >> 4]; o += hx[c & 15]; } return o; }
static std::string unhex_name(const std::string &h)
{
    std::string o;
    for (size_t i = 0; i + 1 < h.size(); i += 2) { auto v = [](char c) { return c <= '9' ? c - '0' : c - 'a' + 10; }; o += (char)(v(h[i]) << 4 | v(h[i + 1])); }
    return o;
}
bool pkey_store_file(const std::string &path, EVP_PKEY *k, DWORD flags)
{
    PKCS8_PRIV_KEY_INFO *p8 = EVP_PKEY2PKCS8(k);
    if (!p8) return false;
    unsigned char *der = NULL; int l = i2d_PKCS8_PRIV_KEY_INFO(p8, &der);
    PKCS8_PRIV_KEY_INFO_free(p8);
    if (l <= 0) return false;
    std::vector<BYTE> sealed;
    bool ok = dpapi_seal(der, (size_t)l, sealed);
    OPENSSL_cleanse(der, (size_t)l); OPENSSL_free(der);
    if (!ok) return false;
    size_t slash = path.rfind('/');
    if (slash != std::string::npos) mkdir(path.substr(0, slash).c_str(), 0700);
    std::string tmp = path + ".tmp";
    int fd = open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) return false;
    ok = write(fd, &flags, 4) == 4 && write(fd, sealed.data(), sealed.size()) == (ssize_t)sealed.size();
    close(fd);
    return ok && !rename(tmp.c_str(), path.c_str());
}
EVP_PKEY *pkey_load_file(const std::string &path, DWORD *flags)
{
    int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return nullptr;
    std::vector<BYTE> f; BYTE buf[4096]; ssize_t r;
    while ((r = read(fd, buf, sizeof buf)) > 0) f.insert(f.end(), buf, buf + r);
    close(fd);
    if (f.size() < 4) return nullptr;
    if (flags) memcpy(flags, f.data(), 4);
    std::vector<BYTE> der;
    if (!dpapi_open(f.data() + 4, f.size() - 4, der)) return nullptr;
    const unsigned char *p = der.data();
    PKCS8_PRIV_KEY_INFO *p8 = d2i_PKCS8_PRIV_KEY_INFO(NULL, &p, (long)der.size());
    OPENSSL_cleanse(der.data(), der.size());
    EVP_PKEY *k = p8 ? EVP_PKCS82PKEY(p8) : nullptr;
    PKCS8_PRIV_KEY_INFO_free(p8);
    return k;
}
std::vector<BYTE> rsa_pubkeyblob(EVP_PKEY *k, DWORD algid)
{
    DWORD bits = rsa_bits(k);
    std::vector<BYTE> b = blob_header(6 /* PUBLICKEYBLOB */, algid, 0x31415352, bits, rsa_pubexp(k));
    std::vector<BYTE> n = bn_le(k, OSSL_PKEY_PARAM_RSA_N, (bits + 7) / 8);
    b.insert(b.end(), n.begin(), n.end());
    return b;
}
EVP_PKEY *rsa_from_pubkeyblob(const BYTE *d, size_t n)
{
    if (n < 20) return nullptr;
    DWORD magic, bits, exp; memcpy(&magic, d + 8, 4); memcpy(&bits, d + 12, 4); memcpy(&exp, d + 16, 4);
    if ((magic != 0x31415352 && magic != 0x32415352) || bits < 8 || bits > 16384) return nullptr;
    size_t ml = ((size_t)bits + 7) / 8;
    if (20 + ml > n) return nullptr;
    std::vector<BYTE> N = rev(d + 20, ml);
    BYTE E[4] = { (BYTE)(exp >> 24), (BYTE)(exp >> 16), (BYTE)(exp >> 8), (BYTE)exp };
    return rsa_from(E, 4, N.data(), (ULONG)ml, nullptr, 0, nullptr, 0);
}
bool capi_is_prov(ULONG_PTR h) { return (bool)as_prov(h); }
EVP_PKEY *capi_prov_key(ULONG_PTR h, DWORD spec, bool *exportable)
{
    auto p = as_prov(h);
    if (!p || (spec != 1 && spec != 2)) return nullptr;
    tt::ScopedLock l(p->lock);
    if (p->keys[spec]) EVP_PKEY_up_ref(p->keys[spec]);
    if (exportable) *exportable = p->keys[spec] && p->exportable[spec];
    return p->keys[spec];
}
EVP_PKEY *capi_key_pkey(ULONG_PTR h, bool *exportable)
{
    auto k = as_ckey(h);
    if (!k || !k->pk) return nullptr;
    EVP_PKEY_up_ref(k->pk);
    if (exportable) *exportable = k->flags & CRYPT_EXPORTABLE_;
    return k->pk;
}
bool capi_import_pkey(ULONG_PTR h, EVP_PKEY *k, DWORD spec, bool exportable, DWORD *err)
{
    auto p = as_prov(h);
    if (!p) { *err = ERROR_INVALID_HANDLE; return false; }
    return store_pair(p.get(), spec == 2 ? 2 : 1, k, exportable, err);
}
EVP_PKEY *capi_container_key(const std::string &container, DWORD spec, bool machine, DWORD *err)
{
    capi_prov p; p.container = container; p.machine = machine;
    std::string f = key_file(&p, spec == 2 ? 2 : 1);
    DWORD fl;
    EVP_PKEY *k = pkey_load_file(f, &fl);
    if (!k) *err = dir_exists(container_dir(container, machine)) ? NTE_NO_KEY__ : NTE_BAD_KEYSET__;
    return k;
}
}

/* ---- providers ---- */
static BOOL acquire(ULONG_PTR *out, const std::string *cont, const std::string *provname, DWORD type, DWORD flags)
{
    if (!type || type >= 1000) return fail(NTE_BAD_PROV_TYPE__);
    bool del = (flags & CRYPT_DELETEKEYSET_) != 0;
    if (!del) {
        if (!out || !tt_mem_writable(out, sizeof(ULONG_PTR))) return fail(ERROR_INVALID_PARAMETER);
    } else if (out) {
        if (!tt_mem_writable(out, sizeof(ULONG_PTR))) return fail(ERROR_INVALID_PARAMETER);
    }
    if (flags & ~(CRYPT_VERIFYCONTEXT_ | CRYPT_NEWKEYSET_ | CRYPT_DELETEKEYSET_ | CRYPT_MACHINE_KEYSET_ | CRYPT_SILENT_ | CRYPT_DEFAULT_CONTAINER_OPTIONAL_)) return fail(NTE_BAD_FLAGS);
    DWORD vc = flags & CRYPT_VERIFYCONTEXT_;
    if (vc && vc != CRYPT_VERIFYCONTEXT_) return fail(NTE_BAD_FLAGS);
    if ((flags & CRYPT_NEWKEYSET_) && del) return fail(NTE_BAD_FLAGS);
    std::string name;
    if (provname && !provname->empty()) {
        bool known = false;
        for (auto &pn : prov_names) if (!strcasecmp(pn.name, provname->c_str())) {
            known = true; name = pn.name;
            if (pn.type != type && !(pn.type == 1 && (type == 1 || type == 24)) && !(pn.type == 24 && type == 1)) return fail(NTE_PROV_TYPE_NO_MATCH__);
            break;
        }
        if (!known) return fail(NTE_KEYSET_NOT_DEF__);
    } else {
        /* Win11 has no default for PROV_RSA_SIG (no Defaults\Provider Types\Type 002) */
        if (type != 2) for (auto &pt : prov_types) if (pt.type == type) { name = pt.def_prov; break; }
        if (name.empty()) return fail(0x80090017 /* NTE_PROV_TYPE_NOT_DEF */);
    }
    if (out) { ULONG_PTR z = 0; memcpy(out, &z, sizeof z); }   /* the provider and its type resolved: cleared from here on */
    bool machine = flags & CRYPT_MACHINE_KEYSET_;
    if ((flags & CRYPT_VERIFYCONTEXT_) == CRYPT_VERIFYCONTEXT_) {   /* the common case: no container, no file system */
        if (flags & CRYPT_DELETEKEYSET_) return fail(NTE_BAD_FLAGS);
        if (cont && !cont->empty()) return fail(NTE_BAD_FLAGS);
        capi_prov *p = new capi_prov();
        p->base = name == "Microsoft Base Cryptographic Provider v1.0";
        p->enhanced = name == "Microsoft Enhanced Cryptographic Provider v1.0";
        p->name = name; p->type = type; p->machine = machine; p->vc = true;
        ULONG_PTR h = (ULONG_PTR)capi_reg(p);
        memcpy(out, &h, sizeof h);
        tt_set_last_error(0);
        return TRUE;
    }
    bool want_default = !cont || cont->empty();
    std::string container = want_default ? user_container() : *cont;
    std::string dir = container_dir(container, machine);
    if (del) {
        if (!dir_exists(dir)) return fail(NTE_BAD_KEYSET__);
        rm_tree(dir);
        tt_set_last_error(0);
        return TRUE;
    }
    bool opt_no_container = false;
    if (flags & CRYPT_NEWKEYSET_) {
        if (mkdir(dir.c_str(), 0700)) return fail(errno == EEXIST ? NTE_EXISTS__ : NTE_PERM__);
        if (is_long_container(container)) {
            std::string tmp = dir + "/name.tmp";
            int nfd = open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
            if (nfd >= 0) {
                size_t off = 0;
                bool wok = true;
                while (off < container.size()) {
                    ssize_t w = write(nfd, container.data() + off, container.size() - off);
                    if (w <= 0) {
                        if (w < 0 && errno == EINTR) continue;
                        wok = false;
                        break;
                    }
                    off += (size_t)w;
                }
                close(nfd);
                if (!wok || rename(tmp.c_str(), (dir + "/name").c_str()) != 0) unlink(tmp.c_str());
            }
        }
    } else if (!dir_exists(dir)) {
        if ((flags & CRYPT_DEFAULT_CONTAINER_OPTIONAL_) && want_default) opt_no_container = true;
        else return fail(NTE_BAD_KEYSET__);
    }
    capi_prov *p = new capi_prov();
    p->verify = opt_no_container; p->machine = machine; p->container = opt_no_container ? "" : container; p->name = name; p->type = type;
    p->base = name == "Microsoft Base Cryptographic Provider v1.0";
    p->enhanced = name == "Microsoft Enhanced Cryptographic Provider v1.0";
    if (!opt_no_container) load_keys(p);
    ULONG_PTR h = (ULONG_PTR)capi_reg(p);
    memcpy(out, &h, sizeof h);
    tt_set_last_error(0);
    return TRUE;
}
static WINAPI BOOL tt_CryptAcquireContextW(ULONG_PTR *out, const WCHAR *cont, const WCHAR *prov, DWORD type, DWORD flags)
{
    std::string c, pn;
    if (cont) {
        size_t len = 0;
        if (!tt_safe_wcsnlen(cont, 4096, &len) || len >= 4096) return fail(ERROR_INVALID_PARAMETER);
        std::vector<WCHAR> tmp(len + 1, 0);
        if (len) memcpy(tmp.data(), cont, len * sizeof(WCHAR));
        c = cr::w2u(tmp.data());
    }
    if (prov) {
        size_t len = 0;
        if (!tt_safe_wcsnlen(prov, 512, &len) || len >= 512) return fail(ERROR_INVALID_PARAMETER);
        std::vector<WCHAR> tmp(len + 1, 0);
        if (len) memcpy(tmp.data(), prov, len * sizeof(WCHAR));
        pn = cr::w2u(tmp.data());
    }
    return acquire(out, cont ? &c : nullptr, prov ? &pn : nullptr, type, flags);
}
static WINAPI BOOL tt_CryptAcquireContextA(ULONG_PTR *out, const char *cont, const char *prov, DWORD type, DWORD flags)
{
    std::string c, pn;
    if (cont) {
        size_t len = 0;
        if (!tt_safe_strnlen(cont, 1, 4096, &len) || len >= 4096) return fail(ERROR_INVALID_PARAMETER);
        if (len) {
            std::vector<WCHAR> w = acp_to_w(cont, len);
            c = cr::w2u(w.data());
        }
    }
    if (prov) {
        size_t len = 0;
        if (!tt_safe_strnlen(prov, 1, 512, &len) || len >= 512) return fail(ERROR_INVALID_PARAMETER);
        if (len) {
            std::vector<WCHAR> w = acp_to_w(prov, len);
            pn = cr::w2u(w.data());
        }
    }
    return acquire(out, cont ? &c : nullptr, prov ? &pn : nullptr, type, flags);
}
static WINAPI BOOL tt_CryptReleaseContext(ULONG_PTR h, DWORD flags)
{
    /* flags are an error, but the context is released all the same (Windows) */
    if (!capi_release_prov(h, ERROR_INVALID_PARAMETER)) return FALSE;
    return flags ? fail(NTE_BAD_FLAGS) : TRUE;
}
namespace {
/* names fit PROV_ENUMALGS(_EX): szName[20], szLongName[40] with the NUL (bug: long names up to 43
 * bytes overran szLongName and came back without a NUL) */
struct alg_row { DWORD algid, def, min, max, protocols; const char *name, *longname; };
const alg_row algs[] = {
    { 0x6602, 128, 40, 128, 0, "RC2", "RSA Data Security's RC2" }, { 0x6801, 128, 40, 128, 0, "RC4", "RSA Data Security's RC4" },
    { 0x6601, 56, 56, 56, 0, "DES", "Data Encryption Standard (DES)" }, { 0x6609, 112, 112, 112, 0, "3DES TWO KEY", "Two Key Triple DES" },
    { 0x6603, 168, 168, 168, 0, "3DES", "Three Key Triple DES" }, { 0x8004, 160, 160, 160, 0, "SHA-1", "Secure Hash Algorithm (SHA-1)" },
    { 0x8003, 128, 128, 128, 0, "MD5", "Message Digest 5 (MD5)" }, { 0x800c, 256, 256, 256, 0, "SHA-256", "Secure Hash Algorithm (SHA-256)" },
    { 0x800d, 384, 384, 384, 0, "SHA-384", "Secure Hash Algorithm (SHA-384)" }, { 0x800e, 512, 512, 512, 0, "SHA-512", "Secure Hash Algorithm (SHA-512)" },
    { 0x8009, 0, 0, 0, 0, "HMAC", "Hugo's MAC (HMAC)" }, { 0x2400, 1024, 384, 16384, 0x30, "RSA_SIGN", "RSA Signature" },
    { 0xA400, 1024, 384, 16384, 0x30, "RSA_KEYX", "RSA Key Exchange" }, { 0x660e, 128, 128, 128, 0, "AES 128", "Advanced Encryption Standard (AES-128)" },
    { 0x660f, 192, 192, 192, 0, "AES 192", "Advanced Encryption Standard (AES-192)" }, { 0x6610, 256, 256, 256, 0, "AES 256", "Advanced Encryption Standard (AES-256)" },
};
thread_local size_t enum_alg_pos, enum_cont_pos;
}
static WINAPI BOOL tt_CryptGetProvParam(ULONG_PTR h, DWORD param, BYTE *out, DWORD *len, DWORD flags)
{
    auto p = as_prov(h);
    if (!p) return fail(ERROR_INVALID_PARAMETER);
    if (!len || !tt_mem_writable(len, sizeof *len)) return fail(ERROR_INVALID_PARAMETER);
    auto put = [&](const void *v, DWORD n) { return put_param(v, n, out, len); };
    switch (param) {
    case 4: return put(p->name.c_str(), (DWORD)p->name.size() + 1);                               /* PP_NAME */
    case 6: {                                                                                       /* PP_CONTAINER */
        if (p->verify) return fail(p->vc ? NTE_BAD_TYPE : NTE_BAD_KEYSET__);
        return put(p->container.c_str(), (DWORD)p->container.size() + 1);
    }
    case 36: {                                                                                      /* PP_UNIQUE_CONTAINER */
        if (p->vc) return put("", 1);   /* a verify context's is empty (Win11) */
        if (p->verify) return fail(NTE_BAD_KEYSET__);
        std::string lc = p->container;
        for (char &ch : lc) if (ch >= 'A' && ch <= 'Z') ch = (char)(ch + 32);
        unsigned char dig[16] = {}; unsigned dl = 0;
        EVP_Digest(lc.c_str(), lc.size() + 1, dig, &dl, EVP_md5(), NULL);
        uint32_t w[4]; memcpy(w, dig, 16);
        char uniq[256];
        snprintf(uniq, sizeof uniq, "%08x%08x%08x%08x", w[0], w[1], w[2], w[3]);
        typedef LONG (WINAPI *ro_t)(HANDLE, const char *, DWORD, DWORD, HANDLE *);
        typedef LONG (WINAPI *rq_t)(HANDLE, const char *, DWORD *, DWORD *, BYTE *, DWORD *);
        typedef LONG (WINAPI *rc_t)(HANDLE);
        auto ropen = (ro_t)tt_builtin_lookup("advapi32", "RegOpenKeyExA");
        auto rquery = (rq_t)tt_builtin_lookup("advapi32", "RegQueryValueExA");
        auto rclose = (rc_t)tt_builtin_lookup("advapi32", "RegCloseKey");
        HANDLE hk = nullptr;
        char guid[128] = {}; DWORD gsz = sizeof guid;
        if (ropen && rquery && rclose &&
            ropen((HANDLE)(LONG_PTR)(int)0x80000002, "Software\\Microsoft\\Cryptography", 0, 0x20119, &hk) == 0 && hk) {
            if (rquery(hk, "MachineGuid", nullptr, nullptr, (BYTE *)guid, &gsz) == 0 && guid[0]) {
                guid[sizeof(guid) - 1] = 0;
                std::string full = std::string(uniq) + "_" + guid;
                rclose(hk);
                return put(full.c_str(), (DWORD)full.size() + 1);
            }
            rclose(hk);
        }
        return put(p->container.c_str(), (DWORD)p->container.size() + 1);
    }
    case 16: return put(&p->type, 4);                                                               /* PP_PROVTYPE */
    case 17: { DWORD v = 1 /* CRYPT_SEC_DESCR */; return put(&v, 4); }                              /* PP_KEYSTORAGE */
    case 39: { DWORD v = (p->type == 2 || p->type == 3) ? AT_SIGNATURE_ : (AT_KEYEXCHANGE_ | AT_SIGNATURE_); return put(&v, 4); } /* PP_KEYSPEC */
    case 27: { DWORD v = p->machine ? CRYPT_MACHINE_KEYSET_ : 0; return put(&v, 4); }               /* PP_KEYSET_TYPE */
    case 40: *len = 0; return TRUE;                                                                 /* PP_ENUMEX_SIGNING_PROT: none */
    case 1: case 22: {                                                                              /* PP_ENUMALGS, PP_ENUMALGS_EX */
        if (flags & 1 /* CRYPT_FIRST */) enum_alg_pos = 0;
        if (enum_alg_pos >= sizeof algs / sizeof algs[0]) return fail(ERROR_NO_MORE_ITEMS);
        const alg_row &a = algs[enum_alg_pos];
        BYTE b[96] = {}; DWORD n;
        if (param == 1) {
            memcpy(b, &a.algid, 4); memcpy(b + 4, &a.def, 4); DWORD nl = (DWORD)strlen(a.name) + 1; memcpy(b + 8, &nl, 4); memcpy(b + 12, a.name, nl);
            n = 12 + 20;
        } else {
            DWORD v[5] = { a.algid, a.def, a.min, a.max, a.protocols }, nl = (DWORD)strlen(a.name) + 1, ll = (DWORD)strlen(a.longname) + 1;
            memcpy(b, v, 20); memcpy(b + 20, &nl, 4); memcpy(b + 24, a.name, nl); memcpy(b + 44, &ll, 4); memcpy(b + 48, a.longname, ll);
            n = 48 + 40;
        }
        BOOL r = put(b, n);
        if (r && out) enum_alg_pos++;
        return r;
    }
    case 2: {                                                                                       /* PP_ENUMCONTAINERS */
        if (flags & 1) enum_cont_pos = 0;
        std::vector<std::string> names;
        std::string base = cr::key_dir("capi", p->machine);
        if (DIR *d = opendir(base.c_str())) {
            while (dirent *e = readdir(d)) {
                if (e->d_name[0] == '.') continue;
                if (!strncmp(e->d_name, "h_", 2)) {
                    int nfd = open((base + "/" + e->d_name + "/name").c_str(), O_RDONLY | O_CLOEXEC);
                    if (nfd >= 0) {
                        std::string nm; char buf[512];
                        for (;;) {
                            ssize_t r = read(nfd, buf, sizeof buf);
                            if (r < 0) { if (errno == EINTR) continue; break; }
                            if (r == 0) break;
                            nm.append(buf, (size_t)r);
                        }
                        close(nfd);
                        if (!nm.empty()) names.push_back(std::move(nm));
                    }
                } else {
                    names.push_back(cr::unhex_name(e->d_name));
                }
            }
            closedir(d);
        }
        std::sort(names.begin(), names.end());
        DWORD maxl = 1; for (auto &x : names) maxl = std::max(maxl, (DWORD)x.size() + 1);
        if (enum_cont_pos >= names.size()) return fail(ERROR_NO_MORE_ITEMS);
        if (!out) { *len = std::max<DWORD>(maxl, 261 /* MAX_PATH + 1 */); return TRUE; }
        const std::string &nm = names[enum_cont_pos];
        if (*len < nm.size() + 1) { *len = std::max<DWORD>(maxl, 261); return fail(ERROR_MORE_DATA); }
        if (!tt_mem_writable(out, nm.size() + 1)) return fail(ERROR_INVALID_PARAMETER);
        memcpy(out, nm.c_str(), nm.size() + 1);
        enum_cont_pos++;
        return TRUE;
    }
    case 8: {   /* PP_KEYSET_SEC_DESCR: minimal self-relative SD with Builtin Administrators owner (S-1-5-32-544) */
        if (!(flags & 0xF /* OWNER|GROUP|DACL|SACL_SECURITY_INFORMATION */)) return fail(NTE_BAD_FLAGS);
        static const BYTE sd[36] = {
            0x01, 0x00, 0x00, 0x80,                         /* Revision=1, Control=SE_SELF_RELATIVE (0x8000) */
            0x14, 0x00, 0x00, 0x00,                         /* Owner offset = 20 */
            0x00, 0x00, 0x00, 0x00,                         /* Group = 0 */
            0x00, 0x00, 0x00, 0x00,                         /* Sacl = 0 */
            0x00, 0x00, 0x00, 0x00,                         /* Dacl = 0 */
            0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, /* SID S-1-5-32-544 (16 bytes) */
            0x20, 0x00, 0x00, 0x00, 0x20, 0x02, 0x00, 0x00,
        };
        /* Win11 26100 rsaenh sets ERROR_INVALID_PARAMETER on PP_KEYSET_SEC_DESCR size query (advapi32:crypt:1306) */
        if (!out) { *len = sizeof sd; tt_set_last_error(ERROR_INVALID_PARAMETER); return TRUE; }
        if (*len < sizeof sd) { *len = sizeof sd; return fail(ERROR_INSUFFICIENT_BUFFER); }
        if (!tt_mem_writable(out, sizeof sd)) return fail(ERROR_INVALID_PARAMETER);
        memcpy(out, sd, sizeof sd);
        *len = sizeof sd;
        return TRUE;
    }
    case 34: case 35: { DWORD v = 8; return put(&v, 4); }                                          /* PP_SIG_KEYSIZE_INC / PP_KEYX_KEYSIZE_INC */
    default: return sym_CryptGetProvParam(h, param, out, len, flags);
    }
}
/* CryptSetProvParam: PP_CLIENT_HWND works without a handle; PINs, security descriptors and UI
 * prompts are accepted (no smart cards, no UI); PP_DELETEKEY removes the container's key pairs */
static WINAPI BOOL tt_CryptSetProvParam(ULONG_PTR h, DWORD param, const BYTE *data, DWORD flags)
{
    if (param == 1 /* PP_CLIENT_HWND */) return TRUE;
    auto p = as_prov(h);
    if (!p) return fail(ERROR_INVALID_PARAMETER);
    switch (param) {
    case 8:  /* PP_KEYSET_SEC_DESCR */ if (!data) return fail(ERROR_INVALID_PARAMETER); return TRUE;
    case 32: case 33: case 21: case 44:   /* PP_KEYEXCHANGE_PIN, PP_SIGNATURE_PIN, PP_UI_PROMPT, PP_PIN_PROMPT_STRING */
        if (flags) return fail(NTE_BAD_FLAGS);
        return TRUE;
    case 24: {   /* PP_DELETEKEY */
        if (p->verify) return fail(NTE_BAD_KEYSET__);
        tt::ScopedLock l(p->lock);
        for (DWORD spec : { AT_KEYEXCHANGE_, AT_SIGNATURE_ }) { if (p->keys[spec]) EVP_PKEY_free(p->keys[spec]); p->keys[spec] = nullptr; unlink(key_file(p.get(), spec).c_str()); }
        return TRUE;
    }
    case 38: /* PP_USE_HARDWARE_RNG */ return fail(NTE_BAD_TYPE);
    default: return fail(NTE_BAD_TYPE);
    }
}

/* ---- keys ---- */
static WINAPI BOOL tt_CryptGenKey(ULONG_PTR h, DWORD a, DWORD f, ULONG_PTR *out)
{
    auto p = as_prov(h);
    if (!p) return fail(ERROR_INVALID_PARAMETER);
    if (!out || !tt_mem_writable(out, sizeof(ULONG_PTR))) return fail(ERROR_INVALID_PARAMETER);
    if (a != AT_KEYEXCHANGE_ && a != AT_SIGNATURE_ && a != CALG_RSA_KEYX_ && a != CALG_RSA_SIGN_) return sym_CryptGenKey(h, a, f, out);
    ULONG_PTR z = 0; memcpy(out, &z, sizeof z);
    if ((f & 0xFFFFu) & ~0xC05Fu) return fail(NTE_BAD_FLAGS);
    unsigned bits = f >> 16;
    if (!bits) bits = p->base ? 512 : 1024;
    if (bits < 384 || bits > 16384 || bits % 8) return fail(NTE_BAD_FLAGS);
    EVP_PKEY *k = EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t)bits);
    if (!k) return fail(NTE_FAIL_);
    DWORD spec = spec_of_alg(a), err = 0;
    if (!store_pair(p.get(), spec, k, f & CRYPT_EXPORTABLE_, &err)) { EVP_PKEY_free(k); return fail(err); }
    ULONG_PTR kh = (ULONG_PTR)rsa_key(k, spec == AT_SIGNATURE_ ? CALG_RSA_SIGN_ : CALG_RSA_KEYX_, f & 0xFFFF, p.get());
    memcpy(out, &kh, sizeof kh);
    EVP_PKEY_free(k);
    return TRUE;
}
static WINAPI BOOL tt_CryptGetUserKey(ULONG_PTR h, DWORD spec, ULONG_PTR *out)
{
    auto p = as_prov(h);
    if (out && !tt_mem_writable(out, sizeof *out)) return fail(ERROR_INVALID_PARAMETER);
    if (out) *out = 0;
    if (!p) return fail(ERROR_INVALID_PARAMETER);
    if (!out) return fail(ERROR_INVALID_PARAMETER);
    if (spec != AT_KEYEXCHANGE_ && spec != AT_SIGNATURE_) return fail(NTE_BAD_KEY);
    EVP_PKEY *pk = nullptr;
    bool exp = false;
    {
        tt::ScopedLock l(p->lock);
        if (!p->keys[spec]) return fail(NTE_NO_KEY__);
        pk = p->keys[spec];
        EVP_PKEY_up_ref(pk);
        exp = p->exportable[spec];
    }
    *out = (ULONG_PTR)rsa_key(pk, spec == AT_SIGNATURE_ ? CALG_RSA_SIGN_ : CALG_RSA_KEYX_, exp ? CRYPT_EXPORTABLE_ : 0, p.get());
    EVP_PKEY_free(pk);
    return TRUE;
}
static WINAPI BOOL tt_CryptDuplicateKey(ULONG_PTR kk, DWORD *res, DWORD flags, ULONG_PTR *out)
{
    if (out && tt_mem_writable(out, sizeof *out)) *out = 0;
    auto k = as_ckey(kk);
    if (!k) return fail(ERROR_INVALID_PARAMETER);
    if (res || flags) return fail(ERROR_INVALID_PARAMETER);
    if (!out || !tt_mem_writable(out, sizeof *out)) return fail(ERROR_INVALID_PARAMETER);
    capi_key *n = capi_reg(k->clone());
    *out = (ULONG_PTR)n;
    return TRUE;
}
static WINAPI BOOL tt_CryptDestroyKey(ULONG_PTR k) { return sym_CryptDestroyKey(k); }
static WINAPI BOOL tt_CryptImportKey(ULONG_PTR h, const BYTE *data, DWORD len, ULONG_PTR pub, DWORD flags, ULONG_PTR *out)
{
    if (!out || !tt_mem_writable(out, sizeof *out)) return fail(ERROR_INVALID_PARAMETER);
    *out = 0;
    auto p = as_prov(h);
    if (!p || !data) return fail(ERROR_INVALID_PARAMETER);
    if (len < 8) return fail(NTE_BAD_DATA_);
    if (!tt_mem_readable(data, len)) return fail(ERROR_INVALID_PARAMETER);
    if (data[1] != 2 && data[1] != 3) return fail(NTE_BAD_VER__);
    DWORD algid; memcpy(&algid, data + 4, 4);
    switch (data[0]) {
    case 6: {   /* PUBLICKEYBLOB */
        if (algid != CALG_RSA_KEYX_ && algid != CALG_RSA_SIGN_) return fail(NTE_BAD_ALGID);
        EVP_PKEY *k = cr::rsa_from_pubkeyblob(data, len);
        if (!k) return fail(NTE_BAD_DATA_);
        *out = (ULONG_PTR)rsa_key(k, algid, flags, p.get());
        EVP_PKEY_free(k);
        return TRUE;
    }
    case 7: {   /* PRIVATEKEYBLOB: into the container */
        if (pub) return fail(as_ckey(pub) ? NTE_BAD_KEY : (HRESULT)ERROR_INVALID_PARAMETER);   /* encrypted private blobs: not supported */
        if (algid != CALG_RSA_KEYX_ && algid != CALG_RSA_SIGN_) return fail(NTE_BAD_ALGID);
        DWORD err = 0;
        EVP_PKEY *k = from_private_blob(data, len, &err);
        if (!k) {
            /* Windows rsaenh accepts RSA keys with pubexp == 1, which OpenSSL rejects. */
            if (len >= 20) {
                DWORD magic = 0, bits = 0, exp = 0;
                memcpy(&magic, data + 8, 4); memcpy(&bits, data + 12, 4); memcpy(&exp, data + 16, 4);
                if (magic == 0x32415352 && bits >= 8 && bits <= 16384 && (bits % 8) == 0 && exp == 1) {
                    size_t ml = (size_t)bits / 8, hl = (ml + 1) / 2;
                    if (20 + 2 * ml + 5 * hl <= len) {
                        capi_key *rk = new (std::nothrow) capi_key();
                        if (!rk) return fail(ERROR_NOT_ENOUGH_MEMORY);
                        rk->algid = algid; rk->flags = flags; rk->orig_bitlen = bits; rk->prov_id = p->id;
                        rk->raw_rsa_priv_blob.assign(data, data + 20 + 2 * ml + 5 * hl);
                        *out = (ULONG_PTR)capi_reg(rk);
                        return TRUE;
                    }
                }
            }
            return fail(err);
        }
        DWORD spec = spec_of_alg(algid);
        if (!store_pair(p.get(), spec, k, flags & CRYPT_EXPORTABLE_, &err)) { EVP_PKEY_free(k); return fail(err); }
        *out = (ULONG_PTR)rsa_key(k, algid, flags, p.get());
        EVP_PKEY_free(k);
        return TRUE;
    }
    case 1: {   /* SIMPLEBLOB: a session key encrypted with an exchange key */
        if (len < 12) return fail(NTE_BAD_DATA_);
        auto x = pub ? as_ckey(pub) : capi_ref<capi_key>();
        if (pub && !x) return fail(ERROR_INVALID_PARAMETER);
        EVP_PKEY *kx = nullptr;
        if (x) {
            kx = x->pk;
            if (kx) EVP_PKEY_up_ref(kx);
        } else {
            tt::ScopedLock l(p->lock);
            kx = p->keys[AT_KEYEXCHANGE_];
            if (kx) EVP_PKEY_up_ref(kx);
        }
        if (!kx || !has_private(kx)) { if (kx) EVP_PKEY_free(kx); return fail(NTE_NO_KEY__); }
        DWORD ml = (rsa_bits(kx) + 7) / 8;
        if (len < 12 + ml) { EVP_PKEY_free(kx); return fail(NTE_BAD_DATA_); }
        std::vector<BYTE> enc = rev(data + 12, ml), key;
        bool ok = rsa_op(kx, false, flags & 0x40 /* CRYPT_OAEP */, enc.data(), enc.size(), key);
        EVP_PKEY_free(kx);
        if (!ok) return fail(NTE_BAD_DATA_);
        if (algid == 0x4C06 /* CALG_TLS1_MASTER */ || algid == 0x4C01 /* CALG_SSL3_MASTER */) {
            capi_key *mk = new (std::nothrow) capi_key();
            if (!mk) { OPENSSL_cleanse(key.data(), key.size()); return fail(ERROR_NOT_ENOUGH_MEMORY); }
            mk->algid = algid; mk->flags = flags; mk->prov_id = p->id;
            mk->key.assign(key.begin(), key.end());
            OPENSSL_cleanse(key.data(), key.size());
            *out = (ULONG_PTR)capi_reg(mk);
            return TRUE;
        }
        if (algid == CALG_AES_) algid = key.size() == 16 ? CALG_AES_128_ : key.size() == 24 ? CALG_AES_192_ : CALG_AES_256_;
        if (!sym_alg(algid)) { OPENSSL_cleanse(key.data(), key.size()); return fail(NTE_BAD_ALGID); }
        *out = (ULONG_PTR)sym_new(algid, key.data(), (unsigned)key.size(), flags, nullptr, p.get());
        OPENSSL_cleanse(key.data(), key.size());
        return TRUE;
    }
    default: return sym_CryptImportKey(h, data, len, pub, flags, out);
    }
}
static WINAPI BOOL tt_CryptExportKey(ULONG_PTR kk, ULONG_PTR e, DWORD type, DWORD flags, BYTE *d, DWORD *l)
{
    auto k = as_ckey(kk);
    if (!k) return fail(ERROR_INVALID_PARAMETER);
    if (!l || !tt_mem_writable(l, sizeof *l)) return fail(ERROR_INVALID_PARAMETER);
    if (e && !as_ckey(e)) return fail(ERROR_INVALID_PARAMETER);
    if (!k->raw_rsa_priv_blob.empty()) {
        if (type == 6 /* PUBLICKEYBLOB */) {
            if (e) return fail(NTE_BAD_KEY);
            size_t ml = (size_t)k->orig_bitlen / 8;
            if (20 + ml > k->raw_rsa_priv_blob.size()) return fail(NTE_BAD_KEY);
            std::vector<BYTE> pb(k->raw_rsa_priv_blob.begin(), k->raw_rsa_priv_blob.begin() + 20 + ml);
            pb[0] = 6;
            DWORD pub_magic = 0x31415352;
            memcpy(&pb[8], &pub_magic, 4);
            return put_param(pb.data(), (DWORD)pb.size(), d, l);
        }
        if (type == 7 /* PRIVATEKEYBLOB */) {
            if (e) return fail(NTE_BAD_KEY);
            if (!(k->flags & CRYPT_EXPORTABLE_)) return fail(NTE_BAD_KEY_STATE_);
            return put_param(k->raw_rsa_priv_blob.data(), (DWORD)k->raw_rsa_priv_blob.size(), d, l);
        }
        return fail(NTE_BAD_TYPE);
    }
    if (k->pk) {
        std::vector<BYTE> b;
        if (type == 6 /* PUBLICKEYBLOB */) { if (e) return fail(NTE_BAD_KEY); b = cr::rsa_pubkeyblob(k->pk, k->algid); }
        else if (type == 7 /* PRIVATEKEYBLOB */) {
            if (e) return fail(NTE_BAD_KEY);
            if (!has_private(k->pk)) return fail(NTE_BAD_KEY_STATE_);
            if (!(k->flags & CRYPT_EXPORTABLE_)) return fail(NTE_BAD_KEY_STATE_);
            b = private_blob(k->pk, k->algid);
        } else return fail(NTE_BAD_TYPE);
        BOOL r = put_param(b.data(), (DWORD)b.size(), d, l);
        OPENSSL_cleanse(b.data(), b.size());
        return r;
    }
    if (type == 1 /* SIMPLEBLOB */) {
        if (!e) return fail(NTE_NO_KEY__);   /* no exchange key named (rsaenh) */
        auto x = as_ckey(e);
        if (!x || !x->pk) return fail(NTE_BAD_KEY);
        if (!sym_alg(k->algid)) return fail(NTE_BAD_KEY);
        DWORD ml = (rsa_bits(x->pk) + 7) / 8, need = 12 + ml;
        if (!d) { *l = need; return TRUE; }
        if (*l < need) { *l = need; return fail(ERROR_MORE_DATA); }
        if (!tt_mem_writable(d, need)) return fail(ERROR_INVALID_PARAMETER);
        std::vector<BYTE> enc;
        if (!rsa_op(x->pk, true, flags & 0x40, k->key.data(), k->key.size(), enc) || enc.size() != ml) return fail(NTE_BAD_KEY);
        d[0] = 1; d[1] = 2; d[2] = d[3] = 0;
        memcpy(d + 4, &k->algid, 4); DWORD xa = CALG_RSA_KEYX_; memcpy(d + 8, &xa, 4);
        std::vector<BYTE> r = rev(enc.data(), enc.size()); memcpy(d + 12, r.data(), ml);
        *l = need;
        return TRUE;
    }
    return sym_CryptExportKey(kk, e, type, flags, d, l);
}
static WINAPI BOOL tt_CryptGetKeyParam(ULONG_PTR kk, DWORD param, BYTE *d, DWORD *l, DWORD f)
{
    auto k = as_ckey(kk);
    if (!k) return fail(ERROR_INVALID_PARAMETER);
    if (!l || !tt_mem_writable(l, sizeof *l)) return fail(ERROR_INVALID_PARAMETER);
    if (f) return fail(NTE_BAD_FLAGS);
    if (!k->pk && k->raw_rsa_priv_blob.empty()) return sym_CryptGetKeyParam(kk, param, d, l, f);
    DWORD v;
    switch (param) {
    case 7: v = k->algid; break;                                          /* KP_ALGID */
    case 8: case 9: v = k->pk ? rsa_bits(k->pk) : k->orig_bitlen; break;  /* KP_BLOCKLEN, KP_KEYLEN */
    case 3: case 4: v = 0; break;                                         /* KP_PADDING, KP_MODE: 0 on RSA keys (Win11 26100) */
    case 6: v = 0x3B | ((k->flags & CRYPT_EXPORTABLE_) ? 4 : 0); break;   /* KP_PERMISSIONS */
    case 2: return fail(NTE_BAD_KEY);                                     /* KP_SALT: unsupported on RSA */
    default: return fail(NTE_BAD_TYPE);
    }
    return put_param(&v, 4, d, l);
}
static WINAPI BOOL tt_CryptEncrypt(ULONG_PTR kk, ULONG_PTR hh, BOOL fin, DWORD f, BYTE *d, DWORD *l, DWORD bl)
{
    auto k = as_ckey(kk);
    if (!k || !k->pk) return sym_CryptEncrypt(kk, hh, fin, f, d, l, bl);
    if (!l || !tt_mem_writable(l, sizeof *l)) return fail(ERROR_INVALID_PARAMETER);
    if (f & ~0x40u /* CRYPT_OAEP */) return fail(NTE_BAD_FLAGS);
    if (k->algid != CALG_RSA_KEYX_) return fail(NTE_BAD_KEY);
    if (!fin) return fail(NTE_BAD_DATA_);
    DWORD ml = (rsa_bits(k->pk) + 7) / 8;
    bool oaep = (f & 0x40) != 0;
    DWORD pad = oaep ? 42u : 11u;
    if (ml <= pad || *l > ml - pad) return fail(NTE_BAD_LEN_);
    if (!d) { *l = ml; return TRUE; }
    if (bl < ml) { *l = ml; return fail(ERROR_MORE_DATA); }
    if (ml && !tt_mem_writable(d, ml)) return fail(ERROR_INVALID_PARAMETER);
    auto h = hh ? as_chash(hh) : capi_ref<capi_hash>();
    if (hh && !h) return fail(ERROR_INVALID_PARAMETER);
    if (hh) {
        if (!capi_start(h.get())) return fail(NTE_BAD_HASH);
        if (h->h.done) return fail(0x8009000C /* NTE_BAD_HASH_STATE */);
        if (!capi_hash_update(h.get(), d, *l)) return fail(NTE_BAD_HASH);
    }
    std::vector<BYTE> out;
    if (!rsa_op(k->pk, true, oaep, d, *l, out)) return fail(NTE_BAD_DATA_);
    std::vector<BYTE> r = rev(out.data(), out.size());
    memcpy(d, r.data(), r.size()); *l = (DWORD)r.size();
    return TRUE;
}
static WINAPI BOOL tt_CryptDecrypt(ULONG_PTR kk, ULONG_PTR hh, BOOL fin, DWORD f, BYTE *d, DWORD *l)
{
    auto k = as_ckey(kk);
    if (!k || !k->pk) return sym_CryptDecrypt(kk, hh, fin, f, d, l);
    if (!l || !tt_mem_writable(l, sizeof *l) || !d) return fail(ERROR_INVALID_PARAMETER);
    if (f & ~0x40u /* CRYPT_OAEP */) return fail(NTE_BAD_FLAGS);
    auto h = hh ? as_chash(hh) : capi_ref<capi_hash>();
    if (hh && !h) return fail(ERROR_INVALID_PARAMETER);
    if (hh) {
        if (!capi_start(h.get())) return fail(NTE_BAD_HASH);
        if (h->h.done) return fail(0x8009000C /* NTE_BAD_HASH_STATE */);
    }
    if (k->algid != CALG_RSA_KEYX_ || !has_private(k->pk)) return fail(NTE_BAD_KEY);
    if (!fin) return fail(NTE_BAD_DATA_);
    if (*l != (rsa_bits(k->pk) + 7) / 8) return fail(NTE_BAD_DATA_);
    if (*l && !tt_mem_writable(d, *l)) return fail(ERROR_INVALID_PARAMETER);
    std::vector<BYTE> in = rev(d, *l), out;
    if (!rsa_op(k->pk, false, f & 0x40, in.data(), in.size(), out)) {
        if (f & 0x40) { *l = 0; return fail(31 /* ERROR_GEN_FAILURE */); }
        return fail(NTE_BAD_DATA_);
    }
    memcpy(d, out.data(), out.size()); *l = (DWORD)out.size();
    if (hh && (!capi_start(h.get()) || !capi_hash_update(h.get(), d, *l))) return fail(NTE_BAD_HASH);
    return TRUE;
}

/* ---- signatures ---- */
static BOOL sign_hash(ULONG_PTR hh, DWORD spec, DWORD flags, BYTE *sig, DWORD *l)
{
    auto h = as_chash(hh);
    if (!h) return fail(ERROR_INVALID_PARAMETER);
    if (!l || !tt_mem_writable(l, sizeof *l)) return fail(ERROR_INVALID_PARAMETER);
    if (flags & ~(0x1 /* CRYPT_NOHASHOID */ | 0x8 /* CRYPT_X931_FORMAT */)) return fail(NTE_BAD_FLAGS);
    if (spec != AT_KEYEXCHANGE_ && spec != AT_SIGNATURE_) return fail(NTE_BAD_ALGID);
    capi_prov *p = h->prov;
    EVP_PKEY *k = nullptr;
    if (p) { tt::ScopedLock lk(p->lock); k = p->keys[spec]; if (k) EVP_PKEY_up_ref(k); }
    if (!k) return fail(NTE_NO_KEY__);
    DWORD ml = (rsa_bits(k) + 7) / 8;
    if (!sig) { EVP_PKEY_free(k); *l = ml; return TRUE; }
    if (*l < ml) { EVP_PKEY_free(k); *l = ml; return fail(ERROR_MORE_DATA); }
    if (ml && !tt_mem_writable(sig, ml)) { EVP_PKEY_free(k); return fail(ERROR_INVALID_PARAMETER); }
    if (h->algid == 0x8005 || !capi_start(h.get()) || !capi_hash_finish(h.get())) { EVP_PKEY_free(k); return fail(NTE_BAD_HASH); }
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new(k, NULL);
    size_t sl = ml;
    const unsigned char *dig_p = h->h.value; size_t dig_n = h->h.vlen;
    unsigned char md_di[34];
    bool manual_di = false;
    if ((h->h.is_md2 || h->algid == 0x8002 /* CALG_MD4 */) && !(flags & 1)) {
        static constexpr unsigned char pfx_md2[18] = { 0x30,0x20,0x30,0x0c,0x06,0x08,0x2a,0x86,0x48,0x86,0xf7,0x0d,0x02,0x02,0x05,0x00,0x04,0x10 };
        static constexpr unsigned char pfx_md4[18] = { 0x30,0x20,0x30,0x0c,0x06,0x08,0x2a,0x86,0x48,0x86,0xf7,0x0d,0x02,0x04,0x05,0x00,0x04,0x10 };
        memcpy(md_di, h->h.is_md2 ? pfx_md2 : pfx_md4, 18); memcpy(md_di + 18, h->h.value, 16);
        dig_p = md_di; dig_n = sizeof md_di;
        manual_di = true;
    }
    bool ok = c && EVP_PKEY_sign_init(c) > 0 && EVP_PKEY_CTX_set_rsa_padding(c, RSA_PKCS1_PADDING) > 0;
    if (ok && !(flags & 1) && !manual_di && h->algid != 0x8008 /* CALG_SSL3_SHAMD5 */)
        ok = h->h.type && EVP_PKEY_CTX_set_signature_md(c, h->h.type) > 0;
    std::vector<BYTE> out(ml);
    ok = ok && EVP_PKEY_sign(c, out.data(), &sl, dig_p, dig_n) > 0;
    EVP_PKEY_CTX_free(c); EVP_PKEY_free(k);
    if (!ok) return fail(NTE_BAD_HASH);
    std::vector<BYTE> r = rev(out.data(), sl);
    memcpy(sig, r.data(), sl); *l = (DWORD)sl;
    return TRUE;
}
static WINAPI BOOL tt_CryptSignHashW(ULONG_PTR h, DWORD spec, const WCHAR *desc, DWORD flags, BYTE *sig, DWORD *l) { (void)desc; return sign_hash(h, spec, flags, sig, l); }
static WINAPI BOOL tt_CryptSignHashA(ULONG_PTR h, DWORD spec, const char *desc, DWORD flags, BYTE *sig, DWORD *l) { (void)desc; return sign_hash(h, spec, flags, sig, l); }
static BOOL verify_sig(ULONG_PTR hh, const BYTE *sig, DWORD n, ULONG_PTR kk, DWORD flags)
{
    auto h = as_chash(hh);
    if (!h) return fail(ERROR_INVALID_PARAMETER);
    auto k = as_ckey(kk);
    if (!k) return fail(ERROR_INVALID_PARAMETER);
    if (!k->pk) return fail(NTE_BAD_KEY);
    if (!sig) return fail(ERROR_INVALID_PARAMETER);
    if (flags & ~(0x1 | 0x8)) return fail(NTE_BAD_FLAGS);
    if (n != (rsa_bits(k->pk) + 7) / 8) return fail(NTE_BAD_SIGNATURE__);
    if (n && !tt_mem_readable(sig, n)) return fail(ERROR_INVALID_PARAMETER);
    if (h->algid == 0x8005 || !capi_start(h.get()) || !capi_hash_finish(h.get())) return fail(NTE_BAD_HASH);
    std::vector<BYTE> s = rev(sig, n);
    auto try_verify = [&](const EVP_MD *md, const unsigned char *dp, size_t dn) -> bool {
        EVP_PKEY_CTX *c = EVP_PKEY_CTX_new(k->pk, NULL);
        bool ok = c && EVP_PKEY_verify_init(c) > 0 && EVP_PKEY_CTX_set_rsa_padding(c, RSA_PKCS1_PADDING) > 0;
        if (ok && md) ok = EVP_PKEY_CTX_set_signature_md(c, md) > 0;
        ok = ok && EVP_PKEY_verify(c, s.data(), s.size(), dp, dn) == 1;
        EVP_PKEY_CTX_free(c);
        return ok;
    };
    bool ok = false;
    if (!(flags & 1) && h->algid != 0x8008) {
        if (h->h.is_md2 || h->algid == 0x8002 /* CALG_MD4 */) {
            static constexpr unsigned char pfx_md2[18] = { 0x30,0x20,0x30,0x0c,0x06,0x08,0x2a,0x86,0x48,0x86,0xf7,0x0d,0x02,0x02,0x05,0x00,0x04,0x10 };
            static constexpr unsigned char pfx_md4[18] = { 0x30,0x20,0x30,0x0c,0x06,0x08,0x2a,0x86,0x48,0x86,0xf7,0x0d,0x02,0x04,0x05,0x00,0x04,0x10 };
            unsigned char md_di[34];
            memcpy(md_di, h->h.is_md2 ? pfx_md2 : pfx_md4, 18); memcpy(md_di + 18, h->h.value, 16);
            ok = try_verify(NULL, md_di, sizeof md_di);
        } else if (h->h.type) {
            ok = try_verify(h->h.type, h->h.value, h->h.vlen);
        }
    }
    /* Windows CPVerifySignature accepts raw (no-OID) signatures even when CRYPT_NOHASHOID is not set. */
    if (!ok) ok = try_verify(NULL, h->h.value, h->h.vlen);
    return ok ? TRUE : fail(NTE_BAD_SIGNATURE__);
}
static WINAPI BOOL tt_CryptVerifySignatureW(ULONG_PTR h, const BYTE *sig, DWORD n, ULONG_PTR k, const WCHAR *desc, DWORD flags) { (void)desc; return verify_sig(h, sig, n, k, flags); }
static WINAPI BOOL tt_CryptVerifySignatureA(ULONG_PTR h, const BYTE *sig, DWORD n, ULONG_PTR k, const char *desc, DWORD flags) { (void)desc; return verify_sig(h, sig, n, k, flags); }
