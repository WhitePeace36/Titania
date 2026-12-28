/* bcrypt: BCryptEncrypt/Decrypt dispatch, BCryptGetProperty/SetProperty, BCryptEnumAlgorithms and the
 * smaller entry points (included by crypto.cpp after crypto_cng_asym.inc). */

/* TITANIA_DEBUG=3: the plaintext's shape for protocol debugging without leaking credentials:
 * letters become a/A, digits 9, other printable characters '*' ('@', '.', '-', '_' and space
 * stay), anything else is shown as <hex> */
static void trace_shape(const char *what, const BYTE *p, ULONG n)
{
    std::string o;
    for (ULONG i = 0; i < n && o.size() < 2000; i++) {
        unsigned char c = p[i];
        if (c >= 'a' && c <= 'z') o += 'a';
        else if (c >= 'A' && c <= 'Z') o += 'A';
        else if (c >= '0' && c <= '9') o += '9';
        else if (c == '@' || c == '.' || c == '-' || c == '_' || c == ' ') o += (char)c;
        else if (c > ' ' && c < 127) o += '*';
        else { char b[8]; snprintf(b, sizeof b, "<%02x>", c); o += b; }
    }
    tt_log("%s plaintext shape (%u bytes): %s\n", what, n, o.c_str());
}
static void trace_sym(const char *what, cng_key *k, ULONG cbin, void *pad, ULONG cbiv, ULONG cbout, ULONG flags, NTSTATUS_ st, ULONG *res)
{
    bool auth = k->mode == MODE_GCM || k->mode == MODE_CCM || k->d->cipher == C_CHACHA;
    auth_info *ai = (auth && pad && tt_mem_readable(pad, sizeof(auth_info))) ? (auth_info *)pad : nullptr;
    TT_TRACE("%s(%s %s %u-bit, in %u, out buffer %u, iv %u, nonce %u, aad %u, tag %u, info flags %#x, flags %#x) -> %#x (%u bytes)\n", what,
             k->d->name, mode_name(k->mode), (unsigned)k->key.size() * 8, cbin, cbout, cbiv,
             ai ? ai->cbNonce : 0, ai ? ai->cbAuthData : 0, ai ? ai->cbTag : 0, ai ? ai->dwFlags : 0, flags, (unsigned)st, res ? *res : 0);
}
static WINAPI NTSTATUS_ tt_BCryptEncrypt(void *k, BYTE *in, ULONG cbin, void *pad, BYTE *iv, ULONG cbiv, BYTE *out, ULONG cbout, ULONG *res, ULONG flags)
{
    if (!res || !tt_mem_writable(res, sizeof *res)) return ST_INVALID_PARAMETER;
    if (ref<cng_akey> a{ akey_get(k) }) return rsa_crypt(a.get(), true, in, cbin, pad, out, cbout, res, flags);
    ref<cng_key> x(key_get(k));
    if (!x) return ST_INVALID_HANDLE;
    if (x->d->cls != CLS_CIPHER) return ST_NOT_SUPPORTED;
    if (tt_debug > 2 && in && out && (!cbin || tt_mem_readable(in, cbin))) trace_shape("BCryptEncrypt", in, cbin);
    NTSTATUS_ st = sym_crypt(x.get(), true, in, cbin, pad, iv, cbiv, out, cbout, res, flags);
    if (tt_debug) trace_sym("BCryptEncrypt", x.get(), cbin, pad, cbiv, cbout, flags, st, res);
    return st;
}
static WINAPI NTSTATUS_ tt_BCryptDecrypt(void *k, BYTE *in, ULONG cbin, void *pad, BYTE *iv, ULONG cbiv, BYTE *out, ULONG cbout, ULONG *res, ULONG flags)
{
    if (!res || !tt_mem_writable(res, sizeof *res)) return ST_INVALID_PARAMETER;
    if (ref<cng_akey> a{ akey_get(k) }) return rsa_crypt(a.get(), false, in, cbin, pad, out, cbout, res, flags);
    ref<cng_key> x(key_get(k));
    if (!x) return ST_INVALID_HANDLE;
    if (x->d->cls != CLS_CIPHER) return ST_NOT_SUPPORTED;
    NTSTATUS_ st = sym_crypt(x.get(), false, in, cbin, pad, iv, cbiv, out, cbout, res, flags);
    if (tt_debug) trace_sym("BCryptDecrypt", x.get(), cbin, pad, cbiv, cbout, flags, st, res);
    if (tt_debug > 2 && !st && out && res) trace_shape("BCryptDecrypt", out, *res);
    return st;
}

/* ---- properties */
namespace {
const char *const hash_oids[][3] = {   /* the DER OIDs of BCRYPT_HASH_OID_LIST (the DigestInfo prefixes) */
    { "MD2", "\x06\x08\x2a\x86\x48\x86\xf7\x0d\x02\x02", nullptr }, { "MD4", "\x06\x08\x2a\x86\x48\x86\xf7\x0d\x02\x04", nullptr },
    { "MD5", "\x06\x08\x2a\x86\x48\x86\xf7\x0d\x02\x05", nullptr }, { "SHA1", "\x06\x05\x2b\x0e\x03\x02\x1a", "\x06\x05\x2b\x0e\x03\x02\x1d" },
    { "SHA256", "\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x01", nullptr }, { "SHA384", "\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x02", nullptr },
    { "SHA512", "\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x03", nullptr } };
/* BCRYPT_OID_LIST { ULONG dwOIDCount; BCRYPT_OID *pOIDs } with BCRYPT_OID { ULONG cbOID; PUCHAR pbOID } in the buffer */
NTSTATUS_ put_oid_list(const char *alg, BYTE *out, ULONG cb, ULONG *res)
{
    for (auto &e : hash_oids) {
        if (strcmp(e[0], alg)) continue;
        ULONG n = e[2] ? 2 : 1, ps = sizeof(void *);
        ULONG hdr = (4 + ps - 1) / ps * ps + ps, ents = n * 2 * ps, data = 0;
        for (ULONG i = 0; i < n; i++) data += (ULONG)((unsigned char)e[1 + i][1] + 2);
        ULONG need = hdr + ents + data;
        *res = need;
        if (!out) return ST_OK;
        if (cb < need) return ST_BUFFER_TOO_SMALL;
        if (!tt_mem_writable(out, need)) return ST_INVALID_PARAMETER;
        memset(out, 0, need);
        BYTE *ent = out + hdr, *d = ent + ents;
        memcpy(out, &n, 4);
        void *pe = ent; memcpy(out + hdr - ps, &pe, ps);
        for (ULONG i = 0; i < n; i++) {
            ULONG l = (ULONG)((unsigned char)e[1 + i][1] + 2);
            memcpy(d, e[1 + i], l);
            memcpy(ent + i * 2 * ps, &l, 4); void *pd = d; memcpy(ent + i * 2 * ps + ps, &pd, ps);
            d += l;
        }
        return ST_OK;
    }
    return ST_NOT_SUPPORTED;
}
/* BCRYPT_ECC_CURVE_NAMES { ULONG dwEccCurveNames; LPWSTR *pEccCurveNames } with the strings in the buffer */
NTSTATUS_ put_curve_list(bool ecdh, BYTE *out, ULONG cb, ULONG *res)
{
    ULONG ps = sizeof(void *), n = 0, chars = 0;
    for (int i = 0; i < N_CURVES; i++) { if (i == CURVE_25519 && !ecdh) continue; n++; chars += (ULONG)strlen(curves[i].win) + 1; }
    ULONG hdr = (4 + ps - 1) / ps * ps + ps, need = hdr + n * ps + chars * 2;
    *res = need;
    if (!out) return ST_OK;
    if (cb < need) return ST_BUFFER_TOO_SMALL;
    if (!tt_mem_writable(out, need)) return ST_INVALID_PARAMETER;
    memcpy(out, &n, 4);
    BYTE *arr = out + hdr; void *pa = arr; memcpy(out + hdr - ps, &pa, ps);
    WCHAR *s = (WCHAR *)(arr + n * ps);
    ULONG j = 0;
    for (int i = 0; i < N_CURVES; i++) {
        if (i == CURVE_25519 && !ecdh) continue;
        void *ps_ = s; memcpy(arr + j++ * ps, &ps_, ps);
        for (const char *c = curves[i].win; *c; c++) *s++ = (WCHAR)*c;
        *s++ = 0;
    }
    return ST_OK;
}
/* the property name: matched case-sensitively as Windows' providers do (the old code ignored case) */
bool is(const WCHAR *p, const char *n) { for (; *p && *n; p++, n++) if (*p != (WCHAR)*n) return false; return !*p && !*n; }
NTSTATUS_ cipher_alg_property(const alg_desc *d, int mode, ULONG msg_block, ULONG eff_bits, const WCHAR *prop, BYTE *out, ULONG cb, ULONG *res, bool on_key)
{
    if (is(prop, "BlockLength")) return put_dword(d->block, out, cb, res);
    if (is(prop, "ChainingMode")) return put_wstr(mode_name(mode), out, cb, res);   /* Win11 26100 reports exact UTF-16 byte length (32) */
    if (is(prop, "KeyLengths")) return put_lengths(d->key_min, d->key_max, d->key_inc, out, cb, res);
    if (is(prop, "BlockSizeList")) { DWORD v = d->block; return put_bytes(&v, 4, out, cb, res); }
    if (is(prop, "AuthTagLength")) {
        if (on_key) return ST_NOT_SUPPORTED;
        if (d->cipher == C_CHACHA) return put_lengths(16, 16, 0, out, cb, res);
        if (mode == MODE_GCM) return put_lengths(12, 16, 1, out, cb, res);
        if (mode == MODE_CCM) return put_lengths(4, 16, 2, out, cb, res);
        return ST_NOT_SUPPORTED;
    }
    if (is(prop, "MessageBlockLength")) {
        if (d->cipher == C_XTS) { if (!msg_block) return ST_NOT_SUPPORTED; return put_dword(msg_block, out, cb, res); }
        if (mode == MODE_CFB) return put_dword(msg_block <= 1 ? 1 : msg_block, out, cb, res);
        if (mode == MODE_GCM || mode == MODE_CCM || d->cipher == C_RC4 || d->cipher == C_CHACHA) return put_dword(1, out, cb, res);
        return put_dword(d->block, out, cb, res);
    }
    if (is(prop, "EffectiveKeyLength")) { if (d->cipher != C_RC2) return ST_NOT_SUPPORTED; return put_dword(eff_bits, out, cb, res); }
    return ST_NOT_SUPPORTED;
}
NTSTATUS_ alg_property(cng_alg *a, const WCHAR *prop, BYTE *out, ULONG cb, ULONG *res)
{
    const alg_desc *d = a->d;
    if (is(prop, "AlgorithmName")) return put_wstr(d->name, out, cb, res);
    if (is(prop, "PrimitiveType")) return put_dword(d->cls, out, cb, res);
    if (is(prop, "ProviderHandle")) { void *p = a; return put_bytes(&p, sizeof p, out, cb, res); }
    if (is(prop, "ObjectLength") || (d->cls == CLS_CIPHER && is(prop, "KeyObjectLength"))) {
        if (!d->object_len) return ST_NOT_SUPPORTED;
        return put_dword(d->object_len, out, cb, res);
    }
    switch (d->cls) {
    case CLS_HASH:
        if (is(prop, "HashDigestLength")) return put_dword(d->hash_len, out, cb, res);
        if (is(prop, "MultiObjectLength")) {
            ULONG mo[2] = { 64u, d->object_len ? d->object_len : 256u };
            return put_bytes(mo, sizeof mo, out, cb, res);
        }
        if (is(prop, "HashBlockLength")) return put_dword(d->hash_block, out, cb, res);
        if (is(prop, "HashOIDList")) return put_oid_list(d->name, out, cb, res);
        if (is(prop, "IsKeyedHash")) return put_dword(a->hmac || d->hash == H_AES_CMAC || d->hash == H_AES_GMAC, out, cb, res);
        if (is(prop, "IsReusableHash")) return put_dword(1, out, cb, res);   /* every provider supports BCRYPT_HASH_REUSABLE_FLAG */
        if (d->hash >= H_AES_CMAC && is(prop, "KeyLengths")) return put_lengths(d->key_min, d->key_max, d->key_inc, out, cb, res);
        if (d->hash >= H_AES_CMAC && is(prop, "BlockLength")) return put_dword(16, out, cb, res);
        return ST_NOT_SUPPORTED;
    case CLS_CIPHER:
        if (d->cipher == C_RC2 && is(prop, "EffectiveKeyLength") && !a->eff_bits.load()) return ST_NOT_SUPPORTED;   /* follows each key's length */
        return cipher_alg_property(d, a->mode.load(), a->msg_block.load(), a->eff_bits.load(), prop, out, cb, res, false);
    case CLS_KDF:
        if (is(prop, "KeyLengths")) return put_lengths(d->key_min, d->key_max, d->key_inc, out, cb, res);
        return ST_NOT_SUPPORTED;
    case CLS_RNG:
        return ST_NOT_SUPPORTED;
    default:   /* asymmetric */
        if (is(prop, "KeyLengths")) {
            if (d->asym == AK_ECDH || d->asym == AK_ECDSA) {
                int c = d->curve ? curve_of_bits(d->curve) : a->curve.load() - 1;
                if (c >= 0) { DWORD b = (DWORD)curve_bits(c); return put_lengths(b, b, 0, out, cb, res); }
                return put_lengths(d->asym == AK_ECDH ? 255 : 160, 521, 1, out, cb, res);
            }
            return put_lengths(d->key_min, d->key_max, d->key_inc, out, cb, res);
        }
        if (is(prop, "PaddingSchemes")) {
            if (d->asym != AK_RSA) return ST_NOT_SUPPORTED;
            /* BCRYPT_SUPPORTED_PAD_PKCS1_ENC | PKCS1_SIG | OAEP | PSS; RSA_SIGN: the signature ones */
            return put_dword(!strcmp(d->name, "RSA_SIGN") ? 0x4 | 0x10 : 0x2 | 0x4 | 0x8 | 0x10, out, cb, res);
        }
        if (d->asym == AK_ECDH || d->asym == AK_ECDSA) {
            if (is(prop, "ECCCurveName")) {
                int c = d->curve ? curve_of_bits(d->curve) : a->curve.load() - 1;
                if (c < 0) return ST_NOT_SUPPORTED;
                return put_wstr(curves[c].win, out, cb, res);
            }
            if (is(prop, "ECCCurveNameList")) return put_curve_list(d->asym == AK_ECDH, out, cb, res);
        }
        return ST_NOT_SUPPORTED;
    }
}
NTSTATUS_ put_ffc_params(cng_akey *k, BYTE *out, ULONG cb, ULONG *res)
{
    EVP_PKEY *pk = k->pk ? k->pk : k->params;
    if (!pk) return ST_INVALID_HANDLE;
    unsigned c = ec_bytes(k->bits);
    std::vector<unsigned char> v;
    auto put32 = [&](ULONG x) { v.insert(v.end(), (unsigned char *)&x, (unsigned char *)&x + 4); };
    auto putbn = [&](const char *name, unsigned n) { size_t o = v.size(); v.resize(o + n); return bn_out(pk, name, v.data() + o, n); };
    bool ok;
    if (k->kind == AK_DH) {
        put32(12 + 2 * c); put32(DH_PARAMS_MAGIC); put32(c);
        ok = putbn(OSSL_PKEY_PARAM_FFC_P, c) && putbn(OSSL_PKEY_PARAM_FFC_G, c);
    } else {
        unsigned cq = q_bytes(pk);
        unsigned char seed[64]; size_t cs = 0; int counter = -1;
        if (!EVP_PKEY_get_octet_string_param(pk, OSSL_PKEY_PARAM_FFC_SEED, seed, sizeof seed, &cs)) cs = 0;
        if (!cs || !EVP_PKEY_get_int_param(pk, OSSL_PKEY_PARAM_FFC_PCOUNTER, &counter)) counter = -1;
        ERR_clear_error();
        unsigned char cnt[4] = { 0xFF, 0xFF, 0xFF, 0xFF };
        if (counter >= 0) { cnt[0] = (unsigned char)(counter >> 24); cnt[1] = (unsigned char)(counter >> 16); cnt[2] = (unsigned char)(counter >> 8); cnt[3] = (unsigned char)counter; }
        if (k->bits <= 1024 && cq == 20) {   /* BCRYPT_DSA_PARAMETER_HEADER */
            put32(56 + 2 * c); put32(DSA_PARAMS_MAGIC); put32(c);
            v.insert(v.end(), cnt, cnt + 4);
            if (counter >= 0 && cs == 20) v.insert(v.end(), seed, seed + 20); else v.insert(v.end(), 20, 0xFF);
            ok = putbn(OSSL_PKEY_PARAM_FFC_Q, 20);
        } else {   /* BCRYPT_DSA_PARAMETER_HEADER_V2 */
            if (counter < 0) cs = cq;
            put32(32 + (ULONG)cs + cq + 2 * c); put32(DSA_PARAMS_V2); put32(c); put32(cq >= 32 ? 1 : 0); put32(1); put32((ULONG)cs); put32(cq);
            v.insert(v.end(), cnt, cnt + 4);
            if (counter >= 0) v.insert(v.end(), seed, seed + cs); else v.insert(v.end(), cs, 0xFF);
            ok = putbn(OSSL_PKEY_PARAM_FFC_Q, cq);
        }
        ok = ok && putbn(OSSL_PKEY_PARAM_FFC_P, c) && putbn(OSSL_PKEY_PARAM_FFC_G, c);
    }
    if (!ok) return ST_INTERNAL_ERROR;
    return put_bytes(v.data(), (ULONG)v.size(), out, cb, res);
}
NTSTATUS_ akey_property_stage(cng_akey *k, const WCHAR *prop, std::vector<BYTE> &out)
{
    auto set_bytes = [&](const void *p, size_t n) -> NTSTATUS_ {
        out.assign((const BYTE *)p, (const BYTE *)p + n);
        return ST_OK;
    };
    auto set_dword = [&](DWORD v) -> NTSTATUS_ { return set_bytes(&v, 4); };
    auto set_wstr = [&](const char *s) -> NTSTATUS_ {
        size_t n = strlen(s) + 1;
        out.resize(n * 2);
        for (size_t i = 0; i < n; i++) {
            WCHAR c = (WCHAR)s[i];
            memcpy(out.data() + i * 2, &c, 2);
        }
        return ST_OK;
    };
    if (is(prop, "AlgorithmName")) return set_wstr(k->alg.c_str());
    if (is(prop, "ProviderHandle")) { if (!k->prov) return ST_NOT_SUPPORTED; void *p = k->prov; return set_bytes(&p, sizeof p); }
    if (k->kind != AK_RSA && k->kind != AK_DH && k->kind != AK_DSA && k->curve < 0 && k->pk) k->curve = curve_from_pkey(k->pk);
    if (is(prop, "KeyLength") || is(prop, "KeyStrength")) {
        if (!k->bits) return ST_INVALID_HANDLE;
        return set_dword(is(prop, "KeyStrength") ? (DWORD)akey_strength(k) : (DWORD)k->bits);
    }
    if ((k->kind == AK_ECDH || k->kind == AK_ECDSA) && is(prop, "ECCCurveName")) { if (k->curve < 0) return ST_NOT_SUPPORTED; return set_wstr(curves[k->curve].win); }
    if (is(prop, "SignatureLength")) {
        if (k->kind == AK_ECDH || k->kind == AK_DH || !k->finalized) return ST_NOT_SUPPORTED;
        return set_dword(sig_len(k));
    }
    if (is(prop, "BlockLength") && k->kind == AK_RSA && k->bits) return set_dword(ec_bytes(k->bits));
    if (is(prop, "PublicKeyLength") && k->bits) return set_dword((DWORD)k->bits);
    if ((is(prop, "DHParameters") && k->kind == AK_DH) || (is(prop, "DSAParameters") && k->kind == AK_DSA)) {
        ULONG r = 0;
        NTSTATUS_ st = put_ffc_params(k, nullptr, 0, &r);
        if (st) return st;
        out.resize(r);
        return put_ffc_params(k, out.data(), r, &r);
    }
    return ST_NOT_SUPPORTED;
}
NTSTATUS_ key_property(cng_key *k, const WCHAR *prop, BYTE *out, ULONG cb, ULONG *res)
{
    if (is(prop, "AlgorithmName")) return put_wstr(k->d->name, out, cb, res);
    if (is(prop, "KeyStrength") || is(prop, "KeyLength")) return put_dword((DWORD)k->key.size() * 8, out, cb, res);
    if (is(prop, "ProviderHandle")) { void *p = k->alg; return put_bytes(&p, sizeof p, out, cb, res); }
    if (k->d->cls == CLS_KDF) {
        int hkdf_hash = 0;
        { obj_lock l(k); hkdf_hash = k->hkdf_hash; }
        if (is(prop, "HkdfHashAlgorithm") && k->d->kdf == K_HKDF) { if (!hkdf_hash) return ST_NOT_SUPPORTED; return put_wstr(hdesc(hkdf_hash)->name, out, cb, res); }
        return ST_NOT_SUPPORTED;
    }
    int mode = 0;
    ULONG msg_block = 0, eff_bits = 0;
    unsigned char vec[16] = {};
    {
        obj_lock l(k);   /* mode, message block length and vector change under it */
        mode = k->mode; msg_block = k->msg_block; eff_bits = k->eff_bits;
        memcpy(vec, k->vec, sizeof vec);
    }
    if (is(prop, "IV")) {
        if (mode != MODE_CBC && mode != MODE_CFB) return ST_NOT_SUPPORTED;
        return put_bytes(vec, k->block(), out, cb, res);
    }
    if (is(prop, "ObjectLength") || is(prop, "KeyObjectLength")) return put_dword(k->d->object_len, out, cb, res);
    return cipher_alg_property(k->d, mode, msg_block, eff_bits ? eff_bits : (ULONG)k->key.size() * 8, prop, out, cb, res, true);
}
NTSTATUS_ hash_property(cng_hash *h, const WCHAR *prop, BYTE *out, ULONG cb, ULONG *res)
{
    const alg_desc *d = h->d;
    if (is(prop, "AlgorithmName")) return put_wstr(d->name, out, cb, res);
    if (is(prop, "HashDigestLength")) return put_dword(d->hash_len, out, cb, res);
    if (is(prop, "HashBlockLength")) return put_dword(d->hash_block, out, cb, res);
    if (is(prop, "ObjectLength")) return put_dword(d->object_len, out, cb, res);
    if (is(prop, "HashOIDList")) return put_oid_list(d->name, out, cb, res);
    if (is(prop, "IsKeyedHash")) return put_dword(h->hmac || d->hash == H_AES_CMAC || d->hash == H_AES_GMAC, out, cb, res);
    if (is(prop, "IsReusableHash")) return put_dword(h->reusable, out, cb, res);
    return ST_NOT_SUPPORTED;
}
} // namespace

static WINAPI NTSTATUS_ tt_BCryptGetProperty(void *h, const WCHAR *prop, BYTE *out, ULONG cb, ULONG *res, ULONG flags)
{
    size_t plen = 0;
    if (flags || !prop || !res || !tt_mem_writable(res, sizeof *res) || !tt_safe_cwcsnlen(prop, 256, &plen) || plen == 0) return ST_INVALID_PARAMETER;
    std::vector<WCHAR> pbuf(plen + 1, 0);
    memcpy(pbuf.data(), prop, plen * sizeof(WCHAR));
    const WCHAR *pname = pbuf.data();
    if (small_handle(h)) {
        cng_alg *a = pseudo_alg((uintptr_t)h);
        if (!a) return ST_INVALID_HANDLE;
        return alg_property(a, pname, out, cb, res);
    }
    if (ref<cng_alg> a{ obj_get<cng_alg>(h, MAGIC_ALG) }) return alg_property(a.get(), pname, out, cb, res);
    if (ref<cng_key> k{ key_get(h) }) return key_property(k.get(), pname, out, cb, res);
    if (ref<cng_akey> k{ akey_get(h) }) {
        std::vector<BYTE> staged;
        NTSTATUS_ st;
        {
            tt::ScopedLock l(k->lock);   /* bits/curve/params change under it (SetProperty, FinalizeKeyPair) */
            st = akey_property_stage(k.get(), pname, staged);
        }
        if (st) return st;
        return put_bytes(staged.data(), (ULONG)staged.size(), out, cb, res);
    }
    if (ref<cng_hash> x{ hash_get(h) }) return hash_property(x.get(), pname, out, cb, res);
    return ST_INVALID_HANDLE;
}

namespace {
/* BCRYPT_DH_PARAMETERS / BCRYPT_DSA_PARAMETERS on a key before BCryptFinalizeKeyPair */
NTSTATUS_ set_ffc_params(cng_akey *k, const BYTE *in, ULONG cb)
{
    if (k->finalized) return ST_INVALID_HANDLE;
    if (!in || cb < 12) return ST_INVALID_PARAMETER;
    ULONG len, magic, ck; memcpy(&len, in, 4); memcpy(&magic, in + 4, 4); memcpy(&ck, in + 8, 4);
    if (len != cb || (k->bits && ck * 8 != (ULONG)k->bits)) return ST_INVALID_PARAMETER;
    ffc_vals v;
    const BYTE *p = in + 12, *e = in + cb;
    if (k->kind == AK_DH) {
        if (magic != DH_PARAMS_MAGIC || cb != 12 + 2 * (uint64_t)ck) return ST_INVALID_PARAMETER;
        v.p = p; v.g = p + ck; v.cp = v.cg = ck;
    } else if (magic == DSA_PARAMS_MAGIC) {
        const BYTE *cnt = take(p, e, 4), *seed = take(p, e, 20), *q = take(p, e, 20);
        v.p = take(p, e, ck); v.g = take(p, e, ck);
        if (!cnt || !v.g || p != e) return ST_INVALID_PARAMETER;
        v.q = q; v.cq = 20; v.cp = v.cg = ck;
        uint32_t c = (uint32_t)cnt[0] << 24 | cnt[1] << 16 | cnt[2] << 8 | cnt[3];
        if (c != 0xFFFFFFFF && c < 0x7fffffff) { v.counter = (int)c; v.seed = seed; v.cseed = 20; }
    } else if (magic == DSA_PARAMS_V2) {
        if (cb < 32) return ST_INVALID_PARAMETER;
        ULONG hash, ver, cs, cg; memcpy(&hash, in + 12, 4); memcpy(&ver, in + 16, 4); memcpy(&cs, in + 20, 4); memcpy(&cg, in + 24, 4);
        p = in + 28;
        const BYTE *cnt = take(p, e, 4);
        v.seed = take(p, e, cs); v.q = take(p, e, cg); v.p = take(p, e, ck); v.g = take(p, e, ck);
        if (!cnt || !v.g || p != e || !cg || cg > 32 || hash > 2 || ver > 1) return ST_INVALID_PARAMETER;
        v.cseed = cs; v.cq = cg; v.cp = v.cg = ck;
        uint32_t c = (uint32_t)cnt[0] << 24 | cnt[1] << 16 | cnt[2] << 8 | cnt[3];
        if (c != 0xFFFFFFFF && c < 0x7fffffff) v.counter = (int)c; else { v.seed = nullptr; v.cseed = 0; }
    } else return ST_INVALID_PARAMETER;
    EVP_PKEY *pk = ffc_from(k->kind == AK_DH ? "DH" : "DSA", v);
    ERR_clear_error();
    if (!pk) return ST_INVALID_PARAMETER;
    if (k->params) EVP_PKEY_free(k->params);
    k->params = pk;
    k->bits = (int)ck * 8;
    return ST_OK;
}
NTSTATUS_ set_key_property(cng_key *k, const WCHAR *prop, const BYTE *in, ULONG cb)
{
    obj_lock l(k);
    if (k->d->cls == CLS_KDF) {
        if (k->d->kdf != K_HKDF) return ST_NOT_SUPPORTED;
        if (is(prop, "HkdfHashAlgorithm")) {
            int h = in ? hash_from_name(prop_str(in, cb)) : H_NONE;
            if (h != H_SHA1 && h != H_SHA256 && h != H_SHA384 && h != H_SHA512 && h != H_MD5) return ST_INVALID_PARAMETER;
            if (k->hkdf_final) return ST_INVALID_PARAMETER;
            k->hkdf_hash = h;
            return ST_OK;
        }
        if (is(prop, "HkdfSaltAndFinalize") || is(prop, "HkdfPrkAndFinalize")) {
            if (!k->hkdf_hash || k->hkdf_final) return ST_INVALID_PARAMETER;
            if (is(prop, "HkdfPrkAndFinalize")) {
                k->prk = k->key;   /* any length (Windows takes a 4-byte PRK) */
            } else {
                if (cb && !in) return ST_INVALID_PARAMETER;
                struct SaltSpan {
                    const unsigned char *p; size_t n;
                    bool empty() const { return n == 0; }
                    const unsigned char *data() const { return p; }
                    size_t size() const { return n; }
                } salt{ in, cb };
                if (!hkdf_extract(k->hkdf_hash, salt, k->key.data(), k->key.size(), k->prk)) return ST_INTERNAL_ERROR;
            }
            k->hkdf_final = true;
            return ST_OK;
        }
        return ST_NOT_SUPPORTED;
    }
    if (is(prop, "ChainingMode")) {
        int m = in ? mode_from(prop_str(in, cb)) : -1;
        if (m < 0) return ST_INVALID_PARAMETER;   /* no mode name at all (Win11 26100); a known one the cipher lacks: not supported */
        if (!(k->d->modes & MB(m))) return ST_NOT_SUPPORTED;
        if (k->mode != m) chains_clear(k);   /* a new mode ends the chained messages */
        k->mode = m;
        return ST_OK;
    }
    if (is(prop, "IV")) {
        if (!in || cb != k->block() || (k->mode != MODE_CBC && k->mode != MODE_CFB)) return ST_INVALID_PARAMETER;
        memcpy(k->vec, in, cb);
        return ST_OK;
    }
    if (is(prop, "MessageBlockLength")) {
        if (!in || cb != 4) return ST_INVALID_PARAMETER;
        ULONG v; memcpy(&v, in, 4);
        if (k->d->cipher == C_XTS) { if (v < 16) return ST_INVALID_PARAMETER; k->msg_block = v; return ST_OK; }
        if (k->mode != MODE_CFB || (v != 1 && v != k->block())) return ST_INVALID_PARAMETER;
        k->msg_block = v;
        k->ctx_slot[0] = k->ctx_slot[1] = -1;
        return ST_OK;
    }
    if (is(prop, "EffectiveKeyLength")) {
        if (k->d->cipher != C_RC2) return ST_NOT_SUPPORTED;
        if (!in || cb != 4) return ST_INVALID_PARAMETER;
        ULONG v; memcpy(&v, in, 4);
        if (v < 1 || v > 1024) return ST_INVALID_PARAMETER;
        k->eff_bits = v;
        k->ctx_slot[0] = k->ctx_slot[1] = -1;   /* the key schedule depends on it */
        return ST_OK;
    }
    return ST_NOT_SUPPORTED;
}
NTSTATUS_ set_akey_property(cng_akey *k, const WCHAR *prop, const BYTE *in, ULONG cb)
{
    if (is(prop, "ECCCurveName")) {   /* generic ECDH/ECDSA: on a key before BCryptFinalizeKeyPair */
        if (!in) return ST_INVALID_PARAMETER;
        if (!k->generic || k->finalized) return ST_NOT_SUPPORTED;
        int c = curve_by_win((const WCHAR *)in, cb);
        if (c < 0) return ST_INVALID_PARAMETER;
        if (c == CURVE_25519 && k->kind != AK_ECDH) return ST_NOT_SUPPORTED;
        k->curve = c; k->bits = curve_bits(c);
        return ST_OK;
    }
    if (is(prop, "KeyLength")) {
        if (!in || cb < 4) return ST_INVALID_PARAMETER;
        if (k->finalized) return ST_OK;   /* Windows accepts it on a finished key (and nothing changes) */
        DWORD v; memcpy(&v, in, 4);
        if (k->kind != AK_RSA && k->kind != AK_DH && k->kind != AK_DSA) return ST_NOT_SUPPORTED;
        /* the sizes BCryptGenerateKeyPair takes (bug: DH/DSA took any value, and finalising generated
         * parameters for it) */
        if (k->kind == AK_RSA && (v < 512 || v > 16384 || v % 64)) return ST_INVALID_PARAMETER;
        if (k->kind == AK_DH && (v < 512 || v > 4096 || v % 64)) return ST_INVALID_PARAMETER;
        if (k->kind == AK_DSA && (v < 512 || v > 3072 || v % 64 || (v > 1024 && v != 2048 && v != 3072))) return ST_INVALID_PARAMETER;
        k->bits = (int)v;
        return ST_OK;
    }
    if (is(prop, "DHParameters")) { if (k->kind != AK_DH) return ST_NOT_SUPPORTED; return set_ffc_params(k, in, cb); }
    if (is(prop, "DSAParameters")) { if (k->kind != AK_DSA) return ST_NOT_SUPPORTED; return set_ffc_params(k, in, cb); }
    return ST_NOT_SUPPORTED;
}
NTSTATUS_ set_alg_property(cng_alg *a, const WCHAR *prop, const BYTE *in, ULONG cb)
{
    const alg_desc *d = a->d;
    if (d->cls == CLS_HASH) return ST_INVALID_HANDLE;   /* Win11 26100: hash algorithm handles reject BCryptSetProperty */
    if (is(prop, "ChainingMode")) {
        if (d->cls != CLS_CIPHER) return ST_NOT_SUPPORTED;
        int m = in ? mode_from(prop_str(in, cb)) : -1;
        if (m < 0) return ST_INVALID_PARAMETER;   /* as on a key */
        if (!(d->modes & MB(m))) return ST_NOT_SUPPORTED;
        a->mode.store(m);
        return ST_OK;
    }
    if (is(prop, "MessageBlockLength")) {
        if (d->cls != CLS_CIPHER) return ST_NOT_SUPPORTED;
        if (!in || cb != 4) return ST_INVALID_PARAMETER;
        ULONG v; memcpy(&v, in, 4);
        if (d->cipher == C_XTS) { if (v < 16) return ST_INVALID_PARAMETER; a->msg_block.store(v); return ST_OK; }
        if (a->mode.load() != MODE_CFB || (v != 1 && v != d->block)) return ST_INVALID_PARAMETER;
        a->msg_block.store(v);
        return ST_OK;
    }
    if (is(prop, "EffectiveKeyLength")) {
        if (d->cipher != C_RC2) return ST_NOT_SUPPORTED;
        if (!in || cb != 4) return ST_INVALID_PARAMETER;
        ULONG v; memcpy(&v, in, 4);
        if (v < 1 || v > 1024) return ST_INVALID_PARAMETER;
        a->eff_bits.store(v);
        return ST_OK;
    }
    if (is(prop, "ECCCurveName")) {   /* generic ECDH/ECDSA */
        if (!in) return ST_INVALID_PARAMETER;
        if ((d->asym != AK_ECDH && d->asym != AK_ECDSA) || d->curve) return ST_NOT_SUPPORTED;
        int c = curve_by_win((const WCHAR *)in, cb);
        if (c < 0) return ST_INVALID_PARAMETER;
        if (c == CURVE_25519 && d->asym != AK_ECDH) return ST_NOT_SUPPORTED;
        a->curve.store(c + 1);
        return ST_OK;
    }
    return ST_NOT_SUPPORTED;
}
} // namespace

static NTSTATUS_ set_property(void *h, const WCHAR *prop, const BYTE *in, ULONG cb, ULONG flags)
{
    (void)flags;
    if (!prop) return ST_INVALID_PARAMETER;
    size_t plen = 0;
    if (!tt_safe_cwcsnlen(prop, 256, &plen)) return ST_INVALID_PARAMETER;
    std::vector<WCHAR> pbuf(plen + 1, 0);
    if (plen) memcpy(pbuf.data(), prop, plen * sizeof(WCHAR));
    const WCHAR *pname = pbuf.data();
    if (is_pseudo(h)) return pseudo_alg((uintptr_t)h) ? ST_ACCESS_DENIED : ST_INVALID_HANDLE;   /* shared and fixed */
    if (small_handle(h)) return ST_INVALID_HANDLE;
    tt::TryBuf in_buf;
    struct CleanseTryBuf {
        tt::TryBuf &b;
        ~CleanseTryBuf() { if (b.size()) OPENSSL_cleanse(const_cast<char *>(b.data()), b.size()); }
    } cleanse_in{ in_buf };
    const BYTE *in_ptr = nullptr;
    ULONG in_cb = cb;
    if (in) {
        if (cb > 0) {
            if (!tt_mem_readable(in, cb)) return ST_INVALID_PARAMETER;
            if (!tt::can_alloc_hw(cb) || !in_buf.append(in, cb)) return ST_NO_MEMORY;
            in_ptr = (const BYTE *)in_buf.data();
        } else if (is(pname, "ChainingMode") || is(pname, "HkdfHashAlgorithm") || is(pname, "ECCCurveName")) {
            size_t slen = 0;
            if (!tt_safe_cwcsnlen((const WCHAR *)in, 256, &slen)) return ST_INVALID_PARAMETER;
            WCHAR nul = 0;
            if ((slen && !in_buf.append(in, slen * sizeof(WCHAR))) || !in_buf.append(&nul, sizeof nul))
                return ST_NO_MEMORY;
            in_ptr = (const BYTE *)in_buf.data();
            in_cb = (ULONG)in_buf.size();
        } else {
            in_ptr = (const BYTE *)"";
        }
    }
    if (ref<cng_alg> a{ obj_get<cng_alg>(h, MAGIC_ALG) }) return set_alg_property(a.get(), pname, in_ptr, in_cb);
    if (ref<cng_key> k{ key_get(h) }) return set_key_property(k.get(), pname, in_ptr, in_cb);
    if (ref<cng_akey> k{ akey_get(h) }) { tt::ScopedLock l(k->lock); return set_akey_property(k.get(), pname, in_ptr, in_cb); }
    if (ref<cng_hash> x{ hash_get(h) }) {
        if (x->d->hash == H_AES_GMAC && is(pname, "IV")) {   /* AES-GMAC's nonce, before any data */
            if (!in_ptr || in_cb != 12) return ST_INVALID_PARAMETER;
            obj_lock l(x.get());
            memcpy(x->iv, in_ptr, in_cb); x->ivlen = in_cb;
            return x->start() ? ST_OK : ST_INTERNAL_ERROR;
        }
        return ST_NOT_SUPPORTED;
    }
    return ST_INVALID_HANDLE;
}
static WINAPI NTSTATUS_ tt_BCryptSetProperty(void *h, const WCHAR *prop, BYTE *in, ULONG cb, ULONG flags)
{
    NTSTATUS_ st = set_property(h, prop, in, cb, flags);
    if (tt_debug) {
        size_t plen = 0;
        bool pok = prop && tt_safe_cwcsnlen(prop, 256, &plen);
        bool str = in && cb >= 2 && !(cb & 1) && cb <= 512 && tt_mem_readable(in, cb) && !((const WCHAR *)in)[cb / 2 - 1];
        TT_TRACE("BCryptSetProperty(%s, %s, %u bytes) -> %#x\n", pok ? wstr8(prop).c_str() : "<bad>", str ? wstr8((const WCHAR *)in).c_str() : "<binary>", cb, (unsigned)st);
    }
    return st;
}

/* BCryptEnumAlgorithms: BCRYPT_ALGORITHM_IDENTIFIER { LPWSTR pszName; ULONG dwClass; ULONG dwFlags } in one
 * BCryptFreeBuffer block, names included */
static WINAPI NTSTATUS_ tt_BCryptEnumAlgorithms(ULONG ops, ULONG *count, void **list, ULONG flags)
{
    if (flags || !count || !list || (ops & ~0x7Fu)) return ST_INVALID_PARAMETER;
    if (!tt_mem_writable(count, sizeof(*count)) || !tt_mem_writable(list, sizeof(*list))) return ST_INVALID_PARAMETER;
    auto match = [&](const alg_desc &d) {
        static const ULONG op_of[] = { 0, 1 /* CIPHER */, 2 /* HASH */, 4 /* ASYMMETRIC_ENCRYPTION */, 8 /* SECRET_AGREEMENT */, 0x10 /* SIGNATURE */,
                                       0x20 /* RNG */, 0x40 /* KEY_DERIVATION */ };
        return !ops || (ops & op_of[d.cls]);
    };
    ULONG n = 0, chars = 0;
    for (auto &d : cng_algs) if (match(d)) { n++; chars += (ULONG)strlen(d.name) + 1; }
    size_t ent = sizeof(void *) == 8 ? 16 : 12;
    BYTE *buf = (BYTE *)tt_heap_alloc(n * ent + chars * 2 + 1, true);
    if (!buf) return ST_NO_MEMORY;
    WCHAR *s = (WCHAR *)(buf + n * ent);
    ULONG i = 0;
    for (auto &d : cng_algs) {
        if (!match(d)) continue;
        BYTE *e = buf + i++ * ent;
        void *p = s; memcpy(e, &p, sizeof p);
        ULONG cls = d.cls; memcpy(e + sizeof p, &cls, 4);
        for (const char *c = d.name; *c; c++) *s++ = (WCHAR)*c;
        *s++ = 0;
    }
    *count = n; *list = buf;
    return ST_OK;
}
static WINAPI void tt_BCryptFreeBuffer(void *p) { if (p) tt_heap_free(p); }
