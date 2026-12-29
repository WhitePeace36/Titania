/* bcrypt symmetric keys (included by crypto.cpp after crypto_cng.inc): AES (ECB, CBC, CFB8/CFB128, CCM,
 * GCM), DES, DESX, 3DES, 3DES_112, RC2 (effective key length), RC4, XTS-AES, ChaCha20-Poly1305.
 *
 * CBC and CFB chain through the key's vector across calls, as Windows does: an IV argument replaces
 * the vector first and receives the updated one; without one the previous call's state continues
 * (BCRYPT_INITIALIZATION_VECTOR sets it). GCM/CCM/ChaCha20-Poly1305 take BCRYPT_AUTHENTICATED_CIPHER_
 * MODE_INFO; BCRYPT_AUTH_MODE_CHAIN_CALLS_FLAG splits a message over several calls: the running state
 * belongs to the caller's pbMacContext (its first 8 bytes name a chain the key keeps), so one key runs
 * several chained messages at once, as on Windows; BCRYPT_AUTH_MODE_IN_PROGRESS_FLAG marks it in the
 * caller's structure. The key schedule is set up once per key and mode in a cached EVP_CIPHER_CTX. */
namespace {

/* BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO: cbData is 8-aligned on both architectures (MSVC layout) */
struct auth_info { ULONG cbSize, dwInfoVersion; BYTE *pbNonce; ULONG cbNonce; BYTE *pbAuthData; ULONG cbAuthData; BYTE *pbTag; ULONG cbTag;
                   BYTE *pbMacContext; ULONG cbMacContext, cbAAD; ULONGLONG cbData __attribute__((aligned(8))); ULONG dwFlags; };
static_assert(sizeof(void *) == 4 ? sizeof(auth_info) == 64 && offsetof(auth_info, cbData) == 48 && offsetof(auth_info, dwFlags) == 56
                                  : sizeof(auth_info) == 88 && offsetof(auth_info, cbData) == 72, "BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO");
constexpr ULONG AUTH_CHAIN_CALLS = 1, AUTH_IN_PROGRESS = 2, PAD_BLOCK = 1;

/* the OpenSSL ciphers, fetched once */
const char *const cipher_names[] = {
    "AES-128-ECB", "AES-192-ECB", "AES-256-ECB", "AES-128-CBC", "AES-192-CBC", "AES-256-CBC", "AES-128-CFB8", "AES-192-CFB8", "AES-256-CFB8",
    "AES-128-CFB", "AES-192-CFB", "AES-256-CFB", "AES-128-GCM", "AES-192-GCM", "AES-256-GCM",
    "DES-ECB", "DES-CBC", "DES-CFB8", "DES-CFB", "DES-EDE3-ECB", "DES-EDE3-CBC", "DES-EDE3-CFB8", "DES-EDE3-CFB",
    "RC2-ECB", "RC2-CBC", "RC2-CFB", "AES-128-XTS", "AES-256-XTS", "ChaCha20-Poly1305" };
constexpr int N_CIPHERS = sizeof cipher_names / sizeof cipher_names[0];
enum { CS_AES_ECB = 0, CS_AES_CBC = 3, CS_AES_CFB8 = 6, CS_AES_CFB = 9, CS_AES_GCM = 12, CS_DES_ECB = 15, CS_3DES_ECB = 19, CS_RC2_ECB = 23,
       CS_XTS = 26, CS_CHACHA = 28, CS_CUSTOM = -2 };
std::atomic<EVP_CIPHER *> cipher_cache[N_CIPHERS];
const EVP_CIPHER *cipher_at(int slot)
{
    if (slot < 0 || slot >= N_CIPHERS) return nullptr;
    EVP_CIPHER *c = cipher_cache[slot].load(std::memory_order_acquire);
    if (c) return c;
    if (!(c = cr::cipher_fetch(cipher_names[slot]))) return nullptr;
    EVP_CIPHER *exp = nullptr;
    if (!cipher_cache[slot].compare_exchange_strong(exp, c)) { EVP_CIPHER_free(c); c = exp; }
    return c;
}

/* an authenticated message split over chained calls, named by the id in the caller's pbMacContext */
struct auth_chain {
    uint64_t id = 0;
    bool enc = false;
    EVP_CIPHER_CTX *c = nullptr;               /* GCM */
    unsigned char ctr[16], tagmask[16];        /* CCM: counter block, E(A0) */
    unsigned char ks[16]; unsigned ks_off = 16;   /* CCM: the keystream block a partial chunk left over */
    tt::TryBuf data, aad;                         /* CCM: the payload so far (the CBC-MAC needs its length first) */
    unsigned char nonce[16] = {}; ULONG nonce_len = 0;
    uint64_t aad_len = 0;                         /* total chained AAD bytes fed (GCM & CCM) */
    ~auth_chain() { if (c) EVP_CIPHER_CTX_free(c); if (data.size()) OPENSSL_cleanse(data.data(), data.size()); OPENSSL_cleanse(ks, sizeof ks); }
};
constexpr size_t MAX_CHAINS = 64;              /* abandoned chains beyond this are dropped, least recently used first */
struct cng_key : cng_obj, pooled<cng_key> {
    cng_alg *alg = nullptr;                    /* a reference: BCRYPT_PROVIDER_HANDLE, and the provider outlives its keys */
    const alg_desc *d = nullptr;
    int mode = MODE_NA;
    ULONG msg_block = 0;                       /* CFB segment (1 or the block length); XTS data unit */
    ULONG eff_bits = 0;                        /* RC2 effective key length */
    std::vector<unsigned char> key;            /* the secret; KDF keys: the key derivation input */
    unsigned char vec[16] = {};                /* CBC/CFB chaining vector */
    tt::CallMutex lock;   /* obj_lock */
    EVP_CIPHER_CTX *ctx[2] = {};               /* decrypt, encrypt: the key schedule for ctx_slot */
    int ctx_slot[2] = { -1, -1 };
    unsigned char S[256]; unsigned si = 0, sj = 0; bool rc4_ready = false;
    std::vector<auth_chain *> chains;          /* chained authenticated messages in progress, least recently used first */
    /* KDF keys */
    int hkdf_hash = H_NONE; bool hkdf_final = false; std::vector<unsigned char> prk;
    ~cng_key()
    {
        for (auto &c : ctx) if (c) EVP_CIPHER_CTX_free(c);
        for (auto *c : chains) delete c;
        OPENSSL_cleanse(key.data(), key.size()); OPENSSL_cleanse(prk.data(), prk.size()); OPENSSL_cleanse(vec, sizeof vec);
        OPENSSL_cleanse(S, sizeof S);
        obj_put(alg);
    }
    ULONG block() const { return d->block; }
};
cng_key *key_get(void *h) { return obj_get<cng_key>(h, MAGIC_KEY); }

/* the OpenSSL cipher slot for the key's algorithm and mode; CS_CUSTOM: chained here on an ECB primitive */
int key_slot(const cng_key *k, int mode)
{
    size_t kl = k->key.size();
    int a = kl == 16 ? 0 : kl == 24 ? 1 : 2;
    bool cfb8 = k->msg_block <= 1;
    switch (k->d->cipher) {
    case C_AES:
        switch (mode) {
        case MODE_ECB: return CS_AES_ECB + a;
        case MODE_CBC: return CS_AES_CBC + a;
        case MODE_CFB: return (cfb8 ? CS_AES_CFB8 : CS_AES_CFB) + a;
        case MODE_GCM: return CS_AES_GCM + a;
        case MODE_CCM: return CS_CUSTOM;
        }
        return -1;
    case C_DES: return mode == MODE_ECB ? CS_DES_ECB : mode == MODE_CBC ? CS_DES_ECB + 1 : cfb8 ? CS_DES_ECB + 2 : CS_DES_ECB + 3;
    case C_3DES: case C_3DES_112: return mode == MODE_ECB ? CS_3DES_ECB : mode == MODE_CBC ? CS_3DES_ECB + 1 : cfb8 ? CS_3DES_ECB + 2 : CS_3DES_ECB + 3;
    case C_RC2: return mode == MODE_ECB ? CS_RC2_ECB : mode == MODE_CBC ? CS_RC2_ECB + 1 : cfb8 ? CS_CUSTOM : CS_RC2_ECB + 2;
    case C_DESX: return CS_CUSTOM;
    case C_XTS: return kl == 32 ? CS_XTS : CS_XTS + 1;
    case C_CHACHA: return CS_CHACHA;
    }
    return -1;
}
/* the ECB primitive under the custom modes */
int key_ecb_slot(const cng_key *k)
{
    switch (k->d->cipher) {
    case C_AES: return CS_AES_ECB + (k->key.size() == 16 ? 0 : k->key.size() == 24 ? 1 : 2);
    case C_DES: case C_DESX: return CS_DES_ECB;
    case C_RC2: return CS_RC2_ECB;
    case C_3DES: case C_3DES_112: return CS_3DES_ECB;
    }
    return -1;
}
/* the key as OpenSSL takes it: 3DES_112 is K1 K2 K1, DESX's DES key is its first 8 bytes */
void openssl_key(const cng_key *k, unsigned char *out, size_t *len)
{
    if (k->d->cipher == C_3DES_112) { memcpy(out, k->key.data(), 16); memcpy(out + 16, k->key.data(), 8); *len = 24; return; }
    if (k->d->cipher == C_DESX) { memcpy(out, k->key.data(), 8); *len = 8; return; }
    memcpy(out, k->key.data(), k->key.size()); *len = k->key.size();
}
/* a context with the key schedule for a slot (padding off); c is reused when it already has one */
bool ctx_setup(const cng_key *k, EVP_CIPHER_CTX *c, int slot, bool enc)
{
    const EVP_CIPHER *ci = cipher_at(slot);
    if (!ci) return false;
    unsigned char kb[64]; size_t kl;
    openssl_key(k, kb, &kl);
    bool ok = EVP_CipherInit_ex(c, ci, NULL, NULL, NULL, enc);
    if (ok && k->d->cipher == C_RC2) {
        ok = EVP_CIPHER_CTX_set_key_length(c, (int)kl) > 0;
        unsigned bits = k->eff_bits ? k->eff_bits : (unsigned)kl * 8;
        OSSL_PARAM p[2] = { OSSL_PARAM_construct_uint(OSSL_CIPHER_PARAM_RC2_KEYBITS, &bits), OSSL_PARAM_construct_end() };
        ok = ok && EVP_CIPHER_CTX_set_params(c, p);
    }
    ok = ok && EVP_CipherInit_ex(c, NULL, NULL, kb, NULL, enc) && EVP_CIPHER_CTX_set_padding(c, 0);
    OPENSSL_cleanse(kb, sizeof kb);
    return ok;
}
/* the key's cached context for a slot; the caller holds k->lock */
EVP_CIPHER_CTX *key_ctx(cng_key *k, int slot, bool enc)
{
    EVP_CIPHER_CTX *&c = k->ctx[enc];
    if (c && k->ctx_slot[enc] == slot) return c;
    if (!c && !(c = EVP_CIPHER_CTX_new())) return nullptr;
    k->ctx_slot[enc] = -1;
    if (!ctx_setup(k, c, slot, enc)) return nullptr;
    k->ctx_slot[enc] = slot;
    return c;
}
/* runs n bytes through a context; in == out is fine, partial overlap goes through a copy */
bool run(EVP_CIPHER_CTX *c, const unsigned char *in, unsigned char *out, size_t n)
{
    if (!n) return true;
    tt::TryBuf tmp;
    if (in != out && out < in + n && in < out + n) {
        if (!tmp.assign(in, n)) return false;
        in = tmp.bytes();
    }
    bool ok = true;
    while (n) {   /* EVP takes int lengths */
        int chunk = (int)std::min(n, (size_t)1 << 30), l = 0;
        if (!EVP_CipherUpdate(c, out, &l, in, chunk) || l != chunk) { ok = false; break; }
        in += chunk; out += chunk; n -= (size_t)chunk;
    }
    if (tmp.size()) OPENSSL_cleanse(tmp.data(), tmp.size());
    return ok;
}
/* the ECB primitive (whole blocks), DESX whitening around DES; caller holds the lock */
bool ecb(cng_key *k, bool enc, const unsigned char *in, unsigned char *out, size_t n)
{
    EVP_CIPHER_CTX *c = key_ctx(k, key_ecb_slot(k), enc);
    if (!c) return false;
    if (k->d->cipher != C_DESX) return run(c, in, out, n);
    const unsigned char *pre = k->key.data() + 8, *post = k->key.data() + 16;
    for (size_t o = 0; o < n; o += 8) {
        unsigned char b[8];
        for (int i = 0; i < 8; i++) b[i] = in[o + i] ^ (enc ? pre[i] : post[i]);
        if (!run(c, b, b, 8)) return false;
        for (int i = 0; i < 8; i++) out[o + i] = b[i] ^ (enc ? post[i] : pre[i]);
    }
    return true;
}
/* CBC / CFB-s on the ECB primitive for the combinations OpenSSL lacks (DESX, RC2-CFB8) */
bool custom_chain(cng_key *k, int mode, bool enc, const unsigned char *in, unsigned char *out, size_t n)
{
    ULONG bl = k->block();
    unsigned char t[16];
    if (mode == MODE_ECB) return ecb(k, enc, in, out, n);
    if (mode == MODE_CBC) {
        for (size_t o = 0; o < n; o += bl) {
            if (enc) {
                for (ULONG i = 0; i < bl; i++) t[i] = in[o + i] ^ k->vec[i];
                if (!ecb(k, true, t, out + o, bl)) return false;
                memcpy(k->vec, out + o, bl);
            } else {
                unsigned char c[16]; memcpy(c, in + o, bl);
                if (!ecb(k, false, c, t, bl)) return false;
                for (ULONG i = 0; i < bl; i++) out[o + i] = t[i] ^ k->vec[i];
                memcpy(k->vec, c, bl);
            }
        }
        return true;
    }
    ULONG s = k->msg_block <= 1 ? 1 : bl;   /* CFB segment */
    for (size_t o = 0; o < n; o += s) {
        if (!ecb(k, true, k->vec, t, bl)) return false;
        unsigned char c[16];
        for (ULONG i = 0; i < s; i++) { unsigned char x = in[o + i]; out[o + i] = x ^ t[i]; c[i] = enc ? out[o + i] : x; }
        memmove(k->vec, k->vec + s, bl - s); memcpy(k->vec + bl - s, c, s);
    }
    return true;
}
/* CBC/CFB/ECB through OpenSSL or the custom chaining, with the key's vector; caller holds the lock */
bool chain(cng_key *k, bool enc, const unsigned char *in, unsigned char *out, size_t n)
{
    int slot = key_slot(k, k->mode);
    if (slot == CS_CUSTOM) return custom_chain(k, k->mode, enc, in, out, n);
    EVP_CIPHER_CTX *c = key_ctx(k, slot, enc);
    if (!c) return false;
    if (k->mode == MODE_ECB) return run(c, in, out, n);
    if (!EVP_CipherInit_ex(c, NULL, NULL, NULL, k->vec, enc)) return false;
    if (!run(c, in, out, n)) return false;
    return EVP_CIPHER_CTX_get_updated_iv(c, k->vec, k->block());
}

/* ---- RC4 */
void rc4_reset(cng_key *k)
{
    for (unsigned i = 0; i < 256; i++) k->S[i] = (unsigned char)i;
    for (unsigned i = 0, j = 0; i < 256; i++) { j = (j + k->S[i] + k->key[i % k->key.size()]) & 255; std::swap(k->S[i], k->S[j]); }
    k->si = k->sj = 0; k->rc4_ready = true;
}
void rc4_run(cng_key *k, const unsigned char *in, unsigned char *out, size_t n)
{
    if (!k->rc4_ready) rc4_reset(k);
    unsigned i = k->si, j = k->sj;
    for (size_t x = 0; x < n; x++) {
        i = (i + 1) & 255; j = (j + k->S[i]) & 255;
        std::swap(k->S[i], k->S[j]);
        out[x] = in[x] ^ k->S[(k->S[i] + k->S[j]) & 255];
    }
    k->si = i; k->sj = j;
}

/* ---- CCM (RFC 3610) on the AES ECB primitive: CTR for the payload, CBC-MAC over B0 || AAD || payload */
void ccm_ctr_block(unsigned char *ctr, const unsigned char *nonce, ULONG nl, uint64_t i)
{
    if (nl < 7 || nl > 13) return;
    ULONG q = 15 - nl;
    memset(ctr, 0, 16);
    ctr[0] = (unsigned char)(q - 1);
    memcpy(ctr + 1, nonce, nl);
    for (ULONG b = 0; b < q && b < 8; b++) ctr[15 - b] = (unsigned char)(i >> (8 * b));
}
/* CTR over n bytes; a chunk that ends inside a block leaves the rest of its keystream to the next one */
bool ccm_ctr(cng_key *k, auth_chain *ch, const unsigned char *in, unsigned char *out, size_t n)
{
    for (size_t o = 0; o < n;) {
        if (ch->ks_off == 16) {
            for (int b = 15; b >= 0 && !++ch->ctr[b]; b--) {}   /* A_1, A_2, ... */
            if (!ecb(k, true, ch->ctr, ch->ks, 16)) return false;
            ch->ks_off = 0;
        }
        size_t m = std::min((size_t)(16 - ch->ks_off), n - o);
        for (size_t i = 0; i < m; i++) out[o + i] = in[o + i] ^ ch->ks[ch->ks_off + i];
        ch->ks_off += (unsigned)m; o += m;
    }
    return true;
}
bool ccm_mac(cng_key *k, const unsigned char *nonce, ULONG nl, const unsigned char *aad, size_t al, const unsigned char *p, size_t pl, ULONG tl, unsigned char *mac)
{
    if (nl < 7 || nl > 13 || tl < 4 || tl > 16 || (tl & 1)) return false;
    ULONG q = 15 - nl;
    unsigned char x[16] = {}, b[16];
    b[0] = (unsigned char)((al ? 0x40 : 0) | (((tl - 2) / 2) << 3) | (q - 1));
    memcpy(b + 1, nonce, nl);
    for (ULONG i = 0; i < q; i++) b[15 - i] = i < 8 ? (unsigned char)((uint64_t)pl >> (8 * i)) : 0;
    auto absorb = [&](const unsigned char *blk) { for (int i = 0; i < 16; i++) x[i] ^= blk[i]; return ecb(k, true, x, x, 16); };
    if (!absorb(b)) return false;
    if (al) {
        /* Stream AAD length prefix + AAD bytes into 16-byte stack blocks (RFC 3610): zero heap alloc, zero 32-bit wrap */
        memset(b, 0, 16);
        size_t pos = 0;
        if (al < 0xFF00) {
            b[0] = (unsigned char)(al >> 8);
            b[1] = (unsigned char)al;
            pos = 2;
        } else if ((uint64_t)al < (1ull << 32)) {
            b[0] = 0xFF; b[1] = 0xFE;
            for (int i = 0; i < 4; i++) b[2 + i] = (unsigned char)((uint64_t)al >> (8 * (3 - i)));
            pos = 6;
        } else {
            b[0] = 0xFF; b[1] = 0xFF;
            for (int i = 0; i < 8; i++) b[2 + i] = (unsigned char)((uint64_t)al >> (8 * (7 - i)));
            pos = 10;
        }
        size_t o = 0;
        while (o < al) {
            size_t take = std::min(16 - pos, al - o);
            memcpy(b + pos, aad + o, take);
            pos += take; o += take;
            if (pos == 16) {
                if (!absorb(b)) return false;
                memset(b, 0, 16);
                pos = 0;
            }
        }
        if (pos > 0 && !absorb(b)) return false;
    }
    for (size_t o = 0; o < pl; o += 16) {
        memset(b, 0, 16); memcpy(b, p + o, std::min((size_t)16, pl - o));
        if (!absorb(b)) return false;
    }
    memcpy(mac, x, tl);
    return true;
}

/* ---- authenticated modes: GCM, CCM, ChaCha20-Poly1305 */
NTSTATUS_ check_auth_info(const cng_key *k, const auth_info *guest_ai, bool enc, ULONG flags, const BYTE *iv, ULONG cbiv, bool *raise_iv_av, auth_info *out_snap)
{
    (void)flags;
    if (!guest_ai || !tt_mem_readable(guest_ai, sizeof(auth_info))) return ST_INVALID_PARAMETER;
    auth_info ai;
    memcpy(&ai, guest_ai, sizeof(auth_info));
    if (ai.dwInfoVersion != 1 || ai.cbSize < sizeof(auth_info)) return ST_INVALID_PARAMETER;
    if (!ai.pbNonce || !ai.pbTag) return ST_INVALID_PARAMETER;
    if (ai.cbAuthData && !ai.pbAuthData) return ST_INVALID_PARAMETER;
    bool ccm = k->mode == MODE_CCM, cha = k->d->cipher == C_CHACHA;
    if (cha) { if (ai.cbNonce != 12 || ai.cbTag != 16) return ST_INVALID_PARAMETER; }
    else if (ccm) { if (ai.cbNonce < 7 || ai.cbNonce > 13 || ai.cbTag < 4 || ai.cbTag > 16 || (ai.cbTag & 1)) return ST_INVALID_PARAMETER; }
    else if (!ai.cbNonce || ai.cbTag < 12 || ai.cbTag > 16) return ST_INVALID_PARAMETER;
    if ((ai.dwFlags & AUTH_CHAIN_CALLS) && (!ai.pbMacContext || ai.cbMacContext < 16 || cha)) return ST_INVALID_PARAMETER;
    if (!tt_mem_readable(ai.pbNonce, ai.cbNonce)) return ST_INVALID_PARAMETER;
    if (!(enc ? tt_mem_writable(ai.pbTag, ai.cbTag) : tt_mem_readable(ai.pbTag, ai.cbTag))) return ST_INVALID_PARAMETER;
    if (ai.cbAuthData && !tt_mem_readable(ai.pbAuthData, ai.cbAuthData)) return ST_INVALID_PARAMETER;
    if ((ai.dwFlags & AUTH_CHAIN_CALLS) && (!tt_mem_writable((void *)guest_ai, sizeof(auth_info)) || !tt_mem_writable(ai.pbMacContext, 8))) return ST_INVALID_PARAMETER;
    if ((ai.dwFlags & AUTH_IN_PROGRESS) && (!ai.pbMacContext || ai.cbMacContext < 8 || !tt_mem_readable(ai.pbMacContext, 8) || !tt_mem_writable((void *)guest_ai, sizeof(auth_info)))) return ST_INVALID_PARAMETER;
    /* Win11 26100 CNG: chained GCM/CCM calls require a 16-byte pbIV working buffer (GCM faults with 0xC0000005 on NULL pbIV;
     * CCM returns STATUS_INVALID_PARAMETER on missing/short pbIV and rejects pbMacContext on non-chained calls). */
    bool chain_active = (ai.dwFlags & (AUTH_CHAIN_CALLS | AUTH_IN_PROGRESS)) != 0;
    if (ccm) {
        if (chain_active && (!iv || cbiv != 16)) return ST_INVALID_PARAMETER;
        if (!chain_active && (ai.pbMacContext || ai.cbMacContext)) return ST_INVALID_PARAMETER;
    } else if (!cha && chain_active) {
        if (!iv) { *raise_iv_av = true; return ST_INVALID_PARAMETER; }
        if (cbiv != 16) return ST_INVALID_PARAMETER;
    }
    *out_snap = ai;
    return ST_OK;
}
/* GCM / ChaCha20-Poly1305 through OpenSSL: feed AAD chunk(s) and initialize nonce */
bool aead_feed_aad(EVP_CIPHER_CTX *c, const BYTE *aad, ULONG len)
{
    for (ULONG o = 0; o < len;) {   /* EVP takes int lengths */
        int chunk = (int)std::min(len - o, (ULONG)1 << 30), t;
        if (!EVP_CipherUpdate(c, NULL, &t, aad + o, chunk)) return false;
        o += (ULONG)chunk;
    }
    return true;
}
bool aead_begin(EVP_CIPHER_CTX *c, bool enc, const auth_info *ai)
{
    if (EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_AEAD_SET_IVLEN, (int)ai->cbNonce, NULL) <= 0 || !EVP_CipherInit_ex(c, NULL, NULL, NULL, ai->pbNonce, enc)) return false;
    return aead_feed_aad(c, ai->pbAuthData, ai->cbAuthData);
}
NTSTATUS_ aead_finish(EVP_CIPHER_CTX *c, bool enc, auth_info *ai)
{
    unsigned char tmp[16]; int l = 0;
    if (!enc && EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_AEAD_SET_TAG, (int)ai->cbTag, ai->pbTag) <= 0) return ST_INVALID_PARAMETER;
    if (!EVP_CipherFinal_ex(c, tmp, &l)) return enc ? ST_INTERNAL_ERROR : ST_AUTH_TAG_MISMATCH;
    if (enc && EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_AEAD_GET_TAG, (int)ai->cbTag, ai->pbTag) <= 0) return ST_INTERNAL_ERROR;
    return ST_OK;
}
/* a random, non-zero chain id: a stale or uninitialised pbMacContext practically never names a live chain */
uint64_t new_chain_id()
{
    uint64_t id = 0;
    while (!id) if (RAND_bytes((unsigned char *)&id, sizeof id) != 1) id = ((uint64_t)rand() << 32) ^ (uint64_t)rand() ^ (uint64_t)(uintptr_t)&id;
    return id;
}
/* the chain id in the caller's pbMacContext (0: none) */
uint64_t mac_id(const auth_info *ai)
{
    uint64_t id = 0;
    if (ai->pbMacContext && ai->cbMacContext >= 8) memcpy(&id, ai->pbMacContext, 8);
    return id;
}
auth_chain *chain_find(cng_key *k, uint64_t id)
{
    if (id) for (auto *c : k->chains) if (c->id == id) return c;
    return nullptr;
}
void chain_drop(cng_key *k, auth_chain *c)
{
    for (size_t i = 0; i < k->chains.size(); i++) if (k->chains[i] == c) { k->chains.erase(k->chains.begin() + (ptrdiff_t)i); break; }
    delete c;
}
void chains_clear(cng_key *k) { for (auto *c : k->chains) delete c; k->chains.clear(); }
/* BCryptDuplicateKey: the copy continues the same messages (the caller's pbMacContext names them) */
auth_chain *chain_clone(const auth_chain *c)
{
    auto *d = new (std::nothrow) auth_chain();
    if (!d) return nullptr;
    d->id = c->id; d->enc = c->enc; d->ks_off = c->ks_off; d->aad_len = c->aad_len;
    d->nonce_len = c->nonce_len;
    memcpy(d->nonce, c->nonce, sizeof d->nonce);
    memcpy(d->ctr, c->ctr, 16); memcpy(d->tagmask, c->tagmask, 16); memcpy(d->ks, c->ks, 16);
    if (!d->data.assign(c->data.data(), c->data.size()) || !d->aad.assign(c->aad.data(), c->aad.size())) {
        delete d; return nullptr;
    }
    if (c->c && (!(d->c = EVP_CIPHER_CTX_new()) || !EVP_CIPHER_CTX_copy(d->c, c->c))) { delete d; return nullptr; }
    return d;
}
/* caller holds the lock; out has room for cbin bytes; ai is a local snapshot of guest_ai */
NTSTATUS_ auth_crypt(cng_key *k, bool enc, const BYTE *in, ULONG cbin, auth_info *guest_ai, auth_info *ai, BYTE *out)
{
    bool chained = ai->dwFlags & AUTH_CHAIN_CALLS, cont = ai->dwFlags & AUTH_IN_PROGRESS;
    auth_chain one, *ch = &one;   /* one: a message in a single call */
    if (cont) {   /* the next part of the message the caller's pbMacContext names */
        ch = chain_find(k, mac_id(ai));
        if (!ch || ch->enc != enc) return ST_INVALID_PARAMETER;
        /* most recently used last: eviction drops abandoned chains, not a long-running one */
        auto it = std::find(k->chains.begin(), k->chains.end(), ch);
        k->chains.erase(it); k->chains.push_back(ch);
    } else if (chained) {
        /* bug: the chain state lived in the key, so a second chained message on the same key silently
         * took over the first one's state */
        if (auth_chain *old = chain_find(k, mac_id(ai))) chain_drop(k, old);   /* the buffer starts a new message */
        if (k->chains.size() >= MAX_CHAINS) chain_drop(k, k->chains.front());
        ch = new (std::nothrow) auth_chain();
        if (!ch || !tt::try_vec_grow(k->chains, k->chains.size() + 1)) { delete ch; return ST_NO_MEMORY; }
        do ch->id = new_chain_id(); while (chain_find(k, ch->id));
        ch->enc = enc;
        k->chains.push_back(ch);
    }
    NTSTATUS_ st = ST_OK;
    if (k->mode == MODE_CCM) {
        if (!chained && !cont) {
            /* Single-call CCM: stream AAD & plaintext directly with zero heap copies */
            ULONG q = 15 - ai->cbNonce;
            if (q < 8 && (uint64_t)cbin > (1ull << (8 * q)) - 1) st = ST_INVALID_PARAMETER;
            ccm_ctr_block(ch->ctr, ai->pbNonce, ai->cbNonce, 0);
            if (!st && !ecb(k, true, ch->ctr, ch->tagmask, 16)) st = ST_INTERNAL_ERROR;
            unsigned char mac[16];
            if (!st && enc && !ccm_mac(k, ai->pbNonce, ai->cbNonce, ai->pbAuthData, ai->cbAuthData, in, cbin, ai->cbTag, mac))
                st = ST_INTERNAL_ERROR;
            if (!st && !ccm_ctr(k, ch, in, out, cbin)) st = ST_INTERNAL_ERROR;
            if (!st && !enc && !ccm_mac(k, ai->pbNonce, ai->cbNonce, ai->pbAuthData, ai->cbAuthData, out, cbin, ai->cbTag, mac))
                st = ST_INTERNAL_ERROR;
            if (!st) {
                for (ULONG i = 0; i < ai->cbTag; i++) mac[i] ^= ch->tagmask[i];
                if (enc) memcpy(ai->pbTag, mac, ai->cbTag);
                else if (CRYPTO_memcmp(mac, ai->pbTag, ai->cbTag)) { OPENSSL_cleanse(out, cbin); st = ST_AUTH_TAG_MISMATCH; }
            }
            OPENSSL_cleanse(mac, sizeof mac);
        } else {
            if (!cont) {
                ch->nonce_len = ai->cbNonce;
                memcpy(ch->nonce, ai->pbNonce, ai->cbNonce);
                if (ai->cbAuthData) {
                    if (!ch->aad.assign(ai->pbAuthData, ai->cbAuthData)) st = ST_NO_MEMORY;
                    else ch->aad_len = ai->cbAuthData;
                }
                if (!st) {
                    ccm_ctr_block(ch->ctr, ai->pbNonce, ai->cbNonce, 0);
                    if (!ecb(k, true, ch->ctr, ch->tagmask, 16)) st = ST_INTERNAL_ERROR;
                }
            } else if (ai->cbAuthData && ai->cbData == 0) {
                if (!ch->aad.append(ai->pbAuthData, ai->cbAuthData)) st = ST_NO_MEMORY;
                else ch->aad_len += ai->cbAuthData;
            }
            /* the length field has 15 - nonce bytes: 65535 bytes at most with a 13-byte nonce
             * (bug: longer messages were truncated in B0 and the counter wrapped) */
            ULONG q = 15 - ch->nonce_len;
            if (!st && q < 8 && (uint64_t)ch->data.size() + cbin > (1ull << (8 * q)) - 1) st = ST_INVALID_PARAMETER;
            /* CBC-MAC runs over the plaintext: keep it until the length is known */
            if (!st && enc && !ch->data.append(in, cbin)) st = ST_NO_MEMORY;
            if (!st && !ccm_ctr(k, ch, in, out, cbin)) st = ST_INTERNAL_ERROR;
            if (!st && !enc && !ch->data.append(out, cbin)) st = ST_NO_MEMORY;
            if (!st && !chained) {
                unsigned char mac[16];
                if (!ccm_mac(k, ch->nonce, ch->nonce_len, ch->aad.bytes(), ch->aad.size(), ch->data.bytes(), ch->data.size(), ai->cbTag, mac))
                    st = ST_INTERNAL_ERROR;
                for (ULONG i = 0; i < ai->cbTag; i++) mac[i] ^= ch->tagmask[i];
                if (!st && enc) memcpy(ai->pbTag, mac, ai->cbTag);
                else if (!st && CRYPTO_memcmp(mac, ai->pbTag, ai->cbTag)) { OPENSSL_cleanse(out, cbin); st = ST_AUTH_TAG_MISMATCH; }
                OPENSSL_cleanse(mac, sizeof mac);
            }
        }
    } else {
        int slot = key_slot(k, k->mode);
        EVP_CIPHER_CTX *c = ch->c;
        if (!cont && chained) {   /* a context of its own for the whole message */
            c = ch->c = EVP_CIPHER_CTX_new();
            if (!c || !ctx_setup(k, c, slot, enc) || !aead_begin(c, enc, ai)) st = ST_INVALID_PARAMETER;
            else ch->aad_len = ai->cbAuthData;
        } else if (!cont) {   /* one call: the key's cached context keeps the key schedule, only the nonce changes */
            c = key_ctx(k, slot, enc);
            if (!c || !aead_begin(c, enc, ai)) st = ST_INVALID_PARAMETER;
            else ch->aad_len = ai->cbAuthData;
        } else if (ai->cbAuthData && ai->cbData == 0) {
            if (!c || !aead_feed_aad(c, ai->pbAuthData, ai->cbAuthData)) st = ST_INTERNAL_ERROR;
            else ch->aad_len += ai->cbAuthData;
        }
        if (!st && !run(c, in, out, cbin)) st = ST_INTERNAL_ERROR;
        if (!st && !chained) {
            st = aead_finish(c, enc, ai);
            if (st == ST_AUTH_TAG_MISMATCH) OPENSSL_cleanse(out, cbin);
        }
    }
    if (chained && !st) {
        if (!cont) memcpy(ai->pbMacContext, &ch->id, 8);
        ai->dwFlags |= AUTH_IN_PROGRESS;
        ai->cbAAD = (ULONG)ch->aad_len; ai->cbData += cbin;
        guest_ai->dwFlags = ai->dwFlags;
        guest_ai->cbAAD = ai->cbAAD;
        guest_ai->cbData = ai->cbData;
    } else {
        if (ch != &one) chain_drop(k, ch);
        if (ai->dwFlags & AUTH_IN_PROGRESS) {
            ai->dwFlags &= ~AUTH_IN_PROGRESS;
            guest_ai->dwFlags = ai->dwFlags;
        }
    }
    ERR_clear_error();
    return st;
}

/* ---- BCryptEncrypt / BCryptDecrypt for symmetric keys */
bool stream_like(const cng_key *k) { return k->d->cipher == C_RC4 || k->mode == MODE_GCM || k->mode == MODE_CCM || k->d->cipher == C_CHACHA; }
/* the data unit a call must be a multiple of without padding */
ULONG unit_of(const cng_key *k)
{
    if (stream_like(k)) return 1;
    if (k->d->cipher == C_XTS) return k->msg_block ? k->msg_block : 16;
    if (k->mode == MODE_CFB) return k->msg_block <= 1 ? 1 : k->block();
    return k->block();
}
NTSTATUS_ xts_crypt(cng_key *k, bool enc, const BYTE *in, ULONG cbin, BYTE *iv, ULONG cbiv, BYTE *out)
{
    /* the IV is the 64-bit number of the first data unit; each unit's tweak is its number, little-endian */
    if (!iv || cbiv != 8) return ST_INVALID_PARAMETER;
    ULONG unit = k->msg_block ? k->msg_block : cbin;
    if (unit < 16 || cbin % unit || unit > (1u << 30)) return ST_INVALID_BUFFER_SIZE;   /* EVP takes int lengths */
    uint64_t n; memcpy(&n, iv, 8);
    EVP_CIPHER_CTX *c = key_ctx(k, key_slot(k, MODE_NA), enc);
    if (!c) return ST_INTERNAL_ERROR;
    for (ULONG o = 0; o < cbin; o += unit, n++) {
        unsigned char tweak[16] = {};
        memcpy(tweak, &n, 8);
        int l = 0;
        if (!EVP_CipherInit_ex(c, NULL, NULL, NULL, tweak, enc) || !EVP_CipherUpdate(c, out + o, &l, in + o, (int)unit) || l != (int)unit) return ST_INTERNAL_ERROR;
    }
    return ST_OK;
}
/* the padded size of n bytes; false when it does not fit a ULONG (bug: (n / bl + 1) * bl wrapped to 0
 * for n >= 0xFFFFFFF0, the size check passed and ~4 GiB were written into the caller's buffer) */
bool padded_size(ULONG n, ULONG bl, ULONG *need)
{
    uint64_t v = ((uint64_t)n / bl + 1) * bl;
    if (v > 0xFFFFFFFFu) return false;
    *need = (ULONG)v;
    return true;
}
/* padded decryption: the last block is decrypted and checked first, so a bad padding or a short output
 * buffer fails before the key's vector or the caller's IV changes (bug: the retry after
 * STATUS_BUFFER_TOO_SMALL continued from an advanced IV); caller holds the lock */
NTSTATUS_ padded_decrypt(cng_key *k, const BYTE *in, ULONG cbin, BYTE *iv, BYTE *out, ULONG cbout, ULONG *res)
{
    ULONG bl = k->block(), whole = cbin - bl;
    unsigned char start[16], before_last[16], after[16], saved[16], b[16];
    memcpy(saved, k->vec, bl);
    memcpy(start, iv ? iv : k->vec, bl);
    /* CBC and CFB keep the last block of ciphertext as their state: the vector before the last block
     * is the end of start || ciphertext */
    if (whole >= bl) memcpy(before_last, in + whole - bl, bl);
    else { memcpy(before_last, start + whole, bl - whole); memcpy(before_last + bl - whole, in, whole); }
    memcpy(after, in + whole, bl);
    NTSTATUS_ st = ST_OK;
    memcpy(k->vec, before_last, bl);
    if (!chain(k, false, in + whole, b, bl)) st = ST_INTERNAL_ERROR;
    unsigned p = b[bl - 1];
    if (!st) {
        bool okpad = p >= 1 && p <= bl;
        for (unsigned i = 0; okpad && i < p; i++) okpad = b[bl - 1 - i] == p;
        if (!okpad) st = ST_DATA_ERROR;   /* not PKCS#7 padding */
        else if (*res = cbin - p, cbout < *res) st = ST_BUFFER_TOO_SMALL;
        else if (*res && !tt_mem_writable(out, *res)) st = ST_INVALID_PARAMETER;
    }
    if (!st) {
        memcpy(k->vec, start, bl);
        if (!chain(k, false, in, out, whole)) st = ST_INTERNAL_ERROR;
        else memcpy(out + whole, b, bl - p);
    }
    if (st) memcpy(k->vec, saved, bl);   /* a failed call changes nothing */
    else {
        if (k->mode != MODE_ECB) memcpy(k->vec, after, bl);
        if (iv) memcpy(iv, k->vec, bl);
    }
    OPENSSL_cleanse(b, sizeof b);
    return st;
}
NTSTATUS_ sym_crypt(cng_key *k, bool enc, BYTE *in, ULONG cbin, void *pad, BYTE *iv, ULONG cbiv, BYTE *out, ULONG cbout, ULONG *res, ULONG flags)
{
    if (!res) return ST_INVALID_PARAMETER;   /* callers probe res writable once */
    if (flags & ~PAD_BLOCK) return ST_INVALID_PARAMETER;
    if (cbin && (!in || !tt_mem_readable(in, cbin))) return ST_INVALID_PARAMETER;
    bool raise_iv_av = false;
    NTSTATUS_ st_out = [&]() -> NTSTATUS_ {
    obj_lock l(k);   /* the mode and message block length change under it */
    ULONG bl = k->block(), unit = unit_of(k), need = cbin;
    *res = cbin;
    bool auth = k->mode == MODE_GCM || k->mode == MODE_CCM || k->d->cipher == C_CHACHA;
    bool padding = (flags & PAD_BLOCK) && !auth;
    if ((flags & PAD_BLOCK) && (k->d->cipher == C_RC4 || k->d->cipher == C_XTS)) return ST_INVALID_PARAMETER;
    if (auth && (flags & PAD_BLOCK)) {   /* Windows sizes the padded output first, then refuses padding */
        if (enc && out && (!padded_size(cbin, bl, &need) || cbout < need)) return ST_BUFFER_TOO_SMALL;
        return ST_INVALID_PARAMETER;
    }
    auth_info ai_snap{};
    if (auth) { if (NTSTATUS_ st = check_auth_info(k, (auth_info *)pad, enc, flags, iv, cbiv, &raise_iv_av, &ai_snap)) return st; }
    /* Win11 26100 checks the IV and the input only when it works on data: a size query (no output) passes,
     * and the size is set first */
    auto bad_args = [&]() -> NTSTATUS_ {
        if (iv && !cbiv && k->d->cipher != C_XTS) return ST_INVALID_PARAMETER;
        if (iv && cbiv != bl && (k->mode == MODE_CBC || k->mode == MODE_CFB || k->mode == MODE_ECB)) return ST_INVALID_BUFFER_SIZE;
        if (k->mode == MODE_ECB && iv) return ST_INVALID_PARAMETER;
        if (!auth && !in) return ST_INVALID_PARAMETER;   /* no input, but an output buffer */
        return ST_OK;
    };
    /* authenticated modes: an empty message with an input buffer and no output buffer is a size query
     * and leaves the tag alone; with an output buffer, or with no input (GMAC), it makes or checks the
     * tag (bug: any non-NULL input skipped it, so decryption accepted a forged tag) */
    if (enc) {
        if (padding) { if (!padded_size(cbin, bl, &need)) return ST_INVALID_PARAMETER; }
        else { if (cbin % unit) return ST_INVALID_BUFFER_SIZE; need = cbin; }
        *res = need;
        if (auth && !cbin) { if (in && !out) return ST_OK; }
        else if (!out) return ST_OK;   /* the size */
        if (NTSTATUS_ st = bad_args()) return st;
        if (out && cbout < need) return ST_BUFFER_TOO_SMALL;
        if (need && (!out || !tt_mem_writable(out, need))) return ST_INVALID_PARAMETER;
    } else {
        if (cbin % (padding ? bl : unit)) return ST_INVALID_BUFFER_SIZE;
        if (auth && !cbin) { if (in && !out) return ST_OK; }
        else if (!out) return ST_OK;
        if (NTSTATUS_ st = bad_args()) return st;
        if (padding) { if (cbin < bl || (uint64_t)cbout + bl < cbin) return ST_BUFFER_TOO_SMALL; }
        else {
            if (out && cbout < cbin) return ST_BUFFER_TOO_SMALL;
            if (cbin && (!out || !tt_mem_writable(out, cbin))) return ST_INVALID_PARAMETER;
        }
    }
    if (iv && cbiv) {
        bool ok_iv = k->d->cipher == C_XTS ? tt_mem_readable(iv, cbiv) : tt_mem_writable(iv, cbiv);
        if (!ok_iv) return ST_INVALID_PARAMETER;
    }
    if (auth) return auth_crypt(k, enc, in, cbin, (auth_info *)pad, &ai_snap, out);
    if (k->d->cipher == C_RC4) { rc4_run(k, in, out, cbin); return ST_OK; }
    if (k->d->cipher == C_XTS) return xts_crypt(k, enc, in, cbin, iv, cbiv, out);
    if (!enc && padding) return padded_decrypt(k, in, cbin, iv, out, cbout, res);
    if (iv) memcpy(k->vec, iv, bl);
    NTSTATUS_ st = ST_OK;
    if (enc) {
        ULONG whole = padding ? cbin / bl * bl : cbin;
        if (!chain(k, true, in, out, whole)) st = ST_INTERNAL_ERROR;
        if (!st && padding) {
            unsigned char b[16]; ULONG rest = cbin - whole;
            memcpy(b, in + whole, rest); memset(b + rest, (int)(bl - rest), bl - rest);
            if (!chain(k, true, b, out + whole, bl)) st = ST_INTERNAL_ERROR;
        }
    } else if (!chain(k, false, in, out, cbin)) st = ST_INTERNAL_ERROR;
    if (iv) memcpy(iv, k->vec, bl);
    return st;
    }();
    if (raise_iv_av) {
        ULONG_PTR info[2] = { 1u, 0u };
        tt_RaiseException(0xC0000005u, 0, 2, info);
    }
    return st_out;
}

/* key sizes Windows takes; AES longer than 256 bits is cut to 256 bits */
NTSTATUS_ check_secret(const alg_desc *d, ULONG *cb)
{
    ULONG n = *cb;
    switch (d->cipher) {
    case C_AES: if (n > 32) n = *cb = 32; return n == 16 || n == 24 || n == 32 ? ST_OK : ST_INVALID_PARAMETER;
    case C_DES: return n == 8 ? ST_OK : ST_INVALID_PARAMETER;
    case C_DESX: case C_3DES: return n == 24 ? ST_OK : ST_INVALID_PARAMETER;
    case C_3DES_112: return n == 16 ? ST_OK : ST_INVALID_PARAMETER;
    case C_RC2: return n >= 2 && n <= 16 ? ST_OK : ST_INVALID_PARAMETER;
    case C_RC4: return n >= 1 && n <= 64 ? ST_OK : ST_INVALID_PARAMETER;
    case C_XTS: return n == 32 || n == 64 ? ST_OK : ST_INVALID_PARAMETER;
    case C_CHACHA: return n == 32 ? ST_OK : ST_INVALID_PARAMETER;
    }
    if (d->kdf == K_HKDF && !n) return ST_INVALID_PARAMETER;   /* Win11 26100: an HKDF key needs key material */
    if (d->cls == CLS_KDF) return n <= 2048 ? ST_OK : ST_INVALID_PARAMETER;
    return ST_NOT_SUPPORTED;
}
cng_key *sym_key_new(cng_alg *a, const BYTE *secret, ULONG cb)
{
    cng_key *k = new (std::nothrow) cng_key();
    if (!k) return nullptr;
    obj_ref(a);
    k->alg = a; k->d = a->d; k->mode = a->mode.load(); k->msg_block = a->msg_block.load(); k->eff_bits = a->eff_bits.load();
    if (cb) {
        if (!tt::try_vec_grow(k->key, cb)) { obj_put(k); return nullptr; }
        k->key.assign(secret, secret + cb);
    }
    return k;
}
} // namespace

static NTSTATUS_ generate_sym(cng_alg *a, void **out, BYTE *obj, ULONG cbobj, BYTE *secret, ULONG cbsecret, ULONG flags, int mode = -1)
{
    /* a provider without symmetric keys (a hash, Windows 11): not supported, the handle itself is fine */
    if (a->d->cls != CLS_CIPHER && a->d->cls != CLS_KDF) return ST_NOT_SUPPORTED;
    if (!out || !tt_mem_writable(out, sizeof(void *))) return ST_INVALID_PARAMETER;
    if (cbsecret && (!secret || !tt_mem_readable(secret, cbsecret))) return ST_INVALID_PARAMETER;
    if (obj && cbobj && !tt_mem_writable(obj, cbobj)) return ST_INVALID_PARAMETER;
    (void)flags;   /* reserved */
    if (obj && cbobj < a->d->object_len) return ST_BUFFER_TOO_SMALL;
    if (NTSTATUS_ st = check_secret(a->d, &cbsecret)) return st;
    cng_key *k = sym_key_new(a, secret, cbsecret);
    if (!k) return ST_NO_MEMORY;
    if (mode >= 0) k->mode = mode;
    publish(k, MAGIC_KEY);
    *out = k;
    if (tt_debug) {
        extern bool tt_trace_budget(unsigned *n, const char *what);
        static unsigned bc_sym_n;
        if (tt_trace_budget(&bc_sym_n, "BCryptGenerateSymmetricKey"))
            TT_TRACE("BCryptGenerateSymmetricKey(%s %s, %u-bit)\n", a->d->name, mode_name(k->mode), cbsecret * 8);
    }
    return ST_OK;
}
static WINAPI NTSTATUS_ tt_BCryptGenerateSymmetricKey(void *alg, void **out, BYTE *obj, ULONG cbobj, BYTE *secret, ULONG cbsecret, ULONG flags)
{
    cng_alg *a = alg_get(alg);
    if (!a) return ST_INVALID_HANDLE;
    NTSTATUS_ st = generate_sym(a, out, obj, cbobj, secret, cbsecret, flags);
    obj_put(a);
    return st;
}
