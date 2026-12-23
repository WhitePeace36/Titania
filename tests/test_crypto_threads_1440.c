/* Wave 1440: CryptoAPI and CNG hash, key and MAC objects used by several threads at once.
 *
 * Whatever the threads do, the results are those of some order of the calls: equal pieces give the digest of their total,
 * the output blocks of a shared cipher are the blocks a single thread gets, a hash filled by CryptDecrypt has seen the
 * plaintext in the order in which the key made it. Nothing crashes or hangs, neither when a handle is destroyed under a
 * running call nor when a buffer goes away under one: then the program gets its access violation and the object stays
 * usable. (Windows documents shared use as not thread safe and promises less: "CNG Features", Thread Safety.)
 *
 * No argument: every part. "NAME": that part. "bench [NAME]": ns per call with one thread. */
#include <windows.h>
#include <wincrypt.h>
#include <bcrypt.h>
#include <psapi.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG g_fail;
#define CHECK(c, ...) do { if (!(c)) { int e_ = (int)GetLastError(); if (InterlockedIncrement(&g_fail) <= 40) { printf("FAIL line %d: %s (err %#x): ", __LINE__, #c, e_); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } } while (0)
#define N(a) ((int)(sizeof(a) / sizeof *(a)))

static HCRYPTPROV g_prov;
static const BYTE g_key[32] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32 };

/* n threads run fn(arg, index) from a common start; a thread that does not come back is a hang */
struct par { void (*fn)(void *, int); void *arg; int i; HANDLE go; volatile LONG *ready; };
static DWORD WINAPI par_thread(void *p)
{
    struct par *a = p;
    InterlockedIncrement(a->ready);
    WaitForSingleObject(a->go, INFINITE);
    a->fn(a->arg, a->i);
    return 0;
}
static void par(int n, void (*fn)(void *, int), void *arg)
{
    struct par a[8]; HANDLE h[8], go = CreateEventW(NULL, TRUE, FALSE, NULL); volatile LONG ready = 0;
    for (int i = 0; i < n; i++) {
        a[i] = (struct par){ fn, arg, i, go, &ready };
        h[i] = CreateThread(NULL, 0, par_thread, &a[i], 0, NULL);
    }
    while (ready < n) Sleep(0);
    SetEvent(go);
    if (WaitForMultipleObjects(n, h, TRUE, 30000) != WAIT_OBJECT_0) { printf("FAIL: hang\n"); fflush(stdout); ExitProcess(3); }
    for (int i = 0; i < n; i++) CloseHandle(h[i]);
    CloseHandle(go);
}

/* ---- the objects */
static HCRYPTKEY capi_key(ALG_ID alg, DWORD len, DWORD flags)
{
    struct { BLOBHEADER h; DWORD n; BYTE k[32]; } b = { { PLAINTEXTKEYBLOB, CUR_BLOB_VERSION, 0, alg }, len, { 0 } };
    HCRYPTKEY k = 0;
    memcpy(b.k, g_key, len);
    CHECK(CryptImportKey(g_prov, (BYTE *)&b, 12 + len, 0, flags, &k), "import %#x", alg);
    return k;
}
struct capi_kind { const char *name; ALG_ID alg, sub; DWORD keylen; };
static const struct capi_kind capi_kinds[] = {
    { "MD2", CALG_MD2 }, { "MD4", CALG_MD4 }, { "MD5", CALG_MD5 }, { "SHA1", CALG_SHA1 }, { "SHA256", CALG_SHA_256 }, { "SHA384", CALG_SHA_384 },
    { "SHA512", CALG_SHA_512 }, { "HMAC-SHA1", CALG_HMAC, CALG_SHA1, 16 }, { "HMAC-MD4", CALG_HMAC, CALG_MD4, 16 },
    { "MAC-AES", CALG_MAC, CALG_AES_128, 16 }, { "MAC-3DES", CALG_MAC, CALG_3DES, 24 } };
static HCRYPTHASH capi_hash(const struct capi_kind *d)
{
    HCRYPTHASH h = 0; HCRYPTKEY k = 0;
    if (d->alg == CALG_HMAC) k = capi_key(CALG_RC2, 16, CRYPT_IPSEC_HMAC_KEY);
    if (d->alg == CALG_MAC) k = capi_key(d->sub, d->keylen, 0);
    CHECK(CryptCreateHash(g_prov, d->alg, k, 0, &h), "%s", d->name);
    if (d->alg == CALG_HMAC) { HMAC_INFO i = { d->sub }; CHECK(CryptSetHashParam(h, HP_HMAC_INFO, (BYTE *)&i, 0), "%s", d->name); }
    if (k) CryptDestroyKey(k);
    return h;
}
static DWORD capi_value(HCRYPTHASH h, BYTE *out)
{
    DWORD n = 64;
    memset(out, 0, 64);
    CHECK(CryptGetHashParam(h, HP_HASHVAL, out, &n, 0), "HP_HASHVAL");
    return n;
}
struct cng_kind { const char *name; const WCHAR *alg; ULONG flags; };
static const struct cng_kind cng_kinds[] = {
    { "MD2", L"MD2" }, { "MD4", L"MD4" }, { "MD5", L"MD5" }, { "SHA1", L"SHA1" }, { "SHA256", L"SHA256" }, { "SHA384", L"SHA384" }, { "SHA512", L"SHA512" },
    { "SHA3-256", L"SHA3-256" }, { "HMAC-SHA256", L"SHA256", BCRYPT_ALG_HANDLE_HMAC_FLAG }, { "HMAC-MD2", L"MD2", BCRYPT_ALG_HANDLE_HMAC_FLAG },
    { "AES-CMAC", L"AES-CMAC" }, { "AES-GMAC", L"AES-GMAC" } };
static BCRYPT_HASH_HANDLE cng_hash(const struct cng_kind *d, ULONG flags)
{
    BCRYPT_ALG_HANDLE a = NULL; BCRYPT_HASH_HANDLE h = NULL;
    BOOL keyed = d->flags || !wcsncmp(d->alg, L"AES", 3);
    CHECK(!BCryptOpenAlgorithmProvider(&a, d->alg, NULL, d->flags), "%s", d->name);
    CHECK(!BCryptCreateHash(a, &h, NULL, 0, keyed ? (BYTE *)g_key : NULL, keyed ? 16 : 0, flags), "%s", d->name);
    if (!wcscmp(d->alg, L"AES-GMAC")) CHECK(!BCryptSetProperty(h, BCRYPT_INITIALIZATION_VECTOR, (BYTE *)g_key, 12, 0), "%s nonce", d->name);
    BCryptCloseAlgorithmProvider(a, 0);
    return h;
}
static ULONG cng_size(BCRYPT_HASH_HANDLE h) { ULONG n = 0, r; BCryptGetProperty(h, BCRYPT_HASH_LENGTH, (BYTE *)&n, 4, &r, 0); return n; }
static void cng_value(BCRYPT_HASH_HANDLE h, BYTE *out) { memset(out, 0, 64); CHECK(!BCryptFinishHash(h, out, cng_size(h), 0), "finish"); }

/* ---- hash, hmac, mac: the same 7 bytes from every thread */
struct feed { HCRYPTHASH c; BCRYPT_HASH_HANDLE n; int calls, len; volatile LONG bad; const BYTE *data; };
static BYTE g_a5[4096];
static void feed_thread(void *p, int i)
{
    struct feed *f = p; (void)i;
    for (int x = 0; x < f->calls; x++)
        if (f->c ? !CryptHashData(f->c, f->data, f->len, 0) : BCryptHashData(f->n, (BYTE *)f->data, f->len, 0) != 0) InterlockedIncrement(&f->bad);
}
static void part_hash(void)
{
    BYTE got[64], want[64];
    for (int t = 2; t <= 4; t += 2) {
        for (int i = 0; i < N(capi_kinds) + N(cng_kinds); i++) {
            const struct capi_kind *c = i < N(capi_kinds) ? &capi_kinds[i] : NULL;
            const struct cng_kind *n = c ? NULL : &cng_kinds[i - N(capi_kinds)];
            struct feed f = { c ? capi_hash(c) : 0, n ? cng_hash(n, 0) : NULL, c && c->alg == CALG_MAC ? 1500 : 6000, 7, 0, g_a5 };
            par(t, feed_thread, &f);
            CHECK(!f.bad, "%s: %d calls failed", c ? c->name : n->name, (int)f.bad);
            struct feed one = { c ? capi_hash(c) : 0, n ? cng_hash(n, 0) : NULL, t * f.calls * 7 / 700, 700, 0, g_a5 };
            feed_thread(&one, 0);
            if (c) { capi_value(f.c, got); capi_value(one.c, want); CryptDestroyHash(f.c); CryptDestroyHash(one.c); }
            else { cng_value(f.n, got); cng_value(one.n, want); BCryptDestroyHash(f.n); BCryptDestroyHash(one.n); }
            CHECK(!memcmp(got, want, 64), "%s %s, %d threads: wrong digest", c ? "CryptoAPI" : "CNG", c ? c->name : n->name, t);
        }
    }
}

/* ---- finish, duplicate: a digest taken while others add 64-byte blocks is that of a whole number of them */
enum { F_BLOCKS = 1200 };
struct fin { struct feed f; ULONG size; int dup, takes, capi; volatile LONG left; BYTE (*got)[64]; };
static void fin_thread(void *p, int i)
{
    struct fin *a = p;
    if (i) { feed_thread(&a->f, i); InterlockedDecrement(&a->left); return; }
    for (BOOL last = FALSE; !last;) {
        if (a->takes == 4 * F_BLOCKS - 1) while (a->left) Sleep(0);   /* the last place is for the digest after the last block */
        BYTE *o = a->got[a->takes++];
        last = !a->left;
        memset(o, 0, 64);
        if (a->capi) {
            HCRYPTHASH d = 0; DWORD n = 64;
            if (!CryptDuplicateHash(a->f.c, NULL, 0, &d) || !CryptGetHashParam(d, HP_HASHVAL, o, &n, 0)) InterlockedIncrement(&a->f.bad);
            CryptDestroyHash(d);
        } else if (a->dup) {
            BCRYPT_HASH_HANDLE d = NULL;
            if (BCryptDuplicateHash(a->f.n, &d, NULL, 0, 0) || BCryptFinishHash(d, o, a->size, 0)) InterlockedIncrement(&a->f.bad);
            BCryptDestroyHash(d);
        } else if (BCryptFinishHash(a->f.n, o, a->size, 0)) InterlockedIncrement(&a->f.bad);
    }
}
static void part_finish(void)
{
    static BYTE table[2 * F_BLOCKS + 1][64], got[4 * F_BLOCKS][64];
    static const int cng[] = { 0, 4, 8, 10 }, capi[] = { 0, 1, 4, 7, 8, 9 };
    for (int i = 0; i < 2 * N(cng) + N(capi); i++) {
        int is_capi = i >= 2 * N(cng), dup = is_capi || i >= N(cng);
        const struct capi_kind *c = is_capi ? &capi_kinds[capi[i - 2 * N(cng)]] : NULL;
        const struct cng_kind *n = is_capi ? NULL : &cng_kinds[cng[i % N(cng)]];
        struct fin a = { { c ? capi_hash(c) : 0, n ? cng_hash(n, dup ? 0 : BCRYPT_HASH_REUSABLE_FLAG) : NULL, F_BLOCKS, 64, 0, g_a5 }, 0, dup, 0, is_capi, 2, got };
        struct fin t = { { c ? capi_hash(c) : 0, n ? cng_hash(n, 0) : NULL, 1, 64, 0, g_a5 }, 0, 1, 0, is_capi, 0, table };
        const char *name = c ? c->name : n->name;
        a.size = t.size = n ? cng_size(a.f.n) : 0;
        for (int k = 0; k <= 2 * F_BLOCKS; k++) { t.left = 0; fin_thread(&t, 0); feed_thread(&t.f, 0); }
        CHECK(!t.f.bad, "%s: table", name);
        par(3, fin_thread, &a);
        CHECK(!a.f.bad, "%s: %d calls failed", name, (int)a.f.bad);
        int wrong = 0, sum = 0, at = 0;
        for (int k = 0; k < a.takes; k++) {
            int m = dup ? at : 0;   /* a duplicate never has fewer blocks than the one before */
            while (m <= 2 * F_BLOCKS && memcmp(table[m], got[k], 64)) m++;
            if (m > 2 * F_BLOCKS) wrong++; else { at = m; sum += m; }
        }
        CHECK(!wrong, "%s: %d of %d digests belong to no number of blocks", name, wrong, a.takes);
        if (!wrong && dup) CHECK(at == 2 * F_BLOCKS, "%s: the last duplicate has %d blocks", name, at);
        if (!wrong && !dup) CHECK(sum == 2 * F_BLOCKS, "%s: the digests cover %d of %d blocks", name, sum, 2 * F_BLOCKS);
        if (c) { CryptDestroyHash(a.f.c); CryptDestroyHash(t.f.c); } else { BCryptDestroyHash(a.f.n); BCryptDestroyHash(t.f.n); }
    }
}

/* ---- value: four threads finalize one CryptoAPI hash */
struct val { HCRYPTHASH h; BYTE v[4][64]; };
static void val_thread(void *p, int i) { struct val *a = p; capi_value(a->h, a->v[i]); }
static void part_value(void)
{
    for (int i = 0; i < N(capi_kinds); i++) {
        BYTE want[64];
        for (int r = 0; r < 25; r++) {
            struct val a = { capi_hash(&capi_kinds[i]) };
            CHECK(CryptHashData(a.h, g_a5, 100, 0), "data");
            if (!r) { capi_value(a.h, want); CryptDestroyHash(a.h); continue; }
            par(4, val_thread, &a);
            for (int k = 0; k < 4; k++) CHECK(!memcmp(a.v[k], want, 64), "%s: thread %d got another value", capi_kinds[i].name, k);
            CryptDestroyHash(a.h);
        }
    }
}

/* ---- key: the 16-byte pieces that threads get from one running cipher are those one thread gets */
enum { PIECES = 1200 };
struct piece { HCRYPTKEY c; BCRYPT_KEY_HANDLE n; HCRYPTHASH h; int dec; volatile LONG bad; BYTE (*out)[16]; };
static void piece_thread(void *p, int i)
{
    struct piece *a = p;
    for (int x = 0; x < PIECES; x++) {
        BYTE *o = a->out[i * PIECES + x]; DWORD n = 16; ULONG r = 0;
        memset(o, 0, 16);
        BOOL ok = a->n ? !BCryptEncrypt(a->n, o, 16, NULL, NULL, 0, o, 16, &r, 0) && r == 16
                       : (a->dec ? CryptDecrypt(a->c, a->h, FALSE, 0, o, &n) : CryptEncrypt(a->c, a->h, FALSE, 0, o, &n, 16)) && n == 16;
        if (!ok) InterlockedIncrement(&a->bad);
    }
}
static int cmp16(const void *a, const void *b) { return memcmp(a, b, 16); }
static BCRYPT_KEY_HANDLE cng_key(const WCHAR *alg, const WCHAR *mode, ULONG len)
{
    BCRYPT_ALG_HANDLE a = NULL; BCRYPT_KEY_HANDLE k = NULL;
    CHECK(!BCryptOpenAlgorithmProvider(&a, alg, NULL, 0), "%ls", alg);
    if (mode) CHECK(!BCryptSetProperty(a, BCRYPT_CHAINING_MODE, (BYTE *)mode, (ULONG)(wcslen(mode) + 1) * 2, 0), "%ls", mode);
    CHECK(!BCryptGenerateSymmetricKey(a, &k, NULL, 0, (BYTE *)g_key, len, 0), "%ls", alg);
    BCryptCloseAlgorithmProvider(a, 0);
    return k;
}
static void part_key(void)
{
    static const struct { const char *name; ALG_ID alg; DWORD len, mode; const WCHAR *cng, *cmode; } k[] = {
        { "RC4", CALG_RC4, 16 }, { "RC2", CALG_RC2, 16 }, { "DES", CALG_DES, 8 }, { "3DES", CALG_3DES, 24 }, { "AES-CBC", CALG_AES_128, 16 },
        { "AES-CFB", CALG_AES_256, 32, CRYPT_MODE_CFB }, { "CNG RC4", 0, 16, 0, L"RC4" }, { "CNG AES-CBC", 0, 16, 0, L"AES", BCRYPT_CHAIN_MODE_CBC },
        { "CNG AES-CFB", 0, 16, 0, L"AES", BCRYPT_CHAIN_MODE_CFB }, { "CNG DESX", 0, 24, 0, L"DESX", BCRYPT_CHAIN_MODE_CBC } };
    static BYTE got[4 * PIECES][16], want[4 * PIECES][16];
    for (int t = 2; t <= 4; t += 2) for (int i = 0; i < N(k); i++) {
        struct piece a = { k[i].alg ? capi_key(k[i].alg, k[i].len, 0) : 0, k[i].cng ? cng_key(k[i].cng, k[i].cmode, k[i].len) : NULL, 0, 0, 0, got }, r = a;
        if (k[i].mode) CHECK(CryptSetKeyParam(a.c, KP_MODE, (BYTE *)&k[i].mode, 0), "%s", k[i].name);
        if (a.c) CHECK(CryptDuplicateKey(a.c, NULL, 0, &r.c), "duplicate"); else CHECK(!BCryptDuplicateKey(a.n, &r.n, NULL, 0, 0), "duplicate");
        r.out = want;
        for (int x = 0; x < t; x++) piece_thread(&r, x);
        par(t, piece_thread, &a);
        CHECK(!a.bad && !r.bad, "%s: %d calls failed", k[i].name, (int)a.bad);
        qsort(got, t * PIECES, 16, cmp16); qsort(want, t * PIECES, 16, cmp16);
        CHECK(!memcmp(got, want, t * PIECES * 16), "%s, %d threads: output no single thread makes", k[i].name, t);
        if (a.c) { CryptDestroyKey(a.c); CryptDestroyKey(r.c); } else { BCryptDestroyKey(a.n); BCryptDestroyKey(r.n); }
    }
}

/* ---- keyhash: one key and one hash together: the hash sees the plaintext in the key's order */
static void part_keyhash(void)
{
    static const int hash[] = { 0, 3, 7, 9 };
    static BYTE got[4 * PIECES][16], want[4 * PIECES][16];
    for (int i = 0; i < N(hash); i++) for (int dec = 0; dec < 2; dec++) {
        struct piece a = { capi_key(CALG_RC4, 16, 0), NULL, capi_hash(&capi_kinds[hash[i]]), dec, 0, got }, r = a;
        BYTE v[64], w[64];
        r.c = capi_key(CALG_RC4, 16, 0); r.h = capi_hash(&capi_kinds[hash[i]]); r.out = want;
        for (int x = 0; x < 3; x++) piece_thread(&r, x);
        par(3, piece_thread, &a);
        CHECK(!a.bad && !r.bad, "%s: %d calls failed", capi_kinds[hash[i]].name, (int)a.bad);
        capi_value(a.h, v); capi_value(r.h, w);
        CHECK(!memcmp(v, w, 64), "%s: the hash of %s", capi_kinds[hash[i]].name, dec ? "CryptDecrypt" : "CryptEncrypt");
        CryptDestroyHash(a.h); CryptDestroyHash(r.h); CryptDestroyKey(a.c); CryptDestroyKey(r.c);
    }
}

/* ---- prf: CALG_TLS1PRF's output while its label changes is that of one label or the other */
struct prf { HCRYPTHASH h; volatile LONG wrong, stop; BYTE ref[2][48]; };
static BYTE g_label[3000];
static void prf_label(HCRYPTHASH h, int which)
{
    CRYPT_DATA_BLOB b = { which ? sizeof g_label : 10, g_label };
    CHECK(CryptSetHashParam(h, HP_TLS1PRF_LABEL, (BYTE *)&b, 0), "label");
}
static void prf_thread(void *p, int i)
{
    struct prf *a = p;
    if (i) { for (int x = 0; !a->stop; x++) prf_label(a->h, x & 1); return; }
    for (int x = 0; x < 600; x++) {
        BYTE o[48]; DWORD n = 48;
        CHECK(CryptGetHashParam(a->h, HP_HASHVAL, o, &n, 0), "prf");
        if (memcmp(o, a->ref[0], 48) && memcmp(o, a->ref[1], 48)) InterlockedIncrement(&a->wrong);
    }
    InterlockedExchange(&a->stop, 1);
}
static void part_prf(void)
{
    struct prf a = { 0 };
    HCRYPTKEY k = capi_key(CALG_RC2, 16, CRYPT_IPSEC_HMAC_KEY);
    memset(g_label, 'L', sizeof g_label);
    CHECK(CryptCreateHash(g_prov, CALG_TLS1PRF, k, 0, &a.h), "CALG_TLS1PRF");
    for (int i = 0; i < 2; i++) { DWORD n = 48; prf_label(a.h, i); CHECK(CryptGetHashParam(a.h, HP_HASHVAL, a.ref[i], &n, 0), "prf"); }
    par(3, prf_thread, &a);
    CHECK(!a.wrong, "%d outputs of no label", (int)a.wrong);
    CryptDestroyHash(a.h); CryptDestroyKey(k);
}

/* ---- mix: everything at once on one key and one hash (locks of both in every combination), no crash, no hang */
struct mix { HCRYPTKEY k, x; HCRYPTHASH h; BCRYPT_KEY_HANDLE n; BCRYPT_HASH_HANDLE nh; };
static void mix_thread(void *p, int i)
{
    struct mix *a = p;
    unsigned rnd = 12345u * (i + 1);
    for (int x = 0; x < 2500; x++) {
        BYTE b[256] = { 0 }; DWORD n = 16; HCRYPTKEY k2 = 0; HCRYPTHASH h2 = 0;
        rnd = rnd * 1103515245u + 12345u;
        unsigned r = rnd >> 16;
        switch (r % 16) {
        case 0: CryptEncrypt(a->k, a->h, FALSE, 0, b, &n, sizeof b); break;
        case 1: CryptDecrypt(a->k, a->h, FALSE, 0, b, &n); break;
        case 2: CryptHashSessionKey(a->h, a->k, r >> 8 & 1); break;
        case 3: { DWORD m = r >> 8 & 1 ? CRYPT_MODE_ECB : CRYPT_MODE_CBC; CryptSetKeyParam(a->k, KP_MODE, (BYTE *)&m, 0); break; }
        case 4: CryptSetKeyParam(a->k, KP_IV, g_key, 0); break;
        case 5: { CRYPT_DATA_BLOB s = { 1 + (r >> 8) % 24, (BYTE *)g_key }; CryptSetKeyParam(a->k, KP_SALT_EX, (BYTE *)&s, 0); break; }
        case 6: n = sizeof b; CryptGetKeyParam(a->k, (r >> 8) % 8 + 1, b, &n, 0); break;
        case 7: if (CryptDuplicateKey(a->k, NULL, 0, &k2)) CryptDestroyKey(k2); break;
        case 8: if (CryptDuplicateHash(a->h, NULL, 0, &h2)) { n = sizeof b; CryptGetHashParam(h2, HP_HASHVAL, b, &n, 0); CryptDestroyHash(h2); } break;
        case 9: if (CryptCreateHash(g_prov, CALG_MAC, a->k, 0, &h2)) { CryptHashData(h2, b, 100, 0); CryptDestroyHash(h2); } break;
        case 10: n = sizeof b; CryptExportKey(a->k, i & 1 ? a->x : 0, i & 1 ? SIMPLEBLOB : PLAINTEXTKEYBLOB, 0, b, &n); break;
        case 11: CryptHashData(a->h, b, r % 200, 0); break;
        case 12: {
            const WCHAR *m = r >> 8 & 1 ? BCRYPT_CHAIN_MODE_CBC : BCRYPT_CHAIN_MODE_GCM;
            BCryptSetProperty(a->n, BCRYPT_CHAINING_MODE, (BYTE *)m, 32, 0); break;
        }
        case 13: {   /* the first part of a chained GCM message: the key keeps its state */
            BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO ai; BYTE mac[16] = { 0 }, tag[16], iv[16] = { 0 }; ULONG c;
            BCRYPT_INIT_AUTH_MODE_INFO(ai);
            ai.pbNonce = (BYTE *)g_key; ai.cbNonce = 12; ai.pbTag = tag; ai.cbTag = 16; ai.pbMacContext = mac; ai.cbMacContext = 16;
            ai.dwFlags = BCRYPT_AUTH_MODE_CHAIN_CALLS_FLAG;
            BCryptEncrypt(a->n, b, 32, &ai, iv, 16, b, 32, &c, 0); break;
        }
        case 14: {
            BCRYPT_KEY_HANDLE d = NULL; BCRYPT_HASH_HANDLE e = NULL; ULONG c;
            if (!BCryptDuplicateKey(a->n, &d, NULL, 0, 0)) BCryptDestroyKey(d);
            BCryptEncrypt(a->n, b, 32, NULL, NULL, 0, b, 32, &c, 0);
            if (!BCryptDuplicateHash(a->nh, &e, NULL, 0, 0)) { BCryptFinishHash(e, b, 16, 0); BCryptDestroyHash(e); }
            break;
        }
        case 15: if (r >> 8 & 1) BCryptSetProperty(a->nh, BCRYPT_INITIALIZATION_VECTOR, (BYTE *)g_key, 12, 0); else BCryptHashData(a->nh, b, r % 100, 0); break;
        }
    }
}
static void part_mix(void)
{
    HCRYPTPROV base = 0, strong = g_prov;
    CHECK(CryptAcquireContextW(&base, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT), "base provider");
    g_prov = base;   /* its RC2 keys take a salt */
    for (int i = 0; i < 2; i++) {
        struct mix a = { capi_key(CALG_RC2, 8, CRYPT_EXPORTABLE), 0, capi_hash(&capi_kinds[i ? 10 : 2]), cng_key(L"AES", BCRYPT_CHAIN_MODE_GCM, 16), cng_hash(&cng_kinds[11], BCRYPT_HASH_REUSABLE_FLAG) };
        CHECK(CryptGenKey(g_prov, AT_KEYEXCHANGE, 1024u << 16, &a.x), "exchange key");
        par(4, mix_thread, &a);
        /* and every object still works */
        BYTE b[16] = { 0 }, v[64]; DWORD n = 16;
        CHECK(CryptEncrypt(a.k, 0, FALSE, 0, b, &n, 16), "key after the mix");
        capi_value(a.h, v);
        BCryptSetProperty(a.nh, BCRYPT_INITIALIZATION_VECTOR, (BYTE *)g_key, 12, 0);
        CHECK(!BCryptHashData(a.nh, b, 16, 0) && !BCryptFinishHash(a.nh, v, 16, 0), "GMAC after the mix");
        CryptDestroyKey(a.k); CryptDestroyKey(a.x); CryptDestroyHash(a.h); BCryptDestroyKey(a.n); BCryptDestroyHash(a.nh);
    }
    g_prov = strong;
    CryptReleaseContext(base, 0);
}

/* ---- destroy: a handle destroyed under calls of other threads: they finish, then the handle is invalid */
struct des { int kind; HCRYPTHASH h; HCRYPTKEY k; BCRYPT_HASH_HANDLE nh; BCRYPT_KEY_HANDLE nk; volatile LONG in; };
static void des_thread(void *p, int i)
{
    struct des *a = p;
    BYTE b[512] = { 0 }; ULONG r; DWORD n;
    if (!i) {
        while (a->in < 2) YieldProcessor();
        switch (a->kind) {
        case 0: CHECK(CryptDestroyHash(a->h), "hash"); break;
        case 1: CHECK(CryptDestroyKey(a->k), "key"); break;
        case 2: CHECK(!BCryptDestroyHash(a->nh), "CNG hash"); break;
        case 3: CHECK(!BCryptDestroyKey(a->nk), "CNG key"); break;
        }
        return;
    }
    InterlockedIncrement(&a->in);
    for (;;) {
        NTSTATUS st;
        n = sizeof b;
        switch (a->kind) {
        case 0: if (CryptHashData(a->h, b, sizeof b, 0)) continue; CHECK(GetLastError() == ERROR_INVALID_PARAMETER, "destroyed hash"); return;
        case 1: if (CryptEncrypt(a->k, 0, FALSE, 0, b, &n, sizeof b)) continue; CHECK(GetLastError() == ERROR_INVALID_PARAMETER, "destroyed key"); return;
        case 2: if (!(st = BCryptHashData(a->nh, b, sizeof b, 0))) continue; CHECK(st == (NTSTATUS)0xC0000008, "destroyed CNG hash %#x", (unsigned)st); return;
        case 3: if (!(st = BCryptEncrypt(a->nk, b, sizeof b, NULL, NULL, 0, b, sizeof b, &r, 0))) continue; CHECK(st == (NTSTATUS)0xC0000008, "destroyed CNG key %#x", (unsigned)st); return;
        }
    }
}
static void part_destroy(void)
{
    for (int r = 0; r < 160; r++) {
        struct des a = { r & 3 };
        switch (a.kind) {
        case 0: a.h = capi_hash(&capi_kinds[r / 4 % N(capi_kinds)]); break;
        case 1: a.k = capi_key(CALG_AES_128, 16, 0); break;
        case 2: a.nh = cng_hash(&cng_kinds[r / 4 % N(cng_kinds)], 0); break;
        case 3: a.nk = cng_key(L"AES", BCRYPT_CHAIN_MODE_CBC, 16); break;
        }
        par(3, des_thread, &a);
    }
}

/* ---- fault: the buffer becomes unreadable under a call: the program's access violation, and the object is free again */
enum { BIG = 32 << 20 };
static jmp_buf g_jb;
static DWORD g_tid;
static BYTE *g_big;
static volatile LONG g_go, g_done;
static LONG CALLBACK fault_veh(EXCEPTION_POINTERS *e)
{
    if (e->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION || GetCurrentThreadId() != g_tid) return EXCEPTION_CONTINUE_SEARCH;
    ULONG_PTR at = e->ExceptionRecord->ExceptionInformation[1];
    if (at < (ULONG_PTR)g_big || at >= (ULONG_PTR)g_big + BIG) return EXCEPTION_CONTINUE_SEARCH;
    longjmp(g_jb, 1);
}
static DWORD WINAPI fault_taker(void *p)
{
    LARGE_INTEGER f, a, b; DWORD old; (void)p;
    QueryPerformanceFrequency(&f);
    while (!g_go) YieldProcessor();
    QueryPerformanceCounter(&a);
    do { YieldProcessor(); QueryPerformanceCounter(&b); } while (b.QuadPart - a.QuadPart < f.QuadPart / 1000);
    VirtualProtect(g_big, BIG, PAGE_NOACCESS, &old);
    InterlockedExchange(&g_done, 1);
    return 0;
}
typedef BOOL (*fault_fn)(void *obj, BYTE *p, DWORD n);
static BOOL f_cng_hash(void *o, BYTE *p, DWORD n) { return !BCryptHashData(o, p, n, 0); }
static BOOL f_cng_enc(void *o, BYTE *p, DWORD n) { ULONG r; return !BCryptEncrypt(o, p, n, NULL, NULL, 0, p, n, &r, 0); }
static BOOL f_cng_gcm(void *o, BYTE *p, DWORD n)
{
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO ai; BYTE tag[16]; ULONG r;
    BCRYPT_INIT_AUTH_MODE_INFO(ai);
    ai.pbNonce = (BYTE *)g_key; ai.cbNonce = 12; ai.pbTag = tag; ai.cbTag = 16;
    return !BCryptEncrypt(o, p, n, &ai, NULL, 0, p, n, &r, 0);
}
static BOOL f_capi_hash(void *o, BYTE *p, DWORD n) { return CryptHashData((HCRYPTHASH)o, p, n, 0); }
static BOOL f_capi_enc(void *o, BYTE *p, DWORD n) { return CryptEncrypt((HCRYPTKEY)o, 0, FALSE, 0, p, &n, n); }
static struct { HCRYPTKEY k; HCRYPTHASH h; } g_both;
static BOOL f_capi_both(void *o, BYTE *p, DWORD n) { (void)o; return CryptEncrypt(g_both.k, g_both.h, FALSE, 0, p, &n, n); }
static ULONG_PTR g_sslprov, g_dssprov;
static LONG (WINAPI *p_ssl_hash)(ULONG_PTR, ULONG_PTR, BYTE *, DWORD, DWORD);
static BOOL f_ssl_hash(void *o, BYTE *p, DWORD n) { return !p_ssl_hash(g_sslprov, (ULONG_PTR)o, p, n > 1 << 24 ? 1 << 24 : n, 0); }
static BOOL (WINAPI *p_dss_hash)(HCRYPTPROV, HCRYPTHASH, const BYTE *, DWORD, DWORD);
static BOOL f_dss_hash(void *o, BYTE *p, DWORD n) { return p_dss_hash(g_dssprov, (HCRYPTHASH)o, p, n, 0); }
static LONG CALLBACK stream_out(void *c, const BYTE *p, SIZE_T n, BOOL f) { (void)c; (void)p; (void)n; (void)f; return 0; }
static struct { LONG (CALLBACK *out)(void *, const BYTE *, SIZE_T, BOOL); void *c; } g_stream_info = { stream_out, NULL };
static void *g_desc;
static LONG (WINAPI *p_stream_open)(void *, DWORD, HWND, void *, void **), (WINAPI *p_stream_update)(void *, const BYTE *, SIZE_T, BOOL), (WINAPI *p_stream_close)(void *);
static BOOL f_stream(void *o, BYTE *p, DWORD n)
{
    LONG r = p_stream_update(*(void **)o, p, n, FALSE);
    if (r == NTE_NO_MEMORY) { p_stream_close(*(void **)o); p_stream_open(g_desc, 0, NULL, &g_stream_info, (void **)o); }   /* full */
    return !r;
}
struct after { fault_fn fn; void *obj; volatile LONG ok; };
static void after_thread(void *p, int i) { struct after *a = p; BYTE b[64] = { 0 }; (void)i; if (a->fn(a->obj, b, 64)) InterlockedIncrement(&a->ok); }
static void fault_one(const char *name, fault_fn fn, void *obj)
{
    volatile int faults = 0;
    for (volatile int r = 0; r < 40 && !faults; r++) {   /* until the page goes while the call runs, not before or after it */
        DWORD old;
        g_go = g_done = 0;
        HANDLE t = CreateThread(NULL, 0, fault_taker, NULL, 0, NULL);
        if (!setjmp(g_jb)) { g_go = 1; fn(obj, g_big, BIG); } else faults = faults + 1;
        CHECK(WaitForSingleObject(t, 30000) == WAIT_OBJECT_0, "%s: taker", name);
        CloseHandle(t);
        CHECK(VirtualProtect(g_big, BIG, PAGE_READWRITE, &old), "%s", name);
    }
    CHECK(faults, "%s: no access violation reached the program", name);
    struct after a = { fn, obj };
    par(2, after_thread, &a);
    CHECK(a.ok == 2, "%s: the object after the fault", name);
}
/* a call left by an access violation gives back its references to the key: destroyed, the key is freed. No call shows a
 * key that stays behind, the private memory does: some 700 bytes each */
enum { LEAK = 256 << 10 };
static volatile LONG g_leak_go, g_leak_done;
static DWORD WINAPI leak_taker(void *p)
{
    LARGE_INTEGER f, a, b; DWORD old; (void)p;
    QueryPerformanceFrequency(&f);
    for (LONG n = 1;; n++) {
        while (g_leak_go < n) { if (g_leak_go < 0) return 0; YieldProcessor(); }
        QueryPerformanceCounter(&a);
        do { YieldProcessor(); QueryPerformanceCounter(&b); } while (b.QuadPart - a.QuadPart < f.QuadPart / 20000);
        VirtualProtect(g_big + LEAK - 4096, 4096, PAGE_NOACCESS, &old);
        InterlockedExchange(&g_leak_done, n);
    }
}
static SIZE_T private_bytes(void) { PROCESS_MEMORY_COUNTERS_EX m = { sizeof m }; GetProcessMemoryInfo(GetCurrentProcess(), (PROCESS_MEMORY_COUNTERS *)&m, sizeof m); return m.PrivateUsage; }
static void part_leak(void)
{
    enum { ROUNDS = 600 };
    static const char *const names[] = { "CryptEncrypt", "CryptDecrypt" };
    for (volatile int d = 0; d < 2; d++) {
        volatile int faults = 0; volatile SIZE_T before = 0;
        g_leak_go = g_leak_done = 0;
        HANDLE t = CreateThread(NULL, 0, leak_taker, NULL, 0, NULL);
        for (volatile int i = 0; i < ROUNDS; i++) {
            DWORD n = LEAK, old;
            volatile HCRYPTKEY k = capi_key(CALG_RC4, 16, 0);
            if (i == ROUNDS / 5) { before = private_bytes(); faults = 0; }
            if (!setjmp(g_jb)) {
                g_leak_go = i + 1;
                if (d) CryptDecrypt(k, 0, FALSE, 0, g_big, &n); else CryptEncrypt(k, 0, FALSE, 0, g_big, &n, n);
            } else faults = faults + 1;
            while (g_leak_done != i + 1) YieldProcessor();
            VirtualProtect(g_big + LEAK - 4096, 4096, PAGE_READWRITE, &old);
            CHECK(CryptDestroyKey(k), "%s: destroy", names[d]);
        }
        SIZE_T grown = private_bytes() - before;
        g_leak_go = -1;
        WaitForSingleObject(t, 5000); CloseHandle(t);
        CHECK(faults > ROUNDS / 4, "%s: %d faults", names[d], faults);
        CHECK((LONG_PTR)grown < faults * 350, "%s: %d keys left by a fault, %d KB more private memory", names[d], faults, (int)(grown >> 10));
        printf("leak: %s: %d faults, %d KB\n", names[d], faults, (int)(LONG_PTR)grown / 1024);
    }
}
static void part_fault(const char *only)
{
    g_tid = GetCurrentThreadId();
    g_big = VirtualAlloc(NULL, BIG, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(g_big, "memory");
    memset(g_big, 1, BIG);
    void *veh = AddVectoredExceptionHandler(1, fault_veh);
    HMODULE nc = LoadLibraryW(L"ncrypt.dll"), dss = LoadLibraryW(L"dssenh.dll");
    LONG (WINAPI *ssl_open)(ULONG_PTR *, const WCHAR *, DWORD) = (void *)GetProcAddress(nc, "SslOpenProvider");
    LONG (WINAPI *ssl_new)(ULONG_PTR, ULONG_PTR *, DWORD, DWORD, DWORD) = (void *)GetProcAddress(nc, "SslCreateHandshakeHash");
    LONG (WINAPI *ssl_free)(ULONG_PTR, DWORD) = (void *)GetProcAddress(nc, "SslFreeObject");
    p_ssl_hash = (void *)GetProcAddress(nc, "SslHashHandshake");
    BOOL (WINAPI *dss_open)(HCRYPTPROV *, const char *, DWORD, const void *) = (void *)GetProcAddress(dss, "CPAcquireContext");
    BOOL (WINAPI *dss_new)(HCRYPTPROV, ALG_ID, HCRYPTKEY, DWORD, HCRYPTHASH *) = (void *)GetProcAddress(dss, "CPCreateHash");
    p_dss_hash = (void *)GetProcAddress(dss, "CPHashData");
    struct { DWORD v; void *a, *b; DWORD type; BYTE *c; DWORD n; const char *name; } vt = { 3, NULL, NULL, PROV_DSS_DH };
    ULONG_PTR sh = 0; HCRYPTHASH dh = 0; void *stream = NULL;
    LONG (WINAPI *desc_new)(const WCHAR *, DWORD, void **) = (void *)GetProcAddress(nc, "NCryptCreateProtectionDescriptor");
    LONG (WINAPI *desc_close)(void *) = (void *)GetProcAddress(nc, "NCryptCloseProtectionDescriptor");
    p_stream_open = (void *)GetProcAddress(nc, "NCryptStreamOpenToProtect");
    p_stream_update = (void *)GetProcAddress(nc, "NCryptStreamUpdate");
    p_stream_close = (void *)GetProcAddress(nc, "NCryptStreamClose");
    CHECK(!desc_new(L"LOCAL=user", 0, &g_desc) && !p_stream_open(g_desc, 0, NULL, &g_stream_info, &stream), "NCryptStream*");
    CHECK(!ssl_open(&g_sslprov, L"Microsoft SSL Protocol Provider", 0) && !ssl_new(g_sslprov, &sh, 0x0303, 0xC02F, 0), "Ssl*");
    CHECK(dss_open(&g_dssprov, NULL, CRYPT_VERIFYCONTEXT, &vt) && dss_new(g_dssprov, CALG_SHA1, 0, 0, &dh), "dssenh");
    HCRYPTHASH h = capi_hash(&capi_kinds[3]); HCRYPTKEY k = capi_key(CALG_AES_128, 16, 0);
    BCRYPT_HASH_HANDLE nh = cng_hash(&cng_kinds[4], 0);
    BCRYPT_KEY_HANDLE cbc = cng_key(L"AES", BCRYPT_CHAIN_MODE_CBC, 16), gcm = cng_key(L"AES", BCRYPT_CHAIN_MODE_GCM, 16);
    g_both.k = k; g_both.h = h;
    const struct { const char *name; fault_fn fn; void *o; } t[] = {
        { "BCryptHashData", f_cng_hash, nh }, { "CryptHashData", f_capi_hash, (void *)h }, { "CryptEncrypt", f_capi_enc, (void *)k },
        { "CryptEncrypt+hash", f_capi_both, NULL }, { "BCryptEncrypt-CBC", f_cng_enc, cbc }, { "BCryptEncrypt-GCM", f_cng_gcm, gcm },
        { "SslHashHandshake", f_ssl_hash, (void *)sh }, { "CPHashData", f_dss_hash, (void *)dh },
        { "NCryptStreamUpdate", f_stream, &stream } };
    for (int i = 0; i < N(t); i++) if (!only || !strcmp(only, t[i].name)) fault_one(t[i].name, t[i].fn, t[i].o);
    if (!only || !strcmp(only, "leak")) part_leak();
    BCryptDestroyKey(cbc); BCryptDestroyKey(gcm); BCryptDestroyHash(nh); CryptDestroyHash(h); CryptDestroyKey(k); ssl_free(sh, 0); p_stream_close(stream); desc_close(g_desc);
    RemoveVectoredExceptionHandler(veh);
    VirtualFree(g_big, 0, MEM_RELEASE);
}

/* ---- import: BCryptImportKey's out variable changes under the call: nothing but the variable is written */
static BYTE g_canary[4096];
struct imp { void *volatile slot; volatile LONG stop; BYTE blob[128]; ULONG n; };
static void imp_thread(void *p, int i)
{
    struct imp *a = p;
    if (i) { while (!a->stop) a->slot = g_canary; return; }
    BCRYPT_ALG_HANDLE alg = NULL;
    CHECK(!BCryptOpenAlgorithmProvider(&alg, L"AES", NULL, 0), "AES");
    for (int x = 0; x < 6000; x++) CHECK(!BCryptImportKey(alg, NULL, BCRYPT_OPAQUE_KEY_BLOB, (void **)&a->slot, NULL, 0, a->blob, a->n, 0), "import");
    BCryptCloseAlgorithmProvider(alg, 0);
    InterlockedExchange(&a->stop, 1);
}
static void part_import(void)
{
    static struct imp a;
    BCRYPT_KEY_HANDLE k = cng_key(L"AES", BCRYPT_CHAIN_MODE_GCM, 16), b = NULL; BCRYPT_ALG_HANDLE alg = NULL; WCHAR m[32]; ULONG r;
    CHECK(!BCryptExportKey(k, NULL, BCRYPT_OPAQUE_KEY_BLOB, a.blob, sizeof a.blob, &a.n, 0), "export");
    memset(g_canary, 0xCC, sizeof g_canary);
    par(2, imp_thread, &a);
    int hit = 0;
    for (int i = 0; i < (int)sizeof g_canary; i++) hit += g_canary[i] != 0xCC;
    CHECK(!hit, "%d bytes of another object written", hit);
    /* the blob's chaining mode still arrives */
    CHECK(!BCryptOpenAlgorithmProvider(&alg, L"AES", NULL, 0) && !BCryptImportKey(alg, NULL, BCRYPT_OPAQUE_KEY_BLOB, &b, NULL, 0, a.blob, a.n, 0) &&
          !BCryptGetProperty(b, BCRYPT_CHAINING_MODE, (BYTE *)m, sizeof m, &r, 0) && !wcscmp(m, BCRYPT_CHAIN_MODE_GCM), "mode");
    BCryptDestroyKey(k); BCryptDestroyKey(b); BCryptCloseAlgorithmProvider(alg, 0);
}

/* ---- pair: one key pair finalized by four threads, then signing and verifying with it at once */
struct pair { BCRYPT_KEY_HANDLE k; volatile LONG won; };
static void pair_thread(void *p, int i)
{
    struct pair *a = p; BYTE sig[256]; ULONG n; (void)i;
    if (!BCryptFinalizeKeyPair(a->k, 0)) InterlockedIncrement(&a->won);
    for (int x = 0; x < 30; x++) CHECK(!BCryptSignHash(a->k, NULL, (BYTE *)g_key, 32, sig, sizeof sig, &n, 0) && !BCryptVerifySignature(a->k, NULL, (BYTE *)g_key, 32, sig, n, 0), "sign and verify");
}
static void part_pair(void)
{
    for (int r = 0; r < 10; r++) {
        struct pair a = { NULL }; BCRYPT_ALG_HANDLE alg = NULL;
        CHECK(!BCryptOpenAlgorithmProvider(&alg, L"ECDSA_P256", NULL, 0) && !BCryptGenerateKeyPair(alg, &a.k, 256, 0), "key pair");
        par(4, pair_thread, &a);
        CHECK(a.won == 1, "%d threads finalized it", (int)a.won);
        BCryptDestroyKey(a.k); BCryptCloseAlgorithmProvider(alg, 0);
    }
}

/* ---- bench: ns per call, one thread, best of five short runs */
static void bench(const char *only)
{
    static BYTE big[1 << 20];
    static const DWORD len[] = { 16, 1024, 1 << 20 };
    const struct { const char *name; fault_fn fn; void *o; } t[] = {
        { "BCryptHashData-SHA256", f_cng_hash, cng_hash(&cng_kinds[4], 0) }, { "BCryptHashData-CMAC", f_cng_hash, cng_hash(&cng_kinds[10], 0) },
        { "BCryptEncrypt-CBC", f_cng_enc, cng_key(L"AES", BCRYPT_CHAIN_MODE_CBC, 16) }, { "BCryptEncrypt-GCM", f_cng_gcm, cng_key(L"AES", BCRYPT_CHAIN_MODE_GCM, 16) },
        { "CryptHashData-SHA1", f_capi_hash, (void *)capi_hash(&capi_kinds[3]) }, { "CryptEncrypt-RC4", f_capi_enc, (void *)capi_key(CALG_RC4, 16, 0) },
        { "CryptEncrypt-AES", f_capi_enc, (void *)capi_key(CALG_AES_128, 16, 0) } };
    LARGE_INTEGER f, a, b; BYTE rnd[16];
    QueryPerformanceFrequency(&f);
    for (int i = 0; i <= N(t); i++) if (!only || !strcmp(only, i < N(t) ? t[i].name : "BCryptGenRandom")) for (int l = 0; l < (i < N(t) ? N(len) : 1); l++) {
        double best = 1e30; int n = 1;
        for (int r = 0; r < 6; r++) {
            QueryPerformanceCounter(&a);
            for (int x = 0; x < n; x++) if (i < N(t)) t[i].fn(t[i].o, big, len[l]); else BCryptGenRandom(NULL, rnd, 16, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
            QueryPerformanceCounter(&b);
            double ns = (double)(b.QuadPart - a.QuadPart) * 1e9 / (double)f.QuadPart / n;
            if (!r) { double c = 5e6 / (ns + 1); n = c < 1 ? 1 : c > 60000 ? 60000 : (int)c; if (n < 2000 && len[l] < 1 << 20) n = 2000; }
            else if (ns < best) best = ns;
        }
        printf("BENCH %s %u %.1f\n", i < N(t) ? t[i].name : "BCryptGenRandom", i < N(t) ? (unsigned)len[l] : 16u, best);
    }
}

int main(int argc, char **argv)
{
    const char *part = argc > 1 ? argv[1] : NULL;
    static const struct { const char *name; void (*fn)(void); } parts[] = {
        { "hash", part_hash }, { "finish", part_finish }, { "value", part_value }, { "key", part_key }, { "keyhash", part_keyhash }, { "prf", part_prf },
        { "mix", part_mix }, { "destroy", part_destroy }, { "import", part_import }, { "pair", part_pair } };
    setvbuf(stdout, NULL, _IONBF, 0);
    memset(g_a5, 0xA5, sizeof g_a5);
    CHECK(CryptAcquireContextW(&g_prov, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT), "provider");
    if (part && !strcmp(part, "bench")) { bench(argc > 2 ? argv[2] : NULL); return 0; }
    for (int i = 0; i < N(parts); i++) if (!part || !strcmp(part, parts[i].name)) {
        ULONGLONG t = GetTickCount64();
        parts[i].fn();
        printf("%s: %u ms\n", parts[i].name, (unsigned)(GetTickCount64() - t));
    }
    if (!part || !strncmp(part, "fault", 5)) part_fault(argc > 2 ? argv[2] : NULL);
    CryptReleaseContext(g_prov, 0);
    if (g_fail) { printf("TEST_CRYPTO_THREADS_1440 FAILED (%d)\n", (int)g_fail); return 1; }
    printf("TEST_CRYPTO_THREADS_1440 OK\n");
    return 0;
}
