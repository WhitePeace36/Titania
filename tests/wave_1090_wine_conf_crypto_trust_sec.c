/* Wave 1090: Wine secur32:ntlm (testAuth / testSignSeal against a fake server) on Win11 26100 terms.
 * The NTLM client answers a real (non-loopback) server's CHALLENGE with an NTLMv2 AUTHENTICATE made from the
 * explicit credentials ([MS-NLMP] 3.1.5.1.2) instead of SEC_E_UNSUPPORTED_FUNCTION; the context then signs and
 * seals the MS-NLMP way (extended session security, key exchange), or gives dummy signatures when the server
 * negotiated only ALWAYS_SIGN. Everything is checked as the server would: NTOWFv2, NTProofStr, the session key,
 * the sealed bytes and signatures are recomputed here with BCrypt (MD4, MD5, HMAC-MD5, RC4). */
#define SECURITY_WIN32
#include <windows.h>
#include <sspi.h>
#include <bcrypt.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static void put16(BYTE *p, unsigned v) { p[0] = (BYTE)v; p[1] = (BYTE)(v >> 8); }
static void put32(BYTE *p, uint32_t v) { put16(p, v & 0xFFFF); put16(p + 2, v >> 16); }
static unsigned get16(const BYTE *p) { return p[0] | p[1] << 8; }
static uint32_t get32(const BYTE *p) { return get16(p) | (uint32_t)get16(p + 2) << 16; }

/* hash (or HMAC with key) over up to three parts */
static void bhash(const WCHAR *alg, const BYTE *key, ULONG klen, const void *a, ULONG an, const void *b, ULONG bn,
                  const void *c, ULONG cn, BYTE *out, ULONG olen)
{
    BCRYPT_ALG_HANDLE h = NULL; BCRYPT_HASH_HANDLE hh = NULL;
    BCryptOpenAlgorithmProvider(&h, alg, NULL, key ? BCRYPT_ALG_HANDLE_HMAC_FLAG : 0);
    BCryptCreateHash(h, &hh, NULL, 0, (BYTE *)key, klen, 0);
    if (an) BCryptHashData(hh, (BYTE *)a, an, 0);
    if (bn) BCryptHashData(hh, (BYTE *)b, bn, 0);
    if (cn) BCryptHashData(hh, (BYTE *)c, cn, 0);
    BCryptFinishHash(hh, out, olen, 0);
    BCryptDestroyHash(hh);
    BCryptCloseAlgorithmProvider(h, 0);
}

/* the first n bytes of the RC4 key stream of a 16-byte key */
static void rc4_stream(const BYTE key[16], BYTE *out, ULONG n)
{
    BCRYPT_ALG_HANDLE h = NULL; BCRYPT_KEY_HANDLE k = NULL;
    BYTE zero[64] = { 0 };
    ULONG got = 0;
    BCryptOpenAlgorithmProvider(&h, BCRYPT_RC4_ALGORITHM, NULL, 0);
    BCryptGenerateSymmetricKey(h, &k, NULL, 0, (BYTE *)key, 16, 0);
    BCryptEncrypt(k, zero, n, NULL, NULL, 0, out, n, &got, 0);
    BCryptDestroyKey(k);
    BCryptCloseAlgorithmProvider(h, 0);
}

static void magic_key(const BYTE esk[16], const char *magic, BYTE out[16])
{
    bhash(BCRYPT_MD5_ALGORITHM, NULL, 0, esk, 16, magic, (ULONG)strlen(magic) + 1, NULL, 0, out, 16);
}

static const BYTE server_chal[8] = { 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef };
static const BYTE av_time[8] = { 0x00, 0x90, 0xd3, 0x36, 0xb7, 0x34, 0xd9, 0x01 };

/* CHALLENGE_MESSAGE with TargetInfo (NbDomainName "Domain", NbComputerName "Server", optional timestamp, EOL) */
static ULONG make_challenge(BYTE *t, uint32_t flags, BOOL timestamp)
{
    BYTE *ti = t + 56, *p = ti;
    memset(t, 0, 256);
    memcpy(t, "NTLMSSP", 8);
    put32(t + 8, 2);
    put32(t + 20, flags);
    memcpy(t + 24, server_chal, 8);
    put16(p, 2); put16(p + 2, 12); memcpy(p + 4, L"Domain", 12); p += 16;
    put16(p, 1); put16(p + 2, 12); memcpy(p + 4, L"Server", 12); p += 16;
    if (timestamp) { put16(p, 7); put16(p + 2, 8); memcpy(p + 4, av_time, 8); p += 12; }
    p += 4;   /* MsvAvEOL */
    put16(t + 40, (unsigned)(p - ti)); put16(t + 42, (unsigned)(p - ti)); put32(t + 44, 56);
    return (ULONG)(p - t);
}

/* runs leg 1 and leg 2 against the challenge; leg 2's status, the AUTHENTICATE in t3 */
static SECURITY_STATUS client_legs(CredHandle *cred, CtxtHandle *ctx, ULONG req, BYTE *t2, ULONG n2, BYTE *t3, ULONG *n3)
{
    TimeStamp ttl; ULONG attr = 0;
    BYTE t1[256];
    SecBuffer b1 = { sizeof t1, SECBUFFER_TOKEN, t1 };
    SecBufferDesc d1 = { SECBUFFER_VERSION, 1, &b1 };
    SECURITY_STATUS st = InitializeSecurityContextW(cred, NULL, NULL, req, 0, SECURITY_NETWORK_DREP, NULL, 0, ctx, &d1, &attr, &ttl);
    CHECK(st == SEC_I_CONTINUE_NEEDED, "leg 1 st=%#lx", (unsigned long)st);
    if (st != SEC_I_CONTINUE_NEEDED) return st;
    SecBuffer b2 = { n2, SECBUFFER_TOKEN, t2 }, b3 = { *n3, SECBUFFER_TOKEN, t3 };
    SecBufferDesc d2 = { SECBUFFER_VERSION, 1, &b2 }, d3 = { SECBUFFER_VERSION, 1, &b3 };
    st = InitializeSecurityContextW(cred, ctx, NULL, req, 0, SECURITY_NETWORK_DREP, &d2, 0, ctx, &d3, &attr, &ttl);
    *n3 = b3.cbBuffer;
    return st;
}

static SEC_WINNT_AUTH_IDENTITY_W id_w = { (unsigned short *)L"User", 4, (unsigned short *)L"Domain", 6,
                                          (unsigned short *)L"Password", 8, SEC_WINNT_AUTH_IDENTITY_UNICODE };

static BOOL acquire(CredHandle *cred, void *id)
{
    TimeStamp ttl;
    SECURITY_STATUS st = AcquireCredentialsHandleW(NULL, (SEC_WCHAR *)L"NTLM", SECPKG_CRED_OUTBOUND, NULL, id, NULL, NULL, cred, &ttl);
    CHECK(st == SEC_E_OK, "AcquireCredentialsHandle st=%#lx", (unsigned long)st);
    return st == SEC_E_OK;
}

/* signing and sealing server: NTLMv2 response, key exchange, MS-NLMP sign/seal */
static void test_ntlmv2_sign_seal(void)
{
    CredHandle cred; CtxtHandle ctx;
    if (!acquire(&cred, &id_w)) return;
    BYTE t2[256], t3[2048];
    ULONG n2 = make_challenge(t2, 0xE28A8237u /* UNICODE | OEM */, TRUE), n3 = sizeof t3;
    SECURITY_STATUS st = client_legs(&cred, &ctx, ISC_REQ_CONFIDENTIALITY | ISC_REQ_INTEGRITY | ISC_REQ_CONNECTION, t2, n2, t3, &n3);
    CHECK(st == SEC_E_OK, "leg 2 st=%#lx (was SEC_E_UNSUPPORTED_FUNCTION)", (unsigned long)st);
    if (st != SEC_E_OK) { FreeCredentialsHandle(&cred); return; }
    CHECK(n3 >= 72 && !memcmp(t3, "NTLMSSP\0\3\0\0\0", 12), "AUTHENTICATE header");
    uint32_t neg = get32(t3 + 60);
    CHECK((neg & 0x60080030u) == 0x60080030u, "negotiated flags %#x", neg);
    CHECK((neg & 3u) == 1u, "UNICODE without OEM %#x", neg);

    /* names, Unicode */
    CHECK(get16(t3 + 36) == 8 && get32(t3 + 40) + 8 <= n3 && !memcmp(t3 + get32(t3 + 40), L"User", 8), "user name");
    CHECK(get16(t3 + 28) == 12 && get32(t3 + 32) + 12 <= n3 && !memcmp(t3 + get32(t3 + 32), L"Domain", 12), "domain name");
    /* a server timestamp: LmChallengeResponse is Z(24) */
    static const BYTE z24[24];
    CHECK(get16(t3 + 12) == 24 && get32(t3 + 16) + 24 <= n3 && !memcmp(t3 + get32(t3 + 16), z24, 24), "LM response not Z(24)");

    /* NtChallengeResponse = NTProofStr || temp, temp = 1, 1, Z(6), the server's timestamp, client challenge, ... */
    unsigned ntlen = get16(t3 + 20);
    const BYTE *nt = t3 + get32(t3 + 24);
    CHECK(ntlen >= 16 + 28 + (n2 - 56) + 4 && get32(t3 + 24) + ntlen <= n3, "NT response length %u", ntlen);
    if (ntlen < 48 || get32(t3 + 24) + ntlen > n3) goto done;
    CHECK(nt[16] == 1 && nt[17] == 1 && !memcmp(nt + 24, av_time, 8) && !memcmp(nt + 16 + 28, t2 + 56, n2 - 56), "NTLMv2 temp");
    BYTE nth[16], ntowf[16], proof[16], sbk[16], esk[16], ks[64];
    bhash(BCRYPT_MD4_ALGORITHM, NULL, 0, L"Password", 16, NULL, 0, NULL, 0, nth, 16);
    bhash(BCRYPT_MD5_ALGORITHM, nth, 16, L"USER", 8, L"Domain", 12, NULL, 0, ntowf, 16);
    bhash(BCRYPT_MD5_ALGORITHM, ntowf, 16, server_chal, 8, nt + 16, ntlen - 16, NULL, 0, proof, 16);
    CHECK(!memcmp(proof, nt, 16), "NTProofStr does not verify");
    /* KEY_EXCH: ExportedSessionKey = RC4(SessionBaseKey, EncryptedRandomSessionKey) = SECPKG_ATTR_SESSION_KEY */
    bhash(BCRYPT_MD5_ALGORITHM, ntowf, 16, nt, 16, NULL, 0, NULL, 0, sbk, 16);
    CHECK(get16(t3 + 52) == 16 && get32(t3 + 56) + 16 <= n3, "EncryptedRandomSessionKey");
    rc4_stream(sbk, ks, 16);
    for (int i = 0; i < 16; i++) esk[i] = t3[get32(t3 + 56) + i] ^ ks[i];
    SecPkgContext_SessionKey sk = { 0 };
    st = QueryContextAttributesW(&ctx, SECPKG_ATTR_SESSION_KEY, &sk);
    CHECK(st == SEC_E_OK && sk.SessionKeyLength == 16 && sk.SessionKey && !memcmp(sk.SessionKey, esk, 16), "session key st=%#lx", (unsigned long)st);
    if (sk.SessionKey) FreeContextBuffer(sk.SessionKey);

    /* EncryptMessage "Plaintext" (seq 0), then MakeSignature (seq 1): one client-to-server RC4 stream */
    BYTE sign[16], seal[16], data[18], sig[16], h[16];
    magic_key(esk, "session key to client-to-server signing key magic constant", sign);
    magic_key(esk, "session key to client-to-server sealing key magic constant", seal);
    rc4_stream(seal, ks, 18 + 8 + 8 + 3 + 8);
    memcpy(data, L"Plaintext", 18);
    SecBuffer mb[2] = { { 18, SECBUFFER_DATA, data }, { 16, SECBUFFER_TOKEN, sig } };
    SecBufferDesc md = { SECBUFFER_VERSION, 2, mb };
    st = EncryptMessage(&ctx, 0, &md, 0);
    CHECK(st == SEC_E_OK && mb[1].cbBuffer == 16, "EncryptMessage st=%#lx", (unsigned long)st);
    BYTE seq[4] = { 0 }, exp[16] = { 1 };
    bhash(BCRYPT_MD5_ALGORITHM, sign, 16, seq, 4, L"Plaintext", 18, NULL, 0, h, 16);
    for (int i = 0; i < 8; i++) exp[4 + i] = h[i] ^ ks[18 + i];
    int sealed_ok = 1;
    for (int i = 0; i < 18; i++) sealed_ok &= data[i] == (((const BYTE *)L"Plaintext")[i] ^ ks[i]);
    CHECK(sealed_ok, "sealed bytes");
    CHECK(!memcmp(sig, exp, 16), "seal signature");

    BYTE msg[5];
    memcpy(msg, "hello", 5);
    SecBuffer sb[2] = { { 5, SECBUFFER_DATA, msg }, { 16, SECBUFFER_TOKEN, sig } };
    SecBufferDesc sd = { SECBUFFER_VERSION, 2, sb };
    st = MakeSignature(&ctx, 0, &sd, 1234 /* ignored: the connection numbers its messages */);
    put32(seq, 1);
    bhash(BCRYPT_MD5_ALGORITHM, sign, 16, seq, 4, msg, 5, NULL, 0, h, 16);
    for (int i = 0; i < 8; i++) exp[4 + i] = h[i] ^ ks[26 + i];
    put32(exp + 12, 1);
    CHECK(st == SEC_E_OK && !memcmp(sig, exp, 16) && !memcmp(msg, "hello", 5), "MakeSignature st=%#lx", (unsigned long)st);

    /* EncryptMessage (seq 2): READONLY data is neither signed nor sealed, READONLY_WITH_CHECKSUM data only signed */
    BYTE wr[3], ro[2], ck[2];
    memcpy(wr, "abc", 3); memcpy(ro, "ro", 2); memcpy(ck, "ck", 2);
    SecBuffer xb[4] = { { 3, SECBUFFER_DATA, wr }, { 2, SECBUFFER_DATA | SECBUFFER_READONLY, ro },
                        { 2, SECBUFFER_DATA | SECBUFFER_READONLY_WITH_CHECKSUM, ck }, { 16, SECBUFFER_TOKEN, sig } };
    SecBufferDesc xd = { SECBUFFER_VERSION, 4, xb };
    st = EncryptMessage(&ctx, 0, &xd, 0);
    put32(seq, 2);
    bhash(BCRYPT_MD5_ALGORITHM, sign, 16, seq, 4, "abc", 3, "ck", 2, h, 16);
    for (int i = 0; i < 8; i++) exp[4 + i] = h[i] ^ ks[37 + i];
    put32(exp + 12, 2);
    sealed_ok = 1;
    for (int i = 0; i < 3; i++) sealed_ok &= wr[i] == (BYTE)("abc"[i] ^ ks[34 + i]);
    CHECK(st == SEC_E_OK && sealed_ok && !memcmp(ro, "ro", 2) && !memcmp(ck, "ck", 2), "read-only EncryptMessage st=%#lx", (unsigned long)st);
    CHECK(!memcmp(sig, exp, 16), "READONLY buffer signed or READONLY_WITH_CHECKSUM buffer not signed");

    /* the server seals "Reply" (its seq 0): DecryptMessage restores it; a changed byte is SEC_E_MESSAGE_ALTERED */
    magic_key(esk, "session key to server-to-client signing key magic constant", sign);
    magic_key(esk, "session key to server-to-client sealing key magic constant", seal);
    rc4_stream(seal, ks, 5 + 8 + 5 + 8);
    BYTE reply[5], rsig[16] = { 1 };
    put32(seq, 0);
    bhash(BCRYPT_MD5_ALGORITHM, sign, 16, seq, 4, "Reply", 5, NULL, 0, h, 16);
    for (int i = 0; i < 5; i++) reply[i] = (BYTE)("Reply"[i] ^ ks[i]);
    for (int i = 0; i < 8; i++) rsig[4 + i] = h[i] ^ ks[5 + i];
    SecBuffer rb[2] = { { 5, SECBUFFER_DATA, reply }, { 16, SECBUFFER_TOKEN, rsig } };
    SecBufferDesc rd = { SECBUFFER_VERSION, 2, rb };
    ULONG qop = 0xdeadbeef;
    st = DecryptMessage(&ctx, &rd, 0, &qop);
    CHECK(st == SEC_E_OK && !memcmp(reply, "Reply", 5), "DecryptMessage st=%#lx", (unsigned long)st);
    /* its seq 1, one bit flipped in transit */
    put32(seq, 1);
    bhash(BCRYPT_MD5_ALGORITHM, sign, 16, seq, 4, "Again", 5, NULL, 0, h, 16);
    for (int i = 0; i < 5; i++) reply[i] = (BYTE)("Again"[i] ^ ks[13 + i]);
    memset(rsig, 0, sizeof rsig); rsig[0] = 1; put32(rsig + 12, 1);
    for (int i = 0; i < 8; i++) rsig[4 + i] = h[i] ^ ks[18 + i];
    reply[2] ^= 0x40;
    st = DecryptMessage(&ctx, &rd, 0, &qop);
    CHECK(st == SEC_E_MESSAGE_ALTERED, "tampered DecryptMessage st=%#lx", (unsigned long)st);
done:
    DeleteSecurityContext(&ctx);
    FreeCredentialsHandle(&cred);
}

/* Wine's fake server: no SIGN/SEAL, only ALWAYS_SIGN -- dummy signatures, ANSI credentials */
static void test_fake_server_dummy_signature(void)
{
    SEC_WINNT_AUTH_IDENTITY_A id = { (unsigned char *)"testuser", 8, (unsigned char *)"WORKGROUP", 9,
                                     (unsigned char *)"testpass", 8, SEC_WINNT_AUTH_IDENTITY_ANSI };
    CredHandle cred; CtxtHandle ctx;
    if (!acquire(&cred, &id)) return;
    BYTE t2[256], t3[2048];
    ULONG n2 = make_challenge(t2, 0xA08A8205u, FALSE), n3 = sizeof t3;
    SECURITY_STATUS st = client_legs(&cred, &ctx, ISC_REQ_CONNECTION, t2, n2, t3, &n3);
    CHECK(st == SEC_E_OK, "fake server leg 2 st=%#lx", (unsigned long)st);
    if (st != SEC_E_OK) { FreeCredentialsHandle(&cred); return; }
    /* no server timestamp: an LMv2 response = HMAC_MD5(NTOWFv2, server || client challenge) || client challenge */
    const BYTE *nt = t3 + get32(t3 + 24), *lm = t3 + get32(t3 + 16);
    BYTE nth[16], ntowf[16], h[16];
    bhash(BCRYPT_MD4_ALGORITHM, NULL, 0, L"testpass", 16, NULL, 0, NULL, 0, nth, 16);
    bhash(BCRYPT_MD5_ALGORITHM, nth, 16, L"TESTUSER", 16, L"WORKGROUP", 18, NULL, 0, ntowf, 16);
    CHECK(get16(t3 + 12) == 24 && !memcmp(lm + 16, nt + 16 + 16, 8), "LMv2 client challenge");
    bhash(BCRYPT_MD5_ALGORITHM, ntowf, 16, server_chal, 8, lm + 16, 8, NULL, 0, h, 16);
    CHECK(!memcmp(h, lm, 16), "LMv2 response");
    CHECK(get16(t3 + 52) == 0 && !(get32(t3 + 60) & 0x40000030u), "no key exchange, no sign/seal: %#x", get32(t3 + 60));

    static const BYTE dummy[16] = { 1 };
    BYTE msg[13], sig[16];
    memcpy(msg, "Hello, world!", 13);
    SecBuffer nb[2] = { { 16, SECBUFFER_DATA, sig }, { 13, SECBUFFER_DATA, msg } };
    SecBufferDesc nd = { SECBUFFER_VERSION, 2, nb };
    st = MakeSignature(&ctx, 0, &nd, 0);
    CHECK(st == SEC_E_INVALID_TOKEN, "MakeSignature without a token buffer st=%#lx", (unsigned long)st);
    SecBuffer sb[2] = { { 16, SECBUFFER_TOKEN, sig }, { 13, SECBUFFER_DATA, msg } };
    SecBufferDesc sd = { SECBUFFER_VERSION, 2, sb };
    st = MakeSignature(&ctx, 0, &sd, 0);
    CHECK(st == SEC_E_OK && !memcmp(sig, dummy, 16), "dummy MakeSignature st=%#lx", (unsigned long)st);
    ULONG qop = 0xdeadbeef;
    st = VerifySignature(&ctx, &sd, 0, &qop);
    CHECK(st == SEC_E_OK && qop == 0xdeadbeef, "dummy VerifySignature st=%#lx", (unsigned long)st);
    sig[5] = 0x11;
    st = VerifySignature(&ctx, &sd, 0, &qop);
    CHECK(st == SEC_E_MESSAGE_ALTERED, "non-dummy VerifySignature st=%#lx", (unsigned long)st);
    st = EncryptMessage(&ctx, 0, &sd, 0);
    CHECK(st == SEC_E_UNSUPPORTED_FUNCTION, "EncryptMessage without sign/seal st=%#lx", (unsigned long)st);
    DeleteSecurityContext(&ctx);
    FreeCredentialsHandle(&cred);
}

/* malformed challenges fail with SEC_E_INVALID_TOKEN, no AUTHENTICATE */
static void test_bad_challenges(void)
{
    CredHandle cred; CtxtHandle ctx;
    if (!acquire(&cred, &id_w)) return;
    BYTE t2[256], t3[2048];
    ULONG n2 = make_challenge(t2, 0xE28A8235u, TRUE), n3 = sizeof t3;
    put32(t2 + 44, n2 - 4);   /* TargetInfo runs past the token */
    SECURITY_STATUS st = client_legs(&cred, &ctx, ISC_REQ_CONNECTION, t2, n2, t3, &n3);
    CHECK(st == SEC_E_INVALID_TOKEN, "TargetInfo past the end st=%#lx", (unsigned long)st);
    DeleteSecurityContext(&ctx);
    n2 = make_challenge(t2, 0xE28A8235u, TRUE);
    n3 = sizeof t3;
    st = client_legs(&cred, &ctx, ISC_REQ_CONNECTION, t2, 40, t3, &n3);
    CHECK(st == SEC_E_INVALID_TOKEN, "truncated challenge st=%#lx", (unsigned long)st);
    DeleteSecurityContext(&ctx);
    FreeCredentialsHandle(&cred);
}

int main(void)
{
    test_ntlmv2_sign_seal();
    test_fake_server_dummy_signature();
    test_bad_challenges();
    if (g_fail) { printf("WAVE_1090 FAILED (%d)\n", g_fail); return 1; }
    printf("WAVE_1090 OK\n");
    return 0;
}
