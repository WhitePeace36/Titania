/* Schannel / SSPI / NTLM wire parsers (src/schannel.cpp): exercises TLS ClientHello SNI &
 * extension parsers (SslGetServerIdentity, SslGetExtensions), SSPI AuthIdentity binary
 * unmarshaler/marshaler (SspiUnmarshalAuthIdentity, decode_auth_identity), ALPN list parser,
 * and NTLM Type 1/2/3 & NTLMv2 challenge/response + decrypt paths. */
#define FUZZ_NO_EXPORTS
#include "fuzz_common.h"
#include "schannel.cpp"
#include <stdlib.h>

/* Stubs for src/crypt32.cpp symbols referenced by TLS verify path */
unsigned tt_tls_trust_generation(void) { return 1; }
bool tt_tls_has_disallowed(void) { return false; }
bool tt_tls_is_disallowed_der(const unsigned char *, size_t) { return false; }
void *tt_tls_get_x509_store(unsigned *out_gen) { if (out_gen) *out_gen = 1; return nullptr; }

extern "C" int LLVMFuzzerInitialize(int *, char ***) { fuzz_init(); return 0; }

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    fuzz_input in{ data, size };
    uint8_t mode = in.byte();
    if (in.n > 65536) in.n = 65536;
    std::vector<uint8_t> buf(in.p, in.p + in.n);

    switch (mode & 3) {
    case 0: {
        /* TLS ClientHello SNI & extension binary parsers */
        BYTE *sni = nullptr;
        DWORD sni_len = 0;
        if (tt_SslGetServerIdentity(buf.data(), (DWORD)buf.size(), &sni, &sni_len, 0) == 0 && sni && sni_len) {
            volatile BYTE c = sni[0] ^ sni[sni_len - 1];
            (void)c;
        }
        WORD ext_id = 0;
        DWORD btr = 0;
        tt_SslGetExtensions(buf.data(), (DWORD)buf.size(), &ext_id, 1, &btr, 0);

        /* ALPN SecBuffer list parser */
        SecBuffer sb{};
        sb.cbBuffer = (ULONG)buf.size();
        sb.BufferType = 18; /* SECBUFFER_APPLICATION_PROTOCOLS */
        sb.pvBuffer = buf.data();
        SecBufferDesc sbd{ 0, 1, &sb };
        std::vector<uint8_t> alpn;
        extract_alpn_list(&sbd, &alpn);
        break;
    }
    case 1: {
        /* SSPI AuthIdentity binary unmarshaler + string encode + re-marshal round-trip */
        void *aid = nullptr;
        if (tt_SspiUnmarshalAuthIdentity((ULONG)buf.size(), (char *)buf.data(), &aid) == 0 && aid) {
            DecodedAuthId dec;
            decode_auth_identity(aid, dec);
            const WCHAR *u = nullptr, *d = nullptr, *p = nullptr;
            if (tt_SspiEncodeAuthIdentityAsStrings(aid, &u, &d, &p) == 0) {
                if (u) tt_SspiLocalFree((void *)u);
                if (d) tt_SspiLocalFree((void *)d);
                if (p) tt_SspiLocalFree((void *)p);
            }
            ULONG mlen = 0;
            char *mbytes = nullptr;
            if (tt_SspiMarshalAuthIdentity(aid, &mlen, &mbytes) == 0 && mbytes)
                tt_SspiLocalFree(mbytes);
            tt_SspiFreeAuthIdentity(aid);
        }
        break;
    }
    case 2: {
        /* NTLMv2 remote Type 2 Challenge parser (AV_PAIR TargetInfo, flags, timestamps) */
        if (buf.size() >= 48) {
            sch_ctx c;
            c.ntlm = true;
            c.ntlm_stage = 1;
            c.has_ntowf = true;
            memset(c.ntowf2, 0x42, sizeof c.ntowf2);
            c.nt_user = u"fuzzuser";
            c.nt_domain = u"FUZZDOM";
            uint8_t out_tok[4096];
            SecBuffer ob{ sizeof out_tok, 2 /* SECBUFFER_TOKEN */, out_tok };
            SecBufferDesc obd{ 0, 1, &ob };
            uint32_t neg = 0;
            ntlm_client_remote(&c, 0x00010010u /* INTEGRITY|CONFIDENTIALITY */,
                               buf.data(), buf.size(), 0xE2088297u, &obd, &neg);
            if (c.done && buf.size() > 64) {
                /* Also exercise nlmp_verify / ntlm_decrypt on fuzz payload */
                std::vector<uint8_t> msg(buf.begin() + 48, buf.end());
                uint8_t sig[16] = {};
                if (msg.size() >= 16) memcpy(sig, msg.data(), 16);
                SecBuffer dbs[2] = {
                    { 16, 2 /* SECBUFFER_TOKEN */, sig },
                    { (ULONG)msg.size(), 1 /* SECBUFFER_DATA */, msg.data() },
                };
                SecBufferDesc dbd{ 0, 2, dbs };
                ULONG qop = 0;
                ntlm_decrypt(&c, &dbd, 0, &qop);
            }
        }
        break;
    }
    default: {
        /* NTLM server AcceptSecurityContext on fuzz Type 1 / Type 3 tokens */
        SecHandle cred{};
        if (acquire("NTLM", 3 /* BOTH */, nullptr, &cred, nullptr) == 0) {
            SecBuffer ib{ (ULONG)buf.size(), 2, buf.data() };
            SecBufferDesc ibd{ 0, 1, &ib };
            uint8_t out_tok[2048];
            SecBuffer ob{ sizeof out_tok, 2, out_tok };
            SecBufferDesc obd{ 0, 1, &ob };
            SecHandle ctx{};
            ULONG attr = 0;
            SECURITY_STATUS st = ntlm_server_accept(&cred, nullptr, &ibd, 0, &ctx, &obd, &attr);
            if (st == SEC_I_CONTINUE_NEEDED) {
                /* Feed same or trailing fuzz bytes as Type 3 */
                ob.cbBuffer = sizeof out_tok;
                ntlm_server_accept(&cred, &ctx, &ibd, 0, &ctx, &obd, &attr);
                tt_DeleteSecurityContext(&ctx);
            } else if (st == SEC_E_OK) {
                tt_DeleteSecurityContext(&ctx);
            }
            tt_FreeCredentialsHandle(&cred);
        }
        break;
    }
    }
    return 0;
}
