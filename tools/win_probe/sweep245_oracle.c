/*
 * sweep245_oracle.c - suite "q1440ntlm": question 285: NTLM (alone and under Negotiate) that is asked for signing but not for encryption.
 *   logon  can the account log on at all: LogonUserW with the domains ".", the name of the machine, none
 *   Push 20 and 23 had the target name "host/q1440": the server side refused every one (8009030C). Now NULL, the machine's name, localhost.
 *   self   as ntlm, with the credentials of the user who runs the program
 *   ntlm   both sides in this process, with name and password of a local account that the program makes and deletes: the attributes of every
 *          call, the flags in the tokens, then EncryptMessage with qop 0 and with SECQOP_WRAP_NO_ENCRYPT, and what DecryptMessage says
 * Only on a throw-away machine. Frame and output: see q1440.h.
 */
#define SECURITY_WIN32
#include "q1440.h"
#include <lm.h>
#include <sspi.h>
#ifdef _MSC_VER
#pragma comment(lib, "netapi32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "secur32.lib")
#endif
static char o_[4000];
static void SAY(const char *f, ...) { va_list a; size_t n = strlen(o_); va_start(a, f); vsnprintf(o_ + n, sizeof o_ - n, f, a); va_end(a); }
static int throwaway(void) { char v[8] = ""; if (GetEnvironmentVariableA("GITHUB_ACTIONS", v, 8) && !strcmp(v, "true")) return 1; return GetEnvironmentVariableA("Q1440_THROWAWAY", v, 8) > 0; }
static WCHAR user_[24]; static const WCHAR pass_[] = L"q1440-Pass.word7";
static void account(int make) { USER_INFO_1 u; DWORD bad = 0; NET_API_STATUS s; if (!make) { NetUserDel(NULL, user_); return; } _snwprintf(user_, 24, L"q1440n%lu", GetCurrentProcessId() % 100000); memset(&u, 0, sizeof u); u.usri1_name = user_; u.usri1_password = (WCHAR *)pass_; u.usri1_priv = USER_PRIV_USER; u.usri1_flags = UF_SCRIPT | UF_DONT_EXPIRE_PASSWD; s = NetUserAdd(NULL, 1, (BYTE *)&u, &bad); if (s) SAY("NetUserAdd=%lu ", s); }
static int self_; static const WCHAR *target_; static WCHAR machine_[MAX_COMPUTERNAME_LENGTH + 1];
/* the flags of the NTLM message inside a token */
static void flags_in(const char *what, const BYTE *t, ULONG n) { ULONG i; for (i = 0; i + 64 < n + 32 && i + 12 <= n; i++) if (!memcmp(t + i, "NTLMSSP", 8)) { DWORD ty, at_, fl = 0; memcpy(&ty, t + i + 8, 4); at_ = ty == 1 ? 12 : ty == 2 ? 20 : 60; if (i + at_ + 4 <= n) memcpy(&fl, t + i + at_, 4); SAY("%s:type%lu=%08lX(%s%s%s) ", what, ty, fl, fl & 0x10 ? "SIGN" : "", fl & 0x20 ? "+SEAL" : "", fl & 0x8000 ? "+ALWAYS_SIGN" : ""); return; } SAY("%s:%lu_bytes ", what, n); }
typedef struct { const char *n; ULONG isc, asc; } Way;
static const Way ways[] = { { "nothing_asked", 0, 0 }, { "client_INTEGRITY", ISC_REQ_INTEGRITY, 0 }, { "both_INTEGRITY", ISC_REQ_INTEGRITY, ASC_REQ_INTEGRITY }, { "client_INTEGRITY.server_CONFIDENTIALITY", ISC_REQ_INTEGRITY, ASC_REQ_CONFIDENTIALITY }, { "client_REPLAY_and_SEQUENCE", ISC_REQ_REPLAY_DETECT | ISC_REQ_SEQUENCE_DETECT, ASC_REQ_REPLAY_DETECT | ASC_REQ_SEQUENCE_DETECT }, { "client_CONFIDENTIALITY", ISC_REQ_CONFIDENTIALITY, 0 }, { "both_CONFIDENTIALITY", ISC_REQ_CONFIDENTIALITY | ISC_REQ_INTEGRITY, ASC_REQ_CONFIDENTIALITY | ASC_REQ_INTEGRITY } };
static int talk(const WCHAR *pkg, const Way *w, CtxtHandle *c, CtxtHandle *s)
{
    SEC_WINNT_AUTH_IDENTITY_W id; CredHandle cc, sc; TimeStamp ts; static BYTE t[2][6000]; ULONG n[2] = { 0, 0 }, at; LONG r = 1, q = 1; int i; BOOL fc = TRUE, fs = TRUE; memset(&id, 0, sizeof id); id.User = (unsigned short *)user_; id.UserLength = (ULONG)wcslen(user_); id.Domain = (unsigned short *)machine_; id.DomainLength = (ULONG)wcslen(machine_); id.Password = (unsigned short *)pass_; id.PasswordLength = (ULONG)wcslen(pass_); id.Flags = SEC_WINNT_AUTH_IDENTITY_UNICODE;
    CALL(AcquireCredentialsHandleW(NULL, (WCHAR *)pkg, SECPKG_CRED_OUTBOUND, NULL, self_ ? NULL : &id, NULL, NULL, &cc, &ts)); if (g_ret) { SAY("client_credentials=%08lX ", (DWORD)g_ret); return 0; } CALL(AcquireCredentialsHandleW(NULL, (WCHAR *)pkg, SECPKG_CRED_INBOUND, NULL, NULL, NULL, NULL, &sc, &ts)); if (g_ret) { SAY("server_credentials=%08lX ", (DWORD)g_ret); return 0; }
    for (i = 0; i < 6; i++) {
        SecBuffer in = { n[1], SECBUFFER_TOKEN, t[1] }, out = { sizeof t[0], SECBUFFER_TOKEN, t[0] }; SecBufferDesc di = { SECBUFFER_VERSION, 1, &in }, d = { SECBUFFER_VERSION, 1, &out }; char k[30];
        if (r) { at = 0; CALL(InitializeSecurityContextW(&cc, fc ? NULL : c, (WCHAR *)target_, w->isc, 0, SECURITY_NATIVE_DREP, fc ? NULL : &di, 0, c /* always: without it Windows writes to 0 */, &d, &at, &ts)); r = (LONG)g_ret; fc = FALSE; n[0] = out.cbBuffer; SAY("Initialize=%08lX/%lX ", (DWORD)r, at); if (r < 0) return 0; sprintf(k, "client"); if (n[0]) flags_in(k, t[0], n[0]); }
        if (!q && !n[0]) break;
        if (q) { SecBuffer in2 = { n[0], SECBUFFER_TOKEN, t[0] }, out2 = { sizeof t[1], SECBUFFER_TOKEN, t[1] }; SecBufferDesc di2 = { SECBUFFER_VERSION, 1, &in2 }, d2 = { SECBUFFER_VERSION, 1, &out2 }; at = 0; CALL(AcceptSecurityContext(&sc, fs ? NULL : s, &di2, w->asc, SECURITY_NATIVE_DREP, s, &d2, &at, &ts)); q = (LONG)g_ret; fs = FALSE; n[1] = out2.cbBuffer; SAY("Accept=%08lX/%lX ", (DWORD)q, at); if (q < 0) return 0; if (n[1]) flags_in("server", t[1], n[1]); }
        if (!r && !q) break;
    }
    return !r && !q;
}
static void tell_token(const BYTE *b, ULONG n) { ULONG i, z = 1; DWORD v, seq; if (n < 16) { SAY("token_length=%lu ", n); return; } memcpy(&v, b, 4); memcpy(&seq, b + 12, 4); for (i = 4; i < 12; i++) if (b[i]) z = 0; SAY("token(%lu):version=%lX,checksum=%s,sequence=%lu ", n, v, z ? "zero" : "set", seq); }
static void one(const char *what, CtxtHandle *from, CtxtHandle *to, int how)        /* 0 EncryptMessage qop 0, 1 WRAP_NO_ENCRYPT, 2 MakeSignature, 3 OOB */
{
    BYTE tok[64], dat[16]; SecBuffer b[2]; SecBufferDesc d; ULONG qop = 0x1440; LONG r; memset(tok, 0, sizeof tok); memcpy(dat, "secret", 7); b[0].BufferType = SECBUFFER_TOKEN; b[0].cbBuffer = 16; b[0].pvBuffer = tok; b[1].BufferType = SECBUFFER_DATA; b[1].cbBuffer = 6; b[1].pvBuffer = dat; d.ulVersion = SECBUFFER_VERSION; d.cBuffers = 2; d.pBuffers = b;
    if (how == 2) CALL(MakeSignature(from, 0, &d, 0)); else CALL(EncryptMessage(from, how == 1 ? 0x80000001 : how == 3 ? 0x40000000 : 0, &d, 0)); r = (LONG)g_ret; SAY("| %s=%08lX data=%s ", what, (DWORD)r, memcmp(dat, "secret", 6) ? "changed" : "in_clear"); if (r) return; tell_token(tok, b[0].cbBuffer);
    if (how == 2) CALL(VerifySignature(to, &d, 0, &qop)); else CALL(DecryptMessage(to, &d, 0, &qop)); SAY("the_other_side=%08lX qop=%lX data=%s ", (DWORD)g_ret, qop, memcmp(dat, "secret", 6) ? "wrong" : "right");
}
static void grp_ntlm(int arg)
{
    static const WCHAR *const pk[] = { L"NTLM", L"Negotiate" }; static const char *const tn[] = { "target_NULL", "target_host/the_machine", "target_host/localhost", "target_host/q1440" }; int n, p, w, k; DWORD mn = MAX_COMPUTERNAME_LENGTH + 1; GetComputerNameW(machine_, &mn); self_ = arg; if (!throwaway()) { if (CASE("all")) SKIPROW("not_on_a_throw_away_machine"); return; }
    for (n = 0; n < 4; n++) for (p = 0; p < 2; p++) for (w = 0; w < 7; w++) for (k = 0; k < 3; k++) if ((!n || (n < 3 ? !w && !k : !self_ && k < 2 && !w)) && CASE("%s.%s.%s.%s", tn[n], p ? "Negotiate" : "NTLM", ways[w].n, k == 0 ? "EncryptMessage_qop_0_first" : k == 1 ? "WRAP_NO_ENCRYPT_first" : "tampered")) {
        CtxtHandle c, s; SecPkgContext_Sizes z; WCHAR spn[60]; _snwprintf(spn, 60, L"host/%ls", machine_); target_ = n == 0 ? NULL : n == 1 ? spn : n == 2 ? L"host/localhost" : L"host/q1440"; SecPkgContext_Flags f; o_[0] = 0; if (!self_) account(1); if (talk(pk[p], &ways[w], &c, &s)) {
            memset(&z, 0, sizeof z); memset(&f, 0, sizeof f); QueryContextAttributesW(&c, SECPKG_ATTR_SIZES, &z); SAY("| sizes: token=%lu signature=%lu block=%lu trailer=%lu ", z.cbMaxToken, z.cbMaxSignature, z.cbBlockSize, z.cbSecurityTrailer); QueryContextAttributesW(&c, SECPKG_ATTR_FLAGS, &f); SAY("client_flags=%lX ", f.Flags); f.Flags = 0; QueryContextAttributesW(&s, SECPKG_ATTR_FLAGS, &f); SAY("server_flags=%lX ", f.Flags);
            if (k == 0) { one("Encrypt(0)", &c, &s, 0); one("Encrypt(NO_ENCRYPT)", &c, &s, 1); one("server:Encrypt(0)", &s, &c, 0); one("MakeSignature", &c, &s, 2); } else if (k == 1) { one("Encrypt(NO_ENCRYPT)", &c, &s, 1); one("Encrypt(0)", &c, &s, 0); one("server:Encrypt(NO_ENCRYPT)", &s, &c, 1); one("Encrypt(40000000)", &c, &s, 3); }
            else { BYTE tok[64] = { 0 }, dat[16]; SecBuffer b[2]; SecBufferDesc d; ULONG q = 0x1440; memcpy(dat, "secret", 7); b[0].BufferType = SECBUFFER_TOKEN; b[0].cbBuffer = 16; b[0].pvBuffer = tok; b[1].BufferType = SECBUFFER_DATA; b[1].cbBuffer = 6; b[1].pvBuffer = dat; d.ulVersion = SECBUFFER_VERSION; d.cBuffers = 2; d.pBuffers = b; CALL(EncryptMessage(&c, 0, &d, 0)); SAY("| Encrypt(0)=%08lX ", (DWORD)g_ret); dat[0] ^= 1; CALL(DecryptMessage(&s, &d, 0, &q)); SAY("Decrypt_of_a_changed_byte=%08lX qop=%lX ", (DWORD)g_ret, q); }
        }
        if (!self_) account(0); g_ret = 0; g_exc = 0; ROWST("%s", o_);
    }
}
static void grp_logon(int arg)
{
    static const DWORD ty[] = { 2, 3, 8 }; DWORD mn = MAX_COMPUTERNAME_LENGTH + 1; int d, t; (void)arg; if (!throwaway()) { if (CASE("all")) SKIPROW("not_on_a_throw_away_machine"); return; } GetComputerNameW(machine_, &mn);
    for (d = 0; d < 3; d++) for (t = 0; t < 3; t++) if (CASE("domain_%s.type_%lu", d == 0 ? "dot" : d == 1 ? "machine" : "none", ty[t])) { HANDLE h = NULL; o_[0] = 0; account(1); CALL(LogonUserW(user_, d == 0 ? L"." : d == 1 ? machine_ : NULL, pass_, ty[t], 0, &h)); { ULONG_PTR ret = (ULONG_PTR)g_ret; DWORD err = g_err; if (h) CloseHandle(h); account(0); g_ret = (LONG_PTR)ret; g_err = err; } ROW("%s", o_); }
}
static const Group groups[] = { /* "ntlm" (grp_ntlm, 0) was asked by push 21 */ { "self", grp_ntlm, 1, 0, 60000 } };
int main(int argc, char **argv) { (void)guarded; (void)grp_logon; (void)grp_env; return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440ntlm"); }
