/* Wave 1002: Deep Auditor #6 findings #3/#4 regressions:
 *   1. NTLM client (src/schannel.cpp): a CHALLENGE from a real (non-loopback) server must not get an
 *      anonymous dummy AUTHENTICATE with SEC_E_OK (bug: HTTP clients looped on 401/407). Either a real
 *      AUTHENTICATE naming the user, or an honest failure. Loopback NTLM keeps working.
 *   2. Cabinet names (src/cab.cpp): CFFILE names (1..255 bytes, many files) and the prev/next cabinet
 *      names parse intact through FDI callbacks, in blocks (bug: one seek + one read per name byte),
 *      also when cbCabinet overstates the cabinet's length.
 */
#define SECURITY_WIN32
#include <windows.h>
#include <sspi.h>
#include <fdi.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static void put16(unsigned char *p, unsigned v) { p[0] = (unsigned char)v; p[1] = (unsigned char)(v >> 8); }
static void put32(unsigned char *p, uint32_t v) { put16(p, v & 0xFFFF); put16(p + 2, v >> 16); }

/* ---- 1. NTLM against a server that is not Titania's loopback peer ---- */
static void ntlm_external(SEC_WINNT_AUTH_IDENTITY_A *id, const char *what)
{
    CredHandle cred; CtxtHandle ctx; TimeStamp ttl; ULONG attr = 0;
    SECURITY_STATUS st = AcquireCredentialsHandleA(NULL, (SEC_CHAR *)"NTLM", SECPKG_CRED_OUTBOUND, NULL, id, NULL, NULL, &cred, &ttl);
    CHECK(st == SEC_E_OK, "%s: AcquireCredentialsHandle st=%#lx", what, (unsigned long)st);
    if (st != SEC_E_OK) return;
    BYTE t1[512], t3[2048];
    SecBuffer b1 = { sizeof t1, SECBUFFER_TOKEN, t1 };
    SecBufferDesc d1 = { SECBUFFER_VERSION, 1, &b1 };
    st = InitializeSecurityContextA(&cred, NULL, (SEC_CHAR *)"HTTP/proxy.example", ISC_REQ_CONNECTION, 0, SECURITY_NATIVE_DREP, NULL, 0, &ctx, &d1, &attr, &ttl);
    CHECK(st == SEC_I_CONTINUE_NEEDED && !memcmp(t1, "NTLMSSP\0\1\0\0\0", 12), "%s: leg 1 st=%#lx", what, (unsigned long)st);
    if (st != SEC_I_CONTINUE_NEEDED) { FreeCredentialsHandle(&cred); return; }

    /* a CHALLENGE_MESSAGE as a real server sends it: random challenge, target name "DOM", no loopback tag */
    BYTE t2[64] = "NTLMSSP";
    put32(t2 + 8, 2);
    put16(t2 + 12, 6); put16(t2 + 14, 6); put32(t2 + 16, 56);    /* TargetName */
    put32(t2 + 20, 0x00028235u);                                 /* UNICODE|REQUEST_TARGET|NTLM|ALWAYS_SIGN|TARGET_TYPE_DOMAIN */
    for (int i = 0; i < 8; i++) t2[24 + i] = (BYTE)(0x5A ^ (i * 37));
    memcpy(t2 + 56, L"DOM", 6);
    SecBuffer b2 = { 62, SECBUFFER_TOKEN, t2 };
    SecBufferDesc d2 = { SECBUFFER_VERSION, 1, &b2 };
    SecBuffer b3 = { sizeof t3, SECBUFFER_TOKEN, t3 };
    SecBufferDesc d3 = { SECBUFFER_VERSION, 1, &b3 };
    st = InitializeSecurityContextA(&cred, &ctx, (SEC_CHAR *)"HTTP/proxy.example", ISC_REQ_CONNECTION, 0, SECURITY_NATIVE_DREP, &d2, 0, &ctx, &d3, &attr, &ttl);
    if (st == SEC_E_OK) {
        /* a real AUTHENTICATE names the user (Windows); an anonymous token would only earn another 401 */
        unsigned ulen = b3.cbBuffer >= 44 ? (unsigned)(t3[36] | t3[37] << 8) : 0;
        CHECK(!memcmp(t3, "NTLMSSP\0\3\0\0\0", 12) && ulen > 0, "%s: leg 2 SEC_E_OK with an anonymous AUTHENTICATE (user len %u)", what, ulen);
    } else {
        CHECK(st == SEC_E_UNSUPPORTED_FUNCTION || st == SEC_E_NO_CREDENTIALS, "%s: leg 2 st=%#lx", what, (unsigned long)st);
    }
    DeleteSecurityContext(&ctx);
    FreeCredentialsHandle(&cred);
}

static void test_ntlm(void)
{
    SEC_WINNT_AUTH_IDENTITY_A id = { (unsigned char *)"testuser", 8, (unsigned char *)"WORKGROUP", 9,
                                     (unsigned char *)"testpass", 8, SEC_WINNT_AUTH_IDENTITY_ANSI };
    ntlm_external(&id, "explicit credentials");
    ntlm_external(NULL, "default credentials");

    /* loopback (client and server in this process) still completes */
    CredHandle cc, sc; CtxtHandle cx, sx; TimeStamp ttl; ULONG attr = 0;
    CHECK(AcquireCredentialsHandleA(NULL, (SEC_CHAR *)"NTLM", SECPKG_CRED_OUTBOUND, NULL, &id, NULL, NULL, &cc, &ttl) == SEC_E_OK &&
          AcquireCredentialsHandleA(NULL, (SEC_CHAR *)"NTLM", SECPKG_CRED_INBOUND, NULL, NULL, NULL, NULL, &sc, &ttl) == SEC_E_OK, "loopback creds");
    BYTE a[2048], b[2048], c[2048];
    SecBuffer ba = { sizeof a, SECBUFFER_TOKEN, a }, bb = { sizeof b, SECBUFFER_TOKEN, b }, bc = { sizeof c, SECBUFFER_TOKEN, c };
    SecBufferDesc da = { SECBUFFER_VERSION, 1, &ba }, db = { SECBUFFER_VERSION, 1, &bb }, dc = { SECBUFFER_VERSION, 1, &bc };
    SECURITY_STATUS s1 = InitializeSecurityContextA(&cc, NULL, NULL, ISC_REQ_INTEGRITY, 0, SECURITY_NATIVE_DREP, NULL, 0, &cx, &da, &attr, &ttl);
    SECURITY_STATUS s2 = AcceptSecurityContext(&sc, NULL, &da, ASC_REQ_INTEGRITY, SECURITY_NATIVE_DREP, &sx, &db, &attr, &ttl);
    SECURITY_STATUS s3 = InitializeSecurityContextA(&cc, &cx, NULL, ISC_REQ_INTEGRITY, 0, SECURITY_NATIVE_DREP, &db, 0, &cx, &dc, &attr, &ttl);
    SECURITY_STATUS s4 = AcceptSecurityContext(&sc, &sx, &dc, ASC_REQ_INTEGRITY, SECURITY_NATIVE_DREP, &sx, NULL, &attr, &ttl);
    CHECK(s1 == SEC_I_CONTINUE_NEEDED && s2 == SEC_I_CONTINUE_NEEDED && s3 == SEC_E_OK && s4 == SEC_E_OK,
          "loopback NTLM %#lx %#lx %#lx %#lx", (unsigned long)s1, (unsigned long)s2, (unsigned long)s3, (unsigned long)s4);
    DeleteSecurityContext(&cx); DeleteSecurityContext(&sx);
    FreeCredentialsHandle(&cc); FreeCredentialsHandle(&sc);
}

/* ---- 2. cabinet names through FDI ---- */
#define NFILES 300
static unsigned char *g_cab;
static size_t g_len;
static LONG g_pos;
static int g_nfiles, g_chained, g_reads, g_seen, g_bad, g_payload_ok, g_next_ok;
static char g_names[NFILES][256];
static char g_next[256];

static void name_of(int i, char *out)
{
    int len = i == 0 ? 1 : i == 1 ? 255 : 1 + (i * 37) % 255;   /* 1, 255 (CB_MAX_FILENAME - 1) and a spread */
    for (int k = 0; k < len; k++) out[k] = (char)('a' + (i + k) % 26);
    out[len] = 0;
}

/* an uncompressed one-folder cabinet: nfiles one-byte files, optional prev/next cabinet names */
static void build_cab(int nfiles, int chained, uint32_t cb_cabinet_extra)
{
    size_t names = 0;
    g_nfiles = nfiles; g_chained = chained;
    for (int i = 0; i < nfiles; i++) { name_of(i, g_names[i]); names += strlen(g_names[i]) + 1; }
    const char *prev = "prev.cab", *disk = "Disk 1";
    memset(g_next, 'n', 250); memcpy(g_next + 250, ".cab", 5);   /* 254-byte next cabinet name */
    size_t chain = chained ? strlen(prev) + 1 + strlen(disk) + 1 + strlen(g_next) + 1 + strlen(disk) + 1 : 0;
    size_t folder = 36 + chain, files = folder + 8, data = files + nfiles * 16 + names;
    g_len = data + 8 + nfiles;
    g_cab = calloc(1, g_len);
    memcpy(g_cab, "MSCF", 4);
    put32(g_cab + 8, (uint32_t)g_len + cb_cabinet_extra);
    put32(g_cab + 16, (uint32_t)files);
    g_cab[24] = 3; g_cab[25] = 1;
    put16(g_cab + 26, 1); put16(g_cab + 28, (unsigned)nfiles);
    put16(g_cab + 30, chained ? 3 : 0);   /* cfhdrPREV_CABINET | cfhdrNEXT_CABINET */
    unsigned char *p = g_cab + 36;
    if (chained) {
        const char *s[4] = { prev, disk, g_next, disk };
        for (int i = 0; i < 4; i++) { size_t n = strlen(s[i]) + 1; memcpy(p, s[i], n); p += n; }
    }
    put32(g_cab + folder, (uint32_t)data); put16(g_cab + folder + 4, 1); put16(g_cab + folder + 6, 0);
    p = g_cab + files;
    for (int i = 0; i < nfiles; i++) {
        put32(p, 1); put32(p + 4, (uint32_t)i); put16(p + 8, 0); put16(p + 10, 0x21); put16(p + 12, 0); put16(p + 14, 0x20);
        size_t n = strlen(g_names[i]) + 1;
        memcpy(p + 16, g_names[i], n);
        p += 16 + n;
    }
    put16(g_cab + data + 4, (unsigned)nfiles); put16(g_cab + data + 6, (unsigned)nfiles);
    for (int i = 0; i < nfiles; i++) g_cab[data + 8 + i] = (unsigned char)i;
}

static void *__cdecl c_alloc(ULONG cb) { return malloc(cb); }
static void __cdecl c_free(void *p) { free(p); }
static INT_PTR __cdecl c_open(char *name, int oflag, int pmode) { (void)name; (void)oflag; (void)pmode; g_pos = 0; return 100; }
static UINT __cdecl c_read(INT_PTR hf, void *buf, UINT cb)
{
    if (hf != 100) return (UINT)-1;
    g_reads++;
    if (g_pos < 0 || (size_t)g_pos >= g_len) return 0;
    UINT n = cb < g_len - (size_t)g_pos ? cb : (UINT)(g_len - (size_t)g_pos);
    memcpy(buf, g_cab + g_pos, n);
    g_pos += (LONG)n;
    return n;
}
static UINT __cdecl c_write(INT_PTR hf, void *buf, UINT cb)
{
    if (hf != 200 || cb != 1) return (UINT)-1;
    g_payload_ok = *(unsigned char *)buf == (unsigned char)(g_nfiles - 1);
    return cb;
}
static int __cdecl c_close(INT_PTR hf) { (void)hf; return 0; }
static LONG __cdecl c_seek(INT_PTR hf, LONG dist, int type)
{
    if (hf != 100) return -1;
    LONG np = type == 0 ? dist : type == 1 ? g_pos + dist : (LONG)g_len + dist;
    if (np < 0 || (size_t)np > g_len) return -1;
    return g_pos = np;
}
static INT_PTR __cdecl c_notify(FDINOTIFICATIONTYPE t, PFDINOTIFICATION n)
{
    if (t == fdintCOPY_FILE) {
        if (g_seen >= g_nfiles || strcmp(n->psz1, g_names[g_seen])) g_bad++;
        return ++g_seen == g_nfiles ? 200 : 0;   /* extract only the last file */
    }
    if (t == fdintCABINET_INFO) g_next_ok = !strcmp(n->psz1, g_chained ? g_next : "");
    if (t == fdintCLOSE_FILE_INFO) return TRUE;
    return 0;
}

static void cab_run(int nfiles, int chained, uint32_t extra, const char *what)
{
    build_cab(nfiles, chained, extra);
    ERF erf = { 0 };
    HFDI h = FDICreate(c_alloc, c_free, c_open, c_read, c_write, c_close, c_seek, cpuUNKNOWN, &erf);
    CHECK(h != NULL, "%s: FDICreate", what);
    if (!h) { free(g_cab); return; }
    FDICABINETINFO ci = { 0 };
    g_reads = 0;
    CHECK(FDIIsCabinet(h, c_open(NULL, 0, 0), &ci) && ci.cFiles == nfiles && ci.cFolders == 1,
          "%s: FDIIsCabinet files=%u folders=%u", what, ci.cFiles, ci.cFolders);
    g_seen = g_bad = g_payload_ok = g_next_ok = g_reads = 0;
    BOOL ok = FDICopy(h, (char *)"mem.cab", (char *)"", 0, c_notify, NULL, NULL);
    CHECK(ok && g_seen == nfiles && !g_bad && g_payload_ok && g_next_ok, "%s: FDICopy ok=%d seen=%d bad=%d payload=%d next=%d erf=%d",
          what, ok, g_seen, g_bad, g_payload_ok, g_next_ok, erf.erfOper);
    /* names average ~128 bytes: per-byte reads would be ~38,000 calls for 300 files; block reads are
       a few per file (a cabinet shorter than its cbCabinet reads its tail names byte by byte) */
    if (!extra) CHECK(g_reads < nfiles * 4 + 64, "%s: FDICopy made %d read calls for %d files", what, g_reads, nfiles);
    FDIDestroy(h);
    free(g_cab);
}

int main(void)
{
    test_ntlm();
    cab_run(NFILES, 0, 0, "plain");
    cab_run(NFILES, 1, 0, "chained");
    cab_run(3, 0, 0, "small (last name near the end)");
    cab_run(3, 0, 0x10000, "cbCabinet overstated");
    if (g_fail) { fprintf(stderr, "WAVE_1002 FAILED (%d)\n", g_fail); return 1; }
    printf("WAVE_1002 OK\n");
    return 0;
}
