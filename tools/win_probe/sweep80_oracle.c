/*
 * sweep80_oracle.c - Sweep Pack 80: WinTrust-ASN1-CertName/WtsApi-Shell-Assoc/WinMM-Joystick-MIDI-Mixer/Ole32-Marshal-ROT/
 *                    Kernel32-Console-NLS-Locale Fuzzer #46
 *
 * Five stateful domains (200 x 5 = 1,000 steps):
 *   1. fuzz.cert_name  (200 steps): crypt32 CertFindOIDInfo (OID/name/ALG_ID/sign keys across groups, invalid OIDs),
 *                                   CertStrToNameW (X.500 strings incl. quoting, semicolons, multi-valued RDNs, invalid
 *                                   attributes, error offsets) into carried name slots, CertNameToStrW (simple/OID/X.500
 *                                   with reverse/semicolon/CRLF flags, short buffers) and round trips, CertRDNValueToStrW,
 *                                   Crypt{Set,Get,Enum}KeyIdentifierProperty on three pack-owned key identifiers
 *                                   (CERT_KEY_PROV_INFO_PROP_ID + blob properties, SET_NEW/DELETE flags); every property
 *                                   is deleted at start and end so nothing stays in the user registry
 *   2. fuzz.sh_assoc   (200 steps): shlwapi AssocCreate + IQueryAssociations Init/GetString (.txt/.exe/unknown), shell32
 *                                   CommandLineToArgvW quoting/backslash/tab/Unicode rules, SHGetPathFromIDListW (file
 *                                   system, NULL and virtual PIDLs), PathParseIconLocationW, PathQuote/UnquoteSpacesW on
 *                                   a carried buffer, PathFindExtension/FileNameW, PathMatchSpecW/ExW (PMSF_MULTIPLE)
 *   3. fuzz.winmm_aux  (200 steps): winmm timeGetDevCaps sizes, timeBegin/EndPeriod (0/1/15/1000000/1000001, balanced
 *                                   at the end), midiOut/waveOutGetErrorTextW and mciGetErrorStringW across valid and
 *                                   out-of-range codes and 0/1/2/8/256 buffers, mmioStringToFOURCCW (MMIO_TOUPPER),
 *                                   joyGetPos/joyGetDevCapsW/auxGetDevCapsW on ids no device can have
 *   4. fuzz.ole_rot    (200 steps): ole32 STA running object table Register (flags, NULL moniker)/IsRunning/GetObject/
 *                                   NoteChangeTime/GetTimeOfLastChange/Revoke over item/file/class/composite monikers,
 *                                   CoGetMarshalSizeMax, CoMarshalInterface NORMAL/TABLESTRONG/TABLEWEAK into carried
 *                                   streams, CoUnmarshalInterface, CoReleaseMarshalData, CoMarshalInterThreadInterface-
 *                                   InStream round trips and CoDisconnectObject on a static pack-owned object with
 *                                   IExternalConnection (refcount and connection deltas; it is never freed, so no UAF)
 *   5. fuzz.k32_nls2   (200 steps): kernel32 NormalizeString/IsNormalizedString (C/D/KC/KD, combining marks, Hangul,
 *                                   surrogates, lone surrogates, short buffers, -1 lengths), LCMapStringEx (case, kana,
 *                                   width, linguistic casing, sort keys, invalid combinations), CompareStringEx,
 *                                   GetLocaleInfoEx (LOCALE_NOUSEROVERRIDE), ResolveLocaleName, IsValidLocaleName,
 *                                   GetCalendarInfoEx for explicit locale names only
 *
 * Static imports: ONLY kernel32.dll + CRT (all other DLLs via LoadLibraryA/GetProcAddress). Every step reseeds from
 * (domain seed, step) and draws all random inputs before any API call. Domain state lives in statics (longjmp-safe).
 * A missing DLL or export logs "noapi" rows so the pack always emits exactly 1,000 rows. Only deterministic fields
 * are logged: never pointers, handles, PIDs, host paths or programs, LOCAL OBJREF sizes, user locale settings or time.
 */

#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <wincrypt.h>
#include <mmsystem.h>
#include <setjmp.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>


static uint64_t g_rng = 0x5357383053574545ULL;

static uint64_t rng_next(void)
{
    uint64_t x = g_rng;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    g_rng = x;
    return x * 0x2545F4914F6CDD1DULL;
}

static uint32_t rng_u32(uint32_t bound)
{
    return (uint32_t)(rng_next() % (uint64_t)bound);
}

/* Each step reseeds from (domain seed, step): a result that differs from Windows changes later slot
 * state at most, never the random inputs of later steps. */
static void step_seed(uint64_t dom, int step)
{
    g_rng = dom ^ ((uint64_t)(step + 1) * 0x9E3779B97F4A7C15ULL);
    if (!g_rng) g_rng = 1;
    (void)rng_next();
    (void)rng_next();
}

static void emit(const char *key, const char *val, const char *err, const char *extra)
{
    printf("%s\t%s\t%s\t%s\n", key, val, err, extra);
}

static uint32_t fnv_acc(uint32_t h, const void *p, size_t n)
{
    const unsigned char *b = (const unsigned char *)p;
    for (size_t i = 0; i < n; i++) { h ^= b[i]; h *= 16777619u; }
    return h;
}

static uint32_t wfnv(const WCHAR *s) { return s ? fnv_acc(2166136261u, s, wcslen(s) * sizeof(WCHAR)) : 0; }

/* Payload bytes come from a private LCG so they never consume g_rng after the API calls began. */
static void fill_bytes(BYTE *p, size_t n, uint32_t seed)
{
    uint32_t s = seed * 2654435761u + 12345u;
    for (size_t i = 0; i < n; i++) { s = s * 1103515245u + 12345u; p[i] = (BYTE)(s >> 16); }
}

/* Offset of a returned pointer inside a string (-1 NULL, -2 outside). */
static long woff(const WCHAR *base, const WCHAR *p, size_t n)
{
    if (!p) return -1;
    if (p < base || p > base + n) return -2;
    return (long)(p - base);
}

/* Per-step guard: an exception the API leaves unhandled becomes an "exc:<code>" row instead of ending
 * the pack. Only error-severity system codes are caught. MSVC (the Windows CI build) uses SEH; MinGW
 * uses a first-chance VEH + longjmp limited to the main thread. */
static int step_catch(DWORD c)
{
    return (c & 0xE0000000u) == 0xC0000000u && c != EXCEPTION_STACK_OVERFLOW;
}

static void step_exc(const char *key, DWORD code)
{
    char v[24];
    snprintf(v, sizeof(v), "exc:%08lX", (unsigned long)code);
    emit(key, v, "0", "-");
}

#ifdef _MSC_VER
#define STEP_TRY __try { for (int once_ = 1; once_; once_ = 0) {
#define STEP_END(k) } } __except (step_catch(GetExceptionCode()) ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) \
    { step_exc(k, GetExceptionCode()); }
#else
static volatile LONG g_step_armed;
static volatile DWORD g_step_code;
static DWORD g_main_tid;
static jmp_buf g_step_jb;

static LONG CALLBACK step_veh(EXCEPTION_POINTERS *ep)
{
    DWORD c = ep->ExceptionRecord->ExceptionCode;
    if (!g_step_armed || !step_catch(c) || GetCurrentThreadId() != g_main_tid) return EXCEPTION_CONTINUE_SEARCH;
    g_step_armed = 0;
    g_step_code = c;
    longjmp(g_step_jb, 1);
}
#define STEP_TRY if (setjmp(g_step_jb) == 0) { g_step_armed = 1; for (int once_ = 1; once_; once_ = 0) {
#define STEP_END(k) } g_step_armed = 0; } else step_exc(k, g_step_code);
#endif

/* Typed function pointers are filled through memcpy so no FARPROC cast warnings appear. */
#define LOAD(mod, fn) do { FARPROC fp_ = (mod) ? GetProcAddress((mod), #fn) : NULL; \
                           memcpy(&p_##fn, &fp_, sizeof(fp_)); } while (0)

#define H(x) ((unsigned long)(x))

typedef struct { const void **vtbl; } COM_OBJ;
#define VCALL(o, idx, ty) ((ty)(((COM_OBJ *)(o))->vtbl[(idx)]))
typedef HRESULT (STDMETHODCALLTYPE *PFN_QI)(void *, const GUID *, void **);
typedef ULONG (STDMETHODCALLTYPE *PFN_Release)(void *);
static void com_rel(void *o) { if (o) VCALL(o, 2, PFN_Release)(o); }
static void com_clear(void **o) { com_rel(*o); *o = NULL; }
static int guid_is(const GUID *a, const GUID *b) { return !memcmp(a, b, sizeof(GUID)); }

static const GUID SW_IID_IUnknown = { 0, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };

/* =========================================================================
 * DOMAIN 1: crypt32 certificate names, OID info, RDN values, key identifier properties (200 steps)
 * ========================================================================= */
static PCCRYPT_OID_INFO (WINAPI *p_CertFindOIDInfo)(DWORD, void *, DWORD);
static DWORD (WINAPI *p_CertNameToStrW)(DWORD, CERT_NAME_BLOB *, DWORD, LPWSTR, DWORD);
static BOOL (WINAPI *p_CertStrToNameW)(DWORD, LPCWSTR, DWORD, void *, BYTE *, DWORD *, LPCWSTR *);
static DWORD (WINAPI *p_CertRDNValueToStrW)(DWORD, CERT_RDN_VALUE_BLOB *, LPWSTR, DWORD);
static BOOL (WINAPI *p_CryptSetKeyIdentifierProperty)(const CRYPT_HASH_BLOB *, DWORD, DWORD, LPCWSTR, void *, const void *);
static BOOL (WINAPI *p_CryptGetKeyIdentifierProperty)(const CRYPT_HASH_BLOB *, DWORD, DWORD, LPCWSTR, void *, void *, DWORD *);
static BOOL (WINAPI *p_CryptEnumKeyIdentifierProperties)(const CRYPT_HASH_BLOB *, DWORD, DWORD, LPCWSTR, void *, void *,
                                                         PFN_CRYPT_ENUM_KEYID_PROP);

#define SW_ENC (X509_ASN_ENCODING | PKCS_7_ASN_ENCODING)
static const char *const kOid[8] = { "1.2.840.113549.1.1.1", "1.2.840.113549.1.1.11", "1.2.840.10045.2.1",
                                     "1.2.840.10045.4.3.2", "1.3.6.1.5.5.7.3.1", "2.16.840.1.101.3.4.2.1",
                                     "1.2.3.4.5.999", "" };
static const WCHAR *const kOidName[4] = { L"sha256", L"RSA", L"ECDSA_P256", L"NoSuchAlg80" };
static const DWORD kOidGroup[6] = { 0, CRYPT_HASH_ALG_OID_GROUP_ID, CRYPT_PUBKEY_ALG_OID_GROUP_ID,
                                    CRYPT_SIGN_ALG_OID_GROUP_ID, CRYPT_ENHKEY_USAGE_OID_GROUP_ID, 99 };
static const ALG_ID kAlgId[4] = { CALG_SHA_256, CALG_RSA_SIGN, CALG_SHA1, 0x7777 };
static const WCHAR *const kX500[12] = {
    L"CN=Sweep80 Test, O=Titania Probe, C=US", L"CN=\"Quoted, Name\", OU=Unit", L"CN=a;O=b;C=DE",
    L"E=probe@example.com, CN=Mail", L"1.2.3.4=val, CN=Oid", L"CN=", L"BADATTR=x", L"CN=x+OU=y",
    L"CN=\x00DC" L"ber Stra\x00DF" L"e", L"CN=Trail, ", L"", L"CN=\"unterminated" };
static const DWORD kStrIn[8] = { CERT_X500_NAME_STR, CERT_X500_NAME_STR | CERT_NAME_STR_SEMICOLON_FLAG,
                                 CERT_X500_NAME_STR | CERT_NAME_STR_COMMA_FLAG, CERT_X500_NAME_STR | CERT_NAME_STR_NO_PLUS_FLAG,
                                 CERT_OID_NAME_STR, CERT_SIMPLE_NAME_STR, CERT_X500_NAME_STR | CERT_NAME_STR_REVERSE_FLAG,
                                 CERT_X500_NAME_STR | CERT_NAME_STR_NO_QUOTING_FLAG };
static const DWORD kStrOut[8] = { CERT_SIMPLE_NAME_STR, CERT_OID_NAME_STR, CERT_X500_NAME_STR,
                                  CERT_X500_NAME_STR | CERT_NAME_STR_REVERSE_FLAG,
                                  CERT_X500_NAME_STR | CERT_NAME_STR_SEMICOLON_FLAG,
                                  CERT_X500_NAME_STR | CERT_NAME_STR_CRLF_FLAG,
                                  CERT_OID_NAME_STR | CERT_NAME_STR_REVERSE_FLAG | CERT_NAME_STR_SEMICOLON_FLAG,
                                  CERT_SIMPLE_NAME_STR | CERT_NAME_STR_NO_PLUS_FLAG };
/* Property ids the pack may set on its own key identifiers; all are deleted at start and end. */
static const DWORD kKidProp[4] = { CERT_KEY_PROV_INFO_PROP_ID, CERT_FRIENDLY_NAME_PROP_ID, 0x8001, 0x8002 };

static struct {
    BYTE name[4][512];
    DWORD namelen[4];
    BYTE kid[3][20];
    int enum_n, enum_ours;
    uint32_t enum_h;
} S1;

static CRYPT_HASH_BLOB kid_blob(uint32_t i)
{
    CRYPT_HASH_BLOB b;
    b.cbData = 20;
    b.pbData = S1.kid[i % 3];
    return b;
}

static void kid_wipe(void)
{
    for (uint32_t i = 0; i < 3; i++) {
        CRYPT_HASH_BLOB b = kid_blob(i);
        for (int j = 0; j < 4; j++) p_CryptSetKeyIdentifierProperty(&b, kKidProp[j], CRYPT_KEYID_DELETE_FLAG, NULL, NULL, NULL);
    }
}

static int kid_ours(const CRYPT_HASH_BLOB *b)
{
    for (int i = 0; i < 3; i++) if (b && b->cbData == 20 && !memcmp(b->pbData, S1.kid[i], 20)) return i + 1;
    return 0;
}

/* Counts only the pack's own key identifiers: the user store may hold others. */
static BOOL WINAPI kid_enum_cb(const CRYPT_HASH_BLOB *kid, DWORD fl, void *res, void *arg, DWORD n, DWORD *ids, void **data,
                               DWORD *cbs)
{
    (void)fl; (void)res; (void)arg; (void)data;
    S1.enum_n++;
    int o = kid_ours(kid);
    if (!o) return TRUE;
    S1.enum_ours++;
    S1.enum_h = fnv_acc(S1.enum_h, &o, sizeof(o));
    for (DWORD i = 0; i < n && i < 16; i++) {
        DWORD r[2] = { ids[i], ids[i] == CERT_KEY_PROV_INFO_PROP_ID ? 0 : cbs[i] };
        S1.enum_h = fnv_acc(S1.enum_h, r, sizeof(r));
    }
    return TRUE;
}

/* A NUL-terminated string that starts and ends inside buf[0..cb). */
static int in_buf(const void *buf, DWORD cb, const WCHAR *p)
{
    const BYTE *b = (const BYTE *)buf, *q = (const BYTE *)p;
    if (!p || q < b || q >= b + cb || ((size_t)(q - b) & 1)) return 0;
    for (size_t i = 0; q + (i + 1) * sizeof(WCHAR) <= b + cb; i++) if (!p[i]) return 1;
    return 0;
}

static void cert_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    WCHAR out[256];
    uint32_t s = a % 4;
    /* Each op needs only its own exports, so one missing API does not hide the others. */
    int kid = p_CryptSetKeyIdentifierProperty && p_CryptGetKeyIdentifierProperty && p_CryptEnumKeyIdentifierProperties;
    if ((op == 0 && !p_CertFindOIDInfo) || (op == 4 && !p_CertRDNValueToStrW) || (op >= 5 && op <= 8 && !kid) ||
        (op == 9 && b % 4 == 0 && !kid)) {
        snprintf(v, vn, "op%lu:noapi", H(op));
        return;
    }
    if (op == 0) {
        uint32_t kt = b % 5;
        PCCRYPT_OID_INFO oi;
        DWORD grp = kOidGroup[c % 6];
        if (kt == 0) oi = p_CertFindOIDInfo(CRYPT_OID_INFO_OID_KEY, (void *)kOid[d % 8], grp);
        else if (kt == 1) oi = p_CertFindOIDInfo(CRYPT_OID_INFO_NAME_KEY, (void *)kOidName[d % 4], grp);
        else if (kt == 2) { ALG_ID al = kAlgId[d % 4]; oi = p_CertFindOIDInfo(CRYPT_OID_INFO_ALGID_KEY, &al, grp); }
        else if (kt == 3) { ALG_ID al[2] = { CALG_SHA_256, d & 1 ? CALG_RSA_SIGN : 0x7777 }; oi = p_CertFindOIDInfo(CRYPT_OID_INFO_SIGN_KEY, al, grp); }
        else oi = p_CertFindOIDInfo(99, (void *)kOid[0], grp);
        snprintf(v, vn, "oid:k%lu,v%lu,g%lu:%d:%.40s:g%lu:alg%lX:n%08lX", H(kt), H(kt == 0 ? d % 8 : d % 4), H(grp), oi != NULL,
                 oi && oi->pszOID ? oi->pszOID : "-", H(oi ? oi->dwGroupId : 0), H(oi ? oi->Algid : 0),
                 H(oi ? wfnv(oi->pwszName) : 0));
    } else if (op == 1) {
        BYTE enc[512];
        DWORD cb = (d & 3) == 0 ? 8 : sizeof(enc);
        LPCWSTR err = NULL, src = kX500[b % 12];
        SetLastError(0);
        BOOL ok = p_CertStrToNameW(SW_ENC, src, kStrIn[c % 8], NULL, (d & 3) == 1 ? NULL : enc, &cb, &err);
        DWORD e = GetLastError();
        if (ok && (d & 3) > 1 && cb <= sizeof(enc)) { memcpy(S1.name[s], enc, cb); S1.namelen[s] = cb; }
        snprintf(v, vn, "str2name%lu:s%lu,t%lX,m%lu:%d:%08lX:cb%lu:eo%ld:%08lX", H(s), H(b % 12), H(kStrIn[c % 8]), H(d & 3), ok,
                 H(ok ? 0 : e), H(cb), err ? (long)(err - src) : -1L,
                 H(ok && (d & 3) > 1 ? fnv_acc(2166136261u, enc, cb) : 0));
    } else if (op == 2 || op == 3) {
        CERT_NAME_BLOB nb = { S1.namelen[s], S1.name[s] };
        static const DWORD kCsz[4] = { 0, 1, 6, 256 };
        DWORD t = kStrOut[b % 8], csz = op == 3 ? 256 : kCsz[c % 4];
        if (!S1.namelen[s]) { snprintf(v, vn, "name%lu:empty", H(s)); return; }
        out[0] = 0x5A5A;
        DWORD n = p_CertNameToStrW(SW_ENC, &nb, op == 3 ? CERT_X500_NAME_STR : t, csz ? out : NULL, csz);
        if (op == 2) {
            snprintf(v, vn, "name2str%lu:t%lX,c%lu:%lu:%08lX", H(s), H(t), H(csz), H(n),
                     H(csz && n ? wfnv(out) : out[0] == 0x5A5A ? 1 : 2));
        } else {
            BYTE enc[512];
            DWORD cb = sizeof(enc);
            BOOL ok = n > 1 && p_CertStrToNameW(SW_ENC, out, CERT_X500_NAME_STR, NULL, enc, &cb, NULL);
            snprintf(v, vn, "roundtrip%lu:%lu:%d:same%d", H(s), H(n), ok, ok && cb == nb.cbData && !memcmp(enc, nb.pbData, cb));
        }
    } else if (op == 4) {
        static const DWORD kRt[8] = { CERT_RDN_PRINTABLE_STRING, CERT_RDN_IA5_STRING, CERT_RDN_UNICODE_STRING,
                                      CERT_RDN_UTF8_STRING, CERT_RDN_OCTET_STRING, CERT_RDN_ENCODED_BLOB, CERT_RDN_ANY_TYPE, 99 };
        static const BYTE kU8[] = { 0xC3, 0x9C, 'b', 'e', 'r' }, kOct[] = { 0x01, 0xAB, 0xFF };
        static const WCHAR kU16[] = L"Wide\x00E9";
        static const DWORD kCsz[4] = { 0, 1, 4, 64 };
        DWORD t = kRt[b % 8], csz = kCsz[c % 4];
        CERT_RDN_VALUE_BLOB rv;
        rv.pbData = (BYTE *)"Probe 80";
        rv.cbData = 8;
        if (t == CERT_RDN_UNICODE_STRING) { rv.pbData = (BYTE *)kU16; rv.cbData = sizeof(kU16) - sizeof(WCHAR); }
        else if (t == CERT_RDN_UTF8_STRING) { rv.pbData = (BYTE *)kU8; rv.cbData = sizeof(kU8); }
        else if (t == CERT_RDN_OCTET_STRING) { rv.pbData = (BYTE *)kOct; rv.cbData = sizeof(kOct); }
        if (d & 1) rv.cbData = 0;
        out[0] = 0x5A5A;
        DWORD n = p_CertRDNValueToStrW(t, &rv, csz ? out : NULL, csz);
        snprintf(v, vn, "rdn:t%lu,c%lu,z%lu:%lu:%08lX", H(t), H(csz), H(d & 1), H(n), H(csz && n ? wfnv(out) : out[0] == 0x5A5A));
    } else if (op <= 6) {
        CRYPT_HASH_BLOB kb = kid_blob(a);
        DWORD prop, fl = (b & 4) ? CRYPT_KEYID_SET_NEW_FLAG : 0;
        const void *pv;
        CRYPT_KEY_PROV_INFO kp;
        CRYPT_DATA_BLOB db;
        BYTE payload[24];
        fill_bytes(payload, sizeof(payload), c);
        memset(&kp, 0, sizeof(kp));
        kp.pwszContainerName = (LPWSTR)(c & 1 ? L"sw80-container-a" : L"sw80-container-b");
        kp.pwszProvName = (LPWSTR)L"Microsoft Software Key Storage Provider";
        kp.dwProvType = 0;
        kp.dwKeySpec = c & 2 ? AT_SIGNATURE : AT_KEYEXCHANGE;
        db.cbData = 1 + d % 24;
        db.pbData = payload;
        if (op == 5) { prop = CERT_KEY_PROV_INFO_PROP_ID; pv = &kp; }
        else { prop = kKidProp[1 + b % 3]; pv = &db; if ((d >> 6) % 4 == 0) pv = NULL; else if ((d >> 6) % 4 == 1) fl |= CRYPT_KEYID_DELETE_FLAG; }
        if (op == 6 && (d >> 8) % 8 == 0) prop = 0; /* invalid property id */
        SetLastError(0);
        BOOL ok = p_CryptSetKeyIdentifierProperty(&kb, prop, fl, NULL, NULL, pv);
        DWORD e = GetLastError();
        snprintf(v, vn, "kidset%lu:p%lX,f%lX,%s:%d:%08lX", H(a % 3), H(prop), H(fl), pv ? (op == 5 ? "kp" : "blob") : "null", ok,
                 H(ok ? 0 : e));
    } else if (op == 7) {
        CRYPT_HASH_BLOB kb = kid_blob(a);
        DWORD prop = kKidProp[b % 4], buf[128], cb = (c % 4) == 0 ? 0 : (c % 4) == 1 ? 4 : sizeof(buf);
        SetLastError(0);
        BOOL ok = p_CryptGetKeyIdentifierProperty(&kb, prop, 0, NULL, NULL, (c % 4) == 0 ? NULL : buf, &cb);
        DWORD e = GetLastError();
        if (ok && (c % 4) > 1 && prop == CERT_KEY_PROV_INFO_PROP_ID) {
            CRYPT_KEY_PROV_INFO kp;
            memcpy(&kp, buf, sizeof(kp));
            /* The strings must live inside the returned buffer; anything else is logged, never read. */
            snprintf(v, vn, "kidget%lu:p%lX:%d:kp:c%08lX,p%08lX,t%lu,ks%lu", H(a % 3), H(prop), ok,
                     H(in_buf(buf, cb, kp.pwszContainerName) ? wfnv(kp.pwszContainerName) : 1),
                     H(in_buf(buf, cb, kp.pwszProvName) ? wfnv(kp.pwszProvName) : 1), H(kp.dwProvType), H(kp.dwKeySpec));
        } else {
            snprintf(v, vn, "kidget%lu:p%lX,m%lu:%d:%08lX:cb%lu:%08lX", H(a % 3), H(prop), H(c % 4), ok, H(ok ? 0 : e),
                     H(prop == CERT_KEY_PROV_INFO_PROP_ID ? (cb != 0) : cb),
                     H(ok && (c % 4) > 1 ? fnv_acc(2166136261u, buf, cb) : 0));
        }
    } else if (op == 8) {
        CRYPT_HASH_BLOB kb = kid_blob(a);
        DWORD prop = b % 3 == 0 ? 0 : kKidProp[b % 4];
        S1.enum_n = S1.enum_ours = 0;
        S1.enum_h = 2166136261u;
        SetLastError(0);
        BOOL ok = p_CryptEnumKeyIdentifierProperties(c & 1 ? NULL : &kb, prop, 0, NULL, NULL, NULL, kid_enum_cb);
        DWORD e = GetLastError();
        snprintf(v, vn, "kidenum:%s%lu,p%lX:%d:%08lX:ours%d:%08lX%s", c & 1 ? "all" : "k", H(a % 3), H(prop), ok, H(ok ? 0 : e),
                 S1.enum_ours, H(S1.enum_h), c & 1 ? "" : (S1.enum_n == S1.enum_ours ? ":only" : ":extra"));
    } else {
        uint32_t var = b % 4;
        BOOL ok = FALSE;
        DWORD e, cb = 64, n = 0;
        BYTE enc[64];
        SetLastError(0);
        if (var == 0) ok = p_CryptSetKeyIdentifierProperty(NULL, CERT_FRIENDLY_NAME_PROP_ID, 0, NULL, NULL, NULL);
        else if (var == 1) ok = p_CertStrToNameW(SW_ENC, NULL, CERT_X500_NAME_STR, NULL, enc, &cb, NULL);
        else if (var == 2) ok = p_CertStrToNameW(0x7 /* bad encoding */, kX500[0], CERT_X500_NAME_STR, NULL, enc, &cb, NULL);
        else {
            CERT_NAME_BLOB nb = { 3, (BYTE *)"\x30\x05\x31" }; /* truncated DER */
            n = p_CertNameToStrW(SW_ENC, &nb, CERT_X500_NAME_STR, out, 64);
            ok = n > 1;
        }
        e = GetLastError();
        snprintf(v, vn, "misuse:v%lu:%d:%08lX:n%lu", H(var), ok, H(ok ? 0 : e), H(n));
    }
}

static void fuzz_cert_name(void)
{
    const uint64_t seed = 0x8001CE27A3E5D001ULL;
    HMODULE m = LoadLibraryA("crypt32.dll");
    LOAD(m, CertFindOIDInfo); LOAD(m, CertNameToStrW); LOAD(m, CertStrToNameW); LOAD(m, CertRDNValueToStrW);
    LOAD(m, CryptSetKeyIdentifierProperty); LOAD(m, CryptGetKeyIdentifierProperty); LOAD(m, CryptEnumKeyIdentifierProperties);
    int ok = p_CertNameToStrW && p_CertStrToNameW;
    memset(&S1, 0, sizeof(S1));
    for (int i = 0; i < 3; i++) { fill_bytes(S1.kid[i], 20, 0x80C0 + (uint32_t)i); memcpy(S1.kid[i], "SW80", 4); }
    if (p_CryptSetKeyIdentifierProperty) kid_wipe(); /* a crashed earlier run must not leak into this one */

    for (volatile int step = 0; step < 200; step++) {
        char k[40], v[256];
        snprintf(k, sizeof(k), "fuzz.cert_name.%03d", step);
        step_seed(seed, step);
        uint32_t op = rng_u32(10), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536), d = rng_u32(65536);
        STEP_TRY
        if (!ok) { emit(k, "noapi", "0", "-"); continue; }
        cert_step(op, a, b, c, d, v, sizeof(v));
        emit(k, v, "0", "-");
        STEP_END(k)
    }
    if (p_CryptSetKeyIdentifierProperty) kid_wipe();
}

/* =========================================================================
 * DOMAIN 2: shlwapi/shell32 associations, CommandLineToArgvW, path parsing (200 steps)
 * ========================================================================= */
static const GUID SW_CLSID_QueryAssoc = { 0xa07034fd, 0x6caa, 0x4954, { 0xac, 0x3f, 0x97, 0xa2, 0x72, 0x16, 0xf9, 0x8a } };
static const GUID SW_IID_IQueryAssoc = { 0xc46ca590, 0x3c3f, 0x11d2, { 0xbe, 0xe6, 0x00, 0x00, 0xf8, 0x05, 0xca, 0x57 } };

static HRESULT (WINAPI *p_AssocCreate)(CLSID, const IID *, void **);
static int (WINAPI *p_PathParseIconLocationW)(LPWSTR);
static BOOL (WINAPI *p_PathUnquoteSpacesW)(LPWSTR);
static BOOL (WINAPI *p_PathQuoteSpacesW)(LPWSTR);
static LPWSTR (WINAPI *p_PathFindExtensionW)(LPCWSTR);
static LPWSTR (WINAPI *p_PathFindFileNameW)(LPCWSTR);
static BOOL (WINAPI *p_PathMatchSpecW)(LPCWSTR, LPCWSTR);
static HRESULT (WINAPI *p_PathMatchSpecExW)(LPCWSTR, LPCWSTR, DWORD);
static LPWSTR *(WINAPI *p_CommandLineToArgvW)(LPCWSTR, int *);
static BOOL (WINAPI *p_SHGetPathFromIDListW)(const void *, LPWSTR);
static void *(WINAPI *p_ILCreateFromPathW)(LPCWSTR);
static void (WINAPI *p_ILFree)(void *);
static HRESULT (WINAPI *p_SHGetSpecialFolderLocation)(HWND, int, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_QaInit)(void *, DWORD, LPCWSTR, HKEY, HWND);
typedef HRESULT (STDMETHODCALLTYPE *PFN_QaGetString)(void *, DWORD, int, LPCWSTR, LPWSTR, DWORD *);

static const WCHAR *const kAssoc[6] = { L".txt", L".exe", L".nonexistent999", L"txtfile", NULL, L"" };
/* ASSOCSTR_COMMAND/EXECUTABLE/FRIENDLYAPPNAME name host programs: only presence is logged for them. */
static const int kAssocStr[5] = { 14 /* CONTENTTYPE */, 4 /* FRIENDLYDOCNAME */, 1 /* COMMAND */, 2 /* EXECUTABLE */,
                                  5 /* FRIENDLYAPPNAME */ };
static const WCHAR *const kCmd[12] = {
    L"prog.exe a b c", L"\"C:\\Program Files\\x.exe\" \"arg one\" two", L"p a\\\\\"b c", L"p a\\\\\\\"b c",
    L"p \"\"\"triple\"\"\"", L"p \"\"", L"p\targ\t\ttab", L"  leading spaces", L"p \x00FC" L"ml\x00E4" L"ut \x4E2D",
    L"p a\\b\\ c\\\\", L"\"unterminated arg", L"p \"a\"\"b\" c" };
static const WCHAR *const kIcon[8] = { L"shell32.dll,-12", L"\"C:\\Program Files\\a.exe\",3", L"noindex.ico", L"a,b,c,5",
                                       L",7", L"", L"x.dll, 42 ", L"C:\\dir\\file.ico,-0" };
static const WCHAR *const kPathW[10] = { L"C:\\dir\\file.txt", L"C:\\my dir\\some file.tar.gz", L"\"C:\\q d\\x.exe\"",
                                         L"noext", L".hidden", L"C:\\dir.d\\", L"\\\\srv\\share\\a b.c", L"",
                                         L"a\"b c", L"  spaced  " };
static const WCHAR *const kSpec[8] = { L"*.txt", L"*.TXT;*.gz", L"*.*", L"file?.txt", L"*", L"*.txt; *.gz", L"", L"*.exe" };
#define SW_PMSF_MULTIPLE 0x1
#define SW_PMSF_DONT_STRIP_SPACES 0x10000

static struct { void *qa; int inited; WCHAR cur[MAX_PATH + 8]; WCHAR win[MAX_PATH]; } S2;

static uint32_t argv_hash(LPWSTR *av, int n, int skip0)
{
    uint32_t h = 2166136261u;
    for (int i = skip0; i < n; i++) {
        h = fnv_acc(h, av[i], (wcslen(av[i]) + 1) * sizeof(WCHAR));
    }
    return h;
}

static void sh_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    WCHAR buf[MAX_PATH + 8];
    if (op == 0) {
        static const DWORD kFl[3] = { 0, 0x4 /* INIT_DEFAULTTOSTAR */, 0x1 /* INIT_NOREMAPCLSID */ };
        HRESULT hr = VCALL(S2.qa, 3, PFN_QaInit)(S2.qa, kFl[b % 3], kAssoc[a % 6], NULL, NULL);
        if (SUCCEEDED(hr)) S2.inited = (int)(a % 6) + 1;
        snprintf(v, vn, "init:a%lu,f%lX:%08lX", H(a % 6), H(kFl[b % 3]), H(hr));
    } else if (op == 1) {
        int st = kAssocStr[b % 5];
        uint32_t m = c % 4;
        DWORD cch = m == 0 ? 0 : m == 1 ? 4 : m == 2 ? MAX_PATH : 4;
        DWORD fl = m == 3 ? 0x20 /* NOTRUNCATE */ : 0;
        buf[0] = 0;
        HRESULT hr = VCALL(S2.qa, 4, PFN_QaGetString)(S2.qa, fl, st, d & 1 ? L"open" : NULL, m ? buf : NULL, &cch);
        buf[MAX_PATH - 1] = 0;
        int show = b % 5 < 2 && m == 2 && SUCCEEDED(hr);
        snprintf(v, vn, "getstr:i%d,s%d,m%lu,x%lu:%08lX:cch%lu:%s%08lX", S2.inited, st, H(m), H(d & 1), H(hr),
                 H(b % 5 < 2 ? cch : (cch != 0)), show ? "h" : "ne", H(show ? wfnv(buf) : (buf[0] != 0)));
    } else if (op == 2) {
        int n = -7;
        const WCHAR *cl = (d % 8 == 7) ? L"" : kCmd[a % 12];
        SetLastError(0);
        LPWSTR *av = p_CommandLineToArgvW(cl, (b % 8 == 0) ? NULL : &n);
        DWORD e = GetLastError();
        /* For an empty command line argv[0] is this executable's path: never hashed. */
        uint32_t h = av ? argv_hash(av, n, !cl[0]) : 0;
        int l1 = av && n > 1 ? (int)wcslen(av[1]) : -1;
        if (av) LocalFree(av);
        snprintf(v, vn, "argv:c%lu,e%d,nn%d:%d:%lu:n%d:l1=%d:%08lX", H(a % 12), !cl[0], b % 8 == 0, av != NULL, H(av ? 0 : e),
                 av ? n : -1, l1, H(h));
    } else if (op == 3) {
        uint32_t var = a % 4;
        void *pidl = NULL;
        HRESULT hs = 0;
        WCHAR want[MAX_PATH + 16];
        if (var <= 1) {
            _snwprintf(want, MAX_PATH + 16, L"%ls%ls", S2.win, var ? L"\\System32" : L"");
            want[MAX_PATH + 15] = 0;
            pidl = p_ILCreateFromPathW(want);
        } else if (var == 3) hs = p_SHGetSpecialFolderLocation(NULL, 0x11 /* CSIDL_DRIVES */, &pidl);
        buf[0] = 0x5A5A;
        SetLastError(0);
        BOOL ok = p_SHGetPathFromIDListW(pidl, buf);
        DWORD e = GetLastError();
        snprintf(v, vn, "pidl2path:v%lu:%d,%08lX:%d:%lu:eq%d,empty%d", H(var), pidl != NULL, H(hs), ok, H(ok ? 0 : e),
                 ok && var <= 1 ? !_wcsicmp(buf, want) : -1, buf[0] == 0);
        if (pidl) p_ILFree(pidl);
    } else if (op == 4) {
        wcsncpy(buf, kIcon[a % 8], MAX_PATH);
        buf[MAX_PATH] = 0;
        int ix = p_PathParseIconLocationW(buf);
        if (b & 1) wcscpy(S2.cur, buf);
        snprintf(v, vn, "icon:%lu:%d:%08lX:len%d", H(a % 8), ix, H(wfnv(buf)), (int)wcslen(buf));
    } else if (op == 5) {
        if (b & 1) { wcsncpy(S2.cur, kPathW[c % 10], MAX_PATH); S2.cur[MAX_PATH - 1] = 0; }
        BOOL r = (d & 1) ? p_PathQuoteSpacesW(S2.cur) : p_PathUnquoteSpacesW(S2.cur);
        snprintf(v, vn, "%s:%s%lu:%d:%08lX:len%d", (d & 1) ? "quote" : "unquote", (b & 1) ? "p" : "cur", H(c % 10), r,
                 H(wfnv(S2.cur)), (int)wcslen(S2.cur));
    } else if (op == 6) {
        const WCHAR *p = (b & 1) ? S2.cur : kPathW[a % 10];
        size_t n = wcslen(p);
        LPWSTR ex = p_PathFindExtensionW(p), fn = p_PathFindFileNameW(p);
        snprintf(v, vn, "find:%s%lu:ext%ld:fn%ld:len%d", (b & 1) ? "cur" : "p", H(a % 10), woff(p, ex, n), woff(p, fn, n), (int)n);
    } else if (op == 7) {
        const WCHAR *p = kPathW[a % 10], *sp = kSpec[b % 8];
        snprintf(v, vn, "match:p%lu,s%lu:%d", H(a % 10), H(b % 8), p_PathMatchSpecW(p, sp));
    } else if (op == 8) {
        static const DWORD kFl[4] = { 0, SW_PMSF_MULTIPLE, SW_PMSF_MULTIPLE | SW_PMSF_DONT_STRIP_SPACES, 0x80 };
        const WCHAR *p = kPathW[a % 10], *sp = kSpec[b % 8];
        snprintf(v, vn, "matchex:p%lu,s%lu,f%lX:%08lX", H(a % 10), H(b % 8), H(kFl[c % 4]), H(p_PathMatchSpecExW(p, sp, kFl[c % 4])));
    } else {
        uint32_t var = b % 4;
        void *q = NULL;
        CLSID cls = var == 1 ? SW_IID_IQueryAssoc /* not a class */ : SW_CLSID_QueryAssoc;
        HRESULT hr = p_AssocCreate(cls, var == 2 ? &SW_IID_IUnknown : &SW_IID_IQueryAssoc, var == 3 ? NULL : &q), h2 = 0;
        DWORD cch = MAX_PATH;
        if (q && var == 0) h2 = VCALL(q, 4, PFN_QaGetString)(q, 0, 14, NULL, buf, &cch); /* before Init */
        com_rel(q);
        snprintf(v, vn, "create:v%lu:%08lX:%d:%08lX", H(var), H(hr), q != NULL, H(h2));
    }
}

static void fuzz_sh_assoc(void)
{
    const uint64_t seed = 0x8002A55CC3D11001ULL;
    HMODULE ms = LoadLibraryA("shlwapi.dll"), m32 = LoadLibraryA("shell32.dll");
    LOAD(ms, AssocCreate); LOAD(ms, PathParseIconLocationW); LOAD(ms, PathUnquoteSpacesW); LOAD(ms, PathQuoteSpacesW);
    LOAD(ms, PathFindExtensionW); LOAD(ms, PathFindFileNameW); LOAD(ms, PathMatchSpecW); LOAD(ms, PathMatchSpecExW);
    LOAD(m32, CommandLineToArgvW); LOAD(m32, SHGetPathFromIDListW); LOAD(m32, ILCreateFromPathW); LOAD(m32, ILFree);
    LOAD(m32, SHGetSpecialFolderLocation);
    int ok = p_AssocCreate && p_PathParseIconLocationW && p_PathUnquoteSpacesW && p_PathQuoteSpacesW && p_PathFindExtensionW &&
             p_PathFindFileNameW && p_PathMatchSpecW && p_PathMatchSpecExW && p_CommandLineToArgvW && p_SHGetPathFromIDListW &&
             p_ILCreateFromPathW && p_ILFree && p_SHGetSpecialFolderLocation;
    memset(&S2, 0, sizeof(S2));
    wcscpy(S2.cur, L"C:\\start dir\\file name.txt");
    if (ok) {
        UINT n = GetWindowsDirectoryW(S2.win, MAX_PATH - 16);
        ok = n && n < MAX_PATH - 16 && SUCCEEDED(p_AssocCreate(SW_CLSID_QueryAssoc, &SW_IID_IQueryAssoc, &S2.qa)) && S2.qa;
    }

    for (volatile int step = 0; step < 200; step++) {
        char k[40], v[256];
        snprintf(k, sizeof(k), "fuzz.sh_assoc.%03d", step);
        step_seed(seed, step);
        uint32_t op = rng_u32(10), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536), d = rng_u32(65536);
        STEP_TRY
        if (!ok) { emit(k, "noapi", "0", "-"); continue; }
        sh_step(op, a, b, c, d, v, sizeof(v));
        emit(k, v, "0", "-");
        STEP_END(k)
    }
    com_clear(&S2.qa);
}

/* =========================================================================
 * DOMAIN 3: winmm timer caps/periods, error texts, FOURCCs, joystick/aux invalid ids (200 steps)
 * ========================================================================= */
static MMRESULT (WINAPI *p_timeGetDevCaps)(TIMECAPS *, UINT);
static MMRESULT (WINAPI *p_timeBeginPeriod)(UINT);
static MMRESULT (WINAPI *p_timeEndPeriod)(UINT);
static MMRESULT (WINAPI *p_midiOutGetErrorTextW)(MMRESULT, LPWSTR, UINT);
static MMRESULT (WINAPI *p_waveOutGetErrorTextW)(MMRESULT, LPWSTR, UINT);
static BOOL (WINAPI *p_mciGetErrorStringW)(DWORD, LPWSTR, UINT);
static FOURCC (WINAPI *p_mmioStringToFOURCCW)(LPCWSTR, UINT);
static MMRESULT (WINAPI *p_joyGetPos)(UINT, JOYINFO *);
static MMRESULT (WINAPI *p_joyGetDevCapsW)(UINT_PTR, JOYCAPSW *, UINT);
static MMRESULT (WINAPI *p_auxGetDevCapsW)(UINT_PTR, AUXCAPSW *, UINT);

static const UINT kPeriod[5] = { 0, 1, 15, 1000000, 1000001 };
static const UINT kMmErr[12] = { 0, 1, 2, 5, 11, 20, 21, 32, 35, 64, 71, 72 };
static const DWORD kMciErr[8] = { 0, 257, 263, 276, 300, 344, 512, 0xFFFF };
static const UINT kErrCch[5] = { 0, 1, 2, 8, 256 };
static const WCHAR *const kFcc[8] = { L"RIFF", L"wave", L"ab", L"", L"toolong", L"\x00E4" L"bc", L"a b ", L"fmt " };
/* Joystick and aux ids beyond any real device: the answer must not depend on attached hardware. */
static const UINT_PTR kJoyId[4] = { 16, 17, 100, 0xFFFF };

static struct { int begun[5]; } S3;

static void mm_err_text(int kind, uint32_t a, uint32_t b, char *v, size_t vn)
{
    WCHAR buf[260];
    UINT cch = kErrCch[b % 5];
    int nul = (b >> 3) & 1 && cch;
    buf[0] = 0x5A5A;
    buf[1] = 0x5A5A;
    if (kind == 2) {
        DWORD e = kMciErr[a % 8];
        BOOL ok = p_mciGetErrorStringW(e, nul ? NULL : buf, cch);
        snprintf(v, vn, "mcierr:%lu,c%u,n%d:%d:%08lX", H(e), cch, nul, ok, H(nul ? 0 : buf[0] == 0x5A5A ? 1 : cch > 1 ? wfnv(buf) : buf[0]));
        return;
    }
    UINT e = kMmErr[a % 12];
    MMRESULT r = kind ? p_waveOutGetErrorTextW(e, nul ? NULL : buf, cch) : p_midiOutGetErrorTextW(e, nul ? NULL : buf, cch);
    snprintf(v, vn, "%s:%u,c%u,n%d:%u:%08lX", kind ? "waveerr" : "midierr", e, cch, nul, r,
             H(nul ? 0 : buf[0] == 0x5A5A ? 1 : cch > 1 ? wfnv(buf) : buf[0]));
}

static void mm_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    (void)c;
    if (op == 0) {
        static const UINT kCb[4] = { sizeof(TIMECAPS), 0, 4, 16 };
        TIMECAPS tc = { 0, 0 };
        UINT cb = kCb[b % 4];
        MMRESULT r = p_timeGetDevCaps((d & 7) == 0 ? NULL : &tc, cb);
        snprintf(v, vn, "timecaps:c%u,n%d:%u:range%d", cb, (d & 7) == 0,
                 r, tc.wPeriodMin >= 1 && tc.wPeriodMax >= tc.wPeriodMin && tc.wPeriodMax <= 1000000);
    } else if (op == 1 || op == 2) {
        uint32_t i = a % 5;
        MMRESULT r;
        if (op == 1) {
            if (S3.begun[i] >= 4) { snprintf(v, vn, "tbegin:%u:capped", kPeriod[i]); return; }
            r = p_timeBeginPeriod(kPeriod[i]);
            if (r == TIMERR_NOERROR) S3.begun[i]++;
        } else {
            r = p_timeEndPeriod(kPeriod[i]);
            if (r == TIMERR_NOERROR && S3.begun[i]) S3.begun[i]--;
        }
        snprintf(v, vn, "%s:%u:%u:open%d", op == 1 ? "tbegin" : "tend", kPeriod[i], r, S3.begun[i]);
    } else if (op <= 5) {
        mm_err_text((int)op - 3, a, b, v, vn);
    } else if (op == 6) {
        FOURCC f = p_mmioStringToFOURCCW(kFcc[a % 8], (b & 1) ? MMIO_TOUPPER : 0);
        snprintf(v, vn, "fourcc:%lu,u%lu:%08lX", H(a % 8), H(b & 1), H(f));
    } else if (op == 7) {
        JOYINFO ji;
        JOYCAPSW jc;
        static const UINT kCb[3] = { sizeof(JOYCAPSW), 0, 8 };
        UINT_PTR id = kJoyId[a % 4];
        memset(&ji, 0, sizeof(ji));
        memset(&jc, 0, sizeof(jc));
        MMRESULT r1 = p_joyGetPos((UINT)id, (d & 1) ? NULL : &ji);
        MMRESULT r2 = p_joyGetDevCapsW(id, &jc, kCb[b % 3]);
        snprintf(v, vn, "joy:%lu,n%lu,c%u:%u,%u", H(id), H(d & 1), kCb[b % 3], r1, r2);
    } else {
        static const UINT_PTR kAux[3] = { 64, 1000, 0xFFFF };
        static const UINT kCb[3] = { sizeof(AUXCAPSW), 0, 4 };
        AUXCAPSW ac;
        memset(&ac, 0, sizeof(ac));
        MMRESULT r = p_auxGetDevCapsW(kAux[a % 3], (d & 1) ? NULL : &ac, kCb[b % 3]);
        snprintf(v, vn, "aux:%lu,n%lu,c%u:%u", H(kAux[a % 3]), H(d & 1), kCb[b % 3], r);
    }
}

static void fuzz_winmm_aux(void)
{
    const uint64_t seed = 0x8003D1A0717E0001ULL;
    HMODULE m = LoadLibraryA("winmm.dll");
    LOAD(m, timeGetDevCaps); LOAD(m, timeBeginPeriod); LOAD(m, timeEndPeriod); LOAD(m, midiOutGetErrorTextW);
    LOAD(m, waveOutGetErrorTextW); LOAD(m, mciGetErrorStringW); LOAD(m, mmioStringToFOURCCW); LOAD(m, joyGetPos);
    LOAD(m, joyGetDevCapsW); LOAD(m, auxGetDevCapsW);
    int ok = p_timeGetDevCaps && p_timeBeginPeriod && p_timeEndPeriod && p_midiOutGetErrorTextW && p_waveOutGetErrorTextW &&
             p_mciGetErrorStringW && p_mmioStringToFOURCCW && p_joyGetPos && p_joyGetDevCapsW && p_auxGetDevCapsW;
    memset(&S3, 0, sizeof(S3));

    for (volatile int step = 0; step < 200; step++) {
        char k[40], v[256];
        snprintf(k, sizeof(k), "fuzz.winmm_aux.%03d", step);
        step_seed(seed, step);
        uint32_t op = rng_u32(9), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536), d = rng_u32(65536);
        STEP_TRY
        if (!ok) { emit(k, "noapi", "0", "-"); continue; }
        mm_step(op, a, b, c, d, v, sizeof(v));
        emit(k, v, "0", "-");
        STEP_END(k)
    }
    if (ok) {
        for (int i = 0; i < 5; i++) while (S3.begun[i]-- > 0) p_timeEndPeriod(kPeriod[i]);
    }
}

/* =========================================================================
 * DOMAIN 4: ole32 running object table, monikers, standard marshaling of a pack-owned object (200 steps)
 * ========================================================================= */
static const GUID SW_IID_ExtConn = { 0x00000019, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID SW_CLSID_A = { 0x57800001, 0x1111, 0x4222, { 0x83, 0x33, 0x44, 0x44, 0x55, 0x55, 0x66, 0x66 } };

static HRESULT (WINAPI *p_CoInitializeEx)(LPVOID, DWORD);
static void (WINAPI *p_CoUninitialize)(void);
static HRESULT (WINAPI *p_GetRunningObjectTable)(DWORD, void **);
static HRESULT (WINAPI *p_CreateItemMoniker)(LPCOLESTR, LPCOLESTR, void **);
static HRESULT (WINAPI *p_CreateFileMoniker)(LPCOLESTR, void **);
static HRESULT (WINAPI *p_CreateClassMoniker)(const CLSID *, void **);
static HRESULT (WINAPI *p_CreateGenericComposite)(void *, void *, void **);
static HRESULT (WINAPI *p_CreateBindCtx)(DWORD, void **);
static HRESULT (WINAPI *p_CoMarshalInterThreadInterfaceInStream)(const IID *, void *, void **);
static HRESULT (WINAPI *p_CoGetInterfaceAndReleaseStream)(void *, const IID *, void **);
static HRESULT (WINAPI *p_CoGetMarshalSizeMax)(ULONG *, const IID *, void *, DWORD, void *, DWORD);
static HRESULT (WINAPI *p_CoMarshalInterface)(void *, const IID *, void *, DWORD, void *, DWORD);
static HRESULT (WINAPI *p_CoUnmarshalInterface)(void *, const IID *, void **);
static HRESULT (WINAPI *p_CoReleaseMarshalData)(void *);
static HRESULT (WINAPI *p_CreateStreamOnHGlobal)(HGLOBAL, BOOL, void **);
static HRESULT (WINAPI *p_CoDisconnectObject)(void *, DWORD);
static void (WINAPI *p_CoTaskMemFree)(void *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_RotRegister)(void *, DWORD, void *, void *, DWORD *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_RotDword)(void *, DWORD);
typedef HRESULT (STDMETHODCALLTYPE *PFN_RotPtr)(void *, void *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_RotGetObject)(void *, void *, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_RotNoteTime)(void *, DWORD, FILETIME *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_RotGetTime)(void *, void *, FILETIME *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_MkDisplay)(void *, void *, void *, LPOLESTR *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_MkHash)(void *, DWORD *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_Seek)(void *, LARGE_INTEGER, DWORD, ULARGE_INTEGER *);
/* vtable slots: IRunningObjectTable, IMoniker, IStream */
enum { ROT_REG = 3, ROT_REVOKE = 4, ROT_ISRUN = 5, ROT_GETOBJ = 6, ROT_NOTE = 7, ROT_GETTIME = 8, MK_HASH = 14,
       MK_DISPLAY = 20, MK_ISSYS = 22, STM_SEEK = 5 };

/* Pack-owned object: IUnknown + IExternalConnection. It is static and never freed, so a wrong
 * Release in the runtime shows up as a refcount delta, never as a use-after-free. */
static struct { const void *const *vtbl; const void *const *ec; volatile LONG ref, conn, conn_rel; } g_obj;

static ULONG STDMETHODCALLTYPE obj_addref(void *t) { (void)t; return (ULONG)InterlockedIncrement(&g_obj.ref); }
static ULONG STDMETHODCALLTYPE obj_release(void *t) { (void)t; return (ULONG)InterlockedDecrement(&g_obj.ref); }
static HRESULT STDMETHODCALLTYPE obj_qi(void *t, const GUID *riid, void **ppv)
{
    (void)t;
    if (!ppv) return E_POINTER;
    *ppv = guid_is(riid, &SW_IID_IUnknown) ? (void *)&g_obj : guid_is(riid, &SW_IID_ExtConn) ? (void *)&g_obj.ec : NULL;
    if (!*ppv) return E_NOINTERFACE;
    obj_addref(&g_obj);
    return S_OK;
}
static DWORD STDMETHODCALLTYPE ec_add(void *t, DWORD type, DWORD res)
{
    (void)t; (void)res;
    return type & 1 /* EXTCONN_STRONG */ ? (DWORD)InterlockedIncrement(&g_obj.conn) : (DWORD)g_obj.conn;
}
static DWORD STDMETHODCALLTYPE ec_release(void *t, DWORD type, DWORD res, BOOL last)
{
    (void)t; (void)res; (void)last;
    InterlockedIncrement(&g_obj.conn_rel);
    return type & 1 ? (DWORD)InterlockedDecrement(&g_obj.conn) : (DWORD)g_obj.conn;
}
static const void *const g_obj_vtbl[3] = { (const void *)obj_qi, (const void *)obj_addref, (const void *)obj_release };
static const void *const g_ec_vtbl[5] = { (const void *)obj_qi, (const void *)obj_addref, (const void *)obj_release,
                                          (const void *)ec_add, (const void *)ec_release };

static const WCHAR *const kItem[3] = { L"SW80.alpha", L"SW80.beta", L"sw80.ALPHA" };
static const WCHAR *const kFileMk[3] = { L"C:\\sw80\\probe.txt", L"C:\\sw80\\..\\sw80\\probe.txt", L"relative\\file.dat" };
static const FILETIME kFt = { 0x12345678, 0x01D00000 };

static struct {
    int com;
    void *rot, *bc, *mk[3];
    DWORD ck[3];
    void *stm[3];
    int stfl[3];
} S4;

static void *obj_unk(void) { return &g_obj; }

static void stm_rewind(void *s)
{
    LARGE_INTEGER z;
    z.QuadPart = 0;
    VCALL(s, STM_SEEK, PFN_Seek)(s, z, STREAM_SEEK_SET, NULL);
}

static void rot_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    uint32_t mi = a % 3, ri = (a >> 2) % 3, si = (a >> 4) % 3;
    void *mk = S4.mk[mi];
    (void)d;
    LONG r0 = g_obj.ref, c0 = g_obj.conn;
    if (op == 0) {
        uint32_t kind = b % 4;
        void *nm = NULL;
        HRESULT hr;
        if (kind == 0) hr = p_CreateItemMoniker(L"!", kItem[c % 3], &nm);
        else if (kind == 1) hr = p_CreateFileMoniker(kFileMk[c % 3], &nm);
        else if (kind == 2) hr = p_CreateClassMoniker(c & 1 ? &SW_CLSID_A : &SW_IID_ExtConn, &nm);
        else hr = p_CreateGenericComposite(S4.mk[c % 3], S4.mk[(c >> 2) % 3], &nm);
        if (nm) {
            com_rel(S4.mk[mi]);
            S4.mk[mi] = nm;
        }
        LPOLESTR dn = NULL;
        DWORD hsh = 0, sys = 0;
        HRESULT hd = nm ? VCALL(nm, MK_DISPLAY, PFN_MkDisplay)(nm, S4.bc, NULL, &dn) : E_FAIL;
        HRESULT hh = nm ? VCALL(nm, MK_HASH, PFN_MkHash)(nm, &hsh) : E_FAIL;
        if (nm) VCALL(nm, MK_ISSYS, PFN_MkHash)(nm, &sys);
        snprintf(v, vn, "mk%lu:new:k%lu,v%lu:%08lX:disp%08lX:%08lX:hash%08lX:%08lX:sys%lu", H(mi), H(kind), H(c % 3), H(hr), H(hd),
                 H(dn ? wfnv(dn) : 0), H(hh), H(hsh), H(sys));
        if (dn) p_CoTaskMemFree(dn);
    } else if (op == 1) {
        static const DWORD kFl[3] = { 0, 1 /* KEEPALIVE */, 2 /* ALLOWANYCLIENT */ };
        DWORD ck = 0, fl = kFl[b % 3];
        HRESULT hv = 0;
        if (S4.ck[ri]) { hv = VCALL(S4.rot, ROT_REVOKE, PFN_RotDword)(S4.rot, S4.ck[ri]); S4.ck[ri] = 0; }
        r0 = g_obj.ref;
        c0 = g_obj.conn;
        HRESULT hr = VCALL(S4.rot, ROT_REG, PFN_RotRegister)(S4.rot, fl, obj_unk(), (c & 7) == 0 ? NULL : mk, &ck);
        if (SUCCEEDED(hr) && ck) S4.ck[ri] = ck;
        snprintf(v, vn, "rot%lu:reg:m%lu,f%lX,nm%d:%08lX:ck%d:dref%ld,dconn%ld|rev%08lX", H(ri), H(mi), H(fl), (c & 7) == 0, H(hr),
                 ck != 0, (long)(g_obj.ref - r0), (long)(g_obj.conn - c0), H(hv));
    } else if (op == 2 || op == 3) {
        void *got = NULL;
        HRESULT hr = op == 2 ? VCALL(S4.rot, ROT_ISRUN, PFN_RotPtr)(S4.rot, mk) : VCALL(S4.rot, ROT_GETOBJ, PFN_RotGetObject)(S4.rot, mk, &got);
        int same = got == obj_unk();
        LONG dr = g_obj.ref - r0;
        com_rel(got);
        snprintf(v, vn, "rot:%s:m%lu:%08lX:same%d:dref%ld,after%ld", op == 2 ? "isrun" : "getobj", H(mi), H(hr), same, (long)dr,
                 (long)(g_obj.ref - r0));
    } else if (op == 4) {
        FILETIME ft = kFt, got = { 0, 0 };
        DWORD ck = (b & 3) == 0 ? 0x5780DEADu : S4.ck[ri];
        HRESULT h1 = VCALL(S4.rot, ROT_NOTE, PFN_RotNoteTime)(S4.rot, ck, &ft);
        HRESULT h2 = VCALL(S4.rot, ROT_GETTIME, PFN_RotGetTime)(S4.rot, mk, &got);
        snprintf(v, vn, "rot%lu:note:%s:%08lX|gettime:m%lu:%08lX:eq%d", H(ri), (b & 3) == 0 ? "bogus" : ck ? "live" : "zero", H(h1),
                 H(mi), H(h2), got.dwLowDateTime == kFt.dwLowDateTime && got.dwHighDateTime == kFt.dwHighDateTime);
    } else if (op == 5) {
        DWORD ck = (b & 3) == 0 ? 0x5780BEEFu : S4.ck[ri];
        HRESULT hr = VCALL(S4.rot, ROT_REVOKE, PFN_RotDword)(S4.rot, ck);
        if (ck == S4.ck[ri] && SUCCEEDED(hr)) S4.ck[ri] = 0;
        snprintf(v, vn, "rot%lu:revoke:%s:%08lX:dref%ld,dconn%ld", H(ri), (b & 3) == 0 ? "bogus" : ck ? "live" : "zero", H(hr),
                 (long)(g_obj.ref - r0), (long)(g_obj.conn - c0));
    } else if (op == 6) {
        ULONG sz = 0;
        DWORD ctx = (b & 1) ? MSHCTX_LOCAL : MSHCTX_INPROC, fl = c % 3;
        HRESULT hr = p_CoGetMarshalSizeMax(&sz, &SW_IID_IUnknown, obj_unk(), ctx, NULL, fl);
        /* A LOCAL OBJREF carries host string bindings: only its presence is logged. */
        snprintf(v, vn, "sizemax:ctx%lu,f%lu:%08lX:%lu:dref%ld", H(ctx), H(fl), H(hr), H(ctx == MSHCTX_INPROC ? sz : sz != 0),
                 (long)(g_obj.ref - r0));
    } else if (op == 7) {
        HRESULT hrel = 0, hr = E_FAIL;
        DWORD fl = b % 3;
        if (S4.stm[si]) { stm_rewind(S4.stm[si]); hrel = p_CoReleaseMarshalData(S4.stm[si]); com_clear(&S4.stm[si]); }
        r0 = g_obj.ref;
        c0 = g_obj.conn;
        if (SUCCEEDED(p_CreateStreamOnHGlobal(NULL, TRUE, &S4.stm[si])) && S4.stm[si]) {
            hr = p_CoMarshalInterface(S4.stm[si], &SW_IID_IUnknown, obj_unk(), MSHCTX_INPROC, NULL, fl);
            if (FAILED(hr)) com_clear(&S4.stm[si]);
            else S4.stfl[si] = (int)fl;
        }
        snprintf(v, vn, "stm%lu:marshal:f%lu:%08lX:dref%ld,dconn%ld|prev%08lX", H(si), H(fl), H(hr), (long)(g_obj.ref - r0),
                 (long)(g_obj.conn - c0), H(hrel));
    } else if (op == 8 || op == 9) {
        void *got = NULL;
        HRESULT hr;
        int fl = S4.stfl[si];
        if (!S4.stm[si]) { snprintf(v, vn, "stm%lu:%s:none", H(si), op == 8 ? "unmarshal" : "release"); return; }
        stm_rewind(S4.stm[si]);
        if (op == 8) {
            hr = p_CoUnmarshalInterface(S4.stm[si], &SW_IID_IUnknown, &got);
            if (fl == MSHLFLAGS_NORMAL && SUCCEEDED(hr)) com_clear(&S4.stm[si]); /* normal data is single use */
        } else {
            hr = p_CoReleaseMarshalData(S4.stm[si]);
            com_clear(&S4.stm[si]);
        }
        int same = got == obj_unk();
        LONG dr = g_obj.ref - r0;
        com_rel(got);
        snprintf(v, vn, "stm%lu:%s:f%d:%08lX:same%d:dref%ld,after%ld,dconn%ld", H(si), op == 8 ? "unmarshal" : "release", fl, H(hr),
                 same, (long)dr, (long)(g_obj.ref - r0), (long)(g_obj.conn - c0));
    } else if (op == 10) {
        void *stm = NULL, *got = NULL;
        HRESULT h1 = p_CoMarshalInterThreadInterfaceInStream(&SW_IID_IUnknown, obj_unk(), &stm);
        LONG dr1 = g_obj.ref - r0;
        HRESULT h2 = stm ? p_CoGetInterfaceAndReleaseStream(stm, &SW_IID_IUnknown, &got) : E_FAIL;
        int same = got == obj_unk();
        com_rel(got);
        snprintf(v, vn, "itstream:%08lX:dref%ld|get:%08lX:same%d:dref%ld,dconn%ld", H(h1), (long)dr1, H(h2), same,
                 (long)(g_obj.ref - r0), (long)(g_obj.conn - c0));
    } else {
        HRESULT hr = 0;
        LONG cr0 = g_obj.conn_rel;
        if (b % 4 == 0) hr = p_CoDisconnectObject(obj_unk(), 0);
        snprintf(v, vn, "obj:%s:%08lX:dref%ld,dconn%ld,rel%ld:conn%ld", b % 4 == 0 ? "disconnect" : "state", H(hr),
                 (long)(g_obj.ref - r0), (long)(g_obj.conn - c0), (long)(g_obj.conn_rel - cr0), (long)g_obj.conn);
    }
}

static void fuzz_ole_rot(void)
{
    const uint64_t seed = 0x8004012E07A3D001ULL;
    HMODULE m = LoadLibraryA("ole32.dll");
    LOAD(m, CoInitializeEx); LOAD(m, CoUninitialize); LOAD(m, GetRunningObjectTable); LOAD(m, CreateItemMoniker);
    LOAD(m, CreateFileMoniker); LOAD(m, CreateClassMoniker); LOAD(m, CreateGenericComposite); LOAD(m, CreateBindCtx);
    LOAD(m, CoMarshalInterThreadInterfaceInStream); LOAD(m, CoGetInterfaceAndReleaseStream); LOAD(m, CoGetMarshalSizeMax);
    LOAD(m, CoMarshalInterface); LOAD(m, CoUnmarshalInterface); LOAD(m, CoReleaseMarshalData); LOAD(m, CreateStreamOnHGlobal);
    LOAD(m, CoDisconnectObject); LOAD(m, CoTaskMemFree);
    int ok = p_CoInitializeEx && p_CoUninitialize && p_GetRunningObjectTable && p_CreateItemMoniker && p_CreateFileMoniker &&
             p_CreateClassMoniker && p_CreateGenericComposite && p_CreateBindCtx && p_CoMarshalInterThreadInterfaceInStream &&
             p_CoGetInterfaceAndReleaseStream && p_CoGetMarshalSizeMax && p_CoMarshalInterface && p_CoUnmarshalInterface &&
             p_CoReleaseMarshalData && p_CreateStreamOnHGlobal && p_CoDisconnectObject && p_CoTaskMemFree;
    char stage[40] = "noapi";
    memset(&S4, 0, sizeof(S4));
    g_obj.vtbl = g_obj_vtbl;
    g_obj.ec = g_ec_vtbl;
    g_obj.ref = 1; /* the pack's own reference */
    if (ok) {
        HRESULT hr = p_CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
        S4.com = SUCCEEDED(hr);
        if (S4.com) hr = p_GetRunningObjectTable(0, &S4.rot);
        if (SUCCEEDED(hr)) hr = p_CreateBindCtx(0, &S4.bc);
        if (SUCCEEDED(hr)) {
            p_CreateItemMoniker(L"!", kItem[0], &S4.mk[0]);
            p_CreateFileMoniker(kFileMk[0], &S4.mk[1]);
            p_CreateClassMoniker(&SW_CLSID_A, &S4.mk[2]);
        }
        ok = SUCCEEDED(hr) && S4.rot && S4.bc && S4.mk[0] && S4.mk[1] && S4.mk[2];
        snprintf(stage, sizeof(stage), "nocom:%08lX", H(hr));
    }

    for (volatile int step = 0; step < 200; step++) {
        char k[40], v[256];
        snprintf(k, sizeof(k), "fuzz.ole_rot.%03d", step);
        step_seed(seed, step);
        uint32_t op = rng_u32(12), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536), d = rng_u32(65536);
        STEP_TRY
        if (!ok) { emit(k, stage, "0", "-"); continue; }
        rot_step(op, a, b, c, d, v, sizeof(v));
        emit(k, v, "0", "-");
        STEP_END(k)
    }
    for (int i = 0; i < 3; i++) {
        if (S4.rot && S4.ck[i]) VCALL(S4.rot, ROT_REVOKE, PFN_RotDword)(S4.rot, S4.ck[i]);
        if (S4.stm[i]) { stm_rewind(S4.stm[i]); p_CoReleaseMarshalData(S4.stm[i]); com_rel(S4.stm[i]); }
        com_rel(S4.mk[i]);
    }
    com_rel(S4.bc);
    com_rel(S4.rot);
    if (S4.com) { p_CoDisconnectObject(obj_unk(), 0); p_CoUninitialize(); }
}

/* =========================================================================
 * DOMAIN 5: kernel32 normalization, LCMapStringEx, CompareStringEx, locale and calendar info (200 steps)
 * ========================================================================= */
static int (WINAPI *p_NormalizeString)(int, LPCWSTR, int, LPWSTR, int);
static BOOL (WINAPI *p_IsNormalizedString)(int, LPCWSTR, int);
static int (WINAPI *p_LCMapStringEx)(LPCWSTR, DWORD, LPCWSTR, int, LPWSTR, int, void *, void *, LPARAM);
static int (WINAPI *p_CompareStringEx)(LPCWSTR, DWORD, LPCWSTR, int, LPCWSTR, int, void *, void *, LPARAM);
static int (WINAPI *p_GetLocaleInfoEx)(LPCWSTR, LCTYPE, LPWSTR, int);
static int (WINAPI *p_ResolveLocaleName)(LPCWSTR, LPWSTR, int);
static BOOL (WINAPI *p_IsValidLocaleName)(LPCWSTR);
static int (WINAPI *p_GetCalendarInfoEx)(LPCWSTR, CALID, LPCWSTR, CALTYPE, LPWSTR, int, LPDWORD);

static const int kNormForm[5] = { 1 /* C */, 2 /* D */, 5 /* KC */, 6 /* KD */, 3 /* invalid */ };
static const WCHAR *const kNormStr[11] = { L"Hello", L"e\x0301", L"\x00E9", L"\xAC00", L"\x1100\x1161", L"\xFB01",
                                           L"\x2460", L"\xD83D\xDE00", L"a\xD800" L"b", L"\x1E9B\x0323", L"" };
/* Explicit names only: the user-default locale is a host setting. */
static const WCHAR *const kLocName[6] = { L"en-US", L"", L"tr-TR", L"ja-JP", L"de-DE", L"xx-INVALID" };
static const DWORD kMapFl[12] = { LCMAP_LOWERCASE, LCMAP_UPPERCASE, LCMAP_UPPERCASE | LCMAP_LINGUISTIC_CASING,
                                  LCMAP_HIRAGANA, LCMAP_KATAKANA, LCMAP_HALFWIDTH, LCMAP_FULLWIDTH,
                                  LCMAP_KATAKANA | LCMAP_FULLWIDTH, LCMAP_UPPERCASE | LCMAP_LOWERCASE,
                                  LCMAP_HIRAGANA | LCMAP_KATAKANA, 0x300 /* TITLECASE */, 0 };
static const WCHAR *const kMapStr[8] = { L"Hello World", L"istanbul \x0130I\x0131i", L"\x30AB\x30BF\x30AB\x30CA",
                                         L"\x3072\x3089\x304C\x306A", L"\xFF21\xFF22\xFF23 ABC 123", L"\xFF76\xFF9E",
                                         L"Stra\x00DF" L"e", L"" };
static const WCHAR *const kCmpA[8] = { L"abc", L"file10", L"co-op", L"\x00C5", L"ae", L"istanbul", L"", L"A1b2" };
static const WCHAR *const kCmpB[8] = { L"ABC", L"file9", L"coop", L"A\x030A", L"\x00E6", L"\x0130STANBUL", L"a", L"a01B02" };
static const DWORD kCmpFl[8] = { 0, NORM_IGNORECASE, LINGUISTIC_IGNORECASE, SORT_DIGITSASNUMBERS, NORM_IGNORENONSPACE,
                                 SORT_STRINGSORT, NORM_IGNORECASE | SORT_DIGITSASNUMBERS, 0x40000000 };
static const LCTYPE kLct[12] = { LOCALE_SNAME, LOCALE_SISO639LANGNAME, LOCALE_SISO3166CTRYNAME, LOCALE_IDEFAULTANSICODEPAGE,
                                 LOCALE_SDECIMAL, LOCALE_STHOUSAND, LOCALE_SENGLISHLANGUAGENAME, LOCALE_IMEASURE, LOCALE_SLIST,
                                 LOCALE_IFIRSTDAYOFWEEK, LOCALE_SSHORTDATE, LOCALE_RETURN_NUMBER | LOCALE_IDEFAULTANSICODEPAGE };
static const WCHAR *const kResolve[8] = { L"en", L"en-US", L"zh-Hant", L"de", L"xx", L"", L"EN-us", L"sr-Latn" };

static void nls_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    WCHAR out[256];
    int r;
    DWORD e;
    out[0] = 0;
    SetLastError(0);
    if (op == 0 || op == 1) {
        int f = kNormForm[a % 5];
        const WCHAR *s = kNormStr[b % 11];
        int cw = (c & 1) ? -1 : (int)wcslen(s), cap = (d % 3) == 0 ? 0 : (d % 3) == 1 ? 2 : 64;
        if (op == 0) {
            r = p_NormalizeString(f, s, cw, cap ? out : NULL, cap);
            e = GetLastError();
            snprintf(v, vn, "norm:f%d,s%lu,cw%d,cap%d:%d:%lu:%08lX", f, H(b % 11), cw, cap, r, H(r > 0 ? 0 : e),
                     H(r > 0 && cap ? fnv_acc(2166136261u, out, (size_t)r * sizeof(WCHAR)) : 0));
        } else {
            BOOL ok = p_IsNormalizedString(f, s, cw);
            e = GetLastError();
            snprintf(v, vn, "isnorm:f%d,s%lu,cw%d:%d:%lu", f, H(b % 11), cw, ok, H(e));
        }
    } else if (op == 2 || op == 3) {
        const WCHAR *loc = kLocName[a % 6], *s = kMapStr[c % 8];
        DWORD fl = op == 3 ? LCMAP_SORTKEY | ((b & 1) ? NORM_IGNORECASE : 0) | ((b & 2) ? LCMAP_UPPERCASE : 0) : kMapFl[b % 12];
        int cap = (d % 3) == 0 ? 0 : (d % 3) == 1 ? 3 : (int)(sizeof(out) / sizeof(WCHAR));
        if (op == 3 && cap) cap = (d % 3) == 1 ? 3 : (int)sizeof(out); /* sort keys are sized in bytes */
        r = p_LCMapStringEx(loc, fl, s, -1, cap ? out : NULL, cap, NULL, NULL, 0);
        e = GetLastError();
        size_t nb = r > 0 && cap ? (op == 3 ? (size_t)r : (size_t)r * sizeof(WCHAR)) : 0;
        snprintf(v, vn, "%s:l%lu,f%lX,s%lu,cap%d:%d:%lu:%08lX", op == 3 ? "sortkey" : "lcmap", H(a % 6), H(fl), H(c % 8), cap, r,
                 H(r > 0 ? 0 : e), H(nb ? fnv_acc(2166136261u, out, nb) : 0));
    } else if (op == 4) {
        const WCHAR *loc = kLocName[a % 6];
        uint32_t p = c % 8;
        DWORD fl = kCmpFl[b % 8];
        r = p_CompareStringEx(loc, fl, kCmpA[p], -1, kCmpB[p], (d & 1) ? -1 : (int)wcslen(kCmpB[p]), NULL, NULL, 0);
        e = GetLastError();
        snprintf(v, vn, "cmp:l%lu,f%lX,p%lu:%d:%lu", H(a % 6), H(fl), H(p), r, H(r ? 0 : e));
    } else if (op == 5) {
        const WCHAR *loc = kLocName[a % 6];
        LCTYPE t = kLct[b % 12];
        int num = (t & LOCALE_RETURN_NUMBER) != 0, cap = (d % 3) == 0 ? 0 : (d % 3) == 1 ? (num ? 1 : 2) : (num ? 2 : 128);
        DWORD nv = 0;
        r = p_GetLocaleInfoEx(loc, t | LOCALE_NOUSEROVERRIDE, cap ? (num ? (LPWSTR)&nv : out) : NULL, cap);
        e = GetLastError();
        snprintf(v, vn, "locinfo:l%lu,t%lX,cap%d:%d:%lu:%08lX", H(a % 6), H(t), cap, r, H(r ? 0 : e),
                 H(r && cap ? (num ? nv : wfnv(out)) : 0));
    } else if (op == 6) {
        const WCHAR *n = kResolve[a % 8];
        int cap = (b % 3) == 0 ? 0 : (b % 3) == 1 ? 2 : 85 /* LOCALE_NAME_MAX_LENGTH */;
        r = p_ResolveLocaleName(n, cap ? out : NULL, cap);
        e = GetLastError();
        snprintf(v, vn, "resolve:%lu,cap%d:%d:%lu:%08lX", H(a % 8), cap, r, H(r ? 0 : e), H(r && cap ? wfnv(out) : 0));
    } else {
        const WCHAR *loc = kLocName[a % 6];
        BOOL valid = p_IsValidLocaleName(loc);
        CALTYPE ct = (CALTYPE)((b & 1) ? CAL_SMONTHNAME1 + c % 12 : CAL_SDAYNAME1 + c % 7);
        int cap = (d & 1) ? 0 : 64;
        SetLastError(0);
        r = p_GetCalendarInfoEx(loc, CAL_GREGORIAN, NULL, ct | CAL_NOUSEROVERRIDE, cap ? out : NULL, cap, NULL);
        e = GetLastError();
        snprintf(v, vn, "valid:l%lu:%d|cal:t%lX,cap%d:%d:%lu:%08lX", H(a % 6), valid, H(ct), cap, r, H(r ? 0 : e),
                 H(r && cap ? wfnv(out) : 0));
    }
}

static void fuzz_k32_nls2(void)
{
    const uint64_t seed = 0x8005A1503CA1E001ULL;
    HMODULE k = GetModuleHandleW(L"kernel32.dll");
    LOAD(k, NormalizeString); LOAD(k, IsNormalizedString); LOAD(k, LCMapStringEx); LOAD(k, CompareStringEx);
    LOAD(k, GetLocaleInfoEx); LOAD(k, ResolveLocaleName); LOAD(k, IsValidLocaleName); LOAD(k, GetCalendarInfoEx);
    int ok = p_NormalizeString && p_IsNormalizedString && p_LCMapStringEx && p_CompareStringEx && p_GetLocaleInfoEx &&
             p_ResolveLocaleName && p_IsValidLocaleName && p_GetCalendarInfoEx;

    for (volatile int step = 0; step < 200; step++) {
        char k5[40], v[256];
        snprintf(k5, sizeof(k5), "fuzz.k32_nls2.%03d", step);
        step_seed(seed, step);
        uint32_t op = rng_u32(8), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536), d = rng_u32(65536);
        STEP_TRY
        if (!ok) { emit(k5, "noapi", "0", "-"); continue; }
        nls_step(op, a, b, c, d, v, sizeof(v));
        emit(k5, v, "0", "-");
        STEP_END(k5)
    }
}

int main(void)
{
    typedef HRESULT (WINAPI *PFN_WerSetFlags)(DWORD);
    PFN_WerSetFlags pWer = NULL;
    FARPROC fp = GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "WerSetFlags");
    setvbuf(stdout, NULL, _IONBF, 0); /* a crash must never lose buffered rows */
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
    memcpy(&pWer, &fp, sizeof(fp));
    if (pWer) pWer(0x20 /* WER_FAULT_REPORTING_NO_UI */);
#ifndef _MSC_VER
    g_main_tid = GetCurrentThreadId();
    AddVectoredExceptionHandler(1, step_veh);
#endif
    printf("# sweep80_oracle: 5 stateful WinTrust-ASN1-CertName/WtsApi-Shell-Assoc/WinMM-Joystick-MIDI-Mixer/"
           "Ole32-Marshal-ROT/Kernel32-Console-NLS-Locale fuzzers x 200 steps = 1000 transitions\n");
    fuzz_cert_name();
    fuzz_sh_assoc();
    fuzz_winmm_aux();
    fuzz_ole_rot();
    fuzz_k32_nls2();
    fflush(stdout);
    return 0;
}
