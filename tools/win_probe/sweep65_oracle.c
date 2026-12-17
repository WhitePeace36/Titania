/*
 * sweep65_oracle.c - Sweep Pack 65: SSPI/Schannel/HTTP-Loopback/XML/UXTheme/GDIPlus Fuzzer #31
 *
 * Five stateful domains (200 x 5 = 1,000 steps):
 *   1. fuzz.sspi_sec  (200 steps): secur32.dll (EnumerateSecurityPackagesW, QuerySecurityPackageInfoW,
 *                                  AcquireCredentialsHandleW NTLM/Schannel/invalid,
 *                                  QueryCredentialsAttributesW, FreeCredentialsHandle, NTLM loopback
 *                                  InitializeSecurityContextW <-> AcceptSecurityContext, invalid flags,
 *                                  QueryContextAttributesW, DeleteSecurityContext, GetUserNameExW)
 *   2. fuzz.http_loop (200 steps): winhttp.dll + wininet.dll against an in-process 127.0.0.1 raw
 *                                  Winsock HTTP/1.1 responder thread (200/302/404/chunked/Set-Cookie/
 *                                  Content-Length): WinHttp Open/Connect/OpenRequest/AddRequestHeaders/
 *                                  SendRequest/ReceiveResponse/QueryHeaders/ReadData, InternetOpenW,
 *                                  HttpOpenRequestW/HttpSendRequestW/HttpQueryInfoW, InternetCrackUrlW,
 *                                  InternetCreateUrlW, InternetCanonicalizeUrlW, Internet{Set,Get}CookieExW
 *   3. fuzz.xml_lite  (200 steps): xmllite.dll CreateXmlReader/CreateXmlWriter over CreateStreamOnHGlobal
 *                                  (stateful writer, write -> read round trips, valid/malformed samples)
 *                                  + msxml6.dll (msxml3 fallback) DOMDocument loadXML/selectNodes/
 *                                  selectSingleNode/get_xml/createElement/appendChild/setAttribute
 *   4. fuzz.ux_dwm    (200 steps): uxtheme.dll (IsThemeActive, IsAppThemed, Open/CloseThemeData,
 *                                  GetThemePartSize/Color/Metric/SysColor/SysSize) + dwmapi.dll
 *                                  (DwmIsCompositionEnabled, Dwm{Get,Set}WindowAttribute 0..39) on a
 *                                  hidden HWND
 *   5. fuzz.gdip_draw (200 steps): gdiplus.dll flat API on a 64x64 32bppARGB bitmap (brushes, pens,
 *                                  paths, matrices, world transforms, regions, LockBits pixel hashes)
 *
 * Static imports: ONLY kernel32.dll + CRT. Every step reseeds from (domain seed, step) and draws all of
 * its random inputs before any API call, so a result that differs from Windows changes domain state at
 * most, never the inputs of later steps. Domain state lives in statics (longjmp-safe). A missing DLL or
 * export logs "noapi" rows so the pack always emits exactly 1,000 rows. Only deterministic fields are
 * logged: status codes, GLE, invariants and content hashes (never pointers, PIDs, ports, user or host
 * names, token bytes that carry nonces, or timestamps).
 */

#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <ole2.h>
#include <wininet.h>
#include <math.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static uint64_t g_rng = 0x5357363553574545ULL;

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

static void emit_gle(const char *key, const char *val, DWORD gle)
{
    char e[16];
    snprintf(e, sizeof(e), "%lu", (unsigned long)gle);
    emit(key, val, e, "-");
}

static uint32_t fnv_acc(uint32_t h, const void *p, size_t n)
{
    const unsigned char *b = (const unsigned char *)p;
    for (size_t i = 0; i < n; i++) { h ^= b[i]; h *= 16777619u; }
    return h;
}

static uint32_t fnv(const void *p, size_t n) { return fnv_acc(2166136261u, p, n); }
static uint32_t wfnv(const WCHAR *s) { return s ? fnv(s, wcslen(s) * sizeof(WCHAR)) : 0; }

/* float * scale rounded to an integer; (double)f * 10^k is exact, so every compiler/FPU agrees. */
static long qd(float f, double scale)
{
    double d = (double)f * scale;
    if (d != d) return -999999L;
    if (d > 1e9) return 999999999L;
    if (d < -1e9) return -999999999L;
    return (long)floor(d + 0.5);
}

/* Per-step guard: an exception the API leaves unhandled becomes an "exc:<code>" row instead of ending
 * the pack. Only error-severity system codes are caught. MSVC (the Windows CI build) uses SEH; MinGW
 * uses a first-chance VEH + longjmp limited to the main thread (worker/server threads never jump). */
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

typedef struct { const void **vtbl; } COM_OBJ;
#define VCALL(o, idx, ty) ((ty)(((COM_OBJ *)(o))->vtbl[(idx)]))
typedef ULONG (STDMETHODCALLTYPE *PFN_Release)(void *);
static void com_rel(void *o) { if (o) VCALL(o, 2, PFN_Release)(o); }

/* Draws (n bytes) from a private LCG so payload bytes never consume g_rng after the API calls began. */
static void fill_bytes(BYTE *p, size_t n, uint32_t seed)
{
    uint32_t s = seed * 2654435761u + 12345u;
    for (size_t i = 0; i < n; i++) { s = s * 1103515245u + 12345u; p[i] = (BYTE)(s >> 16); }
}

/* OLE helpers shared by the XML domain. */
static HRESULT (WINAPI *p_CoInitializeEx)(void *, DWORD);
static void    (WINAPI *p_CoUninitialize)(void);
static HRESULT (WINAPI *p_CoCreateInstance)(const GUID *, void *, DWORD, const GUID *, void **);
static HRESULT (WINAPI *p_CreateStreamOnHGlobal)(HGLOBAL, BOOL, void **);
static BSTR    (WINAPI *p_SysAllocString)(const WCHAR *);
static void    (WINAPI *p_SysFreeString)(BSTR);
static UINT    (WINAPI *p_SysStringLen)(BSTR);

static void load_ole(void)
{
    HMODULE o = LoadLibraryA("ole32.dll");
    HMODULE a = LoadLibraryA("oleaut32.dll");
    LOAD(o, CoInitializeEx);
    LOAD(o, CoUninitialize);
    LOAD(o, CoCreateInstance);
    LOAD(o, CreateStreamOnHGlobal);
    LOAD(a, SysAllocString);
    LOAD(a, SysFreeString);
    LOAD(a, SysStringLen);
}

/* =========================================================================
 * DOMAIN 1: SSPI packages, credentials and NTLM loopback (secur32.dll) (200 steps)
 * ========================================================================= */
typedef struct { ULONG_PTR lo, hi; } SW_SECH;
typedef struct { ULONG cb, type; void *pv; } SW_SECBUF;
typedef struct { ULONG ver, n; SW_SECBUF *b; } SW_SECDESC;
typedef struct { ULONG caps; USHORT ver, rpcid; ULONG maxtok; WCHAR *name, *comment; } SW_PKGINFO;
typedef struct {
    DWORD ver, ncreds; void *creds, *root; DWORD nmap; void *map; DWORD nalg; void *algs;
    DWORD protos, minbits, maxbits, life, flags, fmt;
} SW_SCHCRED;

static LONG (WINAPI *p_EnumerateSecurityPackagesW)(ULONG *, SW_PKGINFO **);
static LONG (WINAPI *p_QuerySecurityPackageInfoW)(const WCHAR *, SW_PKGINFO **);
static LONG (WINAPI *p_FreeContextBuffer)(void *);
static LONG (WINAPI *p_AcquireCredentialsHandleW)(WCHAR *, const WCHAR *, ULONG, void *, void *, void *, void *,
                                                  SW_SECH *, LARGE_INTEGER *);
static LONG (WINAPI *p_FreeCredentialsHandle)(SW_SECH *);
static LONG (WINAPI *p_QueryCredentialsAttributesW)(SW_SECH *, ULONG, void *);
static LONG (WINAPI *p_InitializeSecurityContextW)(SW_SECH *, SW_SECH *, const WCHAR *, ULONG, ULONG, ULONG,
                                                   SW_SECDESC *, ULONG, SW_SECH *, SW_SECDESC *, ULONG *,
                                                   LARGE_INTEGER *);
static LONG (WINAPI *p_AcceptSecurityContext)(SW_SECH *, SW_SECH *, SW_SECDESC *, ULONG, ULONG, SW_SECH *,
                                              SW_SECDESC *, ULONG *, LARGE_INTEGER *);
static LONG (WINAPI *p_DeleteSecurityContext)(SW_SECH *);
static LONG (WINAPI *p_QueryContextAttributesW)(SW_SECH *, ULONG, void *);
static BOOLEAN (WINAPI *p_GetUserNameExW)(int, WCHAR *, ULONG *);

#define SW_CONTINUE   ((LONG)0x00090312)
#define SW_ISC_REQ    (0x4u | 0x8u | 0x10u | 0x800u | 0x10000u)  /* replay|sequence|confidentiality|connection|integrity */
#define SW_ASC_REQ    (0x4u | 0x8u | 0x10u | 0x800u | 0x20000u)
#define SW_UNISP      L"Microsoft Unified Security Protocol Provider"

static struct {
    SW_SECH cred[3];
    int have[3];
    SW_SECH cctx, sctx;
    int hc, hs, stage;
    BYTE tok[12288], in[12288], scratch[12288]; /* scratch: misuse legs never clobber the live token */
    ULONG toklen;
} S1;

static void sspi_drop_ctx(void)
{
    if (S1.hc) p_DeleteSecurityContext(&S1.cctx);
    if (S1.hs) p_DeleteSecurityContext(&S1.sctx);
    memset(&S1.cctx, 0, sizeof(S1.cctx));
    memset(&S1.sctx, 0, sizeof(S1.sctx));
    S1.hc = S1.hs = 0;
    S1.stage = 0;
}

static LONG sspi_acquire(uint32_t v, SW_SECH *h)
{
    LARGE_INTEGER ts;
    SW_SCHCRED sc;
    memset(&sc, 0, sizeof(sc));
    sc.ver = 4;                 /* SCHANNEL_CRED_VERSION */
    sc.flags = 0x10 | 0x8;      /* SCH_CRED_NO_DEFAULT_CREDS | SCH_CRED_MANUAL_CRED_VALIDATION */
    switch (v) {
    case 0: return p_AcquireCredentialsHandleW(NULL, L"NTLM", 2, NULL, NULL, NULL, NULL, h, &ts);
    case 1: return p_AcquireCredentialsHandleW(NULL, L"NTLM", 1, NULL, NULL, NULL, NULL, h, &ts);
    case 2: return p_AcquireCredentialsHandleW(NULL, SW_UNISP, 2, NULL, &sc, NULL, NULL, h, &ts);
    case 3: return p_AcquireCredentialsHandleW(NULL, L"NoSuchSecPackage", 2, NULL, NULL, NULL, NULL, h, &ts);
    case 4: return p_AcquireCredentialsHandleW(NULL, L"NTLM", 0, NULL, NULL, NULL, NULL, h, &ts);
    default: sc.ver = 99; return p_AcquireCredentialsHandleW(NULL, SW_UNISP, 2, NULL, &sc, NULL, NULL, h, &ts);
    }
}

static int ntlm_type(const BYTE *t, ULONG n)
{
    return (n >= 12 && !memcmp(t, "NTLMSSP", 8)) ? t[8] : -1;
}

/* One leg of the NTLM loopback handshake; tokens carry nonces/host names, so only the status,
 * message type and attribute flags are logged. */
static void sspi_advance(uint32_t fl, char *v, size_t vn)
{
    static const ULONG kIsc[4] = { SW_ISC_REQ, 0, 0x10000u, 0x10u };
    static const ULONG kAsc[4] = { SW_ASC_REQ, 0, 0x20000u, 0x10u };
    SW_SECBUF ob = { sizeof(S1.tok), 2, S1.tok }, ib = { S1.toklen, 2, S1.in };
    SW_SECDESC od = { 0, 1, &ob }, id = { 0, 1, &ib };
    ULONG attr = 0;
    LARGE_INTEGER ts;
    LONG st;
    int stage = S1.stage;
    if (S1.toklen > sizeof(S1.in)) S1.toklen = 0;
    memcpy(S1.in, S1.tok, S1.toklen);
    ib.cb = S1.toklen;
    if (stage == 0 || stage >= 4) {
        sspi_drop_ctx();
        stage = 0;
        st = p_InitializeSecurityContextW(&S1.cred[0], NULL, L"sw65", kIsc[fl], 0, 0x10, NULL, 0, &S1.cctx, &od, &attr, &ts);
        if (st == 0 || st == SW_CONTINUE) S1.hc = 1;
    } else if (stage == 1) {
        st = p_AcceptSecurityContext(&S1.cred[1], NULL, &id, kAsc[fl], 0x10, &S1.sctx, &od, &attr, &ts);
        if (st == 0 || st == SW_CONTINUE) S1.hs = 1;
    } else if (stage == 2) {
        st = p_InitializeSecurityContextW(&S1.cred[0], &S1.cctx, L"sw65", kIsc[fl], 0, 0x10, &id, 0, &S1.cctx, &od, &attr, &ts);
    } else {
        st = p_AcceptSecurityContext(&S1.cred[1], &S1.sctx, &id, kAsc[fl], 0x10, &S1.sctx, &od, &attr, &ts);
    }
    int ok = (st == 0 || st == SW_CONTINUE);
    S1.toklen = ok ? ob.cb : 0;
    snprintf(v, vn, "adv:%d:%u:%08lX:t%d:%lX", stage, fl, (unsigned long)st,
             ok ? ntlm_type(S1.tok, ob.cb) : -1, ok ? (unsigned long)attr : 0ul);
    if (ok) S1.stage = stage + 1;
    else sspi_drop_ctx();
}

static int pkg_bit(const WCHAR *n)
{
    static const WCHAR *const kN[5] = { L"NTLM", L"Negotiate", L"Kerberos", L"Schannel", SW_UNISP };
    for (int i = 0; i < 5; i++) if (n && !_wcsicmp(n, kN[i])) return 1 << i;
    return 0;
}

static void fuzz_sspi_sec(void)
{
    const uint64_t seed = 0x535350495F534543ULL;
    HMODULE m = LoadLibraryA("secur32.dll");
    LOAD(m, EnumerateSecurityPackagesW);
    LOAD(m, QuerySecurityPackageInfoW);
    LOAD(m, FreeContextBuffer);
    LOAD(m, AcquireCredentialsHandleW);
    LOAD(m, FreeCredentialsHandle);
    LOAD(m, QueryCredentialsAttributesW);
    LOAD(m, InitializeSecurityContextW);
    LOAD(m, AcceptSecurityContext);
    LOAD(m, DeleteSecurityContext);
    LOAD(m, QueryContextAttributesW);
    LOAD(m, GetUserNameExW);
    int ok = p_EnumerateSecurityPackagesW && p_QuerySecurityPackageInfoW && p_FreeContextBuffer &&
             p_AcquireCredentialsHandleW && p_FreeCredentialsHandle && p_QueryCredentialsAttributesW &&
             p_InitializeSecurityContextW && p_AcceptSecurityContext && p_DeleteSecurityContext &&
             p_QueryContextAttributesW && p_GetUserNameExW;
    memset(&S1, 0, sizeof(S1));
    /* Start with NTLM out/in + Schannel out credentials so the loopback legs run from step 0. */
    for (uint32_t i = 0; ok && i < 3; i++) {
        S1.have[i] = sspi_acquire(i, &S1.cred[i]) == 0;
        if (!S1.have[i]) memset(&S1.cred[i], 0, sizeof(S1.cred[i]));
    }

    for (int step = 0; step < 200; step++) {
        char k[40], v[200];
        snprintf(k, sizeof(k), "fuzz.sspi_sec.%03d", step);
        step_seed(seed, step);
        uint32_t op = rng_u32(13), a = rng_u32(65536), b = rng_u32(65536);
        STEP_TRY
        if (!ok) { emit(k, "noapi", "0", "-"); continue; }

        if (op == 0) {
            ULONG n = 0;
            SW_PKGINFO *pi = NULL;
            LONG st = p_EnumerateSecurityPackagesW(&n, &pi);
            int bits = 0;
            for (ULONG i = 0; st == 0 && pi && i < n; i++) bits |= pkg_bit(pi[i].name);
            if (pi) p_FreeContextBuffer(pi);
            snprintf(v, sizeof(v), "enum:%08lX:%d:%X", (unsigned long)st, n > 0, bits);
            emit(k, v, "0", "-");
        } else if (op == 1) {
            static const WCHAR *const kP[6] = { L"NTLM", L"Negotiate", L"Schannel", L"Kerberos", L"ntlm", L"BogusPkg" };
            uint32_t i = a % 6;
            SW_PKGINFO *pi = NULL;
            LONG st = p_QuerySecurityPackageInfoW(kP[i], &pi);
            if (st == 0 && pi)
                snprintf(v, sizeof(v), "qpkg:%u:0:%lX:%u:%u:%lu:%08X", i, (unsigned long)pi->caps, pi->ver, pi->rpcid,
                         (unsigned long)pi->maxtok, (unsigned)wfnv(pi->name));
            else
                snprintf(v, sizeof(v), "qpkg:%u:%08lX", i, (unsigned long)st);
            if (pi) p_FreeContextBuffer(pi);
            emit(k, v, "0", "-");
        } else if (op == 2) {
            static const uint32_t kVar[8] = { 0, 1, 2, 0, 1, 3, 4, 5 };
            uint32_t var = kVar[a % 8];
            SW_SECH h = { 0, 0 };
            LONG st = sspi_acquire(var, &h);
            if (var < 3) {
                if (S1.have[var]) p_FreeCredentialsHandle(&S1.cred[var]);
                S1.cred[var] = st == 0 ? h : (SW_SECH){ 0, 0 };
                S1.have[var] = st == 0;
            } else if (st == 0) {
                p_FreeCredentialsHandle(&h);
            }
            snprintf(v, sizeof(v), "ach:%u:%08lX", var, (unsigned long)st);
            emit(k, v, "0", "-");
        } else if (op == 3) {
            static const ULONG kAttr[5] = { 1, 86, 87, 88, 0x7777 };
            uint32_t slot = a % 3, ai = b % 5;
            union { WCHAR *name; struct { DWORD c; void *p; } algs; DWORD d[4]; } buf;
            memset(&buf, 0, sizeof(buf));
            LONG st = p_QueryCredentialsAttributesW(&S1.cred[slot], kAttr[ai], &buf);
            if (st == 0 && kAttr[ai] == 1 && buf.name) p_FreeContextBuffer(buf.name);
            if (st == 0 && kAttr[ai] == 86 && buf.algs.p) p_FreeContextBuffer(buf.algs.p);
            snprintf(v, sizeof(v), "qcred:%u:%d:%lu:%08lX", slot, S1.have[slot], (unsigned long)kAttr[ai], (unsigned long)st);
            emit(k, v, "0", "-");
        } else if (op == 4) {
            uint32_t slot = a % 3;
            LONG st = p_FreeCredentialsHandle(&S1.cred[slot]);
            int had = S1.have[slot];
            memset(&S1.cred[slot], 0, sizeof(S1.cred[slot]));
            S1.have[slot] = 0;
            /* Mostly re-acquire right away so later handshake legs keep running; sometimes stay freed. */
            LONG st2 = 1;
            if (b % 4) {
                st2 = sspi_acquire(slot, &S1.cred[slot]);
                S1.have[slot] = st2 == 0;
                if (st2) memset(&S1.cred[slot], 0, sizeof(S1.cred[slot]));
            }
            snprintf(v, sizeof(v), "fcred:%u:%d:%08lX:%08lX", slot, had, (unsigned long)st, (unsigned long)st2);
            emit(k, v, "0", "-");
        } else if (op == 5 || op == 6) {
            sspi_advance(a % 4, v, sizeof(v));
            emit(k, v, "0", "-");
        } else if (op == 7) {
            uint32_t which = a % 3;
            SW_SECH bogus = { 0, 0 };
            SW_SECH *h = which == 0 ? &S1.cctx : which == 1 ? &S1.sctx : &bogus;
            int had = which == 0 ? S1.hc : which == 1 ? S1.hs : 0;
            LONG st = p_DeleteSecurityContext(h);
            memset(h, 0, sizeof(*h));
            if (which == 0) S1.hc = 0;
            if (which == 1) S1.hs = 0;
            if (which < 2) S1.stage = 0;
            snprintf(v, sizeof(v), "dctx:%u:%d:%08lX", which, had, (unsigned long)st);
            emit(k, v, "0", "-");
        } else if (op == 8) {
            uint32_t which = a % 2;
            ULONG sz[4] = { 0, 0, 0, 0 };
            LONG st = p_QueryContextAttributesW(which ? &S1.sctx : &S1.cctx, 0 /* SECPKG_ATTR_SIZES */, sz);
            if (st == 0)
                snprintf(v, sizeof(v), "qctx:%u:%d:0:%lu:%lu:%lu:%lu", which, S1.stage, (unsigned long)sz[0],
                         (unsigned long)sz[1], (unsigned long)sz[2], (unsigned long)sz[3]);
            else
                snprintf(v, sizeof(v), "qctx:%u:%d:%08lX", which, S1.stage, (unsigned long)st);
            emit(k, v, "0", "-");
        } else if (op == 9) {
            /* Misuse: all request bits except ALLOCATE_MEMORY, no output desc, tiny output, NULL target. */
            uint32_t var = a % 4;
            BYTE out[16];
            SW_SECBUF ob = { var == 2 ? 4u : (ULONG)sizeof(S1.scratch), 2, var == 2 ? (void *)out : (void *)S1.scratch };
            SW_SECDESC od = { 0, 1, &ob };
            SW_SECH ctx = { 0, 0 };
            ULONG attr = 0;
            LARGE_INTEGER ts;
            ULONG req = var == 0 ? (0xFFFFFFFFu & ~0x100u) : SW_ISC_REQ;
            LONG st = p_InitializeSecurityContextW(&S1.cred[0], NULL, var == 3 ? NULL : L"sw65", req, 0, 0x10, NULL, 0,
                                                   &ctx, var == 1 ? NULL : &od, &attr, &ts);
            if (st == 0 || st == SW_CONTINUE) p_DeleteSecurityContext(&ctx);
            snprintf(v, sizeof(v), "iscbad:%u:%d:%08lX", var, S1.have[0], (unsigned long)st);
            emit(k, v, "0", "-");
        } else if (op == 10) {
            uint32_t var = a % 3;
            BYTE junk[48];
            fill_bytes(junk, sizeof(junk), b);
            if (var == 1) { memcpy(junk, "NTLMSSP", 8); junk[8] = 3; junk[9] = junk[10] = junk[11] = 0; }
            SW_SECBUF ib = { var == 2 ? 0u : (ULONG)sizeof(junk), 2, junk };
            SW_SECBUF ob = { sizeof(S1.scratch), 2, S1.scratch };
            SW_SECDESC id = { 0, 1, &ib }, od = { 0, 1, &ob };
            SW_SECH ctx = { 0, 0 };
            ULONG attr = 0;
            LARGE_INTEGER ts;
            LONG st = p_AcceptSecurityContext(&S1.cred[1], NULL, &id, SW_ASC_REQ, 0x10, &ctx, &od, &attr, &ts);
            if (st == 0 || st == SW_CONTINUE) p_DeleteSecurityContext(&ctx);
            snprintf(v, sizeof(v), "ascbad:%u:%d:%08lX", var, S1.have[1], (unsigned long)st);
            emit(k, v, "0", "-");
        } else if (op == 11) {
            BYTE out[16384];
            SW_SECBUF ob = { sizeof(out), 2, out };
            SW_SECDESC od = { 0, 1, &ob };
            SW_SECH ctx = { 0, 0 };
            ULONG attr = 0;
            LARGE_INTEGER ts;
            /* replay|sequence|confidentiality|stream|manual-cred-validation */
            ULONG req = 0x4u | 0x8u | 0x10u | 0x8000u | 0x00080000u;
            LONG st = p_InitializeSecurityContextW(&S1.cred[2], NULL, (a & 1) ? L"sw65.test" : NULL, req, 0, 0, NULL, 0,
                                                   &ctx, &od, &attr, &ts);
            int okc = (st == 0 || st == SW_CONTINUE);
            /* ClientHello bytes are random: only the record type and major version are stable. */
            int b0 = okc && ob.cb >= 2 ? out[0] : -1, b1 = okc && ob.cb >= 2 ? out[1] : -1;
            if (okc) p_DeleteSecurityContext(&ctx);
            snprintf(v, sizeof(v), "schisc:%u:%d:%08lX:%d:%d", a & 1, S1.have[2], (unsigned long)st, b0, b1);
            emit(k, v, "0", "-");
        } else {
            static const int kFmt[6] = { 0, 1, 2, 6, 99, -1 };
            uint32_t fi = a % 6, mode = b % 3;
            WCHAR buf[256];
            ULONG len = mode == 0 ? 0 : mode == 1 ? 2 : 256;
            SetLastError(0);
            BOOLEAN r = p_GetUserNameExW(kFmt[fi], mode == 0 ? NULL : buf, &len);
            DWORD e = GetLastError();
            /* Names and their lengths are host data: log only success and whether a size came back. */
            snprintf(v, sizeof(v), "gune:%d:%u:%d:%d", kFmt[fi], mode, (int)(r != 0), len > 0);
            emit_gle(k, v, r ? 0 : e);
        }
        STEP_END(k)
    }
    if (ok) {
        sspi_drop_ctx();
        for (int i = 0; i < 3; i++) if (S1.have[i]) p_FreeCredentialsHandle(&S1.cred[i]);
    }
}

/* =========================================================================
 * DOMAIN 2: WinHTTP + WinINet against an in-process loopback responder (200 steps)
 * ========================================================================= */
typedef void *HINET;
static int     (WINAPI *p_WSAStartup)(WORD, WSADATA *);
static SOCKET  (WINAPI *p_socket)(int, int, int);
static int     (WINAPI *p_bind)(SOCKET, const struct sockaddr *, int);
static int     (WINAPI *p_listen)(SOCKET, int);
static SOCKET  (WINAPI *p_accept)(SOCKET, struct sockaddr *, int *);
static int     (WINAPI *p_recv)(SOCKET, char *, int, int);
static int     (WINAPI *p_send)(SOCKET, const char *, int, int);
static int     (WINAPI *p_closesocket)(SOCKET);
static int     (WINAPI *p_shutdown)(SOCKET, int);
static int     (WINAPI *p_getsockname)(SOCKET, struct sockaddr *, int *);
static int     (WINAPI *p_setsockopt)(SOCKET, int, int, const char *, int);

static HINET (WINAPI *p_WinHttpOpen)(const WCHAR *, DWORD, const WCHAR *, const WCHAR *, DWORD);
static HINET (WINAPI *p_WinHttpConnect)(HINET, const WCHAR *, WORD, DWORD);
static HINET (WINAPI *p_WinHttpOpenRequest)(HINET, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *,
                                            const WCHAR **, DWORD);
static BOOL  (WINAPI *p_WinHttpAddRequestHeaders)(HINET, const WCHAR *, DWORD, DWORD);
static BOOL  (WINAPI *p_WinHttpSendRequest)(HINET, const WCHAR *, DWORD, void *, DWORD, DWORD, DWORD_PTR);
static BOOL  (WINAPI *p_WinHttpReceiveResponse)(HINET, void *);
static BOOL  (WINAPI *p_WinHttpQueryHeaders)(HINET, DWORD, const WCHAR *, void *, DWORD *, DWORD *);
static BOOL  (WINAPI *p_WinHttpQueryDataAvailable)(HINET, DWORD *);
static BOOL  (WINAPI *p_WinHttpReadData)(HINET, void *, DWORD, DWORD *);
static BOOL  (WINAPI *p_WinHttpCloseHandle)(HINET);
static BOOL  (WINAPI *p_WinHttpSetTimeouts)(HINET, int, int, int, int);
static BOOL  (WINAPI *p_WinHttpSetOption)(HINET, DWORD, void *, DWORD);

static HINET (WINAPI *p_InternetOpenW)(const WCHAR *, DWORD, const WCHAR *, const WCHAR *, DWORD);
static HINET (WINAPI *p_InternetConnectW)(HINET, const WCHAR *, WORD, const WCHAR *, const WCHAR *, DWORD, DWORD, DWORD_PTR);
static HINET (WINAPI *p_HttpOpenRequestW)(HINET, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *,
                                          const WCHAR **, DWORD, DWORD_PTR);
static BOOL  (WINAPI *p_HttpSendRequestW)(HINET, const WCHAR *, DWORD, void *, DWORD);
static BOOL  (WINAPI *p_HttpQueryInfoW)(HINET, DWORD, void *, DWORD *, DWORD *);
static BOOL  (WINAPI *p_InternetReadFile)(HINET, void *, DWORD, DWORD *);
static BOOL  (WINAPI *p_InternetCloseHandle)(HINET);
static BOOL  (WINAPI *p_InternetSetOptionW)(HINET, DWORD, void *, DWORD);
static BOOL  (WINAPI *p_InternetCrackUrlW)(const WCHAR *, DWORD, DWORD, URL_COMPONENTSW *);
static BOOL  (WINAPI *p_InternetCreateUrlW)(URL_COMPONENTSW *, DWORD, WCHAR *, DWORD *);
static BOOL  (WINAPI *p_InternetCanonicalizeUrlW)(const WCHAR *, WCHAR *, DWORD *, DWORD);
static DWORD (WINAPI *p_InternetSetCookieExW)(const WCHAR *, const WCHAR *, const WCHAR *, DWORD, DWORD_PTR);
static BOOL  (WINAPI *p_InternetGetCookieExW)(const WCHAR *, const WCHAR *, WCHAR *, DWORD *, DWORD, void *);

static SOCKET g_lsock = INVALID_SOCKET;
static WORD g_port; /* never logged */

static const char kOkBody[] = "Hello from the Titania sweep65 loopback responder.\n";

static void srv_send(SOCKET c, const char *p, int n)
{
    while (n > 0) { int r = p_send(c, p, n, 0); if (r <= 0) return; p += r; n -= r; }
}

static void srv_reply(SOCKET c, char *req)
{
    char meth[8] = "", path[128] = "", hdr[512];
    static char big[5000];
    const char *body = "";
    int blen = 0, n;
    if (sscanf(req, "%7s %127s", meth, path) != 2) return;
    int head = !strcmp(meth, "HEAD");
    if (!strcmp(path, "/redir")) {
        n = snprintf(hdr, sizeof(hdr), "HTTP/1.1 302 Found\r\nLocation: /ok\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        srv_send(c, hdr, n);
        return;
    }
    if (!strcmp(path, "/chunk")) {
        n = snprintf(hdr, sizeof(hdr), "HTTP/1.1 200 OK\r\nContent-Type: application/x-sw65\r\nTransfer-Encoding: chunked\r\n"
                     "X-Sw: chunked\r\nConnection: close\r\n\r\n");
        srv_send(c, hdr, n);
        static const char kChunk[] = "5\r\nalpha\r\nA\r\n0123456789\r\n3\r\nxyz\r\n0\r\n\r\n";
        if (!head) srv_send(c, kChunk, (int)(sizeof(kChunk) - 1));
        return;
    }
    const char *status = "200 OK", *extra = "Content-Type: text/plain\r\nX-Sw: alpha\r\n";
    char echo[64] = "none";
    if (!strcmp(path, "/ok")) {
        body = kOkBody; blen = (int)strlen(kOkBody);
    } else if (!strcmp(path, "/cookie")) {
        extra = "Set-Cookie: swa=one; Path=/\r\nSet-Cookie: swb=two; Path=/\r\n";
        body = "ok"; blen = 2;
    } else if (!strcmp(path, "/echo")) {
        for (char *p = req; *p; p++) {
            if ((p == req || p[-1] == '\n') && !_strnicmp(p, "x-fuzz:", 7)) {
                p += 7;
                while (*p == ' ') p++;
                size_t i = 0;
                while (p[i] && p[i] != '\r' && p[i] != '\n' && i < sizeof(echo) - 1) { echo[i] = p[i]; i++; }
                echo[i] = 0;
                break;
            }
        }
        body = echo; blen = (int)strlen(echo);
    } else if (!strcmp(path, "/big")) {
        for (int i = 0; i < (int)sizeof(big); i++) big[i] = (char)((i * 7 + 3) & 0xFF);
        extra = "Content-Type: application/octet-stream\r\n";
        body = big; blen = (int)sizeof(big);
    } else {
        status = "404 Not Found"; extra = "Content-Type: text/plain\r\n";
        body = "missing\n"; blen = 8;
    }
    n = snprintf(hdr, sizeof(hdr), "HTTP/1.1 %s\r\n%sContent-Length: %d\r\nConnection: close\r\n\r\n", status, extra, blen);
    srv_send(c, hdr, n);
    if (!head) srv_send(c, body, blen);
}

static DWORD WINAPI srv_thread(void *arg)
{
    (void)arg;
    for (;;) {
        SOCKET c = p_accept(g_lsock, NULL, NULL);
        if (c == INVALID_SOCKET) break;
        DWORD to = 3000;
        p_setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, (const char *)&to, sizeof(to));
        char req[4096];
        int n = 0;
        while (n < (int)sizeof(req) - 1) {
            int r = p_recv(c, req + n, (int)sizeof(req) - 1 - n, 0);
            if (r <= 0) break;
            n += r;
            req[n] = 0;
            if (strstr(req, "\r\n\r\n")) break;
        }
        req[n] = 0;
        if (n > 0) srv_reply(c, req);
        p_shutdown(c, 1 /* SD_SEND */);
        p_closesocket(c);
    }
    return 0;
}

static HANDLE srv_start(void)
{
    HMODULE w = LoadLibraryA("ws2_32.dll");
    LOAD(w, WSAStartup); LOAD(w, socket); LOAD(w, bind); LOAD(w, listen); LOAD(w, accept); LOAD(w, recv);
    LOAD(w, send); LOAD(w, closesocket); LOAD(w, shutdown); LOAD(w, getsockname); LOAD(w, setsockopt);
    if (!p_WSAStartup || !p_socket || !p_bind || !p_listen || !p_accept || !p_recv || !p_send || !p_closesocket ||
        !p_shutdown || !p_getsockname || !p_setsockopt) return NULL;
    WSADATA wd;
    if (p_WSAStartup(MAKEWORD(2, 2), &wd)) return NULL;
    g_lsock = p_socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (g_lsock == INVALID_SOCKET) return NULL;
    struct sockaddr_in sa;
    int sl = sizeof(sa);
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    memcpy(&sa.sin_addr, "\x7f\x00\x00\x01", 4); /* 127.0.0.1; no ws2_32 import for htonl */
    sa.sin_port = 0;
    if (p_bind(g_lsock, (struct sockaddr *)&sa, sizeof(sa)) || p_listen(g_lsock, 8) ||
        p_getsockname(g_lsock, (struct sockaddr *)&sa, &sl)) {
        p_closesocket(g_lsock); g_lsock = INVALID_SOCKET; return NULL;
    }
    g_port = (WORD)(((const BYTE *)&sa.sin_port)[0] << 8 | ((const BYTE *)&sa.sin_port)[1]);
    return CreateThread(NULL, 0, srv_thread, NULL, 0, NULL);
}

static const WCHAR *const kPaths[7] = { L"/ok", L"/redir", L"/missing", L"/chunk", L"/cookie", L"/echo", L"/big" };
static const WCHAR *const kXHdr[4] = { NULL, L"X-Fuzz: alpha\r\n", L"X-Fuzz: Beta-2\r\n", L"X-Fuzz:    spaced \r\n" };

static struct {
    HINET hs, hc, hr, ih;
    int rstate;
    uint32_t rhash;
    DWORD rtotal;
} S2;

static void wh_close_req(void)
{
    if (S2.hr) p_WinHttpCloseHandle(S2.hr);
    S2.hr = NULL; S2.rstate = 0; S2.rhash = 2166136261u; S2.rtotal = 0;
}

static void wh_session(int full)
{
    wh_close_req();
    if (S2.hc) p_WinHttpCloseHandle(S2.hc);
    S2.hc = NULL;
    if (full) {
        if (S2.hs) p_WinHttpCloseHandle(S2.hs);
        S2.hs = p_WinHttpOpen(L"sw65/1.0", 1 /* NO_PROXY */, NULL, NULL, 0);
        if (S2.hs) p_WinHttpSetTimeouts(S2.hs, 3000, 3000, 3000, 3000);
    }
    if (S2.hs) S2.hc = p_WinHttpConnect(S2.hs, L"127.0.0.1", g_port, 0);
}

static void inet_session(void)
{
    if (S2.ih) p_InternetCloseHandle(S2.ih);
    S2.ih = p_InternetOpenW(L"sw65/1.0", INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, 0);
    DWORD ms = 3000;
    if (S2.ih) {
        p_InternetSetOptionW(S2.ih, INTERNET_OPTION_CONNECT_TIMEOUT, &ms, sizeof(ms));
        p_InternetSetOptionW(S2.ih, INTERNET_OPTION_SEND_TIMEOUT, &ms, sizeof(ms));
        p_InternetSetOptionW(S2.ih, INTERNET_OPTION_RECEIVE_TIMEOUT, &ms, sizeof(ms));
    }
}

/* WinHTTP header query: level/name pairs, buffer modes NULL / 4 bytes / 512 bytes. */
static void wh_query(HINET r, uint32_t qi, uint32_t mode, char *v, size_t vn)
{
    static const DWORD kLvl[8] = { 19 | 0x20000000u, 20, 5, 1, 65535, 43, 65535, 63 };
    static const WCHAR *const kName[8] = { NULL, NULL, NULL, NULL, L"X-Sw", NULL, L"X-Absent", NULL };
    BYTE buf[512];
    DWORD len = mode == 0 ? 0 : mode == 1 ? 4 : sizeof(buf);
    memset(buf, 0, sizeof(buf));
    SetLastError(0);
    BOOL r2 = p_WinHttpQueryHeaders(r, kLvl[qi], kName[qi], mode ? buf : NULL, &len, NULL);
    DWORD e = r2 ? 0 : GetLastError();
    uint32_t h = 0;
    if (r2) h = (qi == 0) ? (uint32_t)*(DWORD *)buf : fnv(buf, len < sizeof(buf) ? len : sizeof(buf));
    snprintf(v, vn, "q:%u:%u:%d:%lu:%lu:%08X", qi, mode, (int)r2, (unsigned long)e, (unsigned long)len, (unsigned)h);
}

static void wh_roundtrip(uint32_t pi, uint32_t head, uint32_t hi, uint32_t noredir, char *v, size_t vn, DWORD *gle)
{
    HINET r = p_WinHttpOpenRequest(S2.hc, head ? L"HEAD" : L"GET", kPaths[pi], NULL, NULL, NULL, 0x100 /* REFRESH */);
    if (!r) { *gle = GetLastError(); snprintf(v, vn, "rt:%u:%u:open0", pi, head); return; }
    if (noredir) { DWORD f = 2; p_WinHttpSetOption(r, 63, &f, sizeof(f)); }
    BOOL s = p_WinHttpSendRequest(r, kXHdr[hi], kXHdr[hi] ? (DWORD)-1L : 0, NULL, 0, 0, 0);
    BOOL rr = s ? p_WinHttpReceiveResponse(r, NULL) : FALSE;
    *gle = rr ? 0 : GetLastError();
    DWORD st = 0, sl = sizeof(st), clen = 0;
    WCHAR xs[64];
    DWORD xl = sizeof(xs);
    uint32_t h = 2166136261u;
    int xsok = 0;
    if (rr) {
        p_WinHttpQueryHeaders(r, 19 | 0x20000000u, NULL, &st, &sl, NULL);
        memset(xs, 0, sizeof(xs));
        xsok = p_WinHttpQueryHeaders(r, 65535, L"X-Sw", xs, &xl, NULL);
        BYTE buf[2048];
        DWORD got = 0;
        while (clen < 65536 && p_WinHttpReadData(r, buf, sizeof(buf), &got) && got) { h = fnv_acc(h, buf, got); clen += got; }
    }
    snprintf(v, vn, "rt:%u:%u:%u:%u:%d:%d:%lu:%08X:%lu:%08X", pi, head, hi, noredir, (int)s, (int)rr, (unsigned long)st,
             xsok ? (unsigned)wfnv(xs) : 0u, (unsigned long)clen, (unsigned)h);
    p_WinHttpCloseHandle(r);
}

static void inet_roundtrip(uint32_t pi, uint32_t hi, uint32_t fl, char *v, size_t vn, DWORD *gle)
{
    static const DWORD kFl[4] = { 0, INTERNET_FLAG_NO_AUTO_REDIRECT, INTERNET_FLAG_NO_COOKIES,
                                  INTERNET_FLAG_NO_AUTO_REDIRECT | INTERNET_FLAG_NO_COOKIES };
    HINET c = p_InternetConnectW(S2.ih, L"127.0.0.1", g_port, NULL, NULL, INTERNET_SERVICE_HTTP, 0, 0);
    if (!c) { *gle = GetLastError(); snprintf(v, vn, "irt:%u:conn0", pi); return; }
    HINET r = p_HttpOpenRequestW(c, L"GET", kPaths[pi], NULL, NULL, NULL,
                                 INTERNET_FLAG_RELOAD | INTERNET_FLAG_NO_CACHE_WRITE | INTERNET_FLAG_PRAGMA_NOCACHE | kFl[fl], 0);
    BOOL s = r ? p_HttpSendRequestW(r, kXHdr[hi], kXHdr[hi] ? (DWORD)-1L : 0, NULL, 0) : FALSE;
    *gle = s ? 0 : GetLastError();
    DWORD st = 0, sl = sizeof(st), clen = 0;
    WCHAR xs[64] = L"X-Sw";
    DWORD xl = sizeof(xs);
    uint32_t h = 2166136261u;
    int xsok = 0;
    if (s) {
        p_HttpQueryInfoW(r, HTTP_QUERY_STATUS_CODE | HTTP_QUERY_FLAG_NUMBER, &st, &sl, NULL);
        xsok = p_HttpQueryInfoW(r, HTTP_QUERY_CUSTOM, xs, &xl, NULL);
        BYTE buf[2048];
        DWORD got = 0;
        while (clen < 65536 && p_InternetReadFile(r, buf, sizeof(buf), &got) && got) { h = fnv_acc(h, buf, got); clen += got; }
    }
    snprintf(v, vn, "irt:%u:%u:%u:%d:%d:%lu:%08X:%lu:%08X", pi, hi, fl, r != NULL, (int)s, (unsigned long)st,
             xsok ? (unsigned)wfnv(xs) : 0u, (unsigned long)clen, (unsigned)h);
    if (r) p_InternetCloseHandle(r);
    p_InternetCloseHandle(c);
}

static void inet_crack(uint32_t ui, uint32_t fi, uint32_t mode, char *v, size_t vn, DWORD *gle)
{
    static const WCHAR *const kU[8] = {
        L"http://user:pw@host.example:8080/path/to/file.html?q=1&r=2#frag", L"https://www.example.test/",
        L"ftp://ftp.example.test/pub/file.txt", L"http://host.example/a%20b/c d?x=y z", L"file:///C:/Windows/win.ini",
        L"not a url", L"http://[::1]:81/v6", L"" };
    static const DWORD kF[3] = { 0, ICU_DECODE, ICU_ESCAPE };
    WCHAR sch[32], host[64], user[32], pw[32], path[128], extra[64];
    URL_COMPONENTSW uc;
    memset(&uc, 0, sizeof(uc));
    uc.dwStructSize = mode == 3 ? 0 : sizeof(uc);
    if (mode == 1) {
        uc.dwSchemeLength = uc.dwHostNameLength = uc.dwUserNameLength = uc.dwPasswordLength = 1;
        uc.dwUrlPathLength = uc.dwExtraInfoLength = 1;
    } else {
        memset(sch, 0, sizeof(sch)); memset(host, 0, sizeof(host)); memset(user, 0, sizeof(user));
        memset(pw, 0, sizeof(pw)); memset(path, 0, sizeof(path)); memset(extra, 0, sizeof(extra));
        uc.lpszScheme = sch; uc.dwSchemeLength = 32;
        uc.lpszHostName = host; uc.dwHostNameLength = mode == 2 ? 4 : 64;
        uc.lpszUserName = user; uc.dwUserNameLength = 32;
        uc.lpszPassword = pw; uc.dwPasswordLength = 32;
        uc.lpszUrlPath = path; uc.dwUrlPathLength = 128;
        uc.lpszExtraInfo = extra; uc.dwExtraInfoLength = 64;
    }
    BOOL r = p_InternetCrackUrlW(kU[ui], 0, kF[fi], &uc);
    *gle = r ? 0 : GetLastError();
    uint32_t h = 0;
    if (r && mode == 1) {
        /* Pointer mode: components point into the input string; log offsets, never addresses. */
        const WCHAR *ps[6] = { uc.lpszScheme, uc.lpszHostName, uc.lpszUserName, uc.lpszPassword, uc.lpszUrlPath, uc.lpszExtraInfo };
        long off[6];
        for (int i = 0; i < 6; i++) off[i] = ps[i] ? (long)(ps[i] - kU[ui]) : -1;
        h = fnv(off, sizeof(off));
    } else if (r) {
        h = wfnv(sch) ^ (wfnv(host) * 3u) ^ (wfnv(user) * 5u) ^ (wfnv(pw) * 7u) ^ (wfnv(path) * 11u) ^ (wfnv(extra) * 13u);
    }
    snprintf(v, vn, "crack:%u:%u:%u:%d:%d:%u:%lu:%lu:%lu:%lu:%08X", ui, fi, mode, (int)r, (int)uc.nScheme, uc.nPort,
             (unsigned long)uc.dwHostNameLength, (unsigned long)uc.dwUrlPathLength, (unsigned long)uc.dwExtraInfoLength,
             (unsigned long)uc.dwUserNameLength, (unsigned)h);
}

static void inet_create(uint32_t a, uint32_t b, char *v, size_t vn, DWORD *gle)
{
    static const WCHAR *const kSch[3] = { L"http", L"https", L"ftp" };
    static const INTERNET_SCHEME kNs[3] = { INTERNET_SCHEME_HTTP, INTERNET_SCHEME_HTTPS, INTERNET_SCHEME_FTP };
    static const WCHAR *const kHost[2] = { L"host.example", L"a b.test" };
    static const WORD kPort[3] = { 0, 80, 8443 };
    static const WCHAR *const kPath[4] = { L"/x/y", L"rel", L"/sp ace", NULL };
    static const WCHAR *const kExtra[3] = { NULL, L"?a=1", L"#f" };
    uint32_t si = a % 3, hi = (a / 3) % 2, poi = (a / 6) % 3, pa = (a / 18) % 4, ei = (a / 72) % 3, ui = (a / 216) % 2;
    uint32_t fl = b % 2, mode = (b / 2) % 2;
    URL_COMPONENTSW uc;
    memset(&uc, 0, sizeof(uc));
    uc.dwStructSize = sizeof(uc);
    uc.lpszScheme = (WCHAR *)kSch[si]; uc.nScheme = kNs[si];
    uc.lpszHostName = (WCHAR *)kHost[hi]; uc.nPort = kPort[poi];
    uc.lpszUrlPath = (WCHAR *)kPath[pa]; uc.lpszExtraInfo = (WCHAR *)kExtra[ei];
    uc.lpszUserName = ui ? (WCHAR *)L"u" : NULL;
    WCHAR out[512];
    DWORD len = mode ? 512 : 0;
    memset(out, 0, sizeof(out));
    BOOL r = p_InternetCreateUrlW(&uc, fl ? ICU_ESCAPE : 0, mode ? out : NULL, &len);
    *gle = r ? 0 : GetLastError();
    snprintf(v, vn, "mkurl:%u:%u:%u:%u:%u:%u:%u:%u:%d:%lu:%08X", si, hi, poi, pa, ei, ui, fl, mode, (int)r,
             (unsigned long)len, r ? (unsigned)wfnv(out) : 0u);
}

static void inet_canon(uint32_t ui, uint32_t fi, uint32_t sm, char *v, size_t vn, DWORD *gle)
{
    static const WCHAR *const kU[7] = {
        L"http://host.test/a/./b/../c d?e f#g h", L"http://host.test/%41%42%2f", L"HTTP://HOST.TEST:80/",
        L"http://host.test/a/b/../../../x", L"file://C:\\dir\\f.txt", L"http://host.test/\x00fc", L"javascript:alert(1)" };
    static const DWORD kF[7] = { 0, ICU_NO_ENCODE, ICU_DECODE, ICU_NO_META, ICU_ENCODE_SPACES_ONLY, ICU_BROWSER_MODE,
                                 ICU_ENCODE_PERCENT };
    WCHAR out[512];
    DWORD len = sm ? 8 : 512;
    memset(out, 0, sizeof(out));
    BOOL r = p_InternetCanonicalizeUrlW(kU[ui], out, &len, kF[fi]);
    *gle = r ? 0 : GetLastError();
    snprintf(v, vn, "canon:%u:%u:%u:%d:%lu:%08X", ui, fi, sm, (int)r, (unsigned long)len, r ? (unsigned)wfnv(out) : 0u);
}

static void inet_cookie(uint32_t a, uint32_t b, char *v, size_t vn, DWORD *gle)
{
    static const WCHAR *const kUrl[4] = { L"http://sw65.test/", L"http://sw65.test/sub/page", L"http://127.0.0.1/",
                                          L"https://other.sw65.test/" };
    static const WCHAR *const kName[3] = { L"k1", L"k2", NULL };
    static const WCHAR *const kData[4] = { L"v1", L"v2; path=/sub", L"k3=v3", L"" };
    uint32_t var = a % 4, ui = (a / 4) % 4, ni = (a / 16) % 3, di = b % 4;
    WCHAR out[512];
    memset(out, 0, sizeof(out));
    if (var == 0) {
        SetLastError(0);
        DWORD r = p_InternetSetCookieExW(kUrl[ui], kName[ni], kData[di], 0, 0);
        *gle = r ? 0 : GetLastError();
        snprintf(v, vn, "setck:%u:%u:%u:%lu", ui, ni, di, (unsigned long)r);
    } else if (var == 3) {
        SetLastError(0);
        DWORD len = 256;
        BOOL r = p_InternetGetCookieExW(NULL, NULL, out, &len, 0, NULL);
        *gle = r ? 0 : GetLastError();
        snprintf(v, vn, "getck_null:%d", (int)r);
    } else {
        DWORD len = var == 2 ? 2 : 256;
        BOOL r = p_InternetGetCookieExW(kUrl[ui], NULL, out, &len, 0, NULL);
        *gle = r ? 0 : GetLastError();
        snprintf(v, vn, "getck:%u:%u:%d:%lu:%08X", ui, var, (int)r, (unsigned long)len, r ? (unsigned)wfnv(out) : 0u);
    }
}

static void fuzz_http_loop(void)
{
    const uint64_t seed = 0x485454505F4C4F4FULL;
    HMODULE wh = LoadLibraryA("winhttp.dll");
    HMODULE wi = LoadLibraryA("wininet.dll");
    LOAD(wh, WinHttpOpen); LOAD(wh, WinHttpConnect); LOAD(wh, WinHttpOpenRequest); LOAD(wh, WinHttpAddRequestHeaders);
    LOAD(wh, WinHttpSendRequest); LOAD(wh, WinHttpReceiveResponse); LOAD(wh, WinHttpQueryHeaders);
    LOAD(wh, WinHttpQueryDataAvailable); LOAD(wh, WinHttpReadData); LOAD(wh, WinHttpCloseHandle);
    LOAD(wh, WinHttpSetTimeouts); LOAD(wh, WinHttpSetOption);
    LOAD(wi, InternetOpenW); LOAD(wi, InternetConnectW); LOAD(wi, HttpOpenRequestW); LOAD(wi, HttpSendRequestW);
    LOAD(wi, HttpQueryInfoW); LOAD(wi, InternetReadFile); LOAD(wi, InternetCloseHandle); LOAD(wi, InternetSetOptionW);
    LOAD(wi, InternetCrackUrlW); LOAD(wi, InternetCreateUrlW); LOAD(wi, InternetCanonicalizeUrlW);
    LOAD(wi, InternetSetCookieExW); LOAD(wi, InternetGetCookieExW);
    int okh = p_WinHttpOpen && p_WinHttpConnect && p_WinHttpOpenRequest && p_WinHttpAddRequestHeaders &&
              p_WinHttpSendRequest && p_WinHttpReceiveResponse && p_WinHttpQueryHeaders && p_WinHttpQueryDataAvailable &&
              p_WinHttpReadData && p_WinHttpCloseHandle && p_WinHttpSetTimeouts && p_WinHttpSetOption;
    int oki = p_InternetOpenW && p_InternetConnectW && p_HttpOpenRequestW && p_HttpSendRequestW && p_HttpQueryInfoW &&
              p_InternetReadFile && p_InternetCloseHandle && p_InternetSetOptionW && p_InternetCrackUrlW &&
              p_InternetCreateUrlW && p_InternetCanonicalizeUrlW && p_InternetSetCookieExW && p_InternetGetCookieExW;
    HANDLE srv = (okh || oki) ? srv_start() : NULL;
    memset(&S2, 0, sizeof(S2));
    S2.rhash = 2166136261u;
    if (okh) wh_session(1);
    if (oki) inet_session();

    for (int step = 0; step < 200; step++) {
        char k[40], v[256];
        DWORD gle = 0;
        snprintf(k, sizeof(k), "fuzz.http_loop.%03d", step);
        step_seed(seed, step);
        uint32_t op = rng_u32(16), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536);
        STEP_TRY
        int need_h = op < 9;
        if ((need_h && !okh) || (!need_h && !oki) || !srv) { emit(k, "noapi", "0", "-"); continue; }

        if (op == 0 || op == 1) {
            wh_roundtrip(a % 7, (b % 5) == 0, c % 4, (c / 4) % 2, v, sizeof(v), &gle);
        } else if (op == 2) {
            /* Stateful request: replaces any request in flight. */
            uint32_t pi = a % 7;
            wh_close_req();
            S2.hr = p_WinHttpOpenRequest(S2.hc, (b % 4) == 0 ? L"HEAD" : L"GET", kPaths[pi], NULL, NULL, NULL, 0x100);
            gle = S2.hr ? 0 : GetLastError();
            S2.rstate = S2.hr ? 1 : 0;
            snprintf(v, sizeof(v), "open:%u:%d", pi, S2.hr != NULL);
        } else if (op == 3) {
            static const WCHAR *const kH[5] = { L"X-Fuzz: alpha\r\n", L"X-Fuzz: gamma", L"NoColonHere", L"", L"X-A: 1\r\nX-B: 2\r\n" };
            static const DWORD kMod[3] = { 0x20000000u /* ADD */, 0x80000000u /* REPLACE */, 0x10000000u /* ADD_IF_NEW */ };
            uint32_t hi = a % 5, mi = b % 3, lm = c % 2;
            BOOL r = p_WinHttpAddRequestHeaders(S2.hr, kH[hi], lm ? (DWORD)-1L : (DWORD)wcslen(kH[hi]), kMod[mi]);
            gle = r ? 0 : GetLastError();
            snprintf(v, sizeof(v), "addh:%d:%u:%u:%u:%d", S2.rstate, hi, mi, lm, (int)r);
        } else if (op == 4) {
            if (S2.rstate > 1) { snprintf(v, sizeof(v), "send:%d:skip", S2.rstate); }
            else {
                BOOL r = p_WinHttpSendRequest(S2.hr, NULL, 0, NULL, 0, 0, 0);
                gle = r ? 0 : GetLastError();
                if (r) S2.rstate = 2;
                snprintf(v, sizeof(v), "send:%d", (int)r);
            }
        } else if (op == 5) {
            if (S2.rstate > 2) { snprintf(v, sizeof(v), "recv:%d:skip", S2.rstate); }
            else {
                int was = S2.rstate;
                BOOL r = p_WinHttpReceiveResponse(S2.hr, NULL);
                gle = r ? 0 : GetLastError();
                if (r) S2.rstate = 3;
                snprintf(v, sizeof(v), "recv:%d:%d", was, (int)r);
            }
        } else if (op == 6) {
            char q[96];
            wh_query(S2.hr, a % 8, b % 3, q, sizeof(q));
            snprintf(v, sizeof(v), "%d:%s", S2.rstate, q);
        } else if (op == 7) {
            static const DWORD kN[4] = { 1, 7, 64, 4096 };
            uint32_t ni = a % 4;
            BYTE buf[4096];
            DWORD got = 0, avail = 0;
            BOOL r;
            if (b % 3 == 0) {
                r = p_WinHttpQueryDataAvailable(S2.hr, &avail);
                gle = r ? 0 : GetLastError();
                snprintf(v, sizeof(v), "avail:%d:%d:%d", S2.rstate, (int)r, avail > 0);
            } else {
                /* Sync reads may return short counts as TCP segments arrive: fill to the request size or EOF. */
                r = TRUE;
                while (got < kN[ni]) {
                    DWORD g = 0;
                    r = p_WinHttpReadData(S2.hr, buf + got, kN[ni] - got, &g);
                    if (!r || !g) break;
                    got += g;
                }
                gle = r ? 0 : GetLastError();
                if (r) { S2.rhash = fnv_acc(S2.rhash, buf, got); S2.rtotal += got; }
                snprintf(v, sizeof(v), "read:%d:%lu:%d:%lu:%lu:%08X", S2.rstate, (unsigned long)kN[ni], (int)r,
                         (unsigned long)got, (unsigned long)S2.rtotal, (unsigned)S2.rhash);
            }
        } else if (op == 8) {
            uint32_t var = a % 5;
            if (var == 0 || var == 1) {
                wh_session(var);
                snprintf(v, sizeof(v), "sess:%u:%d:%d", var, S2.hs != NULL, S2.hc != NULL);
            } else if (var == 2) {
                int had = S2.hr != NULL;
                SetLastError(0);
                BOOL r = had ? p_WinHttpCloseHandle(S2.hr) : p_WinHttpCloseHandle(NULL);
                gle = r ? 0 : GetLastError();
                S2.hr = NULL; S2.rstate = 0; S2.rhash = 2166136261u; S2.rtotal = 0;
                snprintf(v, sizeof(v), "close:%d:%d", had, (int)r);
            } else if (var == 3) {
                /* A session handle where a connect handle belongs: wrong handle type. */
                HINET r = p_WinHttpOpenRequest(S2.hs, L"GET", L"/ok", NULL, NULL, NULL, 0);
                gle = r ? 0 : GetLastError();
                if (r) p_WinHttpCloseHandle(r);
                snprintf(v, sizeof(v), "badtype:%d", r != NULL);
            } else {
                HINET r = (b & 1) ? p_WinHttpConnect(NULL, L"127.0.0.1", 80, 0) : p_WinHttpConnect(S2.hs, NULL, 80, 0);
                gle = r ? 0 : GetLastError();
                if (r) p_WinHttpCloseHandle(r);
                snprintf(v, sizeof(v), "badconn:%u:%d", b & 1, r != NULL);
            }
        } else if (op == 9 || op == 10) {
            inet_roundtrip(a % 7, b % 4, c % 4, v, sizeof(v), &gle);
        } else if (op == 11) {
            inet_crack(a % 8, b % 3, c % 4, v, sizeof(v), &gle);
        } else if (op == 12) {
            inet_create(a, b, v, sizeof(v), &gle);
        } else if (op == 13) {
            inet_canon(a % 7, b % 7, c % 4 == 0, v, sizeof(v), &gle);
        } else if (op == 14) {
            inet_cookie(a, b, v, sizeof(v), &gle);
        } else {
            uint32_t var = a % 3;
            if (var == 0) {
                inet_session();
                snprintf(v, sizeof(v), "iopen:%d", S2.ih != NULL);
            } else if (var == 1) {
                HINET r = p_InternetConnectW(NULL, L"127.0.0.1", 80, NULL, NULL, INTERNET_SERVICE_HTTP, 0, 0);
                gle = r ? 0 : GetLastError();
                if (r) p_InternetCloseHandle(r);
                snprintf(v, sizeof(v), "iconn_null:%d", r != NULL);
            } else {
                HINET r = p_InternetOpenW(L"sw65/1.0", 77, NULL, NULL, 0);
                gle = r ? 0 : GetLastError();
                if (r) p_InternetCloseHandle(r);
                snprintf(v, sizeof(v), "iopen_bad:%d", r != NULL);
            }
        }
        emit_gle(k, v, gle);
        STEP_END(k)
    }
    if (okh) {
        wh_close_req();
        if (S2.hc) p_WinHttpCloseHandle(S2.hc);
        if (S2.hs) p_WinHttpCloseHandle(S2.hs);
    }
    if (oki && S2.ih) p_InternetCloseHandle(S2.ih);
    if (g_lsock != INVALID_SOCKET) { p_closesocket(g_lsock); g_lsock = INVALID_SOCKET; }
    if (srv) { WaitForSingleObject(srv, 5000); CloseHandle(srv); }
}

/* =========================================================================
 * DOMAIN 3: xmllite reader/writer + MSXML DOM (200 steps)
 * ========================================================================= */
static const GUID SW_IID_IXmlReader = { 0x7279fc81, 0x709d, 0x4095, { 0xb6,0x3d,0x69,0xfe,0x4b,0x0d,0x90,0x30 } };
static const GUID SW_IID_IXmlWriter = { 0x7279fc88, 0x709d, 0x4095, { 0xb6,0x3d,0x69,0xfe,0x4b,0x0d,0x90,0x30 } };
static const GUID SW_CLSID_DOM60 = { 0x88d96a05, 0xf192, 0x11d4, { 0xa6,0x5f,0x00,0x40,0x96,0x32,0x51,0xe5 } };
static const GUID SW_CLSID_DOM30 = { 0xf5078f32, 0xc551, 0x11d3, { 0x89,0xb9,0x00,0x00,0xf8,0x1f,0xe2,0x21 } };
static const GUID SW_IID_DOMDoc  = { 0x2933bf81, 0x7b36, 0x11d2, { 0xb2,0x0e,0x00,0xc0,0x4f,0x98,0x3e,0x60 } };

static HRESULT (WINAPI *p_CreateXmlReader)(const GUID *, void **, void *);
static HRESULT (WINAPI *p_CreateXmlWriter)(const GUID *, void **, void *);

typedef HRESULT (STDMETHODCALLTYPE *PFN_U)(void *, void *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_SetProp)(void *, UINT, LONG_PTR);
typedef HRESULT (STDMETHODCALLTYPE *PFN_Read)(void *, int *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_V)(void *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_Str)(void *, const WCHAR **, UINT *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_Uint)(void *, UINT *);
typedef BOOL    (STDMETHODCALLTYPE *PFN_Bool)(void *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_W1)(void *, const WCHAR *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_W2)(void *, const WCHAR *, const WCHAR *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_W3)(void *, const WCHAR *, const WCHAR *, const WCHAR *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_W4)(void *, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_WInt)(void *, int);
typedef HRESULT (STDMETHODCALLTYPE *PFN_WCh)(void *, WCHAR);
typedef HRESULT (STDMETHODCALLTYPE *PFN_Seek)(void *, LARGE_INTEGER, DWORD, ULARGE_INTEGER *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_SRead)(void *, void *, ULONG, ULONG *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_SWrite)(void *, const void *, ULONG, ULONG *);

/* VARIANT overlay: vt + 3 reserved WORDs + payload (16 bytes x86, 24 bytes x64). */
typedef struct { USHORT vt, r1, r2, r3; union { BSTR bstr; LONGLONG ll; void *p[2]; } u; } SW_VARIANT;
typedef HRESULT (STDMETHODCALLTYPE *PFN_LoadXML)(void *, BSTR, VARIANT_BOOL *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_GetBstr)(void *, BSTR *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_BstrOut)(void *, BSTR, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_Out)(void *, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_InOut)(void *, void *, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_SetAttr)(void *, BSTR, SW_VARIANT);
typedef HRESULT (STDMETHODCALLTYPE *PFN_Long)(void *, LONG *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_Item)(void *, LONG, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_PutBool)(void *, VARIANT_BOOL);

static const char *const kXml[12] = {
    "<?xml version=\"1.0\"?><root a=\"1\" b='two'><child>text</child><child>more</child><empty/></root>",
    "<a><b><c><d x=\"1\"><e>deep</e></d></c></b></a>",
    "<r><![CDATA[<raw> & stuff]]><!-- note --><?pi data?></r>",
    "<r>&lt;&gt;&amp;&quot;&apos;&#65;&#x42;</r>",
    "<n:root xmlns:n=\"urn:sw65\" xmlns=\"urn:default\"><n:item n:attr=\"v\"/><plain/></n:root>",
    "<a><b></a>",
    "<a x=1/>",
    "<!DOCTYPE r [<!ENTITY e \"ent\">]><r>&e;</r>",
    "",
    "<r>\xc3\xa9\xe4\xb8\xad</r>",
    "<p:a/>",
    "<a x=\"1\" x=\"2\"/>",
};

static struct {
    void *w, *ws;          /* xmllite writer + its output stream */
    UINT props;
    void *doc;             /* MSXML DOMDocument */
    int ver;               /* 6, 3 or 0 */
} S3;

static void *stream_from(const void *p, ULONG n)
{
    void *s = NULL;
    if (FAILED(p_CreateStreamOnHGlobal(NULL, TRUE, &s)) || !s) return NULL;
    ULONG wr = 0;
    LARGE_INTEGER z;
    z.QuadPart = 0;
    if (n) VCALL(s, 4, PFN_SWrite)(s, p, n, &wr);
    VCALL(s, 5, PFN_Seek)(s, z, STREAM_SEEK_SET, NULL);
    return s;
}

static uint32_t hash_wstr(uint32_t h, const WCHAR *s, UINT n) { return s ? fnv_acc(h, s, n * sizeof(WCHAR)) : fnv_acc(h, "-", 1); }

/* Streams one document through IXmlReader and summarises its tokens. */
static void xml_parse(void *stm, UINT dtd, char *out, size_t on)
{
    void *r = NULL;
    HRESULT hr = p_CreateXmlReader(&SW_IID_IXmlReader, &r, NULL);
    if (FAILED(hr) || !r) { snprintf(out, on, "cr%08lX", (unsigned long)hr); return; }
    HRESULT hp = VCALL(r, 5, PFN_SetProp)(r, 4 /* DtdProcessing */, (LONG_PTR)dtd);
    hr = VCALL(r, 3, PFN_U)(r, stm);
    uint32_t h = 2166136261u;
    UINT n = 0, line = 0, pos = 0;
    int type = 0;
    while (SUCCEEDED(hr) && n < 256 && (hr = VCALL(r, 6, PFN_Read)(r, &type)) == S_OK) {
        const WCHAR *s = NULL;
        UINT len = 0, depth = 0;
        n++;
        h = fnv_acc(h, &type, sizeof(type));
        VCALL(r, 24, PFN_Uint)(r, &depth);
        h = fnv_acc(h, &depth, sizeof(depth));
        if (VCALL(r, 12, PFN_Str)(r, &s, &len) == S_OK) h = hash_wstr(h, s, len);
        if (VCALL(r, 13, PFN_Str)(r, &s, &len) == S_OK) h = hash_wstr(h, s, len);
        if (VCALL(r, 16, PFN_Str)(r, &s, &len) == S_OK) h = hash_wstr(h, s, len);
        if (type == 1) {
            BOOL e = VCALL(r, 20, PFN_Bool)(r);
            h = fnv_acc(h, &e, sizeof(e));
            for (HRESULT ha = VCALL(r, 8, PFN_V)(r); ha == S_OK; ha = VCALL(r, 9, PFN_V)(r)) {
                if (VCALL(r, 12, PFN_Str)(r, &s, &len) == S_OK) h = hash_wstr(h, s, len);
                if (VCALL(r, 16, PFN_Str)(r, &s, &len) == S_OK) h = hash_wstr(h, s, len);
            }
            VCALL(r, 11, PFN_V)(r);
        }
    }
    if (FAILED(hr)) { VCALL(r, 21, PFN_Uint)(r, &line); VCALL(r, 22, PFN_Uint)(r, &pos); }
    snprintf(out, on, "%08lX:%u:%08X:%08lX:%u:%u", (unsigned long)hp, n, (unsigned)h, (unsigned long)hr, line, pos);
    com_rel(r);
}

static HRESULT xw_new(UINT props)
{
    com_rel(S3.w); com_rel(S3.ws);
    S3.w = S3.ws = NULL;
    S3.props = props;
    HRESULT hr = p_CreateXmlWriter(&SW_IID_IXmlWriter, &S3.w, NULL);
    if (FAILED(hr) || !S3.w) { S3.w = NULL; return hr; }
    S3.ws = stream_from(NULL, 0);
    VCALL(S3.w, 5, PFN_SetProp)(S3.w, 2 /* ByteOrderMark */, FALSE);
    VCALL(S3.w, 5, PFN_SetProp)(S3.w, 1 /* Indent */, (LONG_PTR)(props & 1));
    VCALL(S3.w, 5, PFN_SetProp)(S3.w, 3 /* OmitXmlDeclaration */, (LONG_PTR)((props >> 1) & 1));
    return VCALL(S3.w, 3, PFN_U)(S3.w, S3.ws);
}

/* Finishes the current writer document, hashes its bytes and parses them back. */
static void xw_finish(UINT dtd, char *v, size_t vn)
{
    HRESULT h1 = VCALL(S3.w, 14, PFN_V)(S3.w);
    HRESULT h2 = VCALL(S3.w, 31, PFN_V)(S3.w);
    LARGE_INTEGER z;
    ULARGE_INTEGER end;
    BYTE buf[4096];
    ULONG got = 0;
    z.QuadPart = 0;
    end.QuadPart = 0;
    VCALL(S3.ws, 5, PFN_Seek)(S3.ws, z, STREAM_SEEK_END, &end);
    VCALL(S3.ws, 5, PFN_Seek)(S3.ws, z, STREAM_SEEK_SET, NULL);
    VCALL(S3.ws, 3, PFN_SRead)(S3.ws, buf, sizeof(buf), &got);
    VCALL(S3.ws, 5, PFN_Seek)(S3.ws, z, STREAM_SEEK_SET, NULL);
    char p[96];
    xml_parse(S3.ws, dtd, p, sizeof(p));
    snprintf(v, vn, "fin:%08lX:%08lX:%lu:%08X:%s", (unsigned long)h1, (unsigned long)h2, (unsigned long)end.QuadPart,
             (unsigned)fnv(buf, got), p);
}

static void xw_op(uint32_t op, uint32_t a, uint32_t b, char *v, size_t vn)
{
    static const WCHAR *const kEl[5] = { L"root", L"item", L"x", L"bad name", L"" };
    static const WCHAR *const kAt[3] = { L"id", L"k", L"1bad" };
    static const WCHAR *const kVal[3] = { L"1", L"a&b<c\"", L"" };
    static const WCHAR *const kTxt[4] = { L"hello", L"a<b&c>", L"]]>", L"\x00e9" };
    static const WCHAR kCh[3] = { 0x41, 0xE9, 0xFFFF };
    void *w = S3.w;
    HRESULT hr;
    switch (op) {
    case 0: hr = VCALL(w, 26, PFN_WInt)(w, (int)(a % 3)); break;
    case 1: hr = VCALL(w, 27, PFN_W3)(w, (b & 1) ? L"p" : NULL, kEl[a % 5], (b & 2) ? L"urn:sw65" : NULL); break;
    case 2: hr = VCALL(w, 7, PFN_W4)(w, NULL, kAt[a % 3], NULL, kVal[b % 3]); break;
    case 3: hr = VCALL(w, 28, PFN_W1)(w, kTxt[a % 4]); break;
    case 4: hr = VCALL(w, 8, PFN_W1)(w, (a & 1) ? L"x]]>y" : L"raw<data>"); break;
    case 5: hr = VCALL(w, 11, PFN_W1)(w, (a & 1) ? L"bad--comment" : L" c "); break;
    case 6: hr = VCALL(w, 22, PFN_W2)(w, (a & 1) ? L"xml" : L"pi", L"d"); break;
    case 7: hr = VCALL(w, 9, PFN_WCh)(w, kCh[a % 3]); break;
    case 8: hr = VCALL(w, 13, PFN_W4)(w, NULL, kEl[a % 5], NULL, kTxt[b % 4]); break;
    default: hr = (a & 1) ? VCALL(w, 17, PFN_V)(w) : VCALL(w, 15, PFN_V)(w); break;
    }
    snprintf(v, vn, "xw:%u:%u:%u:%08lX", op, a % 6, b % 4, (unsigned long)hr);
}

static BSTR bstr_utf8(const char *s)
{
    WCHAR w[512];
    int n = MultiByteToWideChar(CP_UTF8, 0, s, -1, w, 512);
    if (n <= 0) w[0] = 0;
    return p_SysAllocString(w);
}

static HRESULT dom_new(void)
{
    com_rel(S3.doc);
    S3.doc = NULL;
    S3.ver = 0;
    HRESULT hr = p_CoCreateInstance(&SW_CLSID_DOM60, NULL, CLSCTX_INPROC_SERVER, &SW_IID_DOMDoc, &S3.doc);
    if (SUCCEEDED(hr) && S3.doc) S3.ver = 6;
    else {
        S3.doc = NULL;
        hr = p_CoCreateInstance(&SW_CLSID_DOM30, NULL, CLSCTX_INPROC_SERVER, &SW_IID_DOMDoc, &S3.doc);
        if (SUCCEEDED(hr) && S3.doc) S3.ver = 3; else S3.doc = NULL;
    }
    if (S3.doc) VCALL(S3.doc, 63, PFN_PutBool)(S3.doc, VARIANT_FALSE);
    return hr;
}

static uint32_t node_xml_hash(void *node, UINT *len)
{
    BSTR x = NULL;
    *len = 0;
    if (!node || FAILED(VCALL(node, 34, PFN_GetBstr)(node, &x)) || !x) return 0;
    *len = p_SysStringLen(x);
    uint32_t h = fnv(x, *len * sizeof(WCHAR));
    p_SysFreeString(x);
    return h;
}

static void dom_op(uint32_t op, uint32_t a, uint32_t b, char *v, size_t vn)
{
    static const WCHAR *const kXp[9] = { L"/root/child", L"//*", L"//@*", L"/r/text()", L"//n:item", L"count(//*)",
                                         L"//[", L"/a/b/c/d/e", L"//child[2]" };
    static const WCHAR *const kEl[4] = { L"item", L"x-y", L"1bad", L"" };
    static const WCHAR *const kAn[3] = { L"id", L"n:a", L"1x" };
    void *d = S3.doc;
    if (op == 0) {
        uint32_t si = a % 12;
        BSTR s = bstr_utf8(kXml[si]);
        VARIANT_BOOL okb = VARIANT_FALSE;
        HRESULT hr = VCALL(d, 65, PFN_LoadXML)(d, s, &okb);
        p_SysFreeString(s);
        LONG code = 0, line = 0, pos = 0;
        void *pe = NULL;
        if (okb != VARIANT_TRUE && SUCCEEDED(VCALL(d, 60, PFN_Out)(d, &pe)) && pe) {
            VCALL(pe, 7, PFN_Long)(pe, &code);
            VCALL(pe, 11, PFN_Long)(pe, &line);
            VCALL(pe, 12, PFN_Long)(pe, &pos);
            com_rel(pe);
        }
        snprintf(v, vn, "load:%u:%08lX:%d:%08lX:%ld:%ld", si, (unsigned long)hr, okb == VARIANT_TRUE,
                 (unsigned long)code, (long)line, (long)pos);
    } else if (op == 1) {
        UINT len = 0;
        uint32_t h = node_xml_hash(d, &len);
        snprintf(v, vn, "getxml:%u:%08X", len, (unsigned)h);
    } else if (op == 2) {
        uint32_t xi = a % 9;
        BSTR q = p_SysAllocString(kXp[xi]);
        void *list = NULL;
        HRESULT hr = VCALL(d, 36, PFN_BstrOut)(d, q, &list);
        p_SysFreeString(q);
        LONG n = -1;
        uint32_t h = 2166136261u;
        if (SUCCEEDED(hr) && list) {
            VCALL(list, 8, PFN_Long)(list, &n);
            for (LONG i = 0; i < n && i < 64; i++) {
                void *it = NULL;
                UINT len = 0;
                if (SUCCEEDED(VCALL(list, 7, PFN_Item)(list, i, &it)) && it) {
                    uint32_t hh = node_xml_hash(it, &len);
                    h = fnv_acc(h, &hh, sizeof(hh));
                    com_rel(it);
                }
            }
            com_rel(list);
        }
        snprintf(v, vn, "sel:%u:%08lX:%ld:%08X", xi, (unsigned long)hr, (long)n, (unsigned)h);
    } else if (op == 3) {
        uint32_t xi = a % 9;
        BSTR q = p_SysAllocString(kXp[xi]);
        void *node = NULL;
        HRESULT hr = VCALL(d, 37, PFN_BstrOut)(d, q, &node);
        p_SysFreeString(q);
        UINT len = 0;
        uint32_t h = node_xml_hash(node, &len);
        com_rel(node);
        snprintf(v, vn, "sel1:%u:%08lX:%u:%08X", xi, (unsigned long)hr, len, (unsigned)h);
    } else if (op == 4) {
        uint32_t ei = a % 4;
        BSTR n = p_SysAllocString(kEl[ei]);
        void *el = NULL, *root = NULL, *outn = NULL;
        HRESULT h1 = VCALL(d, 47, PFN_BstrOut)(d, n, &el);
        p_SysFreeString(n);
        HRESULT h2 = E_FAIL, h3 = VCALL(d, 45, PFN_Out)(d, &root);
        if (el) {
            void *parent = (b & 1) || !root ? d : root;
            h2 = VCALL(parent, 21, PFN_InOut)(parent, el, &outn);
        }
        com_rel(outn); com_rel(el); com_rel(root);
        snprintf(v, vn, "append:%u:%u:%08lX:%08lX:%08lX", ei, b & 1, (unsigned long)h1, (unsigned long)h3, (unsigned long)h2);
    } else if (op == 5) {
        uint32_t ai = a % 3;
        void *root = NULL;
        HRESULT h1 = VCALL(d, 45, PFN_Out)(d, &root), h2 = S_FALSE;
        if (root) {
            BSTR n = p_SysAllocString(kAn[ai]);
            SW_VARIANT var;
            memset(&var, 0, sizeof(var));
            var.vt = VT_BSTR;
            var.u.bstr = p_SysAllocString((b & 1) ? L"v&1" : L"x");
            h2 = VCALL(root, 45, PFN_SetAttr)(root, n, var);
            p_SysFreeString(var.u.bstr);
            p_SysFreeString(n);
            com_rel(root);
        }
        snprintf(v, vn, "setattr:%u:%08lX:%08lX", ai, (unsigned long)h1, (unsigned long)h2);
    } else if (op == 6) {
        uint32_t var = a % 3;
        HRESULT hr;
        if (var == 0) { VARIANT_BOOL okb = VARIANT_TRUE; hr = VCALL(d, 65, PFN_LoadXML)(d, NULL, &okb); }
        else if (var == 1) { BSTR q = p_SysAllocString(L"//*"); hr = VCALL(d, 36, PFN_BstrOut)(d, q, NULL); p_SysFreeString(q); }
        else { hr = VCALL(d, 47, PFN_BstrOut)(d, NULL, NULL); }
        snprintf(v, vn, "dombad:%u:%08lX", var, (unsigned long)hr);
    } else {
        HRESULT hr = dom_new();
        snprintf(v, vn, "domnew:%08lX:%d", (unsigned long)hr, S3.doc != NULL);
    }
}

static void fuzz_xml_lite(void)
{
    const uint64_t seed = 0x584D4C5F4C495445ULL;
    HMODULE x = LoadLibraryA("xmllite.dll");
    LOAD(x, CreateXmlReader);
    LOAD(x, CreateXmlWriter);
    int okx = p_CreateXmlReader && p_CreateXmlWriter && p_CreateStreamOnHGlobal;
    int okc = p_CoInitializeEx && p_CoUninitialize && p_CoCreateInstance && p_SysAllocString && p_SysFreeString && p_SysStringLen;
    HRESULT ci = okc ? p_CoInitializeEx(NULL, COINIT_APARTMENTTHREADED) : E_FAIL;
    memset(&S3, 0, sizeof(S3));
    if (okx) xw_new(0);
    if (okc) dom_new();

    for (int step = 0; step < 200; step++) {
        char k[40], v[200];
        snprintf(k, sizeof(k), "fuzz.xml_lite.%03d", step);
        step_seed(seed, step);
        uint32_t op = rng_u32(20), a = rng_u32(65536), b = rng_u32(65536);
        STEP_TRY
        if (op < 12 ? (!okx || !S3.w) : (!okc || !S3.doc)) {
            snprintf(v, sizeof(v), "noapi:%u", op < 12 ? 0u : (unsigned)S3.ver);
            emit(k, v, "0", "-");
            continue;
        }
        if (op < 10) {
            xw_op(op, a, b, v, sizeof(v));
        } else if (op == 10) {
            xw_finish(a % 2, v, sizeof(v));
            HRESULT hr = xw_new(b % 4);
            size_t l = strlen(v);
            snprintf(v + l, sizeof(v) - l, ":%08lX", (unsigned long)hr);
        } else if (op == 11) {
            uint32_t si = a % 12, dtd = b % 2;
            void *s = stream_from(kXml[si], (ULONG)strlen(kXml[si]));
            char p[96];
            if (s) xml_parse(s, dtd, p, sizeof(p)); else snprintf(p, sizeof(p), "nostream");
            com_rel(s);
            snprintf(v, sizeof(v), "parse:%u:%u:%s", si, dtd, p);
        } else {
            dom_op(op - 12, a, b, v, sizeof(v));
        }
        emit(k, v, "0", "-");
        STEP_END(k)
    }
    com_rel(S3.w); com_rel(S3.ws); com_rel(S3.doc);
    memset(&S3, 0, sizeof(S3));
    if (SUCCEEDED(ci)) p_CoUninitialize();
}

/* =========================================================================
 * DOMAIN 4: uxtheme + dwmapi on a hidden window (200 steps)
 * ========================================================================= */
typedef HANDLE HTHEME_SW;
static BOOL      (WINAPI *p_IsThemeActive)(void);
static BOOL      (WINAPI *p_IsAppThemed)(void);
static HTHEME_SW (WINAPI *p_OpenThemeData)(HWND, const WCHAR *);
static HRESULT   (WINAPI *p_CloseThemeData)(HTHEME_SW);
static HRESULT   (WINAPI *p_GetThemePartSize)(HTHEME_SW, HDC, int, int, const RECT *, int, SIZE *);
static HRESULT   (WINAPI *p_GetThemeColor)(HTHEME_SW, int, int, int, COLORREF *);
static HRESULT   (WINAPI *p_GetThemeMetric)(HTHEME_SW, HDC, int, int, int, int *);
static COLORREF  (WINAPI *p_GetThemeSysColor)(HTHEME_SW, int);
static int       (WINAPI *p_GetThemeSysSize)(HTHEME_SW, int);
static HRESULT   (WINAPI *p_DwmIsCompositionEnabled)(BOOL *);
static HRESULT   (WINAPI *p_DwmGetWindowAttribute)(HWND, DWORD, void *, DWORD);
static HRESULT   (WINAPI *p_DwmSetWindowAttribute)(HWND, DWORD, const void *, DWORD);
static LRESULT   (WINAPI *p_DefWindowProcW)(HWND, UINT, WPARAM, LPARAM);
static ATOM      (WINAPI *p_RegisterClassW)(const WNDCLASSW *);
static BOOL      (WINAPI *p_UnregisterClassW)(const WCHAR *, HINSTANCE);
static HWND      (WINAPI *p_CreateWindowExW)(DWORD, const WCHAR *, const WCHAR *, DWORD, int, int, int, int, HWND, HMENU,
                                             HINSTANCE, void *);
static BOOL      (WINAPI *p_DestroyWindow)(HWND);

static LRESULT CALLBACK sw_wndproc(HWND h, UINT m, WPARAM w, LPARAM l) { return p_DefWindowProcW(h, m, w, l); }

static struct { HTHEME_SW th[4]; HWND hwnd; } S4;

static HWND ux_hwnd(uint32_t i) { return i == 0 ? S4.hwnd : i == 1 ? NULL : (HWND)(ULONG_PTR)0xDEAD0u; }

static DWORD dwm_size(DWORD attr) { return (attr == 5 || attr == 9) ? (DWORD)sizeof(RECT) : 4u; }

static void fuzz_ux_dwm(void)
{
    const uint64_t seed = 0x55585F44574D5F31ULL;
    HMODULE ux = LoadLibraryA("uxtheme.dll");
    HMODULE dw = LoadLibraryA("dwmapi.dll");
    HMODULE us = LoadLibraryA("user32.dll");
    LOAD(ux, IsThemeActive); LOAD(ux, IsAppThemed); LOAD(ux, OpenThemeData); LOAD(ux, CloseThemeData);
    LOAD(ux, GetThemePartSize); LOAD(ux, GetThemeColor); LOAD(ux, GetThemeMetric); LOAD(ux, GetThemeSysColor);
    LOAD(ux, GetThemeSysSize);
    LOAD(dw, DwmIsCompositionEnabled); LOAD(dw, DwmGetWindowAttribute); LOAD(dw, DwmSetWindowAttribute);
    LOAD(us, DefWindowProcW); LOAD(us, RegisterClassW); LOAD(us, UnregisterClassW); LOAD(us, CreateWindowExW);
    LOAD(us, DestroyWindow);
    int oku = p_IsThemeActive && p_IsAppThemed && p_OpenThemeData && p_CloseThemeData && p_GetThemePartSize &&
              p_GetThemeColor && p_GetThemeMetric && p_GetThemeSysColor && p_GetThemeSysSize;
    int okd = p_DwmIsCompositionEnabled && p_DwmGetWindowAttribute && p_DwmSetWindowAttribute;
    int okw = p_DefWindowProcW && p_RegisterClassW && p_UnregisterClassW && p_CreateWindowExW && p_DestroyWindow;
    memset(&S4, 0, sizeof(S4));
    HINSTANCE hi = GetModuleHandleW(NULL);
    if (okw) {
        WNDCLASSW wc;
        memset(&wc, 0, sizeof(wc));
        wc.lpfnWndProc = sw_wndproc;
        wc.hInstance = hi;
        wc.lpszClassName = L"SW65UxDwm";
        p_RegisterClassW(&wc);
        S4.hwnd = p_CreateWindowExW(0, L"SW65UxDwm", L"sw65", WS_OVERLAPPEDWINDOW, 100, 100, 240, 160, NULL, NULL, hi, NULL);
    }

    for (int step = 0; step < 200; step++) {
        char k[40], v[200];
        DWORD gle = 0;
        snprintf(k, sizeof(k), "fuzz.ux_dwm.%03d", step);
        step_seed(seed, step);
        uint32_t op = rng_u32(12), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536);
        STEP_TRY
        if (op < 8 ? !oku : (!okd || !S4.hwnd)) { emit(k, "noapi", "0", "-"); continue; }
        uint32_t slot = a % 4;
        HTHEME_SW th = (b % 5 == 0) ? NULL : S4.th[slot];
        if (op == 0) {
            snprintf(v, sizeof(v), "active:%d:%d", (int)p_IsThemeActive(), (int)p_IsAppThemed());
        } else if (op == 1) {
            static const WCHAR *const kCls[6] = { L"BUTTON", L"EDIT", L"SCROLLBAR", L"TREEVIEW", L"NoSuchThemeClass", L"Bogus;Edit" };
            uint32_t ci = b % 6, wi = c % 2;
            if (S4.th[slot]) p_CloseThemeData(S4.th[slot]);
            SetLastError(0);
            S4.th[slot] = p_OpenThemeData(wi ? NULL : S4.hwnd, kCls[ci]);
            gle = S4.th[slot] ? 0 : GetLastError();
            snprintf(v, sizeof(v), "open:%u:%u:%u:%d", slot, ci, wi, S4.th[slot] != NULL);
        } else if (op == 2) {
            int had = S4.th[slot] != NULL;
            HRESULT hr = p_CloseThemeData(S4.th[slot]);
            S4.th[slot] = NULL;
            snprintf(v, sizeof(v), "close:%u:%d:%08lX", slot, had, (unsigned long)hr);
        } else if (op == 3) {
            int part = (int)(c % 6), state = (int)((c / 6) % 5), es = (int)((c / 30) % 3);
            SIZE sz = { -1, -1 };
            HRESULT hr = p_GetThemePartSize(th, NULL, part, state, NULL, es, &sz);
            snprintf(v, sizeof(v), "psize:%u:%d:%d:%d:%d:%08lX:%ld:%ld", slot, th != NULL, part, state, es, (unsigned long)hr,
                     SUCCEEDED(hr) ? (long)sz.cx : -1L, SUCCEEDED(hr) ? (long)sz.cy : -1L);
        } else if (op == 4) {
            static const int kProp[5] = { 3801, 3802, 3803, 3805, 9999 };
            int part = (int)(c % 6), state = (int)((c / 6) % 5), pi = (int)((c / 30) % 5);
            COLORREF col = 0xFFFFFFFFu;
            HRESULT hr = p_GetThemeColor(th, part, state, kProp[pi], &col);
            snprintf(v, sizeof(v), "color:%u:%d:%d:%d:%d:%08lX:%08lX", slot, th != NULL, part, state, kProp[pi],
                     (unsigned long)hr, SUCCEEDED(hr) ? (unsigned long)col : 0ul);
        } else if (op == 5) {
            static const int kProp[5] = { 2403, 2416, 2417, 2405, 9999 };
            int part = (int)(c % 6), state = (int)((c / 6) % 5), pi = (int)((c / 30) % 5), val = -77;
            HRESULT hr = p_GetThemeMetric(th, NULL, part, state, kProp[pi], &val);
            snprintf(v, sizeof(v), "metric:%u:%d:%d:%d:%d:%08lX:%d", slot, th != NULL, part, state, kProp[pi],
                     (unsigned long)hr, SUCCEEDED(hr) ? val : -1);
        } else if (op == 6) {
            int ci = (int)(c % 32);
            if (ci == 31) ci = 99;
            COLORREF col = p_GetThemeSysColor(th, ci);
            snprintf(v, sizeof(v), "syscolor:%d:%d:%08lX", th != NULL, ci, (unsigned long)col);
        } else if (op == 7) {
            static const int kSm[7] = { 2, 3, 30, 31, 52, 92, 0 };
            int si = kSm[c % 7];
            SetLastError(0);
            int r = p_GetThemeSysSize(th, si);
            gle = GetLastError();
            snprintf(v, sizeof(v), "syssize:%d:%d:%d", th != NULL, si, r);
        } else if (op == 8) {
            BOOL en = 7;
            HRESULT hr = p_DwmIsCompositionEnabled((a & 1) ? NULL : &en);
            snprintf(v, sizeof(v), "dwmcomp:%u:%08lX:%d", a & 1, (unsigned long)hr, (a & 1) ? -1 : (int)en);
        } else if (op == 9 || op == 10) {
            DWORD attr = c % 40;
            uint32_t sm = b % 4, hw = (a / 4) % 4 == 3 ? (a / 16) % 3 : 0;
            BYTE buf[32];
            DWORD sz = sm == 0 ? dwm_size(attr) : sm == 1 ? 1u : sm == 2 ? 0u : (DWORD)sizeof(buf);
            memset(buf, 0xCC, sizeof(buf));
            HRESULT hr = p_DwmGetWindowAttribute(ux_hwnd(hw), attr, sm == 2 ? NULL : buf, sz);
            int display_dep = (attr == 5 || attr == 9 || attr == 37);
            snprintf(v, sizeof(v), "dwmget:%u:%lu:%u:%08lX:%08X", hw, (unsigned long)attr, sm, (unsigned long)hr,
                     (SUCCEEDED(hr) && !display_dep) ? (unsigned)fnv(buf, sz) : 0u);
        } else {
            static const DWORD kVal[5] = { 0, 1, 2, 0x00FF8000u, 0xFFFFFFFEu };
            DWORD attr = c % 40;
            uint32_t sm = b % 3, vi = (b / 3) % 5, hw = (a / 4) % 4 == 3 ? (a / 16) % 3 : 0;
            DWORD val = kVal[vi], back = 0xCCCCCCCCu;
            HRESULT hr = p_DwmSetWindowAttribute(ux_hwnd(hw), attr, sm == 2 ? NULL : &val, sm == 0 ? 4u : sm == 1 ? 1u : 0u);
            HRESULT hg = p_DwmGetWindowAttribute(S4.hwnd, attr, &back, 4);
            snprintf(v, sizeof(v), "dwmset:%u:%lu:%u:%u:%08lX:%08lX:%08lX", hw, (unsigned long)attr, sm, vi, (unsigned long)hr,
                     (unsigned long)hg, SUCCEEDED(hg) ? (unsigned long)back : 0ul);
        }
        emit_gle(k, v, gle);
        STEP_END(k)
    }
    for (int i = 0; i < 4; i++) if (S4.th[i] && p_CloseThemeData) p_CloseThemeData(S4.th[i]);
    if (S4.hwnd) p_DestroyWindow(S4.hwnd);
    if (okw) p_UnregisterClassW(L"SW65UxDwm", hi);
}

/* =========================================================================
 * DOMAIN 5: GDI+ flat API drawing on a 64x64 32bppARGB bitmap (200 steps)
 * ========================================================================= */
typedef struct { UINT32 ver; void *dbg; BOOL nobg, nocodecs; } SW_GPIN;
typedef struct { float x, y; } SW_PTF;
typedef struct { float x, y, w, h; } SW_RECTF;
typedef struct { INT x, y, w, h; } SW_RECTI;
typedef struct { UINT w, h; INT stride; INT fmt; void *scan0; UINT_PTR res; } SW_BMPDATA;
#define SW_PF32ARGB 0x26200A

static int (WINAPI *p_GdiplusStartup)(ULONG_PTR *, const SW_GPIN *, void *);
static void (WINAPI *p_GdiplusShutdown)(ULONG_PTR);
static int (WINAPI *p_GdipCreateBitmapFromScan0)(INT, INT, INT, INT, BYTE *, void **);
static int (WINAPI *p_GdipGetImageGraphicsContext)(void *, void **);
static int (WINAPI *p_GdipDeleteGraphics)(void *);
static int (WINAPI *p_GdipDisposeImage)(void *);
static int (WINAPI *p_GdipGraphicsClear)(void *, DWORD);
static int (WINAPI *p_GdipFlush)(void *, int);
static int (WINAPI *p_GdipSetSmoothingMode)(void *, int);
static int (WINAPI *p_GdipCreateSolidFill)(DWORD, void **);
static int (WINAPI *p_GdipDeleteBrush)(void *);
static int (WINAPI *p_GdipCreatePen1)(DWORD, float, int, void **);
static int (WINAPI *p_GdipDeletePen)(void *);
static int (WINAPI *p_GdipCreatePath)(int, void **);
static int (WINAPI *p_GdipDeletePath)(void *);
static int (WINAPI *p_GdipAddPathRectangle)(void *, float, float, float, float);
static int (WINAPI *p_GdipAddPathEllipse)(void *, float, float, float, float);
static int (WINAPI *p_GdipFillPath)(void *, void *, void *);
static int (WINAPI *p_GdipDrawPath)(void *, void *, void *);
static int (WINAPI *p_GdipDrawRectangle)(void *, void *, float, float, float, float);
static int (WINAPI *p_GdipDrawLine)(void *, void *, float, float, float, float);
static int (WINAPI *p_GdipCreateMatrix)(void **);
static int (WINAPI *p_GdipDeleteMatrix)(void *);
static int (WINAPI *p_GdipTranslateMatrix)(void *, float, float, int);
static int (WINAPI *p_GdipScaleMatrix)(void *, float, float, int);
static int (WINAPI *p_GdipRotateMatrix)(void *, float, int);
static int (WINAPI *p_GdipGetMatrixElements)(void *, float *);
static int (WINAPI *p_GdipTransformMatrixPoints)(void *, SW_PTF *, INT);
static int (WINAPI *p_GdipSetWorldTransform)(void *, void *);
static int (WINAPI *p_GdipResetWorldTransform)(void *);
static int (WINAPI *p_GdipTransformPoints)(void *, int, int, SW_PTF *, INT);
static int (WINAPI *p_GdipBitmapLockBits)(void *, const SW_RECTI *, UINT, INT, SW_BMPDATA *);
static int (WINAPI *p_GdipBitmapUnlockBits)(void *, SW_BMPDATA *);
static int (WINAPI *p_GdipCreateRegionRect)(const SW_RECTF *, void **);
static int (WINAPI *p_GdipCombineRegionRect)(void *, const SW_RECTF *, int);
static int (WINAPI *p_GdipIsVisibleRegionPoint)(void *, float, float, void *, BOOL *);
static int (WINAPI *p_GdipIsEmptyRegion)(void *, void *, BOOL *);
static int (WINAPI *p_GdipDeleteRegion)(void *);

static struct { ULONG_PTR tok; void *bmp, *g, *br[2], *pen, *path, *mx, *rgn; } S5;
static int g_gp_setup; /* file scope: live across the step setjmp */

static const DWORD kArgb[6] = { 0xFF000000u, 0xFFFFFFFFu, 0xFFFF0000u, 0x8000FF00u, 0xFF0000FFu, 0x40FFFF00u };

/* Coordinates on a 0.5 grid in [-8, 72): exact in float, so every implementation sees identical input. */
static float gcoord(uint32_t r) { return (float)((int)(r % 160) - 16) * 0.5f; }

static void gp_rect(uint32_t r, SW_RECTF *rc)
{
    rc->x = gcoord(r); rc->y = gcoord(r >> 8);
    rc->w = (float)((r >> 16) % 48) + 0.5f * (float)((r >> 22) & 1);
    rc->h = (float)((r >> 23) % 48);
}

static uint32_t gp_hash(int *st)
{
    SW_RECTI rc = { 0, 0, 64, 64 };
    SW_BMPDATA bd;
    uint32_t h = 2166136261u;
    memset(&bd, 0, sizeof(bd));
    /* The bitmap is not locked while a Graphics object draws into it: drop and recreate it. */
    p_GdipDeleteGraphics(S5.g);
    S5.g = NULL;
    *st = p_GdipBitmapLockBits(S5.bmp, &rc, 1 /* ImageLockModeRead */, SW_PF32ARGB, &bd);
    if (*st == 0) {
        for (UINT y = 0; y < bd.h && y < 64; y++) h = fnv_acc(h, (const BYTE *)bd.scan0 + (INT_PTR)y * bd.stride, (size_t)bd.w * 4);
        p_GdipBitmapUnlockBits(S5.bmp, &bd);
    }
    p_GdipGetImageGraphicsContext(S5.bmp, &S5.g);
    return h;
}

static int gp_setup(void)
{
    SW_GPIN in = { 1, NULL, FALSE, FALSE };
    int st = p_GdiplusStartup(&S5.tok, &in, NULL);
    if (st) return st;
    st = p_GdipCreateBitmapFromScan0(64, 64, 0, SW_PF32ARGB, NULL, &S5.bmp);
    if (!st) st = p_GdipGetImageGraphicsContext(S5.bmp, &S5.g);
    if (!st) st = p_GdipCreateMatrix(&S5.mx);
    return st;
}

static void gp_teardown(void)
{
    for (int i = 0; i < 2; i++) if (S5.br[i]) p_GdipDeleteBrush(S5.br[i]);
    if (S5.pen) p_GdipDeletePen(S5.pen);
    if (S5.path) p_GdipDeletePath(S5.path);
    if (S5.mx) p_GdipDeleteMatrix(S5.mx);
    if (S5.rgn) p_GdipDeleteRegion(S5.rgn);
    if (S5.g) p_GdipDeleteGraphics(S5.g);
    if (S5.bmp) p_GdipDisposeImage(S5.bmp);
    if (S5.tok) p_GdiplusShutdown(S5.tok);
    memset(&S5, 0, sizeof(S5));
}

static void fuzz_gdip_draw(void)
{
    const uint64_t seed = 0x474449505F445257ULL;
    HMODULE g = LoadLibraryA("gdiplus.dll");
    LOAD(g, GdiplusStartup); LOAD(g, GdiplusShutdown); LOAD(g, GdipCreateBitmapFromScan0);
    LOAD(g, GdipGetImageGraphicsContext); LOAD(g, GdipDeleteGraphics); LOAD(g, GdipDisposeImage);
    LOAD(g, GdipGraphicsClear); LOAD(g, GdipFlush); LOAD(g, GdipSetSmoothingMode); LOAD(g, GdipCreateSolidFill);
    LOAD(g, GdipDeleteBrush); LOAD(g, GdipCreatePen1); LOAD(g, GdipDeletePen); LOAD(g, GdipCreatePath);
    LOAD(g, GdipDeletePath); LOAD(g, GdipAddPathRectangle); LOAD(g, GdipAddPathEllipse); LOAD(g, GdipFillPath);
    LOAD(g, GdipDrawPath); LOAD(g, GdipDrawRectangle); LOAD(g, GdipDrawLine); LOAD(g, GdipCreateMatrix);
    LOAD(g, GdipDeleteMatrix); LOAD(g, GdipTranslateMatrix); LOAD(g, GdipScaleMatrix); LOAD(g, GdipRotateMatrix);
    LOAD(g, GdipGetMatrixElements); LOAD(g, GdipTransformMatrixPoints); LOAD(g, GdipSetWorldTransform);
    LOAD(g, GdipResetWorldTransform); LOAD(g, GdipTransformPoints); LOAD(g, GdipBitmapLockBits);
    LOAD(g, GdipBitmapUnlockBits); LOAD(g, GdipCreateRegionRect); LOAD(g, GdipCombineRegionRect);
    LOAD(g, GdipIsVisibleRegionPoint); LOAD(g, GdipIsEmptyRegion); LOAD(g, GdipDeleteRegion);
    int ok = p_GdiplusStartup && p_GdiplusShutdown && p_GdipCreateBitmapFromScan0 && p_GdipGetImageGraphicsContext &&
             p_GdipDeleteGraphics && p_GdipDisposeImage && p_GdipGraphicsClear && p_GdipFlush && p_GdipSetSmoothingMode &&
             p_GdipCreateSolidFill && p_GdipDeleteBrush && p_GdipCreatePen1 && p_GdipDeletePen && p_GdipCreatePath &&
             p_GdipDeletePath && p_GdipAddPathRectangle && p_GdipAddPathEllipse && p_GdipFillPath && p_GdipDrawPath &&
             p_GdipDrawRectangle && p_GdipDrawLine && p_GdipCreateMatrix && p_GdipDeleteMatrix && p_GdipTranslateMatrix &&
             p_GdipScaleMatrix && p_GdipRotateMatrix && p_GdipGetMatrixElements && p_GdipTransformMatrixPoints &&
             p_GdipSetWorldTransform && p_GdipResetWorldTransform && p_GdipTransformPoints && p_GdipBitmapLockBits &&
             p_GdipBitmapUnlockBits && p_GdipCreateRegionRect && p_GdipCombineRegionRect && p_GdipIsVisibleRegionPoint &&
             p_GdipIsEmptyRegion && p_GdipDeleteRegion;
    memset(&S5, 0, sizeof(S5));
    g_gp_setup = ok ? gp_setup() : -1;

    for (int step = 0; step < 200; step++) {
        char k[40], v[200];
        snprintf(k, sizeof(k), "fuzz.gdip_draw.%03d", step);
        step_seed(seed, step);
        uint32_t op = rng_u32(15), a = rng_u32(0x7FFFFFFF), b = rng_u32(0x7FFFFFFF), c = rng_u32(65536);
        STEP_TRY
        if (!ok || g_gp_setup || !S5.g) { snprintf(v, sizeof(v), "noapi:%d", g_gp_setup); emit(k, v, "0", "-"); continue; }
        int st = -1;
        if (op == 0) {
            st = p_GdipGraphicsClear(S5.g, kArgb[a % 6]);
            snprintf(v, sizeof(v), "clear:%u:%d", a % 6, st);
        } else if (op == 1) {
            uint32_t s = a % 2;
            if (S5.br[s]) p_GdipDeleteBrush(S5.br[s]);
            S5.br[s] = NULL;
            st = p_GdipCreateSolidFill(kArgb[b % 6], &S5.br[s]);
            snprintf(v, sizeof(v), "brush:%u:%u:%d", s, b % 6, st);
        } else if (op == 2) {
            static const float kW[3] = { 1.0f, 2.5f, 4.0f };
            if (S5.pen) p_GdipDeletePen(S5.pen);
            S5.pen = NULL;
            st = p_GdipCreatePen1(kArgb[a % 6], kW[b % 3], (c & 1) ? 2 /* UnitPixel */ : 0 /* UnitWorld */, &S5.pen);
            snprintf(v, sizeof(v), "pen:%u:%u:%u:%d", a % 6, b % 3, c & 1, st);
        } else if (op == 3) {
            SW_RECTF rc;
            uint32_t var = c % 3;
            gp_rect(a, &rc);
            if (var == 0 || !S5.path) {
                if (S5.path) p_GdipDeletePath(S5.path);
                S5.path = NULL;
                st = p_GdipCreatePath((int)(b & 1), &S5.path);
            }
            int s2 = var == 2 ? p_GdipAddPathEllipse(S5.path, rc.x, rc.y, rc.w, rc.h)
                              : p_GdipAddPathRectangle(S5.path, rc.x, rc.y, rc.w, rc.h);
            snprintf(v, sizeof(v), "path:%u:%u:%ld:%ld:%ld:%ld:%d:%d", var, b & 1, qd(rc.x, 2), qd(rc.y, 2), qd(rc.w, 2),
                     qd(rc.h, 2), st, s2);
        } else if (op == 4) {
            uint32_t s = a % 2, mode = b % 2;
            st = mode ? p_GdipDrawPath(S5.g, S5.pen, S5.path) : p_GdipFillPath(S5.g, S5.br[s], S5.path);
            snprintf(v, sizeof(v), "drawpath:%u:%u:%d:%d:%d", mode, s, S5.br[s] != NULL, S5.path != NULL, st);
        } else if (op == 5) {
            SW_RECTF rc;
            gp_rect(a, &rc);
            st = p_GdipDrawRectangle(S5.g, S5.pen, rc.x, rc.y, rc.w, rc.h);
            snprintf(v, sizeof(v), "rect:%ld:%ld:%ld:%ld:%d:%d", qd(rc.x, 2), qd(rc.y, 2), qd(rc.w, 2), qd(rc.h, 2),
                     S5.pen != NULL, st);
        } else if (op == 6) {
            float x1 = gcoord(a), y1 = gcoord(a >> 8), x2 = gcoord(b), y2 = gcoord(b >> 8);
            st = p_GdipDrawLine(S5.g, S5.pen, x1, y1, x2, y2);
            snprintf(v, sizeof(v), "line:%ld:%ld:%ld:%ld:%d:%d", qd(x1, 2), qd(y1, 2), qd(x2, 2), qd(y2, 2), S5.pen != NULL, st);
        } else if (op == 7) {
            static const float kAng[6] = { 0.0f, 30.0f, 45.0f, 90.0f, -60.0f, 180.0f };
            uint32_t var = a % 4, order = b & 1;
            float f = 0.0f;
            if (var == 0) st = p_GdipTranslateMatrix(S5.mx, gcoord(b >> 1) * 0.25f, gcoord(c) * 0.25f, (int)order);
            else if (var == 1) { f = 0.5f + (float)(c % 4) * 0.25f; st = p_GdipScaleMatrix(S5.mx, f, 2.0f - f, (int)order); }
            else if (var == 2) st = p_GdipRotateMatrix(S5.mx, kAng[c % 6], (int)order);
            else { p_GdipDeleteMatrix(S5.mx); S5.mx = NULL; st = p_GdipCreateMatrix(&S5.mx); }
            float e[6] = { 0, 0, 0, 0, 0, 0 };
            int se = p_GdipGetMatrixElements(S5.mx, e);
            snprintf(v, sizeof(v), "mx:%u:%u:%d:%d:%ld:%ld:%ld:%ld:%ld:%ld", var, order, st, se, qd(e[0], 1000), qd(e[1], 1000),
                     qd(e[2], 1000), qd(e[3], 1000), qd(e[4], 1000), qd(e[5], 1000));
        } else if (op == 8) {
            st = (a & 1) ? p_GdipResetWorldTransform(S5.g) : p_GdipSetWorldTransform(S5.g, S5.mx);
            snprintf(v, sizeof(v), "world:%u:%d", a & 1, st);
        } else if (op == 9) {
            SW_PTF pt[3] = { { gcoord(a), gcoord(a >> 8) }, { 0.0f, 0.0f }, { 10.0f, -5.5f } };
            uint32_t var = b % 3;
            st = var == 0 ? p_GdipTransformMatrixPoints(S5.mx, pt, 3)
               : var == 1 ? p_GdipTransformPoints(S5.g, 2 /* Device */, 0 /* World */, pt, 3)
                          : p_GdipTransformPoints(S5.g, 0, 2, pt, 3);
            snprintf(v, sizeof(v), "xpts:%u:%d:%ld:%ld:%ld:%ld:%ld:%ld", var, st, qd(pt[0].x, 1000), qd(pt[0].y, 1000),
                     qd(pt[1].x, 1000), qd(pt[1].y, 1000), qd(pt[2].x, 1000), qd(pt[2].y, 1000));
        } else if (op == 10) {
            SW_RECTF rc;
            uint32_t var = c % 3, mode = (c / 3) % 6;
            gp_rect(a, &rc);
            if (var == 0 || !S5.rgn) {
                if (S5.rgn) p_GdipDeleteRegion(S5.rgn);
                S5.rgn = NULL;
                st = p_GdipCreateRegionRect(&rc, &S5.rgn);
            } else {
                st = p_GdipCombineRegionRect(S5.rgn, &rc, (int)mode);
            }
            /* 4x4 probe grid at pixel centres: one visibility bit each. */
            unsigned bits = 0;
            for (int i = 0; i < 16; i++) {
                BOOL vis = FALSE;
                p_GdipIsVisibleRegionPoint(S5.rgn, (float)(i % 4) * 16.0f + 4.5f, (float)(i / 4) * 16.0f + 4.5f,
                                           (b & 1) ? S5.g : NULL, &vis);
                if (vis) bits |= 1u << i;
            }
            BOOL empty = 2;
            int se = p_GdipIsEmptyRegion(S5.rgn, S5.g, &empty);
            snprintf(v, sizeof(v), "rgn:%u:%u:%ld:%ld:%ld:%ld:%d:%04X:%d:%d", var, mode, qd(rc.x, 2), qd(rc.y, 2), qd(rc.w, 2),
                     qd(rc.h, 2), st, bits, se, (int)empty);
        } else if (op == 11 || op == 12) {
            uint32_t h = gp_hash(&st);
            snprintf(v, sizeof(v), "pix:%d:%08X:%d", st, (unsigned)h, S5.g != NULL);
        } else if (op == 13) {
            uint32_t var = a % 7;
            void *o = NULL;
            switch (var) {
            case 0: st = p_GdipFillPath(NULL, S5.br[0], S5.path); break;
            case 1: st = p_GdipCreateBitmapFromScan0(0, 16, 0, SW_PF32ARGB, NULL, &o); break;
            case 2: st = p_GdipCreatePen1(0xFF000000u, 1.0f, 0, NULL); break;
            case 3: st = p_GdipCreateMatrix(NULL); break;
            case 4: st = p_GdipDeleteBrush(NULL); break;
            case 5: { SW_RECTF rc = { 0, 0, 4, 4 }; st = p_GdipCombineRegionRect(NULL, &rc, 0); } break;
            default: st = p_GdipCreateSolidFill(0xFF00FF00u, NULL); break;
            }
            if (o) p_GdipDisposeImage(o);
            snprintf(v, sizeof(v), "bad:%u:%d", var, st);
        } else {
            static const int kSm[3] = { 0, 3, 4 };
            st = p_GdipSetSmoothingMode(S5.g, kSm[a % 3]);
            snprintf(v, sizeof(v), "smooth:%d:%d", kSm[a % 3], st);
        }
        emit(k, v, "0", "-");
        STEP_END(k)
    }
    if (ok) gp_teardown();
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0); /* a crash must never lose buffered rows */
#ifndef _MSC_VER
    g_main_tid = GetCurrentThreadId();
    AddVectoredExceptionHandler(1, step_veh);
#endif
    load_ole();
    printf("# sweep65_oracle: 5 stateful SSPI/HTTP/XML/UX/GDI+ fuzzers x 200 steps = 1000 transitions\n");
    fuzz_sspi_sec();
    fuzz_http_loop();
    fuzz_xml_lite();
    fuzz_ux_dwm();
    fuzz_gdip_draw();
    fflush(stdout);
    return 0;
}
