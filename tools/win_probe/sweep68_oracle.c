/*
 * sweep68_oracle.c - Sweep Pack 68: Richedit/HTTP-API/BCrypt-ECC-KDF/Kernel32-Sync2/Advapi32-SCM-Event Fuzzer #34
 *
 * Stateful multi-step fuzzing of a hidden RichEdit control, HTTP Server API objects, CNG ECC/KDF, user-mode
 * synchronisation primitives and SCM/power/privilege queries (200 x 5 = 1,000 steps):
 *   1. fuzz.richedit    (200 steps): msftedit RICHEDIT50W (riched20 fallback), word wrap off: WM_SETTEXT/GETTEXT/
 *                                    GETTEXTLENGTH, EM_EXSETSEL/EXGETSEL, EM_REPLACESEL, EM_GETTEXTEX/GETTEXTRANGE,
 *                                    EM_FINDTEXTEXW, EM_GETLINECOUNT/LINEINDEX/LINELENGTH, EM_SET/GETCHARFORMAT,
 *                                    EM_SET/GETPARAFORMAT, EM_CANUNDO/UNDO/EMPTYUNDOBUFFER, EM_SETLIMITTEXT
 *   2. fuzz.httpapi_url (200 steps): httpapi HttpInitialize/HttpTerminate, request queues, server sessions, URL
 *                                    groups, Set/QueryUrlGroupProperty (valid/invalid), HttpAddUrlToUrlGroup with
 *                                    malformed URLs only (nothing ever listens) + iphlpapi loopback LUID/alias/name
 *                                    conversions, ConvertLengthToIpv4Mask, ParseNetworkString
 *   3. fuzz.bcrypt_ecc  (200 steps): bcrypt ECDSA_P256/P384 key pairs, ECC blob export/import, sign/verify and
 *                                    tampered signatures, two-party ECDH BCryptSecretAgreement + BCryptDeriveKey(HASH),
 *                                    BCryptDeriveKeyPBKDF2 (RFC 6070), HKDF (RFC 5869), AES-ECB (FIPS-197) vectors
 *   4. fuzz.k32_sync2   (200 steps): WaitOnAddress/WakeByAddress* (1/2/4/8-byte, timeout 0, worker wake),
 *                                    synchronization barriers (1/2 threads), InitOnce sync/async success/failure/retry,
 *                                    SRW locks (model-gated, never self-deadlocking) + SleepConditionVariableSRW
 *   5. fuzz.adv_misc    (200 steps): OpenSCManagerW/OpenServiceW/QueryServiceStatusEx/CloseServiceHandle,
 *                                    GetServiceKeyNameW/GetServiceDisplayNameW, CreateEnvironmentBlock/
 *                                    DestroyEnvironmentBlock, PowerDeterminePlatformRole(Ex), CallNtPowerInformation
 *                                    (query levels only), LookupPrivilegeValueW/LookupPrivilegeNameW
 *
 * Static imports: ONLY kernel32.dll + CRT (everything else, incl. the synch API set, via LoadLibraryA/
 * GetProcAddress). Each step reseeds the RNG from (domain seed, step) and draws all inputs before any API call or
 * presence check. Only deterministic fields are logged: results, GLE/NTSTATUS, invariants and hashes. Never
 * pointers, handles, IDs, PIDs, keys/signatures (random), environment contents, the host's platform role, power
 * state or any adapter other than loopback. Thread outcomes are logged as invariants (exactly one barrier serial
 * thread, final values), never as orderings or wake counts.
 */

#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <richedit.h>
#include <bcrypt.h>
#ifndef FR_DOWN   /* commdlg.h find flags, excluded by WIN32_LEAN_AND_MEAN */
#define FR_DOWN 0x1
#define FR_WHOLEWORD 0x2
#define FR_MATCHCASE 0x4
#endif
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static uint64_t g_rng = 1;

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

/* Per-step reseed: a step's draws never depend on which APIs earlier steps found. */
static void reseed(uint64_t dom, int step)
{
    g_rng = dom ^ ((uint64_t)(step + 1) * 0x9E3779B97F4A7C15ULL);
    if (!g_rng) g_rng = 1;
}

static void emit(const char *key, const char *val, const char *err, const char *extra)
{
    printf("%s\t%s\t%s\t%s\n", key, val, err, extra);
}

/* Per-step guard: an exception the API leaves unhandled becomes an "exc:<code>" row instead of ending the
 * pack. Only error-severity system codes are caught. MSVC (the Windows CI build) uses SEH; MinGW uses a
 * first-chance VEH + longjmp. The inner one-pass loop keeps `continue` in step bodies working. */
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
static jmp_buf g_step_jb;

static LONG CALLBACK step_veh(EXCEPTION_POINTERS *ep)
{
    DWORD c = ep->ExceptionRecord->ExceptionCode;
    if (!g_step_armed || !step_catch(c)) return EXCEPTION_CONTINUE_SEARCH;
    g_step_armed = 0;
    g_step_code = c;
    longjmp(g_step_jb, 1);
}
#define STEP_TRY if (setjmp(g_step_jb) == 0) { g_step_armed = 1; for (int once_ = 1; once_; once_ = 0) {
#define STEP_END(k) } g_step_armed = 0; } else step_exc(k, g_step_code);
#endif

typedef void (*VFN)(void);
static VFN gp(HMODULE m, const char *n) { return m ? (VFN)GetProcAddress(m, n) : NULL; }

static uint32_t fnv_acc(uint32_t h, const void *p, size_t n)
{
    const unsigned char *b = (const unsigned char *)p;
    while (n--) { h ^= *b++; h *= 16777619u; }
    return h;
}
static uint32_t fnv(const void *p, size_t n) { return fnv_acc(2166136261u, p, n); }
static uint32_t fnv_wn(const WCHAR *s, size_t n) { return fnv(s, n * sizeof(WCHAR)); }

#define BOGUS_HANDLE ((HANDLE)(ULONG_PTR)0xDEAD0u)

/* =========================================================================
 * DOMAIN 1: hidden RichEdit control (200 steps)
 * ========================================================================= */
typedef HWND (WINAPI *PFN_CreateWindowExW)(DWORD, LPCWSTR, LPCWSTR, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, LPVOID);
typedef BOOL (WINAPI *PFN_DestroyWindow)(HWND);
typedef LRESULT (WINAPI *PFN_SendMessageW)(HWND, UINT, WPARAM, LPARAM);

static const WCHAR *const kReText[8] = {
    L"Hello world", L"line1\rline2\rline3", L"The quick brown fox jumps over the lazy dog", L"",
    L"abc\r\n\r\ndef", L"\x00C4pfel und Birnen, \x00E4pfel", L"tab\there and\tthere", L"repeat Repeat REPEAT repeat",
};
static const WCHAR *const kReFind[6] = { L"repeat", L"o", L"line", L"\x00E4pfel", L"zzz", L"" };

static HWND g_re;
static PFN_SendMessageW g_send;
static WCHAR g_rbuf[4096];

#define RE(m, w, l) g_send(g_re, (m), (WPARAM)(w), (LPARAM)(l))

/* length + content hash of the whole control text */
static void re_text(LRESULT *len, uint32_t *h)
{
    memset(g_rbuf, 0, 64);
    *len = RE(WM_GETTEXTLENGTH, 0, 0);
    LRESULT n = RE(WM_GETTEXT, 4000, g_rbuf);
    *h = n >= 0 && n < 4000 ? fnv_wn(g_rbuf, (size_t)n) : 0;
}

static void fuzz_richedit(void)
{
    HMODULE u = LoadLibraryA("user32.dll");
    PFN_CreateWindowExW pCreate = (PFN_CreateWindowExW)gp(u, "CreateWindowExW");
    PFN_DestroyWindow pDestroy = (PFN_DestroyWindow)gp(u, "DestroyWindow");
    const WCHAR *cls = L"RICHEDIT50W";
    DWORD cgle = 0;
    g_send = (PFN_SendMessageW)gp(u, "SendMessageW");
    if (!LoadLibraryA("msftedit.dll")) { cls = L"RichEdit20W"; LoadLibraryA("riched20.dll"); }
    if (pCreate && pDestroy && g_send) {
        g_re = pCreate(0, cls, L"", WS_POPUP | ES_MULTILINE | ES_WANTRETURN | ES_AUTOVSCROLL, 0, 0, 240, 120, NULL, NULL,
                       GetModuleHandleW(NULL), NULL);
        cgle = GetLastError();
        if (g_re) RE(EM_SETTARGETDEVICE, 0, 1);   /* no word wrap: line layout never depends on fonts */
    }

    for (volatile int step = 0; step < 200; step++) {
        char k[40], val[112], e[16], ex[200];
        snprintf(k, sizeof(k), "fuzz.richedit.%03d", step);
        reseed(0x5249434845363844ULL, step);
        STEP_TRY
        uint32_t op = rng_u32(10);
        uint32_t ti = rng_u32(8);
        int a = (int)rng_u32(70) - 4;
        int b = (int)rng_u32(70) - 4;
        uint32_t fl = rng_u32(8);
        uint32_t fi = rng_u32(6);
        uint32_t cs = rng_u32(5);
        uint32_t col = rng_u32(0x1000000);
        uint32_t lim = rng_u32(40);
        if (!g_re) { snprintf(e, sizeof(e), "%lu", (unsigned long)cgle); emit(k, "noapi", e, "-"); continue; }
        LRESULT r = 0, len;
        uint32_t th;
        re_text(&len, &th);
        if (len > 600) RE(WM_SETTEXT, 0, L"reset");   /* bounded growth through EM_REPLACESEL */
        snprintf(ex, sizeof(ex), "-");

        if (op == 0) {
            static const WPARAM kCap[4] = { 4000, 5, 1, 0 };
            r = RE(WM_SETTEXT, 0, kReText[ti]);
            memset(g_rbuf, 0, 64);
            LRESULT n = RE(WM_GETTEXT, kCap[fl & 3], g_rbuf);
            LRESULT tl = RE(WM_GETTEXTLENGTH, 0, 0);
            snprintf(val, sizeof(val), "settext:%u:%u", ti, (unsigned)kCap[fl & 3]);
            snprintf(ex, sizeof(ex), "got=%ld:h=%08X:len=%ld", (long)n, n > 0 && n < 4000 ? fnv_wn(g_rbuf, (size_t)n) : 0, (long)tl);
        } else if (op == 1) {
            CHARRANGE cr, gr;
            cr.cpMin = a; cr.cpMax = fl == 0 ? -1 : b;
            r = RE(EM_EXSETSEL, 0, &cr);
            gr.cpMin = gr.cpMax = -99;
            RE(EM_EXGETSEL, 0, &gr);
            snprintf(val, sizeof(val), "exsetsel:%d:%d", (int)cr.cpMin, (int)cr.cpMax);
            snprintf(ex, sizeof(ex), "sel=%d,%d", (int)gr.cpMin, (int)gr.cpMax);
        } else if (op == 2) {
            CHARRANGE cr, gr;
            cr.cpMin = a; cr.cpMax = b;
            RE(EM_EXSETSEL, 0, &cr);
            r = RE(EM_REPLACESEL, fl & 1, kReText[ti]);
            RE(EM_EXGETSEL, 0, &gr);
            re_text(&len, &th);
            snprintf(val, sizeof(val), "replacesel:%d:%d:%u:%u", a, b, ti, fl & 1);
            snprintf(ex, sizeof(ex), "sel=%d,%d:len=%ld:h=%08X", (int)gr.cpMin, (int)gr.cpMax, (long)len, th);
        } else if (op == 3) {
            static const DWORD kGt[4] = { GT_DEFAULT, GT_USECRLF, GT_SELECTION, GT_RAWTEXT };
            static const DWORD kCb[3] = { 8000, 6, 2 };
            GETTEXTEX gt;
            TEXTRANGEW tr;
            CHARRANGE cr;
            WCHAR rb[1024];
            memset(&gt, 0, sizeof(gt));
            memset(g_rbuf, 0, 64);
            memset(rb, 0, 64);
            gt.cb = kCb[cs % 3]; gt.flags = kGt[fl & 3]; gt.codepage = 1200;
            r = RE(EM_GETTEXTEX, &gt, g_rbuf);
            cr.cpMin = a; cr.cpMax = b;
            RE(EM_EXSETSEL, 0, &cr);
            /* range bounded by the current length: the output buffer always fits */
            tr.chrg.cpMin = a < 0 ? 0 : a; tr.chrg.cpMax = fl >= 6 ? -1 : (b < 0 ? 0 : b);
            tr.lpstrText = rb;
            LRESULT tn = RE(EM_GETTEXTRANGE, 0, &tr);
            snprintf(val, sizeof(val), "gettextex:%lX:%lu:%d:%d", (unsigned long)gt.flags, (unsigned long)gt.cb, (int)tr.chrg.cpMin,
                     (int)tr.chrg.cpMax);
            snprintf(ex, sizeof(ex), "h=%08X:range=%ld:%08X", r > 0 && r < 4000 ? fnv_wn(g_rbuf, (size_t)r) : 0, (long)tn,
                     tn > 0 && tn < 1024 ? fnv_wn(rb, (size_t)tn) : 0);
        } else if (op == 4) {
            static const WPARAM kFr[4] = { FR_DOWN, FR_DOWN | FR_MATCHCASE, FR_DOWN | FR_WHOLEWORD, 0 /* upward */ };
            FINDTEXTEXW ft;
            ft.chrg.cpMin = a; ft.chrg.cpMax = fl >= 6 ? -1 : b;
            ft.lpstrText = kReFind[fi];
            ft.chrgText.cpMin = ft.chrgText.cpMax = -99;
            r = RE(EM_FINDTEXTEXW, kFr[fl & 3], &ft);
            snprintf(val, sizeof(val), "find:%u:%d:%d:%lX", fi, (int)ft.chrg.cpMin, (int)ft.chrg.cpMax, (unsigned long)kFr[fl & 3]);
            snprintf(ex, sizeof(ex), "at=%d,%d:len=%ld:h=%08X", (int)ft.chrgText.cpMin, (int)ft.chrgText.cpMax, (long)len, th);
        } else if (op == 5) {
            LRESULT lc = RE(EM_GETLINECOUNT, 0, 0);
            LRESULT li = RE(EM_LINEINDEX, a % 6 - 1, 0);   /* -1 = line of the caret */
            LRESULT ll = RE(EM_LINELENGTH, b, 0);
            LRESULT lf = RE(EM_LINEFROMCHAR, b, 0);
            r = lc;
            snprintf(val, sizeof(val), "lines:%d:%d", a % 6 - 1, b);
            snprintf(ex, sizeof(ex), "idx=%ld:len=%ld:from=%ld:tl=%ld", (long)li, (long)ll, (long)lf, (long)len);
        } else if (op == 6) {
            static const WPARAM kScf[5] = { SCF_SELECTION, SCF_ALL, SCF_DEFAULT, SCF_SELECTION | SCF_WORD, 0x8000 /* bogus */ };
            CHARFORMAT2W cf, gf;
            CHARRANGE cr;
            DWORD mask = CFM_BOLD | CFM_ITALIC | CFM_UNDERLINE | ((fl & 1) ? CFM_COLOR : 0) | ((fl & 2) ? CFM_SIZE : 0);
            memset(&cf, 0, sizeof(cf)); memset(&gf, 0, sizeof(gf));
            cf.cbSize = fl == 7 ? sizeof(cf) - 1 : sizeof(cf);
            cf.dwMask = mask;
            cf.dwEffects = (DWORD)(col & (CFE_BOLD | CFE_ITALIC | CFE_UNDERLINE));
            cf.crTextColor = (COLORREF)col;
            cf.yHeight = 120 + (LONG)lim * 20;
            cr.cpMin = a; cr.cpMax = b;
            RE(EM_EXSETSEL, 0, &cr);
            r = RE(EM_SETCHARFORMAT, kScf[cs], &cf);
            gf.cbSize = sizeof(gf);
            LRESULT gm = RE(EM_GETCHARFORMAT, SCF_SELECTION, &gf);
            DWORD m2 = (DWORD)gm & mask;
            snprintf(val, sizeof(val), "charfmt:%lX:%lX:%d,%d:%u", (unsigned long)mask, (unsigned long)kScf[cs], a, b, fl == 7);
            snprintf(ex, sizeof(ex), "mask=%lX:fx=%lX:col=%06lX:ht=%ld", (unsigned long)m2,
                     (unsigned long)(gf.dwEffects & (CFE_BOLD | CFE_ITALIC | CFE_UNDERLINE) & m2),
                     /* a failed set leaves the system default font: log height/colour only after a successful set */
                     (r && (m2 & CFM_COLOR)) ? (unsigned long)gf.crTextColor : 0UL, (r && (m2 & CFM_SIZE)) ? (long)gf.yHeight : 0L);
        } else if (op == 7) {
            PARAFORMAT2 pf, gf;
            CHARRANGE cr;
            DWORD mask = PFM_ALIGNMENT | PFM_STARTINDENT | PFM_RIGHTINDENT | PFM_SPACEBEFORE;
            memset(&pf, 0, sizeof(pf)); memset(&gf, 0, sizeof(gf));
            pf.cbSize = fl == 7 ? sizeof(pf) + 4 : sizeof(pf);
            pf.dwMask = mask;
            pf.wAlignment = (WORD)(1 + cs);    /* 5 = invalid */
            pf.dxStartIndent = (LONG)lim * 30;
            pf.dxRightIndent = (LONG)(col & 0x3FF);
            pf.dySpaceBefore = (LONG)(fi * 40);
            cr.cpMin = a; cr.cpMax = b;
            RE(EM_EXSETSEL, 0, &cr);
            r = RE(EM_SETPARAFORMAT, 0, &pf);
            gf.cbSize = sizeof(gf);
            LRESULT gm = RE(EM_GETPARAFORMAT, 0, &gf);
            DWORD m2 = (DWORD)gm & mask;
            snprintf(val, sizeof(val), "parafmt:%u:%ld:%ld:%ld:%u", 1 + cs, (long)pf.dxStartIndent, (long)pf.dxRightIndent,
                     (long)pf.dySpaceBefore, fl == 7);
            snprintf(ex, sizeof(ex), "mask=%lX:al=%u:si=%ld:ri=%ld:sb=%ld", (unsigned long)m2, (m2 & PFM_ALIGNMENT) ? gf.wAlignment : 0u,
                     (m2 & PFM_STARTINDENT) ? (long)gf.dxStartIndent : 0L, (m2 & PFM_RIGHTINDENT) ? (long)gf.dxRightIndent : 0L,
                     (m2 & PFM_SPACEBEFORE) ? (long)gf.dySpaceBefore : 0L);
        } else if (op == 8) {
            LRESULT c0 = RE(EM_CANUNDO, 0, 0), c1, c2;
            LRESULT u1 = (fl & 1) ? RE(EM_UNDO, 0, 0) : -9;
            c1 = RE(EM_CANUNDO, 0, 0);
            if (fl & 2) RE(EM_EMPTYUNDOBUFFER, 0, 0);
            c2 = RE(EM_CANUNDO, 0, 0);
            LRESULT u2 = (fl & 4) ? RE(EM_UNDO, 0, 0) : -9;
            re_text(&len, &th);
            r = c0;
            snprintf(val, sizeof(val), "undo:%u", fl & 7);
            snprintf(ex, sizeof(ex), "u1=%ld:can=%ld,%ld:u2=%ld:len=%ld:h=%08X", (long)u1, (long)c1, (long)c2, (long)u2, (long)len, th);
        } else {
            CHARRANGE cr;
            RE(EM_SETLIMITTEXT, lim == 0 ? 0 : lim + len, 0);
            LRESULT gl = RE(EM_GETLIMITTEXT, 0, 0);
            cr.cpMin = cr.cpMax = -1;   /* caret to the end */
            RE(EM_EXSETSEL, 0, &cr);
            RE(EM_REPLACESEL, 0, kReText[2]);
            re_text(&len, &th);
            RE(EM_EXLIMITTEXT, 0, 32767);   /* restore a generous limit for later steps */
            r = gl;
            snprintf(val, sizeof(val), "limit:%u", lim);
            snprintf(ex, sizeof(ex), "len=%ld:h=%08X", (long)len, th);
        }
        {
            size_t l = strlen(val);
            snprintf(val + l, sizeof(val) - l, "=%ld", (long)r);
        }
        emit(k, val, "0", ex);
        STEP_END(k)
    }
    if (g_re) pDestroy(g_re);
    g_re = NULL;
}

/* =========================================================================
 * DOMAIN 2: HTTP Server API objects + iphlpapi conversions (200 steps)
 * ========================================================================= */
typedef struct { USHORT major, minor; } SW_HTTPAPI_VERSION;
typedef struct { ULONG present; ULONG state; } SW_HTTP_STATE_INFO;
typedef struct { ULONG present; USHORT entity, drain, queue, idle, header; ULONG minrate; } SW_HTTP_TIMEOUTS;
typedef struct { ULONG present; HANDLE queue; } SW_HTTP_BINDING;
typedef struct { ULONG present; ULONG max; } SW_HTTP_CONN_LIMIT;
typedef struct { int type; void *setting; } SW_HTTP_QOS;      /* HTTP_QOS_SETTING_INFO: 8 bytes x86, 16 x64 */
typedef ULONG (WINAPI *PFN_HttpInit)(SW_HTTPAPI_VERSION, ULONG, void *);
typedef ULONG (WINAPI *PFN_HttpTerm)(ULONG, void *);
typedef ULONG (WINAPI *PFN_HttpCreateRQ)(SW_HTTPAPI_VERSION, const WCHAR *, void *, ULONG, HANDLE *);
typedef ULONG (WINAPI *PFN_HttpCloseRQ)(HANDLE);
typedef ULONG (WINAPI *PFN_HttpCreateSS)(SW_HTTPAPI_VERSION, ULONGLONG *, ULONG);
typedef ULONG (WINAPI *PFN_HttpCloseId)(ULONGLONG);
typedef ULONG (WINAPI *PFN_HttpCreateUG)(ULONGLONG, ULONGLONG *, ULONG);
typedef ULONG (WINAPI *PFN_HttpSetUGProp)(ULONGLONG, int, void *, ULONG);
typedef ULONG (WINAPI *PFN_HttpQueryUGProp)(ULONGLONG, int, void *, ULONG, ULONG *);
typedef ULONG (WINAPI *PFN_HttpAddUrl)(ULONGLONG, const WCHAR *, ULONGLONG, ULONG);
typedef DWORD (WINAPI *PFN_IdxToLuid)(ULONG, ULONG64 *);
typedef DWORD (WINAPI *PFN_LuidToStr)(const ULONG64 *, WCHAR *, SIZE_T);
typedef DWORD (WINAPI *PFN_LenToMask)(ULONG, ULONG *);
typedef DWORD (WINAPI *PFN_ParseNet)(const WCHAR *, DWORD, void *, USHORT *, BYTE *);

static struct {
    PFN_HttpInit init; PFN_HttpTerm term; PFN_HttpCreateRQ crq; PFN_HttpCloseRQ closerq; PFN_HttpCreateSS css;
    PFN_HttpCloseId closess; PFN_HttpCreateUG cug; PFN_HttpCloseId closeug; PFN_HttpSetUGProp setp; PFN_HttpQueryUGProp qp;
    PFN_HttpAddUrl addurl;
} H;
static int g_hinit;
static HANDLE g_rq;
static ULONGLONG g_ss, g_ug;

/* Malformed on purpose: no URL here is ever valid, so http.sys never binds a port. */
static const WCHAR *const kBadUrl[8] = { L"", L"http://", L"http://+:80", L"ftp://localhost:8080/x/", L"http://localhost:99999/x/",
                                         L"htp://localhost:8080/x/", L"https://*:abc/", L"http://[::1:8080/" };
static const WCHAR *const kNet[12] = { L"192.168.1.1", L"192.168.1.1:8080", L"10.0.0.0/8", L"::1", L"[fe80::1%3]:443",
                                       L"fe80::1/64", L"www.example.com", L"www.example.com:80", L"256.1.1.1", L"",
                                       L"1.2.3", L"[::1]:99999" };

static void fuzz_httpapi_url(void)
{
    HMODULE h = LoadLibraryA("httpapi.dll");
    HMODULE ip = LoadLibraryA("iphlpapi.dll");
    H.init = (PFN_HttpInit)gp(h, "HttpInitialize");
    H.term = (PFN_HttpTerm)gp(h, "HttpTerminate");
    H.crq = (PFN_HttpCreateRQ)gp(h, "HttpCreateRequestQueue");
    H.closerq = (PFN_HttpCloseRQ)gp(h, "HttpCloseRequestQueue");
    H.css = (PFN_HttpCreateSS)gp(h, "HttpCreateServerSession");
    H.closess = (PFN_HttpCloseId)gp(h, "HttpCloseServerSession");
    H.cug = (PFN_HttpCreateUG)gp(h, "HttpCreateUrlGroup");
    H.closeug = (PFN_HttpCloseId)gp(h, "HttpCloseUrlGroup");
    H.setp = (PFN_HttpSetUGProp)gp(h, "HttpSetUrlGroupProperty");
    H.qp = (PFN_HttpQueryUGProp)gp(h, "HttpQueryUrlGroupProperty");
    H.addurl = (PFN_HttpAddUrl)gp(h, "HttpAddUrlToUrlGroup");
    int okh = H.init && H.term && H.crq && H.closerq && H.css && H.closess && H.cug && H.closeug && H.setp && H.qp && H.addurl;
    PFN_IdxToLuid pIdx = (PFN_IdxToLuid)gp(ip, "ConvertInterfaceIndexToLuid");
    PFN_LuidToStr pAlias = (PFN_LuidToStr)gp(ip, "ConvertInterfaceLuidToAlias");
    PFN_LuidToStr pName = (PFN_LuidToStr)gp(ip, "ConvertInterfaceLuidToNameW");
    PFN_LenToMask pMask = (PFN_LenToMask)gp(ip, "ConvertLengthToIpv4Mask");
    PFN_ParseNet pParse = (PFN_ParseNet)gp(ip, "ParseNetworkString");
    static const SW_HTTPAPI_VERSION kV2 = { 2, 0 }, kV1 = { 1, 0 }, kV9 = { 9, 9 };

    for (volatile int step = 0; step < 200; step++) {
        char k[40], val[112], e[16], ex[200];
        snprintf(k, sizeof(k), "fuzz.httpapi_url.%03d", step);
        reseed(0x4854545036385552ULL, step);
        STEP_TRY
        uint32_t op = rng_u32(11);
        uint32_t ver = rng_u32(4);
        uint32_t fl = rng_u32(4);
        uint32_t pi = rng_u32(6);
        uint32_t ui = rng_u32(8);
        uint32_t ni = rng_u32(12);
        uint32_t ty = rng_u32(6);
        uint32_t len = rng_u32(40);
        uint32_t v = rng_u32(600);
        int iph = op >= 8;
        if ((!iph && !okh) || (op == 8 && !(pIdx && pAlias && pName)) || (op == 9 && !pMask) || (op == 10 && !pParse)) {
            emit(k, "noapi", "0", "-");
            continue;
        }
        const SW_HTTPAPI_VERSION *pv = ver == 0 ? &kV1 : ver == 3 ? &kV9 : &kV2;
        ULONG r = 0;
        snprintf(ex, sizeof(ex), "-");

        if (op == 0) {
            /* HttpInitialize / HttpTerminate (refcounted); flags 4 is not a valid flag */
            static const ULONG kFl[4] = { 1 /* SERVER */, 2 /* CONFIG */, 3, 4 };
            if (g_hinit >= 3 || (fl & 1)) {
                r = H.term(kFl[fl], NULL);
                if (r == 0 && g_hinit > 0) g_hinit--;
                snprintf(val, sizeof(val), "term:%lu", (unsigned long)kFl[fl]);
            } else {
                r = H.init(*pv, kFl[fl], NULL);
                if (r == 0) g_hinit++;
                snprintf(val, sizeof(val), "init:%u.%u:%lu", pv->major, pv->minor, (unsigned long)kFl[fl]);
            }
            snprintf(ex, sizeof(ex), "refs=%d", g_hinit);
        } else if (op == 1) {
            /* request queue: anonymous create (version-dependent) or open of a nonexistent name */
            HANDLE q = NULL;
            if (fl == 3) r = H.crq(kV2, L"tt68-no-such-queue", NULL, 1 /* OPEN_EXISTING */, &q);
            else if (fl == 2) r = H.crq(kV2, NULL, NULL, 0, NULL);
            else r = H.crq(*pv, NULL, NULL, 0, &q);
            if (r == 0 && q) { if (g_rq) H.closerq(g_rq); g_rq = q; }
            snprintf(val, sizeof(val), "createrq:%u.%u:%u", pv->major, pv->minor, fl);
            snprintf(ex, sizeof(ex), "have=%d", g_rq != NULL);
        } else if (op == 2) {
            ULONG c1 = H.closerq(fl & 1 ? BOGUS_HANDLE : NULL);
            r = g_rq ? H.closerq(g_rq) : 0xFFFF;
            g_rq = NULL;
            snprintf(val, sizeof(val), "closerq:%u", fl & 1);
            snprintf(ex, sizeof(ex), "bad=%lu", (unsigned long)c1);
        } else if (op == 3) {
            /* server session + URL group lifetime */
            if (fl < 2) {
                ULONGLONG id = 0;
                r = H.css(*pv, &id, fl);   /* reserved must be 0 */
                if (r == 0 && id) { if (g_ss) { if (g_ug) H.closeug(g_ug); g_ug = 0; H.closess(g_ss); } g_ss = id; }
                snprintf(val, sizeof(val), "createss:%u.%u:%u", pv->major, pv->minor, fl);
            } else {
                ULONG c1 = H.closess(fl == 2 ? 0 : 0x1234567890ULL);
                r = g_ss ? H.closess(g_ss) : 0xFFFF;
                g_ss = g_ug = 0;     /* closing the session closes its groups */
                snprintf(val, sizeof(val), "closess:%u", fl);
                snprintf(ex, sizeof(ex), "bad=%lu", (unsigned long)c1);
            }
        } else if (op == 4) {
            if (fl < 2) {
                ULONGLONG id = 0;
                if (fl == 0 && !g_ss) {
                    /* open a v2 server session first so the property/AddUrl ops get a live group */
                    ULONG ri = H.init(kV2, 1 /* SERVER */, NULL);
                    if (ri == 0) g_hinit++;
                    ULONG rs = H.css(kV2, &id, 0);
                    if (rs == 0 && id) g_ss = id;
                    snprintf(ex, sizeof(ex), "auto=%lu,%lu", (unsigned long)ri, (unsigned long)rs);
                    id = 0;
                }
                r = H.cug(fl == 0 ? g_ss : 0, &id, 0);
                if (r == 0 && id) { if (g_ug) H.closeug(g_ug); g_ug = id; }
                snprintf(val, sizeof(val), "createug:%s", fl == 0 ? (g_ss ? "ss" : "nos") : "zero");
            } else {
                ULONG c1 = H.closeug(0);
                r = g_ug ? H.closeug(g_ug) : 0xFFFF;
                g_ug = 0;
                snprintf(val, sizeof(val), "closeug");
                snprintf(ex, sizeof(ex), "bad=%lu", (unsigned long)c1);
            }
        } else if (op == 5 || op == 6) {
            /* Set (op 5) or Query (op 6) a URL-group property: state/timeouts/binding/qos/queue-length/invalid */
            static const int kProp[6] = { 5 /* State */, 3 /* Timeouts */, 7 /* Binding */, 2 /* Qos */, 4 /* QueueLength */, 99 };
            BYTE buf[64];
            ULONG blen = 0, rl = 0xFFFF;
            SW_HTTP_CONN_LIMIT lim = { 1, v };
            SW_HTTP_QOS qos = { 1 /* HttpQosSettingTypeConnectionLimit */, &lim };
            memset(buf, 0, sizeof(buf));
            if (kProp[pi] == 5) { SW_HTTP_STATE_INFO s = { 1, v & 1 }; memcpy(buf, &s, sizeof(s)); blen = sizeof(s); }
            else if (kProp[pi] == 3) {
                SW_HTTP_TIMEOUTS t;
                memset(&t, 0, sizeof(t));
                t.present = 1; t.entity = (USHORT)v; t.drain = 30; t.queue = 60; t.idle = (USHORT)(v / 2); t.header = 10;
                memcpy(buf, &t, sizeof(t)); blen = sizeof(t);
            } else if (kProp[pi] == 7) {
                SW_HTTP_BINDING bd;
                bd.present = 1; bd.queue = fl & 1 ? NULL : g_rq;
                memcpy(buf, &bd, sizeof(bd)); blen = sizeof(bd);
            }
            else if (kProp[pi] == 2) { memcpy(buf, &qos, sizeof(qos)); blen = sizeof(qos); }
            else { ULONG x[2] = { 1, v }; memcpy(buf, x, sizeof(x)); blen = sizeof(x); }
            if (fl == 3) blen -= 1;            /* wrong size */
            ULONGLONG gid = fl == 2 ? 0 : g_ug;
            if (op == 5) {
                r = H.setp(gid, kProp[pi], buf, blen);
                snprintf(val, sizeof(val), "setprop:%d:%lu:%s", kProp[pi], (unsigned long)blen, gid ? "ug" : "none");
            } else {
                memset(buf, 0xCC, sizeof(buf));
                if (kProp[pi] == 2) memcpy(buf, &qos, sizeof(qos));   /* query reads QosType and writes via QosSetting */
                r = H.qp(gid, kProp[pi], buf, blen, &rl);
                snprintf(val, sizeof(val), "queryprop:%d:%lu:%s", kProp[pi], (unsigned long)blen, gid ? "ug" : "none");
                if (r == 0 && kProp[pi] == 5) {
                    SW_HTTP_STATE_INFO s;
                    memcpy(&s, buf, sizeof(s));
                    snprintf(ex, sizeof(ex), "rl=%lu:present=%lu:state=%lu", (unsigned long)rl, (unsigned long)(s.present & 1),
                             (unsigned long)s.state);
                } else if (r == 0 && kProp[pi] == 3) {
                    SW_HTTP_TIMEOUTS t;
                    memcpy(&t, buf, sizeof(t));
                    snprintf(ex, sizeof(ex), "rl=%lu:eb=%u:idle=%u:hw=%u", (unsigned long)rl, t.entity, t.idle, t.header);
                } else if (r == 0 && kProp[pi] == 2) {
                    snprintf(ex, sizeof(ex), "rl=%lu:max=%lu", (unsigned long)rl, (unsigned long)lim.max);
                } else snprintf(ex, sizeof(ex), "rl=%lu", (unsigned long)(r == 0 || r == ERROR_MORE_DATA || r == ERROR_INSUFFICIENT_BUFFER ? rl : 0));
            }
        } else if (op == 7) {
            /* the one well-formed URL only ever goes to group 0 (invalid), never to a live group */
            ULONGLONG gid = fl == 0 || fl == 3 ? 0 : g_ug;
            r = H.addurl(gid, fl == 3 ? L"http://localhost:8080/tt68/" : kBadUrl[ui], 0, fl == 2);
            snprintf(val, sizeof(val), "addurl:%u:%u:%s", fl == 3 ? 99 : ui, fl, gid ? "ug" : "none");
        } else if (op == 8) {
            /* loopback is the only adapter every host has: index 1 on Windows; plus bogus indexes/LUIDs */
            static const ULONG kIdx[4] = { 1, 0, 0x7FFFFFF0, 0xFFFFFFFF };
            static const SIZE_T kLen[4] = { 257, 2, 0, 64 };
            ULONG64 luid = 0, l2 = fl == 3 ? 0x2710000000000000ULL /* IfType 10000 */ : 0;
            WCHAR b1[300], b2[300];
            memset(b1, 0, sizeof(b1)); memset(b2, 0, sizeof(b2));
            r = pIdx(kIdx[pi & 3], &luid);
            const ULONG64 *pl = fl == 3 ? &l2 : &luid;
            DWORD ra = pAlias(pl, b1, kLen[ty & 3]);
            DWORD rn = pName(pl, b2, kLen[(ty + 1) & 3]);
            snprintf(val, sizeof(val), "luid:%lX:%u:%u", (unsigned long)kIdx[pi & 3], fl == 3, (unsigned)kLen[ty & 3]);
            snprintf(ex, sizeof(ex), "type=%u:alias=%lu/%08X:name=%lu/%08X", (unsigned)(luid >> 48), (unsigned long)ra,
                     fnv_wn(b1, wcslen(b1)), (unsigned long)rn, fnv_wn(b2, wcslen(b2)));
        } else if (op == 9) {
            ULONG mask = 0x12345678;
            r = pMask(len, &mask);
            snprintf(val, sizeof(val), "mask:%u", len);
            snprintf(ex, sizeof(ex), "m=%08lX", (unsigned long)mask);
        } else {
            static const DWORD kTy[6] = { 0x1 /* IPV4_ADDRESS */, 0x2 /* IPV4_SERVICE */, 0x4 /* IPV4_NETWORK */,
                                          0x8 | 0x20 | 0x80 /* IPV6 addr/service/net */, 0x100 | 0x200 /* NAMED */, 0xFFF };
            BYTE info[1024];
            USHORT port = 0xBEEF;
            BYTE pfx = 0xEE;
            DWORD fmt;
            memset(info, 0, sizeof(info));
            r = pParse(kNet[ni], kTy[ty], fl == 0 ? NULL : info, fl == 1 ? NULL : &port, fl == 1 ? NULL : &pfx);
            memcpy(&fmt, info, 4);
            /* union starts at offset 4: sockaddr_in (16) / sockaddr_in6 (28) / named string */
            uint32_t ah = fmt == 2 ? fnv(info + 4, 16) : fmt == 3 ? fnv(info + 4, 28) : fmt == 1 ? fnv_wn((WCHAR *)(info + 4), wcslen((WCHAR *)(info + 4))) : 0;
            snprintf(val, sizeof(val), "parse:%u:%lX:%u", ni, (unsigned long)kTy[ty], fl);
            snprintf(ex, sizeof(ex), "fmt=%lu:a=%08X:port=%u:pfx=%u", (unsigned long)fmt, ah, port, pfx);
        }
        snprintf(e, sizeof(e), "%lu", (unsigned long)r);
        emit(k, val, e, ex);
        STEP_END(k)
    }
    if (H.closeug && g_ug) H.closeug(g_ug);
    if (H.closess && g_ss) H.closess(g_ss);
    if (H.closerq && g_rq) H.closerq(g_rq);
    while (H.term && g_hinit-- > 0) H.term(1, NULL);
    g_ug = g_ss = 0;
    g_rq = NULL;
}

/* =========================================================================
 * DOMAIN 3: CNG elliptic curves, KDFs and AES vectors (200 steps)
 * ========================================================================= */
typedef NTSTATUS (WINAPI *PFN_BOpen)(BCRYPT_ALG_HANDLE *, LPCWSTR, LPCWSTR, ULONG);
typedef NTSTATUS (WINAPI *PFN_BClose)(BCRYPT_ALG_HANDLE, ULONG);
typedef NTSTATUS (WINAPI *PFN_BGenPair)(BCRYPT_ALG_HANDLE, BCRYPT_KEY_HANDLE *, ULONG, ULONG);
typedef NTSTATUS (WINAPI *PFN_BFinal)(BCRYPT_KEY_HANDLE, ULONG);
typedef NTSTATUS (WINAPI *PFN_BExport)(BCRYPT_KEY_HANDLE, BCRYPT_KEY_HANDLE, LPCWSTR, PUCHAR, ULONG, ULONG *, ULONG);
typedef NTSTATUS (WINAPI *PFN_BImportPair)(BCRYPT_ALG_HANDLE, BCRYPT_KEY_HANDLE, LPCWSTR, BCRYPT_KEY_HANDLE *, PUCHAR, ULONG, ULONG);
typedef NTSTATUS (WINAPI *PFN_BSign)(BCRYPT_KEY_HANDLE, void *, PUCHAR, ULONG, PUCHAR, ULONG, ULONG *, ULONG);
typedef NTSTATUS (WINAPI *PFN_BVerify)(BCRYPT_KEY_HANDLE, void *, PUCHAR, ULONG, PUCHAR, ULONG, ULONG);
typedef NTSTATUS (WINAPI *PFN_BAgree)(BCRYPT_KEY_HANDLE, BCRYPT_KEY_HANDLE, BCRYPT_SECRET_HANDLE *, ULONG);
typedef NTSTATUS (WINAPI *PFN_BDerive)(BCRYPT_SECRET_HANDLE, LPCWSTR, BCryptBufferDesc *, PUCHAR, ULONG, ULONG *, ULONG);
typedef NTSTATUS (WINAPI *PFN_BDestroy)(void *);
typedef NTSTATUS (WINAPI *PFN_BPbkdf2)(BCRYPT_ALG_HANDLE, PUCHAR, ULONG, PUCHAR, ULONG, ULONGLONG, PUCHAR, ULONG, ULONG);
typedef NTSTATUS (WINAPI *PFN_BGenSym)(BCRYPT_ALG_HANDLE, BCRYPT_KEY_HANDLE *, PUCHAR, ULONG, PUCHAR, ULONG, ULONG);
typedef NTSTATUS (WINAPI *PFN_BSetProp)(void *, LPCWSTR, PUCHAR, ULONG, ULONG);
typedef NTSTATUS (WINAPI *PFN_BKeyDeriv)(BCRYPT_KEY_HANDLE, BCryptBufferDesc *, PUCHAR, ULONG, ULONG *, ULONG);
typedef NTSTATUS (WINAPI *PFN_BEncrypt)(BCRYPT_KEY_HANDLE, PUCHAR, ULONG, void *, PUCHAR, ULONG, PUCHAR, ULONG, ULONG *, ULONG);

static struct {
    PFN_BOpen open; PFN_BClose close; PFN_BGenPair gen; PFN_BFinal fin; PFN_BExport exp; PFN_BImportPair imp; PFN_BSign sign;
    PFN_BVerify verify; PFN_BAgree agree; PFN_BDerive derive; PFN_BDestroy dkey, dsec; PFN_BPbkdf2 pbkdf2; PFN_BGenSym gensym;
    PFN_BSetProp setp; PFN_BKeyDeriv kderiv; PFN_BEncrypt enc;
} B;
/* 0 ECDSA_P256, 1 ECDSA_P384, 2 ECDH_P256, 3 HMAC-SHA1, 4 HMAC-SHA256, 5 HKDF, 6 AES */
static BCRYPT_ALG_HANDLE g_alg[7];
static NTSTATUS g_alg_st[7];

static int hexeq(const BYTE *p, const char *hex, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        unsigned v;
        if (sscanf(hex + 2 * i, "%2x", &v) != 1 || p[i] != (BYTE)v) return 0;
    }
    return 1;
}

/* SHA-256-sized digest stand-in: the signature APIs take any hash bytes of the right size */
static void fake_hash(BYTE *h, size_t n, uint32_t seed)
{
    for (size_t i = 0; i < n; i++) h[i] = (BYTE)(seed * 31u + (uint32_t)i * 7u);
}

static void fuzz_bcrypt_ecc(void)
{
    HMODULE m = LoadLibraryA("bcrypt.dll");
    static const WCHAR *const kAlg[7] = { L"ECDSA_P256", L"ECDSA_P384", L"ECDH_P256", L"SHA1", L"SHA256", L"HKDF", L"AES" };
    B.open = (PFN_BOpen)gp(m, "BCryptOpenAlgorithmProvider");
    B.close = (PFN_BClose)gp(m, "BCryptCloseAlgorithmProvider");
    B.gen = (PFN_BGenPair)gp(m, "BCryptGenerateKeyPair");
    B.fin = (PFN_BFinal)gp(m, "BCryptFinalizeKeyPair");
    B.exp = (PFN_BExport)gp(m, "BCryptExportKey");
    B.imp = (PFN_BImportPair)gp(m, "BCryptImportKeyPair");
    B.sign = (PFN_BSign)gp(m, "BCryptSignHash");
    B.verify = (PFN_BVerify)gp(m, "BCryptVerifySignature");
    B.agree = (PFN_BAgree)gp(m, "BCryptSecretAgreement");
    B.derive = (PFN_BDerive)gp(m, "BCryptDeriveKey");
    B.dkey = (PFN_BDestroy)gp(m, "BCryptDestroyKey");
    B.dsec = (PFN_BDestroy)gp(m, "BCryptDestroySecret");
    B.pbkdf2 = (PFN_BPbkdf2)gp(m, "BCryptDeriveKeyPBKDF2");
    B.gensym = (PFN_BGenSym)gp(m, "BCryptGenerateSymmetricKey");
    B.setp = (PFN_BSetProp)gp(m, "BCryptSetProperty");
    B.kderiv = (PFN_BKeyDeriv)gp(m, "BCryptKeyDerivation");
    B.enc = (PFN_BEncrypt)gp(m, "BCryptEncrypt");
    int ok = B.open && B.close && B.gen && B.fin && B.exp && B.imp && B.sign && B.verify && B.agree && B.derive && B.dkey &&
             B.dsec && B.pbkdf2 && B.gensym && B.setp && B.kderiv && B.enc;
    for (int i = 0; ok && i < 7; i++)
        g_alg_st[i] = B.open(&g_alg[i], kAlg[i], NULL, (i == 3 || i == 4) ? BCRYPT_ALG_HANDLE_HMAC_FLAG : 0);

    for (volatile int step = 0; step < 200; step++) {
        char k[40], val[112], e[16], ex[200];
        snprintf(k, sizeof(k), "fuzz.bcrypt_ecc.%03d", step);
        reseed(0x4243525950543638ULL, step);
        STEP_TRY
        uint32_t op = rng_u32(9);
        uint32_t ci = rng_u32(2);
        uint32_t sub = rng_u32(6);
        uint32_t hs = rng_u32(4);
        uint32_t seed = rng_u32(1000);
        uint32_t tb = rng_u32(96);
        uint32_t vi = rng_u32(4);
        static const int kNeed[9] = { 0, 0, 0, 2, 2, 3, 5, 6, 0 };
        int need = op == 3 || op == 4 ? 2 : op == 5 ? (vi & 1 ? 4 : 3) : kNeed[op] == 0 ? (int)ci : kNeed[op];
        if (!ok || !g_alg[need]) {
            snprintf(e, sizeof(e), "%08lX", (unsigned long)(ok ? (unsigned long)g_alg_st[need] : 0xFFFFFFFFul));
            emit(k, "noapi", e, "-");
            continue;
        }
        BCRYPT_ALG_HANDLE alg = g_alg[need];
        ULONG bits = ci ? 384 : 256, cb = 0;
        NTSTATUS st = 0;
        BCRYPT_KEY_HANDLE key = NULL, key2 = NULL;
        BYTE blob[512], hash[64], sig[256];
        memset(blob, 0, sizeof(blob)); memset(sig, 0, sizeof(sig));
        fake_hash(hash, sizeof(hash), seed);
        snprintf(ex, sizeof(ex), "-");

        if (op == 0) {
            /* key generation / finalisation misuse */
            static const ULONG kBits[6] = { 0, 255, 0, 0, 521, 0 };
            ULONG want = kBits[sub] ? kBits[sub] : bits;
            NTSTATUS sf = 0, sf2 = 0, ss = 0;
            st = B.gen(alg, &key, want, 0);
            if (key) {
                if (sub == 2) ss = B.sign(key, NULL, hash, 32, sig, sizeof(sig), &cb, 0);   /* before finalize */
                sf = B.fin(key, 0);
                sf2 = B.fin(key, 0);
            }
            snprintf(val, sizeof(val), "genpair:%u:%lu:%u", ci, (unsigned long)want, sub);
            snprintf(ex, sizeof(ex), "fin=%08lX:fin2=%08lX:early_sign=%08lX", (unsigned long)sf, (unsigned long)sf2, (unsigned long)ss);
        } else if (op == 1 || op == 2) {
            /* sign -> verify (exported/imported public key) -> tampered verify */
            static const ULONG kHl[4] = { 32, 20, 48, 0 };
            NTSTATUS sv = 0, sv2 = 0, sq = 0, se = 0, si = 0, sp = 0;
            ULONG need_sig = 0, bl = 0;
            st = B.gen(alg, &key, bits, 0);
            if (!st) st = B.fin(key, 0);
            if (!st) {
                sq = B.sign(key, NULL, hash, kHl[hs], NULL, 0, &need_sig, 0);      /* size query */
                st = B.sign(key, NULL, hash, kHl[hs], sig, op == 2 && sub == 0 ? 8 : sizeof(sig), &cb, 0);
            }
            if (!st) {
                se = B.exp(key, NULL, BCRYPT_ECCPUBLIC_BLOB, blob, sizeof(blob), &bl, 0);
                if (!se) si = B.imp(alg, NULL, BCRYPT_ECCPUBLIC_BLOB, &key2, blob, bl, 0);
                sv = B.verify(key2 ? key2 : key, NULL, hash, kHl[hs], sig, cb, 0);
                sig[tb % (cb ? cb : 1)] ^= (BYTE)(1u << (seed & 7));
                sv2 = B.verify(key, NULL, hash, kHl[hs], sig, cb, 0);
                if (op == 2) {
                    BCRYPT_KEY_HANDLE kt = NULL;
                    sp = B.imp(alg, NULL, BCRYPT_ECCPUBLIC_BLOB, &kt, blob, bl > 8 ? bl - 1 : bl, 0); /* truncated */
                    if (kt) B.dkey(kt);
                }
            }
            BCRYPT_ECCKEY_BLOB hdr;
            memcpy(&hdr, blob, sizeof(hdr));
            snprintf(val, sizeof(val), "sign:%u:%lu:%u", ci, (unsigned long)kHl[hs], op == 2 && sub == 0);
            snprintf(ex, sizeof(ex), "q=%08lX/%lu:sig=%lu:exp=%08lX/%lu:magic=%08lX/%lu:imp=%08lX:ver=%08lX:tamper=%08lX:trunc=%08lX",
                     (unsigned long)sq, (unsigned long)need_sig, (unsigned long)cb, (unsigned long)se, (unsigned long)bl,
                     (unsigned long)hdr.dwMagic, (unsigned long)hdr.cbKey, (unsigned long)si, (unsigned long)sv, (unsigned long)sv2,
                     (unsigned long)sp);
        } else if (op == 3) {
            /* two-party ECDH: both sides must derive the same key */
            static const WCHAR *const kHash[3] = { NULL, L"SHA256", L"SHA384" };
            BCRYPT_SECRET_HANDLE s1 = NULL, s2 = NULL;
            BYTE d1[64], d2[64];
            ULONG n1 = 0, n2 = 0;
            NTSTATUS sa = 0, sb = 0, sd2 = 0;
            BCryptBuffer bb;
            BCryptBufferDesc bd;
            const WCHAR *hn = kHash[sub % 3];
            bb.BufferType = KDF_HASH_ALGORITHM;
            bb.cbBuffer = hn ? (ULONG)((wcslen(hn) + 1) * sizeof(WCHAR)) : 0;
            bb.pvBuffer = (void *)hn;
            bd.ulVersion = BCRYPTBUFFER_VERSION; bd.cBuffers = 1; bd.pBuffers = &bb;
            memset(d1, 0, sizeof(d1)); memset(d2, 0xFF, sizeof(d2));
            st = B.gen(alg, &key, 256, 0);
            if (!st) st = B.fin(key, 0);
            if (!st) st = B.gen(alg, &key2, 256, 0);
            if (!st) st = B.fin(key2, 0);
            if (!st) { sa = B.agree(key, key2, &s1, 0); sb = B.agree(key2, key, &s2, 0); }
            if (s1 && s2) {
                st = B.derive(s1, BCRYPT_KDF_HASH, hn ? &bd : NULL, d1, sizeof(d1), &n1, 0);
                sd2 = B.derive(s2, BCRYPT_KDF_HASH, hn ? &bd : NULL, d2, sizeof(d2), &n2, 0);
            }
            if (s1) B.dsec(s1);
            if (s2) B.dsec(s2);
            snprintf(val, sizeof(val), "ecdh:%u", sub % 3);
            snprintf(ex, sizeof(ex), "agree=%08lX,%08lX:d2=%08lX:len=%lu,%lu:eq=%d", (unsigned long)sa, (unsigned long)sb,
                     (unsigned long)sd2, (unsigned long)n1, (unsigned long)n2, n1 == n2 && n1 && !memcmp(d1, d2, n1));
        } else if (op == 4) {
            /* ECC private blob export -> import -> ECDH with itself-derived public; plus wrong blob types */
            ULONG bl = 0, bl2 = 0;
            NTSTATUS sw = 0, si = 0, sp = 0;
            BCRYPT_SECRET_HANDLE s1 = NULL;
            st = B.gen(alg, &key, 256, 0);
            if (!st) st = B.fin(key, 0);
            if (!st) {
                st = B.exp(key, NULL, BCRYPT_ECCPRIVATE_BLOB, blob, sizeof(blob), &bl, 0);
                sw = B.exp(key, NULL, sub & 1 ? BCRYPT_RSAPUBLIC_BLOB : BCRYPT_ECCPRIVATE_BLOB, blob + 256, sub & 1 ? 256 : 8, &bl2, 0);
                if (!st) si = B.imp(alg, NULL, BCRYPT_ECCPRIVATE_BLOB, &key2, blob, bl, 0);
                if (key2) sp = B.agree(key2, key, &s1, 0);
                if (s1) B.dsec(s1);
            }
            BCRYPT_ECCKEY_BLOB hdr;
            memcpy(&hdr, blob, sizeof(hdr));
            snprintf(val, sizeof(val), "privblob:%u", sub & 1);
            snprintf(ex, sizeof(ex), "len=%lu:magic=%08lX/%lu:wrong=%08lX/%lu:imp=%08lX:agree=%08lX", (unsigned long)bl,
                     (unsigned long)hdr.dwMagic, (unsigned long)hdr.cbKey, (unsigned long)sw, (unsigned long)bl2, (unsigned long)si,
                     (unsigned long)sp);
        } else if (op == 5) {
            /* PBKDF2: RFC 6070 (HMAC-SHA1) and the SHA-256 analogue; vi bit 1 selects the iteration count */
            static const char *const kOut1[2] = { "0c60c80f961f0e71f3a9b524af6012062fe037a6", "ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957" };
            static const char *const kOut256[2] = { "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b",
                                                    "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43" };
            BYTE out[64];
            ULONG ol = vi & 1 ? 32 : 20;
            ULONGLONG it = (vi & 2) ? 2 : 1;
            memset(out, 0, sizeof(out));
            if (sub == 5) it = 0;   /* invalid iteration count */
            st = B.pbkdf2(alg, (PUCHAR)"password", 8, (PUCHAR)"salt", sub == 4 ? 0 : 4, it, out, ol, 0);
            int eq = !st && sub < 4 ? hexeq(out, vi & 1 ? kOut256[(vi >> 1) & 1] : kOut1[(vi >> 1) & 1], ol) : -1;
            snprintf(val, sizeof(val), "pbkdf2:%s:%lu:%u", vi & 1 ? "sha256" : "sha1", (unsigned long)it, sub >= 4 ? sub : 0);
            snprintf(ex, sizeof(ex), "eq=%d:h=%08X", eq, st ? 0 : fnv(out, ol));
        } else if (op == 6) {
            /* HKDF-SHA256, RFC 5869 test case 1 (L = 42) */
            static const char kOkm[] = "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865";
            BYTE ikm[22], salt[13], info[10], out[64];
            BCryptBuffer bb;
            BCryptBufferDesc bd;
            ULONG ol = 0;
            NTSTATUS s1 = 0, s2 = 0;
            memset(ikm, 0x0B, sizeof(ikm));
            for (int i = 0; i < 13; i++) salt[i] = (BYTE)i;
            for (int i = 0; i < 10; i++) info[i] = (BYTE)(0xF0 + i);
            memset(out, 0, sizeof(out));
            bb.BufferType = 0x14 /* KDF_HKDF_INFO */; bb.cbBuffer = sizeof(info); bb.pvBuffer = info;
            bd.ulVersion = BCRYPTBUFFER_VERSION; bd.cBuffers = 1; bd.pBuffers = &bb;
            st = B.gensym(alg, &key, NULL, 0, ikm, sizeof(ikm), 0);
            if (!st) s1 = B.setp(key, L"HkdfHashAlgorithm", (PUCHAR)(sub == 3 ? L"NOHASH" : L"SHA256"),
                                 (ULONG)((wcslen(sub == 3 ? L"NOHASH" : L"SHA256") + 1) * sizeof(WCHAR)), 0);
            if (!st && sub != 2) s2 = B.setp(key, L"HkdfSaltAndFinalize", salt, sizeof(salt), 0);
            if (!st) st = B.kderiv(key, &bd, out, 42, &ol, 0);
            snprintf(val, sizeof(val), "hkdf:%u", sub);
            snprintf(ex, sizeof(ex), "hash=%08lX:salt=%08lX:len=%lu:eq=%d", (unsigned long)s1, (unsigned long)s2, (unsigned long)ol,
                     !st && ol == 42 ? hexeq(out, kOkm, 42) : -1);
        } else if (op == 7) {
            /* AES-128-ECB FIPS-197 C.1 */
            BYTE kb[16], pt[16], ct[32];
            ULONG cl = 0;
            NTSTATUS sm;
            for (int i = 0; i < 16; i++) { kb[i] = (BYTE)i; pt[i] = (BYTE)(i * 0x11); }
            memset(ct, 0, sizeof(ct));
            st = B.gensym(alg, &key, NULL, 0, kb, sub == 5 ? 15 : 16, 0);
            sm = key ? B.setp(key, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_ECB, sizeof(BCRYPT_CHAIN_MODE_ECB), 0) : 0;
            if (!st) st = B.enc(key, pt, sub == 4 ? 15 : 16, NULL, NULL, 0, ct, sizeof(ct), &cl, 0);
            snprintf(val, sizeof(val), "aes:%u", sub);
            snprintf(ex, sizeof(ex), "mode=%08lX:len=%lu:eq=%d", (unsigned long)sm, (unsigned long)cl,
                     !st && cl == 16 ? hexeq(ct, "69c4e0d86a7b0430d8cdb78070b4c55a", 16) : -1);
        } else {
            /* provider misuse */
            BCRYPT_ALG_HANDLE t = NULL;
            NTSTATUS s2 = 0, s3 = 0;
            st = B.open(&t, sub & 1 ? L"ECDSA_P999" : L"ECDH_P384", NULL, sub & 2 ? 0x40000000 : 0);
            if (t) s2 = B.close(t, 0);
            s3 = B.close(NULL, 0);
            snprintf(val, sizeof(val), "provider:%u", sub & 3);
            snprintf(ex, sizeof(ex), "close=%08lX:closenull=%08lX", (unsigned long)s2, (unsigned long)s3);
        }
        if (key2) B.dkey(key2);
        if (key) B.dkey(key);
        snprintf(e, sizeof(e), "%08lX", (unsigned long)st);
        emit(k, val, e, ex);
        STEP_END(k)
    }
    for (int i = 0; i < 7; i++) if (g_alg[i]) { B.close(g_alg[i], 0); g_alg[i] = NULL; }
}

/* =========================================================================
 * DOMAIN 4: WaitOnAddress, barriers, InitOnce, SRW + condition variables (200 steps)
 * ========================================================================= */
typedef BOOL (WINAPI *PFN_WaitOnAddress)(volatile void *, void *, SIZE_T, DWORD);
typedef void (WINAPI *PFN_WakeByAddr)(void *);
typedef BOOL (WINAPI *PFN_InitBarrier)(void *, LONG, LONG);
typedef BOOL (WINAPI *PFN_EnterBarrier)(void *, DWORD);
typedef BOOL (WINAPI *PFN_DeleteBarrier)(void *);

static PFN_WaitOnAddress g_woa;
static PFN_WakeByAddr g_wbas, g_wbaa;
static PFN_EnterBarrier g_enterb;
static union { volatile uint64_t u64; volatile BYTE b[8]; } g_addr;
static volatile LONG g_flag, g_cb_calls, g_worker_ret;
static SRWLOCK g_srw = SRWLOCK_INIT, g_wlock = SRWLOCK_INIT;
static CONDITION_VARIABLE g_cv = CONDITION_VARIABLE_INIT;
static int g_srw_ex, g_srw_sh;          /* what this thread holds of g_srw (model) */
static union { BYTE raw[64]; void *align; } g_barrier;
static SIZE_T g_wsize;
static int g_wall;
static uint64_t g_wtarget;   /* not the thread parameter: 64-bit on i386 too */

static void addr_store(SIZE_T sz, uint64_t v)
{
    if (sz == 1) *(volatile BYTE *)&g_addr = (BYTE)v;
    else if (sz == 2) *(volatile USHORT *)&g_addr = (USHORT)v;
    else if (sz == 4) InterlockedExchange((volatile LONG *)&g_addr, (LONG)v);
    else g_addr.u64 = v;
}

static uint64_t addr_load(SIZE_T sz)
{
    if (sz == 1) return *(volatile BYTE *)&g_addr;
    if (sz == 2) return *(volatile USHORT *)&g_addr;
    if (sz == 4) return (uint32_t)*(volatile LONG *)&g_addr;
    return g_addr.u64;
}

static DWORD WINAPI worker_woa(void *p)
{
    (void)p;
    Sleep(2);
    addr_store(g_wsize, g_wtarget);
    if (g_wall) g_wbaa((void *)&g_addr); else g_wbas((void *)&g_addr);
    return 0;
}

static DWORD WINAPI worker_barrier(void *p)
{
    (void)p;
    g_worker_ret = g_enterb(g_barrier.raw, 0) ? 1 : 0;
    return 0;
}

static DWORD WINAPI worker_cv(void *p)
{
    AcquireSRWLockExclusive(&g_wlock);
    g_flag = (LONG)(ULONG_PTR)p;
    ReleaseSRWLockExclusive(&g_wlock);
    if ((ULONG_PTR)p & 1) WakeAllConditionVariable(&g_cv); else WakeConditionVariable(&g_cv);
    return 0;
}

static BOOL CALLBACK once_cb(PINIT_ONCE once, PVOID param, PVOID *ctx)
{
    (void)once;
    InterlockedIncrement(&g_cb_calls);
    if (ctx) *ctx = (void *)(ULONG_PTR)0x1230;   /* low INIT_ONCE_CTX_RESERVED_BITS clear */
    return (BOOL)(ULONG_PTR)param;
}

/* join with a bound: a hang becomes a logged "stuck" instead of a stalled pack */
static int join(HANDLE t)
{
    if (!t) return -1;
    DWORD w = WaitForSingleObject(t, 10000);
    CloseHandle(t);
    return w == WAIT_OBJECT_0 ? 1 : 0;
}

static void fuzz_k32_sync2(void)
{
    HMODULE ms = LoadLibraryA("api-ms-win-core-synch-l1-2-0.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    if (!ms) ms = LoadLibraryA("kernelbase.dll");
    g_woa = (PFN_WaitOnAddress)gp(ms, "WaitOnAddress");
    g_wbas = (PFN_WakeByAddr)gp(ms, "WakeByAddressSingle");
    g_wbaa = (PFN_WakeByAddr)gp(ms, "WakeByAddressAll");
    PFN_InitBarrier pInitB = (PFN_InitBarrier)gp(k32, "InitializeSynchronizationBarrier");
    PFN_DeleteBarrier pDelB = (PFN_DeleteBarrier)gp(k32, "DeleteSynchronizationBarrier");
    g_enterb = (PFN_EnterBarrier)gp(k32, "EnterSynchronizationBarrier");
    int okw = g_woa && g_wbas && g_wbaa;
    int okb = pInitB && pDelB && g_enterb;

    for (volatile int step = 0; step < 200; step++) {
        char k[40], val[112], e[16], ex[200];
        snprintf(k, sizeof(k), "fuzz.k32_sync2.%03d", step);
        reseed(0x53594E4332363844ULL, step);
        STEP_TRY
        static const SIZE_T kSz[5] = { 1, 2, 4, 8, 3 };
        uint32_t op = rng_u32(9);
        uint32_t si = rng_u32(5);
        uint32_t v = rng_u32(256);
        uint32_t sub = rng_u32(8);
        uint32_t sp = rng_u32(3);
        if ((op <= 1 && !okw) || (op == 2 && !okb)) { emit(k, "noapi", "0", "-"); continue; }
        long r = 0;
        DWORD gle = 0;
        snprintf(ex, sizeof(ex), "-");
        SetLastError(0);

        if (op == 0) {
            /* WaitOnAddress without a waker: unequal returns at once, equal times out (0 ms) */
            SIZE_T sz = kSz[si];
            uint64_t cur, cmp;
            g_addr.u64 = 0;
            addr_store(sz == 3 ? 4 : sz, 0x0101010101010101ULL * v);
            cur = addr_load(sz == 3 ? 4 : sz);
            cmp = sub & 1 ? cur : cur ^ 1;
            r = g_woa(&g_addr, &cmp, sz, 0);
            gle = GetLastError();
            g_wbas((void *)&g_addr);           /* no waiter: a no-op */
            g_wbaa((void *)&g_addr);
            snprintf(val, sizeof(val), "woa:%u:%s", (unsigned)sz, sub & 1 ? "equal" : "differ");
            if (sub == 6) { BYTE dummy = 0; r = g_woa(&g_addr, &dummy, 0, 0); gle = GetLastError(); snprintf(val, sizeof(val), "woa:size0"); }
        } else if (op == 1) {
            /* worker changes the value and wakes; the waiter loops until it sees the change */
            SIZE_T sz = kSz[si & 3];
            uint64_t undesired = 0;
            int loops = 0;
            g_addr.u64 = 0;
            g_wsize = sz;
            g_wall = (int)(sub & 1);
            uint64_t target = (uint64_t)(v | 1) * 0x0001000100010001ULL;
            if (sz < 8) target &= sz == 4 ? 0xFFFFFFFFull : sz == 2 ? 0xFFFFull : 0xFFull;
            g_wtarget = target;
            HANDLE t = CreateThread(NULL, 0, worker_woa, NULL, 0, NULL);
            while (t && addr_load(sz) == undesired && loops < 200) { g_woa(&g_addr, &undesired, sz, 1000); loops++; }
            r = join(t);
            snprintf(val, sizeof(val), "woa_wake:%u:%s", (unsigned)sz, g_wall ? "all" : "single");
            snprintf(ex, sizeof(ex), "seen=%d", addr_load(sz) == target);
        } else if (op == 2) {
            /* barriers: invalid counts, 1-thread (always serial) and 2-thread (exactly one serial) */
            static const LONG kCnt[4] = { 0, 1, 2, -1 };
            static const DWORD kBf[4] = { 0, 1 /* SPIN_ONLY */, 2 /* BLOCK_ONLY */, 4 /* NO_DELETE */ };
            LONG cnt = kCnt[sub & 3];
            memset(&g_barrier, 0, sizeof(g_barrier));
            r = pInitB(g_barrier.raw, cnt, sp == 2 ? -1 : (LONG)sp * 100);
            gle = GetLastError();
            int serial = -1, joined = -1;
            if (r && cnt == 1) serial = g_enterb(g_barrier.raw, kBf[(sub >> 2) & 1 ? 2 : 0]) ? 1 : 0;
            else if (r && cnt == 2) {
                g_worker_ret = -1;
                HANDLE t = CreateThread(NULL, 0, worker_barrier, NULL, 0, NULL);
                int mine = t ? (g_enterb(g_barrier.raw, kBf[(sub >> 2) & 1 ? 2 : 0]) ? 1 : 0) : 0;
                joined = join(t);
                serial = mine + (int)g_worker_ret;
            }
            BOOL d = r ? pDelB(g_barrier.raw) : -1;
            snprintf(val, sizeof(val), "barrier:%ld:%ld", (long)cnt, sp == 2 ? -1L : (long)sp * 100);
            snprintf(ex, sizeof(ex), "serial=%d:joined=%d:del=%d", serial, joined, d);
        } else if (op == 3) {
            /* InitOnceExecuteOnce: failure leaves it retryable, success runs the callback exactly once */
            INIT_ONCE once = INIT_ONCE_STATIC_INIT;
            void *ctx = NULL;
            BOOL r1, r2, r3;
            g_cb_calls = 0;
            r1 = InitOnceExecuteOnce(&once, once_cb, (void *)(ULONG_PTR)(sub & 1), &ctx);
            r2 = InitOnceExecuteOnce(&once, once_cb, (void *)(ULONG_PTR)1, &ctx);
            r3 = InitOnceExecuteOnce(&once, once_cb, (void *)(ULONG_PTR)0, sub & 2 ? NULL : &ctx);
            gle = GetLastError();
            r = r1;
            snprintf(val, sizeof(val), "execonce:%u", sub & 3);
            snprintf(ex, sizeof(ex), "r=%d,%d,%d:calls=%ld:ctx=%lX", r1, r2, r3, (long)g_cb_calls, (unsigned long)(ULONG_PTR)ctx);
        } else if (op == 4) {
            /* InitOnceBeginInitialize/Complete: sync and async, success, failure and misuse */
            INIT_ONCE once = INIT_ONCE_STATIC_INIT;
            BOOL pend = 9, pend2 = 9, c1, c2, chk;
            void *ctx = NULL;
            DWORD g1, g2, g3;
            DWORD fl = sub & 1 ? INIT_ONCE_ASYNC : 0;
            r = InitOnceBeginInitialize(&once, fl, &pend, &ctx);
            if (fl) InitOnceBeginInitialize(&once, INIT_ONCE_ASYNC, &pend2, &ctx);   /* async: may begin again */
            SetLastError(0);
            chk = InitOnceBeginInitialize(&once, INIT_ONCE_CHECK_ONLY, &pend2, &ctx);
            g1 = GetLastError();
            SetLastError(0);
            if (sub & 2) c1 = InitOnceComplete(&once, fl | INIT_ONCE_INIT_FAILED, NULL);   /* async + failed is invalid */
            else c1 = InitOnceComplete(&once, fl, (void *)(ULONG_PTR)(sub & 4 ? 0x1231 /* reserved bits */ : 0x4560));
            g2 = GetLastError();
            SetLastError(0);
            c2 = InitOnceComplete(&once, fl, (void *)(ULONG_PTR)0x7890);
            g3 = GetLastError();
            ctx = NULL;
            pend2 = 9;
            BOOL fin = InitOnceBeginInitialize(&once, INIT_ONCE_CHECK_ONLY, &pend2, &ctx);
            snprintf(val, sizeof(val), "begin:%s:%u", fl ? "async" : "sync", (sub >> 1) & 3);
            snprintf(ex, sizeof(ex), "pend=%d:chk=%d/%lu:c1=%d/%lu:c2=%d/%lu:fin=%d/%d/%lX", pend, chk, (unsigned long)g1, c1,
                     (unsigned long)g2, c2, (unsigned long)g3, fin, pend2, (unsigned long)(ULONG_PTR)ctx);
        } else if (op == 5) {
            /* SRW lock model: blocking acquires only when they cannot self-deadlock */
            BOOL t1 = 9, t2 = 9;
            if (sub < 2) {
                if (!g_srw_ex && !g_srw_sh) { AcquireSRWLockExclusive(&g_srw); g_srw_ex = 1; r = 1; }
                else if (g_srw_ex) { ReleaseSRWLockExclusive(&g_srw); g_srw_ex = 0; r = 2; }
                else { ReleaseSRWLockShared(&g_srw); g_srw_sh--; r = 3; }
            } else if (sub < 4) {
                if (!g_srw_ex && g_srw_sh < 3) { AcquireSRWLockShared(&g_srw); g_srw_sh++; r = 4; }
                else if (g_srw_sh) { ReleaseSRWLockShared(&g_srw); g_srw_sh--; r = 5; }
                else { ReleaseSRWLockExclusive(&g_srw); g_srw_ex = 0; r = 6; }
            } else {
                t1 = TryAcquireSRWLockExclusive(&g_srw);
                if (t1) ReleaseSRWLockExclusive(&g_srw);
                t2 = TryAcquireSRWLockShared(&g_srw);
                if (t2) ReleaseSRWLockShared(&g_srw);
                r = 7;
            }
            snprintf(val, sizeof(val), "srw:%u", sub);
            snprintf(ex, sizeof(ex), "try=%d,%d:ex=%d:sh=%d", t1, t2, g_srw_ex, g_srw_sh);
        } else if (op == 6) {
            /* SleepConditionVariableSRW with timeout 0: always times out, the lock is held again afterwards */
            BOOL sh = sub & 1;
            if (sh) AcquireSRWLockShared(&g_wlock); else AcquireSRWLockExclusive(&g_wlock);
            r = SleepConditionVariableSRW(&g_cv, &g_wlock, 0, sh ? CONDITION_VARIABLE_LOCKMODE_SHARED : 0);
            gle = GetLastError();
            BOOL got = sh ? TryAcquireSRWLockExclusive(&g_wlock) : TryAcquireSRWLockShared(&g_wlock);
            if (got) { if (sh) ReleaseSRWLockExclusive(&g_wlock); else ReleaseSRWLockShared(&g_wlock); }  /* not re-held: nothing else to release */
            else if (sh) ReleaseSRWLockShared(&g_wlock); else ReleaseSRWLockExclusive(&g_wlock);
            BOOL held = !got;
            snprintf(val, sizeof(val), "cv_timeout:%d", sh);
            snprintf(ex, sizeof(ex), "held=%d", held);
        } else if (op == 7) {
            /* worker sets a flag under the lock and wakes; the waiter loops on the predicate */
            int loops = 0;
            g_flag = 0;
            AcquireSRWLockExclusive(&g_wlock);
            HANDLE t = CreateThread(NULL, 0, worker_cv, (void *)(ULONG_PTR)(v + 1), 0, NULL);
            while (t && g_flag == 0 && loops < 50) { SleepConditionVariableSRW(&g_cv, &g_wlock, 1000, 0); loops++; }
            LONG f = g_flag;
            ReleaseSRWLockExclusive(&g_wlock);
            r = join(t);
            snprintf(val, sizeof(val), "cv_wake:%u", (v + 1) & 1);
            snprintf(ex, sizeof(ex), "flag=%ld", (long)f);
        } else {
            /* WaitOnAddress on an unaligned / odd size and a NULL compare buffer */
            uint32_t cmpv = 0;
            g_addr.u64 = 0;
            if (sub & 1) r = g_woa ? g_woa(&g_addr, &cmpv, 16, 0) : -1;
            else r = g_woa ? g_woa(&g_addr.b[1], &cmpv, 2, 0) : -1;   /* unaligned 2-byte compare */
            gle = GetLastError();
            snprintf(val, sizeof(val), "woa_odd:%s", sub & 1 ? "size16" : "unaligned");
        }
        snprintf(e, sizeof(e), "%lu", (unsigned long)gle);
        {
            size_t l = strlen(val);
            snprintf(val + l, sizeof(val) - l, "=%ld", r);
        }
        emit(k, val, e, ex);
        STEP_END(k)
    }
    while (g_srw_sh > 0) { ReleaseSRWLockShared(&g_srw); g_srw_sh--; }
    if (g_srw_ex) { ReleaseSRWLockExclusive(&g_srw); g_srw_ex = 0; }
}

/* =========================================================================
 * DOMAIN 5: SCM, environment blocks, power queries, privileges (200 steps)
 * ========================================================================= */
typedef void *(WINAPI *PFN_OpenSCM)(LPCWSTR, LPCWSTR, DWORD);
typedef void *(WINAPI *PFN_OpenSvc)(void *, LPCWSTR, DWORD);
typedef BOOL (WINAPI *PFN_QuerySvcEx)(void *, int, BYTE *, DWORD, DWORD *);
typedef BOOL (WINAPI *PFN_CloseSvc)(void *);
typedef BOOL (WINAPI *PFN_SvcName)(void *, LPCWSTR, LPWSTR, DWORD *);
typedef BOOL (WINAPI *PFN_LookupPrivValue)(LPCWSTR, LPCWSTR, LUID *);
typedef BOOL (WINAPI *PFN_LookupPrivName)(LPCWSTR, LUID *, LPWSTR, DWORD *);
typedef BOOL (WINAPI *PFN_CreateEnvBlock)(void **, HANDLE, BOOL);
typedef BOOL (WINAPI *PFN_DestroyEnvBlock)(void *);
typedef int (WINAPI *PFN_PlatRole)(void);
typedef int (WINAPI *PFN_PlatRoleEx)(ULONG);
typedef LONG (WINAPI *PFN_CallNtPower)(int, void *, ULONG, void *, ULONG);

static void *g_scm;

static void fuzz_adv_misc(void)
{
    HMODULE adv = LoadLibraryA("advapi32.dll");
    HMODULE ue = LoadLibraryA("userenv.dll");
    HMODULE pw = LoadLibraryA("powrprof.dll");
    PFN_OpenSCM pOpenScm = (PFN_OpenSCM)gp(adv, "OpenSCManagerW");
    PFN_OpenSvc pOpenSvc = (PFN_OpenSvc)gp(adv, "OpenServiceW");
    PFN_QuerySvcEx pQuery = (PFN_QuerySvcEx)gp(adv, "QueryServiceStatusEx");
    PFN_CloseSvc pClose = (PFN_CloseSvc)gp(adv, "CloseServiceHandle");
    PFN_SvcName pKeyName = (PFN_SvcName)gp(adv, "GetServiceKeyNameW");
    PFN_SvcName pDispName = (PFN_SvcName)gp(adv, "GetServiceDisplayNameW");
    PFN_LookupPrivValue pPrivVal = (PFN_LookupPrivValue)gp(adv, "LookupPrivilegeValueW");
    PFN_LookupPrivName pPrivName = (PFN_LookupPrivName)gp(adv, "LookupPrivilegeNameW");
    PFN_CreateEnvBlock pCreEnv = (PFN_CreateEnvBlock)gp(ue, "CreateEnvironmentBlock");
    PFN_DestroyEnvBlock pDesEnv = (PFN_DestroyEnvBlock)gp(ue, "DestroyEnvironmentBlock");
    PFN_PlatRole pRole = (PFN_PlatRole)gp(pw, "PowerDeterminePlatformRole");
    PFN_PlatRoleEx pRoleEx = (PFN_PlatRoleEx)gp(pw, "PowerDeterminePlatformRoleEx");
    PFN_CallNtPower pPower = (PFN_CallNtPower)gp(pw, "CallNtPowerInformation");
    int oks = pOpenScm && pOpenSvc && pQuery && pClose && pKeyName && pDispName;
    static const WCHAR *const kSvc[5] = { L"EventLog", L"RpcSs", L"tt68-no-such-service", L"", L"eventlog" };
    static const WCHAR *const kDisp[4] = { L"Windows Event Log", L"tt68 no such display", L"", L"EventLog" };
    static const WCHAR *const kPriv[6] = { L"SeShutdownPrivilege", L"SeDebugPrivilege", L"SeBackupPrivilege",
                                           L"SeBogusPrivilege", L"", L"seshutdownprivilege" };

    for (volatile int step = 0; step < 200; step++) {
        char k[40], val[112], e[16], ex[200];
        snprintf(k, sizeof(k), "fuzz.adv_misc.%03d", step);
        reseed(0x4144564D49534338ULL, step);
        STEP_TRY
        uint32_t op = rng_u32(9);
        uint32_t si = rng_u32(5);
        uint32_t sub = rng_u32(6);
        uint32_t cch = rng_u32(4);
        uint32_t pi = rng_u32(6);
        uint32_t lv = rng_u32(7);
        uint32_t luid = rng_u32(40);
        int need = op <= 3 ? oks : op == 4 ? pCreEnv && pDesEnv : op == 5 ? pRole && pRoleEx : op == 6 ? pPower != NULL
                 : pPrivVal && pPrivName;
        if (!need) { emit(k, "noapi", "0", "-"); continue; }
        if (op <= 3 && !g_scm) g_scm = pOpenScm(NULL, NULL, SC_MANAGER_CONNECT);
        long r = 0;
        DWORD gle = 0;
        snprintf(ex, sizeof(ex), "-");
        SetLastError(0);

        if (op <= 3 && !g_scm) {
            gle = GetLastError();
            snprintf(val, sizeof(val), "scm:open");
            r = -1;
        } else if (op == 0) {
            /* OpenServiceW + QueryServiceStatusEx: size probing, bad level, wrong handle kind */
            static const DWORD kBuf[3] = { 64, 8, 0 };
            BYTE buf[64];
            DWORD needed = 0xFFFF;
            void *svc = pOpenSvc(g_scm, kSvc[si], SERVICE_QUERY_STATUS);
            gle = GetLastError();
            r = svc != NULL;
            BOOL q = 9;
            DWORD qg = 0;
            if (svc) {
                SetLastError(0);
                if (sub == 5) q = pQuery(svc, 7 /* bad level */, buf, sizeof(buf), &needed);
                else q = pQuery(svc, 0 /* SC_STATUS_PROCESS_INFO */, buf, kBuf[sub % 3], &needed);
                qg = GetLastError();
                pClose(svc);
            }
            snprintf(val, sizeof(val), "opensvc:%u:%u", si, sub);
            snprintf(ex, sizeof(ex), "q=%d/%lu:need=%lu", q, (unsigned long)qg, (unsigned long)(q == 9 ? 0 : needed));
        } else if (op == 1) {
            BYTE buf[64];
            DWORD needed = 0;
            void *h = sub & 1 ? g_scm : (sub & 2 ? NULL : BOGUS_HANDLE);
            r = pQuery(h, 0, buf, sizeof(buf), &needed);
            gle = GetLastError();
            snprintf(val, sizeof(val), "querybad:%s", sub & 1 ? "scm" : sub & 2 ? "null" : "bogus");
        } else if (op == 2) {
            /* GetServiceKeyNameW / GetServiceDisplayNameW incl. size probing */
            static const DWORD kCch[4] = { 256, 1, 0, 9 };
            WCHAR buf[256];
            DWORD n = kCch[cch];
            memset(buf, 0, sizeof(buf));
            if (sub & 1) { r = pKeyName(g_scm, kDisp[si & 3], buf, &n); snprintf(val, sizeof(val), "keyname:%u:%lu", si & 3, (unsigned long)kCch[cch]); }
            else { r = pDispName(g_scm, kSvc[si], buf, &n); snprintf(val, sizeof(val), "dispname:%u:%lu", si, (unsigned long)kCch[cch]); }
            gle = GetLastError();
            snprintf(ex, sizeof(ex), "n=%lu:h=%08X", (unsigned long)n, r ? fnv_wn(buf, wcslen(buf)) : 0);
        } else if (op == 3) {
            /* close the SCM handle (reopened on demand) and misuse closes */
            BOOL c1 = pClose(sub & 1 ? NULL : BOGUS_HANDLE);
            DWORD g1 = GetLastError();
            SetLastError(0);
            r = sub >= 3 ? pClose(g_scm) : -1;
            gle = GetLastError();
            if (sub >= 3) g_scm = NULL;
            snprintf(val, sizeof(val), "closescm:%u", sub >= 3);
            snprintf(ex, sizeof(ex), "bad=%d/%lu", c1, (unsigned long)g1);
        } else if (op == 4) {
            /* environment blocks: contents are host-specific, only structure is logged */
            void *env = NULL;
            if (sub == 4) r = pCreEnv(NULL, NULL, FALSE);
            else r = pCreEnv(&env, sub == 3 ? BOGUS_HANDLE : NULL, sub & 1);
            gle = GetLastError();
            int has_root = -1, terminated = -1;
            if (r && env) {
                const WCHAR *p = (const WCHAR *)env;
                has_root = 0;
                for (int i = 0; i < 4096 && *p; i++) {
                    if (!_wcsnicmp(p, L"SystemRoot=", 11)) has_root = 1;
                    p += wcslen(p) + 1;
                }
                terminated = *p == 0;
            }
            BOOL d = env ? pDesEnv(env) : -1;
            BOOL dn = sub == 5 ? pDesEnv(NULL) : -1;
            snprintf(val, sizeof(val), "envblock:%u", sub);
            snprintf(ex, sizeof(ex), "root=%d:term=%d:destroy=%d:null=%d", has_root, terminated, d, dn);
        } else if (op == 5) {
            static const ULONG kRev[6] = { 1, 2, 0, 3, 99, 0xFFFFFFFF };
            int role = pRoleEx(kRev[sub]);
            int base = pRole();
            /* valid revisions report the host's role: log only that it is in range */
            r = kRev[sub] == 1 || kRev[sub] == 2 ? (role >= 0 && role < 9) : role;
            snprintf(val, sizeof(val), "platrole:%lu", (unsigned long)kRev[sub]);
            snprintf(ex, sizeof(ex), "base_inrange=%d", base >= 0 && base < 9);
        } else if (op == 6) {
            /* query-only levels: SystemPowerCapabilities 4, SystemBatteryState 5, ProcessorInformation 11,
             * SystemPowerInformation 12, LastWakeTime 14; 9999 is undefined. Contents are host data: status only. */
            static const int kLv[7] = { 4, 5, 11, 12, 14, 9999, 4 };
            static const ULONG kOl[4] = { 4096, 4, 0, 4096 };
            static BYTE out[4096];
            ULONG ol = kOl[cch];
            LONG st = pPower(kLv[lv], NULL, 0, cch == 2 ? NULL : out, ol);
            r = st;
            snprintf(val, sizeof(val), "power:%d:%lu", kLv[lv], (unsigned long)ol);
            snprintf(e, sizeof(e), "%08lX", (unsigned long)st);
            gle = (DWORD)st;
        } else {
            /* privilege name <-> LUID */
            static const DWORD kCch[4] = { 64, 1, 0, 20 };
            LUID l;
            WCHAR buf[64];
            DWORD n = kCch[cch];
            memset(&l, 0, sizeof(l));
            memset(buf, 0, sizeof(buf));
            if (op == 7) {
                r = pPrivVal(NULL, kPriv[pi], &l);
                gle = GetLastError();
                if (r) { SetLastError(0); BOOL b2 = pPrivName(NULL, &l, buf, &n);
                    snprintf(ex, sizeof(ex), "back=%d/%lu:n=%lu:h=%08X", b2, (unsigned long)GetLastError(), (unsigned long)n,
                             b2 ? fnv_wn(buf, wcslen(buf)) : 0); }
                snprintf(val, sizeof(val), "privval:%u:%lu", pi, (unsigned long)l.LowPart);
            } else {
                l.LowPart = luid; l.HighPart = luid == 39 ? 1 : 0;
                r = pPrivName(NULL, &l, buf, &n);
                gle = GetLastError();
                snprintf(val, sizeof(val), "privname:%u:%ld:%lu", luid, (long)l.HighPart, (unsigned long)kCch[cch]);
                snprintf(ex, sizeof(ex), "n=%lu:h=%08X", (unsigned long)n, r ? fnv_wn(buf, wcslen(buf)) : 0);
            }
        }
        if (op != 6) snprintf(e, sizeof(e), "%lu", (unsigned long)gle);
        {
            size_t l = strlen(val);
            snprintf(val + l, sizeof(val) - l, "=%ld", r);
        }
        emit(k, val, e, ex);
        STEP_END(k)
    }
    if (g_scm && pClose) pClose(g_scm);
    g_scm = NULL;
}

int main(void)
{
    typedef HRESULT (WINAPI *PFN_WerSetFlags)(DWORD);
    setvbuf(stdout, NULL, _IONBF, 0); /* a crash must never lose buffered rows */
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
    {
        PFN_WerSetFlags pWer = (PFN_WerSetFlags)gp(GetModuleHandleA("kernel32.dll"), "WerSetFlags");
        if (pWer) pWer(0x20 /* WER_FAULT_REPORTING_NO_UI */);
    }
#ifndef _MSC_VER
    AddVectoredExceptionHandler(1, step_veh);
#endif
    printf("# sweep68_oracle: 5 stateful richedit/httpapi/bcrypt/sync/advapi fuzzers x 200 steps = 1000 transitions\n");
    fuzz_richedit();
    fuzz_httpapi_url();
    fuzz_bcrypt_ecc();
    fuzz_k32_sync2();
    fuzz_adv_misc();
    fflush(stdout);
    return 0;
}
