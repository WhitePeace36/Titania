/*
 * sweep78_oracle.c - Sweep Pack 78: NtDll-Comp-Rtl/User32-Window-Prop/Kernel32-Sync-SRW-CV/Msvfw32-Msacm-Avi/
 *                    Crypt32-Pfx-Chain Fuzzer #44
 *
 * Five stateful domains (200 x 5 = 1,000 steps):
 *   1. fuzz.nt_comp_rtl  (200 steps): ntdll RtlGetCompressionWorkSpaceSize, RtlCompressBuffer + RtlDecompressBuffer(Ex)
 *                                     round trips over LZNT1/XPRESS/XPRESS_HUFF and invalid formats/short buffers,
 *                                     RtlDecompressFragment on the carried LZNT1 stream, corrupted streams, fixed
 *                                     hand-built LZNT1/XPRESS streams, RtlComputeCrc32 (incl. chaining), a carried
 *                                     RTL_BITMAP (Initialize/Set/Clear/FindClearBitsAndSet/FindSetBits/NumberOfSetBits/
 *                                     AreBitsSet/AreBitsClear). Compressed bytes and sizes are never logged (the
 *                                     encoder output is implementation specific), only statuses and round-trip results.
 *   2. fuzz.user_prop    (200 steps): user32 window properties (SetPropW/GetPropW/RemovePropW/EnumPropsExW with string
 *                                     and integer-atom keys) on two hidden windows, rectangle helpers, AdjustWindowRectEx
 *                                     (only DPI-independent relations are logged), Set/GetWindowLongPtrW(GWL_STYLE/
 *                                     GWL_EXSTYLE/GWLP_USERDATA/invalid index), DestroyWindow and stale handles
 *   3. fuzz.k32_srw_cv   (200 steps): kernel32 SRW locks (model-gated, never self-deadlocking), condition variables with
 *                                     0 ms timeouts and worker hand-offs, InitOnce (ExecuteOnce/BeginInitialize/
 *                                     Complete, sync and async), WaitOnAddress (mismatch, 0 ms, bad size, worker wake),
 *                                     InitializeCriticalSectionEx + TryEnterCriticalSection recursion
 *   4. fuzz.msacm_vfw    (200 steps): msacm32 acmGetVersion/acmMetrics (presence only), acmFormatSuggest on PCM formats,
 *                                     acmStreamOpen/Size/PrepareHeader/Convert/UnprepareHeader/Close PCM conversions,
 *                                     msvfw32 ICInfo/ICOpen with out-of-range indices and unknown handlers. Installed
 *                                     codec lists are never logged.
 *   5. fuzz.crypt_pfx    (200 steps): crypt32 memory stores holding two fixed self-signed DER certificates: add
 *                                     dispositions, CertSerializeCertificateStoreElement/CertAddSerializedElementToStore,
 *                                     CertSaveStore (AS_STORE/AS_PKCS7 to memory) reloaded into fresh stores with
 *                                     count + thumbprint checks, friendly-name/SHA-1/SHA-256 properties, PFXIsPFXBlob on
 *                                     an exported PFX and on empty/corrupt/non-PFX blobs
 *
 * Static imports: ONLY kernel32.dll + CRT (all other DLLs via LoadLibraryA/GetProcAddress). Every step reseeds from
 * (domain seed, step) and draws all random inputs before any API call. Domain state lives in statics (longjmp-safe).
 * A missing DLL or export logs "noapi" rows so the pack always emits exactly 1,000 rows. Only deterministic fields
 * are logged: never pointers, handles, PIDs, the current time, metrics or host settings.
 */

#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <mmsystem.h>
#include <wincrypt.h>
#include <setjmp.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>


static uint64_t g_rng = 0x5357373853574545ULL;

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

static uint32_t fnv(const void *p, size_t n) { return fnv_acc(2166136261u, p, n); }

/* Payload bytes come from a private LCG so they never consume g_rng after the API calls began. */
static void fill_bytes(BYTE *p, size_t n, uint32_t seed)
{
    uint32_t s = seed * 2654435761u + 12345u;
    for (size_t i = 0; i < n; i++) { s = s * 1103515245u + 12345u; p[i] = (BYTE)(s >> 16); }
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


static int sgn3(long long x) { return x < 0 ? -1 : x > 0; }

/* =========================================================================
 * DOMAIN 1: ntdll compression, CRC32 and bitmaps (200 steps)
 * ========================================================================= */
typedef LONG NTSTATUS_T;
typedef struct { ULONG SizeOfBitMap; ULONG *Buffer; } SW_BITMAP;
static NTSTATUS_T (WINAPI *p_RtlGetCompressionWorkSpaceSize)(USHORT, ULONG *, ULONG *);
static NTSTATUS_T (WINAPI *p_RtlCompressBuffer)(USHORT, BYTE *, ULONG, BYTE *, ULONG, ULONG, ULONG *, void *);
static NTSTATUS_T (WINAPI *p_RtlDecompressBuffer)(USHORT, BYTE *, ULONG, BYTE *, ULONG, ULONG *);
static NTSTATUS_T (WINAPI *p_RtlDecompressBufferEx)(USHORT, BYTE *, ULONG, BYTE *, ULONG, ULONG *, void *);
static NTSTATUS_T (WINAPI *p_RtlDecompressFragment)(USHORT, BYTE *, ULONG, BYTE *, ULONG, ULONG, ULONG *, void *);
static ULONG (WINAPI *p_RtlComputeCrc32)(ULONG, const BYTE *, INT);
static void (WINAPI *p_RtlInitializeBitMap)(SW_BITMAP *, ULONG *, ULONG);
static void (WINAPI *p_RtlSetBits)(SW_BITMAP *, ULONG, ULONG);
static void (WINAPI *p_RtlClearBits)(SW_BITMAP *, ULONG, ULONG);
static ULONG (WINAPI *p_RtlFindClearBitsAndSet)(SW_BITMAP *, ULONG, ULONG);
static ULONG (WINAPI *p_RtlFindSetBits)(SW_BITMAP *, ULONG, ULONG);
static ULONG (WINAPI *p_RtlNumberOfSetBits)(SW_BITMAP *);
static BOOLEAN (WINAPI *p_RtlAreBitsSet)(SW_BITMAP *, ULONG, ULONG);
static BOOLEAN (WINAPI *p_RtlAreBitsClear)(SW_BITMAP *, ULONG, ULONG);

#define CM_MAX 16384
static const ULONG kCmLen[6] = { 0, 1, 100, 4096, 5000, CM_MAX };
static const USHORT kCmFmt[8] = { 2, 3, 4, 0, 1, 5, 0x102, 0xFF }; /* LZNT1 XPRESS XPRESS_HUFF NONE DEFAULT bogus */
static const ULONG kBmSize[8] = { 0, 1, 31, 32, 33, 100, 255, 256 };
/* "ABCDABCDABCDABCD" as one compressed LZNT1 chunk (4 literals + 12-byte match at distance 4) and as plain
 * XPRESS (flag word, 4 literals, match token 0x001F, length nibble 2). */
static const BYTE kLznt1Vec[11] = { 0x06, 0xB0, 0x10, 'A', 'B', 'C', 'D', 0x09, 0x30, 0x00, 0x00 };
static const BYTE kXpressVec[11] = { 0xFF, 0xFF, 0xFF, 0x0F, 'A', 'B', 'C', 'D', 0x1F, 0x00, 0x02 };

static struct {
    BYTE src[CM_MAX], ref[CM_MAX], cmp[CM_MAX * 2 + 1024], out[CM_MAX + 64];
    BYTE *ws;
    ULONG wsn;
    USHORT cfmt;               /* carried stream: format, pattern, seed, length, compressed bytes */
    uint32_t cpat, cseed;
    ULONG clen, ccmp;
    BYTE carried[CM_MAX * 2 + 1024];
    ULONG bits[8];
    SW_BITMAP bm;
} S1;

static void cm_fill(BYTE *p, uint32_t pat, uint32_t seed, ULONG n)
{
    static const char kTxt[] = "The quick brown fox jumps over the lazy dog. ";
    if (pat == 0) { memset(p, 0, n); return; }
    if (pat == 2) { fill_bytes(p, n, seed); return; }
    for (ULONG i = 0; i < n; i++) p[i] = pat == 1 ? (BYTE)kTxt[(i + seed) % (sizeof(kTxt) - 1)] : (BYTE)(i / 37 + seed);
    if (pat == 3) fill_bytes(p + n / 2, n - n / 2, seed);
}

static uint32_t bm_hash(void)
{
    uint32_t h = 2166136261u;
    for (ULONG i = 0; i < S1.bm.SizeOfBitMap; i++) {
        BYTE b = (BYTE)((S1.bits[i / 32] >> (i % 32)) & 1);
        h = fnv_acc(h, &b, 1);
    }
    return h;
}

/* Decompress with the API the format needs: XPRESS_HUFF only decodes through the workspace variant. */
static NTSTATUS_T cm_decomp(USHORT fmt, BYTE *dst, ULONG dn, BYTE *src, ULONG sn, ULONG *fin, int ex)
{
    if (ex) return p_RtlDecompressBufferEx(fmt, dst, dn, src, sn, fin, S1.ws);
    return p_RtlDecompressBuffer(fmt, dst, dn, src, sn, fin);
}

static void comp_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    if (op == 0) {
        USHORT fmt = kCmFmt[b % 8];
        ULONG w1 = 0xA5A5, w2 = 0xA5A5;
        NTSTATUS_T st = p_RtlGetCompressionWorkSpaceSize(fmt, &w1, &w2);
        snprintf(v, vn, "wssize:%X:%08lX:%lu:%lu", fmt, H(st), H(w1), H(w2));
    } else if (op <= 2) {
        USHORT fmt = (USHORT)(kCmFmt[b % 3] | (c & 0x10 ? 0x100 : 0));
        if (c % 11 == 0) fmt = kCmFmt[3 + c % 5];
        uint32_t pat = a % 5;
        ULONG len = kCmLen[(a >> 4) % 6], dn = d % 6 == 0 ? 16 : len + len / 8 + 512, fin = 0xA5A5, fin2 = 0xA5A5;
        cm_fill(S1.src, pat, d, len);
        NTSTATUS_T st = p_RtlCompressBuffer(fmt, S1.src, len, S1.cmp, dn, 4096, &fin, S1.ws), s2 = -1;
        int same = -1;
        if (st >= 0 && fin <= dn) {
            if (st == 0) {
                S1.cfmt = (USHORT)(fmt & 0xFF); S1.cpat = pat; S1.cseed = d; S1.clen = len; S1.ccmp = fin;
                memcpy(S1.carried, S1.cmp, fin);
            }
            memset(S1.out, 0xEE, sizeof(S1.out));
            s2 = cm_decomp((USHORT)(fmt & 0xFF), S1.out, len, S1.cmp, fin, &fin2, (fmt & 0xFF) == 4);
            same = s2 == 0 && fin2 == len && !memcmp(S1.out, S1.src, len);
        }
        snprintf(v, vn, "comp:%X:%u:%lu:%lu:%08lX:%d:%08lX:%d", fmt, pat, H(len), H(dn), H(st),
                 st >= 0 ? sgn3((long long)fin - (long long)len) : -9, H(s2), same);
    } else if (op == 3) {
        if (!S1.ccmp) { snprintf(v, vn, "decomp:none"); return; }
        static const int kDiv[4] = { 1, 2, 0, -1 };
        int k = kDiv[b % 4];
        ULONG dn = k == 1 ? S1.clen : k == 2 ? S1.clen / 2 : k == 0 ? 1 : 0, fin = 0xA5A5;
        int ex = S1.cfmt == 4 && (c & 1);
        cm_fill(S1.ref, S1.cpat, S1.cseed, S1.clen);
        memset(S1.out, 0xEE, sizeof(S1.out));
        NTSTATUS_T st = cm_decomp(S1.cfmt, S1.out, dn, S1.carried, S1.ccmp, &fin, ex);
        ULONG n = fin < dn ? fin : dn;
        int pre = st >= 0 ? !memcmp(S1.out, S1.ref, n) : -1;
        snprintf(v, vn, "decomp:%X:%d:%lu:%lu:%08lX:%lu:%d", S1.cfmt, ex, H(S1.clen), H(dn), H(st), st >= 0 ? H(fin) : 0ul,
                 pre);
    } else if (op == 4) {
        if (!S1.ccmp) { snprintf(v, vn, "frag:none"); return; }
        static const ULONG kOut[3] = { 256, 4096, 100 };
        static const ULONG kOff[4] = { 0, 100, 4096, 5000 };
        ULONG on = kOut[b % 3], off = c % 5 == 4 ? S1.clen + 10 : kOff[c % 5], fin = 0xA5A5;
        cm_fill(S1.ref, S1.cpat, S1.cseed, S1.clen);
        memset(S1.out, 0xEE, sizeof(S1.out));
        NTSTATUS_T st = p_RtlDecompressFragment(S1.cfmt, S1.out, on, S1.carried, S1.ccmp, off, &fin, S1.ws);
        int pre = -1;
        if (st >= 0 && off <= S1.clen) {
            ULONG n = fin < on ? fin : on;
            if (n > S1.clen - off) n = S1.clen - off;
            pre = !memcmp(S1.out, S1.ref + off, n);
        }
        snprintf(v, vn, "frag:%X:%lu:%lu:%lu:%08lX:%lu:%d", S1.cfmt, H(S1.clen), H(on), H(off), H(st), st >= 0 ? H(fin) : 0ul,
                 pre);
    } else if (op == 5) {
        if (!S1.ccmp) { snprintf(v, vn, "corrupt:none"); return; }
        memcpy(S1.cmp, S1.carried, S1.ccmp);
        ULONG pos = b % S1.ccmp, n = c % 4 == 0 ? S1.ccmp / 2 : S1.ccmp, fin = 0xA5A5;
        S1.cmp[pos] ^= (BYTE)(d | 1);
        NTSTATUS_T st = cm_decomp(S1.cfmt, S1.out, CM_MAX, S1.cmp, n, &fin, S1.cfmt == 4);
        snprintf(v, vn, "corrupt:%X:%lu:%d:%08lX:%d", S1.cfmt, H(S1.clen), n != S1.ccmp, H(st), st >= 0 ? fin <= CM_MAX : -1);
    } else if (op == 6) {
        static const USHORT kVf[4] = { 2, 3, 0, 5 };
        uint32_t w = b % 2;
        USHORT fmt = c % 3 ? (USHORT)(w ? 3 : 2) : kVf[c % 4];
        static const ULONG kDn[4] = { 64, 16, 8, 0 };
        ULONG dn = kDn[d % 4], fin = 0xA5A5;
        memset(S1.out, 0xEE, 64);
        NTSTATUS_T st = p_RtlDecompressBuffer(fmt, S1.out, dn, (BYTE *)(w ? kXpressVec : kLznt1Vec), 11, &fin);
        ULONG n = fin < dn ? fin : dn;
        int okv = st >= 0 ? !memcmp(S1.out, "ABCDABCDABCDABCD", n < 16 ? n : 16) : -1;
        snprintf(v, vn, "vec:%u:%X:%lu:%08lX:%lu:%d", w, fmt, H(dn), H(st), st >= 0 ? H(fin) : 0ul, okv);
    } else if (op == 7) {
        static const BYTE kChk[9] = { '1', '2', '3', '4', '5', '6', '7', '8', '9' };
        ULONG len = kCmLen[b % 5], cut = len ? c % len : 0;
        ULONG init = d % 3 == 0 ? 0xFFFFFFFFu : d % 3 == 1 ? 0 : d;
        fill_bytes(S1.src, len, c);
        ULONG k = p_RtlComputeCrc32(0, kChk, 9);
        ULONG whole = p_RtlComputeCrc32(init, S1.src, (INT)len);
        ULONG part = p_RtlComputeCrc32(p_RtlComputeCrc32(init, S1.src, (INT)cut), S1.src + cut, (INT)(len - cut));
        ULONG none = p_RtlComputeCrc32(init, NULL, 0);
        snprintf(v, vn, "crc:%08lX:%lu:%08lX:%08lX:%d:%08lX", H(k), H(len), H(init), H(whole), whole == part, H(none));
    } else if (op == 8) {
        ULONG sz = kBmSize[b % 8];
        p_RtlInitializeBitMap(&S1.bm, S1.bits, sz);
        if (c & 1) p_RtlClearBits(&S1.bm, 0, sz);
        snprintf(v, vn, "bminit:%lu:%u:%lu:%08X", H(sz), c & 1, H(p_RtlNumberOfSetBits(&S1.bm)), bm_hash());
    } else if (op <= 10) {
        /* Set/Clear never validate the range: keep it inside the map. */
        ULONG sz = S1.bm.SizeOfBitMap, st = b % (sz + 1), n = c % (sz - st + 1);
        if (op == 9) p_RtlSetBits(&S1.bm, st, n); else p_RtlClearBits(&S1.bm, st, n);
        snprintf(v, vn, "%s:%lu:%lu:%lu:%lu:%08X", op == 9 ? "bmset" : "bmclr", H(sz), H(st), H(n),
                 H(p_RtlNumberOfSetBits(&S1.bm)), bm_hash());
    } else if (op == 11) {
        ULONG sz = S1.bm.SizeOfBitMap, n = c % 40, hint = d % (sz + 8);
        ULONG r = b & 1 ? p_RtlFindClearBitsAndSet(&S1.bm, n, hint) : p_RtlFindSetBits(&S1.bm, n, hint);
        snprintf(v, vn, "bmfind:%u:%lu:%lu:%lu:%ld:%lu:%08X", b & 1, H(sz), H(n), H(hint), (long)r,
                 H(p_RtlNumberOfSetBits(&S1.bm)), bm_hash());
    } else {
        ULONG sz = S1.bm.SizeOfBitMap, st = b % (sz + 4), n = c % 12 == 0 ? 0 : c % (sz + 4);
        BOOLEAN s1 = p_RtlAreBitsSet(&S1.bm, st, n), c1 = p_RtlAreBitsClear(&S1.bm, st, n);
        snprintf(v, vn, "bmare:%lu:%lu:%lu:%d:%d", H(sz), H(st), H(n), s1, c1);
    }
}

static void fuzz_nt_comp_rtl(void)
{
    const uint64_t seed = 0x4E54434F4D503738ULL;
    HMODULE m = GetModuleHandleA("ntdll.dll");
    LOAD(m, RtlGetCompressionWorkSpaceSize); LOAD(m, RtlCompressBuffer); LOAD(m, RtlDecompressBuffer);
    LOAD(m, RtlDecompressBufferEx); LOAD(m, RtlDecompressFragment); LOAD(m, RtlComputeCrc32); LOAD(m, RtlInitializeBitMap);
    LOAD(m, RtlSetBits); LOAD(m, RtlClearBits); LOAD(m, RtlFindClearBitsAndSet); LOAD(m, RtlFindSetBits);
    LOAD(m, RtlNumberOfSetBits); LOAD(m, RtlAreBitsSet); LOAD(m, RtlAreBitsClear);
    int ok = p_RtlGetCompressionWorkSpaceSize && p_RtlCompressBuffer && p_RtlDecompressBuffer && p_RtlDecompressBufferEx &&
             p_RtlDecompressFragment && p_RtlComputeCrc32 && p_RtlInitializeBitMap && p_RtlSetBits && p_RtlClearBits &&
             p_RtlFindClearBitsAndSet && p_RtlFindSetBits && p_RtlNumberOfSetBits && p_RtlAreBitsSet && p_RtlAreBitsClear;
    memset(&S1, 0, sizeof(S1));
    if (ok) {
        /* One workspace large enough for every format and engine. */
        for (int i = 0; i < 6; i++) {
            ULONG w1 = 0, w2 = 0;
            if (p_RtlGetCompressionWorkSpaceSize((USHORT)(kCmFmt[i % 3] | (i < 3 ? 0x100 : 0)), &w1, &w2) >= 0) {
                if (w1 > S1.wsn) S1.wsn = w1;
                if (w2 > S1.wsn) S1.wsn = w2;
            }
        }
        S1.ws = S1.wsn && S1.wsn < (64u << 20) ? (BYTE *)HeapAlloc(GetProcessHeap(), 0, S1.wsn) : NULL;
        ok = S1.ws != NULL;
        p_RtlInitializeBitMap(&S1.bm, S1.bits, 100);
    }

    for (volatile int step = 0; step < 200; step++) {
        char k[40], v[200];
        snprintf(k, sizeof(k), "fuzz.nt_comp_rtl.%03d", step);
        step_seed(seed, step);
        uint32_t op = rng_u32(13), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536), d = rng_u32(65536);
        STEP_TRY
        if (!ok) { emit(k, "noapi", "0", "-"); continue; }
        comp_step(op, a, b, c, d, v, sizeof(v));
        emit(k, v, "0", "-");
        STEP_END(k)
    }
    if (S1.ws) HeapFree(GetProcessHeap(), 0, S1.ws);
}

/* =========================================================================
 * DOMAIN 2: user32 window properties, rectangles, AdjustWindowRectEx, window longs (200 steps)
 * ========================================================================= */
typedef BOOL (CALLBACK *SW_PROPENUMEX)(HWND, LPWSTR, HANDLE, ULONG_PTR);
static ATOM (WINAPI *p_RegisterClassW)(const WNDCLASSW *);
static BOOL (WINAPI *p_UnregisterClassW)(LPCWSTR, HINSTANCE);
static HWND (WINAPI *p_CreateWindowExW)(DWORD, LPCWSTR, LPCWSTR, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, LPVOID);
static BOOL (WINAPI *p_DestroyWindow)(HWND);
static BOOL (WINAPI *p_SetPropW)(HWND, LPCWSTR, HANDLE);
static HANDLE (WINAPI *p_GetPropW)(HWND, LPCWSTR);
static HANDLE (WINAPI *p_RemovePropW)(HWND, LPCWSTR);
static int (WINAPI *p_EnumPropsExW)(HWND, SW_PROPENUMEX, LPARAM);
static BOOL (WINAPI *p_SetRect)(RECT *, int, int, int, int);
static BOOL (WINAPI *p_OffsetRect)(RECT *, int, int);
static BOOL (WINAPI *p_InflateRect)(RECT *, int, int);
static BOOL (WINAPI *p_IntersectRect)(RECT *, const RECT *, const RECT *);
static BOOL (WINAPI *p_UnionRect)(RECT *, const RECT *, const RECT *);
static BOOL (WINAPI *p_SubtractRect)(RECT *, const RECT *, const RECT *);
static BOOL (WINAPI *p_EqualRect)(const RECT *, const RECT *);
static BOOL (WINAPI *p_IsRectEmpty)(const RECT *);
static BOOL (WINAPI *p_PtInRect)(const RECT *, POINT);
static BOOL (WINAPI *p_CopyRect)(RECT *, const RECT *);
static BOOL (WINAPI *p_AdjustWindowRectEx)(RECT *, DWORD, BOOL, DWORD);
static LONG_PTR (WINAPI *p_SetWindowLongPtrW)(HWND, int, LONG_PTR);
static LONG_PTR (WINAPI *p_GetWindowLongPtrW)(HWND, int);

/* Integer atoms are keys too; 0 is invalid. */
static const WCHAR *const kPropKey[7] = { L"SW78.Alpha", L"sw78.beta", L"SW78.Gamma", L"",
                                          (const WCHAR *)(ULONG_PTR)0x1234, (const WCHAR *)(ULONG_PTR)0x0001,
                                          (const WCHAR *)(ULONG_PTR)0xBFFF };
static const DWORD kAwStyle[8] = { WS_OVERLAPPEDWINDOW, WS_POPUP, WS_POPUP | WS_BORDER, WS_CAPTION, WS_CHILD, WS_DLGFRAME,
                                   WS_THICKFRAME, WS_POPUP | WS_CAPTION | WS_SYSMENU };
static const DWORD kAwEx[4] = { 0, WS_EX_CLIENTEDGE, WS_EX_TOOLWINDOW, WS_EX_DLGMODALFRAME };
static const DWORD kStyleBits[10] = { WS_BORDER, WS_DLGFRAME, WS_SYSMENU, WS_THICKFRAME, WS_MINIMIZEBOX, WS_MAXIMIZEBOX,
                                      WS_CLIPCHILDREN, WS_CLIPSIBLINGS, WS_DISABLED, WS_POPUP };
static const DWORD kExBits[8] = { WS_EX_TOOLWINDOW, WS_EX_TOPMOST, WS_EX_LAYERED, WS_EX_TRANSPARENT, WS_EX_APPWINDOW,
                                  WS_EX_NOACTIVATE, WS_EX_ACCEPTFILES, WS_EX_CONTEXTHELP };

static struct {
    HWND w[2];
    HWND stale;               /* a destroyed window: its handle must stay invalid */
    RECT r[3];
    HINSTANCE inst;
} S2;
static int g_enum_n;
static uint32_t g_enum_h;

static int key_index(const WCHAR *k)
{
    for (int i = 0; i < 7; i++) {
        if (i < 4 ? (((ULONG_PTR)k >> 16) != 0 && !_wcsicmp(k, kPropKey[i])) : k == kPropKey[i]) return i;
    }
    return -1;
}

/* Only the pack's own keys count: Windows may attach system properties to any window. */
static BOOL CALLBACK prop_enum(HWND w, LPWSTR key, HANDLE val, ULONG_PTR lp)
{
    (void)w;
    (void)lp;
    int i = key_index(key);
    if (i >= 0) {
        uint32_t e = (uint32_t)i << 24 ^ (uint32_t)(ULONG_PTR)val;
        g_enum_n++;
        g_enum_h ^= e * 2654435761u;
    }
    return TRUE;
}

static void rect_s(char *o, size_t n, const RECT *r) { snprintf(o, n, "%ld,%ld,%ld,%ld", r->left, r->top, r->right, r->bottom); }

static HWND up_wnd(void)
{
    return p_CreateWindowExW(0, L"SW78PropWnd", L"sw78", WS_OVERLAPPEDWINDOW, 10, 10, 120, 90, NULL, NULL, S2.inst, NULL);
}

static void prop_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    uint32_t wi = a & 1;
    HWND w = d % 23 == 0 && S2.stale ? S2.stale : S2.w[wi];
    int stale = w == S2.stale && w;
    if (op <= 2) {
        const WCHAR *key = kPropKey[b % 7];
        HANDLE val = (HANDLE)(ULONG_PTR)(c + 1);
        SetLastError(0);
        BOOL r = p_SetPropW(w, key, val);
        DWORD e = r ? 0 : GetLastError();
        HANDLE got = p_GetPropW(w, key);
        snprintf(v, vn, "setprop:%u:%d:%u:%d:%lu:%lu", wi, stale, b % 7, r, H(e), H((ULONG_PTR)got));
    } else if (op == 3) {
        const WCHAR *key = kPropKey[b % 7];
        HANDLE r = p_RemovePropW(w, key), again = p_GetPropW(w, key);
        snprintf(v, vn, "rmprop:%u:%d:%u:%lu:%lu", wi, stale, b % 7, H((ULONG_PTR)r), H((ULONG_PTR)again));
    } else if (op == 4) {
        g_enum_n = 0;
        g_enum_h = 0;
        p_EnumPropsExW(w, prop_enum, (LPARAM)c); /* its return depends on system properties too: not logged */
        snprintf(v, vn, "enumprop:%u:%d:%d:%08X", wi, stale, g_enum_n, g_enum_h);
    } else if (op == 5) {
        /* Rect algebra on three carried rectangles. */
        RECT *x = &S2.r[b % 3], *y = &S2.r[c % 3], o;
        char s1[48], s2[48];
        uint32_t w2 = d % 6;
        int r;
        memset(&o, 0x5A, sizeof(o));
        if (w2 == 0) r = p_IntersectRect(&o, x, y);
        else if (w2 == 1) r = p_UnionRect(&o, x, y);
        else if (w2 == 2) r = p_SubtractRect(&o, x, y);
        else if (w2 == 3) r = p_CopyRect(&o, x);
        else if (w2 == 4) r = p_IntersectRect(&o, x, x);
        else r = p_SubtractRect(&o, x, x);
        rect_s(s1, sizeof(s1), &o);
        if (r && w2 < 4) S2.r[(b + 1) % 3] = o;
        rect_s(s2, sizeof(s2), x);
        snprintf(v, vn, "rectop:%u:%u:%u:%d:%s:%s:%d:%d", b % 3, c % 3, w2, r, s1, s2, p_EqualRect(x, y), p_IsRectEmpty(&o));
    } else if (op == 6) {
        RECT *x = &S2.r[b % 3];
        int dx = (int)(c % 61) - 30, dy = (int)(d % 61) - 30;
        uint32_t w2 = (c >> 8) % 3;
        BOOL r;
        if (w2 == 0) r = p_SetRect(x, dx, dy, dx + (int)(d % 50), dy + (int)(c % 40));
        else if (w2 == 1) r = p_OffsetRect(x, dx, dy);
        else r = p_InflateRect(x, dx / 3, dy / 3);
        POINT pt = { (LONG)(b % 40) - 10, (LONG)(d % 40) - 10 };
        char s1[48];
        rect_s(s1, sizeof(s1), x);
        snprintf(v, vn, "rectmod:%u:%u:%d:%d:%d:%s:%ld,%ld:%d", b % 3, w2, dx, dy, r, s1, pt.x, pt.y, p_PtInRect(x, pt));
    } else if (op == 7) {
        /* Frame sizes follow DPI and theme: log only the shape of the adjustment. */
        DWORD st = kAwStyle[b % 8], ex = kAwEx[c % 4];
        RECT o = { 100, 100, 300, 250 }, r0 = o, r1 = o;
        BOOL a0 = p_AdjustWindowRectEx(&r0, st, FALSE, ex), a1 = p_AdjustWindowRectEx(&r1, st, TRUE, ex);
        snprintf(v, vn, "adjust:%08lX:%08lX:%d:%d:%d%d%d%d:%d:%d:%d:%d", H(st), H(ex), a0, a1, r0.left < o.left, r0.top < o.top,
                 r0.right > o.right, r0.bottom > o.bottom, o.left - r0.left == r0.right - o.right,
                 sgn3((long long)r0.top - r1.top), !memcmp(&r0, &o, sizeof(o)), r1.left == r0.left && r1.right == r0.right);
    } else if (op == 8 || op == 9) {
        int idx = op == 8 ? GWL_STYLE : GWL_EXSTYLE;
        LONG_PTR nv;
        if (op == 8) {
            DWORD s = WS_OVERLAPPED;
            for (int i = 0; i < 10; i++) if (c >> i & 1) s |= kStyleBits[i];
            nv = (LONG_PTR)s;
        } else {
            DWORD s = 0;
            for (int i = 0; i < 8; i++) if (c >> i & 1) s |= kExBits[i];
            nv = (LONG_PTR)s;
        }
        SetLastError(0);
        LONG_PTR prev = p_SetWindowLongPtrW(w, idx, nv);
        DWORD e = GetLastError();
        LONG_PTR now = p_GetWindowLongPtrW(w, idx);
        snprintf(v, vn, "%s:%u:%d:%08lX:%08lX:%lu:%08lX", op == 8 ? "style" : "exstyle", wi, stale, H((DWORD)nv), H((DWORD)prev),
                 H(prev ? 0 : e), H((DWORD)now));
    } else if (op == 10) {
        static const int kIdx[4] = { GWLP_USERDATA, GWLP_USERDATA, 64, -100 };
        int idx = kIdx[b % 4];
        LONG_PTR nv = (LONG_PTR)(c * 3 + 1);
        SetLastError(0);
        LONG_PTR prev = p_SetWindowLongPtrW(w, idx, nv);
        DWORD e = GetLastError();
        SetLastError(0);
        LONG_PTR now = p_GetWindowLongPtrW(w, idx);
        DWORD e2 = GetLastError();
        snprintf(v, vn, "userdata:%u:%d:%d:%lu:%lu:%lu:%lu", wi, stale, idx, H((DWORD)prev), H(prev ? 0 : e), H((DWORD)now),
                 H(now ? 0 : e2));
    } else {
        /* Destroy and recreate a slot window; the old handle becomes the stale one. */
        BOOL r = p_DestroyWindow(S2.w[wi]);
        if (r) S2.stale = S2.w[wi];
        S2.w[wi] = up_wnd();
        g_enum_n = 0;
        g_enum_h = 0;
        p_EnumPropsExW(S2.w[wi], prop_enum, 0);
        SetLastError(0);
        BOOL r2 = p_DestroyWindow(S2.stale);
        snprintf(v, vn, "recreate:%u:%d:%d:%d:%d:%lu", wi, r, S2.w[wi] != NULL, g_enum_n, r2, H(r2 ? 0 : GetLastError()));
    }
}

static void fuzz_user_prop(void)
{
    const uint64_t seed = 0x5553525052503738ULL;
    HMODULE m = LoadLibraryA("user32.dll");
    LOAD(m, RegisterClassW); LOAD(m, UnregisterClassW); LOAD(m, CreateWindowExW); LOAD(m, DestroyWindow); LOAD(m, SetPropW);
    LOAD(m, GetPropW); LOAD(m, RemovePropW); LOAD(m, EnumPropsExW); LOAD(m, SetRect); LOAD(m, OffsetRect); LOAD(m, InflateRect);
    LOAD(m, IntersectRect); LOAD(m, UnionRect); LOAD(m, SubtractRect); LOAD(m, EqualRect); LOAD(m, IsRectEmpty);
    LOAD(m, PtInRect); LOAD(m, CopyRect); LOAD(m, AdjustWindowRectEx);
#ifdef _WIN64
    LOAD(m, SetWindowLongPtrW); LOAD(m, GetWindowLongPtrW);
#else
    { FARPROC f1 = m ? GetProcAddress(m, "SetWindowLongW") : NULL, f2 = m ? GetProcAddress(m, "GetWindowLongW") : NULL;
      memcpy(&p_SetWindowLongPtrW, &f1, sizeof(f1)); memcpy(&p_GetWindowLongPtrW, &f2, sizeof(f2)); }
#endif
    FARPROC defproc = m ? GetProcAddress(m, "DefWindowProcW") : NULL;
    int ok = p_RegisterClassW && p_UnregisterClassW && p_CreateWindowExW && p_DestroyWindow && p_SetPropW && p_GetPropW &&
             p_RemovePropW && p_EnumPropsExW && p_SetRect && p_OffsetRect && p_InflateRect && p_IntersectRect && p_UnionRect &&
             p_SubtractRect && p_EqualRect && p_IsRectEmpty && p_PtInRect && p_CopyRect && p_AdjustWindowRectEx &&
             p_SetWindowLongPtrW && p_GetWindowLongPtrW && defproc;
    memset(&S2, 0, sizeof(S2));
    S2.inst = GetModuleHandleW(NULL);
    WNDCLASSW wcl;
    memset(&wcl, 0, sizeof(wcl));
    wcl.lpszClassName = L"SW78PropWnd";
    wcl.hInstance = S2.inst;
    memcpy(&wcl.lpfnWndProc, &defproc, sizeof(defproc));
    if (ok) {
        p_RegisterClassW(&wcl);
        S2.w[0] = up_wnd();
        S2.w[1] = up_wnd();
        ok = S2.w[0] && S2.w[1];
        p_SetRect(&S2.r[0], 0, 0, 100, 50);
        p_SetRect(&S2.r[1], 50, 25, 150, 75);
        p_SetRect(&S2.r[2], -20, -10, 10, 5);
    }

    for (volatile int step = 0; step < 200; step++) {
        char k[40], v[200];
        snprintf(k, sizeof(k), "fuzz.user_prop.%03d", step);
        step_seed(seed, step);
        uint32_t op = rng_u32(12), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536), d = rng_u32(65536);
        STEP_TRY
        if (!ok) { emit(k, "noapi", "0", "-"); continue; }
        prop_step(op, a, b, c, d, v, sizeof(v));
        emit(k, v, "0", "-");
        STEP_END(k)
    }
    if (!p_DestroyWindow) return;
    for (int i = 0; i < 2; i++) {
        if (!S2.w[i]) continue;
        for (int j = 0; j < 7; j++) p_RemovePropW(S2.w[i], kPropKey[j]); /* props must be gone before destruction */
        p_DestroyWindow(S2.w[i]);
    }
    p_UnregisterClassW(wcl.lpszClassName, S2.inst);
}

/* =========================================================================
 * DOMAIN 3: kernel32 SRW locks, condition variables, InitOnce, WaitOnAddress, critical sections (200 steps)
 * ========================================================================= */
static BOOL (WINAPI *p_WaitOnAddress)(volatile void *, void *, SIZE_T, DWORD);
static void (WINAPI *p_WakeByAddressSingle)(void *);
static void (WINAPI *p_WakeByAddressAll)(void *);

static struct {
    SRWLOCK srw, hsrw;           /* model lock / hand-off lock */
    CONDITION_VARIABLE cv, hcv;
    CRITICAL_SECTION cs, hcs;
    int ex, sh;                  /* what this thread holds of srw (model) */
    int cs_depth;
    INIT_ONCE once;
    int once_st;                 /* 0 fresh, 1 sync pending (ours), 2 async pending, 3 done */
    union { volatile uint64_t u64; volatile BYTE b[8]; } addr;
} S3;
static volatile LONG g_flag, g_cb_calls, g_try_res;
static uint64_t g_wtarget;
static SIZE_T g_wsize;
static int g_wmode;

static void addr_store(SIZE_T sz, uint64_t v)
{
    if (sz == 1) *(volatile BYTE *)&S3.addr = (BYTE)v;
    else if (sz == 2) *(volatile USHORT *)&S3.addr = (USHORT)v;
    else if (sz == 4) InterlockedExchange((volatile LONG *)&S3.addr, (LONG)v);
    else S3.addr.u64 = v;
}

static uint64_t addr_load(SIZE_T sz)
{
    if (sz == 1) return *(volatile BYTE *)&S3.addr;
    if (sz == 2) return *(volatile USHORT *)&S3.addr;
    if (sz == 4) return (uint32_t)*(volatile LONG *)&S3.addr;
    return S3.addr.u64;
}

static DWORD WINAPI worker_woa(void *p)
{
    (void)p;
    addr_store(g_wsize, g_wtarget);
    if (g_wmode) p_WakeByAddressAll((void *)&S3.addr); else p_WakeByAddressSingle((void *)&S3.addr);
    return 0;
}

static DWORD WINAPI worker_cv(void *p)
{
    LONG val = (LONG)(ULONG_PTR)p;
    if (g_wmode & 2) { EnterCriticalSection(&S3.hcs); g_flag = val; LeaveCriticalSection(&S3.hcs); }
    else { AcquireSRWLockExclusive(&S3.hsrw); g_flag = val; ReleaseSRWLockExclusive(&S3.hsrw); }
    if (g_wmode & 1) WakeAllConditionVariable(&S3.hcv); else WakeConditionVariable(&S3.hcv);
    return 0;
}

static DWORD WINAPI worker_try(void *p)
{
    BOOL r = TryEnterCriticalSection((CRITICAL_SECTION *)p);
    if (r) LeaveCriticalSection((CRITICAL_SECTION *)p);
    g_try_res = r;
    return 0;
}

static BOOL CALLBACK once_cb(PINIT_ONCE once, PVOID param, PVOID *ctx)
{
    (void)once;
    InterlockedIncrement(&g_cb_calls);
    if (ctx) *ctx = (void *)(ULONG_PTR)0x1230; /* low INIT_ONCE_CTX_RESERVED_BITS clear */
    return (BOOL)(ULONG_PTR)param;
}

/* Join with a bound: a hang becomes a logged 0 instead of a stalled pack. */
static int join(HANDLE t)
{
    if (!t) return -1;
    DWORD w = WaitForSingleObject(t, 10000);
    CloseHandle(t);
    return w == WAIT_OBJECT_0;
}

static void sync_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    (void)a;
    if (op == 0) {
        int r1 = -1, r2 = -1;
        const char *what;
        if (!S3.ex && !S3.sh && (b & 1)) { AcquireSRWLockExclusive(&S3.srw); S3.ex = 1; what = "ex"; }
        else if (!S3.ex && S3.sh < 3) { AcquireSRWLockShared(&S3.srw); S3.sh++; what = "sh"; }
        else {
            /* Blocking would self-deadlock: the try variants must fail instead. */
            r1 = TryAcquireSRWLockExclusive(&S3.srw);
            r2 = S3.ex ? TryAcquireSRWLockShared(&S3.srw) : -1;
            if (r1 > 0) ReleaseSRWLockExclusive(&S3.srw); /* a wrongly granted lock is handed back at once */
            if (r2 > 0) ReleaseSRWLockShared(&S3.srw);
            what = "try";
        }
        snprintf(v, vn, "srwacq:%s:%d:%d:%d:%d", what, r1, r2, S3.ex, S3.sh);
    } else if (op == 1) {
        int r1 = -1, r2 = -1;
        /* Grants the model does not expect are released at once so the model never drifts. */
        if (b & 1) {
            r1 = TryAcquireSRWLockExclusive(&S3.srw);
            if (r1 && !S3.ex && !S3.sh) S3.ex = 1;
            else if (r1) ReleaseSRWLockExclusive(&S3.srw);
        }
        if (S3.sh < 3 && (b & 2)) {
            r2 = TryAcquireSRWLockShared(&S3.srw);
            if (r2 && !S3.ex) S3.sh++;
            else if (r2) ReleaseSRWLockShared(&S3.srw);
        }
        snprintf(v, vn, "srwtry:%u:%d:%d:%d:%d", b & 3, r1, r2, S3.ex, S3.sh);
    } else if (op == 2) {
        const char *what = "none";
        if (S3.ex) { ReleaseSRWLockExclusive(&S3.srw); S3.ex = 0; what = "ex"; }
        else if (S3.sh) { ReleaseSRWLockShared(&S3.srw); S3.sh--; what = "sh"; }
        BOOLEAN t = TryAcquireSRWLockExclusive(&S3.srw);
        if (t) ReleaseSRWLockExclusive(&S3.srw);
        snprintf(v, vn, "srwrel:%s:%d:%d:%d", what, S3.ex, S3.sh, t);
    } else if (op == 3) {
        DWORD to = b & 1, e;
        int took = 0;
        BOOL r;
        if (!S3.ex && !S3.sh) { AcquireSRWLockExclusive(&S3.srw); took = 1; }
        SetLastError(0);
        r = SleepConditionVariableSRW(&S3.cv, &S3.srw, to, S3.ex || took ? 0 : CONDITION_VARIABLE_LOCKMODE_SHARED);
        e = GetLastError();
        BOOLEAN held = !TryAcquireSRWLockShared(&S3.srw); /* the lock must be re-held after the timeout */
        if (!held) ReleaseSRWLockShared(&S3.srw);
        if (took) ReleaseSRWLockExclusive(&S3.srw);
        snprintf(v, vn, "cvsrw:%lu:%d:%d:%d:%lu:%d", H(to), S3.ex || took, took, r, H(r ? 0 : e), held || S3.sh);
    } else if (op == 4) {
        DWORD to = b & 1, e;
        EnterCriticalSection(&S3.cs);
        SetLastError(0);
        BOOL r = SleepConditionVariableCS(&S3.cv, &S3.cs, to);
        e = GetLastError();
        g_try_res = -1;
        HANDLE t = CreateThread(NULL, 0, worker_try, &S3.cs, 0, NULL);
        int j = join(t);
        LeaveCriticalSection(&S3.cs);
        if (c & 1) WakeAllConditionVariable(&S3.cv); else WakeConditionVariable(&S3.cv);
        snprintf(v, vn, "cvcs:%lu:%d:%lu:%d:%ld", H(to), r, H(r ? 0 : e), j, (long)g_try_res);
    } else if (op == 5) {
        /* Hand-off: a worker sets the flag under the lock and wakes; the waiter loops on the predicate. */
        LONG want = (LONG)(c % 1000) + 1;
        int loops = 0;
        g_wmode = (int)(b % 4);
        g_flag = 0;
        if (g_wmode & 2) EnterCriticalSection(&S3.hcs); else AcquireSRWLockExclusive(&S3.hsrw);
        HANDLE t = CreateThread(NULL, 0, worker_cv, (void *)(ULONG_PTR)want, 0, NULL);
        while (t && g_flag != want && loops < 50) {
            if (g_wmode & 2) SleepConditionVariableCS(&S3.hcv, &S3.hcs, 2000);
            else SleepConditionVariableSRW(&S3.hcv, &S3.hsrw, 2000, 0);
            loops++;
        }
        int seen = g_flag == want;
        if (g_wmode & 2) LeaveCriticalSection(&S3.hcs); else ReleaseSRWLockExclusive(&S3.hsrw);
        int j = join(t);
        snprintf(v, vn, "cvhand:%d:%d:%d", g_wmode, seen, j);
    } else if (op == 6) {
        void *ctx = NULL;
        LONG before = g_cb_calls;
        int param = c % 4 != 0;
        if (S3.once_st == 1 || S3.once_st == 2) {
            BOOL pend = 2;
            SetLastError(0);
            BOOL r = InitOnceBeginInitialize(&S3.once, INIT_ONCE_CHECK_ONLY, &pend, &ctx);
            snprintf(v, vn, "onceexec:busy:%d:%d:%d:%lu", S3.once_st, r, pend, H(r ? 0 : GetLastError()));
            return;
        }
        SetLastError(0);
        BOOL r = InitOnceExecuteOnce(&S3.once, once_cb, (void *)(ULONG_PTR)param, &ctx);
        DWORD e = r ? 0 : GetLastError();
        if (r) S3.once_st = 3;
        snprintf(v, vn, "onceexec:%d:%d:%d:%ld:%lX:%lu", S3.once_st, param, r, (long)(g_cb_calls - before),
                 H((ULONG_PTR)ctx), H(e));
    } else if (op == 7) {
        static const DWORD kFl[4] = { 0, INIT_ONCE_ASYNC, INIT_ONCE_CHECK_ONLY, INIT_ONCE_CHECK_ONLY | INIT_ONCE_ASYNC };
        DWORD fl = kFl[b % 4];
        /* Never block on our own pending initialisation. */
        if (S3.once_st == 1 && !(fl & INIT_ONCE_CHECK_ONLY)) fl = INIT_ONCE_CHECK_ONLY;
        if (S3.once_st == 2 && fl == 0) fl = INIT_ONCE_ASYNC;
        BOOL pend = 2;
        void *ctx = NULL;
        int pre = S3.once_st;
        SetLastError(0);
        BOOL r = InitOnceBeginInitialize(&S3.once, fl, &pend, &ctx);
        DWORD e = r ? 0 : GetLastError();
        if (r && pend == TRUE && !(fl & INIT_ONCE_CHECK_ONLY)) S3.once_st = fl & INIT_ONCE_ASYNC ? 2 : 1;
        else if (r && !pend) S3.once_st = 3;
        snprintf(v, vn, "oncebegin:%d:%lu:%d:%d:%lX:%lu:%d", pre, H(fl), r, r ? pend : 2, H((ULONG_PTR)ctx), H(e), S3.once_st);
    } else if (op == 8) {
        int pre = S3.once_st, misuse = 0;
        DWORD fl;
        if (pre == 1) fl = c & 1 ? INIT_ONCE_INIT_FAILED : 0;
        else if (pre == 2) fl = c % 3 == 0 ? INIT_ONCE_ASYNC | INIT_ONCE_INIT_FAILED : INIT_ONCE_ASYNC;
        else { fl = c & 1 ? INIT_ONCE_ASYNC : 0; misuse = 1; }
        if (pre == 1 && c % 5 == 0) { fl = INIT_ONCE_ASYNC; misuse = 1; } /* mode mismatch */
        void *ctx = (fl & INIT_ONCE_INIT_FAILED) ? NULL : (void *)(ULONG_PTR)(0x40 * (d % 64 + 1));
        SetLastError(0);
        BOOL r = InitOnceComplete(&S3.once, fl, ctx);
        DWORD e = r ? 0 : GetLastError();
        if (r) S3.once_st = fl & INIT_ONCE_INIT_FAILED ? 0 : 3;
        if (misuse || (!r && pre == 2 && (fl & INIT_ONCE_INIT_FAILED))) {
            /* Our model cannot follow an implementation through misuse: start over so nothing can block. */
            if (pre != 1 || r) { InitOnceInitialize(&S3.once); S3.once_st = 0; }
        }
        snprintf(v, vn, "oncedone:%d:%lu:%d:%lu:%d", pre, H(fl), r, H(e), S3.once_st);
    } else if (op == 9) {
        static const SIZE_T kSz[5] = { 1, 2, 4, 8, 3 };
        SIZE_T sz = kSz[b % 5];
        uint64_t cmp;
        S3.addr.u64 = 0;
        addr_store(sz == 3 ? 4 : sz, 0x0101010101010101ULL * (c % 256));
        cmp = addr_load(sz == 3 ? 4 : sz);
        if (!(d & 1)) cmp ^= 1;
        SetLastError(0);
        BOOL r = p_WaitOnAddress(&S3.addr, &cmp, sz, d & 2 ? 1 : 0);
        DWORD e = r ? 0 : GetLastError();
        p_WakeByAddressSingle((void *)&S3.addr); /* no waiter: no-ops */
        p_WakeByAddressAll((void *)&S3.addr);
        snprintf(v, vn, "woa:%u:%s:%d:%lu", (unsigned)sz, d & 1 ? "equal" : "differ", r, H(e));
    } else if (op == 10) {
        static const SIZE_T kSz[4] = { 1, 2, 4, 8 };
        SIZE_T sz = kSz[b % 4];
        uint64_t undesired = 0, target = (uint64_t)((c % 255) | 1) * 0x0001000100010001ULL;
        if (sz < 8) target &= sz == 4 ? 0xFFFFFFFFull : sz == 2 ? 0xFFFFull : 0xFFull;
        int loops = 0;
        S3.addr.u64 = 0;
        g_wsize = sz;
        g_wmode = (int)(d & 1);
        g_wtarget = target;
        HANDLE t = CreateThread(NULL, 0, worker_woa, NULL, 0, NULL);
        while (t && addr_load(sz) == undesired && loops < 100) { p_WaitOnAddress(&S3.addr, &undesired, sz, 1000); loops++; }
        int j = join(t);
        snprintf(v, vn, "woawake:%u:%d:%d:%d", (unsigned)sz, g_wmode, addr_load(sz) == target, j);
    } else {
        static const DWORD kSpin[4] = { 0, 4000, 0x00FFFFFF, 0x01000000 };
        static const DWORD kCsFl[4] = { 0, CRITICAL_SECTION_NO_DEBUG_INFO, 0x10000000, 0x00000001 };
        CRITICAL_SECTION cs;
        DWORD sp = kSpin[b % 4], fl = kCsFl[c % 4];
        SetLastError(0);
        BOOL r = InitializeCriticalSectionEx(&cs, sp, fl);
        DWORD e = r ? 0 : GetLastError();
        int n = (int)(d % 3) + 1, got = 0, j = -1;
        g_try_res = -1;
        if (r) {
            for (int i = 0; i < n; i++) got += TryEnterCriticalSection(&cs) != 0;
            HANDLE t = CreateThread(NULL, 0, worker_try, &cs, 0, NULL); /* held here: the worker must fail */
            j = join(t);
            for (int i = 0; i < got; i++) LeaveCriticalSection(&cs);
            DeleteCriticalSection(&cs);
        }
        snprintf(v, vn, "csex:%08lX:%08lX:%d:%lu:%d:%d:%d:%ld", H(sp), H(fl), r, H(e), n, got, j, (long)g_try_res);
    }
}

static void fuzz_k32_srw_cv(void)
{
    const uint64_t seed = 0x5352574356373838ULL;
    HMODULE m = LoadLibraryA("api-ms-win-core-synch-l1-2-0.dll");
    if (!m) m = LoadLibraryA("kernelbase.dll");
    LOAD(m, WaitOnAddress); LOAD(m, WakeByAddressSingle); LOAD(m, WakeByAddressAll);
    int ok = p_WaitOnAddress && p_WakeByAddressSingle && p_WakeByAddressAll;
    memset(&S3, 0, sizeof(S3));
    InitializeSRWLock(&S3.srw);
    InitializeSRWLock(&S3.hsrw);
    InitializeConditionVariable(&S3.cv);
    InitializeConditionVariable(&S3.hcv);
    InitializeCriticalSection(&S3.cs);
    InitializeCriticalSection(&S3.hcs);
    InitOnceInitialize(&S3.once);

    for (volatile int step = 0; step < 200; step++) {
        char k[40], v[200];
        snprintf(k, sizeof(k), "fuzz.k32_srw_cv.%03d", step);
        step_seed(seed, step);
        uint32_t op = rng_u32(12), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536), d = rng_u32(65536);
        STEP_TRY
        if (!ok) { emit(k, "noapi", "0", "-"); continue; }
        sync_step(op, a, b, c, d, v, sizeof(v));
        emit(k, v, "0", "-");
        STEP_END(k)
    }
    if (S3.ex) ReleaseSRWLockExclusive(&S3.srw);
    for (; S3.sh > 0; S3.sh--) ReleaseSRWLockShared(&S3.srw);
    DeleteCriticalSection(&S3.cs);
    DeleteCriticalSection(&S3.hcs);
}

/* =========================================================================
 * DOMAIN 4: msacm32 PCM format suggestion + conversion streams, msvfw32 codec lookup errors (200 steps)
 * ========================================================================= */
#ifdef _WIN64
#define SW_DRVRESERVED 15
#else
#define SW_DRVRESERVED 10
#endif
#pragma pack(push, 1) /* msacm.h packs byte-wise: 124 bytes on x64, 84 on x86 */
typedef struct {
    DWORD cbStruct, fdwStatus;
    DWORD_PTR dwUser;
    BYTE *pbSrc;
    DWORD cbSrcLength, cbSrcLengthUsed;
    DWORD_PTR dwSrcUser;
    BYTE *pbDst;
    DWORD cbDstLength, cbDstLengthUsed;
    DWORD_PTR dwDstUser;
    DWORD dwReservedDriver[SW_DRVRESERVED];
} SW_ACMHDR;
#pragma pack(pop)
typedef struct {
    DWORD dwSize, fccType, fccHandler, dwFlags, dwVersion, dwVersionICM;
    WCHAR szName[16], szDescription[128], szDriver[128];
} SW_ICINFO;
typedef HANDLE SW_HACMSTREAM;

static DWORD (WINAPI *p_acmGetVersion)(void);
static MMRESULT (WINAPI *p_acmMetrics)(HANDLE, UINT, LPVOID);
static MMRESULT (WINAPI *p_acmFormatSuggest)(HANDLE, WAVEFORMATEX *, WAVEFORMATEX *, DWORD, DWORD);
static MMRESULT (WINAPI *p_acmStreamOpen)(SW_HACMSTREAM *, HANDLE, WAVEFORMATEX *, WAVEFORMATEX *, void *, DWORD_PTR,
                                          DWORD_PTR, DWORD);
static MMRESULT (WINAPI *p_acmStreamSize)(SW_HACMSTREAM, DWORD, DWORD *, DWORD);
static MMRESULT (WINAPI *p_acmStreamPrepareHeader)(SW_HACMSTREAM, SW_ACMHDR *, DWORD);
static MMRESULT (WINAPI *p_acmStreamConvert)(SW_HACMSTREAM, SW_ACMHDR *, DWORD);
static MMRESULT (WINAPI *p_acmStreamUnprepareHeader)(SW_HACMSTREAM, SW_ACMHDR *, DWORD);
static MMRESULT (WINAPI *p_acmStreamClose)(SW_HACMSTREAM, DWORD);
static BOOL (WINAPI *p_ICInfo)(DWORD, DWORD, SW_ICINFO *);
static HANDLE (WINAPI *p_ICOpen)(DWORD, DWORD, UINT);
static LRESULT (WINAPI *p_ICClose)(HANDLE);

#define ACM_METRIC_MAX_SIZE_FORMAT_ 50
#define ACM_FMTSUGGEST_TAG 0x00010000u
#define ACM_FMTSUGGEST_CH 0x00020000u
#define ACM_FMTSUGGEST_RATE 0x00040000u
#define ACM_FMTSUGGEST_BITS 0x00080000u
#define ACM_STREAMOPEN_QUERY 0x1u
#define ACM_STREAMOPEN_NONREALTIME 0x4u
#define ACM_CONVERT_BLOCKALIGN 0x4u
#define ACM_CONVERT_START 0x10u
#define ACM_CONVERT_END 0x20u
#define SW_FCC(a, b, c, d) ((DWORD)(BYTE)(a) | ((DWORD)(BYTE)(b) << 8) | ((DWORD)(BYTE)(c) << 16) | ((DWORD)(BYTE)(d) << 24))

static const DWORD kRate[5] = { 8000, 22050, 44100, 48000, 11025 };

static struct {
    SW_HACMSTREAM has;
    WAVEFORMATEX src, dst;
    int same_rate;
    BYTE in[8192], out[65536];
} S4;

/* PCM format i (rate, channels, bits); bad != 0 breaks one field. */
static void pcm_fmt(WAVEFORMATEX *w, uint32_t i, uint32_t bad)
{
    memset(w, 0, sizeof(*w));
    w->wFormatTag = WAVE_FORMAT_PCM;
    w->nSamplesPerSec = kRate[i % 5];
    w->nChannels = (WORD)(1 + (i / 5) % 2);
    w->wBitsPerSample = (WORD)((i / 10) % 2 ? 16 : 8);
    w->nBlockAlign = (WORD)(w->nChannels * w->wBitsPerSample / 8);
    w->nAvgBytesPerSec = w->nSamplesPerSec * w->nBlockAlign;
    if (bad == 1) w->nBlockAlign = 3;
    else if (bad == 2) w->wBitsPerSample = 12;
    else if (bad == 3) w->nChannels = 0;
    else if (bad == 4) w->wFormatTag = 0x7777;
    else if (bad == 5) w->nAvgBytesPerSec = 1;
}

static void acm_close(void)
{
    if (S4.has) p_acmStreamClose(S4.has, 0);
    S4.has = NULL;
}

static void acm_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    int fresh = !S4.has && op >= 5 && op <= 9; /* open a valid, non-query stream first */
    if (fresh) op = 3;
    if (op == 0) {
        DWORD ver = p_acmGetVersion(), mx = 0;
        MMRESULT r = p_acmMetrics(NULL, ACM_METRIC_MAX_SIZE_FORMAT_, &mx);
        MMRESULT rb = p_acmMetrics(NULL, 0x7777, &mx);
        snprintf(v, vn, "acmver:%d:%u:%d:%u", ver != 0, r, mx >= sizeof(WAVEFORMATEX), rb);
    } else if (op <= 2) {
        /* Always restricted to PCM: an open suggestion depends on the installed codecs. */
        static const DWORD kFl[5] = { ACM_FMTSUGGEST_TAG | ACM_FMTSUGGEST_CH | ACM_FMTSUGGEST_RATE | ACM_FMTSUGGEST_BITS,
                                      ACM_FMTSUGGEST_TAG, ACM_FMTSUGGEST_TAG | ACM_FMTSUGGEST_CH,
                                      ACM_FMTSUGGEST_TAG | ACM_FMTSUGGEST_RATE | ACM_FMTSUGGEST_BITS, 0x80000000u };
        WAVEFORMATEX src, dst;
        pcm_fmt(&src, b % 20, c % 7 == 0 ? 1 + d % 5 : 0);
        pcm_fmt(&dst, d % 20, 0);
        DWORD fl = kFl[c % 5], cb = c % 9 == 0 ? 8 : sizeof(dst);
        MMRESULT r = p_acmFormatSuggest(NULL, &src, &dst, cb, fl);
        snprintf(v, vn, "suggest:%u:%u:%u:%lX:%lu:%u:%u:%lu:%u:%u:%u:%lu", b % 20, c % 7 == 0 ? 1 + d % 5 : 0, d % 20, H(fl),
                 H(cb), r, dst.wFormatTag, H(dst.nSamplesPerSec), dst.nChannels, dst.wBitsPerSample, dst.nBlockAlign,
                 H(dst.nAvgBytesPerSec));
    } else if (op <= 4) {
        uint32_t si = b % 20, di = c % 20, bad = d % 8 == 0 && !fresh ? 1 + (d >> 3) % 5 : 0;
        if (d & 0x100) di = si % 5 + (di / 5) * 5; /* keep the rate: only channels/bits change */
        acm_close();
        pcm_fmt(&S4.src, si, bad);
        pcm_fmt(&S4.dst, di, 0);
        DWORD fl = ACM_STREAMOPEN_NONREALTIME | (d % 5 == 1 && !fresh ? ACM_STREAMOPEN_QUERY : 0);
        SW_HACMSTREAM h = NULL;
        MMRESULT r = p_acmStreamOpen(fl & ACM_STREAMOPEN_QUERY ? NULL : &h, NULL, &S4.src, &S4.dst, NULL, 0, 0, fl);
        if (r == 0 && h) S4.has = h;
        S4.same_rate = S4.src.nSamplesPerSec == S4.dst.nSamplesPerSec;
        snprintf(v, vn, "open:%u:%u:%u:%lX:%u:%d:%d", si, di, bad, H(fl), r, h != NULL, fresh);
    } else if (op == 5) {
        static const DWORD kIn[5] = { 0, 1, 4096, 8000, 3 };
        DWORD in = kIn[b % 5], out = 0xA5A5;
        MMRESULT r = S4.has ? p_acmStreamSize(S4.has, in, &out, c & 1) : 0xFFFF;
        snprintf(v, vn, "size:%lu:%u:%u:%lu", H(in), c & 1, r, H(out));
    } else if (op <= 8) {
        if (!S4.has) { snprintf(v, vn, "convert:nostream"); return; }
        static const DWORD kN[4] = { 4096, 1000, 8192, 2 };
        DWORD n = kN[b % 4] / S4.src.nBlockAlign * S4.src.nBlockAlign, need = 0;
        if (p_acmStreamSize(S4.has, n, &need, 0) || need > sizeof(S4.out)) need = sizeof(S4.out);
        for (DWORD i = 0; i < n; i++) S4.in[i] = (BYTE)(S4.src.wBitsPerSample == 8 ? 96 + (i * 7 + c) % 64 : i * 13 + c);
        memset(S4.out, 0xEE, need);
        SW_ACMHDR hdr;
        memset(&hdr, 0, sizeof(hdr));
        hdr.cbStruct = sizeof(hdr);
        hdr.pbSrc = S4.in;
        hdr.cbSrcLength = n;
        hdr.pbDst = S4.out;
        hdr.cbDstLength = d % 9 == 0 ? need / 4 : need;
        DWORD cf = (d & 1 ? ACM_CONVERT_BLOCKALIGN : 0) | (d & 2 ? ACM_CONVERT_START | ACM_CONVERT_END : 0);
        MMRESULT rp = p_acmStreamPrepareHeader(S4.has, &hdr, 0), rc = 0xFFFF, ru = 0xFFFF;
        if (rp == 0) {
            rc = p_acmStreamConvert(S4.has, &hdr, cf);
            ru = p_acmStreamUnprepareHeader(S4.has, &hdr, 0);
        }
        /* Resampled samples are filter specific: hash only rate-preserving conversions. */
        uint32_t h = rc == 0 && S4.same_rate && hdr.cbDstLengthUsed <= need ? fnv(S4.out, hdr.cbDstLengthUsed) : 0;
        snprintf(v, vn, "convert:%lu:%lu:%lX:%u:%u:%u:%lu:%lu:%d:%08X", H(n), H(hdr.cbDstLength), H(cf), rp, rc, ru,
                 H(hdr.cbSrcLengthUsed), H(S4.same_rate || rc ? hdr.cbDstLengthUsed : 0), S4.same_rate, h);
    } else if (op == 9) {
        uint32_t w = b % 3;
        MMRESULT r;
        if (w == 0) { r = S4.has ? p_acmStreamClose(S4.has, 0) : 0xFFFF; S4.has = NULL; }
        else if (w == 1) r = S4.has ? p_acmStreamClose(S4.has, 1) : 0xFFFF; /* fdwClose must be 0 */
        else {
            SW_ACMHDR hdr;
            memset(&hdr, 0, sizeof(hdr));
            hdr.cbStruct = (c & 1) ? 8 : sizeof(hdr);
            r = S4.has ? p_acmStreamConvert(S4.has, &hdr, 0) : 0xFFFF; /* unprepared header */
        }
        snprintf(v, vn, "close:%u:%u", w, r);
    } else {
        static const DWORD kType[3] = { SW_FCC('v', 'i', 'd', 'c'), SW_FCC('a', 'u', 'd', 'c'), SW_FCC('z', 'z', 'z', 'z') };
        static const DWORD kIdx[3] = { 0xFFFF, 0x7FFFFFFF, 5000 };
        DWORD ty = kType[b % 3];
        SW_ICINFO ii;
        memset(&ii, 0, sizeof(ii));
        ii.dwSize = sizeof(ii);
        BOOL r = p_ICInfo(ty, kIdx[c % 3], &ii);
        HANDLE hic = p_ICOpen(ty, SW_FCC('S', 'W', '7', '8'), (UINT)(d % 3));
        if (hic) p_ICClose(hic);
        snprintf(v, vn, "icinfo:%u:%u:%d:%d", b % 3, c % 3, r, hic != NULL);
    }
    (void)a;
}

static void fuzz_msacm_vfw(void)
{
    const uint64_t seed = 0x4D53414356465738ULL;
    HMODULE m = LoadLibraryA("msacm32.dll"), mv = LoadLibraryA("msvfw32.dll");
    LOAD(m, acmGetVersion); LOAD(m, acmMetrics); LOAD(m, acmFormatSuggest); LOAD(m, acmStreamOpen); LOAD(m, acmStreamSize);
    LOAD(m, acmStreamPrepareHeader); LOAD(m, acmStreamConvert); LOAD(m, acmStreamUnprepareHeader); LOAD(m, acmStreamClose);
    LOAD(mv, ICInfo); LOAD(mv, ICOpen); LOAD(mv, ICClose);
    int ok = p_acmGetVersion && p_acmMetrics && p_acmFormatSuggest && p_acmStreamOpen && p_acmStreamSize &&
             p_acmStreamPrepareHeader && p_acmStreamConvert && p_acmStreamUnprepareHeader && p_acmStreamClose && p_ICInfo &&
             p_ICOpen && p_ICClose;
    memset(&S4, 0, sizeof(S4));

    for (volatile int step = 0; step < 200; step++) {
        char k[40], v[200];
        snprintf(k, sizeof(k), "fuzz.msacm_vfw.%03d", step);
        step_seed(seed, step);
        uint32_t op = rng_u32(11), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536), d = rng_u32(65536);
        STEP_TRY
        if (!ok) { emit(k, "noapi", "0", "-"); continue; }
        acm_step(op, a, b, c, d, v, sizeof(v));
        emit(k, v, "0", "-");
        STEP_END(k)
    }
    if (ok) acm_close();
}

/* =========================================================================
 * DOMAIN 5: crypt32 memory stores, serialization, CertSaveStore reloads, properties and PFX blobs (200 steps)
 * ========================================================================= */
/* Two fixed self-signed ECDSA P-256 certificates (CN=SW78 Test 1/2, O=Titania Probe, valid 2020-2049). The
 * signature bytes are fixed here, so thumbprints are deterministic: SHA-1 989CDC3F... and C4C5FF13... */
static const BYTE kCert1[385] = {
    0x30, 0x82, 0x01, 0x7D, 0x30, 0x82, 0x01, 0x24, 0xA0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x02, 0x78, 0x01, 0x30, 0x0A, 0x06,
    0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02, 0x30, 0x2E, 0x31, 0x14, 0x30, 0x12, 0x06, 0x03, 0x55, 0x04, 0x03,
    0x0C, 0x0B, 0x53, 0x57, 0x37, 0x38, 0x20, 0x54, 0x65, 0x73, 0x74, 0x20, 0x31, 0x31, 0x16, 0x30, 0x14, 0x06, 0x03, 0x55,
    0x04, 0x0A, 0x0C, 0x0D, 0x54, 0x69, 0x74, 0x61, 0x6E, 0x69, 0x61, 0x20, 0x50, 0x72, 0x6F, 0x62, 0x65, 0x30, 0x1E, 0x17,
    0x0D, 0x32, 0x30, 0x30, 0x31, 0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x5A, 0x17, 0x0D, 0x34, 0x39, 0x31, 0x32,
    0x33, 0x31, 0x32, 0x33, 0x35, 0x39, 0x35, 0x39, 0x5A, 0x30, 0x2E, 0x31, 0x14, 0x30, 0x12, 0x06, 0x03, 0x55, 0x04, 0x03,
    0x0C, 0x0B, 0x53, 0x57, 0x37, 0x38, 0x20, 0x54, 0x65, 0x73, 0x74, 0x20, 0x31, 0x31, 0x16, 0x30, 0x14, 0x06, 0x03, 0x55,
    0x04, 0x0A, 0x0C, 0x0D, 0x54, 0x69, 0x74, 0x61, 0x6E, 0x69, 0x61, 0x20, 0x50, 0x72, 0x6F, 0x62, 0x65, 0x30, 0x59, 0x30,
    0x13, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07,
    0x03, 0x42, 0x00, 0x04, 0x66, 0x4A, 0xE3, 0x8E, 0x3C, 0xF4, 0x97, 0xAC, 0xCB, 0x6B, 0xD7, 0x4F, 0xE4, 0xC4, 0xEC, 0x3F,
    0x2C, 0xAD, 0xC4, 0xD9, 0x99, 0x1A, 0xA4, 0x58, 0xDE, 0x9F, 0x77, 0x70, 0x26, 0xB2, 0x38, 0xF1, 0xE7, 0xD9, 0xE8, 0xC3,
    0x7A, 0x92, 0x5F, 0x86, 0x3B, 0x40, 0x17, 0x4F, 0x7E, 0x34, 0x0A, 0x85, 0xE0, 0x73, 0x22, 0x70, 0x43, 0x26, 0x8E, 0xC3,
    0x33, 0xE2, 0x51, 0x0D, 0xDB, 0xE7, 0xE4, 0xAA, 0xA3, 0x32, 0x30, 0x30, 0x30, 0x1D, 0x06, 0x03, 0x55, 0x1D, 0x0E, 0x04,
    0x16, 0x04, 0x14, 0x73, 0x83, 0xFD, 0x91, 0xC3, 0x52, 0x7C, 0x96, 0x37, 0x37, 0xC1, 0x6B, 0x0F, 0x1D, 0x17, 0xB7, 0xBB,
    0xDD, 0xA5, 0x80, 0x30, 0x0F, 0x06, 0x03, 0x55, 0x1D, 0x13, 0x01, 0x01, 0xFF, 0x04, 0x05, 0x30, 0x03, 0x01, 0x01, 0xFF,
    0x30, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02, 0x03, 0x47, 0x00, 0x30, 0x44, 0x02, 0x20, 0x6F,
    0xDB, 0xA1, 0x01, 0xBD, 0x7E, 0xF7, 0x4A, 0x6F, 0xB7, 0xC9, 0x31, 0xB8, 0xEA, 0x59, 0x2B, 0x0E, 0x29, 0x9C, 0x36, 0xD5,
    0xF4, 0x61, 0xC3, 0x8C, 0x5D, 0x1A, 0x71, 0xDD, 0xDC, 0xEF, 0xAE, 0x02, 0x20, 0x2F, 0x09, 0x3F, 0x00, 0xAF, 0xDA, 0x07,
    0x97, 0x5C, 0x15, 0x86, 0xF2, 0x89, 0x0C, 0xEA, 0xBD, 0x88, 0x9A, 0x86, 0x48, 0x8C, 0xEF, 0xD2, 0xFE, 0xCC, 0x56, 0x0D,
    0x43, 0xAB, 0x4D, 0x5A, 0x2A,
};
static const BYTE kCert2[386] = {
    0x30, 0x82, 0x01, 0x7E, 0x30, 0x82, 0x01, 0x24, 0xA0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x02, 0x78, 0x02, 0x30, 0x0A, 0x06,
    0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02, 0x30, 0x2E, 0x31, 0x14, 0x30, 0x12, 0x06, 0x03, 0x55, 0x04, 0x03,
    0x0C, 0x0B, 0x53, 0x57, 0x37, 0x38, 0x20, 0x54, 0x65, 0x73, 0x74, 0x20, 0x32, 0x31, 0x16, 0x30, 0x14, 0x06, 0x03, 0x55,
    0x04, 0x0A, 0x0C, 0x0D, 0x54, 0x69, 0x74, 0x61, 0x6E, 0x69, 0x61, 0x20, 0x50, 0x72, 0x6F, 0x62, 0x65, 0x30, 0x1E, 0x17,
    0x0D, 0x32, 0x30, 0x30, 0x31, 0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x5A, 0x17, 0x0D, 0x34, 0x39, 0x31, 0x32,
    0x33, 0x31, 0x32, 0x33, 0x35, 0x39, 0x35, 0x39, 0x5A, 0x30, 0x2E, 0x31, 0x14, 0x30, 0x12, 0x06, 0x03, 0x55, 0x04, 0x03,
    0x0C, 0x0B, 0x53, 0x57, 0x37, 0x38, 0x20, 0x54, 0x65, 0x73, 0x74, 0x20, 0x32, 0x31, 0x16, 0x30, 0x14, 0x06, 0x03, 0x55,
    0x04, 0x0A, 0x0C, 0x0D, 0x54, 0x69, 0x74, 0x61, 0x6E, 0x69, 0x61, 0x20, 0x50, 0x72, 0x6F, 0x62, 0x65, 0x30, 0x59, 0x30,
    0x13, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07,
    0x03, 0x42, 0x00, 0x04, 0x53, 0x1C, 0x22, 0x76, 0xA3, 0x42, 0x40, 0x65, 0x73, 0x44, 0xB9, 0x29, 0xE4, 0x4E, 0x3B, 0x1C,
    0xCD, 0x77, 0x1A, 0x89, 0xCB, 0x90, 0x42, 0xD6, 0x7A, 0x6F, 0x3A, 0x64, 0xD0, 0xF5, 0x63, 0xBC, 0x86, 0x2D, 0x01, 0x46,
    0xD4, 0xAC, 0x52, 0x56, 0x4D, 0xF3, 0xA3, 0xBD, 0xAA, 0x22, 0xB5, 0x0E, 0x0A, 0x14, 0x05, 0xB0, 0xC8, 0x78, 0x08, 0xA9,
    0x6B, 0xF7, 0x11, 0xC3, 0xE9, 0x9F, 0x16, 0x85, 0xA3, 0x32, 0x30, 0x30, 0x30, 0x1D, 0x06, 0x03, 0x55, 0x1D, 0x0E, 0x04,
    0x16, 0x04, 0x14, 0x31, 0x9B, 0x42, 0x9E, 0x00, 0xC8, 0x56, 0x79, 0x15, 0xD3, 0xFC, 0x3E, 0x73, 0x69, 0x13, 0xEA, 0x29,
    0xF7, 0xEA, 0xD4, 0x30, 0x0F, 0x06, 0x03, 0x55, 0x1D, 0x13, 0x01, 0x01, 0xFF, 0x04, 0x05, 0x30, 0x03, 0x01, 0x01, 0xFF,
    0x30, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02, 0x03, 0x48, 0x00, 0x30, 0x45, 0x02, 0x20, 0x05,
    0x71, 0x7B, 0xFF, 0xD8, 0x2F, 0x7F, 0x84, 0xEB, 0x44, 0xF3, 0x6F, 0x29, 0x29, 0x15, 0x61, 0x91, 0x16, 0xC8, 0xFB, 0x07,
    0x6D, 0xAE, 0x9E, 0x45, 0xE1, 0xFC, 0xCD, 0x7C, 0xC2, 0x20, 0x79, 0x02, 0x21, 0x00, 0xC6, 0x76, 0xA6, 0x40, 0xBB, 0x45,
    0x1B, 0x15, 0xD2, 0xA4, 0x52, 0x10, 0x64, 0xAF, 0x61, 0x3D, 0x94, 0xF8, 0x90, 0x67, 0xD4, 0x82, 0x70, 0x19, 0x04, 0x1E,
    0x99, 0x7F, 0x74, 0xA4, 0x45, 0x31,
};
/* Minimal PFX: SEQUENCE { INTEGER 3, ContentInfo { id-data, [0] { OCTET STRING { SEQUENCE {} } } } }. */
static const BYTE kMiniPfx[24] = { 0x30, 0x16, 0x02, 0x01, 0x03, 0x30, 0x11, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D,
                                   0x01, 0x07, 0x01, 0xA0, 0x04, 0x04, 0x02, 0x30, 0x00 };
#define SW_ENC (X509_ASN_ENCODING | PKCS_7_ASN_ENCODING)
#define SW_SHA256_PROP 107 /* CERT_SHA256_HASH_PROP_ID */

static HCERTSTORE (WINAPI *p_CertOpenStore)(LPCSTR, DWORD, HCRYPTPROV_LEGACY, DWORD, const void *);
static BOOL (WINAPI *p_CertCloseStore)(HCERTSTORE, DWORD);
static BOOL (WINAPI *p_CertAddEncodedCertificateToStore)(HCERTSTORE, DWORD, const BYTE *, DWORD, DWORD, PCCERT_CONTEXT *);
static PCCERT_CONTEXT (WINAPI *p_CertEnumCertificatesInStore)(HCERTSTORE, PCCERT_CONTEXT);
static BOOL (WINAPI *p_CertFreeCertificateContext)(PCCERT_CONTEXT);
static BOOL (WINAPI *p_CertSerializeCertificateStoreElement)(PCCERT_CONTEXT, DWORD, BYTE *, DWORD *);
static BOOL (WINAPI *p_CertAddSerializedElementToStore)(HCERTSTORE, const BYTE *, DWORD, DWORD, DWORD, DWORD, DWORD *,
                                                        const void **);
static BOOL (WINAPI *p_CertSaveStore)(HCERTSTORE, DWORD, DWORD, DWORD, void *, DWORD);
static BOOL (WINAPI *p_CertSetCertificateContextProperty)(PCCERT_CONTEXT, DWORD, DWORD, const void *);
static BOOL (WINAPI *p_CertGetCertificateContextProperty)(PCCERT_CONTEXT, DWORD, void *, DWORD *);
static BOOL (WINAPI *p_CertDeleteCertificateFromStore)(PCCERT_CONTEXT);
static BOOL (WINAPI *p_PFXIsPFXBlob)(CRYPT_DATA_BLOB *);
static BOOL (WINAPI *p_PFXExportCertStoreEx)(HCERTSTORE, CRYPT_DATA_BLOB *, LPCWSTR, void *, DWORD);

static const WCHAR *const kFriendly[4] = { NULL, L"SW78 friendly", L"", L"\x00c4rger \x20ac name" };

static struct {
    HCERTSTORE st;
    BYTE saved[16384], pfx[16384], ser[4096];
    DWORD nsaved, npfx;
} S5;

static HCERTSTORE mem_store(void) { return p_CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL); }

/* The idx-th certificate (wrapping), or NULL for an empty store; the caller frees it. */
static PCCERT_CONTEXT cert_at(HCERTSTORE s, uint32_t idx)
{
    PCCERT_CONTEXT c = NULL;
    uint32_t n = 0;
    while ((c = p_CertEnumCertificatesInStore(s, c)) != NULL) n++;
    if (!n) return NULL;
    idx %= n;
    while ((c = p_CertEnumCertificatesInStore(s, c)) != NULL) if (!idx--) return c;
    return NULL;
}

static uint32_t thumb(PCCERT_CONTEXT c)
{
    BYTE h[20];
    DWORD cb = sizeof(h);
    if (!c || !p_CertGetCertificateContextProperty(c, CERT_SHA1_HASH_PROP_ID, h, &cb) || cb < 4) return 0;
    return (uint32_t)h[0] << 24 | (uint32_t)h[1] << 16 | (uint32_t)h[2] << 8 | h[3];
}

/* Count and an order-independent sum of the SHA-1 prefixes. */
static int store_sig(HCERTSTORE s, uint32_t *sum)
{
    PCCERT_CONTEXT c = NULL;
    int n = 0;
    *sum = 0;
    if (!s) return -1;
    while ((c = p_CertEnumCertificatesInStore(s, c)) != NULL) { n++; *sum += thumb(c); }
    return n;
}

static void pfx_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    (void)a;
    uint32_t sum;
    if ((op == 1 || op == 2 || op == 3 || op == 7) && store_sig(S5.st, &sum) == 0) { op = 0; b = d & 1; c = 3; }
    if (op == 0) {
        static const DWORD kDisp[5] = { CERT_STORE_ADD_NEW, CERT_STORE_ADD_USE_EXISTING, CERT_STORE_ADD_REPLACE_EXISTING,
                                        CERT_STORE_ADD_ALWAYS, 9 };
        uint32_t ci = b % 3;
        DWORD disp = kDisp[c % 5];
        PCCERT_CONTEXT out = NULL;
        SetLastError(0);
        BOOL r = p_CertAddEncodedCertificateToStore(S5.st, SW_ENC, ci == 1 ? kCert2 : kCert1,
                                                    ci == 0 ? sizeof(kCert1) : ci == 1 ? sizeof(kCert2) : 100, disp,
                                                    d & 1 ? &out : NULL);
        DWORD e = r ? 0 : GetLastError();
        uint32_t t = thumb(out);
        if (out) p_CertFreeCertificateContext(out);
        int n = store_sig(S5.st, &sum);
        snprintf(v, vn, "add:%u:%lu:%d:%08lX:%08X:%d:%08X", ci, H(disp), r, H(e), t, n, sum);
    } else if (op == 1) {
        PCCERT_CONTEXT cc = cert_at(S5.st, b % 2);
        if (!cc) { snprintf(v, vn, "fname:empty"); return; }
        const WCHAR *fn = kFriendly[c % 4];
        CRYPT_DATA_BLOB bl;
        bl.pbData = (BYTE *)(ULONG_PTR)fn;
        bl.cbData = fn ? (DWORD)((wcslen(fn) + 1) * sizeof(WCHAR)) : 0;
        SetLastError(0);
        BOOL rs = d % 3 == 0 ? TRUE : p_CertSetCertificateContextProperty(cc, CERT_FRIENDLY_NAME_PROP_ID, 0, fn ? &bl : NULL);
        DWORD es = rs ? 0 : GetLastError();
        BYTE buf[128];
        DWORD cb = 0, cb2 = d & 4 ? 2 : sizeof(buf);
        SetLastError(0);
        BOOL rq = p_CertGetCertificateContextProperty(cc, CERT_FRIENDLY_NAME_PROP_ID, NULL, &cb);
        DWORD eq = rq ? 0 : GetLastError();
        SetLastError(0);
        BOOL rg = p_CertGetCertificateContextProperty(cc, CERT_FRIENDLY_NAME_PROP_ID, buf, &cb2);
        DWORD eg = rg ? 0 : GetLastError();
        uint32_t h = rg && cb2 <= sizeof(buf) ? fnv(buf, cb2) : 0;
        p_CertFreeCertificateContext(cc);
        snprintf(v, vn, "fname:%u:%u:%d:%08lX:%d:%08lX:%lu:%d:%08lX:%lu:%08X", b % 2, d % 3 == 0 ? 9u : c % 4, rs, H(es), rq,
                 H(eq), H(cb), rg, H(eg), H(cb2), h);
    } else if (op == 2) {
        static const DWORD kProp[4] = { CERT_SHA1_HASH_PROP_ID, SW_SHA256_PROP, CERT_MD5_HASH_PROP_ID, 9999 };
        static const DWORD kCb[3] = { 64, 4, 0 };
        PCCERT_CONTEXT cc = cert_at(S5.st, b % 2);
        if (!cc) { snprintf(v, vn, "hash:empty"); return; }
        BOOL rset = -1;
        if (d % 8 == 0) {
            /* Overwrite the cached SHA-1: later duplicate checks and thumbprints see the forged value. */
            BYTE forged[20];
            fill_bytes(forged, sizeof(forged), d);
            CRYPT_DATA_BLOB bl = { sizeof(forged), forged };
            rset = p_CertSetCertificateContextProperty(cc, CERT_SHA1_HASH_PROP_ID, 0, &bl);
        }
        DWORD prop = kProp[c % 4], cb = kCb[(c >> 2) % 3];
        BYTE buf[64];
        memset(buf, 0, sizeof(buf));
        SetLastError(0);
        BOOL r = p_CertGetCertificateContextProperty(cc, prop, cb ? buf : NULL, &cb);
        DWORD e = r ? 0 : GetLastError();
        uint32_t first = (uint32_t)buf[0] << 24 | (uint32_t)buf[1] << 16 | (uint32_t)buf[2] << 8 | buf[3];
        p_CertFreeCertificateContext(cc);
        snprintf(v, vn, "hash:%u:%d:%lu:%lu:%d:%08lX:%lu:%08X", b % 2, rset, H(prop), H(kCb[(c >> 2) % 3]), r, H(e), H(cb),
                 r ? first : 0u);
    } else if (op == 3) {
        PCCERT_CONTEXT cc = cert_at(S5.st, b % 2);
        if (!cc) { snprintf(v, vn, "ser:empty"); return; }
        DWORD cb = 0, cb2 = sizeof(S5.ser), type = 0xEE;
        BOOL r1 = p_CertSerializeCertificateStoreElement(cc, 0, NULL, &cb);
        BOOL r2 = r1 && cb <= sizeof(S5.ser) ? p_CertSerializeCertificateStoreElement(cc, 0, S5.ser, &cb2) : FALSE;
        int flip = c % 4 == 0;
        if (r2 && flip && cb2) S5.ser[d % cb2] ^= 0x40;
        HCERTSTORE fresh = mem_store();
        const void *nc = NULL;
        SetLastError(0);
        BOOL r3 = r2 && fresh ? p_CertAddSerializedElementToStore(fresh, S5.ser, cb2, CERT_STORE_ADD_ALWAYS, 0,
                                                                   d & 2 ? CERT_STORE_ALL_CONTEXT_FLAG :
                                                                   CERT_STORE_CERTIFICATE_CONTEXT_FLAG, &type, &nc) : FALSE;
        DWORD e3 = r3 ? 0 : GetLastError();
        uint32_t t1 = thumb(cc), t2 = thumb((PCCERT_CONTEXT)nc);
        DWORD fq = 0;
        BOOL fn = nc ? p_CertGetCertificateContextProperty((PCCERT_CONTEXT)nc, CERT_FRIENDLY_NAME_PROP_ID, NULL, &fq) : -1;
        if (nc) p_CertFreeCertificateContext((PCCERT_CONTEXT)nc);
        int n = store_sig(fresh, &sum);
        if (fresh) p_CertCloseStore(fresh, 0);
        p_CertFreeCertificateContext(cc);
        snprintf(v, vn, "ser:%u:%d:%d:%lu:%d:%d:%08lX:%lu:%d:%d:%d", b % 2, r1, r2, H(cb), flip, r3, H(e3), r3 ? H(type) : 0ul,
                 t1 == t2, fn, n);
    } else if (op == 4) {
        static const DWORD kAs[3] = { CERT_STORE_SAVE_AS_STORE, CERT_STORE_SAVE_AS_PKCS7, 9 };
        DWORD as = kAs[b % 3];
        CRYPT_DATA_BLOB bl = { 0, NULL };
        SetLastError(0);
        BOOL r1 = p_CertSaveStore(S5.st, SW_ENC, as, CERT_STORE_SAVE_TO_MEMORY, &bl, 0);
        DWORD e1 = r1 ? 0 : GetLastError();
        BOOL r2 = FALSE;
        if (r1 && bl.cbData <= sizeof(S5.saved)) {
            bl.pbData = S5.saved;
            r2 = p_CertSaveStore(S5.st, SW_ENC, as, CERT_STORE_SAVE_TO_MEMORY, &bl, 0);
            S5.nsaved = r2 ? bl.cbData : 0;
        }
        int n0 = store_sig(S5.st, &sum), n1 = -1, fname = -1;
        uint32_t sum1 = 0;
        if (r2) {
            CRYPT_DATA_BLOB in = { bl.cbData, S5.saved };
            HCERTSTORE re = p_CertOpenStore(as == CERT_STORE_SAVE_AS_STORE ? CERT_STORE_PROV_SERIALIZED : CERT_STORE_PROV_PKCS7,
                                            SW_ENC, 0, 0, &in);
            n1 = store_sig(re, &sum1);
            PCCERT_CONTEXT f = re ? cert_at(re, 0) : NULL;
            DWORD fq = 0;
            if (f) { fname = p_CertGetCertificateContextProperty(f, CERT_FRIENDLY_NAME_PROP_ID, NULL, &fq); p_CertFreeCertificateContext(f); }
            if (re) p_CertCloseStore(re, 0);
        }
        snprintf(v, vn, "save:%lu:%d:%08lX:%d:%d:%d:%d:%d", H(as), r1, H(e1), r2, n0, n1, n1 >= 0 && sum1 == sum, fname);
    } else if (op == 5) {
        static const DWORD kFl[3] = { 0, 0x1 | 0x2 /* REPORT_NO_PRIVATE_KEY | REPORT_NOT_ABLE_TO_EXPORT */, 0x4 /* EXPORT_PRIVATE_KEYS */ };
        DWORD fl = kFl[b % 3];
        CRYPT_DATA_BLOB bl = { 0, NULL };
        SetLastError(0);
        BOOL r1 = p_PFXExportCertStoreEx(S5.st, &bl, c & 1 ? L"sw78" : L"", NULL, fl);
        DWORD e1 = r1 ? 0 : GetLastError();
        BOOL r2 = FALSE, is = -1;
        if (r1 && bl.cbData && bl.cbData <= sizeof(S5.pfx)) {
            bl.pbData = S5.pfx;
            r2 = p_PFXExportCertStoreEx(S5.st, &bl, c & 1 ? L"sw78" : L"", NULL, fl);
            S5.npfx = r2 ? bl.cbData : 0;
            if (r2) is = p_PFXIsPFXBlob(&bl);
        }
        int n = store_sig(S5.st, &sum);
        snprintf(v, vn, "pfxexp:%lu:%u:%d:%08lX:%d:%d:%d", H(fl), c & 1, r1, H(e1), r2, is, n);
    } else if (op == 6) {
        uint32_t w = b % 7;
        BYTE tmp[16384];
        CRYPT_DATA_BLOB bl = { 0, tmp };
        if (w == 0 || w == 1 || w == 6) {
            if (!S5.npfx) { snprintf(v, vn, "ispfx:%u:none", w); return; }
            memcpy(tmp, S5.pfx, S5.npfx);
            bl.cbData = w == 1 ? S5.npfx / 2 : S5.npfx;
            if (w == 6) tmp[0] ^= 0x01; /* SEQUENCE tag becomes a different tag */
        } else if (w == 3) { memcpy(tmp, kMiniPfx, sizeof(kMiniPfx)); bl.cbData = sizeof(kMiniPfx); }
        else if (w == 4) {
            if (!S5.nsaved) { snprintf(v, vn, "ispfx:%u:none", w); return; }
            memcpy(tmp, S5.saved, S5.nsaved);
            bl.cbData = S5.nsaved;
        } else if (w == 5) { memcpy(tmp, kCert1, sizeof(kCert1)); bl.cbData = sizeof(kCert1); }
        SetLastError(0);
        BOOL r = p_PFXIsPFXBlob(&bl);
        snprintf(v, vn, "ispfx:%u:%d", w, r);
    } else if (op == 7) {
        PCCERT_CONTEXT cc = cert_at(S5.st, b % 2);
        if (!cc) { snprintf(v, vn, "del:empty"); return; }
        uint32_t t = thumb(cc);
        BOOL r = p_CertDeleteCertificateFromStore(cc); /* frees cc */
        int n = store_sig(S5.st, &sum);
        snprintf(v, vn, "del:%u:%08X:%d:%d:%08X", b % 2, t, r, n, sum);
    } else if (op == 8) {
        uint32_t w = b % 5;
        BOOL r;
        DWORD cb = 0;
        PCCERT_CONTEXT cc = cert_at(S5.st, 0);
        SetLastError(0);
        if (w == 0) r = p_CertAddEncodedCertificateToStore(NULL, SW_ENC, kCert1, sizeof(kCert1), CERT_STORE_ADD_ALWAYS, NULL);
        else if (w == 1) r = cc ? p_CertGetCertificateContextProperty(cc, 9999, NULL, &cb) : -1;
        else if (w == 2) r = cc ? p_CertSerializeCertificateStoreElement(cc, 1, NULL, &cb) : -1;
        else if (w == 3) { CRYPT_DATA_BLOB bl = { 0, NULL }; r = p_CertSaveStore(S5.st, SW_ENC, CERT_STORE_SAVE_AS_STORE, 99, &bl, 0); }
        else {
            BYTE junk[64];
            fill_bytes(junk, sizeof(junk), c);
            r = p_CertAddSerializedElementToStore(S5.st, junk, sizeof(junk), CERT_STORE_ADD_ALWAYS, 0,
                                                  CERT_STORE_ALL_CONTEXT_FLAG, NULL, NULL);
        }
        DWORD e = r == TRUE ? 0 : GetLastError();
        if (cc) p_CertFreeCertificateContext(cc);
        snprintf(v, vn, "misuse:%u:%d:%08lX", w, r, H(e));
    } else {
        int n = store_sig(S5.st, &sum);
        if ((c % 4 == 0 && n > 3) || n == 0) {
            /* Keep the store small: drop to the two fixed certificates. */
            p_CertCloseStore(S5.st, 0);
            S5.st = mem_store();
            p_CertAddEncodedCertificateToStore(S5.st, SW_ENC, kCert1, sizeof(kCert1), CERT_STORE_ADD_ALWAYS, NULL);
            p_CertAddEncodedCertificateToStore(S5.st, SW_ENC, kCert2, sizeof(kCert2), CERT_STORE_ADD_ALWAYS, NULL);
        }
        uint32_t sum2;
        int n2 = store_sig(S5.st, &sum2);
        snprintf(v, vn, "count:%d:%08X:%d:%08X", n, sum, n2, sum2);
    }
}

static void fuzz_crypt_pfx(void)
{
    const uint64_t seed = 0x4352595050465838ULL;
    HMODULE m = LoadLibraryA("crypt32.dll");
    LOAD(m, CertOpenStore); LOAD(m, CertCloseStore); LOAD(m, CertAddEncodedCertificateToStore);
    LOAD(m, CertEnumCertificatesInStore); LOAD(m, CertFreeCertificateContext); LOAD(m, CertSerializeCertificateStoreElement);
    LOAD(m, CertAddSerializedElementToStore); LOAD(m, CertSaveStore); LOAD(m, CertSetCertificateContextProperty);
    LOAD(m, CertGetCertificateContextProperty); LOAD(m, CertDeleteCertificateFromStore); LOAD(m, PFXIsPFXBlob);
    LOAD(m, PFXExportCertStoreEx);
    int ok = p_CertOpenStore && p_CertCloseStore && p_CertAddEncodedCertificateToStore && p_CertEnumCertificatesInStore &&
             p_CertFreeCertificateContext && p_CertSerializeCertificateStoreElement && p_CertAddSerializedElementToStore &&
             p_CertSaveStore && p_CertSetCertificateContextProperty && p_CertGetCertificateContextProperty &&
             p_CertDeleteCertificateFromStore && p_PFXIsPFXBlob && p_PFXExportCertStoreEx;
    memset(&S5, 0, sizeof(S5));
    if (ok) {
        S5.st = mem_store();
        ok = S5.st != NULL;
        if (ok) {
            p_CertAddEncodedCertificateToStore(S5.st, SW_ENC, kCert1, sizeof(kCert1), CERT_STORE_ADD_ALWAYS, NULL);
            p_CertAddEncodedCertificateToStore(S5.st, SW_ENC, kCert2, sizeof(kCert2), CERT_STORE_ADD_ALWAYS, NULL);
        }
    }

    for (volatile int step = 0; step < 200; step++) {
        char k[40], v[200];
        snprintf(k, sizeof(k), "fuzz.crypt_pfx.%03d", step);
        step_seed(seed, step);
        uint32_t op = rng_u32(10), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536), d = rng_u32(65536);
        STEP_TRY
        if (!ok) { emit(k, "noapi", "0", "-"); continue; }
        pfx_step(op, a, b, c, d, v, sizeof(v));
        emit(k, v, "0", "-");
        STEP_END(k)
    }
    if (S5.st) p_CertCloseStore(S5.st, 0);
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
    printf("# sweep78_oracle: 5 stateful NtDll-Comp-Rtl/User32-Window-Prop/K32-Sync-SRW-CV/Msacm-Vfw/Crypt32-Pfx"
           " fuzzers x 200 steps = 1000 transitions\n");
    fuzz_nt_comp_rtl();
    fuzz_user_prop();
    fuzz_k32_srw_cv();
    fuzz_msacm_vfw();
    fuzz_crypt_pfx();
    fflush(stdout);
    return 0;
}
