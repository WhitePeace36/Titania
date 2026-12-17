/*
 * sweep71_oracle.c - Sweep Pack 71: Kernel32-Fiber-Heap-SLIST/ComCtl32-DPA-DSA-ImgList/DPAPI-CredMan/
 *                    ComCtl32-TreeView-ListView/Crypt32-ASN1 Fuzzer #37
 *
 * Stateful multi-step fuzzing (200 x 5 = 1,000 steps):
 *   1. fuzz.k32_heap_fls (200 steps): private heaps (HeapCreate/Alloc/ReAlloc/Size/Free/Validate/Compact/
 *                                     Set+QueryInformation/Destroy, fixed-size heaps), FLS with a callback
 *                                     counter, TLS, fibers (ConvertThreadToFiber/CreateFiber/SwitchToFiber
 *                                     ping-pong/DeleteFiber/ConvertFiberToThread), SLists against a model stack
 *   2. fuzz.cc_dpa_il    (200 steps): comctl32 DPA (insert/get/set/delete/sort+search/clone/destroy), DSA
 *                                     (insert/get/set/delete/clone/destroy), ImageList (create/add/set count/
 *                                     remove/copy/duplicate/bk colour/icon size/destroy)
 *   3. fuzz.dpapi_cred   (200 steps): CryptProtectData/CryptUnprotectData (entropy, description, empty payload,
 *                                     wrong entropy, tampered blob, misuse), CryptProtectMemory/UnprotectMemory,
 *                                     CredWriteW/CredReadW/CredDeleteW on private session targets (always deleted)
 *   4. fuzz.cc_lv_tv     (200 steps): hidden report ListView (items/columns/state/find/delete), owner-data
 *                                     ListView (LVM_SETITEMCOUNT + selection) and TreeView against a model tree
 *                                     (insert/get next/expand/select/delete/get item)
 *   5. fuzz.asn1_crypt   (200 steps): CryptEncodeObjectEx/CryptDecodeObjectEx round trips for X509_INTEGER,
 *                                     MULTI_BYTE_INTEGER, OCTET_STRING, UNICODE_ANY_STRING, X509_NAME,
 *                                     BASIC_CONSTRAINTS2, KEY_USAGE, ENHANCED_KEY_USAGE, PKCS_UTC_TIME, X509_BITS,
 *                                     malformed DER, CryptBinaryToStringW/CryptStringToBinaryW
 *
 * Static imports: ONLY kernel32.dll + CRT (everything else via LoadLibraryA/GetProcAddress). Each step reseeds
 * the RNG from (domain seed, step) and draws all inputs before any API call or presence check. Only
 * deterministic fields are logged: results, error codes, invariants and hashes. Never pointers, handles, heap
 * layout outcomes (in-place growth, LFH auto-activation, compaction sizes), FLS/TLS index values, DPAPI
 * ciphertext or its size, credential timestamps, or anything screen- or host-dependent.
 */

#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <commctrl.h>
#include <wincrypt.h>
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
static uint32_t fnv_wz(const WCHAR *s) { return s ? fnv(s, wcslen(s) * sizeof(WCHAR)) : 0; }

/* append "=<r>" to a value column */
static void put_r(char *val, size_t cap, long r)
{
    size_t l = strlen(val);
    snprintf(val + l, cap - l, "=%ld", r);
}

/* =========================================================================
 * DOMAIN 1: kernel32 private heaps, FLS/TLS, fibers, SLists (200 steps)
 * ========================================================================= */
typedef struct DECLSPEC_ALIGN(16) { SLIST_ENTRY e; uint32_t v; uint32_t in; } SL_NODE;
typedef BOOL (WINAPI *PFN_IsThreadAFiber)(void);

static HANDLE g_heap;
static BYTE *g_blk[8];
static SIZE_T g_bsz[8];
static DWORD g_fls = FLS_OUT_OF_INDEXES;
static DWORD g_tls = TLS_OUT_OF_INDEXES;
static volatile LONG g_fls_cb;
static volatile ULONG_PTR g_fls_xor;   /* XOR of callback values: order-independent */
static LPVOID g_main_fib, g_wfib;
static volatile LONG g_pong, g_fib_data_ok, g_fib_fls;
static SL_NODE g_node[16];
static DECLSPEC_ALIGN(16) SLIST_HEADER g_sl;
static int g_slst[16], g_sln;   /* model stack of node indices, top = g_slst[g_sln - 1] */

static VOID NTAPI fls_cb(PVOID v)
{
    g_fls_cb++;
    g_fls_xor ^= (ULONG_PTR)v;
}

static VOID CALLBACK fib_proc(LPVOID p)
{
    for (;;) {
        g_pong++;
        g_fib_data_ok = GetFiberData() == p;
        if (g_fib_fls && g_fls != FLS_OUT_OF_INDEXES) FlsSetValue(g_fls, (PVOID)(ULONG_PTR)(0x7100 + g_pong));
        SwitchToFiber(g_main_fib);
    }
}

static void blk_fill(BYTE *p, SIZE_T n, unsigned s)
{
    for (SIZE_T i = 0; i < n; i++) p[i] = (BYTE)(i * 7 + s * 31 + 1);
}

static int blk_check(const BYTE *p, SIZE_T n, unsigned s)
{
    for (SIZE_T i = 0; i < n; i++) if (p[i] != (BYTE)(i * 7 + s * 31 + 1)) return 0;
    return 1;
}

static int all_zero(const BYTE *p, SIZE_T n)
{
    for (SIZE_T i = 0; i < n; i++) if (p[i]) return 0;
    return 1;
}

static void heap_reset_slots(void)
{
    memset(g_blk, 0, sizeof(g_blk));
    memset(g_bsz, 0, sizeof(g_bsz));
}

static void fuzz_k32_heap_fls(void)
{
    static const SIZE_T kSz[11] = { 0, 1, 15, 16, 17, 100, 1000, 4096, 65536, 0x7F000, 0x100000 };
    static const DWORD kHopt[3] = { 0, HEAP_NO_SERIALIZE, HEAP_CREATE_ENABLE_EXECUTE };
    PFN_IsThreadAFiber pIsFiber = (PFN_IsThreadAFiber)gp(GetModuleHandleA("kernel32.dll"), "IsThreadAFiber");
    g_heap = HeapCreate(0, 0, 0);
    heap_reset_slots();
    InitializeSListHead(&g_sl);
    g_sln = 0;
    for (int i = 0; i < 16; i++) { g_node[i].v = 0x1000u + (uint32_t)i; g_node[i].in = 0; }

    for (volatile int step = 0; step < 200; step++) {
        char k[40], val[160], e[16], ex[200];
        snprintf(k, sizeof(k), "fuzz.k32_heap_fls.%03d", step);
        reseed(0x4B3348454150464CULL, step);
        STEP_TRY
        uint32_t op = rng_u32(12);
        uint32_t s = rng_u32(8);
        uint32_t zi = rng_u32(11);
        uint32_t fl = rng_u32(4);
        uint32_t sub = rng_u32(6);
        uint32_t nv = rng_u32(5) + 1;
        uint32_t rv = rng_u32(0x10000) + 1;
        long r = 0;
        DWORD gle = 0;
        snprintf(ex, sizeof(ex), "-");
        snprintf(e, sizeof(e), "-");
        if (!g_heap) g_heap = HeapCreate(0, 0, 0);
        if (!g_heap) { emit(k, "noheap", "-", "-"); continue; }

        if (op <= 1) {
            /* allocate into a slot (freeing what it held) */
            SIZE_T n = kSz[zi];
            DWORD f = (fl & 1) ? HEAP_ZERO_MEMORY : 0;
            if (g_blk[s]) { HeapFree(g_heap, 0, g_blk[s]); g_blk[s] = NULL; }
            BYTE *p = (BYTE *)HeapAlloc(g_heap, f, n);
            int z = p && f ? all_zero(p, n) : -1;
            SIZE_T hs = p ? HeapSize(g_heap, 0, p) : 0;
            if (p) { blk_fill(p, n, s); g_blk[s] = p; g_bsz[s] = n; }
            r = p != NULL;
            snprintf(val, sizeof(val), "alloc:%u:%lu:%lX", s, (unsigned long)n, (unsigned long)f);
            snprintf(ex, sizeof(ex), "size=%d:zero=%d", p ? hs == n : -1, z);
        } else if (op == 2) {
            static const DWORD kRf[4] = { 0, HEAP_ZERO_MEMORY, HEAP_REALLOC_IN_PLACE_ONLY, HEAP_REALLOC_IN_PLACE_ONLY | HEAP_ZERO_MEMORY };
            SIZE_T n = kSz[zi];
            DWORD f = kRf[fl];
            if (!g_blk[s]) {
                BYTE *p = (BYTE *)HeapReAlloc(g_heap, f, NULL, n);
                r = p != NULL;
                if (p) HeapFree(g_heap, 0, p);
                snprintf(val, sizeof(val), "realloc_null:%lu:%lX", (unsigned long)n, (unsigned long)f);
            } else {
                SIZE_T o = g_bsz[s];
                BYTE *p = (BYTE *)HeapReAlloc(g_heap, f, g_blk[s], n);
                int inplace_grow = (f & HEAP_REALLOC_IN_PLACE_ONLY) && n > o;
                if (inplace_grow) {
                    /* success depends on heap layout: log only that the data survived, then drop
                       the slot so both outcomes leave the same tracked state */
                    BYTE *b = p ? p : g_blk[s];
                    snprintf(ex, sizeof(ex), "keep=%d", blk_check(b, o, s));
                    HeapFree(g_heap, 0, b);
                    g_blk[s] = NULL; g_bsz[s] = 0;
                } else if (p) {
                    SIZE_T keep = n < o ? n : o;
                    int pre = blk_check(p, keep, s);
                    int z = (f & HEAP_ZERO_MEMORY) && n > o ? all_zero(p + o, n - o) : -1;
                    SIZE_T hs = HeapSize(g_heap, 0, p);
                    g_blk[s] = p; g_bsz[s] = n;
                    blk_fill(p, n, s);
                    snprintf(ex, sizeof(ex), "keep=%d:zero=%d:size=%d", pre, z, hs == n);
                } else {
                    /* a failed realloc leaves the block untouched */
                    snprintf(ex, sizeof(ex), "intact=%d", blk_check(g_blk[s], o, s));
                }
                r = inplace_grow ? -7 : p != NULL;
                snprintf(val, sizeof(val), "realloc:%u:%lu->%lu:%lX", s, (unsigned long)o, (unsigned long)n, (unsigned long)f);
            }
        } else if (op == 3) {
            if (g_blk[s]) {
                int ok = blk_check(g_blk[s], g_bsz[s], s);
                r = HeapFree(g_heap, 0, g_blk[s]);
                g_blk[s] = NULL; g_bsz[s] = 0;
                snprintf(ex, sizeof(ex), "intact=%d:valid=%d", ok, HeapValidate(g_heap, 0, NULL) != 0);
                snprintf(val, sizeof(val), "free:%u", s);
            } else {
                r = HeapFree(g_heap, 0, NULL);
                snprintf(val, sizeof(val), "free_null");
            }
        } else if (op == 4) {
            int vb = g_blk[s] ? HeapValidate(g_heap, 0, g_blk[s]) != 0 : -1;
            SIZE_T hs = g_blk[s] ? HeapSize(g_heap, 0, g_blk[s]) : 0;
            BOOL lk = HeapLock(g_heap);
            BOOL ul = lk ? HeapUnlock(g_heap) : FALSE;
            HeapCompact(g_heap, 0);   /* largest free block size is layout dependent: not logged */
            r = HeapValidate(g_heap, 0, NULL);
            snprintf(val, sizeof(val), "validate:%u", s);
            snprintf(ex, sizeof(ex), "blk=%d:size=%d:lock=%d,%d:intact=%d", vb, g_blk[s] ? hs == g_bsz[s] : -1, lk, ul,
                     g_blk[s] ? blk_check(g_blk[s], g_bsz[s], s) : -1);
        } else if (op == 5) {
            static const ULONG kHv[4] = { 2, 0, 1, 3 };
            ULONG v = kHv[fl], q = 0x77;
            SIZE_T rl = 0;
            HANDLE h = sub == 5 ? NULL : g_heap;
            HEAP_INFORMATION_CLASS ic = sub == 4 ? (HEAP_INFORMATION_CLASS)99 : HeapCompatibilityInformation;
            SIZE_T len = sub == 3 ? sizeof(v) - 1 : sizeof(v);
            if (sub == 5) ic = HeapEnableTerminationOnCorruption;
            SetLastError(0);
            r = HeapSetInformation(h, ic, sub == 5 ? NULL : &v, sub == 5 ? 0 : len);
            gle = r ? 0 : GetLastError();
            BOOL qr = h ? HeapQueryInformation(h, HeapCompatibilityInformation, &q, sizeof(q), &rl) : FALSE;
            snprintf(val, sizeof(val), "setinfo:%u:%lu:%lu", sub, (unsigned long)v, (unsigned long)len);
            /* LFH may switch on by itself: the value is exact only right after a successful set to 2 */
            snprintf(ex, sizeof(ex), "q=%d:%s:rl=%lu", qr, !qr ? "-" : (r && v == 2 && sub < 3) ? (q == 2 ? "2" : "bad") :
                     (q == 0 || q == 2) ? "0|2" : "other", (unsigned long)rl);
            snprintf(e, sizeof(e), "%lu", (unsigned long)gle);
        } else if (op == 6) {
            static const SIZE_T kIni[3] = { 0x1000, 0x10000, 0 };
            static const SIZE_T kMax[3] = { 0x10000, 0x1000, 0x40000 };
            HANDLE h = HeapCreate(kHopt[fl % 3], kIni[sub % 3], kMax[sub % 3]);
            gle = h ? 0 : GetLastError();
            int a1 = -1, a2 = -1, sz = -1, d = -1;
            if (h) {
                BYTE *p = (BYTE *)HeapAlloc(h, 0, 0x100);
                BYTE *q = (BYTE *)HeapAlloc(h, 0, 0x200000);   /* beyond any of the maximum sizes */
                a1 = p != NULL; a2 = q != NULL;
                sz = p ? HeapSize(h, 0, p) == 0x100 : -1;
                d = HeapDestroy(h) != 0;
            }
            r = h != NULL;
            snprintf(val, sizeof(val), "fixed:%lX:%lX:%lX", (unsigned long)kHopt[fl % 3], (unsigned long)kIni[sub % 3],
                     (unsigned long)kMax[sub % 3]);
            snprintf(ex, sizeof(ex), "small_ok=%d:big=%d:size=%d:destroy=%d", a1, a2, sz, d);
            snprintf(e, sizeof(e), "%lu", (unsigned long)gle);
        } else if (op == 7) {
            /* FLS: allocate / set / get / free, plus invalid indices */
            LONG c0 = g_fls_cb;
            ULONG_PTR x0 = g_fls_xor;
            int got = -1;
            if (sub == 4) {
                SetLastError(0);
                PVOID gv = FlsGetValue(4133);
                DWORD g1 = GetLastError();
                SetLastError(0);
                BOOL sv = FlsSetValue(4133, (PVOID)1);
                DWORD g2 = GetLastError();
                SetLastError(0);
                BOOL fr = FlsFree(0xFFFFFFF0u);
                r = gv == NULL;
                gle = GetLastError();
                snprintf(val, sizeof(val), "fls_bad");
                snprintf(ex, sizeof(ex), "get=%lu:set=%d/%lu:free=%d", (unsigned long)g1, sv, (unsigned long)g2, fr);
            } else if (g_fls == FLS_OUT_OF_INDEXES || sub == 0) {
                if (g_fls != FLS_OUT_OF_INDEXES) FlsFree(g_fls);
                g_fls = FlsAlloc(fl & 1 ? fls_cb : NULL);
                gle = g_fls == FLS_OUT_OF_INDEXES ? GetLastError() : 0;
                r = g_fls != FLS_OUT_OF_INDEXES;
                got = r ? FlsGetValue(g_fls) == NULL : -1;
                snprintf(val, sizeof(val), "fls_alloc:%u", fl & 1);
            } else if (sub <= 2) {
                r = FlsSetValue(g_fls, sub == 1 ? (PVOID)(ULONG_PTR)rv : NULL);
                got = FlsGetValue(g_fls) == (sub == 1 ? (PVOID)(ULONG_PTR)rv : NULL);
                snprintf(val, sizeof(val), "fls_set:%lu", sub == 1 ? (unsigned long)rv : 0UL);
            } else {
                PVOID cur = FlsGetValue(g_fls);
                r = FlsFree(g_fls);
                g_fls = FLS_OUT_OF_INDEXES;
                got = cur != NULL;
                snprintf(val, sizeof(val), "fls_free");
            }
            snprintf(e, sizeof(e), "%lu", (unsigned long)gle);
            if (sub != 4)
                snprintf(ex, sizeof(ex), "got=%d:cb=%ld:xor=%lu", got, (long)(g_fls_cb - c0),
                         (unsigned long)(g_fls_xor ^ x0));
        } else if (op == 8) {
            /* TLS: success clears the last error; invalid indices fail with ERROR_INVALID_PARAMETER */
            if (sub >= 4) {
                static const DWORD kBad[2] = { TLS_MINIMUM_AVAILABLE + 1024, 0xFFFFFFFEu };
                DWORD bi = kBad[sub & 1];
                SetLastError(0);
                PVOID gv = TlsGetValue(bi);
                DWORD g1 = GetLastError();
                SetLastError(0);
                BOOL sv = TlsSetValue(bi, (PVOID)1);
                DWORD g2 = GetLastError();
                SetLastError(0);
                BOOL fr = TlsFree(bi);
                gle = GetLastError();
                r = gv == NULL;
                snprintf(val, sizeof(val), "tls_bad:%lu", (unsigned long)bi);
                snprintf(ex, sizeof(ex), "get=%lu:set=%d/%lu:free=%d", (unsigned long)g1, sv, (unsigned long)g2, fr);
            } else if (g_tls == TLS_OUT_OF_INDEXES || sub == 0) {
                if (g_tls != TLS_OUT_OF_INDEXES) TlsFree(g_tls);
                g_tls = TlsAlloc();
                r = g_tls != TLS_OUT_OF_INDEXES;
                SetLastError(0xBEEF);
                PVOID gv = r ? TlsGetValue(g_tls) : (PVOID)1;
                snprintf(val, sizeof(val), "tls_alloc");
                snprintf(ex, sizeof(ex), "init_null=%d:gle=%lu", gv == NULL, (unsigned long)GetLastError());
            } else if (sub <= 2) {
                r = TlsSetValue(g_tls, (PVOID)(ULONG_PTR)rv);
                SetLastError(0xBEEF);
                PVOID gv = TlsGetValue(g_tls);
                snprintf(val, sizeof(val), "tls_set:%lu", (unsigned long)rv);
                snprintf(ex, sizeof(ex), "eq=%d:gle=%lu", gv == (PVOID)(ULONG_PTR)rv, (unsigned long)GetLastError());
            } else {
                r = TlsFree(g_tls);
                g_tls = TLS_OUT_OF_INDEXES;
                snprintf(val, sizeof(val), "tls_free");
            }
            snprintf(e, sizeof(e), "%lu", (unsigned long)gle);
        } else if (op == 9) {
            /* fibers: convert / ping-pong / delete / convert back, plus the already-fiber/thread errors */
            LONG c0 = g_fls_cb;
            ULONG_PTR x0 = g_fls_xor;
            int isf0 = pIsFiber ? pIsFiber() != 0 : -1;
            if (sub == 0) {
                SetLastError(0);
                LPVOID f = ConvertThreadToFiber((LPVOID)(ULONG_PTR)rv);
                gle = f ? 0 : GetLastError();
                if (f) g_main_fib = f;
                r = f != NULL;
                snprintf(val, sizeof(val), "to_fiber:%d", g_main_fib != NULL);
                snprintf(ex, sizeof(ex), "isf=%d->%d:data=%d", isf0, pIsFiber ? pIsFiber() != 0 : -1,
                         f ? GetFiberData() == (PVOID)(ULONG_PTR)rv : -1);
            } else if (sub == 1) {
                SetLastError(0);
                r = ConvertFiberToThread();
                gle = r ? 0 : GetLastError();
                if (r) g_main_fib = NULL;
                snprintf(val, sizeof(val), "to_thread");
                snprintf(ex, sizeof(ex), "isf=%d->%d", isf0, pIsFiber ? pIsFiber() != 0 : -1);
            } else if (sub == 2) {
                if (g_wfib) { DeleteFiber(g_wfib); g_wfib = NULL; r = 1; } else r = 0;
                snprintf(val, sizeof(val), "del_fiber");
                snprintf(ex, sizeof(ex), "cb=%ld:xor=%lu", (long)(g_fls_cb - c0), (unsigned long)(g_fls_xor ^ x0));
            } else {
                if (!g_main_fib) g_main_fib = ConvertThreadToFiber(NULL);
                if (!g_wfib && g_main_fib) g_wfib = CreateFiber(fl & 1 ? 65536 : 0, fib_proc, (LPVOID)(ULONG_PTR)0x5EED71);
                LONG p0 = g_pong;
                g_fib_fls = (fl & 2) != 0;
                g_fib_data_ok = 0;
                if (g_main_fib && g_wfib)
                    for (uint32_t i = 0; i < nv; i++) SwitchToFiber(g_wfib);
                r = g_pong - p0;
                snprintf(val, sizeof(val), "pingpong:%u:%u", nv, (fl & 2) != 0);
                snprintf(ex, sizeof(ex), "data=%d:back=%d", (int)g_fib_data_ok, GetCurrentFiber() == g_main_fib);
            }
            snprintf(e, sizeof(e), "%lu", (unsigned long)gle);
        } else if (op == 10) {
            /* SList against a model stack */
            if (sub <= 2) {
                int ni = -1;
                for (int i = 0; i < 16; i++) { int c = (int)((s * 5 + (uint32_t)i) % 16); if (!g_node[c].in) { ni = c; break; } }
                if (ni < 0) { r = -1; snprintf(val, sizeof(val), "sl_push:full"); }
                else {
                    PSLIST_ENTRY prev = InterlockedPushEntrySList(&g_sl, &g_node[ni].e);
                    int pok = g_sln ? prev == &g_node[g_slst[g_sln - 1]].e : prev == NULL;
                    g_node[ni].in = 1;
                    g_slst[g_sln++] = ni;
                    r = QueryDepthSList(&g_sl);
                    snprintf(val, sizeof(val), "sl_push:%d", ni);
                    snprintf(ex, sizeof(ex), "prev=%d:model=%d", pok, g_sln);
                }
            } else if (sub <= 4) {
                PSLIST_ENTRY pe = InterlockedPopEntrySList(&g_sl);
                int exp = g_sln ? g_slst[g_sln - 1] : -1;
                int got = pe ? (int)(((SL_NODE *)pe)->v - 0x1000u) : -1;
                if (pe) { ((SL_NODE *)pe)->in = 0; if (g_sln) g_sln--; }
                r = got;
                snprintf(val, sizeof(val), "sl_pop");
                snprintf(ex, sizeof(ex), "lifo=%d:depth=%u", got == exp, (unsigned)QueryDepthSList(&g_sl));
            } else {
                PSLIST_ENTRY pe = InterlockedFlushSList(&g_sl);
                uint32_t h = 2166136261u;
                int n = 0;
                while (pe && n < 32) {
                    SL_NODE *nd = (SL_NODE *)pe;
                    h = fnv_acc(h, &nd->v, sizeof(nd->v));
                    nd->in = 0;
                    pe = pe->Next;
                    n++;
                }
                uint32_t mh = 2166136261u;
                for (int i = g_sln - 1; i >= 0; i--) mh = fnv_acc(mh, &g_node[g_slst[i]].v, sizeof(uint32_t));
                r = n;
                snprintf(val, sizeof(val), "sl_flush");
                snprintf(ex, sizeof(ex), "order=%d:h=%08X:depth=%u", h == mh && n == g_sln, h, (unsigned)QueryDepthSList(&g_sl));
                g_sln = 0;
            }
        } else {
            /* destroy and recreate the private heap */
            int ok = 1;
            for (int i = 0; i < 8; i++) if (g_blk[i] && !blk_check(g_blk[i], g_bsz[i], (unsigned)i)) ok = 0;
            BOOL d = HeapDestroy(g_heap);
            heap_reset_slots();
            g_heap = HeapCreate(kHopt[fl % 3], (SIZE_T)sub * 0x1000, 0);
            gle = g_heap ? 0 : GetLastError();
            r = g_heap != NULL;
            snprintf(val, sizeof(val), "recreate:%lX:%lX", (unsigned long)kHopt[fl % 3], (unsigned long)sub * 0x1000);
            snprintf(ex, sizeof(ex), "destroy=%d:intact=%d", d, ok);
            snprintf(e, sizeof(e), "%lu", (unsigned long)gle);
        }
        put_r(val, sizeof(val), r);
        emit(k, val, e, ex);
        STEP_END(k)
    }
    if (g_wfib) DeleteFiber(g_wfib);
    g_wfib = NULL;
    if (g_main_fib) ConvertFiberToThread();
    g_main_fib = NULL;
    if (g_fls != FLS_OUT_OF_INDEXES) FlsFree(g_fls);
    g_fls = FLS_OUT_OF_INDEXES;
    if (g_tls != TLS_OUT_OF_INDEXES) TlsFree(g_tls);
    g_tls = TLS_OUT_OF_INDEXES;
    InterlockedFlushSList(&g_sl);
    if (g_heap) HeapDestroy(g_heap);
    g_heap = NULL;
}

/* =========================================================================
 * DOMAIN 2: comctl32 DPA / DSA / ImageList (200 steps)
 * ========================================================================= */
typedef int (CALLBACK *PFN_DACMP)(void *, void *, LPARAM);
typedef void *(WINAPI *PFN_DpaCreate)(int);
typedef BOOL  (WINAPI *PFN_DpaH)(void *);
typedef void *(WINAPI *PFN_DpaGet)(void *, INT_PTR);
typedef int   (WINAPI *PFN_DpaIns)(void *, int, void *);
typedef BOOL  (WINAPI *PFN_DpaSet)(void *, int, void *);
typedef void *(WINAPI *PFN_DpaDel)(void *, int);
typedef BOOL  (WINAPI *PFN_DpaSort)(void *, PFN_DACMP, LPARAM);
typedef int   (WINAPI *PFN_DpaSearch)(void *, void *, int, PFN_DACMP, LPARAM, UINT);
typedef void *(WINAPI *PFN_DpaClone)(void *, void *);
typedef void *(WINAPI *PFN_DsaCreate)(int, int);
typedef int   (WINAPI *PFN_DsaIns)(void *, int, const void *);
typedef BOOL  (WINAPI *PFN_DsaGet)(void *, int, void *);
typedef BOOL  (WINAPI *PFN_DsaSet)(void *, int, const void *);
typedef BOOL  (WINAPI *PFN_DsaDel)(void *, int);
typedef void *(WINAPI *PFN_DsaClone)(void *);
typedef HANDLE (WINAPI *PFN_IlCreate)(int, int, UINT, int, int);
typedef BOOL  (WINAPI *PFN_IlH)(HANDLE);
typedef int   (WINAPI *PFN_IlCount)(HANDLE);
typedef int   (WINAPI *PFN_IlAdd)(HANDLE, HBITMAP, HBITMAP);
typedef BOOL  (WINAPI *PFN_IlSetCount)(HANDLE, UINT);
typedef BOOL  (WINAPI *PFN_IlRemove)(HANDLE, int);
typedef BOOL  (WINAPI *PFN_IlCopy)(HANDLE, int, HANDLE, int, UINT);
typedef HANDLE (WINAPI *PFN_IlDup)(HANDLE);
typedef COLORREF (WINAPI *PFN_IlSetBk)(HANDLE, COLORREF);
typedef COLORREF (WINAPI *PFN_IlGetBk)(HANDLE);
typedef BOOL  (WINAPI *PFN_IlSize)(HANDLE, int *, int *);
typedef HBITMAP (WINAPI *PFN_CrBmp)(int, int, UINT, UINT, const void *);
typedef BOOL  (WINAPI *PFN_DelObj)(HGDIOBJ);

typedef struct { int a, b, c; } DS_ITEM;

static int CALLBACK dpa_cmp(void *p1, void *p2, LPARAM lp)
{
    INT_PTR x = (INT_PTR)p1, y = (INT_PTR)p2;
    int r = x < y ? -1 : x > y;
    return lp ? -r : r;
}

static PFN_DpaGet dGet;
static PFN_DsaGet sGet;

/* Counts are read through the API (stored pointers are never NULL, items never all-zero) instead of
 * peeking at the undocumented DPA/DSA headers. Stored values fit 32 bits: same hash on x86 and x64. */
static int dpa_count(void *h, uint32_t *hash)
{
    int n = 0;
    *hash = 2166136261u;
    while (h && n < 64) {
        uint32_t v = (uint32_t)(INT_PTR)dGet(h, n);
        if (!v) break;
        *hash = fnv_acc(*hash, &v, sizeof(v));
        n++;
    }
    return n;
}

static int dsa_count(void *h, uint32_t *hash)
{
    int n = 0;
    DS_ITEM it;
    *hash = 2166136261u;
    while (h && n < 64 && sGet(h, n, &it)) { *hash = fnv_acc(*hash, &it, sizeof(it)); n++; }
    return n;
}

static void fuzz_cc_dpa_il(void)
{
    HMODULE m = LoadLibraryA("comctl32.dll");
    HMODULE g = LoadLibraryA("gdi32.dll");
    PFN_DpaCreate dCreate = (PFN_DpaCreate)gp(m, "DPA_Create");
    PFN_DpaH dDestroy = (PFN_DpaH)gp(m, "DPA_Destroy");
    PFN_DpaIns dIns = (PFN_DpaIns)gp(m, "DPA_InsertPtr");
    PFN_DpaSet dSet = (PFN_DpaSet)gp(m, "DPA_SetPtr");
    PFN_DpaDel dDel = (PFN_DpaDel)gp(m, "DPA_DeletePtr");
    PFN_DpaH dDelAll = (PFN_DpaH)gp(m, "DPA_DeleteAllPtrs");
    PFN_DpaSort dSort = (PFN_DpaSort)gp(m, "DPA_Sort");
    PFN_DpaSearch dSearch = (PFN_DpaSearch)gp(m, "DPA_Search");
    PFN_DpaClone dClone = (PFN_DpaClone)gp(m, "DPA_Clone");
    PFN_DsaCreate sCreate = (PFN_DsaCreate)gp(m, "DSA_Create");
    PFN_DpaH sDestroy = (PFN_DpaH)gp(m, "DSA_Destroy");
    PFN_DsaIns sIns = (PFN_DsaIns)gp(m, "DSA_InsertItem");
    PFN_DsaSet sSet = (PFN_DsaSet)gp(m, "DSA_SetItem");
    PFN_DsaDel sDel = (PFN_DsaDel)gp(m, "DSA_DeleteItem");
    PFN_DsaClone sClone = (PFN_DsaClone)gp(m, "DSA_Clone");
    PFN_IlCreate iCreate = (PFN_IlCreate)gp(m, "ImageList_Create");
    PFN_IlH iDestroy = (PFN_IlH)gp(m, "ImageList_Destroy");
    PFN_IlCount iCount = (PFN_IlCount)gp(m, "ImageList_GetImageCount");
    PFN_IlAdd iAdd = (PFN_IlAdd)gp(m, "ImageList_Add");
    PFN_IlSetCount iSetCount = (PFN_IlSetCount)gp(m, "ImageList_SetImageCount");
    PFN_IlRemove iRemove = (PFN_IlRemove)gp(m, "ImageList_Remove");
    PFN_IlCopy iCopy = (PFN_IlCopy)gp(m, "ImageList_Copy");
    PFN_IlDup iDup = (PFN_IlDup)gp(m, "ImageList_Duplicate");
    PFN_IlSetBk iSetBk = (PFN_IlSetBk)gp(m, "ImageList_SetBkColor");
    PFN_IlGetBk iGetBk = (PFN_IlGetBk)gp(m, "ImageList_GetBkColor");
    PFN_IlSize iSize = (PFN_IlSize)gp(m, "ImageList_GetIconSize");
    PFN_CrBmp pBmp = (PFN_CrBmp)gp(g, "CreateBitmap");
    PFN_DelObj pDelObj = (PFN_DelObj)gp(g, "DeleteObject");
    dGet = (PFN_DpaGet)gp(m, "DPA_GetPtr");
    sGet = (PFN_DsaGet)gp(m, "DSA_GetItem");
    int okd = dCreate && dDestroy && dGet && dIns && dSet && dDel && dDelAll && dSort && dSearch && dClone;
    int oks = sCreate && sDestroy && sIns && sGet && sSet && sDel;
    int oki = iCreate && iDestroy && iCount && iAdd && iSetCount && iRemove && iCopy && iDup && iSetBk && iGetBk && iSize &&
              pBmp && pDelObj;
    /* State that changes inside a step is static so the MinGW longjmp guard cannot clobber it. */
    static void *dpa, *dpa2, *dsa;
    static HANDLE il;
    static int il_cx = 16, il_cy = 16;
    static uint32_t px[64 * 16];
    for (int i = 0; i < 64 * 16; i++) px[i] = 0xFF000000u | (uint32_t)(i * 2654435761u >> 8);
    dpa = okd ? dCreate(4) : NULL;
    dsa = oks ? sCreate((int)sizeof(DS_ITEM), 4) : NULL;
    il = oki ? iCreate(16, 16, ILC_COLOR32 | ILC_MASK, 4, 4) : NULL;

    for (volatile int step = 0; step < 200; step++) {
        char k[40], val[160], ex[200];
        snprintf(k, sizeof(k), "fuzz.cc_dpa_il.%03d", step);
        reseed(0x4343445041494C37ULL, step);
        STEP_TRY
        uint32_t op = rng_u32(15);
        uint32_t a = rng_u32(64);
        uint32_t b = rng_u32(8);
        uint32_t c = rng_u32(8);
        uint32_t v = rng_u32(4096);
        uint32_t w = rng_u32(4096);
        if ((op < 7 && !okd) || (op >= 7 && op < 11 && !oks) || (op >= 11 && !oki)) { emit(k, "noapi", "0", "-"); continue; }
        long r = 0;
        uint32_t h0 = 0, h1 = 0;
        int n0 = 0, n1 = 0;
        snprintf(ex, sizeof(ex), "-");
        INT_PTR uv = (INT_PTR)(((v + 1) << 8) | (uint32_t)step);   /* unique, non-NULL */
        if (op < 7) {
            if (!dpa) dpa = dCreate(4);
            n0 = dpa_count(dpa, &h0);
        } else if (op < 11) {
            if (!dsa) dsa = sCreate((int)sizeof(DS_ITEM), 4);
            n0 = dsa_count(dsa, &h0);
        }
        int pick = (int)(a % (uint32_t)(n0 + 2)) - (b == 0 ? 2 : 0);   /* mostly [0, n+1], sometimes negative */
        if (c == 7) pick = 0x7FFFFFFF;   /* DA_LAST */

        if (op == 0) {
            if (n0 >= 40) { r = dDel(dpa, 0) != NULL; snprintf(val, sizeof(val), "dpa_trim"); }
            else { r = dIns(dpa, pick, (void *)uv); snprintf(val, sizeof(val), "dpa_ins:%d", pick); }
            n1 = dpa_count(dpa, &h1);
            snprintf(ex, sizeof(ex), "n=%d->%d:h=%08X", n0, n1, h1);
        } else if (op == 1) {
            /* get (incl. out of range) and set (valid, end, negative) */
            void *gv = dGet(dpa, pick);
            int si = b < 4 ? (n0 ? (int)(a % (uint32_t)n0) : 0) : b < 6 ? n0 : -1 - (int)b;
            BOOL sr = dSet(dpa, si, (void *)uv);
            n1 = dpa_count(dpa, &h1);
            r = sr;
            snprintf(val, sizeof(val), "dpa_getset:%d:%d", pick, si);
            snprintf(ex, sizeof(ex), "get=%08X:n=%d->%d:h=%08X", (uint32_t)(INT_PTR)gv, n0, n1, h1);
        } else if (op == 2) {
            void *dv = b == 7 ? dDelAll(dpa) ? (void *)1 : NULL : dDel(dpa, pick);
            n1 = dpa_count(dpa, &h1);
            r = (long)(uint32_t)(INT_PTR)dv;
            if (b == 7) snprintf(val, sizeof(val), "dpa_delall");
            else snprintf(val, sizeof(val), "dpa_del:%d", pick);
            snprintf(ex, sizeof(ex), "n=%d->%d:h=%08X", n0, n1, h1);
        } else if (op == 3) {
            /* sort, then binary search for a present and an absent key */
            LPARAM desc = c & 1;
            BOOL sr = dSort(dpa, dpa_cmp, desc);
            n1 = dpa_count(dpa, &h1);
            void *key = n1 ? dGet(dpa, (INT_PTR)(a % (uint32_t)n1)) : (void *)uv;
            UINT opts = DPAS_SORTED | (b & 1 ? DPAS_INSERTBEFORE : 0) | (b & 2 ? DPAS_INSERTAFTER : 0);
            int f1 = dSearch(dpa, key, 0, dpa_cmp, desc, opts);
            int f2 = dSearch(dpa, (void *)(INT_PTR)1, 0, dpa_cmp, desc, opts);
            int f3 = dSearch(dpa, key, (int)(b % 3), dpa_cmp, desc, 0);   /* linear from a start index */
            r = sr;
            snprintf(val, sizeof(val), "dpa_sort:%ld:%X", (long)desc, opts);
            snprintf(ex, sizeof(ex), "n=%d:h=%08X:f=%d,%d,%d", n1, h1, f1, f2, f3);
        } else if (op == 4) {
            /* clone into a fresh and into an existing array */
            void *cl = dClone(dpa, b & 1 ? dpa2 : NULL);
            if (cl && cl != dpa2) { if (dpa2) dDestroy(dpa2); dpa2 = cl; }
            n1 = dpa_count(dpa2, &h1);
            r = cl != NULL;
            snprintf(val, sizeof(val), "dpa_clone:%u", b & 1);
            snprintf(ex, sizeof(ex), "same=%d:n=%d,%d:eq=%d", cl != NULL && cl == dpa2, n0, n1, n1 == n0 && h1 == h0);
        } else if (op == 5) {
            BOOL d0 = dDestroy(NULL);
            BOOL d1 = dDestroy(dpa);
            dpa = dCreate((int)(a % 9));
            n1 = dpa_count(dpa, &h1);
            r = dpa != NULL;
            snprintf(val, sizeof(val), "dpa_recreate:%u", a % 9);
            snprintf(ex, sizeof(ex), "null=%d:old=%d:n=%d", d0, d1, n1);
        } else if (op == 6) {
            /* a handful of inserts at random spots, then verify the order through the API */
            int ins = 0;
            for (uint32_t i = 0; i <= b && n0 + ins < 48; i++) {
                int at = (int)((a + i * 7) % (uint32_t)(n0 + ins + 1));
                if (dIns(dpa, at, (void *)(INT_PTR)(uv + (INT_PTR)(i << 20))) == at) ins++;
            }
            n1 = dpa_count(dpa, &h1);
            r = ins;
            snprintf(val, sizeof(val), "dpa_multi:%u", b + 1);
            snprintf(ex, sizeof(ex), "n=%d->%d:h=%08X", n0, n1, h1);
        } else if (op == 7) {
            DS_ITEM it = { (int)uv, (int)w, (int)step };
            if (n0 >= 40) { r = sDel(dsa, 0); snprintf(val, sizeof(val), "dsa_trim"); }
            else { r = sIns(dsa, pick, &it); snprintf(val, sizeof(val), "dsa_ins:%d", pick); }
            n1 = dsa_count(dsa, &h1);
            snprintf(ex, sizeof(ex), "n=%d->%d:h=%08X", n0, n1, h1);
        } else if (op == 8) {
            /* get anywhere; set only valid or negative indices (growth leaves the gap uninitialised) */
            DS_ITEM it = { (int)w, (int)uv, 7 }, got;
            memset(&got, 0, sizeof(got));
            BOOL gr = sGet(dsa, pick, &got);
            int si = b < 6 && n0 ? (int)(a % (uint32_t)n0) : -1 - (int)b;
            r = sSet(dsa, si, &it);
            n1 = dsa_count(dsa, &h1);
            snprintf(val, sizeof(val), "dsa_getset:%d:%d", pick, si);
            snprintf(ex, sizeof(ex), "get=%d:%08X:n=%d->%d:h=%08X", gr, gr ? fnv(&got, sizeof(got)) : 0, n0, n1, h1);
        } else if (op == 9) {
            r = sDel(dsa, pick);
            n1 = dsa_count(dsa, &h1);
            snprintf(val, sizeof(val), "dsa_del:%d", pick);
            snprintf(ex, sizeof(ex), "n=%d->%d:h=%08X", n0, n1, h1);
        } else if (op == 10) {
            if (b < 5) {
                void *cl = sClone ? sClone(dsa) : NULL;
                uint32_t hc = 0;
                int nc = cl ? dsa_count(cl, &hc) : -1;
                if (cl) sDestroy(cl);
                r = sClone ? cl != NULL : -9;
                snprintf(val, sizeof(val), "dsa_clone");
                snprintf(ex, sizeof(ex), "n=%d,%d:eq=%d", n0, nc, nc == n0 && hc == h0);
            } else {
                BOOL d0 = sDestroy(NULL);
                BOOL d1 = sDestroy(dsa);
                dsa = sCreate((int)sizeof(DS_ITEM), (int)b);
                n1 = dsa_count(dsa, &h1);
                r = dsa != NULL;
                snprintf(val, sizeof(val), "dsa_recreate:%u", b);
                snprintf(ex, sizeof(ex), "null=%d:old=%d:n=%d", d0, d1, n1);
            }
        } else {
            /* ImageList */
            if (!il) il = iCreate(il_cx, il_cy, ILC_COLOR32 | ILC_MASK, 4, 4);
            int c0 = il ? iCount(il) : -1;
            if (op == 11) {
                /* bitmap holding (b % 4) whole images plus a partial one when c & 1 */
                int nimg = (int)(b % 4) + 1;
                int bw = il_cx * nimg + ((c & 1) ? il_cx / 2 : 0);
                if (bw > 64) bw = 64;
                HBITMAP bm = pBmp(bw, il_cy > 16 ? 16 : il_cy, 1, 32, px);
                if (c0 >= 48) { r = iRemove(il, -1); snprintf(val, sizeof(val), "il_clear"); }
                else { r = bm ? iAdd(il, bm, NULL) : -9; snprintf(val, sizeof(val), "il_add:%d", bw); }
                if (bm) pDelObj(bm);
            } else if (op == 12) {
                if (b < 3) { UINT nc = a % 20; r = iSetCount(il, nc); snprintf(val, sizeof(val), "il_setcount:%u", nc); }
                else { int ri = b == 7 ? -1 : (int)(a % (uint32_t)(c0 + 2)); r = iRemove(il, ri); snprintf(val, sizeof(val), "il_remove:%d", ri); }
            } else if (op == 13) {
                if (b < 4) {
                    int di = (int)(a % (uint32_t)(c0 + 1)), si = (int)(w % (uint32_t)(c0 + 1));
                    r = iCopy(il, di, il, si, c & 1);
                    snprintf(val, sizeof(val), "il_copy:%d:%d:%u", di, si, c & 1);
                } else {
                    HANDLE d = iDup(il);
                    int dc = d ? iCount(d) : -1, dx = -1, dy = -1;
                    if (d) { iSize(d, &dx, &dy); iDestroy(d); }
                    r = d != NULL;
                    snprintf(val, sizeof(val), "il_dup");
                    snprintf(ex, sizeof(ex), "count=%d:size=%d", dc == c0, dx == il_cx && dy == il_cy);
                }
            } else {
                if (b < 4) {
                    static const COLORREF kBk[4] = { CLR_NONE, 0x00FF0000, 0x00000000, 0x00123456 };
                    COLORREF prev = iSetBk(il, kBk[c & 3]);
                    COLORREF now = iGetBk(il);
                    r = (long)(prev & 0xFFFFFFFFu);
                    snprintf(val, sizeof(val), "il_bk:%08lX", (unsigned long)kBk[c & 3]);
                    snprintf(ex, sizeof(ex), "now=%08lX", (unsigned long)now);
                } else {
                    static const UINT kFl[5] = { ILC_COLOR32 | ILC_MASK, ILC_COLOR32, ILC_COLOR24, ILC_COLOR16 | ILC_MASK, ILC_COLOR4 };
                    static const int kCx[4] = { 16, 32, 1, 0 };
                    BOOL dn = iDestroy(NULL);
                    BOOL d1 = iDestroy(il);
                    int cx = kCx[c & 3], cy = kCx[(c >> 1) & 3];
                    il = iCreate(cx, cy, kFl[a % 5], (int)(b - 4), (int)(w % 8));
                    int gx = -1, gy = -1;
                    if (il) { il_cx = cx; il_cy = cy; iSize(il, &gx, &gy); }
                    else { il_cx = il_cy = 16; }
                    r = il != NULL;
                    snprintf(val, sizeof(val), "il_recreate:%d:%d:%X:%u", cx, cy, kFl[a % 5], b - 4);
                    snprintf(ex, sizeof(ex), "null=%d:old=%d:size=%d,%d", dn, d1, gx, gy);
                }
            }
            if (!strcmp(ex, "-")) {
                int sx = -1, sy = -1;
                if (il) iSize(il, &sx, &sy);
                snprintf(ex, sizeof(ex), "count=%d->%d:size=%d,%d", c0, il ? iCount(il) : -1, sx, sy);
            }
        }
        put_r(val, sizeof(val), r);
        emit(k, val, "0", ex);
        STEP_END(k)
    }
    if (dpa) dDestroy(dpa);
    if (dpa2) dDestroy(dpa2);
    if (dsa) sDestroy(dsa);
    if (il) iDestroy(il);
    dpa = dpa2 = dsa = NULL;
    il = NULL;
}

/* =========================================================================
 * DOMAIN 3: DPAPI + Credential Manager (200 steps)
 * ========================================================================= */
typedef BOOL (WINAPI *PFN_CPD)(DATA_BLOB *, LPCWSTR, DATA_BLOB *, PVOID, CRYPTPROTECT_PROMPTSTRUCT *, DWORD, DATA_BLOB *);
typedef BOOL (WINAPI *PFN_CUD)(DATA_BLOB *, LPWSTR *, DATA_BLOB *, PVOID, CRYPTPROTECT_PROMPTSTRUCT *, DWORD, DATA_BLOB *);
typedef BOOL (WINAPI *PFN_CPM)(LPVOID, DWORD, DWORD);
/* CREDENTIALW layout (local copy: no wincred.h dependency) */
typedef struct {
    DWORD Flags, Type;
    LPWSTR TargetName, Comment;
    FILETIME LastWritten;
    DWORD CredentialBlobSize;
    LPBYTE CredentialBlob;
    DWORD Persist, AttributeCount;
    PVOID Attributes;
    LPWSTR TargetAlias, UserName;
} SW_CREDW;
#define SW_CRED_GENERIC 1
#define SW_PERSIST_SESSION 1
#define SW_PERSIST_LOCAL_MACHINE 2
typedef BOOL (WINAPI *PFN_CredWriteW)(SW_CREDW *, DWORD);
typedef BOOL (WINAPI *PFN_CredReadW)(LPCWSTR, DWORD, DWORD, SW_CREDW **);
typedef BOOL (WINAPI *PFN_CredDeleteW)(LPCWSTR, DWORD, DWORD);
typedef VOID (WINAPI *PFN_CredFree)(PVOID);

static void fill_bytes(BYTE *p, DWORD n, uint32_t seed)
{
    for (DWORD i = 0; i < n; i++) p[i] = (BYTE)((i * 131u + seed * 17u + 5u) >> 1);
}

static void fuzz_dpapi_cred(void)
{
    HMODULE c = LoadLibraryA("crypt32.dll");
    HMODULE a = LoadLibraryA("advapi32.dll");
    PFN_CPD pProt = (PFN_CPD)gp(c, "CryptProtectData");
    PFN_CUD pUnprot = (PFN_CUD)gp(c, "CryptUnprotectData");
    PFN_CPM pProtMem = (PFN_CPM)gp(c, "CryptProtectMemory");
    PFN_CPM pUnprotMem = (PFN_CPM)gp(c, "CryptUnprotectMemory");
    PFN_CredWriteW pCW = (PFN_CredWriteW)gp(a, "CredWriteW");
    PFN_CredReadW pCR = (PFN_CredReadW)gp(a, "CredReadW");
    PFN_CredDeleteW pCD = (PFN_CredDeleteW)gp(a, "CredDeleteW");
    PFN_CredFree pCF = (PFN_CredFree)gp(a, "CredFree");
    static const DWORD kPl[6] = { 0, 1, 16, 31, 100, 1000 };
    static const WCHAR *const kDesc[4] = { NULL, L"", L"Titania sweep71", L"\x00C4\x00F6\x00FC desc" };
    static BYTE plain[1024], ent1[32], ent2[32], mem[288], memc[288];

    for (volatile int step = 0; step < 200; step++) {
        char k[40], val[160], e[16], ex[200];
        WCHAR target[48];
        snprintf(k, sizeof(k), "fuzz.dpapi_cred.%03d", step);
        reseed(0x4450415049435237ULL, step);
        swprintf(target, 48, L"TitaniaSweep71_%d", (int)step);
        STEP_TRY
        uint32_t op = rng_u32(8);
        uint32_t pi = rng_u32(6);
        uint32_t di = rng_u32(4);
        uint32_t fl = rng_u32(8);
        uint32_t sub = rng_u32(8);
        uint32_t seed = rng_u32(0x10000);
        uint32_t en = rng_u32(3);   /* entropy length class: none, 8, 32 */
        long r = 0;
        DWORD gle = 0;
        snprintf(ex, sizeof(ex), "-");
        int okp = pProt && pUnprot, okm = pProtMem && pUnprotMem, okc = pCW && pCR && pCD && pCF;
        if ((op <= 3 && !okp) || ((op == 4 || op == 5) && !okm) || (op >= 6 && !okc)) { emit(k, "noapi", "-", "-"); continue; }
        fill_bytes(plain, sizeof(plain), seed);
        fill_bytes(ent1, sizeof(ent1), seed ^ 0x55);
        fill_bytes(ent2, sizeof(ent2), seed ^ 0xAA);

        if (op <= 2) {
            /* protect, then unprotect with the right entropy (op 0), wrong entropy (op 1) or a tampered blob (op 2) */
            DATA_BLOB in, out, back, e1, e2;
            DWORD flags = CRYPTPROTECT_UI_FORBIDDEN | (fl == 7 ? CRYPTPROTECT_LOCAL_MACHINE : 0);
            LPWSTR dout = NULL;
            in.cbData = kPl[pi]; in.pbData = kPl[pi] ? plain : NULL;
            e1.cbData = en ? (en == 1 ? 8 : 32) : 0; e1.pbData = ent1;
            e2.cbData = 32; e2.pbData = ent2;
            memset(&out, 0, sizeof(out));
            memset(&back, 0, sizeof(back));
            BOOL p = pProt(&in, kDesc[di], en ? &e1 : NULL, NULL, NULL, flags, &out);
            DWORD pg = p ? 0 : GetLastError();
            BOOL u = FALSE;
            if (p) {
                DATA_BLOB *ue = en ? &e1 : NULL;
                if (op == 1) ue = en ? (fl & 1 ? NULL : &e2) : &e2;
                if (op == 2 && out.cbData > 40) out.pbData[out.cbData - 1 - (fl & 1) * 32] ^= (BYTE)(1u << (seed & 7));
                SetLastError(0);
                u = pUnprot(&out, &dout, ue, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &back);
                gle = u ? 0 : GetLastError();
            } else gle = pg;
            int same = u ? back.cbData == in.cbData && (!in.cbData || !memcmp(back.pbData, plain, in.cbData)) : -1;
            int dsame = u ? (dout ? !wcscmp(dout, kDesc[di] ? kDesc[di] : L"") : 2) : -1;
            r = (long)p * 2 + (long)u;
            snprintf(val, sizeof(val), "%s:%lu:%u:%u:%lX", op == 0 ? "protect" : op == 1 ? "wrong_ent" : "tamper",
                     (unsigned long)in.cbData, di, en, (unsigned long)flags);
            /* ciphertext is random and its size depends on the DPAPI provider: only "longer than the input" */
            snprintf(ex, sizeof(ex), "grew=%d:same=%d:desc=%d:out=%lu", p ? out.cbData > in.cbData : -1, same, dsame,
                     u ? (unsigned long)back.cbData : 0UL);
            if (out.pbData) LocalFree(out.pbData);
            if (back.pbData) LocalFree(back.pbData);
            if (dout) LocalFree(dout);
        } else if (op == 3) {
            /* misuse: NULL input, NULL output, garbage blob, empty blob */
            DATA_BLOB in, out;
            in.cbData = 64; in.pbData = plain;
            memset(&out, 0, sizeof(out));
            SetLastError(0);
            if (sub < 2) r = pProt(sub ? &in : NULL, NULL, NULL, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, sub ? NULL : &out);
            else if (sub < 4) r = pUnprot(sub == 2 ? NULL : &in, NULL, NULL, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, sub == 2 ? &out : NULL);
            else {
                in.cbData = sub == 7 ? 0 : (DWORD)(sub * 24);
                r = pUnprot(&in, NULL, NULL, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &out);
            }
            gle = r ? 0 : GetLastError();
            if (out.pbData) LocalFree(out.pbData);
            snprintf(val, sizeof(val), "misuse:%u", sub);
        } else if (op == 4) {
            /* CryptProtectMemory round trip on block multiples */
            static const DWORD kMs[4] = { 16, 32, 256, 272 };
            DWORD n = kMs[sub & 3], f = fl % 3;
            fill_bytes(mem, n, seed);
            memcpy(memc, mem, n);
            BOOL p = pProtMem(mem, n, f);
            gle = p ? 0 : GetLastError();
            int chg = p ? memcmp(mem, memc, n) != 0 : -1;
            BOOL u = p ? pUnprotMem(mem, n, f) : FALSE;
            if (p && !u) gle = GetLastError();
            r = (long)p * 2 + (long)u;
            snprintf(val, sizeof(val), "protmem:%lu:%lu", (unsigned long)n, (unsigned long)f);
            snprintf(ex, sizeof(ex), "changed=%d:back=%d", chg, u ? !memcmp(mem, memc, n) : -1);
        } else if (op == 5) {
            /* invalid sizes and flags */
            static const DWORD kBs[5] = { 1, 15, 17, 0, 16 };
            static const DWORD kBf[3] = { 0, 3, 0x10 };
            DWORD n = kBs[sub % 5], f = kBf[fl % 3];
            if (n == 16 && f == 0) f = 3;
            fill_bytes(mem, 32, seed);
            memcpy(memc, mem, 32);
            SetLastError(0);
            BOOL p = (fl & 4) ? pUnprotMem(mem, n, f) : pProtMem(mem, n, f);
            gle = p ? 0 : GetLastError();
            r = p;
            snprintf(val, sizeof(val), "%s_bad:%lu:%lX", (fl & 4) ? "unprotmem" : "protmem", (unsigned long)n, (unsigned long)f);
            snprintf(ex, sizeof(ex), "untouched=%d", p ? -1 : !memcmp(mem, memc, 32));
        } else if (op == 6) {
            /* write / read / delete a private generic credential */
            static const DWORD kBl[6] = { 0, 1, 64, 512, 2560, 2561 };
            static const DWORD kPe[3] = { SW_PERSIST_SESSION, SW_PERSIST_SESSION, SW_PERSIST_LOCAL_MACHINE };
            SW_CREDW cr;
            SW_CREDW * got = NULL;
            memset(&cr, 0, sizeof(cr));
            cr.Type = SW_CRED_GENERIC;
            cr.TargetName = target;
            cr.Comment = fl & 1 ? (LPWSTR)L"sweep71 comment" : NULL;
            cr.UserName = fl & 2 ? (LPWSTR)L"sweep71user" : NULL;
            cr.CredentialBlobSize = kBl[sub % 6];
            cr.CredentialBlob = kBl[sub % 6] ? plain : NULL;
            cr.Persist = kPe[pi % 3];
            SetLastError(0);
            BOOL w = pCW(&cr, 0);
            gle = w ? 0 : GetLastError();
            BOOL rd = pCR(target, SW_CRED_GENERIC, 0, &got);
            DWORD rg = rd ? 0 : GetLastError();
            if (rd && got) {
                snprintf(ex, sizeof(ex), "rd=1:ty=%lu:pe=%lu:bl=%lu:%d:u=%08X:c=%08X:t=%d", (unsigned long)got->Type,
                         (unsigned long)got->Persist, (unsigned long)got->CredentialBlobSize,
                         got->CredentialBlobSize == cr.CredentialBlobSize &&
                             (!got->CredentialBlobSize || !memcmp(got->CredentialBlob, plain, got->CredentialBlobSize)),
                         fnv_wz(got->UserName), fnv_wz(got->Comment), got->TargetName && !wcscmp(got->TargetName, target));
                pCF(got);
            } else snprintf(ex, sizeof(ex), "rd=0:%lu", (unsigned long)rg);
            BOOL d1 = pCD(target, SW_CRED_GENERIC, 0);
            DWORD dg1 = d1 ? 0 : GetLastError();
            got = NULL;
            BOOL rd2 = pCR(target, SW_CRED_GENERIC, 0, &got);
            DWORD rg2 = rd2 ? 0 : GetLastError();
            if (got) pCF(got);
            {
                size_t l = strlen(ex);
                snprintf(ex + l, sizeof(ex) - l, ":del=%d/%lu:again=%d/%lu", d1, (unsigned long)dg1, rd2, (unsigned long)rg2);
            }
            r = w;
            snprintf(val, sizeof(val), "cred:%lu:%lu:%u", (unsigned long)cr.CredentialBlobSize, (unsigned long)cr.Persist, fl & 3);
        } else {
            /* credential misuse: missing targets, bad types/flags, NULL target */
            SW_CREDW cr;
            SW_CREDW * got = NULL;
            memset(&cr, 0, sizeof(cr));
            cr.Type = SW_CRED_GENERIC;
            cr.TargetName = target;
            cr.Persist = SW_PERSIST_SESSION;
            SetLastError(0);
            if (sub == 0) r = pCR(target, SW_CRED_GENERIC, 0, &got);
            else if (sub == 1) r = pCD(target, SW_CRED_GENERIC, 0);
            else if (sub == 2) { cr.Type = 0; r = pCW(&cr, 0); }
            else if (sub == 3) { cr.Type = 99; r = pCW(&cr, 0); }
            else if (sub == 4) { cr.TargetName = NULL; r = pCW(&cr, 0); }
            else if (sub == 5) r = pCW(&cr, 0x80);
            else if (sub == 6) r = pCR(target, SW_CRED_GENERIC, 0x80, &got);
            else { cr.Persist = 9; r = pCW(&cr, 0); }
            gle = r ? 0 : GetLastError();
            if (got) pCF(got);
            snprintf(val, sizeof(val), "cred_bad:%u", sub);
        }
        snprintf(e, sizeof(e), "%08lX", (unsigned long)gle);
        put_r(val, sizeof(val), r);
        emit(k, val, e, ex);
        STEP_END(k)
        if (pCD) pCD(target, SW_CRED_GENERIC, 0);   /* outside the guard: never leave a credential behind */
    }
}

/* =========================================================================
 * DOMAIN 4: hidden ListView / owner-data ListView / TreeView (200 steps)
 * ========================================================================= */
typedef HWND (WINAPI *PFN_CreateWindowExW)(DWORD, LPCWSTR, LPCWSTR, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, LPVOID);
typedef BOOL (WINAPI *PFN_DestroyWindow)(HWND);
typedef LRESULT (WINAPI *PFN_SendMessageW)(HWND, UINT, WPARAM, LPARAM);
typedef BOOL (WINAPI *PFN_InitCCEx)(const INITCOMMONCONTROLSEX *);

static const WCHAR *const kLvText[8] = {
    L"alpha", L"Bravo", L"charlie", L"alphabet", L"", L"\x00C4rger", L"delta echo", L"ALPHA",
};

static PFN_SendMessageW g_snd;
#define SM(h, m, w, l) g_snd((h), (m), (WPARAM)(w), (LPARAM)(l))

/* model tree: the control's handles are only compared, never logged */
#define TV_MAX 40
static HTREEITEM g_tvh[TV_MAX];
static int g_tvpar[TV_MAX];   /* -1 = root level, -2 = unused */

static int tv_slot(HTREEITEM h)
{
    if (!h) return -1;
    for (int i = 0; i < TV_MAX; i++) if (g_tvpar[i] != -2 && g_tvh[i] == h) return i;
    return -9;
}

static int tv_count(void)
{
    int n = 0;
    for (int i = 0; i < TV_MAX; i++) n += g_tvpar[i] != -2;
    return n;
}

static void tv_drop(int s)
{
    g_tvpar[s] = -2;
    for (int i = 0; i < TV_MAX; i++) if (g_tvpar[i] == s) tv_drop(i);
}

static void tv_clear(void)
{
    for (int i = 0; i < TV_MAX; i++) g_tvpar[i] = -2;
}

static int tv_pick(uint32_t a)
{
    int n = tv_count();
    if (!n) return -1;
    int want = (int)(a % (uint32_t)n);
    for (int i = 0; i < TV_MAX; i++) if (g_tvpar[i] != -2 && want-- == 0) return i;
    return -1;
}

static void fuzz_cc_lv_tv(void)
{
    HMODULE u = LoadLibraryA("user32.dll");
    HMODULE m = LoadLibraryA("comctl32.dll");
    PFN_CreateWindowExW pCreate = (PFN_CreateWindowExW)gp(u, "CreateWindowExW");
    PFN_DestroyWindow pDestroy = (PFN_DestroyWindow)gp(u, "DestroyWindow");
    PFN_InitCCEx pInit = (PFN_InitCCEx)gp(m, "InitCommonControlsEx");
    INITCOMMONCONTROLSEX icc;
    BOOL ini = FALSE;
    static HWND lv, lvo, tv;
    g_snd = (PFN_SendMessageW)gp(u, "SendMessageW");
    icc.dwSize = sizeof(icc);
    icc.dwICC = ICC_LISTVIEW_CLASSES | ICC_TREEVIEW_CLASSES;
    if (pInit) ini = pInit(&icc);
    if (pCreate && pDestroy && g_snd) {
        HINSTANCE hi = GetModuleHandleW(NULL);
        lv = pCreate(0, WC_LISTVIEWW, L"", WS_POPUP | LVS_REPORT | LVS_SHOWSELALWAYS, 0, 0, 200, 200, NULL, NULL, hi, NULL);
        lvo = pCreate(0, WC_LISTVIEWW, L"", WS_POPUP | LVS_REPORT | LVS_OWNERDATA, 0, 0, 200, 200, NULL, NULL, hi, NULL);
        tv = pCreate(0, WC_TREEVIEWW, L"", WS_POPUP | TVS_HASBUTTONS | TVS_HASLINES | TVS_LINESATROOT, 0, 0, 200, 200, NULL,
                     NULL, hi, NULL);
    }
    tv_clear();
    if (lv) {
        LVCOLUMNW col;
        memset(&col, 0, sizeof(col));
        col.mask = LVCF_TEXT | LVCF_WIDTH;
        col.cx = 80;
        col.pszText = (LPWSTR)L"Name";
        SM(lv, LVM_INSERTCOLUMNW, 0, &col);
    }

    for (volatile int step = 0; step < 200; step++) {
        char k[40], val[160], ex[200];
        snprintf(k, sizeof(k), "fuzz.cc_lv_tv.%03d", step);
        reseed(0x43434C5654563731ULL, step);
        STEP_TRY
        uint32_t op = rng_u32(13);
        uint32_t a = rng_u32(64);
        uint32_t b = rng_u32(8);
        uint32_t c = rng_u32(8);
        uint32_t ti = rng_u32(8);
        if ((op <= 5 && !lv) || (op == 6 && !lvo) || (op >= 7 && !tv)) {
            snprintf(val, sizeof(val), "nowin:%d", ini);
            emit(k, val, "0", "-");
            continue;
        }
        long r = 0;
        snprintf(ex, sizeof(ex), "-");
        if (op <= 5) {
            LRESULT n0 = SM(lv, LVM_GETITEMCOUNT, 0, 0);
            int idx = b == 0 ? -1 - (int)c : (int)(a % (uint32_t)(n0 + 2));
            if (n0 < 4 && ti < 5) op = 0;   /* grow a near-empty list first */
            if (op == 0) {
                LVITEMW it;
                memset(&it, 0, sizeof(it));
                if (n0 >= 48) SM(lv, LVM_DELETEALLITEMS, 0, 0);
                it.mask = LVIF_TEXT | LVIF_PARAM;
                it.iItem = c == 7 ? 0x7FFFFFFF : idx < 0 ? 0 : idx;
                it.iSubItem = b == 1 ? 1 : 0;   /* a subitem insert fails */
                it.pszText = (LPWSTR)kLvText[ti];
                it.lParam = (LPARAM)step;
                r = (long)SM(lv, LVM_INSERTITEMW, 0, &it);
                snprintf(val, sizeof(val), "lv_ins:%d:%d:%u", it.iItem == 0x7FFFFFFF ? -7 : it.iItem, it.iSubItem, ti);
            } else if (op == 1) {
                LVITEMW it;
                WCHAR buf[64];
                memset(&it, 0, sizeof(it));
                memset(buf, 0, sizeof(buf));
                it.mask = LVIF_TEXT | LVIF_STATE | LVIF_PARAM;
                it.iItem = idx;
                it.iSubItem = b == 7 ? 1 : 0;
                it.stateMask = LVIS_SELECTED | LVIS_FOCUSED;
                it.pszText = buf;
                it.cchTextMax = c == 6 ? 3 : 64;
                it.lParam = -5;
                r = (long)SM(lv, LVM_GETITEMW, 0, &it);
                snprintf(val, sizeof(val), "lv_get:%d:%d:%d", idx, it.iSubItem, it.cchTextMax);
                snprintf(ex, sizeof(ex), "t=%08X:st=%X:lp=%ld", r ? fnv_wz(it.pszText) : 0, r ? it.state & it.stateMask : 0,
                         r && !it.iSubItem ? (long)it.lParam : -5L);
            } else if (op == 2) {
                LVITEMW it;
                memset(&it, 0, sizeof(it));
                it.stateMask = LVIS_SELECTED | (c & 1 ? LVIS_FOCUSED : 0);
                it.state = b & 1 ? it.stateMask : 0;
                int at = c == 7 ? -1 : idx;   /* -1 = all items */
                r = (long)SM(lv, LVM_SETITEMSTATE, at, &it);
                LRESULT f = SM(lv, LVM_GETNEXTITEM, -1, LVNI_SELECTED);
                LRESULT f2 = f >= 0 ? SM(lv, LVM_GETNEXTITEM, f, LVNI_SELECTED) : -9;
                LRESULT fo = SM(lv, LVM_GETNEXTITEM, -1, LVNI_FOCUSED);
                snprintf(val, sizeof(val), "lv_state:%d:%X:%X", at, it.stateMask, it.state);
                snprintf(ex, sizeof(ex), "sel=%ld,%ld:selcnt=%ld:foc=%ld:all=%ld", (long)f, (long)f2,
                         (long)SM(lv, LVM_GETSELECTEDCOUNT, 0, 0), (long)fo, (long)SM(lv, LVM_GETNEXTITEM, idx, LVNI_ALL));
            } else if (op == 3) {
                if (b == 7) { r = (long)SM(lv, LVM_DELETEALLITEMS, 0, 0); snprintf(val, sizeof(val), "lv_delall"); }
                else { r = (long)SM(lv, LVM_DELETEITEM, idx, 0); snprintf(val, sizeof(val), "lv_del:%d", idx); }
            } else if (op == 4) {
                LVCOLUMNW col;
                memset(&col, 0, sizeof(col));
                col.mask = LVCF_TEXT | LVCF_WIDTH | LVCF_SUBITEM;
                col.cx = 20 + (int)a;
                col.iSubItem = (int)(c & 3);
                col.pszText = (LPWSTR)kLvText[ti];
                r = (long)SM(lv, LVM_INSERTCOLUMNW, b == 7 ? 0x7FFF : (int)(c & 3), &col);
                if (n0 > 0) {
                    LVITEMW it;
                    memset(&it, 0, sizeof(it));
                    it.iSubItem = (int)(c & 3);
                    it.pszText = (LPWSTR)kLvText[(ti + 1) & 7];
                    SM(lv, LVM_SETITEMTEXTW, a % (uint32_t)n0, &it);
                }
                snprintf(val, sizeof(val), "lv_col:%d:%u", b == 7 ? 0x7FFF : (int)(c & 3), ti);
            } else {
                static const UINT kFi[3] = { LVFI_STRING, LVFI_PARTIAL | LVFI_STRING, LVFI_PARAM };
                LVFINDINFOW fi;
                memset(&fi, 0, sizeof(fi));
                fi.flags = kFi[c % 3] | (b & 1 ? LVFI_WRAP : 0);
                fi.psz = kLvText[ti];
                fi.lParam = (LPARAM)a;
                int start = b < 4 ? -1 : idx;
                r = (long)SM(lv, LVM_FINDITEMW, start, &fi);
                snprintf(val, sizeof(val), "lv_find:%d:%X:%u", start, fi.flags, ti);
            }
            if (!strcmp(ex, "-")) snprintf(ex, sizeof(ex), "n=%ld->%ld", (long)n0, (long)SM(lv, LVM_GETITEMCOUNT, 0, 0));
        } else if (op == 6) {
            /* owner-data list view: count and selection are the control's only item state */
            static const LPARAM kCnt[6] = { 0, 1, 10, 100, 100000, -1 };
            if (b < 4) {
                LPARAM cnt = kCnt[a % 6];
                r = (long)SM(lvo, LVM_SETITEMCOUNT, cnt, c & 1 ? LVSICF_NOSCROLL : 0);
                snprintf(val, sizeof(val), "lvo_count:%ld:%u", (long)cnt, c & 1);
            } else {
                LVITEMW it;
                LRESULT n = SM(lvo, LVM_GETITEMCOUNT, 0, 0);
                int at = b == 7 ? -1 : (int)(n > 0 ? (LRESULT)a % n : 0) + (c == 7 ? (int)n : 0);
                memset(&it, 0, sizeof(it));
                it.stateMask = LVIS_SELECTED;
                it.state = c & 1 ? LVIS_SELECTED : 0;
                r = (long)SM(lvo, LVM_SETITEMSTATE, at, &it);
                snprintf(val, sizeof(val), "lvo_sel:%d:%u", at, c & 1);
            }
            snprintf(ex, sizeof(ex), "n=%ld:sel=%ld:selcnt=%ld", (long)SM(lvo, LVM_GETITEMCOUNT, 0, 0),
                     (long)SM(lvo, LVM_GETNEXTITEM, -1, LVNI_SELECTED), (long)SM(lvo, LVM_GETSELECTEDCOUNT, 0, 0));
        } else {
            LRESULT n0 = SM(tv, TVM_GETCOUNT, 0, 0);
            int sl = tv_pick(a);
            HTREEITEM h = sl >= 0 ? g_tvh[sl] : NULL;
            if (tv_count() < 6 && ti < 5) op = 7;   /* grow a near-empty tree first */
            if (op == 7) {
                static const HTREEITEM kAfter[3] = { TVI_FIRST, TVI_LAST, TVI_SORT };
                TVINSERTSTRUCTW is;
                int fs = -1;
                if (tv_count() >= TV_MAX - 4) { SM(tv, TVM_DELETEITEM, 0, TVI_ROOT); tv_clear(); n0 = 0; sl = -1; h = NULL; }
                for (int i = 0; i < TV_MAX; i++) if (g_tvpar[i] == -2) { fs = i; break; }
                memset(&is, 0, sizeof(is));
                is.hParent = (b < 3 || !h) ? TVI_ROOT : h;
                is.hInsertAfter = kAfter[c % 3];
                is.item.mask = TVIF_TEXT | TVIF_PARAM;
                is.item.pszText = (LPWSTR)kLvText[ti];
                is.item.lParam = (LPARAM)step;
                HTREEITEM ni = (HTREEITEM)SM(tv, TVM_INSERTITEMW, 0, &is);
                if (ni && fs >= 0) { g_tvh[fs] = ni; g_tvpar[fs] = is.hParent == TVI_ROOT ? -1 : sl; }
                r = ni != NULL;
                snprintf(val, sizeof(val), "tv_ins:%d:%u:%u", is.hParent == TVI_ROOT ? -1 : sl, c % 3, ti);
            } else if (op == 8) {
                static const UINT kGn[6] = { TVGN_ROOT, TVGN_NEXT, TVGN_PREVIOUS, TVGN_PARENT, TVGN_CHILD, TVGN_CARET };
                UINT code = kGn[c % 6];
                /* relative codes need an item: never hand the control a NULL there */
                int rel = code != TVGN_ROOT && code != TVGN_CARET && code != TVGN_CHILD;
                HTREEITEM x = rel && !h ? NULL : (HTREEITEM)SM(tv, TVM_GETNEXTITEM, code, code == TVGN_ROOT || code == TVGN_CARET ? NULL : h);
                r = rel && !h ? -8 : tv_slot(x);
                snprintf(val, sizeof(val), "tv_next:%d:%u", sl, code);
            } else if (op == 9) {
                static const UINT kEx[4] = { TVE_EXPAND, TVE_COLLAPSE, TVE_TOGGLE, 0 };
                UINT act = kEx[c & 3];
                r = h ? (long)SM(tv, TVM_EXPAND, act, h) : -8;
                LRESULT st = h ? SM(tv, TVM_GETITEMSTATE, h, TVIS_EXPANDED) : -1;
                snprintf(val, sizeof(val), "tv_expand:%d:%X", sl, act);
                snprintf(ex, sizeof(ex), "exp=%ld", st < 0 ? -1L : (long)((st & TVIS_EXPANDED) != 0));
            } else if (op == 10) {
                r = (long)SM(tv, TVM_SELECTITEM, TVGN_CARET, b == 7 ? NULL : h);
                HTREEITEM cs = (HTREEITEM)SM(tv, TVM_GETNEXTITEM, TVGN_CARET, 0);
                int par = cs ? tv_slot((HTREEITEM)SM(tv, TVM_GETNEXTITEM, TVGN_PARENT, cs)) : -9;
                LRESULT pst = par >= 0 ? SM(tv, TVM_GETITEMSTATE, g_tvh[par], TVIS_EXPANDED) : 0;
                snprintf(val, sizeof(val), "tv_select:%d", b == 7 ? -1 : sl);
                snprintf(ex, sizeof(ex), "caret=%d:par=%d:par_exp=%d", tv_slot(cs), par, (pst & TVIS_EXPANDED) != 0);
            } else if (op == 11) {
                if (b == 7 || !h) {
                    r = (long)SM(tv, TVM_DELETEITEM, 0, c & 1 ? NULL : TVI_ROOT);
                    if (r) tv_clear();
                    snprintf(val, sizeof(val), "tv_delall:%u", c & 1);
                } else {
                    r = (long)SM(tv, TVM_DELETEITEM, 0, h);
                    if (r) tv_drop(sl);
                    snprintf(val, sizeof(val), "tv_del:%d", sl);
                }
            } else {
                TVITEMW it;
                WCHAR buf[64];
                memset(&it, 0, sizeof(it));
                memset(buf, 0, sizeof(buf));
                it.mask = TVIF_TEXT | TVIF_CHILDREN | TVIF_PARAM | TVIF_HANDLE;
                it.hItem = h;
                it.pszText = buf;
                it.cchTextMax = c == 6 ? 4 : 64;
                it.lParam = -5;
                r = h ? (long)SM(tv, TVM_GETITEMW, 0, &it) : -9;
                snprintf(val, sizeof(val), "tv_get:%d:%d", sl, it.cchTextMax);
                snprintf(ex, sizeof(ex), "t=%08X:ch=%d:lp=%ld", r > 0 ? fnv_wz(it.pszText) : 0, r > 0 ? it.cChildren : -1,
                         r > 0 ? (long)it.lParam : -5L);
            }
            {
                size_t l = strlen(ex);
                if (!strcmp(ex, "-")) l = 0;
                snprintf(ex + l, sizeof(ex) - l, "%sn=%ld->%ld:model=%d", l ? ":" : "", (long)n0, (long)SM(tv, TVM_GETCOUNT, 0, 0),
                         tv_count());
            }
        }
        put_r(val, sizeof(val), r);
        emit(k, val, "0", ex);
        STEP_END(k)
    }
    if (lv) pDestroy(lv);
    if (lvo) pDestroy(lvo);
    if (tv) pDestroy(tv);
    lv = lvo = tv = NULL;
}

/* =========================================================================
 * DOMAIN 5: crypt32 ASN.1 encode/decode + binary <-> string (200 steps)
 * ========================================================================= */
typedef BOOL (WINAPI *PFN_Enc)(DWORD, LPCSTR, const void *, DWORD, PCRYPT_ENCODE_PARA, void *, DWORD *);
typedef BOOL (WINAPI *PFN_Dec)(DWORD, LPCSTR, const BYTE *, DWORD, DWORD, PCRYPT_DECODE_PARA, void *, DWORD *);
typedef BOOL (WINAPI *PFN_B2S)(const BYTE *, DWORD, DWORD, LPWSTR, DWORD *);
typedef BOOL (WINAPI *PFN_S2B)(LPCWSTR, DWORD, DWORD, BYTE *, DWORD *, DWORD *, DWORD *);

#define ENC_T (X509_ASN_ENCODING | PKCS_7_ASN_ENCODING)
static PFN_Enc g_enc;
static PFN_Dec g_dec;
static BYTE g_der[1024];

/* size query, undersized buffer, exact encode; returns encoded length or 0 (gle set) */
static DWORD asn_encode(LPCSTR type, const void *info, DWORD *gle, char *note, size_t cap)
{
    DWORD need = 0, lo_cb, cb;
    SetLastError(0);
    if (!g_enc(ENC_T, type, info, 0, NULL, NULL, &need)) {
        *gle = GetLastError();
        snprintf(note, cap, "need=%lu", (unsigned long)need);   /* invalid string errors report the bad index here */
        return 0;
    }
    lo_cb = need ? need - 1 : 0;
    BOOL sr = g_enc(ENC_T, type, info, 0, NULL, g_der, &lo_cb);
    DWORD sg = sr ? 0 : GetLastError();
    cb = sizeof(g_der);
    if (need > sizeof(g_der) || !g_enc(ENC_T, type, info, 0, NULL, g_der, &cb)) { *gle = GetLastError(); return 0; }
    *gle = 0;
    snprintf(note, cap, "need=%lu:short=%d/%lu/%lu", (unsigned long)need, sr, (unsigned long)sg, (unsigned long)lo_cb);
    return cb;
}

/* decode with CRYPT_DECODE_ALLOC_FLAG; caller LocalFree()s */
static void *asn_decode(LPCSTR type, const BYTE *p, DWORD n, DWORD *gle)
{
    void *out = NULL;
    DWORD cb = 0;
    SetLastError(0);
    if (!g_dec(ENC_T, type, p, n, CRYPT_DECODE_ALLOC_FLAG, NULL, &out, &cb)) { *gle = GetLastError(); return NULL; }
    *gle = 0;
    return out;
}

static const char *const kOid[6] = { "2.5.4.3", "2.5.4.10", "2.5.4.6", "1.2.840.113549.1.9.1", "1.3.6.1.5.5.7.3.1", "2.5.29.37" };
static const char *const kBadOid[3] = { "1.x.3", "", "9" };
static const WCHAR *const kAsnStr[6] = { L"Hello", L"12345", L"a@b.c", L"", L"\x00E9t\x00E9", L"Mixed Case-01" };

static void fuzz_asn1_crypt(void)
{
    HMODULE c = LoadLibraryA("crypt32.dll");
    PFN_B2S pB2S = (PFN_B2S)gp(c, "CryptBinaryToStringW");
    PFN_S2B pS2B = (PFN_S2B)gp(c, "CryptStringToBinaryW");
    static BYTE raw[64], dec[256];
    static WCHAR str[512];
    g_enc = (PFN_Enc)gp(c, "CryptEncodeObjectEx");
    g_dec = (PFN_Dec)gp(c, "CryptDecodeObjectEx");

    for (volatile int step = 0; step < 200; step++) {
        char k[40], val[160], e[16], ex[220], note[64];
        snprintf(k, sizeof(k), "fuzz.asn1_crypt.%03d", step);
        reseed(0x41534E3143525937ULL, step);
        STEP_TRY
        uint32_t op = rng_u32(12);
        uint32_t a = rng_u32(16);
        uint32_t b = rng_u32(8);
        uint32_t sl = rng_u32(41);
        uint32_t seed = rng_u32(0x10000);
        int32_t iv = (int32_t)(uint32_t)rng_next();
        if ((op < 11 && (!g_enc || !g_dec)) || (op == 11 && (!pB2S || !pS2B))) { emit(k, "noapi", "-", "-"); continue; }
        fill_bytes(raw, sizeof(raw), seed);
        DWORD gle = 0, dg = 0, n = 0;
        long r = 0;
        void *d = NULL;
        uint32_t eh = 0;
        snprintf(ex, sizeof(ex), "-");
        note[0] = 0;

        if (op == 0) {
            static const int32_t kIv[10] = { 0, 1, -1, 127, 128, -128, -129, 0x7FFFFFFF, (int32_t)0x80000000u, 256 };
            int32_t v = a < 10 ? kIv[a] : iv;
            n = asn_encode(X509_INTEGER, &v, &gle, note, sizeof(note));
            if (n) d = asn_decode(X509_INTEGER, g_der, n, &dg);
            snprintf(val, sizeof(val), "int:%ld", (long)v);
            snprintf(ex, sizeof(ex), "rt=%d:%s", d ? *(int32_t *)d == v : -1, note);
        } else if (op == 1) {
            CRYPT_INTEGER_BLOB ib;
            ib.cbData = a % 10;
            ib.pbData = raw;
            if (b == 0 && ib.cbData) raw[ib.cbData - 1] = 0;      /* redundant sign byte */
            if (b == 1 && ib.cbData) raw[ib.cbData - 1] = 0xFF;
            n = asn_encode(X509_MULTI_BYTE_INTEGER, &ib, &gle, note, sizeof(note));
            if (n) d = asn_decode(X509_MULTI_BYTE_INTEGER, g_der, n, &dg);
            CRYPT_INTEGER_BLOB *o = (CRYPT_INTEGER_BLOB *)d;
            snprintf(val, sizeof(val), "mbint:%lu:%u", (unsigned long)ib.cbData, b < 2 ? b : 9);
            snprintf(ex, sizeof(ex), "dec=%lu:%08X:%s", o ? (unsigned long)o->cbData : 0UL, o ? fnv(o->pbData, o->cbData) : 0, note);
        } else if (op == 2) {
            CRYPT_DATA_BLOB ob;
            ob.cbData = sl;
            ob.pbData = raw;
            n = asn_encode(X509_OCTET_STRING, &ob, &gle, note, sizeof(note));
            if (n) d = asn_decode(X509_OCTET_STRING, g_der, n, &dg);
            CRYPT_DATA_BLOB *o = (CRYPT_DATA_BLOB *)d;
            snprintf(val, sizeof(val), "octets:%lu", (unsigned long)ob.cbData);
            snprintf(ex, sizeof(ex), "rt=%d:%s", o ? o->cbData == ob.cbData && (!o->cbData || !memcmp(o->pbData, raw, o->cbData)) : -1, note);
        } else if (op == 3) {
            static const DWORD kVt[6] = { CERT_RDN_PRINTABLE_STRING, CERT_RDN_IA5_STRING, CERT_RDN_UTF8_STRING,
                                          CERT_RDN_BMP_STRING, CERT_RDN_NUMERIC_STRING, CERT_RDN_ANY_TYPE };
            CERT_NAME_VALUE nv;
            const WCHAR *s = kAsnStr[a % 6];
            nv.dwValueType = kVt[b % 6];
            nv.Value.pbData = (BYTE *)s;
            nv.Value.cbData = (DWORD)(wcslen(s) * sizeof(WCHAR));
            n = asn_encode(X509_UNICODE_ANY_STRING, &nv, &gle, note, sizeof(note));
            if (n) d = asn_decode(X509_UNICODE_ANY_STRING, g_der, n, &dg);
            CERT_NAME_VALUE *o = (CERT_NAME_VALUE *)d;
            snprintf(val, sizeof(val), "ustr:%lu:%u", (unsigned long)nv.dwValueType, a % 6);
            snprintf(ex, sizeof(ex), "dec=%lu:%08X:%s", o ? (unsigned long)o->dwValueType : 0UL,
                     o ? fnv(o->Value.pbData, o->Value.cbData) : 0, note);
        } else if (op == 4) {
            static const char *const kVal[4] = { "Titania", "Sweep 71", "DE", "a@b.example" };
            CERT_RDN_ATTR at[3];
            CERT_RDN rdn[3];
            CERT_NAME_INFO ni;
            DWORD cnt = a % 4;
            for (DWORD i = 0; i < cnt; i++) {
                DWORD oi = (b + i) % 4;
                at[i].pszObjId = (LPSTR)kOid[oi];
                at[i].dwValueType = oi == 3 ? CERT_RDN_IA5_STRING : CERT_RDN_PRINTABLE_STRING;
                at[i].Value.pbData = (BYTE *)kVal[oi];
                at[i].Value.cbData = (DWORD)strlen(kVal[oi]);
                rdn[i].cRDNAttr = 1;
                rdn[i].rgRDNAttr = &at[i];
            }
            if (b == 7 && cnt) at[0].pszObjId = (LPSTR)kBadOid[seed % 3];
            ni.cRDN = cnt;
            ni.rgRDN = rdn;
            n = asn_encode(X509_NAME, &ni, &gle, note, sizeof(note));
            if (n) d = asn_decode(X509_NAME, g_der, n, &dg);
            CERT_NAME_INFO *o = (CERT_NAME_INFO *)d;
            uint32_t h = 2166136261u;
            if (o)
                for (DWORD i = 0; i < o->cRDN && i < 8; i++)
                    for (DWORD j = 0; j < o->rgRDN[i].cRDNAttr && j < 4; j++) {
                        CERT_RDN_ATTR *x = &o->rgRDN[i].rgRDNAttr[j];
                        h = fnv_acc(h, x->pszObjId, strlen(x->pszObjId));
                        h = fnv_acc(h, &x->dwValueType, sizeof(DWORD));
                        h = fnv_acc(h, x->Value.pbData, x->Value.cbData);
                    }
            snprintf(val, sizeof(val), "name:%lu:%u", (unsigned long)cnt, b);
            snprintf(ex, sizeof(ex), "rdn=%ld:h=%08X:%s", o ? (long)o->cRDN : -1L, o ? h : 0, note);
        } else if (op == 5) {
            CERT_BASIC_CONSTRAINTS2_INFO bc;
            bc.fCA = b & 1;
            bc.fPathLenConstraint = (b >> 1) & 1;
            bc.dwPathLenConstraint = b & 4 ? (DWORD)seed : a;
            n = asn_encode(X509_BASIC_CONSTRAINTS2, &bc, &gle, note, sizeof(note));
            if (n) d = asn_decode(X509_BASIC_CONSTRAINTS2, g_der, n, &dg);
            CERT_BASIC_CONSTRAINTS2_INFO *o = (CERT_BASIC_CONSTRAINTS2_INFO *)d;
            snprintf(val, sizeof(val), "bc2:%d:%d:%lu", bc.fCA, bc.fPathLenConstraint, (unsigned long)bc.dwPathLenConstraint);
            snprintf(ex, sizeof(ex), "dec=%d:%d:%lu:%s", o ? o->fCA : -1, o ? o->fPathLenConstraint : -1,
                     o && o->fPathLenConstraint ? (unsigned long)o->dwPathLenConstraint : 0UL, note);
        } else if (op == 6 || op == 9) {
            /* KEY_USAGE trims trailing zero bits (named bit list); X509_BITS keeps them */
            CRYPT_BIT_BLOB bb;
            LPCSTR ty = op == 6 ? X509_KEY_USAGE : X509_BITS;
            bb.cbData = op == 6 ? a % 3 : a % 6;
            bb.pbData = raw;
            bb.cUnusedBits = b;
            if (bb.cbData && (seed & 1)) raw[bb.cbData - 1] &= 0xF0;
            n = asn_encode(ty, &bb, &gle, note, sizeof(note));
            if (n) d = asn_decode(ty, g_der, n, &dg);
            CRYPT_BIT_BLOB *o = (CRYPT_BIT_BLOB *)d;
            snprintf(val, sizeof(val), "%s:%lu:%lu", op == 6 ? "keyusage" : "bits", (unsigned long)bb.cbData, (unsigned long)bb.cUnusedBits);
            snprintf(ex, sizeof(ex), "dec=%lu:%lu:%08X:%s", o ? (unsigned long)o->cbData : 0UL, o ? (unsigned long)o->cUnusedBits : 0UL,
                     o ? fnv(o->pbData, o->cbData) : 0, note);
        } else if (op == 7) {
            LPSTR ids[4];
            CERT_ENHKEY_USAGE eu;
            eu.cUsageIdentifier = a % 4;
            for (DWORD i = 0; i < eu.cUsageIdentifier; i++) ids[i] = (LPSTR)kOid[(b + i * 2) % 6];
            if (b == 7 && eu.cUsageIdentifier) ids[eu.cUsageIdentifier - 1] = (LPSTR)kBadOid[seed % 3];
            eu.rgpszUsageIdentifier = ids;
            n = asn_encode(X509_ENHANCED_KEY_USAGE, &eu, &gle, note, sizeof(note));
            if (n) d = asn_decode(X509_ENHANCED_KEY_USAGE, g_der, n, &dg);
            CERT_ENHKEY_USAGE *o = (CERT_ENHKEY_USAGE *)d;
            uint32_t h = 2166136261u;
            if (o) for (DWORD i = 0; i < o->cUsageIdentifier && i < 8; i++) h = fnv_acc(h, o->rgpszUsageIdentifier[i], strlen(o->rgpszUsageIdentifier[i]) + 1);
            snprintf(val, sizeof(val), "eku:%lu:%u", (unsigned long)eu.cUsageIdentifier, b);
            snprintf(ex, sizeof(ex), "dec=%ld:%08X:%s", o ? (long)o->cUsageIdentifier : -1L, o ? h : 0, note);
        } else if (op == 8) {
            static const WORD kYr[7] = { 1949, 1950, 1999, 2000, 2049, 2050, 2024 };
            SYSTEMTIME st;
            FILETIME ft;
            memset(&st, 0, sizeof(st));
            st.wYear = kYr[a % 7];
            st.wMonth = (WORD)(1 + seed % 12);
            st.wDay = (WORD)(1 + seed % 28);
            st.wHour = (WORD)(b * 3);
            st.wMinute = (WORD)(seed % 60);
            st.wSecond = (WORD)((seed >> 6) % 60);
            st.wMilliseconds = (WORD)(b == 7 ? 500 : 0);
            SystemTimeToFileTime(&st, &ft);
            n = asn_encode(PKCS_UTC_TIME, &ft, &gle, note, sizeof(note));
            if (n) d = asn_decode(PKCS_UTC_TIME, g_der, n, &dg);
            FILETIME *o = (FILETIME *)d;
            snprintf(val, sizeof(val), "utc:%u-%02u-%02u:%u", st.wYear, st.wMonth, st.wDay, st.wMilliseconds);
            snprintf(ex, sizeof(ex), "rt=%d:%s", o ? o->dwLowDateTime == ft.dwLowDateTime && o->dwHighDateTime == ft.dwHighDateTime : -1, note);
        } else if (op == 10) {
            /* malformed DER: truncated, wrong tag, indefinite/overlong length, trailing garbage, random bytes */
            static const BYTE kBad[8][8] = {
                { 0x02, 0x05, 0x01 }, { 0x04, 0x02, 0x01, 0x02 }, { 0x30, 0x80, 0x02, 0x01, 0x01, 0x00, 0x00 },
                { 0x02, 0x84, 0xFF, 0xFF, 0xFF, 0xFF, 0x01 }, { 0x02, 0x01, 0x05, 0x00 }, { 0x17, 0x03, '9', '9', '1' },
                { 0x03, 0x02, 0x09, 0xFF }, { 0x30, 0x03, 0x06, 0x01, 0x80 },
            };
            static const BYTE kBadLen[8] = { 3, 4, 7, 7, 4, 5, 4, 5 };
            static const LPCSTR kTy[8] = { X509_INTEGER, X509_OCTET_STRING, X509_NAME, X509_MULTI_BYTE_INTEGER,
                                           X509_BASIC_CONSTRAINTS2, PKCS_UTC_TIME, X509_BITS, X509_ENHANCED_KEY_USAGE };
            LPCSTR ty = kTy[a % 8];
            const BYTE *p = b < 6 ? kBad[(a + b) % 8] : raw;
            DWORD pn = b < 6 ? kBadLen[(a + b) % 8] : (b == 6 ? 0 : sl % 12 + 1);
            DWORD cb = sizeof(dec);
            SetLastError(0);
            r = g_dec(ENC_T, ty, p, pn, 0, NULL, dec, &cb);
            gle = r ? 0 : GetLastError();
            snprintf(val, sizeof(val), "baddec:%u:%lu:%u", a % 8, (unsigned long)pn, b < 6 ? (a + b) % 8 : 99);
            snprintf(e, sizeof(e), "%08lX", (unsigned long)gle);
            put_r(val, sizeof(val), r);
            emit(k, val, e, "-");
            continue;
        } else {
            /* CryptBinaryToStringW / CryptStringToBinaryW */
            static const DWORD kFmt[6] = { CRYPT_STRING_BASE64, CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, CRYPT_STRING_HEX,
                                           CRYPT_STRING_HEXRAW, CRYPT_STRING_BASE64HEADER, CRYPT_STRING_HEXASCIIADDR };
            DWORD f = kFmt[a % 6], cch = 0, cch2, bn = sizeof(dec), skip = 77, outf = 77;
            DWORD bl = sl;
            SetLastError(0);
            BOOL q = pB2S(raw, bl, f, NULL, &cch);
            DWORD qg = q ? 0 : GetLastError();
            cch2 = cch <= 512 ? cch : 0;
            BOOL w = q && cch2 ? pB2S(raw, bl, f, str, &cch2) : FALSE;
            uint32_t sh = w ? fnv(str, cch2 * sizeof(WCHAR)) : 0;
            DWORD df = (b & 1) ? (f & 0xFFFF) : ((f & 0xFFFF) == CRYPT_STRING_HEXRAW ? CRYPT_STRING_HEX_ANY :
                                                 (f & 0xFFFF) == CRYPT_STRING_HEXASCIIADDR ? CRYPT_STRING_HEXASCIIADDR : CRYPT_STRING_ANY);
            if (w && b == 6 && cch2 > 2) str[cch2 / 2] = L'!';   /* malformed input */
            BOOL bk = w ? pS2B(str, b == 4 ? 0 : cch2, df, dec, &bn, &skip, &outf) : FALSE;
            DWORD bg = w && !bk ? GetLastError() : 0;
            r = (long)q * 2 + (long)w;
            gle = qg;
            snprintf(val, sizeof(val), "b2s:%lu:%lX:%lX", (unsigned long)bl, (unsigned long)f, (unsigned long)df);
            snprintf(ex, sizeof(ex), "cch=%lu,%lu:h=%08X:back=%d/%08lX:%lu:rt=%d:skip=%lu:fl=%lu", (unsigned long)cch,
                     (unsigned long)cch2, sh, bk, (unsigned long)bg, bk ? (unsigned long)bn : 0UL,
                     bk ? bn == bl && !memcmp(dec, raw, bl) : -1, bk ? (unsigned long)skip : 0UL, bk ? (unsigned long)outf : 0UL);
            snprintf(e, sizeof(e), "%08lX", (unsigned long)gle);
            put_r(val, sizeof(val), r);
            emit(k, val, e, ex);
            continue;
        }
        if (n) eh = fnv(g_der, n);
        r = (long)n;
        {
            size_t l = strlen(ex);
            snprintf(ex + l, sizeof(ex) - l, ":der=%08X:dg=%08lX", eh, (unsigned long)dg);
        }
        if (d) LocalFree(d);
        snprintf(e, sizeof(e), "%08lX", (unsigned long)gle);
        put_r(val, sizeof(val), r);
        emit(k, val, e, ex);
        STEP_END(k)
    }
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
    printf("# sweep71_oracle: 5 stateful heap/comctl32/dpapi/listview/asn1 fuzzers x 200 steps = 1000 transitions\n");
    fuzz_k32_heap_fls();
    fuzz_cc_dpa_il();
    fuzz_dpapi_cred();
    fuzz_cc_lv_tv();
    fuzz_asn1_crypt();
    fflush(stdout);
    return 0;
}
