/*
 * Regression tests for TLSC-1, TLSC-2 (src/kernel32_heap.cpp) and TLSC-3 (src/msi_product.cpp):
 * signal/fault-reentrant TLS cache tearing via guest VEH on PAGE_READONLY / PAGE_GUARD / DR0 watchpoints.
 */
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        g_fails++; \
        printf("FAIL line %d: %s: ", __LINE__, #c); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fflush(stdout); \
    } \
} while (0)

typedef UINT (WINAPI *MsiEnumProductsExW_fn)(LPCWSTR, LPCWSTR, DWORD, DWORD, LPWSTR, DWORD *, LPWSTR, DWORD *);
typedef UINT (WINAPI *MsiEnumComponentsExW_fn)(LPCWSTR, DWORD, DWORD, LPWSTR, DWORD *, LPWSTR, DWORD *);

static MsiEnumProductsExW_fn pMsiEnumProductsExW;
static MsiEnumComponentsExW_fn pMsiEnumComponentsExW;

/* Shared VEH state */
enum {
    MODE_NONE = 0,
    MODE_TLSC1_ALLOC,
    MODE_TLSC1_FILL,
    MODE_TLSC2_ALLOC_POP,
    MODE_TLSC2_FREE_SWITCH,
    MODE_TLSC3_PROD,
    MODE_TLSC3_COMP,
};

static volatile int g_mode = MODE_NONE;
static volatile int g_veh_hits = 0;
static void *g_fault_page = NULL;
static HANDLE g_veh_heap = NULL;
static HANDLE g_veh_heap2 = NULL;
static void *g_veh_alloc_ptr = NULL;
static void *g_veh_free_ptr = NULL;
static void **g_veh_free_list = NULL;
static int g_veh_free_count = 0;
static SIZE_T g_veh_alloc_size = 64;

static LONG CALLBACK veh_handler(EXCEPTION_POINTERS *ep)
{
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    int mode = g_mode;
    if (mode == MODE_NONE) return EXCEPTION_CONTINUE_SEARCH;

    if ((mode == MODE_TLSC1_ALLOC || mode == MODE_TLSC1_FILL || mode == MODE_TLSC2_FREE_SWITCH) &&
        code == EXCEPTION_ACCESS_VIOLATION) {
        uintptr_t addr = (uintptr_t)ep->ExceptionRecord->ExceptionInformation[1];
        uintptr_t page = (uintptr_t)g_fault_page;
        if (addr >= page && addr < page + 4096) {
            DWORD oldp = 0;
            VirtualProtect(g_fault_page, 4096, PAGE_READWRITE, &oldp);
            g_mode = MODE_NONE;
            g_veh_hits++;
            if (mode == MODE_TLSC1_ALLOC) {
                g_veh_alloc_ptr = HeapAlloc(g_veh_heap, 0, g_veh_alloc_size);
                if (g_veh_alloc_ptr) *(DWORD *)g_veh_alloc_ptr = 0xCAFEBABEu;
            } else if (mode == MODE_TLSC1_FILL) {
                for (int i = 0; i < g_veh_free_count; i++) {
                    HeapFree(g_veh_heap, 0, g_veh_free_list[i]);
                    g_veh_free_list[i] = NULL;
                }
            } else if (mode == MODE_TLSC2_FREE_SWITCH) {
                HeapFree(g_veh_heap2, 0, g_veh_free_ptr);
            }
            return EXCEPTION_CONTINUE_EXECUTION;
        }
    }

    if (mode == MODE_TLSC2_ALLOC_POP && code == EXCEPTION_ACCESS_VIOLATION) {
        uintptr_t addr = (uintptr_t)ep->ExceptionRecord->ExceptionInformation[1];
        uintptr_t page = (uintptr_t)g_fault_page;
        if (addr >= page && addr < page + 4096) {
            DWORD oldp = 0;
            VirtualProtect(g_fault_page, 4096, PAGE_READWRITE, &oldp);
            g_mode = MODE_NONE;
            g_veh_hits++;
            g_veh_alloc_ptr = HeapAlloc(g_veh_heap, 0, g_veh_alloc_size);
            if (g_veh_alloc_ptr) *(DWORD *)g_veh_alloc_ptr = 0x41414141u;
            return EXCEPTION_CONTINUE_EXECUTION;
        }
    }

    if ((mode == MODE_TLSC3_PROD || mode == MODE_TLSC3_COMP) && code == STATUS_SINGLE_STEP) {
        ep->ContextRecord->Dr7 = 0;
        ep->ContextRecord->Dr6 = 0;
        g_mode = MODE_NONE;
        g_veh_hits++;
        WCHAR tmp[40] = {0};
        DWORD tctx = 0;
        if (mode == MODE_TLSC3_PROD && pMsiEnumProductsExW) {
            pMsiEnumProductsExW(L"{99999999-9999-9999-9999-999999999999}", NULL, 4, 0, tmp, &tctx, NULL, NULL);
        } else if (mode == MODE_TLSC3_COMP && pMsiEnumComponentsExW) {
            pMsiEnumComponentsExW(L"S-1-5-21-0-0-0-99999", 2, 0, tmp, &tctx, NULL, NULL);
        }
        return EXCEPTION_CONTINUE_EXECUTION;
    }

    return EXCEPTION_CONTINUE_SEARCH;
}

static uintptr_t page_of(void *p) { return (uintptr_t)p & ~(uintptr_t)0xFFFu; }

static void test_tlsc1_heap(HANDLE h, const char *label)
{
    /* Warm up LFH on this heap */
    void *warm[32];
    for (int i = 0; i < 32; i++) warm[i] = HeapAlloc(h, 0, 64);
    for (int i = 0; i < 32; i++) HeapFree(h, 0, warm[i]);

    /* Allocate enough 64B blocks so we have blocks on multiple distinct 4 KiB pages. */
    enum { N = 256 };
    void *blks[N];
    for (int i = 0; i < N; i++) {
        blks[i] = HeapAlloc(h, 0, 64);
        CHECK(blks[i] != NULL, "%s alloc %d", label, i);
    }
    void *target = blks[0];
    uintptr_t tpage = page_of(target);
    void *others[N];
    int nothers = 0;
    for (int i = 1; i < N; i++) {
        if (page_of(blks[i]) != tpage && page_of((char *)blks[i] - 16) != tpage)
            others[nothers++] = blks[i];
    }
    CHECK(nothers >= 100, "%s nothers=%d", label, nothers);

    /* ---- Scenario 1A: VEH calls HeapAlloc while outer lfh_tc_push is faulting in lfh_claim ---- */
    /* Put 4 blocks into the magazine so VEH's HeapAlloc pops one and moves tc->top[ci] down. */
    for (int i = 0; i < 4; i++) {
        CHECK(HeapFree(h, 0, others[i]), "%s pre-free %d", label, i);
        others[i] = NULL;
    }
    g_veh_hits = 0;
    g_veh_alloc_ptr = NULL;
    g_veh_heap = h;
    g_veh_alloc_size = 64;
    g_fault_page = (void *)tpage;
    g_mode = MODE_TLSC1_ALLOC;
    DWORD oldp = 0;
    CHECK(VirtualProtect(g_fault_page, 4096, PAGE_READONLY, &oldp), "%s VirtualProtect RO", label);
    BOOL freed = HeapFree(h, 0, target);
    g_mode = MODE_NONE;
    CHECK(freed, "%s 1A HeapFree returned FALSE (err=%lu)", label, (unsigned long)GetLastError());
    CHECK(g_veh_hits == 1, "%s 1A veh_hits=%d", label, g_veh_hits);
    CHECK(g_veh_alloc_ptr != NULL, "%s 1A veh_alloc_ptr NULL", label);

    /* Allocate 16 blocks: none may alias g_veh_alloc_ptr (double-alloc!), and target must be reclaimed. */
    void *check[16];
    int saw_target = 0;
    for (int i = 0; i < 16; i++) {
        check[i] = HeapAlloc(h, 0, 64);
        CHECK(check[i] != NULL, "%s 1A realloc %d", label, i);
        CHECK(check[i] != g_veh_alloc_ptr, "%s 1A DOUBLE ALLOC of live VEH block %p at i=%d", label, g_veh_alloc_ptr, i);
        if (check[i] == target) saw_target = 1;
        for (int j = 0; j < i; j++)
            CHECK(check[i] != check[j], "%s 1A duplicate ptr %p (%d vs %d)", label, check[i], i, j);
    }
    CHECK(g_veh_alloc_ptr && *(DWORD *)g_veh_alloc_ptr == 0xCAFEBABEu, "%s 1A VEH block clobbered", label);
    CHECK(saw_target, "%s 1A target block leaked", label);
    HeapFree(h, 0, g_veh_alloc_ptr);
    for (int i = 0; i < 16; i++) HeapFree(h, 0, check[i]);

    /* ---- Scenario 1B: VEH frees 80 blocks filling & swapping/freeing tc->mag[ci] during lfh_claim ---- */
    target = HeapAlloc(h, 0, 64);
    tpage = page_of(target);
    void *veh_frees[80];
    int nvf = 0;
    for (int i = 4; i < nothers && nvf < 80; i++) {
        if (others[i] && page_of(others[i]) != tpage && page_of((char *)others[i] - 16) != tpage) {
            veh_frees[nvf++] = others[i];
            others[i] = NULL;
        }
    }
    CHECK(nvf == 80, "%s 1B nvf=%d", label, nvf);
    g_veh_hits = 0;
    g_veh_heap = h;
    g_veh_free_list = veh_frees;
    g_veh_free_count = nvf;
    g_fault_page = (void *)tpage;
    g_mode = MODE_TLSC1_FILL;
    CHECK(VirtualProtect(g_fault_page, 4096, PAGE_READONLY, &oldp), "%s 1B VirtualProtect RO", label);
    freed = HeapFree(h, 0, target);
    g_mode = MODE_NONE;
    CHECK(freed, "%s 1B HeapFree returned FALSE (err=%lu)", label, (unsigned long)GetLastError());
    CHECK(g_veh_hits == 1, "%s 1B veh_hits=%d", label, g_veh_hits);

    /* Allocate 96 blocks: all must be distinct and target must not be lost or duplicated. */
    void *check2[96];
    for (int i = 0; i < 96; i++) {
        check2[i] = HeapAlloc(h, 0, 64);
        CHECK(check2[i] != NULL, "%s 1B realloc %d", label, i);
        for (int j = 0; j < i; j++)
            CHECK(check2[i] != check2[j], "%s 1B duplicate ptr %p (%d vs %d)", label, check2[i], i, j);
    }
    for (int i = 0; i < 96; i++) HeapFree(h, 0, check2[i]);

    /* Free remaining blks[] that weren't freed via others[] */
    for (int i = 1; i < N; i++) {
        if (page_of(blks[i]) == tpage || page_of((char *)blks[i] - 16) == tpage) {
            if (blks[i] != target) HeapFree(h, 0, blks[i]);
        }
    }
    for (int i = 4; i < nothers; i++) {
        if (others[i]) HeapFree(h, 0, others[i]);
    }
    CHECK(HeapValidate(h, 0, NULL), "%s HeapValidate failed", label);
}

static void test_tlsc1(void)
{
    test_tlsc1_heap(GetProcessHeap(), "TLSC1-process");
    HANDLE priv = HeapCreate(0, 0, 0);
    CHECK(priv != NULL, "TLSC1 private HeapCreate");
    if (priv) {
        test_tlsc1_heap(priv, "TLSC1-private");
        HeapDestroy(priv);
    }
}

static void test_tlsc2(void)
{
    /* Private heaps without LFH (alternate sizes so lfh_auto_note never reaches 18 in a row). */
    HANDLE h1 = HeapCreate(0, 0, 0);
    HANDLE h2 = HeapCreate(0, 0, 0);
    CHECK(h1 && h2, "TLSC2 HeapCreate");
    if (!h1 || !h2) return;

    /* ---- Scenario 2A: xh_alloc_raw faults on xh_fast_next(c) via PAGE_GUARD ---- */
    /* Spacer so p1 is on a page separate from h1's xheap header at page 0. */
    void *sp1 = HeapAlloc(h1, 0, 4096);
    void *p1 = HeapAlloc(h1, 0, 64);
    void *sp1b = HeapAlloc(h1, 0, 4096);
    CHECK(sp1 && p1 && sp1b, "TLSC2A allocs");
    CHECK(page_of(p1) != page_of(h1), "TLSC2A p1 shares header page");

    /* Free p1 -> goes into xtc_p->bin[k] for h1. */
    CHECK(HeapFree(h1, 0, p1), "TLSC2A free p1");

    DWORD oldp = 0;
    g_veh_hits = 0;
    g_veh_alloc_ptr = NULL;
    g_veh_heap = h1;
    g_veh_alloc_size = 64;
    g_fault_page = (void *)page_of(p1);
    g_mode = MODE_TLSC2_ALLOC_POP;
    CHECK(VirtualProtect(g_fault_page, 4096, PAGE_NOACCESS, &oldp), "TLSC2A PAGE_NOACCESS");

    void *q = HeapAlloc(h1, 0, 64);
    g_mode = MODE_NONE;
    CHECK(g_veh_hits == 1, "TLSC2A veh_hits=%d", g_veh_hits);
    CHECK(g_veh_alloc_ptr == p1, "TLSC2A veh got %p expected %p", g_veh_alloc_ptr, p1);
    CHECK(q != NULL && q != g_veh_alloc_ptr, "TLSC2A DOUBLE ALLOC q=%p veh=%p", q, g_veh_alloc_ptr);
    CHECK(g_veh_alloc_ptr && *(DWORD *)g_veh_alloc_ptr == 0x41414141u, "TLSC2A veh payload clobbered");

    /* Further allocs must not crash on corrupted t->bin[k] = 0x41414141 or underflowed t->n/t->total. */
    void *q2 = HeapAlloc(h1, 0, 64);
    void *q3 = HeapAlloc(h1, 0, 96);
    CHECK(q2 && q2 != q && q2 != g_veh_alloc_ptr, "TLSC2A q2=%p", q2);
    CHECK(q3 != NULL, "TLSC2A q3");
    HeapFree(h1, 0, g_veh_alloc_ptr);
    HeapFree(h1, 0, q);
    HeapFree(h1, 0, q2);
    HeapFree(h1, 0, q3);
    HeapFree(h1, 0, sp1);
    HeapFree(h1, 0, sp1b);
    CHECK(HeapValidate(h1, 0, NULL), "TLSC2A HeapValidate h1");
    HeapDestroy(h1);
    h1 = NULL;

    /* ---- Scenario 2B: xh_free faults on xh_try_clear_live(c) and VEH switches xtc_p to h2 ---- */
    HANDLE h1b = HeapCreate(0, 0, 0);
    void *s1 = HeapAlloc(h1b, 0, 4096);
    void *b1 = HeapAlloc(h1b, 0, 64);
    void *prime = HeapAlloc(h1b, 0, 96);
    void *s2 = HeapAlloc(h2, 0, 4096);
    void *b2 = HeapAlloc(h2, 0, 64);
    CHECK(s1 && b1 && prime && s2 && b2, "TLSC2B allocs");
    /* Prime xtc_p to h1b with total==0 so a single free on h2 immediately switches xtc_p to h2. */
    HeapFree(h1b, 0, prime);
    prime = HeapAlloc(h1b, 0, 96);

    g_veh_hits = 0;
    g_veh_heap2 = h2;
    g_veh_free_ptr = b2;
    g_fault_page = (void *)page_of(b1);
    g_mode = MODE_TLSC2_FREE_SWITCH;
    CHECK(VirtualProtect(g_fault_page, 4096, PAGE_READONLY, &oldp), "TLSC2B RO");
    BOOL f1 = HeapFree(h1b, 0, b1);
    g_mode = MODE_NONE;
    CHECK(f1, "TLSC2B HeapFree b1 failed");
    CHECK(g_veh_hits == 1, "TLSC2B veh_hits=%d", g_veh_hits);

    /* Next alloc from h2 MUST return b2 (from h2), NEVER b1 (from h1b)! */
    void *r2 = HeapAlloc(h2, 0, 64);
    CHECK(r2 == b2 && r2 != b1, "TLSC2B CROSS-HEAP CONTAMINATION: h2 returned %p (b1=%p, b2=%p)", r2, b1, b2);
    HeapFree(h2, 0, r2);
    HeapFree(h2, 0, s2);
    HeapFree(h1b, 0, prime);
    HeapFree(h1b, 0, s1);
    CHECK(HeapValidate(h1b, 0, NULL), "TLSC2B HeapValidate h1b");
    CHECK(HeapValidate(h2, 0, NULL), "TLSC2B HeapValidate h2");
    HeapDestroy(h1b);
    HeapDestroy(h2);
    h1b = NULL;
    h2 = NULL;

    /* ---- Scenario 2C: xh_free faults on xh_fast_next(c) when chunk straddles page boundary ---- */
    HANDLE h1c = HeapCreate(0, 0, 0);
    HANDLE h2c = HeapCreate(0, 0, 0);
    enum { MAX_ARR = 1024 };
    void *arr[MAX_ARR];
    int narr = 0;
    void *split = NULL;
    SIZE_T split_sz = 0;
    /* Alternate two distinct small sizes (never triggers LFH) whose pair stride has gcd(stride, 4096) == XALIGN:
     * x64 (XALIGN=16, XHDR=8): 32B (need=48) + 48B (need=64) = 112 (gcd(112,4096)=16);
     * i386 (XALIGN=8, XHDR=8): 16B (need=24) + 24B (need=32) = 56 (gcd(56,4096)=8).
     * Guaranteed to land a user pointer exactly at 0 mod 4096 (header on page_prev+0xFF8, xh_fast_next on page_next+0). */
    const SIZE_T sz_a = sizeof(void *) == 8 ? 32 : 16;
    const SIZE_T sz_b = sizeof(void *) == 8 ? 48 : 24;
    for (int i = 0; i < MAX_ARR; i++) {
        SIZE_T sz = (i & 1) ? sz_b : sz_a;
        void *p = HeapAlloc(h1c, 0, sz);
        arr[narr++] = p;
        if (p && ((uintptr_t)p & 0xFFFu) == 0 && page_of(p) != page_of(h1c)) {
            split = p;
            split_sz = sz;
            break;
        }
    }
    CHECK(split != NULL, "TLSC2C found page-aligned chunk");
    if (split) {
        void *sp2c = HeapAlloc(h2c, 0, 4096);
        void *b2c = HeapAlloc(h2c, 0, split_sz);
        void *pr2c = HeapAlloc(h1c, 0, 96);
        HeapFree(h1c, 0, pr2c);
        pr2c = HeapAlloc(h1c, 0, 96);

        g_veh_hits = 0;
        g_veh_heap2 = h2c;
        g_veh_free_ptr = b2c;
        g_fault_page = split; /* ONLY page_next is RO; chunk header on page_prev stays RW! */
        g_mode = MODE_TLSC2_FREE_SWITCH;
        CHECK(VirtualProtect(g_fault_page, 4096, PAGE_READONLY, &oldp), "TLSC2C RO page_next");
        BOOL fc = HeapFree(h1c, 0, split);
        g_mode = MODE_NONE;
        CHECK(fc, "TLSC2C HeapFree split failed");
        CHECK(g_veh_hits == 1, "TLSC2C veh_hits=%d", g_veh_hits);

        void *r2c = HeapAlloc(h2c, 0, split_sz);
        CHECK(r2c == b2c && r2c != split, "TLSC2C CROSS-HEAP CONTAMINATION on xh_fast_next fault: r2c=%p split=%p b2c=%p", r2c, split, b2c);
        HeapFree(h2c, 0, r2c);
        HeapFree(h2c, 0, sp2c);
        HeapFree(h1c, 0, pr2c);
        CHECK(HeapValidate(h1c, 0, NULL), "TLSC2C HeapValidate h1c");
        CHECK(HeapValidate(h2c, 0, NULL), "TLSC2C HeapValidate h2c");
    }
    for (int i = 0; i < narr; i++) if (arr[i] && arr[i] != split) HeapFree(h1c, 0, arr[i]);
    HeapDestroy(h1c);
    HeapDestroy(h2c);
}

static BOOL arm_write_watchpoint(void *addr)
{
    CONTEXT ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    if (!GetThreadContext(GetCurrentThread(), &ctx)) return FALSE;
    ctx.Dr0 = (ULONG_PTR)addr;
    ctx.Dr6 = 0;
    /* Local enable DR0 (bit 0), write-only (01 at bits 17:16), 4-byte length (11 at bits 19:18). */
    ctx.Dr7 = 1u | (1u << 16) | (3u << 18);
    return SetThreadContext(GetCurrentThread(), &ctx);
}

static void disarm_watchpoint(void)
{
    CONTEXT ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    if (GetThreadContext(GetCurrentThread(), &ctx)) {
        ctx.Dr0 = 0;
        ctx.Dr6 = 0;
        ctx.Dr7 = 0;
        SetThreadContext(GetCurrentThread(), &ctx);
    }
}

static void test_tlsc3(void)
{
    HMODULE msi = LoadLibraryA("msi.dll");
    CHECK(msi != NULL, "TLSC3 LoadLibraryA(msi.dll)");
    if (!msi) return;
    pMsiEnumProductsExW = (MsiEnumProductsExW_fn)GetProcAddress(msi, "MsiEnumProductsExW");
    pMsiEnumComponentsExW = (MsiEnumComponentsExW_fn)GetProcAddress(msi, "MsiEnumComponentsExW");
    CHECK(pMsiEnumProductsExW && pMsiEnumComponentsExW, "TLSC3 GetProcAddress");
    if (!pMsiEnumProductsExW || !pMsiEnumComponentsExW) return;

    /* Register 2 dummy per-user products in HKCU. */
    const wchar_t *pk1 = L"Software\\Microsoft\\Installer\\Products\\11111111111111111111111111111111";
    const wchar_t *pk2 = L"Software\\Microsoft\\Installer\\Products\\22222222222222222222222222222222";
    HKEY k1 = NULL, k2 = NULL;
    CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, pk1, 0, NULL, 0, KEY_WRITE, NULL, &k1, NULL) == ERROR_SUCCESS, "TLSC3 create pk1");
    CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, pk2, 0, NULL, 0, KEY_WRITE, NULL, &k2, NULL) == ERROR_SUCCESS, "TLSC3 create pk2");
    if (k1) RegCloseKey(k1);
    if (k2) RegCloseKey(k2);

    /* Query idx=0 normally to learn user_sid and expected idx=1 product. */
    WCHAR code0[40] = {0}, code1_exp[40] = {0}, usid[256] = {0};
    DWORD ctx0 = 0, sidlen0 = 256;
    UINT r0 = pMsiEnumProductsExW(NULL, NULL, 2, 0, code0, &ctx0, usid, &sidlen0);
    CHECK(r0 == ERROR_SUCCESS && ctx0 == 2 && usid[0] != 0, "TLSC3 prod idx=0 r=%u ctx=%lu", r0, (unsigned long)ctx0);
    DWORD ctx1e = 0;
    UINT r1e = pMsiEnumProductsExW(NULL, NULL, 2, 1, code1_exp, &ctx1e, NULL, NULL);
    CHECK(r1e == ERROR_SUCCESS && ctx1e == 2, "TLSC3 prod idx=1 baseline r=%u", r1e);

    /* ---- TLSC-3a: MsiEnumProductsExW watchpoint on out[2] triggers VEH replacing thread_local list ---- */
    __attribute__((aligned(8))) WCHAR out[40];
    __attribute__((aligned(8))) WCHAR osid[256];
    DWORD octx = 0, sidlen = 256;
    memset(out, 0, sizeof(out));
    memset(osid, 0, sizeof(osid));
    g_veh_hits = 0;
    g_mode = MODE_TLSC3_PROD;
    BOOL armed = arm_write_watchpoint(&out[2]);
    CHECK(armed, "TLSC3a arm_write_watchpoint");
    UINT r = pMsiEnumProductsExW(NULL, NULL, 2, 1, out, &octx, osid, &sidlen);
    disarm_watchpoint();
    g_mode = MODE_NONE;
    CHECK(g_veh_hits == 1, "TLSC3a veh_hits=%d", g_veh_hits);
    CHECK(r == ERROR_SUCCESS, "TLSC3a r=%u", r);
    CHECK(wcscmp(out, code1_exp) == 0, "TLSC3a out mismatch");
    CHECK(octx == 2, "TLSC3a octx=%lu expected 2", (unsigned long)octx);
    CHECK(wcscmp(osid, usid) == 0, "TLSC3a osid mismatch");

    /* ---- TLSC-3b: MsiEnumComponentsExW osid probe + watchpoint VEH replacing thread_local list ---- */
    wchar_t ck1[512], ck2[512];
    swprintf(ck1, 512, L"Software\\Microsoft\\Windows\\CurrentVersion\\Installer\\UserData\\%ls\\Components\\33333333333333333333333333333333", usid);
    swprintf(ck2, 512, L"Software\\Microsoft\\Windows\\CurrentVersion\\Installer\\UserData\\%ls\\Components\\44444444444444444444444444444444", usid);
    HKEY c1 = NULL, c2 = NULL;
    CHECK(RegCreateKeyExW(HKEY_LOCAL_MACHINE, ck1, 0, NULL, 0, KEY_WRITE | KEY_WOW64_64KEY, NULL, &c1, NULL) == ERROR_SUCCESS, "TLSC3 create ck1");
    CHECK(RegCreateKeyExW(HKEY_LOCAL_MACHINE, ck2, 0, NULL, 0, KEY_WRITE | KEY_WOW64_64KEY, NULL, &c2, NULL) == ERROR_SUCCESS, "TLSC3 create ck2");
    if (c1) RegCloseKey(c1);
    if (c2) RegCloseKey(c2);

    /* Unprobed osid check: invalid osid with non-zero sidlen must fail with ERROR_INVALID_PARAMETER
     * even when filter matches 0 items (matching MsiEnumProductsExW). */
    DWORD bad_sl = 64;
    UINT rbad = pMsiEnumComponentsExW(L"S-1-5-21-0-0-0-99999", 2, 0, out, &octx, (WCHAR *)(uintptr_t)0x1234, &bad_sl);
    CHECK(rbad == ERROR_INVALID_PARAMETER, "TLSC3b invalid osid returned %u expected %u", rbad, (unsigned)ERROR_INVALID_PARAMETER);

    /* Baseline idx=0 and idx=1 */
    WCHAR comp0[40] = {0}, comp1_exp[40] = {0};
    DWORD cctx0 = 0, cctx1e = 0;
    CHECK(pMsiEnumComponentsExW(NULL, 2, 0, comp0, &cctx0, NULL, NULL) == ERROR_SUCCESS, "TLSC3b comp idx=0");
    CHECK(pMsiEnumComponentsExW(NULL, 2, 1, comp1_exp, &cctx1e, NULL, NULL) == ERROR_SUCCESS, "TLSC3b comp idx=1 baseline");

    /* Re-advance last_idx to 0, then trigger watchpoint on idx=1 */
    CHECK(pMsiEnumComponentsExW(NULL, 2, 0, comp0, &cctx0, NULL, NULL) == ERROR_SUCCESS, "TLSC3b comp idx=0 reset");
    memset(out, 0, sizeof(out));
    memset(osid, 0, sizeof(osid));
    octx = 0; sidlen = 256;
    g_veh_hits = 0;
    g_mode = MODE_TLSC3_COMP;
    armed = arm_write_watchpoint(&out[2]);
    CHECK(armed, "TLSC3b arm_write_watchpoint");
    r = pMsiEnumComponentsExW(NULL, 2, 1, out, &octx, osid, &sidlen);
    disarm_watchpoint();
    g_mode = MODE_NONE;
    CHECK(g_veh_hits == 1, "TLSC3b veh_hits=%d", g_veh_hits);
    CHECK(r == ERROR_SUCCESS, "TLSC3b r=%u", r);
    CHECK(wcscmp(out, comp1_exp) == 0, "TLSC3b comp_out mismatch");
    CHECK(octx == 2, "TLSC3b octx=%lu expected 2", (unsigned long)octx);
    CHECK(wcscmp(osid, usid) == 0, "TLSC3b osid mismatch");

    RegDeleteKeyW(HKEY_CURRENT_USER, pk1);
    RegDeleteKeyW(HKEY_CURRENT_USER, pk2);
    RegDeleteKeyExW(HKEY_LOCAL_MACHINE, ck1, KEY_WOW64_64KEY, 0);
    RegDeleteKeyExW(HKEY_LOCAL_MACHINE, ck2, KEY_WOW64_64KEY, 0);
}

int main(int argc, char **argv)
{
    PVOID vh = AddVectoredExceptionHandler(1, veh_handler);
    CHECK(vh != NULL, "AddVectoredExceptionHandler");
    const char *which = argc > 1 ? argv[1] : "all";
    if (strcmp(which, "all") == 0 || strcmp(which, "tlsc1") == 0) test_tlsc1();
    if (strcmp(which, "all") == 0 || strcmp(which, "tlsc2") == 0) test_tlsc2();
    if (strcmp(which, "all") == 0 || strcmp(which, "tlsc3") == 0) test_tlsc3();
    RemoveVectoredExceptionHandler(vh);
    if (g_fails == 0) {
        printf("TEST_TLSC_HEAP_MSI_1440 OK\n");
        return 0;
    }
    printf("TEST_TLSC_HEAP_MSI_1440 FAILED (%d)\n", g_fails);
    return 1;
}
