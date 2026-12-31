/*
 * Hunt 65 P1/P2 performance & XMM6-15 spill-elimination regression test:
 *   1. H65-PRF-02: tt_safe_strnlen (via RtlInitAnsiStringEx, RtlInitUnicodeStringEx, CharUpperA):
 *                  empty, lengths 1..64B (including high-bit 0x01/0x7F/0x80/0xFE/0xFF SWAR edges),
 *                  unaligned pointers (0..7), multi-chunk (>256B), page boundaries before PAGE_NOACCESS,
 *                  UTF-16 aligned & unaligned page boundaries, and faulted tails.
 *   2. H65-PRF-05 #1: tt_hstring_buffer (WindowsGetStringRawBuffer + RoGetActivationFactory).
 *   3. H65-PRF-05 #2: tt_com_qi_ftm (CoCreateFreeThreadedMarshaler QI + MSXML6 DOMDocument60 QI
 *                     miss fast path, IID_IMarshal/IID_IMarshal2/IID_IAgileObject cold paths, E_POINTER).
 *   4. H65-PRF-05 #3: tt_nls_from_lcid (LCIDToLocaleName constant fast paths, cache miss/hit/MRU, invalid LCIDs).
 *   5. H65-PRF-05 #4: tt_console_kind (GetConsoleMode on non-console/file/invalid handle).
 *   6. H65-PRF-06 #1: DsCustomDecompQueue::GetRequests1 / GetRequests (dstorage.dll).
 *   7. H65-PRF-06 #3: tt_WSACloseEvent (valid close, NULL close, double close -> ERROR_INVALID_HANDLE).
 *   8. H65-PRF-06 #4: tt_privilege_enabled (PrivilegeCheck + OpenProcessToken(ACCESS_SYSTEM_SECURITY)).
 *   All hot calls also verify x86_64 XMM6-15 callee-saved register preservation.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static int g_fails;
#define CHECK(c, ...) do { if (!(c)) { g_fails++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)

static void *vt_slot(void *obj, int slot) { return (*(void ***)obj)[slot]; }
static ULONG com_rel(void *p) { return p ? ((ULONG (WINAPI *)(void *))vt_slot(p, 2))(p) : 0; }
static HRESULT com_qi(void *p, const GUID *iid, void **out) {
    return ((HRESULT (WINAPI *)(void *, const GUID *, void **))vt_slot(p, 0))(p, iid, out);
}

#ifdef __x86_64__
static __attribute__((noinline)) int run_check_xmm(void (*fn)(void *), void *ctx, uint64_t tag)
{
    uint64_t want[2] = { tag, ~tag ^ 0xA5A55A5AF00DFACEULL };
    uint64_t got[20];
    uint64_t *gp = got;
    const uint64_t *wp = want;
    void (*fp)(void *) = fn;
    void *cp = ctx;
    __asm__ volatile(
        "movdqu (%2), %%xmm6\n\t"
        "movdqu (%2), %%xmm7\n\t"
        "movdqu (%2), %%xmm8\n\t"
        "movdqu (%2), %%xmm9\n\t"
        "movdqu (%2), %%xmm10\n\t"
        "movdqu (%2), %%xmm11\n\t"
        "movdqu (%2), %%xmm12\n\t"
        "movdqu (%2), %%xmm13\n\t"
        "movdqu (%2), %%xmm14\n\t"
        "movdqu (%2), %%xmm15\n\t"
        "sub $32, %%rsp\n\t"
        "mov %1, %%rcx\n\t"
        "call *%0\n\t"
        "add $32, %%rsp\n\t"
        "movdqu %%xmm6,    0(%3)\n\t"
        "movdqu %%xmm7,   16(%3)\n\t"
        "movdqu %%xmm8,   32(%3)\n\t"
        "movdqu %%xmm9,   48(%3)\n\t"
        "movdqu %%xmm10,  64(%3)\n\t"
        "movdqu %%xmm11,  80(%3)\n\t"
        "movdqu %%xmm12,  96(%3)\n\t"
        "movdqu %%xmm13, 112(%3)\n\t"
        "movdqu %%xmm14, 128(%3)\n\t"
        "movdqu %%xmm15, 144(%3)\n\t"
        : "+r"(fp), "+r"(cp), "+r"(wp), "+r"(gp)
        :
        : "rax", "rcx", "rdx", "r8", "r9", "r10", "r11", "memory",
          "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5",
          "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15");
    for (int i = 0; i < 10; i++)
        if (got[2 * i] != want[0] || got[2 * i + 1] != want[1]) return 0;
    return 1;
}
#else
static int run_check_xmm(void (*fn)(void *), void *ctx, uint64_t tag)
{
    (void)tag;
    fn(ctx);
    return 1;
}
#endif

/* ---------------- 1. H65-PRF-02: tt_safe_strnlen ---------------- */

typedef struct { USHORT Length, MaximumLength; char *Buffer; } ANSI_STRING_;
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } UNICODE_STRING_;
typedef LONG (WINAPI *pfn_RtlInitAnsiStringEx)(ANSI_STRING_ *, const char *);
typedef LONG (WINAPI *pfn_RtlInitUnicodeStringEx)(UNICODE_STRING_ *, const WCHAR *);

typedef struct {
    pfn_RtlInitAnsiStringEx ansi_fn;
    pfn_RtlInitUnicodeStringEx uni_fn;
    const char *as;
    const WCHAR *ws;
    ANSI_STRING_ aout;
    UNICODE_STRING_ uout;
    LONG ast;
    LONG ust;
} StrnlenCtx;

static void call_strnlen_a(void *p) { StrnlenCtx *c = (StrnlenCtx *)p; c->ast = c->ansi_fn(&c->aout, c->as); }
static void call_strnlen_w(void *p) { StrnlenCtx *c = (StrnlenCtx *)p; c->ust = c->uni_fn(&c->uout, c->ws); }

static void test_safe_strnlen(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pfn_RtlInitAnsiStringEx pAnsi = (pfn_RtlInitAnsiStringEx)GetProcAddress(nt, "RtlInitAnsiStringEx");
    pfn_RtlInitUnicodeStringEx pUni = (pfn_RtlInitUnicodeStringEx)GetProcAddress(nt, "RtlInitUnicodeStringEx");
    CHECK(pAnsi != NULL && pUni != NULL, "RtlInitAnsi/UnicodeStringEx missing");
    if (!pAnsi || !pUni) return;

    StrnlenCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.ansi_fn = pAnsi;
    ctx.uni_fn = pUni;

    /* Empty strings */
    ctx.as = "";
    CHECK(run_check_xmm(call_strnlen_a, &ctx, 0x1010ULL), "XMM6-15 clobbered on empty ANSI");
    CHECK(ctx.ast == 0 && ctx.aout.Length == 0 && ctx.aout.MaximumLength == 1, "empty ANSI failed: st=0x%lx len=%u", (unsigned long)ctx.ast, ctx.aout.Length);

    ctx.ws = L"";
    CHECK(run_check_xmm(call_strnlen_w, &ctx, 0x1011ULL), "XMM6-15 clobbered on empty UTF-16");
    CHECK(ctx.ust == 0 && ctx.uout.Length == 0 && ctx.uout.MaximumLength == 2, "empty UTF-16 failed: st=0x%lx len=%u", (unsigned long)ctx.ust, ctx.uout.Length);

    /* Lengths 1..64 bytes across unaligned starts (0..7) + SWAR edge bytes (0x01, 0x7F, 0x80, 0xFE, 0xFF) */
    static const unsigned char edge_pat[8] = { 0x01, 0x7F, 0x80, 0x81, 0xFE, 0xFF, 0x41, 0x5A };
    unsigned char abuf[128];
    for (int off = 0; off < 8; off++) {
        for (int len = 1; len <= 64; len++) {
            memset(abuf, 0xCC, sizeof(abuf));
            for (int k = 0; k < len; k++) abuf[off + k] = edge_pat[(k + off) & 7];
            abuf[off + len] = 0;
            ctx.as = (const char *)(abuf + off);
            if (off == 0 || off == 3 || len == 7 || len == 8 || len == 16 || len == 64) {
                CHECK(run_check_xmm(call_strnlen_a, &ctx, 0x2000ULL + (uint64_t)(off * 100 + len)),
                      "XMM6-15 clobbered ANSI off=%d len=%d", off, len);
            } else {
                call_strnlen_a(&ctx);
            }
            CHECK(ctx.ast == 0 && ctx.aout.Length == (USHORT)len && ctx.aout.MaximumLength == (USHORT)(len + 1),
                  "ANSI off=%d len=%d got st=0x%lx len=%u", off, len, (unsigned long)ctx.ast, ctx.aout.Length);
        }
    }

    /* Multi-chunk (>256 bytes, crosses wbuf[128] = 256B boundary) */
    char long_a[600];
    memset(long_a, 0x80, 523);
    long_a[523] = 0;
    ctx.as = long_a;
    CHECK(run_check_xmm(call_strnlen_a, &ctx, 0x2523ULL), "XMM6-15 clobbered multi-chunk ANSI");
    CHECK(ctx.ast == 0 && ctx.aout.Length == 523, "multi-chunk ANSI got st=0x%lx len=%u", (unsigned long)ctx.ast, ctx.aout.Length);

    /* UTF-16 lengths 1..64 + >128 WCHARs (crosses wbuf[128]) */
    WCHAR wbuf[300];
    for (int len = 1; len <= 64; len++) {
        for (int k = 0; k < len; k++) wbuf[k] = (WCHAR)(0x0100 + k); /* low byte 0 on k==0! */
        wbuf[len] = 0;
        ctx.ws = wbuf;
        if (len == 1 || len == 8 || len == 64)
            CHECK(run_check_xmm(call_strnlen_w, &ctx, 0x3000ULL + (uint64_t)len), "XMM6-15 clobbered UTF-16 len=%d", len);
        else
            call_strnlen_w(&ctx);
        CHECK(ctx.ust == 0 && ctx.uout.Length == (USHORT)(len * 2), "UTF-16 len=%d got st=0x%lx len=%u", len, (unsigned long)ctx.ust, ctx.uout.Length);
    }
    for (int k = 0; k < 200; k++) wbuf[k] = (WCHAR)(0x0101 + (k & 0xFF));
    wbuf[200] = 0;
    ctx.ws = wbuf;
    CHECK(run_check_xmm(call_strnlen_w, &ctx, 0x3200ULL), "XMM6-15 clobbered multi-chunk UTF-16");
    CHECK(ctx.ust == 0 && ctx.uout.Length == 400, "multi-chunk UTF-16 got st=0x%lx len=%u", (unsigned long)ctx.ust, ctx.uout.Length);

    /* Page boundary + faulted tail: 2 pages, page 0 RW, page 1 PAGE_NOACCESS */
    uint8_t *pages = (uint8_t *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pages != NULL, "VirtualAlloc failed");
    if (pages) {
        DWORD oldp = 0;
        CHECK(VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp), "VirtualProtect PAGE_NOACCESS failed");

        /* ANSI NUL at very last byte of page 0 (4095) */
        for (int len = 0; len <= 33; len++) {
            uint8_t *p = pages + 4096 - 1 - len;
            memset(p, 'A', (size_t)len);
            p[len] = 0;
            ctx.as = (const char *)p;
            call_strnlen_a(&ctx);
            CHECK(ctx.ast == 0 && ctx.aout.Length == (USHORT)len,
                  "ANSI page-end len=%d got st=0x%lx len=%u", len, (unsigned long)ctx.ast, ctx.aout.Length);
        }

        /* ANSI faulted tail (no NUL before PAGE_NOACCESS) */
        memset(pages + 4096 - 19, 'Z', 19);
        ctx.as = (const char *)(pages + 4096 - 19);
        CHECK(run_check_xmm(call_strnlen_a, &ctx, 0x4001ULL), "XMM6-15 clobbered ANSI faulted tail");
        CHECK(ctx.ast == (LONG)0xC0000005L, "ANSI faulted tail expected 0xC0000005, got 0x%lx", (unsigned long)ctx.ast);

        /* UTF-16 aligned NUL at 4094..4095 */
        WCHAR *wp = (WCHAR *)(pages + 4096 - 2 - 20);
        for (int k = 0; k < 10; k++) wp[k] = (WCHAR)('a' + k);
        wp[10] = 0;
        ctx.ws = wp;
        CHECK(run_check_xmm(call_strnlen_w, &ctx, 0x4002ULL), "XMM6-15 clobbered UTF-16 page-end");
        CHECK(ctx.ust == 0 && ctx.uout.Length == 20, "UTF-16 page-end got st=0x%lx len=%u", (unsigned long)ctx.ust, ctx.uout.Length);

        /* UTF-16 unaligned ending at 4093..4094 (1 byte left before guard page) */
        uint8_t *up = pages + 4096 - 3 - 10;
        for (int k = 0; k < 5; k++) { up[2 * k] = (uint8_t)('A' + k); up[2 * k + 1] = 0; }
        up[10] = 0; up[11] = 0;
        ctx.ws = (const WCHAR *)up;
        call_strnlen_w(&ctx);
        CHECK(ctx.ust == 0 && ctx.uout.Length == 10, "UTF-16 unaligned page-end got st=0x%lx len=%u", (unsigned long)ctx.ust, ctx.uout.Length);

        /* UTF-16 straddling page boundary into PAGE_NOACCESS -> faulted tail */
        memset(pages + 4096 - 11, 0x42, 11);
        ctx.ws = (const WCHAR *)(pages + 4096 - 11);
        CHECK(run_check_xmm(call_strnlen_w, &ctx, 0x4003ULL), "XMM6-15 clobbered UTF-16 faulted tail");
        CHECK(ctx.ust == (LONG)0xC0000005L, "UTF-16 faulted tail expected 0xC0000005, got 0x%lx", (unsigned long)ctx.ust);

        VirtualFree(pages, 0, MEM_RELEASE);
    }

    /* CharUpperA directly invokes tt_safe_cstrnlen -> tt_safe_strnlen */
    HMODULE u32 = LoadLibraryA("user32.dll");
    if (u32) {
        typedef LPSTR (WINAPI *pfn_CharUpperA)(LPSTR);
        pfn_CharUpperA pCU = (pfn_CharUpperA)GetProcAddress(u32, "CharUpperA");
        if (pCU) {
            char tmp[] = "hello_swar_test_1234567890";
            pCU(tmp);
            CHECK(strcmp(tmp, "HELLO_SWAR_TEST_1234567890") == 0, "CharUpperA failed: %s", tmp);
        }
    }
}

/* ---------------- 2. H65-PRF-05 #1: tt_hstring_buffer ---------------- */

typedef void *HSTRING_;
typedef HRESULT (WINAPI *pfn_WindowsCreateString)(const WCHAR *, UINT32, HSTRING_ *);
typedef HRESULT (WINAPI *pfn_WindowsDeleteString)(HSTRING_);
typedef const WCHAR *(WINAPI *pfn_WindowsGetStringRawBuffer)(HSTRING_, UINT32 *);
typedef HRESULT (WINAPI *pfn_RoGetActivationFactory)(HSTRING_, const GUID *, void **);

typedef struct {
    pfn_WindowsGetStringRawBuffer get_raw;
    pfn_RoGetActivationFactory ro_af;
    HSTRING_ h;
    UINT32 len;
    const WCHAR *ptr;
    const GUID *iid;
    void *factory;
    HRESULT hr;
} HstrCtx;

static void call_hstr_raw(void *p) { HstrCtx *c = (HstrCtx *)p; c->ptr = c->get_raw(c->h, &c->len); }
static void call_ro_af(void *p) { HstrCtx *c = (HstrCtx *)p; c->hr = c->ro_af(c->h, c->iid, &c->factory); }

static void test_hstring_buffer(void)
{
    HMODULE cb = LoadLibraryA("combase.dll");
    CHECK(cb != NULL, "LoadLibrary(combase.dll) failed");
    if (!cb) return;
    pfn_WindowsCreateString pCreate = (pfn_WindowsCreateString)GetProcAddress(cb, "WindowsCreateString");
    pfn_WindowsDeleteString pDelete = (pfn_WindowsDeleteString)GetProcAddress(cb, "WindowsDeleteString");
    pfn_WindowsGetStringRawBuffer pRaw = (pfn_WindowsGetStringRawBuffer)GetProcAddress(cb, "WindowsGetStringRawBuffer");
    pfn_RoGetActivationFactory pRoAF = (pfn_RoGetActivationFactory)GetProcAddress(cb, "RoGetActivationFactory");
    CHECK(pCreate && pDelete && pRaw, "HSTRING exports missing");
    if (!pCreate || !pDelete || !pRaw) return;

    HstrCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.get_raw = pRaw;
    ctx.ro_af = pRoAF;

    /* NULL HSTRING */
    ctx.h = NULL;
    ctx.len = 99;
    CHECK(run_check_xmm(call_hstr_raw, &ctx, 0x5001ULL), "XMM6-15 clobbered WindowsGetStringRawBuffer(NULL)");
    CHECK(ctx.ptr != NULL && ctx.ptr[0] == 0 && ctx.len == 0, "NULL HSTRING raw buffer mismatch");

    /* Normal HSTRING */
    static const WCHAR sample[] = L"Windows.Foundation.PropertyValue";
    HSTRING_ h = NULL;
    HRESULT hr = pCreate(sample, (UINT32)(sizeof(sample) / sizeof(WCHAR) - 1), &h);
    CHECK(hr == S_OK && h != NULL, "WindowsCreateString failed: 0x%lx", (unsigned long)hr);
    if (h) {
        ctx.h = h;
        ctx.len = 0;
        CHECK(run_check_xmm(call_hstr_raw, &ctx, 0x5002ULL), "XMM6-15 clobbered WindowsGetStringRawBuffer");
        CHECK(ctx.ptr != NULL && ctx.len == 32 && memcmp(ctx.ptr, sample, sizeof(sample)) == 0,
              "HSTRING raw buffer mismatch: len=%u", ctx.len);
        /* Also exercise RoGetActivationFactory which calls tt_hstring_buffer directly */
        if (pRoAF) {
            static const GUID IID_IActivationFactory_ = { 0x00000035, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
            ctx.iid = &IID_IActivationFactory_;
            ctx.factory = NULL;
            CHECK(run_check_xmm(call_ro_af, &ctx, 0x5003ULL), "XMM6-15 clobbered RoGetActivationFactory");
            if (ctx.hr == S_OK && ctx.factory) com_rel(ctx.factory);
        }
        pDelete(h);
    }
}

/* ---------------- 3. H65-PRF-05 #2: tt_com_qi_ftm ---------------- */

static const GUID IID_IUnknown_     = { 0x00000000, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID IID_IMarshal_     = { 0x00000003, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID IID_IMarshal2_    = { 0x000001CF, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID IID_IAgileObject_ = { 0x94EA2B94, 0xE9CC, 0x49E0, { 0xC0,0xFF,0xEE,0x64,0xCA,0x8F,0x5B,0x90 } };
static const GUID IID_Bogus_        = { 0xDEADBEEF, 0x1234, 0x5678, { 0x9A,0xBC,0xDE,0xF0,0x12,0x34,0x56,0x78 } };
static const GUID CLSID_DOMDocument60_ = { 0x88D96A05, 0xF192, 0x11D4, { 0xA6,0x5F,0x00,0x40,0x96,0x32,0x51,0xE5 } };

typedef struct {
    void *obj;
    const GUID *iid;
    void *out;
    HRESULT hr;
} QiCtx;

static void call_qi(void *p) { QiCtx *c = (QiCtx *)p; c->out = (void *)0x1; c->hr = com_qi(c->obj, c->iid, &c->out); }

static void test_com_qi_ftm(void)
{
    HMODULE ole = LoadLibraryA("ole32.dll");
    CHECK(ole != NULL, "LoadLibrary(ole32.dll) failed");
    if (!ole) return;
    typedef HRESULT (WINAPI *pfn_CoInitEx)(void *, DWORD);
    typedef void (WINAPI *pfn_CoUninit)(void);
    typedef HRESULT (WINAPI *pfn_CoCreateFTM)(void *, void **);
    typedef HRESULT (WINAPI *pfn_CoCreateInstance)(const GUID *, void *, DWORD, const GUID *, void **);
    pfn_CoInitEx pCoInit = (pfn_CoInitEx)GetProcAddress(ole, "CoInitializeEx");
    pfn_CoUninit pCoUninit = (pfn_CoUninit)GetProcAddress(ole, "CoUninitialize");
    pfn_CoCreateFTM pFTM = (pfn_CoCreateFTM)GetProcAddress(ole, "CoCreateFreeThreadedMarshaler");
    pfn_CoCreateInstance pCCI = (pfn_CoCreateInstance)GetProcAddress(ole, "CoCreateInstance");
    CHECK(pCoInit && pFTM && pCCI, "ole32 exports missing");
    if (!pCoInit || !pFTM || !pCCI) return;

    pCoInit(NULL, 0 /* COINIT_MULTITHREADED */);

    /* 3a. CoCreateFreeThreadedMarshaler QI */
    void *ftm = NULL;
    HRESULT hr = pFTM(NULL, &ftm);
    CHECK(hr == S_OK && ftm != NULL, "CoCreateFreeThreadedMarshaler failed: 0x%lx", (unsigned long)hr);
    if (ftm) {
        QiCtx qc = { ftm, &IID_Bogus_, NULL, 0 };
        CHECK(run_check_xmm(call_qi, &qc, 0x6001ULL), "XMM6-15 clobbered FTM QI miss");
        CHECK(qc.hr == E_NOINTERFACE && qc.out == NULL, "FTM QI miss expected E_NOINTERFACE, got 0x%lx", (unsigned long)qc.hr);

        qc.iid = &IID_IMarshal_;
        CHECK(run_check_xmm(call_qi, &qc, 0x6002ULL), "XMM6-15 clobbered FTM QI IMarshal");
        CHECK(qc.hr == S_OK && qc.out != NULL, "FTM QI IMarshal failed: 0x%lx", (unsigned long)qc.hr);
        com_rel(qc.out);

        qc.iid = &IID_IMarshal2_;
        CHECK(run_check_xmm(call_qi, &qc, 0x6003ULL), "XMM6-15 clobbered FTM QI IMarshal2");
        CHECK(qc.hr == S_OK && qc.out != NULL, "FTM QI IMarshal2 failed: 0x%lx", (unsigned long)qc.hr);
        com_rel(qc.out);

        com_rel(ftm);
    }

    /* 3b. MSXML6 DOMDocument60 directly delegates to tt_com_qi_ftm(this, iid, out, true) */
    void *dom = NULL;
    hr = pCCI(&CLSID_DOMDocument60_, NULL, 1 /* CLSCTX_INPROC_SERVER */, &IID_IUnknown_, &dom);
    CHECK(hr == S_OK && dom != NULL, "CoCreateInstance(DOMDocument60) failed: 0x%lx", (unsigned long)hr);
    if (dom) {
        QiCtx qc = { dom, &IID_Bogus_, NULL, 0 };
        CHECK(run_check_xmm(call_qi, &qc, 0x6010ULL), "XMM6-15 clobbered tt_com_qi_ftm E_NOINTERFACE");
        CHECK(qc.hr == E_NOINTERFACE && qc.out == NULL, "DOM60 QI bogus expected E_NOINTERFACE, got 0x%lx", (unsigned long)qc.hr);

        qc.iid = &IID_IMarshal_;
        CHECK(run_check_xmm(call_qi, &qc, 0x6011ULL), "XMM6-15 clobbered tt_com_qi_ftm IMarshal");
        CHECK(qc.hr == S_OK && qc.out != NULL, "DOM60 QI IMarshal failed: 0x%lx", (unsigned long)qc.hr);
        com_rel(qc.out);

        qc.iid = &IID_IMarshal2_;
        CHECK(run_check_xmm(call_qi, &qc, 0x6012ULL), "XMM6-15 clobbered tt_com_qi_ftm IMarshal2");
        CHECK(qc.hr == S_OK && qc.out != NULL, "DOM60 QI IMarshal2 failed: 0x%lx", (unsigned long)qc.hr);
        com_rel(qc.out);

        qc.iid = &IID_IAgileObject_;
        CHECK(run_check_xmm(call_qi, &qc, 0x6013ULL), "XMM6-15 clobbered tt_com_qi_ftm IAgileObject");
        CHECK(qc.hr == S_OK && qc.out != NULL, "DOM60 QI IAgileObject failed: 0x%lx", (unsigned long)qc.hr);
        com_rel(qc.out);

        CHECK(com_qi(dom, &IID_IMarshal_, NULL) == E_POINTER, "DOM60 QI NULL out expected E_POINTER");
        com_rel(dom);
    }

    if (pCoUninit) pCoUninit();
}

/* ---------------- 4. H65-PRF-05 #3: tt_nls_from_lcid ---------------- */

typedef int (WINAPI *pfn_LCIDToLocaleName)(LCID, LPWSTR, int, DWORD);
typedef struct {
    pfn_LCIDToLocaleName fn;
    LCID lcid;
    WCHAR buf[85];
    int ret;
} NlsCtx;
static void call_lcid_to_name(void *p) { NlsCtx *c = (NlsCtx *)p; c->ret = c->fn(c->lcid, c->buf, 85, 0); }

static void test_nls_from_lcid(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    pfn_LCIDToLocaleName pL2N = (pfn_LCIDToLocaleName)GetProcAddress(k32, "LCIDToLocaleName");
    CHECK(pL2N != NULL, "LCIDToLocaleName missing");
    if (!pL2N) return;

    NlsCtx nc;
    memset(&nc, 0, sizeof(nc));
    nc.fn = pL2N;

    /* Constant fast paths: LOCALE_USER_DEFAULT (0x400), LOCALE_SYSTEM_DEFAULT (0x800), LOCALE_INVARIANT (0x7F) */
    LCID const_lcids[] = { 0x0400, 0x0800, 0x007F, 0x0001007F };
    for (int i = 0; i < 4; i++) {
        nc.lcid = const_lcids[i];
        CHECK(run_check_xmm(call_lcid_to_name, &nc, 0x7000ULL + (uint64_t)i), "XMM6-15 clobbered LCID=0x%lx", (unsigned long)nc.lcid);
        CHECK(nc.ret > 0, "LCIDToLocaleName(0x%lx) failed: ret=%d err=%lu", (unsigned long)nc.lcid, nc.ret, (unsigned long)GetLastError());
    }

    /* Cache miss -> cache hit -> MRU promotion across 4 real LCIDs */
    struct { LCID lcid; const WCHAR *want; } cases[] = {
        { 0x0409, L"en-US" },
        { 0x0407, L"de-DE" },
        { 0x040C, L"fr-FR" },
        { 0x0411, L"ja-JP" },
    };
    for (int round = 0; round < 3; round++) {
        for (int i = 0; i < 4; i++) {
            nc.lcid = cases[i].lcid;
            CHECK(run_check_xmm(call_lcid_to_name, &nc, 0x7100ULL + (uint64_t)(round * 10 + i)),
                  "XMM6-15 clobbered LCIDToLocaleName(0x%lx) round=%d", (unsigned long)nc.lcid, round);
            CHECK(nc.ret == 6 && wcscmp(nc.buf, cases[i].want) == 0,
                  "LCIDToLocaleName(0x%lx) got ret=%d", (unsigned long)nc.lcid, nc.ret);
        }
    }

    /* 0x1000 (LOCALE_CUSTOM_UNSPECIFIED): LCIDToLocaleName maps to user default, IsValidLocale rejects via tt_nls_from_lcid(0x1000)==NULL */
    nc.lcid = 0x1000;
    CHECK(run_check_xmm(call_lcid_to_name, &nc, 0x7200ULL), "XMM6-15 clobbered LCID=0x1000");
    CHECK(nc.ret > 0, "LCIDToLocaleName(0x1000) expected >0, got %d", nc.ret);
    CHECK(!IsValidLocale(0x1000, LCID_SUPPORTED), "IsValidLocale(0x1000) expected FALSE");
    CHECK(IsValidLocale(0x0409, LCID_SUPPORTED), "IsValidLocale(0x0409) expected TRUE");
    CHECK(IsValidLocale(0x007F, LCID_SUPPORTED), "IsValidLocale(0x007F) expected TRUE");

    nc.lcid = 0x00F00409;
    CHECK(run_check_xmm(call_lcid_to_name, &nc, 0x7201ULL), "XMM6-15 clobbered reserved LCID");
    CHECK(nc.ret == 0, "reserved LCID expected 0, got %d", nc.ret);
}

/* ---------------- 5. H65-PRF-05 #4: tt_console_kind ---------------- */

typedef struct { HANDLE h; DWORD mode; BOOL ok; } ConCtx;
static void call_get_con_mode(void *p) { ConCtx *c = (ConCtx *)p; c->ok = GetConsoleMode(c->h, &c->mode); }

static void test_console_kind(void)
{
    ConCtx cc = { INVALID_HANDLE_VALUE, 0, TRUE };
    CHECK(run_check_xmm(call_get_con_mode, &cc, 0x8001ULL), "XMM6-15 clobbered GetConsoleMode(INVALID)");
    CHECK(!cc.ok && GetLastError() == ERROR_INVALID_HANDLE, "GetConsoleMode(INVALID) got ok=%d err=%lu", cc.ok, (unsigned long)GetLastError());

    HANDLE pr = NULL, pw = NULL;
    if (CreatePipe(&pr, &pw, NULL, 0)) {
        cc.h = pr;
        cc.ok = TRUE;
        CHECK(run_check_xmm(call_get_con_mode, &cc, 0x8002ULL), "XMM6-15 clobbered GetConsoleMode(pipe)");
        CHECK(!cc.ok && GetLastError() == ERROR_INVALID_HANDLE, "GetConsoleMode(pipe) got ok=%d err=%lu", cc.ok, (unsigned long)GetLastError());
        CloseHandle(pr);
        CloseHandle(pw);
    }
}

/* ---------------- 6. H65-PRF-06 #1: DsCustomDecompQueue::GetRequests1 ---------------- */

static const GUID IID_IDStorageCustomDecompressionQueue1_ = {
    0x0D47C6C9, 0xE61A, 0x4706, { 0x93,0xB4,0x68,0xBF,0xE3,0xF4,0xAA,0x4A }
};
typedef struct {
    UINT64 Id;
    UINT16 CompressionFormat;
    UINT8 Reserved[6];
    UINT64 Flags;
    UINT64 SrcSize;
    const void *SrcBuffer;
    UINT64 DstSize;
    void *DstBuffer;
} DS_CUSTOM_DECOMP_REQ_;

typedef struct {
    void *q;
    UINT32 flags;
    UINT32 max_req;
    DS_CUSTOM_DECOMP_REQ_ reqs[4];
    UINT32 num;
    HRESULT hr;
} DsCtx;

static void call_ds_get_req1(void *p)
{
    DsCtx *c = (DsCtx *)p;
    typedef HRESULT (WINAPI *pfn_GetRequests1)(void *, UINT32, UINT32, DS_CUSTOM_DECOMP_REQ_ *, UINT32 *);
    /* IDStorageCustomDecompressionQueue1: 0=QI,1=AddRef,2=Release,3=GetEvent,4=GetRequests,5=SetRequestResults,6=GetRequests1 */
    pfn_GetRequests1 fn = (pfn_GetRequests1)vt_slot(c->q, 6);
    c->hr = fn(c->q, c->flags, c->max_req, c->reqs, &c->num);
}

static void test_dstorage_get_requests1(void)
{
    HMODULE ds = LoadLibraryA("dstorage.dll");
    CHECK(ds != NULL, "LoadLibrary(dstorage.dll) failed");
    if (!ds) return;
    typedef HRESULT (WINAPI *pfn_DStorageGetFactory)(const GUID *, void **);
    pfn_DStorageGetFactory pGF = (pfn_DStorageGetFactory)GetProcAddress(ds, "DStorageGetFactory");
    CHECK(pGF != NULL, "DStorageGetFactory missing");
    if (!pGF) return;

    void *q = NULL;
    HRESULT hr = pGF(&IID_IDStorageCustomDecompressionQueue1_, &q);
    CHECK(hr == S_OK && q != NULL, "DStorageGetFactory(CustomDecompQueue1) failed: 0x%lx", (unsigned long)hr);
    if (!q) return;

    DsCtx dc;
    memset(&dc, 0, sizeof(dc));
    dc.q = q;
    dc.flags = 0;
    dc.max_req = 4;
    dc.num = 99;
    CHECK(run_check_xmm(call_ds_get_req1, &dc, 0x9001ULL), "XMM6-15 clobbered GetRequests1");
    CHECK(dc.hr == S_OK && dc.num == 0, "GetRequests1 got hr=0x%lx num=%u", (unsigned long)dc.hr, dc.num);

    /* NULL numRequests -> E_POINTER */
    typedef HRESULT (WINAPI *pfn_GetRequests1)(void *, UINT32, UINT32, DS_CUSTOM_DECOMP_REQ_ *, UINT32 *);
    pfn_GetRequests1 fn = (pfn_GetRequests1)vt_slot(q, 6);
    CHECK(fn(q, 0, 4, dc.reqs, NULL) == E_POINTER, "GetRequests1(NULL num) expected E_POINTER");

    com_rel(q);
}

/* ---------------- 7. H65-PRF-06 #3: tt_WSACloseEvent ---------------- */

typedef HANDLE (WINAPI *pfn_WSACreateEvent)(void);
typedef BOOL (WINAPI *pfn_WSACloseEvent)(HANDLE);
typedef int (WINAPI *pfn_WSAGetLastError)(void);
typedef int (WINAPI *pfn_WSAStartup)(WORD, void *);
typedef int (WINAPI *pfn_WSACleanup)(void);

typedef struct {
    pfn_WSACloseEvent close_fn;
    HANDLE h;
    BOOL ok;
} WsaCtx;
static void call_wsa_close(void *p) { WsaCtx *c = (WsaCtx *)p; c->ok = c->close_fn(c->h); }

static void test_wsa_close_event(void)
{
    HMODULE ws = LoadLibraryA("ws2_32.dll");
    CHECK(ws != NULL, "LoadLibrary(ws2_32.dll) failed");
    if (!ws) return;
    pfn_WSAStartup pStart = (pfn_WSAStartup)GetProcAddress(ws, "WSAStartup");
    pfn_WSACleanup pClean = (pfn_WSACleanup)GetProcAddress(ws, "WSACleanup");
    pfn_WSACreateEvent pCreate = (pfn_WSACreateEvent)GetProcAddress(ws, "WSACreateEvent");
    pfn_WSACloseEvent pClose = (pfn_WSACloseEvent)GetProcAddress(ws, "WSACloseEvent");
    pfn_WSAGetLastError pErr = (pfn_WSAGetLastError)GetProcAddress(ws, "WSAGetLastError");
    CHECK(pStart && pCreate && pClose && pErr, "ws2_32 event exports missing");
    if (!pStart || !pCreate || !pClose || !pErr) return;

    char wsadata[512];
    CHECK(pStart(0x0202, wsadata) == 0, "WSAStartup failed");

    HANDLE ev = pCreate();
    CHECK(ev != NULL, "WSACreateEvent failed");
    WsaCtx wc = { pClose, ev, FALSE };
    CHECK(run_check_xmm(call_wsa_close, &wc, 0xA001ULL), "XMM6-15 clobbered WSACloseEvent(valid)");
    CHECK(wc.ok == TRUE, "WSACloseEvent(valid) returned FALSE");

    /* Double close -> FALSE + ERROR_INVALID_HANDLE (6) */
    wc.ok = TRUE;
    CHECK(run_check_xmm(call_wsa_close, &wc, 0xA002ULL), "XMM6-15 clobbered WSACloseEvent(double)");
    CHECK(wc.ok == FALSE && pErr() == ERROR_INVALID_HANDLE,
          "WSACloseEvent(double) got ok=%d err=%d", wc.ok, pErr());

    /* NULL close -> FALSE + ERROR_INVALID_HANDLE (6) */
    wc.h = NULL;
    wc.ok = TRUE;
    CHECK(run_check_xmm(call_wsa_close, &wc, 0xA003ULL), "XMM6-15 clobbered WSACloseEvent(NULL)");
    CHECK(wc.ok == FALSE && pErr() == ERROR_INVALID_HANDLE,
          "WSACloseEvent(NULL) got ok=%d err=%d", wc.ok, pErr());

    /* Pseudo-handles (-1..-6): Win11 CloseHandle parity -> TRUE, never raises */
    HANDLE pseudos[] = { (HANDLE)(INT_PTR)-1, (HANDLE)(INT_PTR)-2, (HANDLE)(INT_PTR)-6 };
    for (int i = 0; i < 3; i++) {
        wc.h = pseudos[i];
        wc.ok = FALSE;
        CHECK(run_check_xmm(call_wsa_close, &wc, 0xA010ULL + (uint64_t)i),
              "XMM6-15 clobbered WSACloseEvent(pseudo %d)", i);
        CHECK(wc.ok == TRUE, "WSACloseEvent(pseudo %d) expected TRUE", i);
    }

    if (pClean) pClean();
}

/* ---------------- 8. H65-PRF-06 #4: tt_privilege_enabled ---------------- */

typedef struct {
    HANDLE tok;
    PRIVILEGE_SET ps;
    BOOL res;
    BOOL ok;
    HANDLE out_tok;
    BOOL open_ok;
} PrivCtx;

static void call_priv_check(void *p) { PrivCtx *c = (PrivCtx *)p; c->ok = PrivilegeCheck(c->tok, &c->ps, &c->res); }
static void call_open_sec(void *p) { PrivCtx *c = (PrivCtx *)p; c->open_ok = OpenProcessToken(GetCurrentProcess(), ACCESS_SYSTEM_SECURITY, &c->out_tok); }

static void test_privilege_enabled(void)
{
    HANDLE tok = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok) && tok != NULL, "OpenProcessToken failed");
    if (!tok) return;

    PrivCtx pc;
    memset(&pc, 0, sizeof(pc));
    pc.tok = tok;
    pc.ps.PrivilegeCount = 1;
    pc.ps.Control = PRIVILEGE_SET_ALL_NECESSARY;
    pc.ps.Privilege[0].Luid.LowPart = 23; /* SeChangeNotifyPrivilege (enabled by default) */
    pc.ps.Privilege[0].Luid.HighPart = 0;

    CHECK(run_check_xmm(call_priv_check, &pc, 0xB001ULL), "XMM6-15 clobbered PrivilegeCheck(enabled)");
    CHECK(pc.ok == TRUE && pc.res == TRUE, "PrivilegeCheck(SeChangeNotifyPrivilege) got ok=%d res=%d", pc.ok, pc.res);

    /* Unheld / disabled privilege */
    pc.ps.Privilege[0].Luid.LowPart = 8; /* SeSecurityPrivilege (disabled by default) */
    pc.res = TRUE;
    CHECK(run_check_xmm(call_priv_check, &pc, 0xB002ULL), "XMM6-15 clobbered PrivilegeCheck(disabled)");
    CHECK(pc.ok == TRUE && pc.res == FALSE, "PrivilegeCheck(SeSecurityPrivilege) got ok=%d res=%d", pc.ok, pc.res);

    /* OpenProcessToken(ACCESS_SYSTEM_SECURITY) directly invokes tt_sec::priv_enabled -> tt_privilege_enabled */
    pc.out_tok = NULL;
    CHECK(run_check_xmm(call_open_sec, &pc, 0xB003ULL), "XMM6-15 clobbered OpenProcessToken(ACCESS_SYSTEM_SECURITY)");
    CHECK(!pc.open_ok && GetLastError() == ERROR_PRIVILEGE_NOT_HELD,
          "OpenProcessToken(ACCESS_SYSTEM_SECURITY) got ok=%d err=%lu", pc.open_ok, (unsigned long)GetLastError());

    CloseHandle(tok);
}

int main(void)
{
    test_safe_strnlen();
    test_hstring_buffer();
    test_com_qi_ftm();
    test_nls_from_lcid();
    test_console_kind();
    test_dstorage_get_requests1();
    test_wsa_close_event();
    test_privilege_enabled();

    if (g_fails != 0) {
        printf("TEST_H65_P1_PERF2_1440 FAIL (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H65_P1_PERF2_1440 OK\n");
    return 0;
}
