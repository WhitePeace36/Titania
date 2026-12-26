/*
 * Regression tests for Hunt-12 Wave 5C (H12T-11, H12T-12, H12T-14, H12T-17, H12T-21):
 *   H12T-11: usp10 ScriptGetCMap & mlang u16_to_mb_vec/mb_to_u16_vec checked_mul + bounded fallible allocs.
 *   H12T-12: comctl32 DPA/DSA AppCall on all callbacks, DPA_LoadStream/SaveStream fallible alloc + UnwindUndo,
 *            DPA_Merge checking DPA_Sort return, Str_SetPtrW safe probed wcsnlen.
 *   H12T-14: comctl32 progress PBM_STEPIT/PBM_DELTAPOS int64_t arithmetic + span guard (no SIGFPE/UB).
 *   H12T-17: mscms profile accessors & user32 SetUserObjectInformationW off-lock guest memory access.
 *   H12T-21: user32 EnumPropsA/W/ExA/ExW AppCall + UnwindUndo on SEH unwind.
 */
#include <windows.h>
#include <commctrl.h>
#include <psapi.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>

static LONG g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        InterlockedIncrement(&g_fails); \
        printf("FAIL line %d: %s: " fmt "\n", __LINE__, #cond, ##__VA_ARGS__); \
        fflush(stdout); \
    } \
} while (0)

/* ---- Cross-arch SEH helper ---- */
struct seh_ctx {
    DWORD code;
};

#ifdef __x86_64__
extern int seh_call(void (*fn)(void *), void *arg, struct seh_ctx *ctx);
extern char seh_call_land[];
__asm__(
    ".text\n.globl seh_call\n.def seh_call; .scl 2; .type 32; .endef\n.seh_proc seh_call\nseh_call:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler seh_call_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl seh_call_land\nseh_call_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION seh_call_handler(
    EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_ctx *ctx = *(struct seh_ctx **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    ctx->code = r->ExceptionCode;
    RtlUnwindEx(frame, seh_call_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct seh_frame32 {
    struct seh_frame32 *prev;
    void *handler;
    struct seh_ctx *ctx;
    jmp_buf jb;
};
static EXCEPTION_DISPOSITION __cdecl seh_call_handler(
    EXCEPTION_RECORD *r, struct seh_frame32 *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    f->ctx->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int seh_call(void (*fn)(void *), void *arg, struct seh_ctx *ctx)
{
    volatile int caught = 0;
    volatile struct seh_frame32 f;
    f.prev = (struct seh_frame32 *)__readfsdword(0);
    f.handler = seh_call_handler;
    f.ctx = ctx;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg);
    else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

/* ================================================================== H12T-11: usp10 + mlang */

static void test_h12t11_usp10(void)
{
    HMODULE u = LoadLibraryW(L"usp10.dll");
    CHECK(u != NULL, "LoadLibrary usp10");
    if (!u) return;

    typedef HRESULT (WINAPI *pScriptGetCMap)(HDC, void **, const WCHAR *, int, DWORD, WORD *);
    typedef HRESULT (WINAPI *pScriptFreeCache)(void **);
    pScriptGetCMap fnGetCMap = (pScriptGetCMap)GetProcAddress(u, "ScriptGetCMap");
    pScriptFreeCache fnFreeCache = (pScriptFreeCache)GetProcAddress(u, "ScriptFreeCache");
    CHECK(fnGetCMap && fnFreeCache, "usp10 exports");
    if (!fnGetCMap || !fnFreeCache) return;

    HDC hdc = CreateCompatibleDC(NULL);
    CHECK(hdc != NULL, "CreateCompatibleDC");
    void *sc = NULL;

    /* Normal call */
    WCHAR in_small[4] = L"ABC";
    WORD out_small[4] = { 0 };
    HRESULT hr = fnGetCMap(hdc, &sc, in_small, 3, 0, out_small);
    CHECK(hr == S_OK || hr == S_FALSE, "ScriptGetCMap small hr=0x%lx", (unsigned long)hr);

    /* Huge unmapped count (overflow/probe check on i386 & x64) */
    hr = fnGetCMap(hdc, &sc, in_small, 0x7FFFFFFF, 0, out_small);
    CHECK(hr == E_INVALIDARG, "ScriptGetCMap huge unmapped hr=0x%lx", (unsigned long)hr);

    /* Large committed buffer exceeding old 16M cap ((1 << 24) + 1 WCHARs = ~32 MiB) must succeed */
    int big_n = (1 << 24) + 1;
    size_t big_bytes = (size_t)big_n * sizeof(WCHAR);
    WCHAR *big = (WCHAR *)VirtualAlloc(NULL, big_bytes, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(big != NULL, "VirtualAlloc big usp10 (%lu bytes)", (unsigned long)big_bytes);
    if (big) {
        hr = fnGetCMap(hdc, &sc, big, big_n, 0, (WORD *)big);
        CHECK(hr == S_OK || hr == S_FALSE, "ScriptGetCMap >16M chars got hr=0x%lx want S_OK/S_FALSE", (unsigned long)hr);
        VirtualFree(big, 0, MEM_RELEASE);
    }

    fnFreeCache(&sc);
    DeleteDC(hdc);
}

static void test_h12t11_mlang(void)
{
    HMODULE m = LoadLibraryW(L"mlang.dll");
    CHECK(m != NULL, "LoadLibrary mlang");
    if (!m) return;

    typedef HRESULT (WINAPI *pMbToU16)(DWORD *, DWORD, const char *, int *, WCHAR *, int *);
    typedef HRESULT (WINAPI *pU16ToMb)(DWORD *, DWORD, const WCHAR *, int *, char *, int *);
    pMbToU16 fnMbToU16 = (pMbToU16)GetProcAddress(m, "ConvertINetMultiByteToUnicode");
    pU16ToMb fnU16ToMb = (pU16ToMb)GetProcAddress(m, "ConvertINetUnicodeToMultiByte");
    CHECK(fnMbToU16 && fnU16ToMb, "mlang exports");
    if (!fnMbToU16 || !fnU16ToMb) return;

    /* Normal roundtrip */
    int slen = 5, dlen = 16;
    WCHAR wbuf[16] = { 0 };
    HRESULT hr = fnMbToU16(NULL, 65001, "Hello", &slen, wbuf, &dlen);
    CHECK(hr == S_OK && dlen == 5 && memcmp(wbuf, L"Hello", 10) == 0,
          "mlang mb->u16 hr=0x%lx dlen=%d", (unsigned long)hr, dlen);

    char mbuf[16] = { 0 };
    int wlen = 2, mlen = 16;
    hr = fnU16ToMb(NULL, 1200, L"Hi", &wlen, mbuf, &mlen);
    CHECK(hr == S_OK && mlen == 4 && memcmp(mbuf, L"Hi", 4) == 0,
          "mlang u16->mb hr=0x%lx mlen=%d", (unsigned long)hr, mlen);

    /* Huge unmapped count on i386/x64 */
    wlen = 0x7FFFFFFF; mlen = 0;
    hr = fnU16ToMb(NULL, 1200, wbuf, &wlen, NULL, &mlen);
    CHECK(hr == E_POINTER, "mlang u16->mb huge unmapped hr=0x%lx", (unsigned long)hr);

    /* Large 65 MiB buffer exceeding old 64 MiB cap must succeed */
    size_t big_bytes = 65u * 1024u * 1024u;
    void *big = VirtualAlloc(NULL, big_bytes, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(big != NULL, "VirtualAlloc big mlang");
    if (big) {
        int u16_n = (32 * 1024 * 1024) + 1;
        int out_n = 0;
        hr = fnU16ToMb(NULL, 1200, (const WCHAR *)big, &u16_n, NULL, &out_n);
        CHECK(hr == S_OK && out_n == u16_n * 2,
              "mlang u16->mb >64MiB got hr=0x%lx out=%d", (unsigned long)hr, out_n);

        int mb_n = (64 * 1024 * 1024) + 2;
        out_n = 0;
        hr = fnMbToU16(NULL, 1200, (const char *)big, &mb_n, NULL, &out_n);
        CHECK(hr == S_OK && out_n == mb_n / 2,
              "mlang mb->u16 >64MiB got hr=0x%lx out=%d", (unsigned long)hr, out_n);

        VirtualFree(big, 0, MEM_RELEASE);
    }
}

/* ================================================================== H12T-12: dpa.cpp */

typedef struct TEST_DPA { int count; void **ptrs; HANDLE heap; int grow, max; } TEST_DPA;
typedef struct TEST_DPASTREAMINFO { int iPos; void *pvItem; } TEST_DPASTREAMINFO;
typedef struct TEST_DPA_HDR { DWORD dwSize; DWORD dwVersion; DWORD dwItems; } TEST_DPA_HDR;

typedef int (WINAPI *dpa_cmp_t)(void *, void *, LPARAM);
typedef int (WINAPI *dpa_enum_t)(void *, void *);
typedef void *(WINAPI *dpa_merge_t)(UINT, void *, void *, LPARAM);
typedef HRESULT (WINAPI *dpa_stream_cb_t)(TEST_DPASTREAMINFO *, void *, void *);

typedef TEST_DPA *(WINAPI *pDPA_Create)(int);
typedef BOOL (WINAPI *pDPA_Destroy)(TEST_DPA *);
typedef int (WINAPI *pDPA_InsertPtr)(TEST_DPA *, int, void *);
typedef void *(WINAPI *pDPA_GetPtr)(TEST_DPA *, INT_PTR);
typedef BOOL (WINAPI *pDPA_Sort)(TEST_DPA *, dpa_cmp_t, LPARAM);
typedef int (WINAPI *pDPA_Search)(TEST_DPA *, void *, int, dpa_cmp_t, LPARAM, UINT);
typedef void (WINAPI *pDPA_EnumCallback)(TEST_DPA *, dpa_enum_t, void *);
typedef BOOL (WINAPI *pDPA_Merge)(TEST_DPA *, TEST_DPA *, DWORD, dpa_cmp_t, dpa_merge_t, LPARAM);
typedef HRESULT (WINAPI *pDPA_LoadStream)(TEST_DPA **, dpa_stream_cb_t, void *, void *);
typedef HRESULT (WINAPI *pDPA_SaveStream)(TEST_DPA *, dpa_stream_cb_t, void *, void *);
typedef void *(WINAPI *pDSA_Create)(int, int);
typedef BOOL (WINAPI *pDSA_Destroy)(void *);
typedef int (WINAPI *pDSA_InsertItem)(void *, int, void *);
typedef void (WINAPI *pDSA_EnumCallback)(void *, dpa_enum_t, void *);
typedef BOOL (WINAPI *pStr_SetPtrW)(WCHAR **, const WCHAR *);

static struct {
    pDPA_Create DPA_Create;
    pDPA_Destroy DPA_Destroy;
    pDPA_InsertPtr DPA_InsertPtr;
    pDPA_GetPtr DPA_GetPtr;
    pDPA_Sort DPA_Sort;
    pDPA_Search DPA_Search;
    pDPA_EnumCallback DPA_EnumCallback;
    pDPA_Merge DPA_Merge;
    pDPA_LoadStream DPA_LoadStream;
    pDPA_SaveStream DPA_SaveStream;
    pDSA_Create DSA_Create;
    pDSA_Destroy DSA_Destroy;
    pDSA_InsertItem DSA_InsertItem;
    pDSA_EnumCallback DSA_EnumCallback;
    pStr_SetPtrW Str_SetPtrW;
} g_dpa;

/* Minimal COM IStream mock for DPA_LoadStream / DPA_SaveStream */
struct MockStream;
struct MockStreamVtbl {
    HRESULT (WINAPI *QueryInterface)(struct MockStream *, const void *, void **);
    ULONG (WINAPI *AddRef)(struct MockStream *);
    ULONG (WINAPI *Release)(struct MockStream *);
    HRESULT (WINAPI *Read)(struct MockStream *, void *, ULONG, ULONG *);
    HRESULT (WINAPI *Write)(struct MockStream *, const void *, ULONG, ULONG *);
    HRESULT (WINAPI *Seek)(struct MockStream *, int64_t, DWORD, uint64_t *);
};
struct MockStream {
    const struct MockStreamVtbl *lpVtbl;
    uint8_t buf[256];
    uint64_t pos;
    uint64_t len;
};
static HRESULT WINAPI ms_QI(struct MockStream *s, const void *iid, void **out) { (void)s; (void)iid; *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI ms_AddRef(struct MockStream *s) { (void)s; return 1; }
static ULONG WINAPI ms_Release(struct MockStream *s) { (void)s; return 1; }
static HRESULT WINAPI ms_Read(struct MockStream *s, void *pv, ULONG cb, ULONG *pcbRead)
{
    uint64_t avail = s->pos < s->len ? s->len - s->pos : 0;
    ULONG take = (uint64_t)cb < avail ? cb : (ULONG)avail;
    if (take) memcpy(pv, s->buf + s->pos, take);
    s->pos += take;
    if (pcbRead) *pcbRead = take;
    return S_OK;
}
static HRESULT WINAPI ms_Write(struct MockStream *s, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    ULONG space = s->pos < sizeof(s->buf) ? (ULONG)(sizeof(s->buf) - s->pos) : 0;
    ULONG put = cb < space ? cb : space;
    if (put) memcpy(s->buf + s->pos, pv, put);
    s->pos += put;
    if (s->pos > s->len) s->len = s->pos;
    if (pcbWritten) *pcbWritten = put;
    return S_OK;
}
static HRESULT WINAPI ms_Seek(struct MockStream *s, int64_t move, DWORD origin, uint64_t *newpos)
{
    int64_t base = origin == 0 ? 0 : (origin == 1 ? (int64_t)s->pos : (int64_t)s->len);
    int64_t p = base + move;
    if (p < 0) return E_FAIL;
    s->pos = (uint64_t)p;
    if (newpos) *newpos = s->pos;
    return S_OK;
}
static const struct MockStreamVtbl g_ms_vtbl = { ms_QI, ms_AddRef, ms_Release, ms_Read, ms_Write, ms_Seek };

static int WINAPI dpa_cmp_normal(void *a, void *b, LPARAM lp)
{
    (void)lp;
    uintptr_t ua = (uintptr_t)a, ub = (uintptr_t)b;
    return ua < ub ? -1 : (ua > ub ? 1 : 0);
}
static int WINAPI dpa_cmp_raise(void *a, void *b, LPARAM lp)
{
    (void)a; (void)b; (void)lp;
    RaiseException(0xE0001212u, 0, 0, NULL);
    return 0;
}
static int WINAPI dpa_enum_raise(void *p, void *data)
{
    (void)p; (void)data;
    RaiseException(0xE0001213u, 0, 0, NULL);
    return 1;
}
static void *WINAPI dpa_merge_normal(UINT msg, void *p1, void *p2, LPARAM lp)
{
    (void)msg; (void)p2; (void)lp;
    return p1;
}
static void *WINAPI dpa_merge_raise(UINT msg, void *p1, void *p2, LPARAM lp)
{
    (void)msg; (void)p1; (void)p2; (void)lp;
    RaiseException(0xE0001214u, 0, 0, NULL);
    return p1;
}
static HRESULT WINAPI dpa_stream_raise(TEST_DPASTREAMINFO *info, void *stm, void *inst)
{
    (void)info; (void)stm; (void)inst;
    RaiseException(0xE0001215u, 0, 0, NULL);
    return S_OK;
}

static void call_dpa_sort_raise(void *arg) { g_dpa.DPA_Sort((TEST_DPA *)arg, dpa_cmp_raise, 0); }
static void call_dpa_search_sorted_raise(void *arg) { g_dpa.DPA_Search((TEST_DPA *)arg, (void *)1, 0, dpa_cmp_raise, 0, 1); }
static void call_dpa_search_linear_raise(void *arg) { g_dpa.DPA_Search((TEST_DPA *)arg, (void *)1, 0, dpa_cmp_raise, 0, 0); }
static void call_dpa_enum_raise(void *arg) { g_dpa.DPA_EnumCallback((TEST_DPA *)arg, dpa_enum_raise, NULL); }
static void call_dsa_enum_raise(void *arg) { g_dpa.DSA_EnumCallback(arg, dpa_enum_raise, NULL); }
struct merge_call_arg { TEST_DPA *d1, *d2; };
static void call_dpa_merge_raise(void *arg)
{
    struct merge_call_arg *m = (struct merge_call_arg *)arg;
    g_dpa.DPA_Merge(m->d1, m->d2, 1 /* DPAM_SORTED */ | 2 /* DPAM_NORMAL */, dpa_cmp_normal, dpa_merge_raise, 0);
}
struct load_call_arg { TEST_DPA **out; struct MockStream *s; };
static void call_dpa_load_raise(void *arg)
{
    struct load_call_arg *a = (struct load_call_arg *)arg;
    g_dpa.DPA_LoadStream(a->out, dpa_stream_raise, a->s, NULL);
}
struct save_call_arg { TEST_DPA *d; struct MockStream *s; };
static void call_dpa_save_raise(void *arg)
{
    struct save_call_arg *a = (struct save_call_arg *)arg;
    g_dpa.DPA_SaveStream(a->d, dpa_stream_raise, a->s, NULL);
}

static void test_h12t12_dpa(void)
{
    HMODULE c = LoadLibraryW(L"comctl32.dll");
    CHECK(c != NULL, "LoadLibrary comctl32");
    if (!c) return;

    g_dpa.DPA_Create       = (pDPA_Create)GetProcAddress(c, "DPA_Create");
    g_dpa.DPA_Destroy      = (pDPA_Destroy)GetProcAddress(c, "DPA_Destroy");
    g_dpa.DPA_InsertPtr    = (pDPA_InsertPtr)GetProcAddress(c, "DPA_InsertPtr");
    g_dpa.DPA_GetPtr       = (pDPA_GetPtr)GetProcAddress(c, "DPA_GetPtr");
    g_dpa.DPA_Sort         = (pDPA_Sort)GetProcAddress(c, "DPA_Sort");
    g_dpa.DPA_Search       = (pDPA_Search)GetProcAddress(c, "DPA_Search");
    g_dpa.DPA_EnumCallback = (pDPA_EnumCallback)GetProcAddress(c, "DPA_EnumCallback");
    g_dpa.DPA_Merge        = (pDPA_Merge)GetProcAddress(c, "DPA_Merge");
    g_dpa.DPA_LoadStream   = (pDPA_LoadStream)GetProcAddress(c, "DPA_LoadStream");
    g_dpa.DPA_SaveStream   = (pDPA_SaveStream)GetProcAddress(c, "DPA_SaveStream");
    g_dpa.DSA_Create       = (pDSA_Create)GetProcAddress(c, "DSA_Create");
    g_dpa.DSA_Destroy      = (pDSA_Destroy)GetProcAddress(c, "DSA_Destroy");
    g_dpa.DSA_InsertItem   = (pDSA_InsertItem)GetProcAddress(c, "DSA_InsertItem");
    g_dpa.DSA_EnumCallback = (pDSA_EnumCallback)GetProcAddress(c, "DSA_EnumCallback");
    g_dpa.Str_SetPtrW      = (pStr_SetPtrW)GetProcAddress(c, "Str_SetPtrW");
    CHECK(g_dpa.DPA_Create && g_dpa.DPA_Sort && g_dpa.DPA_Search && g_dpa.DPA_EnumCallback &&
          g_dpa.DPA_Merge && g_dpa.DPA_LoadStream && g_dpa.DPA_SaveStream &&
          g_dpa.DSA_Create && g_dpa.DSA_EnumCallback && g_dpa.Str_SetPtrW, "comctl32 DPA exports");
    if (!g_dpa.Str_SetPtrW || !g_dpa.DPA_Create) return;

    /* 1. Str_SetPtrW probed bad src (unmapped/NOACCESS) must return FALSE without AV */
    WCHAR *sp = NULL;
    CHECK(g_dpa.Str_SetPtrW(&sp, L"hello") == TRUE && sp != NULL && wcscmp(sp, L"hello") == 0, "Str_SetPtrW valid");
    void *noacc = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    CHECK(noacc != NULL, "VirtualAlloc NOACCESS");
    if (noacc) {
        BOOL r = g_dpa.Str_SetPtrW(&sp, (const WCHAR *)noacc);
        CHECK(r == FALSE && sp != NULL && wcscmp(sp, L"hello") == 0,
              "Str_SetPtrW NOACCESS r=%d", r);
        VirtualFree(noacc, 0, MEM_RELEASE);
    }
    /* 1b. Str_SetPtrW unterminated 0x1000000-WCHAR buffer abutting PAGE_NOACCESS must return FALSE without AV */
    {
        size_t str_bytes = 0x1000000u * sizeof(WCHAR);
        BYTE *unterm = (BYTE *)VirtualAlloc(NULL, str_bytes + 4096u, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(unterm != NULL, "VirtualAlloc unterminated Str_SetPtrW");
        if (unterm) {
            DWORD old_prot = 0;
            CHECK(VirtualProtect(unterm + str_bytes, 4096u, PAGE_NOACCESS, &old_prot), "VirtualProtect guard");
            memset(unterm, 'A', str_bytes);
            BOOL r = g_dpa.Str_SetPtrW(&sp, (const WCHAR *)unterm);
            CHECK(r == FALSE && sp != NULL && wcscmp(sp, L"hello") == 0,
                  "Str_SetPtrW unterminated 0x1000000 r=%d", r);
            VirtualFree(unterm, 0, MEM_RELEASE);
        }
    }
    CHECK(g_dpa.Str_SetPtrW(&sp, NULL) == TRUE && sp == NULL, "Str_SetPtrW free");

    /* 2. SEH unwind out of DPA_Sort, DPA_Search, DPA_EnumCallback, DPA_Merge, DSA_EnumCallback */
    TEST_DPA *d1 = g_dpa.DPA_Create(4);
    TEST_DPA *d2 = g_dpa.DPA_Create(4);
    g_dpa.DPA_InsertPtr(d1, 0, (void *)(uintptr_t)2);
    g_dpa.DPA_InsertPtr(d1, 1, (void *)(uintptr_t)1);
    g_dpa.DPA_InsertPtr(d2, 0, (void *)(uintptr_t)1);
    g_dpa.DPA_InsertPtr(d2, 1, (void *)(uintptr_t)3);

    struct seh_ctx ctx = { 0 };
    CHECK(seh_call(call_dpa_sort_raise, d1, &ctx) == 1 && ctx.code == 0xE0001212u, "DPA_Sort SEH");
    ctx.code = 0;
    CHECK(seh_call(call_dpa_search_sorted_raise, d1, &ctx) == 1 && ctx.code == 0xE0001212u, "DPA_Search sorted SEH");
    ctx.code = 0;
    CHECK(seh_call(call_dpa_search_linear_raise, d1, &ctx) == 1 && ctx.code == 0xE0001212u, "DPA_Search linear SEH");
    ctx.code = 0;
    CHECK(seh_call(call_dpa_enum_raise, d1, &ctx) == 1 && ctx.code == 0xE0001213u, "DPA_EnumCallback SEH");

    /* 2b. DPA_Sort SEH unwind must free merge scratch buffer (no RSS leak across 160x 65536-item unwinds) */
    {
        TEST_DPA *big_sort = g_dpa.DPA_Create(1024);
        CHECK(big_sort != NULL, "DPA_Create big_sort");
        if (big_sort) {
            for (int i = 0; i < 65536; i++)
                g_dpa.DPA_InsertPtr(big_sort, i, (void *)(uintptr_t)(65536 - i));
            for (int w = 0; w < 4; w++) {
                struct seh_ctx wctx = { 0 };
                seh_call(call_dpa_sort_raise, big_sort, &wctx);
            }
            PROCESS_MEMORY_COUNTERS pmc0 = { sizeof(pmc0) }, pmc1 = { sizeof(pmc1) };
            GetProcessMemoryInfo(GetCurrentProcess(), &pmc0, sizeof(pmc0));
            for (int iter = 0; iter < 160; iter++) {
                struct seh_ctx wctx = { 0 };
                seh_call(call_dpa_sort_raise, big_sort, &wctx);
            }
            GetProcessMemoryInfo(GetCurrentProcess(), &pmc1, sizeof(pmc1));
            SIZE_T rss_growth = pmc1.WorkingSetSize > pmc0.WorkingSetSize ? (pmc1.WorkingSetSize - pmc0.WorkingSetSize) : 0;
            CHECK(rss_growth < 8u * 1024u * 1024u, "DPA_Sort SEH unwind leaked %lu bytes RSS", (unsigned long)rss_growth);
            g_dpa.DPA_Destroy(big_sort);
        }
    }

    /* Sort normally then test merge SEH */
    CHECK(g_dpa.DPA_Sort(d1, dpa_cmp_normal, 0) == TRUE, "DPA_Sort normal");
    struct merge_call_arg ma = { d1, d2 };
    ctx.code = 0;
    CHECK(seh_call(call_dpa_merge_raise, &ma, &ctx) == 1 && ctx.code == 0xE0001214u, "DPA_Merge SEH");

    void *dsa = g_dpa.DSA_Create(sizeof(int), 4);
    int v = 42;
    g_dpa.DSA_InsertItem(dsa, 0, &v);
    ctx.code = 0;
    CHECK(seh_call(call_dsa_enum_raise, dsa, &ctx) == 1 && ctx.code == 0xE0001213u, "DSA_EnumCallback SEH");
    g_dpa.DSA_Destroy(dsa);

    /* 3. DPA_Merge must propagate DPA_Sort failure (OOM on huge count) instead of crashing */
    void *dummy_ptrs[2] = { (void *)1, (void *)2 };
    TEST_DPA fake_huge = { 0x70000000, dummy_ptrs, GetProcessHeap(), 8, 0x70000000 };
    BOOL mr = g_dpa.DPA_Merge(&fake_huge, d2, 2 /* DPAM_NORMAL, unsorted */, dpa_cmp_normal, dpa_merge_normal, 0);
    CHECK(mr == FALSE, "DPA_Merge must return FALSE when DPA_Sort fails, got %d", mr);

    /* 4. DPA_SaveStream uncapped >16M items: fallible alloc + SEH unwind (SIB-ALIM-13) */
    struct MockStream ms = { &g_ms_vtbl, { 0 }, 0, 0 };
    int huge_cnt = (1 << 24) + 1;
    size_t huge_bytes = (size_t)huge_cnt * sizeof(void *);
    void **sparse_ptrs = (void **)VirtualAlloc(NULL, huge_bytes, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(sparse_ptrs != NULL, "VirtualAlloc sparse_ptrs (%lu bytes)", (unsigned long)huge_bytes);
    if (sparse_ptrs) {
        TEST_DPA big_dpa = { huge_cnt, sparse_ptrs, GetProcessHeap(), 8, huge_cnt };
        struct save_call_arg big_sa = { &big_dpa, &ms };
        ctx.code = 0;
        CHECK(seh_call(call_dpa_save_raise, &big_sa, &ctx) == 1 && ctx.code == 0xE0001215u,
              "DPA_SaveStream >16M items must enter callback and unwind cleanly");
        VirtualFree(sparse_ptrs, 0, MEM_RELEASE);
    }

    /* 5. DPA_LoadStream & DPA_SaveStream SEH unwind (UnwindUndo cleanup) */
    for (int iter = 0; iter < 16; iter++) {
        ms.pos = 0; ms.len = sizeof(TEST_DPA_HDR);
        TEST_DPA_HDR hdr = { sizeof(TEST_DPA_HDR), 1, 65536 };
        memcpy(ms.buf, &hdr, sizeof(hdr));
        TEST_DPA *loaded = (TEST_DPA *)(uintptr_t)0xDEAD;
        struct load_call_arg la = { &loaded, &ms };
        ctx.code = 0;
        CHECK(seh_call(call_dpa_load_raise, &la, &ctx) == 1 && ctx.code == 0xE0001215u && loaded == NULL,
              "DPA_LoadStream SEH iter %d loaded=%p", iter, (void *)loaded);

        ms.pos = 0; ms.len = 0;
        struct save_call_arg sa = { d1, &ms };
        ctx.code = 0;
        CHECK(seh_call(call_dpa_save_raise, &sa, &ctx) == 1 && ctx.code == 0xE0001215u,
              "DPA_SaveStream SEH iter %d", iter);
    }

    g_dpa.DPA_Destroy(d1);
    g_dpa.DPA_Destroy(d2);
}

/* ================================================================== H12T-14: progress.cpp */

static void test_h12t14_progress(void)
{
    LoadLibraryW(L"comctl32.dll");
    HWND parent = CreateWindowExW(0, L"STATIC", L"", WS_OVERLAPPEDWINDOW, 0, 0, 200, 100, NULL, NULL, NULL, NULL);
    CHECK(parent != NULL, "CreateWindow parent");
    if (!parent) return;
    HWND pb = CreateWindowExW(0, L"msctls_progress32", L"", WS_CHILD, 0, 0, 100, 20, parent, NULL, NULL, NULL);
    CHECK(pb != NULL, "CreateWindow msctls_progress32");
    if (!pb) { DestroyWindow(parent); return; }

    /* Normal stepping & wrap */
    SendMessageW(pb, PBM_SETRANGE32, 0, 100);
    SendMessageW(pb, PBM_SETSTEP, 30, 0);
    SendMessageW(pb, PBM_SETPOS, 90, 0);
    CHECK(SendMessageW(pb, PBM_STEPIT, 0, 0) == 90 && SendMessageW(pb, PBM_GETPOS, 0, 0) == 20,
          "PBM_STEPIT normal wrap pos=%ld", (long)SendMessageW(pb, PBM_GETPOS, 0, 0));

    /* Inverted range lo > hi with hi - lo == -1 and pos - lo == INT_MIN -> MUST NOT SIGFPE */
    SendMessageW(pb, PBM_SETRANGE32, 1, 0);
    SendMessageW(pb, PBM_SETPOS, 0, 0);
    SendMessageW(pb, PBM_SETSTEP, (WPARAM)(INT_MIN + 1), 0);
    SendMessageW(pb, PBM_STEPIT, 0, 0);

    /* Full 32-bit range [INT_MIN, INT_MAX]: hi - lo overflows 32-bit int to -1! */
    SendMessageW(pb, PBM_SETRANGE32, (WPARAM)INT_MIN, (LPARAM)INT_MAX);
    SendMessageW(pb, PBM_SETPOS, (WPARAM)INT_MAX, 0);
    SendMessageW(pb, PBM_SETSTEP, 10, 0);
    LRESULT prev = SendMessageW(pb, PBM_STEPIT, 0, 0);
    int pos = (int)SendMessageW(pb, PBM_GETPOS, 0, 0);
    CHECK((int)prev == INT_MAX && pos == INT_MIN + 10,
          "PBM_STEPIT INT_MAX+10 wrap: prev=%d pos=%d want=%d", (int)prev, pos, INT_MIN + 10);

    /* Negative wrap at INT_MIN */
    SendMessageW(pb, PBM_SETPOS, (WPARAM)INT_MIN, 0);
    SendMessageW(pb, PBM_SETSTEP, (WPARAM)-10, 0);
    prev = SendMessageW(pb, PBM_STEPIT, 0, 0);
    pos = (int)SendMessageW(pb, PBM_GETPOS, 0, 0);
    CHECK((int)prev == INT_MIN && pos == INT_MAX - 10,
          "PBM_STEPIT INT_MIN-10 wrap: prev=%d pos=%d want=%d", (int)prev, pos, INT_MAX - 10);

    /* PBM_DELTAPOS overflow clamp in int64_t */
    SendMessageW(pb, PBM_SETPOS, (WPARAM)INT_MAX, 0);
    SendMessageW(pb, PBM_DELTAPOS, 10, 0);
    CHECK((int)SendMessageW(pb, PBM_GETPOS, 0, 0) == INT_MAX, "PBM_DELTAPOS INT_MAX+10 clamp");
    SendMessageW(pb, PBM_SETPOS, (WPARAM)INT_MIN, 0);
    SendMessageW(pb, PBM_DELTAPOS, (WPARAM)-10, 0);
    CHECK((int)SendMessageW(pb, PBM_GETPOS, 0, 0) == INT_MIN, "PBM_DELTAPOS INT_MIN-10 clamp");

    DestroyWindow(pb);
    DestroyWindow(parent);
}

/* ================================================================== H12T-17: mscms + SetUserObjectInformationW */

struct flip_ctx {
    void *page;
    volatile LONG stop;
    HANDLE ready;
    int zero_ptr;
};
static DWORD WINAPI page_flipper(void *arg)
{
    struct flip_ctx *fc = (struct flip_ctx *)arg;
    SetEvent(fc->ready);
    DWORD old = 0;
    while (!InterlockedCompareExchange(&fc->stop, 0, 0)) {
        VirtualProtect(fc->page, 4096, PAGE_NOACCESS, &old);
        VirtualProtect(fc->page, 4096, PAGE_READWRITE, &old);
        if (fc->zero_ptr) *(void *volatile *)fc->page = NULL;
    }
    VirtualProtect(fc->page, 4096, PAGE_READWRITE, &old);
    return 0;
}

typedef struct { DWORD dwType; PVOID pProfileData; DWORD cbDataSize; } TEST_PROFILE_;

static void test_h12t17_offlock(void)
{
    HMODULE m = LoadLibraryW(L"mscms.dll");
    CHECK(m != NULL, "LoadLibrary mscms");
    if (!m) return;

    typedef BOOL (WINAPI *pCreateLcs)(LPLOGCOLORSPACEW, BYTE **);
    typedef HANDLE (WINAPI *pOpenProf)(TEST_PROFILE_ *, DWORD, DWORD, DWORD);
    typedef BOOL (WINAPI *pCloseProf)(HANDLE);
    typedef BOOL (WINAPI *pGetFromH)(HANDLE, BYTE *, DWORD *);
    typedef BOOL (WINAPI *pIsValid)(HANDLE, BOOL *);
    typedef BOOL (WINAPI *pGetHdr)(HANDLE, void *);
    typedef BOOL (WINAPI *pGetCnt)(HANDLE, DWORD *);
    typedef BOOL (WINAPI *pTagPres)(HANDLE, DWORD, BOOL *);

    pCreateLcs fnCreateLcs = (pCreateLcs)GetProcAddress(m, "CreateProfileFromLogColorSpaceW");
    pOpenProf  fnOpen      = (pOpenProf)GetProcAddress(m, "OpenColorProfileW");
    pCloseProf fnClose     = (pCloseProf)GetProcAddress(m, "CloseColorProfile");
    pGetFromH  fnGetFromH  = (pGetFromH)GetProcAddress(m, "GetColorProfileFromHandle");
    pIsValid   fnIsValid   = (pIsValid)GetProcAddress(m, "IsColorProfileValid");
    pGetHdr    fnGetHdr    = (pGetHdr)GetProcAddress(m, "GetColorProfileHeader");
    pGetCnt    fnGetCnt    = (pGetCnt)GetProcAddress(m, "GetCountColorProfileElements");
    pTagPres   fnTagPres   = (pTagPres)GetProcAddress(m, "IsColorProfileTagPresent");
    CHECK(fnCreateLcs && fnOpen && fnClose && fnGetFromH && fnIsValid && fnGetHdr && fnGetCnt && fnTagPres,
          "mscms exports");
    if (!fnCreateLcs || !fnOpen || !fnClose || !fnGetFromH || !fnIsValid) return;

    LOGCOLORSPACEW lcs;
    memset(&lcs, 0, sizeof(lcs));
    lcs.lcsSignature = 0x50534F43u; /* 'PSOC' */
    lcs.lcsVersion = 0x400;
    lcs.lcsSize = sizeof(lcs);
    lcs.lcsCSType = LCS_CALIBRATED_RGB;
    lcs.lcsEndpoints.ciexyzRed.ciexyzX = 0x28F5C28F;
    lcs.lcsEndpoints.ciexyzRed.ciexyzY = 0x1547AE14;
    lcs.lcsEndpoints.ciexyzRed.ciexyzZ = 0x01EB851F;
    lcs.lcsEndpoints.ciexyzGreen.ciexyzX = 0x13333333;
    lcs.lcsEndpoints.ciexyzGreen.ciexyzY = 0x26666666;
    lcs.lcsEndpoints.ciexyzGreen.ciexyzZ = 0x06666666;
    lcs.lcsEndpoints.ciexyzBlue.ciexyzX = 0x0999999A;
    lcs.lcsEndpoints.ciexyzBlue.ciexyzY = 0x03D70A3D;
    lcs.lcsEndpoints.ciexyzBlue.ciexyzZ = 0x328F5C29;
    lcs.lcsGammaRed = lcs.lcsGammaGreen = lcs.lcsGammaBlue = 0x00023333;

    BYTE *icc = NULL;
    CHECK(fnCreateLcs(&lcs, &icc) && icc != NULL, "CreateProfileFromLogColorSpaceW");
    if (!icc) return;
    DWORD icc_sz = (DWORD)GlobalSize(icc);
    TEST_PROFILE_ pr = { 2 /* PROFILE_MEMBUFFER */, icc, icc_sz };
    HANDLE hp = fnOpen(&pr, 2 /* PROFILE_READWRITE */, 0, 3);
    CHECK(hp != NULL, "OpenColorProfileW");

    /* Functional check */
    BOOL valid = FALSE;
    CHECK(fnIsValid(hp, &valid) && valid == TRUE, "IsColorProfileValid");
    DWORD need = 0;
    CHECK(!fnGetFromH(hp, NULL, &need) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && need == icc_sz,
          "GetColorProfileFromHandle size query need=%lu", (unsigned long)need);
    BYTE *copy = (BYTE *)malloc(need);
    DWORD got = need;
    CHECK(fnGetFromH(hp, copy, &got) && got == need, "GetColorProfileFromHandle read");
    free(copy);

    /* Concurrent VirtualProtect flipper race against mscms + SetUserObjectInformationW + usp10 get_cache *psc write */
    HDESK hdesk = GetThreadDesktop(GetCurrentThreadId());
    CHECK(hdesk != NULL, "GetThreadDesktop");
    void *page = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(page != NULL, "VirtualAlloc flip page");
    if (page && hp) {
        struct flip_ctx fc = { page, 0, CreateEventW(NULL, TRUE, FALSE, NULL), 0 };
        HANDLE th = CreateThread(NULL, 0, page_flipper, &fc, 0, NULL);
        WaitForSingleObject(fc.ready, 3000);

        DWORD sz_ok = 4096;
        for (int i = 0; i < 400; i++) {
            sz_ok = 4096;
            fnGetFromH(hp, (BYTE *)page, &sz_ok);
            fnIsValid(hp, (BOOL *)page);
            fnGetHdr(hp, page);
            fnGetCnt(hp, (DWORD *)page);
            fnTagPres(hp, 0x7258595Au, (BOOL *)page);
            if (hdesk) SetUserObjectInformationW(hdesk, UOI_FLAGS, page, 12);
        }

        InterlockedExchange(&fc.stop, 1);
        WaitForSingleObject(th, 3000);
        CloseHandle(th);
        CloseHandle(fc.ready);

        /* Race usp10 get_cache off-lock *psc write */
        HMODULE u = LoadLibraryW(L"usp10.dll");
        typedef HRESULT (WINAPI *pScriptGetCMap)(HDC, void **, const WCHAR *, int, DWORD, WORD *);
        pScriptGetCMap fnGetCMap = u ? (pScriptGetCMap)GetProcAddress(u, "ScriptGetCMap") : NULL;
        HDC hdc = CreateCompatibleDC(NULL);
        if (fnGetCMap && hdc) {
            *(void **)page = NULL;
            struct flip_ctx ufc = { page, 0, CreateEventW(NULL, TRUE, FALSE, NULL), 1 };
            HANDLE uth = CreateThread(NULL, 0, page_flipper, &ufc, 0, NULL);
            WaitForSingleObject(ufc.ready, 3000);
            WCHAR ch = L'A';
            WORD g = 0;
            for (int i = 0; i < 400; i++)
                fnGetCMap(hdc, (void **)page, &ch, 1, 0, &g);
            InterlockedExchange(&ufc.stop, 1);
            WaitForSingleObject(uth, 3000);
            CloseHandle(uth);
            CloseHandle(ufc.ready);
        }
        if (hdc) DeleteDC(hdc);
        VirtualFree(page, 0, MEM_RELEASE);
    }

    /* SetUserObjectInformationW normal check */
    if (hdesk) {
        USEROBJECTFLAGS uof = { TRUE, FALSE, 0 };
        CHECK(SetUserObjectInformationW(hdesk, UOI_FLAGS, &uof, sizeof(uof)) == TRUE,
              "SetUserObjectInformationW valid");
        uof.fInherit = FALSE;
        CHECK(SetUserObjectInformationW(hdesk, UOI_FLAGS, &uof, sizeof(uof)) == TRUE,
              "SetUserObjectInformationW restore");
    }

    if (hp) fnClose(hp);
    GlobalFree(icc);
}

/* ================================================================== H12T-21: EnumProps* AppCall + UnwindUndo */

static int g_prop_count = 0;
static BOOL CALLBACK prop_enum_w(HWND h, LPCWSTR s, HANDLE data)
{
    (void)h; (void)s; (void)data;
    g_prop_count++;
    return TRUE;
}
static BOOL CALLBACK prop_enum_a(HWND h, LPCSTR s, HANDLE data)
{
    (void)h; (void)s; (void)data;
    g_prop_count++;
    return TRUE;
}
static BOOL CALLBACK prop_enum_ex_w(HWND h, LPWSTR s, HANDLE data, ULONG_PTR lp)
{
    (void)h; (void)s; (void)data;
    if (lp == 0x55AA) g_prop_count++;
    return TRUE;
}
static BOOL CALLBACK prop_enum_ex_a(HWND h, LPSTR s, HANDLE data, ULONG_PTR lp)
{
    (void)h; (void)s; (void)data;
    if (lp == 0x55AA) g_prop_count++;
    return TRUE;
}
static BOOL CALLBACK prop_raise_w(HWND h, LPCWSTR s, HANDLE data)
{
    (void)h; (void)s; (void)data;
    RaiseException(0xE0002101u, 0, 0, NULL);
    return TRUE;
}
static BOOL CALLBACK prop_raise_a(HWND h, LPCSTR s, HANDLE data)
{
    (void)h; (void)s; (void)data;
    RaiseException(0xE0002102u, 0, 0, NULL);
    return TRUE;
}
static BOOL CALLBACK prop_raise_ex_w(HWND h, LPWSTR s, HANDLE data, ULONG_PTR lp)
{
    (void)h; (void)s; (void)data; (void)lp;
    RaiseException(0xE0002103u, 0, 0, NULL);
    return TRUE;
}
static BOOL CALLBACK prop_raise_ex_a(HWND h, LPSTR s, HANDLE data, ULONG_PTR lp)
{
    (void)h; (void)s; (void)data; (void)lp;
    RaiseException(0xE0002104u, 0, 0, NULL);
    return TRUE;
}

static void call_epw(void *arg) { EnumPropsW((HWND)arg, prop_raise_w); }
static void call_epa(void *arg) { EnumPropsA((HWND)arg, prop_raise_a); }
static void call_epexw(void *arg) { EnumPropsExW((HWND)arg, prop_raise_ex_w, 0x55AA); }
static void call_epexa(void *arg) { EnumPropsExA((HWND)arg, prop_raise_ex_a, 0x55AA); }

static void test_h12t21_enumprops(void)
{
    HWND w = CreateWindowExW(0, L"STATIC", L"", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, NULL, NULL);
    CHECK(w != NULL, "CreateWindow for EnumProps");
    if (!w) return;

    WCHAR name[32];
    for (int i = 0; i < 8; i++) {
        swprintf(name, 32, L"TitaniaProp_%d", i);
        CHECK(SetPropW(w, name, (HANDLE)(uintptr_t)(i + 1)), "SetPropW %d", i);
    }

    g_prop_count = 0;
    CHECK(EnumPropsW(w, prop_enum_w) == TRUE && g_prop_count == 8, "EnumPropsW count=%d", g_prop_count);
    g_prop_count = 0;
    CHECK(EnumPropsA(w, prop_enum_a) == TRUE && g_prop_count == 8, "EnumPropsA count=%d", g_prop_count);
    g_prop_count = 0;
    CHECK(EnumPropsExW(w, prop_enum_ex_w, 0x55AA) == TRUE && g_prop_count == 8, "EnumPropsExW count=%d", g_prop_count);
    g_prop_count = 0;
    CHECK(EnumPropsExA(w, prop_enum_ex_a, 0x55AA) == TRUE && g_prop_count == 8, "EnumPropsExA count=%d", g_prop_count);

    for (int iter = 0; iter < 16; iter++) {
        struct seh_ctx ctx = { 0 };
        CHECK(seh_call(call_epw, w, &ctx) == 1 && ctx.code == 0xE0002101u, "EnumPropsW SEH");
        ctx.code = 0;
        CHECK(seh_call(call_epa, w, &ctx) == 1 && ctx.code == 0xE0002102u, "EnumPropsA SEH");
        ctx.code = 0;
        CHECK(seh_call(call_epexw, w, &ctx) == 1 && ctx.code == 0xE0002103u, "EnumPropsExW SEH");
        ctx.code = 0;
        CHECK(seh_call(call_epexa, w, &ctx) == 1 && ctx.code == 0xE0002104u, "EnumPropsExA SEH");
    }

    /* H12T-21 unwind leak check: 128 long prop names (200 chars each, <=255 atom limit) * 500 unwinds = ~25 MiB leaked without UnwindUndo */
    WCHAR long_name[256];
    for (int i = 0; i < 128; i++) {
        int n = swprintf(long_name, 32, L"LongProp_%03d_", i);
        for (int k = n; k < 200; k++) long_name[k] = L'A' + (k % 26);
        long_name[200] = 0;
        CHECK(SetPropW(w, long_name, (HANDLE)(uintptr_t)(100 + i)), "SetPropW long %d", i);
    }
    /* Warm up allocator */
    for (int i = 0; i < 8; i++) {
        struct seh_ctx ctx = { 0 };
        seh_call(call_epexa, w, &ctx);
    }
    PROCESS_MEMORY_COUNTERS pmc0 = { sizeof(pmc0) }, pmc1 = { sizeof(pmc1) };
    GetProcessMemoryInfo(GetCurrentProcess(), &pmc0, sizeof(pmc0));
    for (int iter = 0; iter < 500; iter++) {
        struct seh_ctx ctx = { 0 };
        seh_call(call_epexa, w, &ctx);
    }
    GetProcessMemoryInfo(GetCurrentProcess(), &pmc1, sizeof(pmc1));
    SIZE_T rss_growth = pmc1.WorkingSetSize > pmc0.WorkingSetSize ? (pmc1.WorkingSetSize - pmc0.WorkingSetSize) : 0;
    CHECK(rss_growth < 8u * 1024u * 1024u, "EnumPropsExA SEH unwind leaked %lu bytes RSS", (unsigned long)rss_growth);

    g_prop_count = 0;
    CHECK(EnumPropsW(w, prop_enum_w) == TRUE && g_prop_count == 136, "EnumPropsW post-SEH count=%d", g_prop_count);
    DestroyWindow(w);
}

int main(int argc, char **argv)
{
    const char *only = argc > 1 ? argv[1] : NULL;
    if (!only || !strcmp(only, "usp10"))    test_h12t11_usp10();
    if (!only || !strcmp(only, "mlang"))    test_h12t11_mlang();
    if (!only || !strcmp(only, "dpa"))      test_h12t12_dpa();
    if (!only || !strcmp(only, "progress")) test_h12t14_progress();
    if (!only || !strcmp(only, "offlock"))  test_h12t17_offlock();
    if (!only || !strcmp(only, "enumprops")) test_h12t21_enumprops();

    if (g_fails) {
        printf("TEST_H12_W5C_USP_DPA_1440 FAIL (%ld failures)\n", (long)g_fails);
        return 1;
    }
    printf("TEST_H12_W5C_USP_DPA_1440 OK\n");
    return 0;
}
