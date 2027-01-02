/*
 * Bug Hunt 90 P1 COM Fault-Safety & Rollback Batch 3 regression test:
 *   - H90-AV-04 (src/p4_com_classes.cpp): SpTokensEnumVariantObj::Next & sibling
 *     SpObjectTokenEnumObj::Next — com_poke_u32_ms for *pceltFetched=0, *pceltFetched
 *     poked before rgelt, multi-page 3-arg tt_poke_zero(..., &wiped) rollback wipe
 *     before releasing staged variants/tokens, and pos_ rollback on poke fault.
 *   - H90-AV-07 (src/p4_com_classes.cpp): EnumUserIdentityObj::Next & GetCount —
 *     fault-safe staging, *pceltFetched poked before rgelt, Release() + cursor restore.
 *   - H90-AV-07 (src/oleaut32_typelib.cpp): All 11 TypeInfoImpl methods (+ ref_info,
 *     GetDocumentation2, GetDllEntry) — RO/NOACCESS out-params, multi-out non-clobber
 *     on GetContainingTypeLib, zero refcount leaks, and x64 XMM6-15 preservation.
 */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0, g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

#ifdef __x86_64__
typedef struct { uint64_t lo, hi; } xmm128_t;
static const xmm128_t k_xmm_canary[10] = {
    { 0x1111111111111106ULL, 0xaaaaaaa000000006ULL },
    { 0x2222222222222207ULL, 0xbbbbbbb000000007ULL },
    { 0x3333333333333308ULL, 0xccccccc000000008ULL },
    { 0x4444444444444409ULL, 0xddddddd000000009ULL },
    { 0x555555555555550aULL, 0xeeeeeee00000000aULL },
    { 0x666666666666660bULL, 0xfffffff00000000bULL },
    { 0x777777777777770cULL, 0x123456700000000cULL },
    { 0x888888888888880dULL, 0x234567800000000dULL },
    { 0x999999999999990eULL, 0x345678900000000eULL },
    { 0x0a0a0a0a0a0a0a0fULL, 0x456789a00000000fULL },
};
static __attribute__((noinline)) void load_xmm_canary(xmm128_t *saved)
{
    __asm__ __volatile__(
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(saved), "r"(k_xmm_canary) : "memory");
}
static __attribute__((noinline)) int check_and_restore_xmm(const xmm128_t *saved)
{
    xmm128_t cur[10];
    __asm__ __volatile__(
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(cur), "r"(saved) : "memory");
    return memcmp(cur, k_xmm_canary, sizeof(cur)) == 0;
}
#define XMM_GUARD_BEGIN() do { xmm128_t _xmm_s[10]; load_xmm_canary(_xmm_s)
#define XMM_GUARD_END(tag) CHECK(check_and_restore_xmm(_xmm_s), "XMM6-15 clobbered in %s", tag); } while (0)
#else
#define XMM_GUARD_BEGIN() do {
#define XMM_GUARD_END(tag) } while (0)
#endif

static void *vslot(void *obj, int idx) { return (*(void ***)obj)[idx]; }

static ULONG com_peek_refcount(IUnknown *u)
{
    ULONG r = IUnknown_AddRef(u);
    IUnknown_Release(u);
    return r - 1;
}

static int all_bytes_eq(const void *p, size_t n, unsigned char v)
{
    const unsigned char *b = (const unsigned char *)p;
    for (size_t i = 0; i < n; i++) if (b[i] != v) return 0;
    return 1;
}

/* ============================================================================
 * 1. H90-AV-04: SpTokensEnumVariantObj::Next & SpObjectTokenEnumObj::Next
 * ============================================================================ */
static const GUID kCLSID_SpObjectTokenEnum       = { 0x3918D75F, 0x0ACB, 0x41F2, { 0xB7, 0x33, 0x92, 0xAA, 0x15, 0xBC, 0xEC, 0xF6 } };
static const GUID kIID_ISpObjectTokenEnumBuilder = { 0x06B64F9F, 0x7FDA, 0x11D2, { 0xB4, 0xF2, 0x00, 0xC0, 0x4F, 0x79, 0x73, 0x96 } };
static const GUID kIID_ISpeechObjectTokens       = { 0x9285B776, 0x2E7B, 0x4BC0, { 0xB5, 0x3E, 0x58, 0x0E, 0xB6, 0xFA, 0x96, 0x7F } };

typedef struct FakeToken FakeToken;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(FakeToken *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(FakeToken *);
    ULONG   (WINAPI *Release)(FakeToken *);
    /* IDispatch slots (3..6) */
    HRESULT (WINAPI *GetTypeInfoCount)(FakeToken *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(FakeToken *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(FakeToken *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(FakeToken *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
} FakeTokenVtbl;

struct FakeToken {
    const FakeTokenVtbl *lpVtbl;
    LONG refs;
    void *protect_page;
    DWORD protect_prot;
    int arm_on_qi;
    int arm_on_addref;
    int release_saw_wiped;
    const void *watch_wipe_addr;
    size_t watch_wipe_len;
};

static HRESULT WINAPI fake_tok_qi(FakeToken *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (self->arm_on_qi && self->protect_page) {
        DWORD old = 0;
        self->arm_on_qi = 0;
        VirtualProtect(self->protect_page, 4096, self->protect_prot, &old);
    }
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IDispatch)) {
        InterlockedIncrement(&self->refs);
        *out = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI fake_tok_addref(FakeToken *self)
{
    if (self->arm_on_addref && self->protect_page) {
        DWORD old = 0;
        self->arm_on_addref = 0;
        VirtualProtect(self->protect_page, 4096, self->protect_prot, &old);
    }
    return (ULONG)InterlockedIncrement(&self->refs);
}
static ULONG WINAPI fake_tok_release(FakeToken *self)
{
    if (self->watch_wipe_addr && self->watch_wipe_len) {
        if (all_bytes_eq(self->watch_wipe_addr, self->watch_wipe_len, 0))
            self->release_saw_wiped = 1;
    }
    return (ULONG)InterlockedDecrement(&self->refs);
}
static HRESULT WINAPI fake_tok_gtic(FakeToken *s, UINT *n) { (void)s; if (n) *n = 0; return S_OK; }
static HRESULT WINAPI fake_tok_gti(FakeToken *s, UINT i, LCID l, ITypeInfo **t) { (void)s; (void)i; (void)l; if (t) *t = NULL; return E_NOTIMPL; }
static HRESULT WINAPI fake_tok_gidon(FakeToken *s, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *d) { (void)s; (void)r; (void)n; (void)c; (void)l; (void)d; return E_NOTIMPL; }
static HRESULT WINAPI fake_tok_invoke(FakeToken *s, DISPID d, REFIID r, LCID l, WORD f, DISPPARAMS *p, VARIANT *v, EXCEPINFO *e, UINT *a)
{ (void)s; (void)d; (void)r; (void)l; (void)f; (void)p; (void)v; (void)e; (void)a; return E_NOTIMPL; }

static const FakeTokenVtbl kFakeTokenVtbl = {
    fake_tok_qi, fake_tok_addref, fake_tok_release,
    fake_tok_gtic, fake_tok_gti, fake_tok_gidon, fake_tok_invoke
};

static void test_sapi_token_enums(void *ro_page, void *na_page)
{
    void *eb = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_SpObjectTokenEnum, NULL, CLSCTX_INPROC_SERVER,
                                  &kIID_ISpObjectTokenEnumBuilder, &eb);
    CHECK(hr == S_OK && eb != NULL, "CoCreateInstance(SpObjectTokenEnum) hr=0x%08lx", (unsigned long)hr);
    if (!eb) return;

    typedef HRESULT (WINAPI *SetAttribs_t)(void *, LPCWSTR, LPCWSTR);
    typedef HRESULT (WINAPI *AddTokens_t)(void *, ULONG, void **);
    typedef HRESULT (WINAPI *EnumTokNext_t)(void *, ULONG, void **, ULONG *);
    typedef HRESULT (WINAPI *EnumReset_t)(void *);
    typedef HRESULT (WINAPI *GetNewEnum_t)(void *, IUnknown **);

    CHECK(((SetAttribs_t)vslot(eb, 9))(eb, NULL, NULL) == S_OK, "SpObjectTokenEnum::SetAttribs");

    FakeToken t0 = { &kFakeTokenVtbl, 1, NULL, 0, 0, 0, 0, NULL, 0 };
    FakeToken t1 = { &kFakeTokenVtbl, 1, NULL, 0, 0, 0, 0, NULL, 0 };
    void *toks[2] = { &t0, &t1 };
    CHECK(((AddTokens_t)vslot(eb, 10))(eb, 2, toks) == S_OK, "SpObjectTokenEnum::AddTokens(2)");
    LONG base_r0 = t0.refs, base_r1 = t1.refs;

    /* Obtain SpTokensEnumVariantObj via ISpeechObjectTokens::get__NewEnum */
    void *sp_toks = NULL;
    hr = ((HRESULT (WINAPI *)(void *, REFIID, void **))vslot(eb, 0))(eb, &kIID_ISpeechObjectTokens, &sp_toks);
    CHECK(hr == S_OK && sp_toks != NULL, "QI(ISpeechObjectTokens) hr=0x%08lx", (unsigned long)hr);

    IUnknown *new_enum_unk = NULL;
    IEnumVARIANT *ev = NULL;
    if (sp_toks) {
        hr = ((GetNewEnum_t)vslot(sp_toks, 9))(sp_toks, &new_enum_unk);
        CHECK(hr == S_OK && new_enum_unk != NULL, "ISpeechObjectTokens::get__NewEnum hr=0x%08lx", (unsigned long)hr);
        if (new_enum_unk) {
            hr = IUnknown_QueryInterface(new_enum_unk, &IID_IEnumVARIANT, (void **)&ev);
            CHECK(hr == S_OK && ev != NULL, "QI(IEnumVARIANT) hr=0x%08lx", (unsigned long)hr);
            IUnknown_Release(new_enum_unk);
        }
        IUnknown_Release((IUnknown *)sp_toks);
    }

    /* Update baseline refs after SpTokensEnumVariantObj copied ComBox refs */
    base_r0 = t0.refs;
    base_r1 = t1.refs;

    BYTE *two_pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    BYTE *fetched_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(two_pages && fetched_page, "VirtualAlloc pages for enum tests");

    if (ev && two_pages && fetched_page) {
        ULONG fetched = 0xdeadbeefu;

        /* 1a. celt == 0 with RO / NOACCESS / writable pceltFetched */
        XMM_GUARD_BEGIN();
        CHECK(IEnumVARIANT_Next(ev, 0, NULL, (ULONG *)ro_page) == E_POINTER, "SpEnumVar Next(0, RO fetched)");
        CHECK(IEnumVARIANT_Next(ev, 0, NULL, (ULONG *)na_page) == E_POINTER, "SpEnumVar Next(0, NA fetched)");
        CHECK(IEnumVARIANT_Next(ev, 0, NULL, &fetched) == S_OK && fetched == 0, "SpEnumVar Next(0, ok)");
        CHECK(IEnumVARIANT_Next(ev, 2, (VARIANT *)two_pages, NULL) == E_INVALIDARG, "SpEnumVar Next(2, NULL fetched)");
        CHECK(IEnumVARIANT_Next(ev, 1, (VARIANT *)ro_page, &fetched) == E_POINTER, "SpEnumVar Next(1, RO rgVar)");
        CHECK(IEnumVARIANT_Next(ev, 1, (VARIANT *)na_page, &fetched) == E_POINTER, "SpEnumVar Next(1, NA rgVar)");
        XMM_GUARD_END("SpTokensEnumVariantObj::Next basic probes");

        /* 1b. Split-page rollback: rgVar[0] on RW page 0, rgVar[1] on page 1 flipped to RO inside token 0 QI! */
        VARIANT *split_var = (VARIANT *)(two_pages + 4096 - sizeof(VARIANT));
        memset(split_var, 0xAA, sizeof(VARIANT));
        t0.protect_page = two_pages + 4096;
        t0.protect_prot = PAGE_READONLY;
        t0.arm_on_qi = 1;
        t0.release_saw_wiped = 0;
        t0.watch_wipe_addr = split_var;
        t0.watch_wipe_len = sizeof(VARIANT);
        fetched = 0x12345678u;

        XMM_GUARD_BEGIN();
        hr = IEnumVARIANT_Next(ev, 2, split_var, &fetched);
        XMM_GUARD_END("SpTokensEnumVariantObj::Next split-page fault");

        CHECK(hr == E_POINTER, "SpEnumVar split-page fault hr=0x%08lx", (unsigned long)hr);
        CHECK(fetched == 0, "SpEnumVar split-page fault reset fetched=%lu", (unsigned long)fetched);
        CHECK(all_bytes_eq(split_var, sizeof(VARIANT), 0), "SpEnumVar page 0 wiped across faulting page 1");
        CHECK(t0.release_saw_wiped == 1, "SpEnumVar wiped page 0 BEFORE releasing staged variant");
        CHECK(t0.refs == base_r0 && t1.refs == base_r1, "SpEnumVar split-page refs t0=%ld/%ld t1=%ld/%ld",
              (long)t0.refs, (long)base_r0, (long)t1.refs, (long)base_r1);

        /* Restore page 1 RW and verify pos_ was rolled back (all 2 items still fetched!) */
        DWORD oldp = 0;
        VirtualProtect(two_pages + 4096, 4096, PAGE_READWRITE, &oldp);
        t0.watch_wipe_addr = NULL;
        t0.watch_wipe_len = 0;
        VARIANT out_v[2];
        VariantInit(&out_v[0]);
        VariantInit(&out_v[1]);
        fetched = 0;
        hr = IEnumVARIANT_Next(ev, 2, out_v, &fetched);
        CHECK(hr == S_OK && fetched == 2 && out_v[0].vt == VT_DISPATCH && out_v[1].vt == VT_DISPATCH,
              "SpEnumVar pos_ rollback preserved all 2 items (hr=0x%08lx fetched=%lu)", (unsigned long)hr, (unsigned long)fetched);
        VariantClear(&out_v[0]);
        VariantClear(&out_v[1]);
        CHECK(t0.refs == base_r0 && t1.refs == base_r1, "SpEnumVar post-clear refs");

        /* 1c. *pceltFetched flipped to RO inside QI: *pceltFetched poked BEFORE rgVar -> rgVar NOT clobbered! */
        CHECK(IEnumVARIANT_Reset(ev) == S_OK, "SpEnumVar Reset");
        VARIANT sentinel_v[2];
        memset(sentinel_v, 0x55, sizeof(sentinel_v));
        t0.protect_page = fetched_page;
        t0.protect_prot = PAGE_READONLY;
        t0.arm_on_qi = 1;
        hr = IEnumVARIANT_Next(ev, 2, sentinel_v, (ULONG *)fetched_page);
        CHECK(hr == E_POINTER, "SpEnumVar dynamic RO fetched hr=0x%08lx", (unsigned long)hr);
        CHECK(all_bytes_eq(sentinel_v, sizeof(sentinel_v), 0x55),
              "SpEnumVar poked *pceltFetched before rgVar (rgVar un-clobbered)");
        CHECK(t0.refs == base_r0 && t1.refs == base_r1, "SpEnumVar dynamic RO fetched zero ref leak");
        VirtualProtect(fetched_page, 4096, PAGE_READWRITE, &oldp);
        /* Verify pos_ rolled back again */
        VariantInit(&out_v[0]);
        VariantInit(&out_v[1]);
        fetched = 0;
        hr = IEnumVARIANT_Next(ev, 2, out_v, &fetched);
        CHECK(hr == S_OK && fetched == 2, "SpEnumVar dynamic RO fetched pos_ rollback");
        VariantClear(&out_v[0]);
        VariantClear(&out_v[1]);
        IEnumVARIANT_Release(ev);
    }

    /* 1d. Sibling SpObjectTokenEnumObj::Next split-page rollback + pos_ restore */
    base_r0 = t0.refs;
    base_r1 = t1.refs;
    if (two_pages && fetched_page) {
        EnumTokNext_t tok_next = (EnumTokNext_t)vslot(eb, 3);
        void **split_toks = (void **)(two_pages + 4096 - sizeof(void *));
        memset(split_toks, 0xBB, sizeof(void *));
        t0.protect_page = two_pages + 4096;
        t0.protect_prot = PAGE_READONLY;
        t0.arm_on_addref = 1;
        t0.release_saw_wiped = 0;
        t0.watch_wipe_addr = split_toks;
        t0.watch_wipe_len = sizeof(void *);
        ULONG fetched = 0x9999u;

        XMM_GUARD_BEGIN();
        hr = tok_next(eb, 2, split_toks, &fetched);
        XMM_GUARD_END("SpObjectTokenEnumObj::Next split-page fault");

        CHECK(hr == E_POINTER && fetched == 0, "SpTokenEnum split-page fault hr=0x%08lx fetched=%lu",
              (unsigned long)hr, (unsigned long)fetched);
        CHECK(all_bytes_eq(split_toks, sizeof(void *), 0), "SpTokenEnum page 0 wiped across faulting page 1");
        CHECK(t0.release_saw_wiped == 1, "SpTokenEnum wiped page 0 BEFORE Release");
        CHECK(t0.refs == base_r0 && t1.refs == base_r1, "SpTokenEnum split-page zero ref leak");

        DWORD oldp = 0;
        VirtualProtect(two_pages + 4096, 4096, PAGE_READWRITE, &oldp);
        t0.watch_wipe_addr = NULL;
        t0.watch_wipe_len = 0;
        void *got_toks[2] = { NULL, NULL };
        fetched = 0;
        hr = tok_next(eb, 2, got_toks, &fetched);
        CHECK(hr == S_OK && fetched == 2 && got_toks[0] == &t0 && got_toks[1] == &t1,
              "SpTokenEnum pos_ rollback preserved all 2 items");
        if (got_toks[0]) IUnknown_Release((IUnknown *)got_toks[0]);
        if (got_toks[1]) IUnknown_Release((IUnknown *)got_toks[1]);
        CHECK(t0.refs == base_r0 && t1.refs == base_r1, "SpTokenEnum post-release refs");
        CHECK(((EnumReset_t)vslot(eb, 5))(eb) == S_OK, "SpTokenEnum Reset");
    }

    if (two_pages) VirtualFree(two_pages, 0, MEM_RELEASE);
    if (fetched_page) VirtualFree(fetched_page, 0, MEM_RELEASE);
    IUnknown_Release((IUnknown *)eb);
    CHECK(t0.refs == 1 && t1.refs == 1, "SpObjectTokenEnum final refs t0=%ld t1=%ld", (long)t0.refs, (long)t1.refs);
}

/* ============================================================================
 * 2. H90-AV-07: EnumUserIdentityObj::Next & GetCount (src/p4_com_classes.cpp)
 * ============================================================================ */
static const GUID kCLSID_UserIdentityManager = { 0xA9AE6C91, 0x1D1B, 0x11D2, { 0xB2, 0x1A, 0x00, 0xC0, 0x4F, 0xA3, 0x57, 0xFA } };
static const GUID kIID_IUserIdentityManager  = { 0xA9AE6C90, 0x1D1B, 0x11D2, { 0xB2, 0x1A, 0x00, 0xC0, 0x4F, 0xA3, 0x57, 0xFA } };

static void test_enum_user_identity(void *ro_page, void *na_page)
{
    void *mgr = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_UserIdentityManager, NULL, CLSCTX_INPROC_SERVER,
                                  &kIID_IUserIdentityManager, &mgr);
    CHECK(hr == S_OK && mgr != NULL, "CoCreateInstance(UserIdentityManager) hr=0x%08lx", (unsigned long)hr);
    if (!mgr) return;

    typedef HRESULT (WINAPI *EnumId_t)(void *, void **);
    typedef HRESULT (WINAPI *Next_t)(void *, ULONG, IUnknown **, ULONG *);
    typedef HRESULT (WINAPI *Reset_t)(void *);
    typedef HRESULT (WINAPI *GetCount_t)(void *, ULONG *);

    void *en = NULL;
    hr = ((EnumId_t)vslot(mgr, 3))(mgr, &en);
    CHECK(hr == S_OK && en != NULL, "UserIdentityManager::EnumIdentities hr=0x%08lx", (unsigned long)hr);
    if (en) {
        Next_t next = (Next_t)vslot(en, 3);
        Reset_t reset = (Reset_t)vslot(en, 5);
        GetCount_t get_count = (GetCount_t)vslot(en, 7);

        ULONG cnt = 0;
        XMM_GUARD_BEGIN();
        CHECK(get_count(en, NULL) == E_POINTER, "EnumUserIdentity GetCount(NULL)");
        CHECK(get_count(en, (ULONG *)ro_page) == E_POINTER, "EnumUserIdentity GetCount(RO)");
        CHECK(get_count(en, (ULONG *)na_page) == E_POINTER, "EnumUserIdentity GetCount(NA)");
        CHECK(get_count(en, &cnt) == S_OK && cnt == 1, "EnumUserIdentity GetCount(ok) cnt=%lu", (unsigned long)cnt);
        XMM_GUARD_END("EnumUserIdentityObj::GetCount");

        IUnknown *rg[2] = { (IUnknown *)(uintptr_t)0xCAFEBABEu, (IUnknown *)(uintptr_t)0xDEADBEEFu };
        ULONG fetched = 0x77777777u;

        XMM_GUARD_BEGIN();
        CHECK(next(en, 0, NULL, (ULONG *)ro_page) == E_POINTER, "EnumUserIdentity Next(0, RO fetched)");
        CHECK(next(en, 0, NULL, (ULONG *)na_page) == E_POINTER, "EnumUserIdentity Next(0, NA fetched)");
        CHECK(next(en, 0, NULL, &fetched) == S_OK && fetched == 0, "EnumUserIdentity Next(0, ok)");
        CHECK(next(en, 2, rg, NULL) == E_INVALIDARG, "EnumUserIdentity Next(2, NULL fetched)");

        fetched = 0x55555555u;
        CHECK(next(en, 1, (IUnknown **)ro_page, &fetched) == E_POINTER && fetched == 0x55555555u,
              "EnumUserIdentity Next(1, RO rgelt) non-clobber fetched=0x%lx", (unsigned long)fetched);
        CHECK(next(en, 1, (IUnknown **)na_page, &fetched) == E_POINTER && fetched == 0x55555555u,
              "EnumUserIdentity Next(1, NA rgelt) non-clobber");
        CHECK(next(en, 1, rg, (ULONG *)ro_page) == E_POINTER && rg[0] == (IUnknown *)(uintptr_t)0xCAFEBABEu,
              "EnumUserIdentity Next(1, RO fetched) non-clobber rg[0]");
        CHECK(next(en, 1, rg, (ULONG *)na_page) == E_POINTER && rg[0] == (IUnknown *)(uintptr_t)0xCAFEBABEu,
              "EnumUserIdentity Next(1, NA fetched) non-clobber rg[0]");

        /* Cursor must still be at 0 after all failed calls! */
        rg[0] = NULL;
        fetched = 0;
        hr = next(en, 1, rg, &fetched);
        CHECK(hr == S_OK && fetched == 1 && rg[0] != NULL,
              "EnumUserIdentity cursor preserved after faults (hr=0x%08lx fetched=%lu)", (unsigned long)hr, (unsigned long)fetched);
        if (rg[0]) IUnknown_Release(rg[0]);

        /* At EOF: RO/NA fetched must return E_POINTER; valid returns S_FALSE + fetched=0 */
        CHECK(next(en, 1, rg, (ULONG *)ro_page) == E_POINTER, "EnumUserIdentity EOF Next(RO fetched)");
        CHECK(next(en, 1, rg, (ULONG *)na_page) == E_POINTER, "EnumUserIdentity EOF Next(NA fetched)");
        fetched = 99;
        CHECK(next(en, 1, rg, &fetched) == S_FALSE && fetched == 0, "EnumUserIdentity EOF Next(ok)");

        /* Reset + celt=2 returns S_FALSE, fetched=1 */
        CHECK(reset(en) == S_OK, "EnumUserIdentity Reset");
        rg[0] = rg[1] = NULL;
        fetched = 0;
        hr = next(en, 2, rg, &fetched);
        CHECK(hr == S_FALSE && fetched == 1 && rg[0] != NULL, "EnumUserIdentity Next(2) S_FALSE fetched=1");
        if (rg[0]) IUnknown_Release(rg[0]);
        XMM_GUARD_END("EnumUserIdentityObj::Next");

        IUnknown_Release((IUnknown *)en);
    }
    IUnknown_Release((IUnknown *)mgr);
}

/* ============================================================================
 * 3. H90-AV-07: All 11 TypeInfoImpl methods (+ ref_info, GetDocumentation2, GetDllEntry)
 * ============================================================================ */
static void test_typelib_typeinfo_fault_safety(void *ro_page, void *na_page)
{
    WCHAR tmpdir[MAX_PATH], tlbpath[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    wsprintfW(tlbpath, L"%sh90_p1_av3_%lu.tlb", tmpdir, (unsigned long)GetCurrentProcessId());

    ICreateTypeLib2 *ctl = NULL;
    HRESULT hr = CreateTypeLib2(sizeof(void *) == 8 ? SYS_WIN64 : SYS_WIN32, tlbpath, &ctl);
    CHECK(hr == S_OK && ctl != NULL, "CreateTypeLib2 hr=0x%08lx", (unsigned long)hr);
    if (!ctl) return;

    static const GUID kLibGuid   = { 0x90A30001, 0x1440, 0x4000, { 0x90, 0x01, 0x11, 0x22, 0x33, 0x44, 0x55, 0x01 } };
    static const GUID kDualGuid  = { 0x90A30002, 0x1440, 0x4000, { 0x90, 0x01, 0x11, 0x22, 0x33, 0x44, 0x55, 0x02 } };
    static const GUID kCoGuid    = { 0x90A30003, 0x1440, 0x4000, { 0x90, 0x01, 0x11, 0x22, 0x33, 0x44, 0x55, 0x03 } };
    static const GUID kModGuid   = { 0x90A30004, 0x1440, 0x4000, { 0x90, 0x01, 0x11, 0x22, 0x33, 0x44, 0x55, 0x04 } };

    CHECK(ICreateTypeLib2_SetName(ctl, L"H90Av3Lib") == S_OK, "CTL SetName");
    CHECK(ICreateTypeLib2_SetGuid(ctl, &kLibGuid) == S_OK, "CTL SetGuid");
    CHECK(ICreateTypeLib2_SetVersion(ctl, 1, 0) == S_OK, "CTL SetVersion");
    ICreateTypeLib2_SetDocString(ctl, L"H90Av3LibDoc");

    /* Load stdole2.tlb to reference IDispatch for our dual interface */
    ITypeLib *stdole = NULL;
    ITypeInfo *ti_idisp = NULL;
    if (LoadTypeLib(L"stdole2.tlb", &stdole) == S_OK && stdole) {
        ITypeLib_GetTypeInfoOfGuid(stdole, &IID_IDispatch, &ti_idisp);
    }

    /* Type 0: ITestDual (TKIND_INTERFACE + TYPEFLAG_FDUAL -> dual TKIND_DISPATCH on LoadTypeLib) */
    ICreateTypeInfo *cti_dual = NULL;
    ITypeInfo *dual_as_ti = NULL;
    CHECK(ICreateTypeLib2_CreateTypeInfo(ctl, L"ITestDual90", TKIND_INTERFACE, &cti_dual) == S_OK && cti_dual,
          "CTL CreateTypeInfo(ITestDual90)");
    if (cti_dual) {
        ICreateTypeInfo_SetGuid(cti_dual, &kDualGuid);
        ICreateTypeInfo_SetDocString(cti_dual, L"DualDoc");
        ICreateTypeInfo_SetTypeFlags(cti_dual, TYPEFLAG_FDUAL | TYPEFLAG_FOLEAUTOMATION);
        if (ti_idisp) {
            HREFTYPE href_disp = 0;
            if (ICreateTypeInfo_AddRefTypeInfo(cti_dual, ti_idisp, &href_disp) == S_OK)
                ICreateTypeInfo_AddImplType(cti_dual, 0, href_disp);
        }
        FUNCDESC fd;
        memset(&fd, 0, sizeof(fd));
        fd.memid = 100;
        fd.funckind = FUNC_PUREVIRTUAL;
        fd.invkind = INVOKE_FUNC;
        fd.callconv = CC_STDCALL;
        fd.elemdescFunc.tdesc.vt = VT_HRESULT;
        CHECK(ICreateTypeInfo_AddFuncDesc(cti_dual, 0, &fd) == S_OK, "Dual AddFuncDesc");
        LPOLESTR fn[1] = { L"Ping" };
        ICreateTypeInfo_SetFuncAndParamNames(cti_dual, 0, fn, 1);
        ICreateTypeInfo_LayOut(cti_dual);
        ICreateTypeInfo_QueryInterface(cti_dual, &IID_ITypeInfo, (void **)&dual_as_ti);
        ICreateTypeInfo_Release(cti_dual);
    }

    /* Type 1: TestCoClass90 (TKIND_COCLASS implementing ITestDual90) */
    ICreateTypeInfo *cti_co = NULL;
    CHECK(ICreateTypeLib2_CreateTypeInfo(ctl, L"TestCoClass90", TKIND_COCLASS, &cti_co) == S_OK && cti_co,
          "CTL CreateTypeInfo(TestCoClass90)");
    if (cti_co) {
        ICreateTypeInfo_SetGuid(cti_co, &kCoGuid);
        if (dual_as_ti) {
            HREFTYPE href_d = 0;
            CHECK(ICreateTypeInfo_AddRefTypeInfo(cti_co, dual_as_ti, &href_d) == S_OK, "CoClass AddRefTypeInfo");
            CHECK(ICreateTypeInfo_AddImplType(cti_co, 0, href_d) == S_OK, "CoClass AddImplType");
            CHECK(ICreateTypeInfo_SetImplTypeFlags(cti_co, 0, IMPLTYPEFLAG_FDEFAULT) == S_OK, "CoClass SetImplTypeFlags");
        }
        ICreateTypeInfo_LayOut(cti_co);
        ICreateTypeInfo_Release(cti_co);
    }
    if (dual_as_ti) ITypeInfo_Release(dual_as_ti);

    /* Type 2: TestMod90 (TKIND_MODULE with 1 dll func + 1 const var) */
    ICreateTypeInfo *cti_mod = NULL;
    CHECK(ICreateTypeLib2_CreateTypeInfo(ctl, L"TestMod90", TKIND_MODULE, &cti_mod) == S_OK && cti_mod,
          "CTL CreateTypeInfo(TestMod90)");
    if (cti_mod) {
        ICreateTypeInfo_SetGuid(cti_mod, &kModGuid);
        ICreateTypeInfo_SetDocString(cti_mod, L"ModDoc");
        FUNCDESC fd;
        memset(&fd, 0, sizeof(fd));
        fd.memid = 200;
        fd.funckind = FUNC_STATIC;
        fd.invkind = INVOKE_FUNC;
        fd.callconv = CC_STDCALL;
        fd.elemdescFunc.tdesc.vt = VT_I4;
        CHECK(ICreateTypeInfo_AddFuncDesc(cti_mod, 0, &fd) == S_OK, "Mod AddFuncDesc");
        LPOLESTR fn[1] = { L"ModFn" };
        ICreateTypeInfo_SetFuncAndParamNames(cti_mod, 0, fn, 1);
        ICreateTypeInfo_DefineFuncAsDllEntry(cti_mod, 0, L"kernel32.dll", L"GetTickCount");

        VARIANT cv;
        VariantInit(&cv);
        cv.vt = VT_I4;
        cv.lVal = 42;
        VARDESC vd;
        memset(&vd, 0, sizeof(vd));
        vd.memid = 201;
        vd.varkind = VAR_CONST;
        vd.lpvarValue = &cv;
        vd.elemdescVar.tdesc.vt = VT_I4;
        CHECK(ICreateTypeInfo_AddVarDesc(cti_mod, 0, &vd) == S_OK, "Mod AddVarDesc");
        ICreateTypeInfo_SetVarName(cti_mod, 0, L"ModConst");
        ICreateTypeInfo_LayOut(cti_mod);
        ICreateTypeInfo_Release(cti_mod);
    }

    if (ti_idisp) ITypeInfo_Release(ti_idisp);
    if (stdole) ITypeLib_Release(stdole);

    CHECK(ICreateTypeLib2_SaveAllChanges(ctl) == S_OK, "CTL SaveAllChanges");
    ICreateTypeLib2_Release(ctl);

    /* Load via LoadTypeLib -> exercises TypeLibImpl & TypeInfoImpl in src/oleaut32_typelib.cpp! */
    ITypeLib *tl = NULL;
    hr = LoadTypeLib(tlbpath, &tl);
    CHECK(hr == S_OK && tl != NULL, "LoadTypeLib(h90_p1_av3) hr=0x%08lx", (unsigned long)hr);
    if (!tl) {
        DeleteFileW(tlbpath);
        return;
    }

    ITypeInfo *ti_dual = NULL, *ti_co = NULL, *ti_mod = NULL;
    ITypeInfo2 *ti2_dual = NULL, *ti2_mod = NULL;
    CHECK(ITypeLib_GetTypeInfo(tl, 0, &ti_dual) == S_OK && ti_dual, "GetTypeInfo(0 dual)");
    CHECK(ITypeLib_GetTypeInfo(tl, 1, &ti_co) == S_OK && ti_co, "GetTypeInfo(1 coclass)");
    CHECK(ITypeLib_GetTypeInfo(tl, 2, &ti_mod) == S_OK && ti_mod, "GetTypeInfo(2 module)");
    if (ti_dual) CHECK(ITypeInfo_QueryInterface(ti_dual, &IID_ITypeInfo2, (void **)&ti2_dual) == S_OK && ti2_dual, "QI ITypeInfo2 dual");
    if (ti_mod)  CHECK(ITypeInfo_QueryInterface(ti_mod, &IID_ITypeInfo2, (void **)&ti2_mod) == S_OK && ti2_mod, "QI ITypeInfo2 mod");

    /* 3.1 GetTypeComp: NULL, RO, NOACCESS (zero ref leak!), valid */
    if (ti_dual) {
        ULONG r0 = com_peek_refcount((IUnknown *)ti_dual);
        ITypeComp *tc = NULL;
        XMM_GUARD_BEGIN();
        CHECK(ITypeInfo_GetTypeComp(ti_dual, NULL) == E_INVALIDARG, "GetTypeComp(NULL)");
        CHECK(ITypeInfo_GetTypeComp(ti_dual, (ITypeComp **)ro_page) == E_POINTER, "GetTypeComp(RO)");
        CHECK(ITypeInfo_GetTypeComp(ti_dual, (ITypeComp **)na_page) == E_POINTER, "GetTypeComp(NA)");
        CHECK(com_peek_refcount((IUnknown *)ti_dual) == r0, "GetTypeComp fault leaked refcount");
        CHECK(ITypeInfo_GetTypeComp(ti_dual, &tc) == S_OK && tc != NULL, "GetTypeComp(ok)");
        XMM_GUARD_END("TypeInfoImpl::GetTypeComp");
        if (tc) ITypeComp_Release(tc);
        CHECK(com_peek_refcount((IUnknown *)ti_dual) == r0, "GetTypeComp post-release refcount");
    }

    /* 3.2 AddressOfMember: NULL, RO, NOACCESS, valid (non-module & module) */
    if (ti_dual && ti_mod) {
        void *addr = (void *)(uintptr_t)0x1234u;
        XMM_GUARD_BEGIN();
        CHECK(ITypeInfo_AddressOfMember(ti_dual, 100, INVOKE_FUNC, NULL) == TYPE_E_BADMODULEKIND, "AddressOfMember(dual, NULL)");
        CHECK(ITypeInfo_AddressOfMember(ti_dual, 100, INVOKE_FUNC, (void **)ro_page) == E_POINTER, "AddressOfMember(dual, RO)");
        CHECK(ITypeInfo_AddressOfMember(ti_dual, 100, INVOKE_FUNC, (void **)na_page) == E_POINTER, "AddressOfMember(dual, NA)");
        CHECK(ITypeInfo_AddressOfMember(ti_dual, 100, INVOKE_FUNC, &addr) == TYPE_E_BADMODULEKIND && addr == NULL,
              "AddressOfMember(dual, ok) cleared *pp");
        addr = (void *)(uintptr_t)0x5678u;
        CHECK(ITypeInfo_AddressOfMember(ti_mod, 200, INVOKE_FUNC, (void **)ro_page) == E_POINTER, "AddressOfMember(mod, RO)");
        CHECK(ITypeInfo_AddressOfMember(ti_mod, 200, INVOKE_FUNC, (void **)na_page) == E_POINTER, "AddressOfMember(mod, NA)");
        CHECK(ITypeInfo_AddressOfMember(ti_mod, 200, INVOKE_FUNC, &addr) == TYPE_E_DLLFUNCTIONNOTFOUND && addr == NULL,
              "AddressOfMember(mod, ok) cleared *pp");
        XMM_GUARD_END("TypeInfoImpl::AddressOfMember");
    }

    /* 3.3 GetTypeKind & 3.4 GetTypeFlags */
    if (ti2_dual && ti2_mod) {
        TYPEKIND tk = (TYPEKIND)-1;
        ULONG tf = 0xdeadbeefu;
        XMM_GUARD_BEGIN();
        CHECK(ITypeInfo2_GetTypeKind(ti2_dual, NULL) == E_INVALIDARG, "GetTypeKind(NULL)");
        CHECK(ITypeInfo2_GetTypeKind(ti2_dual, (TYPEKIND *)ro_page) == E_POINTER, "GetTypeKind(RO)");
        CHECK(ITypeInfo2_GetTypeKind(ti2_dual, (TYPEKIND *)na_page) == E_POINTER, "GetTypeKind(NA)");
        CHECK(ITypeInfo2_GetTypeKind(ti2_dual, &tk) == S_OK && tk == TKIND_DISPATCH, "GetTypeKind(dual) tk=%d", (int)tk);
        CHECK(ITypeInfo2_GetTypeKind(ti2_mod, &tk) == S_OK && tk == TKIND_MODULE, "GetTypeKind(mod) tk=%d", (int)tk);

        CHECK(ITypeInfo2_GetTypeFlags(ti2_dual, NULL) == E_INVALIDARG, "GetTypeFlags(NULL)");
        CHECK(ITypeInfo2_GetTypeFlags(ti2_dual, (ULONG *)ro_page) == E_POINTER, "GetTypeFlags(RO)");
        CHECK(ITypeInfo2_GetTypeFlags(ti2_dual, (ULONG *)na_page) == E_POINTER, "GetTypeFlags(NA)");
        CHECK(ITypeInfo2_GetTypeFlags(ti2_dual, &tf) == S_OK && (tf & TYPEFLAG_FDUAL), "GetTypeFlags(dual) tf=0x%lx", (unsigned long)tf);
        XMM_GUARD_END("TypeInfoImpl::GetTypeKind+GetTypeFlags");
    }

    /* 3.5 GetRefTypeOfImplType, 3.6 GetImplTypeFlags, 3.7 GetRefTypeInfo (+ ref_info) */
    if (ti_dual && ti_co) {
        HREFTYPE href = 0, dual_href = 0;
        INT impl_flags = -1;
        ITypeInfo *ref_ti = NULL;
        ULONG lib_r0 = com_peek_refcount((IUnknown *)tl);

        XMM_GUARD_BEGIN();
        /* GetRefTypeOfImplType */
        CHECK(ITypeInfo_GetRefTypeOfImplType(ti_dual, (UINT)-1, NULL) == E_INVALIDARG, "GetRefTypeOfImplType(NULL)");
        CHECK(ITypeInfo_GetRefTypeOfImplType(ti_dual, (UINT)-1, (HREFTYPE *)ro_page) == E_POINTER, "GetRefTypeOfImplType(dual -1, RO)");
        CHECK(ITypeInfo_GetRefTypeOfImplType(ti_dual, (UINT)-1, (HREFTYPE *)na_page) == E_POINTER, "GetRefTypeOfImplType(dual -1, NA)");
        CHECK(ITypeInfo_GetRefTypeOfImplType(ti_dual, (UINT)-1, &dual_href) == S_OK && dual_href == (HREFTYPE)-2,
              "GetRefTypeOfImplType(dual -1) = 0x%lx", (unsigned long)dual_href);
        CHECK(ITypeInfo_GetRefTypeOfImplType(ti_co, 0, (HREFTYPE *)ro_page) == E_POINTER, "GetRefTypeOfImplType(co 0, RO)");
        CHECK(ITypeInfo_GetRefTypeOfImplType(ti_co, 0, (HREFTYPE *)na_page) == E_POINTER, "GetRefTypeOfImplType(co 0, NA)");
        CHECK(ITypeInfo_GetRefTypeOfImplType(ti_co, 0, &href) == S_OK, "GetRefTypeOfImplType(co 0, ok)");

        /* GetImplTypeFlags (valid index AND out-of-range index!) */
        CHECK(ITypeInfo_GetImplTypeFlags(ti_co, 0, NULL) == E_INVALIDARG, "GetImplTypeFlags(NULL)");
        CHECK(ITypeInfo_GetImplTypeFlags(ti_co, 0, (INT *)ro_page) == E_POINTER, "GetImplTypeFlags(0, RO)");
        CHECK(ITypeInfo_GetImplTypeFlags(ti_co, 0, (INT *)na_page) == E_POINTER, "GetImplTypeFlags(0, NA)");
        CHECK(ITypeInfo_GetImplTypeFlags(ti_co, 99, (INT *)ro_page) == E_POINTER, "GetImplTypeFlags(99, RO)");
        CHECK(ITypeInfo_GetImplTypeFlags(ti_co, 99, (INT *)na_page) == E_POINTER, "GetImplTypeFlags(99, NA)");
        impl_flags = 0x777;
        CHECK(ITypeInfo_GetImplTypeFlags(ti_co, 99, &impl_flags) == TYPE_E_ELEMENTNOTFOUND && impl_flags == 0,
              "GetImplTypeFlags(99, ok) cleared *out");
        CHECK(ITypeInfo_GetImplTypeFlags(ti_co, 0, &impl_flags) == S_OK && impl_flags == IMPLTYPEFLAG_FDEFAULT,
              "GetImplTypeFlags(0, ok) flags=%d", impl_flags);

        /* GetRefTypeInfo: dual (-1/-2) AND regular href (TypeLibImpl::ref_info) */
        CHECK(ITypeInfo_GetRefTypeInfo(ti_dual, dual_href, NULL) == E_INVALIDARG, "GetRefTypeInfo(NULL)");
        CHECK(ITypeInfo_GetRefTypeInfo(ti_dual, dual_href, (ITypeInfo **)ro_page) == E_POINTER, "GetRefTypeInfo(dual, RO)");
        CHECK(ITypeInfo_GetRefTypeInfo(ti_dual, dual_href, (ITypeInfo **)na_page) == E_POINTER, "GetRefTypeInfo(dual, NA)");
        CHECK(ITypeInfo_GetRefTypeInfo(ti_co, href, (ITypeInfo **)ro_page) == E_POINTER, "GetRefTypeInfo(ref_info, RO)");
        CHECK(ITypeInfo_GetRefTypeInfo(ti_co, href, (ITypeInfo **)na_page) == E_POINTER, "GetRefTypeInfo(ref_info, NA)");
        CHECK(com_peek_refcount((IUnknown *)tl) == lib_r0, "GetRefTypeInfo faults leaked TypeLib ref");

        CHECK(ITypeInfo_GetRefTypeInfo(ti_dual, dual_href, &ref_ti) == S_OK && ref_ti != NULL, "GetRefTypeInfo(dual, ok)");
        if (ref_ti) {
            ITypeInfo_Release(ref_ti);
            ref_ti = NULL;
        }
        CHECK(ITypeInfo_GetRefTypeInfo(ti_co, href, &ref_ti) == S_OK && ref_ti != NULL, "GetRefTypeInfo(ref_info, ok)");
        if (ref_ti) ITypeInfo_Release(ref_ti);
        CHECK(com_peek_refcount((IUnknown *)tl) == lib_r0, "GetRefTypeInfo post-release TypeLib ref");
        XMM_GUARD_END("TypeInfoImpl::GetRefType*+GetImplTypeFlags");
    }

    /* 3.8 CreateInstance */
    if (ti_dual && ti_co) {
        void *inst = (void *)(uintptr_t)0xBEEFu;
        XMM_GUARD_BEGIN();
        CHECK(ITypeInfo_CreateInstance(ti_dual, NULL, &IID_IUnknown, NULL) == E_INVALIDARG, "CreateInstance(NULL)");
        CHECK(ITypeInfo_CreateInstance(ti_dual, NULL, &IID_IUnknown, (void **)ro_page) == E_POINTER, "CreateInstance(dual, RO)");
        CHECK(ITypeInfo_CreateInstance(ti_dual, NULL, &IID_IUnknown, (void **)na_page) == E_POINTER, "CreateInstance(dual, NA)");
        CHECK(ITypeInfo_CreateInstance(ti_dual, NULL, &IID_IUnknown, &inst) == TYPE_E_WRONGTYPEKIND && inst == NULL,
              "CreateInstance(dual, ok) cleared *out");
        CHECK(ITypeInfo_CreateInstance(ti_co, NULL, &IID_IUnknown, (void **)ro_page) == E_POINTER, "CreateInstance(co, RO)");
        CHECK(ITypeInfo_CreateInstance(ti_co, NULL, &IID_IUnknown, (void **)na_page) == E_POINTER, "CreateInstance(co, NA)");
        XMM_GUARD_END("TypeInfoImpl::CreateInstance");
    }

    /* 3.9 GetContainingTypeLib: multi-out non-clobber + zero ref leak */
    if (ti_mod) {
        ULONG lib_r0 = com_peek_refcount((IUnknown *)tl);
        ITypeLib *out_tl = (ITypeLib *)(uintptr_t)0xCAFE0001u;
        UINT out_idx = 0xCAFE0002u;

        XMM_GUARD_BEGIN();
        CHECK(ITypeInfo_GetContainingTypeLib(ti_mod, NULL, NULL) == S_OK, "GetContainingTypeLib(NULL, NULL)");
        CHECK(ITypeInfo_GetContainingTypeLib(ti_mod, &out_tl, (UINT *)ro_page) == E_POINTER &&
              out_tl == (ITypeLib *)(uintptr_t)0xCAFE0001u,
              "GetContainingTypeLib(RW tl, RO idx) non-clobber *tl");
        CHECK(ITypeInfo_GetContainingTypeLib(ti_mod, &out_tl, (UINT *)na_page) == E_POINTER &&
              out_tl == (ITypeLib *)(uintptr_t)0xCAFE0001u,
              "GetContainingTypeLib(RW tl, NA idx) non-clobber *tl");
        CHECK(ITypeInfo_GetContainingTypeLib(ti_mod, (ITypeLib **)ro_page, &out_idx) == E_POINTER &&
              out_idx == 0xCAFE0002u,
              "GetContainingTypeLib(RO tl, RW idx) non-clobber *idx");
        CHECK(ITypeInfo_GetContainingTypeLib(ti_mod, (ITypeLib **)na_page, &out_idx) == E_POINTER &&
              out_idx == 0xCAFE0002u,
              "GetContainingTypeLib(NA tl, RW idx) non-clobber *idx");
        CHECK(com_peek_refcount((IUnknown *)tl) == lib_r0, "GetContainingTypeLib faults leaked lib ref");

        out_tl = NULL;
        out_idx = 999;
        CHECK(ITypeInfo_GetContainingTypeLib(ti_mod, &out_tl, &out_idx) == S_OK && out_tl == tl && out_idx == 2,
              "GetContainingTypeLib(ok) idx=%u", out_idx);
        XMM_GUARD_END("TypeInfoImpl::GetContainingTypeLib");
        if (out_tl) ITypeLib_Release(out_tl);
        CHECK(com_peek_refcount((IUnknown *)tl) == lib_r0, "GetContainingTypeLib post-release lib ref");
    }

    /* 3.10 GetFuncIndexOfMemId & 3.11 GetVarIndexOfMemId */
    if (ti2_dual && ti2_mod) {
        UINT idx = 0x9999u;
        XMM_GUARD_BEGIN();
        CHECK(ITypeInfo2_GetFuncIndexOfMemId(ti2_mod, 200, INVOKE_FUNC, NULL) == E_INVALIDARG, "GetFuncIndexOfMemId(NULL)");
        CHECK(ITypeInfo2_GetFuncIndexOfMemId(ti2_mod, 200, INVOKE_FUNC, (UINT *)ro_page) == E_POINTER, "GetFuncIndexOfMemId(RO)");
        CHECK(ITypeInfo2_GetFuncIndexOfMemId(ti2_mod, 200, INVOKE_FUNC, (UINT *)na_page) == E_POINTER, "GetFuncIndexOfMemId(NA)");
        CHECK(ITypeInfo2_GetFuncIndexOfMemId(ti2_mod, 200, INVOKE_FUNC, &idx) == S_OK && idx == 0,
              "GetFuncIndexOfMemId(ok) idx=%u", idx);
        CHECK(ITypeInfo2_GetFuncIndexOfMemId(ti2_dual, 100, INVOKE_FUNC, (UINT *)ro_page) == E_POINTER, "GetFuncIndexOfMemId(dual, RO)");
        CHECK(ITypeInfo2_GetFuncIndexOfMemId(ti2_dual, 100, INVOKE_FUNC, &idx) == S_OK, "GetFuncIndexOfMemId(dual, ok)");

        idx = 0x8888u;
        CHECK(ITypeInfo2_GetVarIndexOfMemId(ti2_mod, 201, NULL) == E_INVALIDARG, "GetVarIndexOfMemId(NULL)");
        CHECK(ITypeInfo2_GetVarIndexOfMemId(ti2_mod, 201, (UINT *)ro_page) == E_POINTER, "GetVarIndexOfMemId(RO)");
        CHECK(ITypeInfo2_GetVarIndexOfMemId(ti2_mod, 201, (UINT *)na_page) == E_POINTER, "GetVarIndexOfMemId(NA)");
        CHECK(ITypeInfo2_GetVarIndexOfMemId(ti2_mod, 201, &idx) == S_OK && idx == 0,
              "GetVarIndexOfMemId(ok) idx=%u", idx);
        XMM_GUARD_END("TypeInfoImpl::GetFunc/VarIndexOfMemId");
    }

    /* 3.12 Sibling GetDocumentation2 & GetDllEntry */
    if (ti2_mod && ti_mod) {
        BSTR hs = (BSTR)(uintptr_t)0xAA01u, dll = (BSTR)(uintptr_t)0xAA02u, name = (BSTR)(uintptr_t)0xAA03u;
        DWORD ctx = 0xAA04u;
        WORD ord = 0xAA05u;
        XMM_GUARD_BEGIN();
        CHECK(ITypeInfo2_GetDocumentation2(ti2_mod, MEMBERID_NIL, 0, (BSTR *)ro_page, &ctx, &dll) == E_POINTER &&
              ctx == 0xAA04u && dll == (BSTR)(uintptr_t)0xAA02u, "GetDocumentation2(RO hs) non-clobber");
        CHECK(ITypeInfo2_GetDocumentation2(ti2_mod, MEMBERID_NIL, 0, &hs, (DWORD *)ro_page, &dll) == E_POINTER &&
              hs == (BSTR)(uintptr_t)0xAA01u, "GetDocumentation2(RO ctx) non-clobber");
        CHECK(ITypeInfo2_GetDocumentation2(ti2_mod, MEMBERID_NIL, 0, &hs, &ctx, (BSTR *)na_page) == E_POINTER &&
              hs == (BSTR)(uintptr_t)0xAA01u, "GetDocumentation2(NA dll) non-clobber");
        hs = dll = NULL;
        ctx = 0;
        CHECK(ITypeInfo2_GetDocumentation2(ti2_mod, MEMBERID_NIL, 0, &hs, &ctx, &dll) == S_OK &&
              hs && wcscmp(hs, L"ModDoc") == 0, "GetDocumentation2(ok)");
        if (hs) SysFreeString(hs);
        if (dll) SysFreeString(dll);

        dll = (BSTR)(uintptr_t)0xBB01u;
        name = (BSTR)(uintptr_t)0xBB02u;
        ord = 0xBB03u;
        CHECK(ITypeInfo_GetDllEntry(ti_mod, 200, INVOKE_FUNC, (BSTR *)ro_page, &name, &ord) == E_POINTER &&
              name == (BSTR)(uintptr_t)0xBB02u && ord == 0xBB03u, "GetDllEntry(RO dll) non-clobber");
        CHECK(ITypeInfo_GetDllEntry(ti_mod, 200, INVOKE_FUNC, &dll, (BSTR *)na_page, &ord) == E_POINTER &&
              dll == (BSTR)(uintptr_t)0xBB01u && ord == 0xBB03u, "GetDllEntry(NA name) non-clobber");
        CHECK(ITypeInfo_GetDllEntry(ti_mod, 200, INVOKE_FUNC, &dll, &name, (WORD *)ro_page) == E_POINTER &&
              dll == (BSTR)(uintptr_t)0xBB01u && name == (BSTR)(uintptr_t)0xBB02u, "GetDllEntry(RO ord) non-clobber");
        dll = name = NULL;
        ord = 99;
        CHECK(ITypeInfo_GetDllEntry(ti_mod, 200, INVOKE_FUNC, &dll, &name, &ord) == S_OK &&
              dll && name && wcscmp(name, L"GetTickCount") == 0 && ord == 0, "GetDllEntry(ok)");
        if (dll) SysFreeString(dll);
        if (name) SysFreeString(name);
        XMM_GUARD_END("TypeInfoImpl::GetDocumentation2+GetDllEntry");
    }

    if (ti2_dual) ITypeInfo2_Release(ti2_dual);
    if (ti2_mod)  ITypeInfo2_Release(ti2_mod);
    if (ti_dual)  ITypeInfo_Release(ti_dual);
    if (ti_co)    ITypeInfo_Release(ti_co);
    if (ti_mod)   ITypeInfo_Release(ti_mod);
    ITypeLib_Release(tl);
    DeleteFileW(tlbpath);
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    void *na_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    DWORD oldp = 0;
    if (ro_page) VirtualProtect(ro_page, 4096, PAGE_READONLY, &oldp);
    CHECK(ro_page && na_page, "VirtualAlloc RO/NA pages");

    if (ro_page && na_page) {
        test_sapi_token_enums(ro_page, na_page);
        test_enum_user_identity(ro_page, na_page);
        test_typelib_typeinfo_fault_safety(ro_page, na_page);
    }

    if (ro_page) VirtualFree(ro_page, 0, MEM_RELEASE);
    if (na_page) VirtualFree(na_page, 0, MEM_RELEASE);
    CoUninitialize();

    if (g_fails) {
        fprintf(stderr, "TEST_H90_P1_AV3_1440 FAILED: %d/%d checks failed\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H90_P1_AV3_1440 OK (%d checks)\n", g_checks);
    return 0;
}
