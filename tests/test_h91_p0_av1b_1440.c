/* Regression test for Bug Hunt 91 P0 H91-AV-01 Batch B (4 TUs) + H91-AV-04 WIC siblings (2 TUs):
 *   1. wic_codecs.cpp BlockWriterEnum::Next: deterministic split-page (page 0 RW + page 1 RO,
 *      AND leading page 0 RO + page 1 RW) rollback wipe via tt_poke_zero_rollback BEFORE Release(),
 *      *fetched == 0, cursor untouched, and RO fetched leaves out untouched.
 *   2. windows_storage.cpp EnumShellItemsObj::Next: deterministic split-page rollback wipe via
 *      custom guest IEnumIDList flipping page 1 RO before poke, *fetched == 0, 0 dangling pointers,
 *      and RO pceltFetched leaves rgelt untouched.
 *   3. shdocvw.cpp PropStgEnum::Next: RO fetched non-clobber, split-page RO failure, concurrent
 *      page-1 VirtualProtect race verifying 0 dangling freed lpwstrName pointers & *fetched == 0.
 *   4. urlmon.cpp StringEnum::Next: RO fetched non-clobber, split-page RO failure, concurrent
 *      page-1 VirtualProtect race verifying 0 dangling freed WCHAR* pointers & *fetched == 0.
 *   5. wic_meta.cpp EnumStrings::next_impl: RO fetched non-clobber, split-page RO failure,
 *      concurrent page-1 VirtualProtect race verifying 0 dangling freed WCHAR* pointers & *fetched == 0.
 *   6. wic.cpp EnumUnknown::Next: RO fetched non-clobber (fetched written before out), split-page
 *      RO failure, concurrent page-1 VirtualProtect race verifying 0 dangling released IUnknown* & *fetched == 0.
 *   7. x64 XMM6-15 callee-saved register preservation across all tested paths.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <propidl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
        g_fail++; \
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
    xmm128_t got[10];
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
        : : "r"(got), "r"(saved) : "memory");
    return memcmp(got, k_xmm_canary, sizeof(got)) == 0;
}
#define XMM_CALL(tag, stmt) do { \
    xmm128_t _xs[10]; load_xmm_canary(_xs); \
    stmt; \
    CHECK(check_and_restore_xmm(_xs), "XMM6-15 clobbered in %s", tag); \
} while (0)
#else
#define XMM_CALL(tag, stmt) do { stmt; } while (0)
#endif

static const GUID kIID_IUnknown               = { 0x00000000, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kCLSID_WICImagingFactory    = { 0xcacaf262, 0x9370, 0x4615, { 0xa1,0x3b,0x9f,0x55,0x39,0xda,0x4c,0x0a } };
static const GUID kIID_IWICImagingFactory     = { 0xec5ec8a9, 0xc395, 0x4314, { 0x9c,0x77,0x54,0xd7,0xa9,0x35,0xff,0x70 } };
static const GUID kGUID_ContainerFormatPng    = { 0x1b7cfaf4, 0x713f, 0x473c, { 0xbb,0xcd,0x61,0x37,0x42,0x5f,0xae,0xaf } };
static const GUID kIID_IWICMetadataBlockWriter= { 0x08fb9676, 0xb444, 0x41e8, { 0x8d,0xbe,0x6a,0x53,0xa5,0x42,0xbf,0xf1 } };
static const GUID kIID_IEnumShellItems        = { 0x70629033, 0xe363, 0x4a28, { 0xa5,0x67,0x0d,0xb7,0x80,0x06,0xe6,0xd7 } };
static const GUID kCLSID_InternetShortcut     = { 0xfbf23b40, 0xe3f0, 0x101b, { 0x84,0x88,0x00,0xaa,0x00,0x3e,0x56,0xf8 } };
static const GUID kIID_IPropertySetStorage    = { 0x0000013a, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kFMTID_Intshcut             = { 0x000214a0, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kCLSID_InternetSecMgr       = { 0x7B8A2D94, 0x0AC9, 0x11D1, { 0x89,0x6C,0x00,0xC0,0x4F,0xB6,0xBF,0xC4 } };
static const GUID kIID_IInternetSecMgr        = { 0x79EAC9EE, 0xBAF9, 0x11CE, { 0x8C,0x82,0x00,0xAA,0x00,0x4B,0xA9,0x0B } };

typedef HRESULT (WINAPI *fn_enum_unk_next)(void *, ULONG, IUnknown **, ULONG *);
typedef HRESULT (WINAPI *fn_enum_str_next)(void *, ULONG, WCHAR **, ULONG *);
typedef HRESULT (WINAPI *fn_enum_prop_next)(void *, ULONG, STATPROPSTG *, ULONG *);
typedef HRESULT (WINAPI *fn_enum_reset)(void *);

/* ============================================================================
 * Concurrent page-1 VirtualProtect flipper helper for multi-page race tests
 * ============================================================================ */
typedef struct {
    void *page;
    volatile LONG ready;
    volatile LONG stop;
} FlipCtx;

static DWORD WINAPI flip_thread_proc(void *arg)
{
    FlipCtx *ctx = (FlipCtx *)arg;
    int ro = 1;
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        DWORD oldp = 0;
        VirtualProtect(ctx->page, 4096, ro ? PAGE_READONLY : PAGE_READWRITE, &oldp);
        if (ro) {
            InterlockedExchange(&ctx->ready, 1);
            Sleep(0);
        }
        ro = !ro;
    }
    DWORD oldp = 0;
    VirtualProtect(ctx->page, 4096, PAGE_READWRITE, &oldp);
    return 0;
}

static HANDLE start_flip_thread(FlipCtx *ctx, void *page)
{
    ctx->page = page;
    ctx->ready = 0;
    ctx->stop = 0;
    HANDLE hth = CreateThread(NULL, 0, flip_thread_proc, ctx, 0, NULL);
    while (hth && !InterlockedCompareExchange(&ctx->ready, 0, 0)) Sleep(0);
    return hth;
}

/* ============================================================================
 * 1. wic_codecs.cpp BlockWriterEnum::Next (H91-AV-04 #14)
 *    Deterministic single-threaded split-page rollback:
 *      (1a) page 0 RW + page 1 RO -> page 0 zeroed & *fetched==0 BEFORE Release()
 *      (1b) page 0 RO + page 1 RW -> page-stepping tt_poke_zero_rollback wipes page 1
 *           even when leading page 0 faults, BEFORE Release()!
 *      (1c) RO fetched leaves out untouched (fetched written before out)
 * ============================================================================ */
typedef struct TrapWriter {
    void **vtbl;
    LONG refs;
    int protect_on_addref;
    void *protect_page;
    int check_on_release;
    IUnknown *volatile *watch_slot;
    volatile ULONG *watch_got;
    int saw_release;
    int saw_wiped_before_release;
} TrapWriter;

static HRESULT WINAPI tw_qi(void *s, const GUID *riid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (riid && memcmp(riid, &kIID_IUnknown, sizeof(GUID)) == 0) {
        InterlockedIncrement(&((TrapWriter *)s)->refs);
        *out = s;
        return S_OK;
    }
    return E_NOINTERFACE;
}

static ULONG WINAPI tw_addref(void *s)
{
    TrapWriter *t = (TrapWriter *)s;
    ULONG r = (ULONG)InterlockedIncrement(&t->refs);
    if (t->protect_on_addref) {
        t->protect_on_addref = 0;
        DWORD oldp = 0;
        VirtualProtect(t->protect_page, 4096, PAGE_READONLY, &oldp);
    }
    return r;
}

static ULONG WINAPI tw_release(void *s)
{
    TrapWriter *t = (TrapWriter *)s;
    if (t->check_on_release) {
        t->check_on_release = 0;
        t->saw_release = 1;
        if (t->watch_slot && t->watch_got &&
            *t->watch_slot == NULL && *t->watch_got == 0) {
            t->saw_wiped_before_release = 1;
        }
    }
    return (ULONG)InterlockedDecrement(&t->refs);
}

static HRESULT WINAPI tw_stub(void *s) { (void)s; return E_NOTIMPL; }
static void *g_tw_vtbl[16];

static void init_tw_vtbl(void)
{
    g_tw_vtbl[0] = (void *)tw_qi;
    g_tw_vtbl[1] = (void *)tw_addref;
    g_tw_vtbl[2] = (void *)tw_release;
    for (int i = 3; i < 16; i++) g_tw_vtbl[i] = (void *)tw_stub;
}

static void test_wic_enumerators(unsigned char *two_pages, unsigned char *ro_page)
{
    void *fac = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER,
                                  &kIID_IWICImagingFactory, &fac);
    CHECK(hr == S_OK && fac != NULL, "CoCreateInstance WICImagingFactory hr=0x%08lx", (unsigned long)hr);
    if (!fac) return;
    void **fv = *(void ***)fac;

    /* ---- 1. wic_codecs.cpp BlockWriterEnum::Next + wic_meta.cpp EnumStrings::next_impl ---- */
    typedef HRESULT (WINAPI *fn_create_enc)(void *, const GUID *, const GUID *, void **);
    typedef HRESULT (WINAPI *fn_enc_init)(void *, IStream *, DWORD);
    typedef HRESULT (WINAPI *fn_enc_frame)(void *, void **, void **);
    typedef HRESULT (WINAPI *fn_frame_init)(void *, void *);
    typedef HRESULT (WINAPI *fn_frame_get_qw)(void *, void **);
    typedef HRESULT (WINAPI *fn_bw_add)(void *, void *);
    typedef HRESULT (WINAPI *fn_bw_enum)(void *, void **);
    typedef HRESULT (WINAPI *fn_qw_set)(void *, const WCHAR *, const PROPVARIANT *);
    typedef HRESULT (WINAPI *fn_qw_enum)(void *, void **);

    void *enc = NULL;
    hr = ((fn_create_enc)fv[8])(fac, &kGUID_ContainerFormatPng, NULL, &enc);
    CHECK(hr == S_OK && enc != NULL, "CreateEncoder PNG hr=0x%08lx", (unsigned long)hr);
    if (enc) {
        IStream *stm = NULL;
        hr = CreateStreamOnHGlobal(NULL, TRUE, &stm);
        CHECK(hr == S_OK && stm != NULL, "CreateStreamOnHGlobal hr=0x%08lx", (unsigned long)hr);
        if (stm) {
            void **ev = *(void ***)enc;
            hr = ((fn_enc_init)ev[3])(enc, stm, 2 /* WICBitmapEncoderNoCache */);
            CHECK(hr == S_OK, "Encoder::Initialize hr=0x%08lx", (unsigned long)hr);
            void *frame = NULL;
            hr = ((fn_enc_frame)ev[10])(enc, &frame, NULL);
            CHECK(hr == S_OK && frame != NULL, "Encoder::CreateNewFrame hr=0x%08lx", (unsigned long)hr);
            if (frame) {
                void **frv = *(void ***)frame;
                hr = ((fn_frame_init)frv[3])(frame, NULL);
                CHECK(hr == S_OK, "Frame::Initialize hr=0x%08lx", (unsigned long)hr);

                /* 1a/1b/1c: BlockWriterEnum::Next */
                void *bw = NULL;
                hr = IUnknown_QueryInterface((IUnknown *)frame, &kIID_IWICMetadataBlockWriter, &bw);
                CHECK(hr == S_OK && bw != NULL, "QI IWICMetadataBlockWriter hr=0x%08lx", (unsigned long)hr);
                if (bw) {
                    void **bwv = *(void ***)bw;
                    TrapWriter w0, w1;
                    memset(&w0, 0, sizeof(w0));
                    memset(&w1, 0, sizeof(w1));
                    w0.vtbl = g_tw_vtbl; w0.refs = 1;
                    w1.vtbl = g_tw_vtbl; w1.refs = 1;
                    CHECK(((fn_bw_add)bwv[9])(bw, &w0) == S_OK, "BlockWriter::AddWriter w0");
                    CHECK(((fn_bw_add)bwv[9])(bw, &w1) == S_OK, "BlockWriter::AddWriter w1");

                    void *en = NULL;
                    hr = ((fn_bw_enum)bwv[6])(bw, &en);
                    CHECK(hr == S_OK && en != NULL, "BlockWriter::GetEnumerator hr=0x%08lx", (unsigned long)hr);
                    if (en) {
                        void **env = *(void ***)en;
                        LONG base_r0 = w0.refs, base_r1 = w1.refs;
                        DWORD oldp = 0;

                        /* 1c: RO fetched leaves out untouched */
                        IUnknown *ro_out[2] = { (IUnknown *)(uintptr_t)0x1234u, (IUnknown *)(uintptr_t)0x5678u };
                        XMM_CALL("BlockWriterEnum::Next(RO fetched)",
                                 hr = ((fn_enum_unk_next)env[3])(en, 2, ro_out, (ULONG *)ro_page));
                        CHECK(hr == E_INVALIDARG && ro_out[0] == (IUnknown *)(uintptr_t)0x1234u,
                              "BlockWriterEnum RO fetched hr=0x%08lx out0=%p", (unsigned long)hr, (void *)ro_out[0]);

                        /* 1a: page 0 RW + page 1 flipped RO during w1::AddRef -> page 0 zeroed & *fetched==0 BEFORE Release */
                        VirtualProtect(two_pages, 8192, PAGE_READWRITE, &oldp);
                        memset(two_pages, 0x00, 4096);
                        memset(two_pages + 4096, 0xA5, 4096);
                        IUnknown **out = (IUnknown **)(two_pages + 4096 - sizeof(IUnknown *));
                        out[0] = (IUnknown *)(uintptr_t)0xDEADBEEFu;
                        ULONG got = 0x77777777u;

                        w1.protect_on_addref = 1;
                        w1.protect_page = two_pages + 4096;
                        w0.check_on_release = 1;
                        w0.watch_slot = &out[0];
                        w0.watch_got = &got;

                        XMM_CALL("BlockWriterEnum::Next(p0 RW / p1 RO)",
                                 hr = ((fn_enum_unk_next)env[3])(en, 2, out, &got));
                        CHECK(hr == E_INVALIDARG, "BlockWriterEnum p1-RO hr=0x%08lx", (unsigned long)hr);
                        CHECK(got == 0, "BlockWriterEnum p1-RO got=%lu", (unsigned long)got);
                        CHECK(out[0] == NULL, "BlockWriterEnum p1-RO out[0]=%p (want NULL)", (void *)out[0]);
                        CHECK(w0.saw_release == 1 && w0.saw_wiped_before_release == 1,
                              "BlockWriterEnum p1-RO wipe before Release (rel=%d wiped=%d)",
                              w0.saw_release, w0.saw_wiped_before_release);
                        CHECK(two_pages[4096] == 0xA5, "BlockWriterEnum p1-RO modified page 1");
                        CHECK(w0.refs == base_r0 && w1.refs == base_r1,
                              "BlockWriterEnum p1-RO ref leak r0=%ld/%ld r1=%ld/%ld",
                              (long)w0.refs, (long)base_r0, (long)w1.refs, (long)base_r1);

                        /* 1b: page 0 flipped RO + page 1 RW -> page-stepping tt_poke_zero_rollback wipes page 1 BEFORE Release */
                        VirtualProtect(two_pages, 8192, PAGE_READWRITE, &oldp);
                        memset(two_pages, 0x5A, 4096);
                        memset(two_pages + 4096, 0x00, 4096);
                        out[1] = (IUnknown *)(uintptr_t)0xCAFEBABEu;
                        got = 0x88888888u;

                        w1.protect_on_addref = 1;
                        w1.protect_page = two_pages; /* leading page 0 becomes RO! */
                        w0.saw_release = 0;
                        w0.saw_wiped_before_release = 0;
                        w0.check_on_release = 1;
                        w0.watch_slot = &out[1]; /* trailing page 1 must still be wiped! */
                        w0.watch_got = &got;

                        XMM_CALL("BlockWriterEnum::Next(p0 RO / p1 RW)",
                                 hr = ((fn_enum_unk_next)env[3])(en, 2, out, &got));
                        CHECK(hr == E_INVALIDARG, "BlockWriterEnum p0-RO hr=0x%08lx", (unsigned long)hr);
                        CHECK(got == 0, "BlockWriterEnum p0-RO got=%lu", (unsigned long)got);
                        CHECK(out[1] == NULL, "BlockWriterEnum p0-RO out[1]=%p (want NULL — page-stepping rollback!)",
                              (void *)out[1]);
                        CHECK(w0.saw_release == 1 && w0.saw_wiped_before_release == 1,
                              "BlockWriterEnum p0-RO page-1 wipe before Release (rel=%d wiped=%d)",
                              w0.saw_release, w0.saw_wiped_before_release);
                        CHECK(w0.refs == base_r0 && w1.refs == base_r1,
                              "BlockWriterEnum p0-RO ref leak r0=%ld/%ld r1=%ld/%ld",
                              (long)w0.refs, (long)base_r0, (long)w1.refs, (long)base_r1);

                        /* Recovery fetch: cursor was NOT advanced */
                        VirtualProtect(two_pages, 8192, PAGE_READWRITE, &oldp);
                        got = 0;
                        XMM_CALL("BlockWriterEnum::Next(recovery)",
                                 hr = ((fn_enum_unk_next)env[3])(en, 2, out, &got));
                        CHECK(hr == S_OK && got == 2 && out[0] == (IUnknown *)&w0 && out[1] == (IUnknown *)&w1,
                              "BlockWriterEnum recovery hr=0x%08lx got=%lu", (unsigned long)hr, (unsigned long)got);
                        for (ULONG i = 0; i < got; i++) if (out[i]) IUnknown_Release(out[i]);
                        CHECK(w0.refs == base_r0 && w1.refs == base_r1, "BlockWriterEnum post-release refs");

                        IUnknown_Release((IUnknown *)en);
                    }
                    IUnknown_Release((IUnknown *)bw);
                }

                /* ---- 5. wic_meta.cpp EnumStrings::next_impl (H91-AV-01 #18) ---- */
                void *qw = NULL;
                hr = ((fn_frame_get_qw)frv[13])(frame, &qw);
                CHECK(hr == S_OK && qw != NULL, "Frame::GetMetadataQueryWriter hr=0x%08lx", (unsigned long)hr);
                if (qw) {
                    void **qwv = *(void ***)qw;
                    PROPVARIANT pv;
                    PropVariantInit(&pv);
                    pv.vt = VT_LPWSTR;
                    pv.pwszVal = (LPWSTR)L"alpha";
                    CHECK(((fn_qw_set)qwv[7])(qw, L"/tEXt/{str=Title}", &pv) == S_OK, "QW::SetMetadataByName 1");
                    pv.pwszVal = (LPWSTR)L"beta";
                    CHECK(((fn_qw_set)qwv[7])(qw, L"/tEXt/{str=Author}", &pv) == S_OK, "QW::SetMetadataByName 2");

                    void *es = NULL;
                    hr = ((fn_qw_enum)qwv[6])(qw, &es);
                    CHECK(hr == S_OK && es != NULL, "QW::GetEnumerator hr=0x%08lx", (unsigned long)hr);
                    if (es) {
                        void **esv = *(void ***)es;
                        WCHAR *ro_out[2] = { (WCHAR *)(uintptr_t)0x1111u, (WCHAR *)(uintptr_t)0x2222u };
                        XMM_CALL("EnumStrings::Next(RO fetched)",
                                 hr = ((fn_enum_str_next)esv[3])(es, 2, ro_out, (ULONG *)ro_page));
                        CHECK(hr == E_INVALIDARG && ro_out[0] == (WCHAR *)(uintptr_t)0x1111u,
                              "EnumStrings RO fetched hr=0x%08lx out0=%p", (unsigned long)hr, (void *)ro_out[0]);

                        /* Split-page concurrent flipper race */
                        DWORD oldp = 0;
                        VirtualProtect(two_pages, 8192, PAGE_READWRITE, &oldp);
                        memset(two_pages, 0, 8192);
                        WCHAR **out = (WCHAR **)(two_pages + 4096 - sizeof(WCHAR *));
                        FlipCtx fctx;
                        HANDLE hth = start_flip_thread(&fctx, two_pages + 4096);
                        int saw_fail = 0;
                        for (int it = 0; it < 20000; it++) {
                            out[0] = NULL;
                            ULONG got = 0;
                            hr = ((fn_enum_str_next)esv[3])(es, 2, out, &got);
                            if (FAILED(hr)) {
                                saw_fail++;
                                CHECK(out[0] == NULL && got == 0,
                                      "EnumStrings split-page dangling/count: out0=%p got=%lu",
                                      (void *)out[0], (unsigned long)got);
                            } else {
                                for (ULONG i = 0; i < got; i++) if (out[i]) CoTaskMemFree(out[i]);
                                ((fn_enum_reset)esv[5])(es);
                            }
                            if (saw_fail >= 20 && it >= 200) break;
                            if (!saw_fail && (it & 31) == 31) Sleep(0);
                        }
                        InterlockedExchange(&fctx.stop, 1);
                        if (hth) { WaitForSingleObject(hth, 5000); CloseHandle(hth); }
                        CHECK(saw_fail > 0, "EnumStrings never hit split-page fault");

                        /* Recovery normal fetch */
                        ((fn_enum_reset)esv[5])(es);
                        ULONG got = 0;
                        WCHAR *norm[2] = { NULL, NULL };
                        XMM_CALL("EnumStrings::Next(normal)",
                                 hr = ((fn_enum_str_next)esv[3])(es, 2, norm, &got));
                        CHECK(hr == S_OK && got == 2 && norm[0] != NULL && norm[1] != NULL,
                              "EnumStrings normal hr=0x%08lx got=%lu", (unsigned long)hr, (unsigned long)got);
                        for (ULONG i = 0; i < got; i++) if (norm[i]) CoTaskMemFree(norm[i]);
                        IUnknown_Release((IUnknown *)es);
                    }
                    IUnknown_Release((IUnknown *)qw);
                }

                IUnknown_Release((IUnknown *)frame);
            }
            IUnknown_Release((IUnknown *)stm);
        }
        IUnknown_Release((IUnknown *)enc);
    }

    /* ---- 6. wic.cpp EnumUnknown::Next (H91-AV-04 #13) ---- */
    typedef HRESULT (WINAPI *fn_create_comp_enum)(void *, DWORD, DWORD, void **);
    void *eu = NULL;
    hr = ((fn_create_comp_enum)fv[23])(fac, 0x3F /* WICAllComponents */, 0, &eu);
    CHECK(hr == S_OK && eu != NULL, "CreateComponentEnumerator hr=0x%08lx", (unsigned long)hr);
    if (eu) {
        void **euv = *(void ***)eu;
        IUnknown *ro_out[2] = { (IUnknown *)(uintptr_t)0x3333u, (IUnknown *)(uintptr_t)0x4444u };
        XMM_CALL("EnumUnknown::Next(RO fetched)",
                 hr = ((fn_enum_unk_next)euv[3])(eu, 2, ro_out, (ULONG *)ro_page));
        CHECK(hr == E_INVALIDARG && ro_out[0] == (IUnknown *)(uintptr_t)0x3333u,
              "EnumUnknown RO fetched hr=0x%08lx out0=%p", (unsigned long)hr, (void *)ro_out[0]);

        DWORD oldp = 0;
        VirtualProtect(two_pages, 8192, PAGE_READWRITE, &oldp);
        memset(two_pages, 0, 8192);
        IUnknown **out = (IUnknown **)(two_pages + 4096 - sizeof(IUnknown *));
        FlipCtx fctx;
        HANDLE hth = start_flip_thread(&fctx, two_pages + 4096);
        int saw_fail = 0;
        for (int it = 0; it < 20000; it++) {
            out[0] = NULL;
            ULONG got = 0;
            hr = ((fn_enum_unk_next)euv[3])(eu, 2, out, &got);
            if (FAILED(hr)) {
                saw_fail++;
                CHECK(out[0] == NULL && got == 0,
                      "EnumUnknown split-page dangling/count: out0=%p got=%lu",
                      (void *)out[0], (unsigned long)got);
            } else {
                for (ULONG i = 0; i < got; i++) if (out[i]) IUnknown_Release(out[i]);
                ((fn_enum_reset)euv[5])(eu);
            }
            if (saw_fail >= 20 && it >= 200) break;
            if (!saw_fail && (it & 31) == 31) Sleep(0);
        }
        InterlockedExchange(&fctx.stop, 1);
        if (hth) { WaitForSingleObject(hth, 5000); CloseHandle(hth); }
        CHECK(saw_fail > 0, "EnumUnknown never hit split-page fault");

        ((fn_enum_reset)euv[5])(eu);
        IUnknown *norm[2] = { NULL, NULL };
        ULONG got = 0;
        XMM_CALL("EnumUnknown::Next(normal)",
                 hr = ((fn_enum_unk_next)euv[3])(eu, 2, norm, &got));
        CHECK(hr == S_OK && got == 2 && norm[0] != NULL && norm[1] != NULL,
              "EnumUnknown normal hr=0x%08lx got=%lu", (unsigned long)hr, (unsigned long)got);
        for (ULONG i = 0; i < got; i++) if (norm[i]) IUnknown_Release(norm[i]);
        IUnknown_Release((IUnknown *)eu);
    }

    IUnknown_Release((IUnknown *)fac);
}

/* ============================================================================
 * 2. windows_storage.cpp EnumShellItemsObj::Next (H91-AV-01 #19)
 *    Deterministic single-threaded split-page rollback via guest IEnumIDList
 * ============================================================================ */
typedef void *(WINAPI *fn_il_create_from_path_w)(const WCHAR *);
typedef void (WINAPI *fn_il_free)(void *);
static fn_il_create_from_path_w g_il_create;

typedef struct TrapEnumIDList {
    void **vtbl;
    LONG refs;
    int idx;
    int max_items;
    void *protect_page;
    int protect_on_idx;
} TrapEnumIDList;

static HRESULT WINAPI te_qi(void *s, const GUID *riid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (riid && memcmp(riid, &kIID_IUnknown, sizeof(GUID)) == 0) {
        InterlockedIncrement(&((TrapEnumIDList *)s)->refs);
        *out = s;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI te_addref(void *s) { return (ULONG)InterlockedIncrement(&((TrapEnumIDList *)s)->refs); }
static ULONG WINAPI te_release(void *s) { return (ULONG)InterlockedDecrement(&((TrapEnumIDList *)s)->refs); }
static HRESULT WINAPI te_next(void *s, ULONG celt, void **rgelt, ULONG *fetched)
{
    TrapEnumIDList *t = (TrapEnumIDList *)s;
    if (!rgelt || celt == 0) return E_INVALIDARG;
    if (t->idx >= t->max_items) {
        if (fetched) *fetched = 0;
        return S_FALSE;
    }
    if (t->protect_page && t->idx == t->protect_on_idx) {
        DWORD oldp = 0;
        VirtualProtect(t->protect_page, 4096, PAGE_READONLY, &oldp);
        t->protect_page = NULL;
    }
    void *pidl = g_il_create ? g_il_create(L"C:\\") : NULL;
    if (!pidl) return E_FAIL;
    rgelt[0] = pidl;
    t->idx++;
    if (fetched) *fetched = 1;
    return S_OK;
}
static HRESULT WINAPI te_skip(void *s, ULONG c) { (void)s; (void)c; return S_OK; }
static HRESULT WINAPI te_reset(void *s) { ((TrapEnumIDList *)s)->idx = 0; return S_OK; }
static HRESULT WINAPI te_clone(void *s, void **pp) { (void)s; if (pp) *pp = NULL; return E_NOTIMPL; }

static void *g_te_vtbl[7];

static void test_windows_storage_enum_shell_items(unsigned char *two_pages, unsigned char *ro_page)
{
    HMODULE hsh = LoadLibraryA("shell32.dll");
    HMODULE hws = LoadLibraryA("windows.storage.dll");
    CHECK(hsh != NULL && hws != NULL, "LoadLibrary shell32/windows.storage");
    if (!hsh || !hws) return;

    g_il_create = (fn_il_create_from_path_w)GetProcAddress(hsh, "ILCreateFromPathW");
    typedef HRESULT (WINAPI *fn_enum_from_idl)(void *, const GUID *, void **);
    fn_enum_from_idl pEnumFromIdl = (fn_enum_from_idl)GetProcAddress(hws, "EnumShellItemsFromEnumFullIdList");
    CHECK(g_il_create != NULL && pEnumFromIdl != NULL, "GetProcAddress ILCreateFromPathW / EnumShellItemsFromEnumFullIdList");
    if (!g_il_create || !pEnumFromIdl) return;

    g_te_vtbl[0] = (void *)te_qi;
    g_te_vtbl[1] = (void *)te_addref;
    g_te_vtbl[2] = (void *)te_release;
    g_te_vtbl[3] = (void *)te_next;
    g_te_vtbl[4] = (void *)te_skip;
    g_te_vtbl[5] = (void *)te_reset;
    g_te_vtbl[6] = (void *)te_clone;

    TrapEnumIDList inner;
    memset(&inner, 0, sizeof(inner));
    inner.vtbl = g_te_vtbl;
    inner.refs = 1;
    inner.max_items = 2;

    void *esi = NULL;
    HRESULT hr = pEnumFromIdl(&inner, &kIID_IEnumShellItems, &esi);
    CHECK(hr == S_OK && esi != NULL, "EnumShellItemsFromEnumFullIdList hr=0x%08lx", (unsigned long)hr);
    if (!esi) return;
    void **ev = *(void ***)esi;

    /* 2a: RO pceltFetched leaves rgelt untouched */
    IUnknown *ro_out[2] = { (IUnknown *)(uintptr_t)0x5555u, (IUnknown *)(uintptr_t)0x6666u };
    XMM_CALL("EnumShellItemsObj::Next(RO fetched)",
             hr = ((fn_enum_unk_next)ev[3])(esi, 2, ro_out, (ULONG *)ro_page));
    CHECK(hr == E_POINTER && ro_out[0] == (IUnknown *)(uintptr_t)0x5555u,
          "EnumShellItemsObj RO fetched hr=0x%08lx out0=%p", (unsigned long)hr, (void *)ro_out[0]);

    /* 2b: Deterministic split-page fault: inner->Next flips page 1 RO on 2nd item */
    DWORD oldp = 0;
    VirtualProtect(two_pages, 8192, PAGE_READWRITE, &oldp);
    memset(two_pages, 0x00, 4096);
    memset(two_pages + 4096, 0xA5, 4096);
    IUnknown **out = (IUnknown **)(two_pages + 4096 - sizeof(IUnknown *));
    ULONG got = 0x77777777u;
    inner.idx = 0;
    inner.protect_page = two_pages + 4096;
    inner.protect_on_idx = 1;

    XMM_CALL("EnumShellItemsObj::Next(split-page)",
             hr = ((fn_enum_unk_next)ev[3])(esi, 2, out, &got));
    CHECK(hr == E_POINTER, "EnumShellItemsObj split-page hr=0x%08lx", (unsigned long)hr);
    CHECK(got == 0, "EnumShellItemsObj split-page got=%lu", (unsigned long)got);
    CHECK(out[0] == NULL, "EnumShellItemsObj split-page out[0]=%p (want NULL)", (void *)out[0]);

    /* 2c: Normal fetch */
    VirtualProtect(two_pages, 8192, PAGE_READWRITE, &oldp);
    ((fn_enum_reset)ev[5])(esi);
    got = 0;
    XMM_CALL("EnumShellItemsObj::Next(normal)",
             hr = ((fn_enum_unk_next)ev[3])(esi, 2, out, &got));
    CHECK(hr == S_OK && got == 2 && out[0] != NULL && out[1] != NULL,
          "EnumShellItemsObj normal hr=0x%08lx got=%lu", (unsigned long)hr, (unsigned long)got);
    for (ULONG i = 0; i < got; i++) if (out[i]) IUnknown_Release(out[i]);

    IUnknown_Release((IUnknown *)esi);
    CHECK(inner.refs == 1, "EnumShellItemsObj inner ref leak refs=%ld", (long)inner.refs);
}

/* ============================================================================
 * 3. shdocvw.cpp PropStgEnum::Next (H91-AV-01 #15)
 * ============================================================================ */
static void test_shdocvw_propstg_enum(unsigned char *two_pages, unsigned char *ro_page)
{
    void *sc = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_InternetShortcut, NULL, CLSCTX_INPROC_SERVER,
                                  &kIID_IPropertySetStorage, &sc);
    CHECK(hr == S_OK && sc != NULL, "CoCreateInstance InternetShortcut hr=0x%08lx", (unsigned long)hr);
    if (!sc) return;

    typedef HRESULT (WINAPI *fn_pss_open)(void *, const GUID *, DWORD, void **);
    typedef HRESULT (WINAPI *fn_ps_write)(void *, ULONG, const PROPSPEC *, const PROPVARIANT *, ULONG);
    typedef HRESULT (WINAPI *fn_ps_write_names)(void *, ULONG, const ULONG *, const WCHAR *const *);
    typedef HRESULT (WINAPI *fn_ps_enum)(void *, void **);

    void *ps = NULL;
    hr = ((fn_pss_open)(*(void ***)sc)[4])(sc, &kFMTID_Intshcut, STGM_READWRITE | STGM_SHARE_EXCLUSIVE, &ps);
    CHECK(hr == S_OK && ps != NULL, "IPropertySetStorage::Open hr=0x%08lx", (unsigned long)hr);
    if (ps) {
        void **psv = *(void ***)ps;
        PROPSPEC specs[2];
        PROPVARIANT vals[2];
        specs[0].ulKind = PRSPEC_PROPID; specs[0].propid = 2 /* PID_IS_URL */;
        specs[1].ulKind = PRSPEC_PROPID; specs[1].propid = 5 /* PID_IS_WORKINGDIR */;
        PropVariantInit(&vals[0]); vals[0].vt = VT_LPWSTR; vals[0].pwszVal = (LPWSTR)L"https://example.test/";
        PropVariantInit(&vals[1]); vals[1].vt = VT_LPWSTR; vals[1].pwszVal = (LPWSTR)L"C:\\work";
        CHECK(((fn_ps_write)psv[4])(ps, 2, specs, vals, 2) == S_OK, "WriteMultiple");

        ULONG pids[2] = { 2, 5 };
        const WCHAR *pnames[2] = { L"PropUrl", L"PropDir" };
        CHECK(((fn_ps_write_names)psv[7])(ps, 2, pids, pnames) == S_OK, "WritePropertyNames");

        void *en = NULL;
        hr = ((fn_ps_enum)psv[11])(ps, &en);
        CHECK(hr == S_OK && en != NULL, "IPropertyStorage::Enum hr=0x%08lx", (unsigned long)hr);
        if (en) {
            void **env = *(void ***)en;

            /* RO fetched leaves rgelt untouched */
            STATPROPSTG ro_out[2];
            memset(ro_out, 0, sizeof(ro_out));
            ro_out[0].lpwstrName = (LPOLESTR)(uintptr_t)0x7777u;
            XMM_CALL("PropStgEnum::Next(RO fetched)",
                     hr = ((fn_enum_prop_next)env[3])(en, 2, ro_out, (ULONG *)ro_page));
            CHECK(hr == E_POINTER && ro_out[0].lpwstrName == (LPOLESTR)(uintptr_t)0x7777u,
                  "PropStgEnum RO fetched hr=0x%08lx name=%p", (unsigned long)hr, (void *)ro_out[0].lpwstrName);

            /* Split-page concurrent flipper race */
            DWORD oldp = 0;
            VirtualProtect(two_pages, 8192, PAGE_READWRITE, &oldp);
            memset(two_pages, 0, 8192);
            STATPROPSTG *out = (STATPROPSTG *)(two_pages + 4096 - sizeof(STATPROPSTG));
            FlipCtx fctx;
            HANDLE hth = start_flip_thread(&fctx, two_pages + 4096);
            int saw_fail = 0;
            for (int it = 0; it < 20000; it++) {
                memset(&out[0], 0, sizeof(STATPROPSTG));
                ULONG got = 0;
                hr = ((fn_enum_prop_next)env[3])(en, 2, out, &got);
                if (FAILED(hr)) {
                    saw_fail++;
                    CHECK(out[0].lpwstrName == NULL && out[0].propid == 0 && got == 0,
                          "PropStgEnum split-page dangling/count: name=%p propid=%lu got=%lu",
                          (void *)out[0].lpwstrName, (unsigned long)out[0].propid, (unsigned long)got);
                } else {
                    for (ULONG i = 0; i < got; i++) if (out[i].lpwstrName) CoTaskMemFree(out[i].lpwstrName);
                    ((fn_enum_reset)env[5])(en);
                }
                if (saw_fail >= 20 && it >= 200) break;
                if (!saw_fail && (it & 31) == 31) Sleep(0);
            }
            InterlockedExchange(&fctx.stop, 1);
            if (hth) { WaitForSingleObject(hth, 5000); CloseHandle(hth); }
            CHECK(saw_fail > 0, "PropStgEnum never hit split-page fault");

            /* Recovery normal fetch */
            ((fn_enum_reset)env[5])(en);
            STATPROPSTG norm[2];
            memset(norm, 0, sizeof(norm));
            ULONG got = 0;
            XMM_CALL("PropStgEnum::Next(normal)",
                     hr = ((fn_enum_prop_next)env[3])(en, 2, norm, &got));
            CHECK(hr == S_OK && got == 2 && norm[0].lpwstrName != NULL && norm[1].lpwstrName != NULL,
                  "PropStgEnum normal hr=0x%08lx got=%lu", (unsigned long)hr, (unsigned long)got);
            for (ULONG i = 0; i < got; i++) if (norm[i].lpwstrName) CoTaskMemFree(norm[i].lpwstrName);
            IUnknown_Release((IUnknown *)en);
        }
        IUnknown_Release((IUnknown *)ps);
    }
    IUnknown_Release((IUnknown *)sc);
}

/* ============================================================================
 * 4. urlmon.cpp StringEnum::Next (H91-AV-01 #17)
 * ============================================================================ */
static void test_urlmon_string_enum(unsigned char *two_pages, unsigned char *ro_page)
{
    void *sm = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_InternetSecMgr, NULL, CLSCTX_INPROC_SERVER,
                                  &kIID_IInternetSecMgr, &sm);
    CHECK(hr == S_OK && sm != NULL, "CoCreateInstance InternetSecurityManager hr=0x%08lx", (unsigned long)hr);
    if (!sm) return;

    typedef HRESULT (WINAPI *fn_set_zm)(void *, DWORD, const WCHAR *, DWORD);
    typedef HRESULT (WINAPI *fn_get_zm)(void *, DWORD, void **, DWORD);
    void **smv = *(void ***)sm;

    CHECK(((fn_set_zm)smv[9])(sm, 2 /* URLZONE_TRUSTED */, L"https://h91-a.test", 0) == S_OK, "SetZoneMapping a");
    CHECK(((fn_set_zm)smv[9])(sm, 2 /* URLZONE_TRUSTED */, L"https://h91-b.test", 0) == S_OK, "SetZoneMapping b");

    void *en = NULL;
    hr = ((fn_get_zm)smv[10])(sm, 2, &en, 0);
    CHECK(hr == S_OK && en != NULL, "GetZoneMappings hr=0x%08lx", (unsigned long)hr);
    if (en) {
        void **env = *(void ***)en;

        /* RO fetched leaves rgelt untouched */
        WCHAR *ro_out[2] = { (WCHAR *)(uintptr_t)0x8888u, (WCHAR *)(uintptr_t)0x9999u };
        XMM_CALL("StringEnum::Next(RO fetched)",
                 hr = ((fn_enum_str_next)env[3])(en, 2, ro_out, (ULONG *)ro_page));
        CHECK(hr == E_POINTER && ro_out[0] == (WCHAR *)(uintptr_t)0x8888u,
              "StringEnum RO fetched hr=0x%08lx out0=%p", (unsigned long)hr, (void *)ro_out[0]);

        /* Split-page concurrent flipper race */
        DWORD oldp = 0;
        VirtualProtect(two_pages, 8192, PAGE_READWRITE, &oldp);
        memset(two_pages, 0, 8192);
        WCHAR **out = (WCHAR **)(two_pages + 4096 - sizeof(WCHAR *));
        FlipCtx fctx;
        HANDLE hth = start_flip_thread(&fctx, two_pages + 4096);
        int saw_fail = 0;
        for (int it = 0; it < 20000; it++) {
            out[0] = NULL;
            ULONG got = 0;
            hr = ((fn_enum_str_next)env[3])(en, 2, out, &got);
            if (FAILED(hr)) {
                saw_fail++;
                CHECK(out[0] == NULL && got == 0,
                      "StringEnum split-page dangling/count: out0=%p got=%lu",
                      (void *)out[0], (unsigned long)got);
            } else {
                for (ULONG i = 0; i < got; i++) if (out[i]) CoTaskMemFree(out[i]);
                ((fn_enum_reset)env[5])(en);
            }
            if (saw_fail >= 20 && it >= 200) break;
            if (!saw_fail && (it & 31) == 31) Sleep(0);
        }
        InterlockedExchange(&fctx.stop, 1);
        if (hth) { WaitForSingleObject(hth, 5000); CloseHandle(hth); }
        CHECK(saw_fail > 0, "StringEnum never hit split-page fault");

        /* Recovery normal fetch */
        ((fn_enum_reset)env[5])(en);
        WCHAR *norm[2] = { NULL, NULL };
        ULONG got = 0;
        XMM_CALL("StringEnum::Next(normal)",
                 hr = ((fn_enum_str_next)env[3])(en, 2, norm, &got));
        CHECK(hr == S_OK && got == 2 && norm[0] != NULL && norm[1] != NULL,
              "StringEnum normal hr=0x%08lx got=%lu", (unsigned long)hr, (unsigned long)got);
        for (ULONG i = 0; i < got; i++) if (norm[i]) CoTaskMemFree(norm[i]);
        IUnknown_Release((IUnknown *)en);
    }
    IUnknown_Release((IUnknown *)sm);
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);
    init_tw_vtbl();

    unsigned char *two_pages = (unsigned char *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    unsigned char *ro_page   = (unsigned char *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(two_pages != NULL && ro_page != NULL, "VirtualAlloc");
    if (!two_pages || !ro_page) return 1;
    DWORD oldp = 0;
    VirtualProtect(ro_page, 4096, PAGE_READONLY, &oldp);

    test_wic_enumerators(two_pages, ro_page);
    test_windows_storage_enum_shell_items(two_pages, ro_page);
    test_shdocvw_propstg_enum(two_pages, ro_page);
    test_urlmon_string_enum(two_pages, ro_page);

    VirtualFree(ro_page, 0, MEM_RELEASE);
    VirtualFree(two_pages, 0, MEM_RELEASE);
    CoUninitialize();

    if (g_fail) {
        fprintf(stderr, "TEST_H91_P0_AV1B_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H91_P0_AV1B_1440 OK\n");
    return 0;
}
