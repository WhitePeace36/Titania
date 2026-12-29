/*
 * Focused regression test for Bug Hunt 34 P1 H34-PERF-01 (include/com.h):
 *   - Verifies tt::Com::AddRef/Release and tt::AggCom::AddRef/Release/InnerUnk::AddRef/Release
 *     after outlining cold destruction and aggregated outer forwarding via TT_COLD_CALL:
 *       1. x64: XMM6-15 callee-saved preservation across hot (refs > 1) and cold (refs -> 0
 *          destroy + aggregated outer forwarding) paths, under both 16-byte-aligned and
 *          8-byte-misaligned incoming RSP.
 *       2. i386: exact __stdcall ret $4 stack-pop arity and callee-saved register preservation
 *          across all 4 incoming 4-byte stack alignments (0, 4, 8, 12 mod 16) on hot and cold paths.
 *       3. Exact refcount semantics on tt::Com (DWrite BitmapRenderTarget, WIC Bitmap, BindCtx),
 *          non-aggregated tt::AggCom (MemoryAllocator), aggregated tt::AggCom (outer delegation +
 *          InnerUnk refcount/destroy), corrupted outer vtable safety (com_outer_slot_ok -> 0),
 *          and multithreaded concurrent AddRef/Release stress.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <ole2.h>
#include <wincodec.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG g_fails;
static volatile LONG g_checks;
#define CHECK(cond, fmt, ...) do { \
    InterlockedIncrement(&g_checks); \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        InterlockedIncrement(&g_fails); \
    } \
} while (0)

static const CLSID kCLSID_WICImagingFactory =
    { 0xcacaf262, 0x9370, 0x4615, { 0xa1, 0x3b, 0x9f, 0x55, 0x39, 0xda, 0x4c, 0x0a } };
static const IID kIID_IWICImagingFactory =
    { 0xec5ec8a9, 0xc395, 0x4314, { 0x9c, 0x77, 0x54, 0xd7, 0xa9, 0x35, 0xff, 0x70 } };
static const CLSID kCLSID_MemoryAllocator =
    { 0x1e651cc0, 0xb199, 0x11d0, { 0x82, 0x12, 0x00, 0xc0, 0x4f, 0xc3, 0x2c, 0x45 } };
static const IID kIID_IMemAllocator =
    { 0x56a8689c, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const IID kIID_IDWriteFactory =
    { 0xb859ee5a, 0xd838, 0x4b5b, { 0xa2, 0xe8, 0x1a, 0xdc, 0x7d, 0x93, 0xdb, 0x48 } };

typedef HRESULT (WINAPI *pfn_DWriteCreateFactory)(UINT, REFIID, IUnknown **);

typedef struct DWriteFactoryVtblMin {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    void *pad[14]; /* slots 3..16 */
    HRESULT (WINAPI *GetGdiInterop)(void *, IUnknown **); /* slot 17 */
} DWriteFactoryVtblMin;

typedef struct DWriteGdiInteropVtblMin {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    void *pad[4]; /* slots 3..6 */
    HRESULT (WINAPI *CreateBitmapRenderTarget)(void *, HDC, UINT, UINT, IUnknown **); /* slot 7 */
} DWriteGdiInteropVtblMin;

#ifdef __x86_64__
typedef struct __attribute__((aligned(16))) {
    uint64_t lo, hi;
} Xmm128;

static ULONG __attribute__((noinline)) call_com_checked(IUnknown *obj, size_t slot, int misalign)
{
    void *fn = (*(void ***)obj)[slot];
    Xmm128 canaries[10], saved[10], after[10];
    for (int i = 0; i < 10; i++) {
        canaries[i].lo = 0x1122334455667700ULL ^ ((uint64_t)(i + 6) * 0x0101010101010101ULL) ^ (uint64_t)(slot * 17 + misalign);
        canaries[i].hi = 0xAABBCCDDEEFF0011ULL ^ ((uint64_t)(i + 6) * 0x1020304050607080ULL);
    }
    uint64_t ret = 0;
    uint64_t pad = misalign ? 8u : 0u;
    __asm__ volatile(
        "movdqu %%xmm6,   0(%[sv])\n\t"
        "movdqu %%xmm7,  16(%[sv])\n\t"
        "movdqu %%xmm8,  32(%[sv])\n\t"
        "movdqu %%xmm9,  48(%[sv])\n\t"
        "movdqu %%xmm10, 64(%[sv])\n\t"
        "movdqu %%xmm11, 80(%[sv])\n\t"
        "movdqu %%xmm12, 96(%[sv])\n\t"
        "movdqu %%xmm13,112(%[sv])\n\t"
        "movdqu %%xmm14,128(%[sv])\n\t"
        "movdqu %%xmm15,144(%[sv])\n\t"
        "movdqu  0(%[cn]), %%xmm6\n\t"
        "movdqu 16(%[cn]), %%xmm7\n\t"
        "movdqu 32(%[cn]), %%xmm8\n\t"
        "movdqu 48(%[cn]), %%xmm9\n\t"
        "movdqu 64(%[cn]), %%xmm10\n\t"
        "movdqu 80(%[cn]), %%xmm11\n\t"
        "movdqu 96(%[cn]), %%xmm12\n\t"
        "movdqu 112(%[cn]), %%xmm13\n\t"
        "movdqu 128(%[cn]), %%xmm14\n\t"
        "movdqu 144(%[cn]), %%xmm15\n\t"
        "mov %%rsp, %%r12\n\t"
        "and $-16, %%rsp\n\t"
        "sub %[pad], %%rsp\n\t"
        "sub $32, %%rsp\n\t"
        "mov %[obj], %%rcx\n\t"
        "call *%[fn]\n\t"
        "mov %%r12, %%rsp\n\t"
        "movdqu %%xmm6,   0(%[af])\n\t"
        "movdqu %%xmm7,  16(%[af])\n\t"
        "movdqu %%xmm8,  32(%[af])\n\t"
        "movdqu %%xmm9,  48(%[af])\n\t"
        "movdqu %%xmm10, 64(%[af])\n\t"
        "movdqu %%xmm11, 80(%[af])\n\t"
        "movdqu %%xmm12, 96(%[af])\n\t"
        "movdqu %%xmm13,112(%[af])\n\t"
        "movdqu %%xmm14,128(%[af])\n\t"
        "movdqu %%xmm15,144(%[af])\n\t"
        "movdqu  0(%[sv]), %%xmm6\n\t"
        "movdqu 16(%[sv]), %%xmm7\n\t"
        "movdqu 32(%[sv]), %%xmm8\n\t"
        "movdqu 48(%[sv]), %%xmm9\n\t"
        "movdqu 64(%[sv]), %%xmm10\n\t"
        "movdqu 80(%[sv]), %%xmm11\n\t"
        "movdqu 96(%[sv]), %%xmm12\n\t"
        "movdqu 112(%[sv]), %%xmm13\n\t"
        "movdqu 128(%[sv]), %%xmm14\n\t"
        "movdqu 144(%[sv]), %%xmm15\n\t"
        : "=&a"(ret)
        : [sv]"r"(saved), [cn]"r"(canaries), [af]"r"(after),
          [obj]"r"(obj), [fn]"r"(fn), [pad]"r"(pad)
        : "rcx", "rdx", "r8", "r9", "r10", "r11", "r12",
          "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "cc", "memory"
    );
    for (int i = 0; i < 10; i++) {
        CHECK(after[i].lo == canaries[i].lo && after[i].hi == canaries[i].hi,
              "x64 XMM%d clobbered (slot=%zu misalign=%d)", i + 6, slot, misalign);
    }
    return (ULONG)ret;
}
#else
static ULONG __attribute__((noinline)) call_com_checked(IUnknown *obj, size_t slot, int align_mod)
{
    void *fn = (*(void ***)obj)[slot];
    uint32_t ret = 0;
    uint32_t esp_diff = 0xdeadbeefu;
    uint32_t pad = (uint32_t)((align_mod & 3) * 4);
    __asm__ volatile(
        "mov %%esp, %%esi\n\t"
        "and $-16, %%esp\n\t"
        "sub %[pad], %%esp\n\t"
        "mov %%esp, %%edi\n\t"
        "push %[obj]\n\t"
        "call *%[fn]\n\t"
        "sub %%edi, %%esp\n\t"
        "mov %%esp, %%edx\n\t"
        "mov %%esi, %%esp\n\t"
        : "=a"(ret), "=d"(esp_diff)
        : [obj]"r"(obj), [fn]"r"(fn), [pad]"r"(pad)
        : "ecx", "esi", "edi", "cc", "memory"
    );
    CHECK(esp_diff == 0, "i386 __stdcall esp_diff=%u (slot=%zu pad=%u)", esp_diff, slot, pad);
    return (ULONG)ret;
}
#endif

static void exercise_refcount_lifecycle(const char *tag, IUnknown *obj)
{
    /* Hot path under every stack alignment (x64: 0/8 mod 16; i386: 0/4/8/12 mod 16) */
    int modes =
#ifdef __x86_64__
        2;
#else
        4;
#endif
    for (int m = 0; m < modes; m++) {
        ULONG r1 = call_com_checked(obj, 1, m); /* AddRef: 1 -> 2 */
        ULONG r2 = call_com_checked(obj, 1, m); /* AddRef: 2 -> 3 */
        ULONG r3 = call_com_checked(obj, 2, m); /* Release: 3 -> 2 */
        ULONG r4 = call_com_checked(obj, 2, m); /* Release: 2 -> 1 */
        CHECK(r1 == 2 && r2 == 3 && r3 == 2 && r4 == 1,
              "%s align=%d: refs=%lu,%lu,%lu,%lu", tag, m,
              (unsigned long)r1, (unsigned long)r2, (unsigned long)r3, (unsigned long)r4);
    }
    /* Cold final destroy path (1 -> 0) under misaligned stack */
    ULONG r0 = call_com_checked(obj, 2, 1);
    CHECK(r0 == 0, "%s final Release=%lu (want 0)", tag, (unsigned long)r0);
}

/* ---- 1. tt::Com classes (DWrite BitmapRenderTarget, WIC Bitmap, BindCtx) ---- */
static void test_com_classes(void)
{
    /* 1a. BindCtx */
    IBindCtx *bc = NULL;
    CHECK(CreateBindCtx(0, &bc) == S_OK && bc != NULL, "CreateBindCtx");
    if (bc) exercise_refcount_lifecycle("BindCtx", (IUnknown *)bc);

    /* 1b. DWrite BitmapRenderTarget (previously BB0 10-XMM spilling tt::Com::Release) */
    HMODULE hdw = LoadLibraryA("dwrite.dll");
    CHECK(hdw != NULL, "LoadLibraryA(dwrite.dll)");
    if (hdw) {
        pfn_DWriteCreateFactory pCreate = (pfn_DWriteCreateFactory)(void *)GetProcAddress(hdw, "DWriteCreateFactory");
        CHECK(pCreate != NULL, "GetProcAddress(DWriteCreateFactory)");
        if (pCreate) {
            IUnknown *dwf = NULL;
            HRESULT hr = pCreate(1 /* DWRITE_FACTORY_TYPE_ISOLATED */, &kIID_IDWriteFactory, &dwf);
            CHECK(hr == S_OK && dwf != NULL, "DWriteCreateFactory hr=%#lx", (unsigned long)hr);
            if (dwf) {
                const DWriteFactoryVtblMin *fvt = *(const DWriteFactoryVtblMin **)dwf;
                IUnknown *gdi = NULL;
                hr = fvt->GetGdiInterop(dwf, &gdi);
                CHECK(hr == S_OK && gdi != NULL, "GetGdiInterop hr=%#lx", (unsigned long)hr);
                if (gdi) {
                    const DWriteGdiInteropVtblMin *gvt = *(const DWriteGdiInteropVtblMin **)gdi;
                    for (int m = 0; m < 2; m++) {
                        IUnknown *rt = NULL;
                        hr = gvt->CreateBitmapRenderTarget(gdi, NULL, 16, 16, &rt);
                        CHECK(hr == S_OK && rt != NULL, "CreateBitmapRenderTarget[%d] hr=%#lx", m, (unsigned long)hr);
                        if (rt) {
                            /* Exercise hot path and final destroy under both alignments */
                            CHECK(call_com_checked(rt, 1, m) == 2, "BitmapRenderTarget AddRef");
                            CHECK(call_com_checked(rt, 2, m) == 1, "BitmapRenderTarget Release hot");
                            CHECK(call_com_checked(rt, 2, m) == 0, "BitmapRenderTarget Release destroy");
                        }
                    }
                    exercise_refcount_lifecycle("DWriteGdiInterop", gdi);
                }
                exercise_refcount_lifecycle("DWriteFactory", dwf);
            }
        }
    }

    /* 1c. WIC Factory + Bitmap */
    IWICImagingFactory *fac = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER,
                                  &kIID_IWICImagingFactory, (void **)&fac);
    CHECK(hr == S_OK && fac != NULL, "CoCreateInstance WICImagingFactory hr=%#lx", (unsigned long)hr);
    if (fac) {
        IWICBitmap *bmp = NULL;
        hr = IWICImagingFactory_CreateBitmap(fac, 8, 8, &GUID_WICPixelFormat32bppBGRA, WICBitmapCacheOnLoad, &bmp);
        CHECK(hr == S_OK && bmp != NULL, "WIC CreateBitmap hr=%#lx", (unsigned long)hr);
        if (bmp) exercise_refcount_lifecycle("WICBitmap", (IUnknown *)bmp);
        exercise_refcount_lifecycle("WICImagingFactory", (IUnknown *)fac);
    }
}

/* ---- 2. tt::AggCom (non-agg, agg outer forwarding, InnerUnk, corrupt outer guard) ---- */
typedef struct TestOuter {
    const IUnknownVtbl *lpVtbl;
    LONG refs;
    LONG addrefs;
    LONG releases;
} TestOuter;

static HRESULT STDMETHODCALLTYPE outer_qi(IUnknown *s, REFIID r, void **p)
{
    if (!p) return E_POINTER;
    *p = NULL;
    if (r && IsEqualIID(r, &IID_IUnknown)) {
        InterlockedIncrement(&((TestOuter *)s)->refs);
        *p = s;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE outer_addref(IUnknown *s)
{
    TestOuter *o = (TestOuter *)s;
    InterlockedIncrement(&o->addrefs);
    return (ULONG)InterlockedIncrement(&o->refs);
}
static ULONG STDMETHODCALLTYPE outer_release(IUnknown *s)
{
    TestOuter *o = (TestOuter *)s;
    InterlockedIncrement(&o->releases);
    return (ULONG)InterlockedDecrement(&o->refs);
}
static const IUnknownVtbl g_outer_vtbl = { outer_qi, outer_addref, outer_release };
static const IUnknownVtbl g_bad_vtbl = { NULL, (void *)(uintptr_t)0x1234, (void *)(uintptr_t)0x5678 };

static void test_aggcom_classes(void)
{
    /* 2a. Non-aggregated AggCom: hot AddRef/Release + cold destroy */
    IUnknown *alloc = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_MemoryAllocator, NULL, CLSCTX_INPROC_SERVER,
                                  &IID_IUnknown, (void **)&alloc);
    CHECK(hr == S_OK && alloc != NULL, "CoCreateInstance MemoryAllocator non-agg hr=%#lx", (unsigned long)hr);
    if (alloc) exercise_refcount_lifecycle("AggCom-nonagg", alloc);

    /* 2b. Aggregated AggCom: outer AddRef/Release delegation + InnerUnk lifecycle */
    TestOuter outer = { &g_outer_vtbl, 1, 0, 0 };
    IUnknown *inner = NULL;
    hr = CoCreateInstance(&kCLSID_MemoryAllocator, (IUnknown *)&outer, CLSCTX_INPROC_SERVER,
                          &IID_IUnknown, (void **)&inner);
    CHECK(hr == S_OK && inner != NULL, "CoCreateInstance MemoryAllocator agg hr=%#lx", (unsigned long)hr);
    if (inner) {
        IUnknown *mem = NULL;
        hr = IUnknown_QueryInterface(inner, &kIID_IMemAllocator, (void **)&mem);
        CHECK(hr == S_OK && mem != NULL && outer.refs == 2 && outer.addrefs == 1,
              "AggCom QI(IMemAllocator) hr=%#lx refs=%ld addrefs=%ld",
              (unsigned long)hr, outer.refs, outer.addrefs);
        if (mem) {
            /* Forwarded AddRef/Release through com_agg_cold<>::addref & release_cold -> com_agg_cold<>::release */
            int modes =
#ifdef __x86_64__
                2;
#else
                4;
#endif
            for (int m = 0; m < modes; m++) {
                LONG before_ar = outer.addrefs, before_rel = outer.releases;
                ULONG a = call_com_checked(mem, 1, m);
                ULONG r = call_com_checked(mem, 2, m);
                CHECK(a == 3 && r == 2 && outer.addrefs == before_ar + 1 && outer.releases == before_rel + 1,
                      "AggCom outer forward align=%d a=%lu r=%lu", m, (unsigned long)a, (unsigned long)r);
            }

            /* Corrupted outer vtable safety: com_outer_slot_ok inside cold helper must return 0 safely */
            outer.lpVtbl = NULL;
            CHECK(call_com_checked(mem, 1, 1) == 0, "AggCom NULL outer vtbl AddRef -> 0");
            CHECK(call_com_checked(mem, 2, 1) == 0, "AggCom NULL outer vtbl Release -> 0");
            outer.lpVtbl = &g_bad_vtbl;
            CHECK(call_com_checked(mem, 1, 0) == 0, "AggCom non-callable outer AddRef -> 0");
            CHECK(call_com_checked(mem, 2, 0) == 0, "AggCom non-callable outer Release -> 0");
            outer.lpVtbl = &g_outer_vtbl;

            ULONG rfin = call_com_checked(mem, 2, 0);
            CHECK(rfin == 1 && outer.refs == 1, "AggCom outer Release back to 1 (got %lu, refs=%ld)",
                  (unsigned long)rfin, outer.refs);
        }

        /* InnerUnk AddRef/Release hot path + cold destroy path */
        exercise_refcount_lifecycle("AggCom-InnerUnk", inner);
        CHECK(outer.refs == 1, "InnerUnk destroy left outer refs=%ld", outer.refs);
    }
}

/* ---- 3. Multithreaded concurrent AddRef/Release stress on Com & AggCom ---- */
typedef struct StressCtx {
    IUnknown *obj;
    int iters;
} StressCtx;

static DWORD WINAPI stress_worker(LPVOID arg)
{
    StressCtx *ctx = (StressCtx *)arg;
    for (int i = 0; i < ctx->iters; i++) {
        ULONG a = call_com_checked(ctx->obj, 1, i & 1);
        ULONG r = call_com_checked(ctx->obj, 2, (i + 1) & 1);
        if (a < 2 || r < 1) return 1;
    }
    return 0;
}

static void run_mt_stress(const char *tag, IUnknown *obj)
{
    StressCtx ctx = { obj, 2000 };
    HANDLE th[4];
    for (int i = 0; i < 4; i++) {
        th[i] = CreateThread(NULL, 0, stress_worker, &ctx, 0, NULL);
        CHECK(th[i] != NULL, "%s CreateThread[%d]", tag, i);
    }
    WaitForMultipleObjects(4, th, TRUE, INFINITE);
    for (int i = 0; i < 4; i++) {
        DWORD ec = 99;
        GetExitCodeThread(th[i], &ec);
        CHECK(ec == 0, "%s thread[%d] exit=%lu", tag, i, (unsigned long)ec);
        CloseHandle(th[i]);
    }
    CHECK(call_com_checked(obj, 2, 0) == 0, "%s final Release after MT stress == 0", tag);
}

static void test_mt_stress(void)
{
    IBindCtx *bc = NULL;
    if (CreateBindCtx(0, &bc) == S_OK && bc) run_mt_stress("MT-Com(BindCtx)", (IUnknown *)bc);

    IUnknown *alloc = NULL;
    if (CoCreateInstance(&kCLSID_MemoryAllocator, NULL, CLSCTX_INPROC_SERVER,
                         &IID_IUnknown, (void **)&alloc) == S_OK && alloc)
        run_mt_stress("MT-AggCom(MemoryAllocator)", alloc);
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=%#lx", (unsigned long)hr);

    test_com_classes();
    test_aggcom_classes();
    test_mt_stress();

    CoUninitialize();
    if (g_fails) {
        fprintf(stderr, "TEST_H34_P1_COM_H_1440 FAILED (%ld/%ld)\n", (long)g_fails, (long)g_checks);
        return 1;
    }
    printf("TEST_H34_P1_COM_H_1440 OK (%ld checks)\n", (long)g_checks);
    return 0;
}
