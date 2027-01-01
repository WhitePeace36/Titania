/*
 * Focused dual-arch regression test for Bug Hunt 71 Domain-3 Perf (Part A):
 *   - H71-PRF-01: IMFAttributes SetUINT32/SetUINT64/SetDouble/SetGUID in-place overwrite,
 *                 new-key insertion, cross-type replacement (including String/Blob/IUnknown drop),
 *                 and invalid pointer error parity
 *   - H71-PRF-02: IMM32 cached builtins & direct TEB current_tid across window/IMC/composition APIs
 *   - H71-PRF-03: Inline atomic retired-pending fast paths for tt_com_mta_drain_retired and
 *                 tt_winrt_classes_ext_drain_retired (verifies retired MTA drops drain cleanly on
 *                 CoLockObjectExternal & RoGetActivationFactory)
 *   - H71-PRF-04: TT_NOSP pure-canary COM methods parity (MFPropertyStore, PresentationClock,
 *                 AudioClient, DSound::GetCaps)
 *   - H71-PRF-07: WindowsStringHasEmbeddedNull (NULL, clean, embedded NUL, bad out/HSTRING)
 *   - H71-PRF-09: PropVariantTo{Int,UInt}{32,64} (scalars, VT_R8 rounding, VT_LPWSTR, VT_VECTOR,
 *                 overflow/type-mismatch) & DSoundCapture/FullDuplex non-final and final Release
 */
#define COBJMACROS
#define CINTERFACE
#define INITGUID
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <propidl.h>
#include <mmreg.h>
#include <dsound.h>
#include <initguid.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG g_checks = 0;
static volatile LONG g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    InterlockedIncrement(&g_checks); \
    if (!(cond)) { \
        InterlockedIncrement(&g_fails); \
        fprintf(stderr, "FAIL [%s:%d]: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        fflush(stderr); \
    } \
} while (0)

#ifdef _WIN64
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
    __asm__ __volatile__ (
        "movdqu %%xmm6,  0x00(%0)\n\t"
        "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t"
        "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t"
        "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t"
        "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t"
        "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"
        "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"
        "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t"
        "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t"
        "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t"
        "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(saved), "r"(k_xmm_canary) : "memory"
    );
}
static __attribute__((noinline)) int check_xmm_canary(const xmm128_t *saved)
{
    xmm128_t got[10];
    __asm__ __volatile__ (
        "movdqu %%xmm6,  0x00(%0)\n\t"
        "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t"
        "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t"
        "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t"
        "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t"
        "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"
        "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"
        "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t"
        "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t"
        "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t"
        "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(got), "r"(saved) : "memory"
    );
    return memcmp(got, k_xmm_canary, sizeof(got)) == 0;
}
#define XMM_CHECK(label, call_stmt) do { \
    xmm128_t _sv[10]; \
    load_xmm_canary(_sv); \
    call_stmt; \
    CHECK(check_xmm_canary(_sv), "XMM6-15 clobbered in %s", (label)); \
} while (0)
#else
#define XMM_CHECK(label, call_stmt) do { (void)(label); call_stmt; } while (0)
#endif

static void *g_noaccess = NULL;

/* ---- Minimal IUnknown probe object ---- */
typedef struct DummyUnk {
    const IUnknownVtbl *lpVtbl;
    volatile LONG refs;
    volatile LONG release_calls;
} DummyUnk;

static HRESULT WINAPI du_qi(IUnknown *self, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown)) {
        *ppv = self;
        self->lpVtbl->AddRef(self);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI du_addref(IUnknown *self)
{
    DummyUnk *d = (DummyUnk *)self;
    return (ULONG)InterlockedIncrement(&d->refs);
}
static ULONG WINAPI du_release(IUnknown *self)
{
    DummyUnk *d = (DummyUnk *)self;
    InterlockedIncrement(&d->release_calls);
    return (ULONG)InterlockedDecrement(&d->refs);
}
static const IUnknownVtbl g_du_vtbl = { du_qi, du_addref, du_release };

/* =========================================================================
 * 1. H71-PRF-01: IMFAttributes SetUINT32 / SetUINT64 / SetDouble / SetGUID
 * ========================================================================= */
typedef struct IMFAttributes_t IMFAttributes_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMFAttributes_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMFAttributes_t *);
    ULONG   (WINAPI *Release)(IMFAttributes_t *);
    void   *GetItem;
    HRESULT (WINAPI *GetItemType)(IMFAttributes_t *, REFGUID, DWORD *);
    void   *CompareItem;
    void   *Compare;
    HRESULT (WINAPI *GetUINT32)(IMFAttributes_t *, REFGUID, UINT32 *);
    HRESULT (WINAPI *GetUINT64)(IMFAttributes_t *, REFGUID, UINT64 *);
    HRESULT (WINAPI *GetDouble)(IMFAttributes_t *, REFGUID, double *);
    HRESULT (WINAPI *GetGUID)(IMFAttributes_t *, REFGUID, GUID *);
    HRESULT (WINAPI *GetStringLength)(IMFAttributes_t *, REFGUID, UINT32 *);
    HRESULT (WINAPI *GetString)(IMFAttributes_t *, REFGUID, WCHAR *, UINT32, UINT32 *);
    void   *GetAllocatedString;
    HRESULT (WINAPI *GetBlobSize)(IMFAttributes_t *, REFGUID, UINT32 *);
    HRESULT (WINAPI *GetBlob)(IMFAttributes_t *, REFGUID, BYTE *, UINT32, UINT32 *);
    void   *GetAllocatedBlob;
    void   *GetUnknown;
    void   *SetItem;
    void   *DeleteItem;
    void   *DeleteAllItems;
    HRESULT (WINAPI *SetUINT32)(IMFAttributes_t *, REFGUID, UINT32);
    HRESULT (WINAPI *SetUINT64)(IMFAttributes_t *, REFGUID, UINT64);
    HRESULT (WINAPI *SetDouble)(IMFAttributes_t *, REFGUID, double);
    HRESULT (WINAPI *SetGUID)(IMFAttributes_t *, REFGUID, REFGUID);
    HRESULT (WINAPI *SetString)(IMFAttributes_t *, REFGUID, const WCHAR *);
    HRESULT (WINAPI *SetBlob)(IMFAttributes_t *, REFGUID, const BYTE *, UINT32);
    HRESULT (WINAPI *SetUnknown)(IMFAttributes_t *, REFGUID, IUnknown *);
    void   *LockStore;
    void   *UnlockStore;
    HRESULT (WINAPI *GetCount)(IMFAttributes_t *, UINT32 *);
} IMFAttributesVtbl_t;
struct IMFAttributes_t { const IMFAttributesVtbl_t *lpVtbl; };

static const GUID k_attr_u32  = { 0x71010001, 0x1111, 0x2222, { 1, 0, 0, 0, 0, 0, 0, 1 } };
static const GUID k_attr_u64  = { 0x71010002, 0x1111, 0x2222, { 1, 0, 0, 0, 0, 0, 0, 2 } };
static const GUID k_attr_dbl  = { 0x71010003, 0x1111, 0x2222, { 1, 0, 0, 0, 0, 0, 0, 3 } };
static const GUID k_attr_guid = { 0x71010004, 0x1111, 0x2222, { 1, 0, 0, 0, 0, 0, 0, 4 } };
static const GUID k_attr_mix  = { 0x71010005, 0x1111, 0x2222, { 1, 0, 0, 0, 0, 0, 0, 5 } };
static const GUID k_val_g1    = { 0x71020001, 0xaaaa, 0xbbbb, { 1, 2, 3, 4, 5, 6, 7, 8 } };
static const GUID k_val_g2    = { 0x71020002, 0xcccc, 0xdddd, { 8, 7, 6, 5, 4, 3, 2, 1 } };

static void test_mf_attr_scalars(void)
{
    HMODULE hm = LoadLibraryA("mfplat.dll");
    CHECK(hm != NULL, "LoadLibrary(mfplat.dll)");
    if (!hm) return;
    typedef HRESULT (WINAPI *pfn_MFCreateAttributes)(IMFAttributes_t **, UINT32);
    pfn_MFCreateAttributes pCreate = (pfn_MFCreateAttributes)GetProcAddress(hm, "MFCreateAttributes");
    CHECK(pCreate != NULL, "GetProcAddress(MFCreateAttributes)");
    if (!pCreate) return;

    IMFAttributes_t *a = NULL;
    HRESULT hr = pCreate(&a, 4);
    CHECK(hr == S_OK && a != NULL, "MFCreateAttributes hr=0x%08lx", (unsigned long)hr);
    if (!a) return;

    /* 1. New-key insertion (slow path) */
    XMM_CHECK("SetUINT32 new", hr = a->lpVtbl->SetUINT32(a, &k_attr_u32, 0x12345678u));
    CHECK(hr == S_OK, "SetUINT32 new hr=0x%08lx", (unsigned long)hr);
    XMM_CHECK("SetUINT64 new", hr = a->lpVtbl->SetUINT64(a, &k_attr_u64, 0x1122334455667788ULL));
    CHECK(hr == S_OK, "SetUINT64 new hr=0x%08lx", (unsigned long)hr);
    XMM_CHECK("SetDouble new", hr = a->lpVtbl->SetDouble(a, &k_attr_dbl, 3.1415926535));
    CHECK(hr == S_OK, "SetDouble new hr=0x%08lx", (unsigned long)hr);
    XMM_CHECK("SetGUID new", hr = a->lpVtbl->SetGUID(a, &k_attr_guid, &k_val_g1));
    CHECK(hr == S_OK, "SetGUID new hr=0x%08lx", (unsigned long)hr);

    /* 2. In-place same-type overwrite (fast path) */
    XMM_CHECK("SetUINT32 overwrite", hr = a->lpVtbl->SetUINT32(a, &k_attr_u32, 0xDEADBEEFu));
    CHECK(hr == S_OK, "SetUINT32 overwrite hr=0x%08lx", (unsigned long)hr);
    XMM_CHECK("SetUINT64 overwrite", hr = a->lpVtbl->SetUINT64(a, &k_attr_u64, 0xFEDCBA9876543210ULL));
    CHECK(hr == S_OK, "SetUINT64 overwrite hr=0x%08lx", (unsigned long)hr);
    XMM_CHECK("SetDouble overwrite", hr = a->lpVtbl->SetDouble(a, &k_attr_dbl, -42.25));
    CHECK(hr == S_OK, "SetDouble overwrite hr=0x%08lx", (unsigned long)hr);
    XMM_CHECK("SetGUID overwrite", hr = a->lpVtbl->SetGUID(a, &k_attr_guid, &k_val_g2));
    CHECK(hr == S_OK, "SetGUID overwrite hr=0x%08lx", (unsigned long)hr);

    UINT32 u32 = 0; UINT64 u64 = 0; double dbl = 0.0; GUID g = {0}; UINT32 cnt = 0;
    CHECK(a->lpVtbl->GetUINT32(a, &k_attr_u32, &u32) == S_OK && u32 == 0xDEADBEEFu, "u32=0x%x", u32);
    CHECK(a->lpVtbl->GetUINT64(a, &k_attr_u64, &u64) == S_OK && u64 == 0xFEDCBA9876543210ULL, "u64=0x%llx", (unsigned long long)u64);
    CHECK(a->lpVtbl->GetDouble(a, &k_attr_dbl, &dbl) == S_OK && dbl == -42.25, "dbl=%f", dbl);
    CHECK(a->lpVtbl->GetGUID(a, &k_attr_guid, &g) == S_OK && memcmp(&g, &k_val_g2, sizeof g) == 0, "guid mismatch");
    CHECK(a->lpVtbl->GetCount(a, &cnt) == S_OK && cnt == 4, "count=%u", cnt);

    /* 3. Cross-type replacement: String -> Blob -> IUnknown -> UINT32 -> UINT64 -> Double -> GUID */
    static const BYTE k_blob[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
    DummyUnk du = { &g_du_vtbl, 1, 0 };
    CHECK(a->lpVtbl->SetString(a, &k_attr_mix, L"hello-world") == S_OK, "SetString mix");
    CHECK(a->lpVtbl->SetUINT32(a, &k_attr_mix, 77u) == S_OK, "SetUINT32 over String");
    CHECK(a->lpVtbl->GetUINT32(a, &k_attr_mix, &u32) == S_OK && u32 == 77u, "mix u32");
    CHECK(a->lpVtbl->SetBlob(a, &k_attr_mix, k_blob, sizeof k_blob) == S_OK, "SetBlob mix");
    CHECK(a->lpVtbl->SetDouble(a, &k_attr_mix, 1.5) == S_OK, "SetDouble over Blob");
    CHECK(a->lpVtbl->GetDouble(a, &k_attr_mix, &dbl) == S_OK && dbl == 1.5, "mix dbl");
    CHECK(a->lpVtbl->SetUnknown(a, &k_attr_mix, (IUnknown *)&du) == S_OK, "SetUnknown mix");
    CHECK(du.refs == 2, "SetUnknown AddRef refs=%ld", du.refs);
    CHECK(a->lpVtbl->SetGUID(a, &k_attr_mix, &k_val_g1) == S_OK, "SetGUID over Unknown");
    CHECK(du.refs == 1 && du.release_calls == 1, "Unknown released on scalar replace refs=%ld rel=%ld", du.refs, du.release_calls);
    CHECK(a->lpVtbl->GetGUID(a, &k_attr_mix, &g) == S_OK && memcmp(&g, &k_val_g1, sizeof g) == 0, "mix guid");
    CHECK(a->lpVtbl->SetUINT64(a, &k_attr_mix, 999ULL) == S_OK, "SetUINT64 over GUID");
    CHECK(a->lpVtbl->GetUINT64(a, &k_attr_mix, &u64) == S_OK && u64 == 999ULL, "mix u64");

    /* 4. Bad key / bad value pointer -> E_POINTER */
    if (g_noaccess) {
        CHECK(a->lpVtbl->SetUINT32(a, (const GUID *)g_noaccess, 1) == E_POINTER, "SetUINT32 bad key");
        CHECK(a->lpVtbl->SetGUID(a, &k_attr_guid, (const GUID *)g_noaccess) == E_POINTER, "SetGUID bad val");
        CHECK(a->lpVtbl->SetGUID(a, (const GUID *)g_noaccess, &k_val_g1) == E_POINTER, "SetGUID bad key");
    }

    a->lpVtbl->Release(a);
}

/* =========================================================================
 * 2. H71-PRF-09 (Part 1): propsys!PropVariantTo{Int,UInt}{32,64}
 * ========================================================================= */
static void test_propvariant_to_int(void)
{
    HMODULE hp = LoadLibraryA("propsys.dll");
    CHECK(hp != NULL, "LoadLibrary(propsys.dll)");
    if (!hp) return;
    typedef HRESULT (WINAPI *pfn_i32)(const PROPVARIANT *, LONG *);
    typedef HRESULT (WINAPI *pfn_u32)(const PROPVARIANT *, ULONG *);
    typedef HRESULT (WINAPI *pfn_i64)(const PROPVARIANT *, LONGLONG *);
    typedef HRESULT (WINAPI *pfn_u64)(const PROPVARIANT *, ULONGLONG *);
    pfn_i32 pI32 = (pfn_i32)GetProcAddress(hp, "PropVariantToInt32");
    pfn_u32 pU32 = (pfn_u32)GetProcAddress(hp, "PropVariantToUInt32");
    pfn_i64 pI64 = (pfn_i64)GetProcAddress(hp, "PropVariantToInt64");
    pfn_u64 pU64 = (pfn_u64)GetProcAddress(hp, "PropVariantToUInt64");
    CHECK(pI32 && pU32 && pI64 && pU64, "GetProcAddress(PropVariantTo*)");
    if (!pI32 || !pU32 || !pI64 || !pU64) return;

    PROPVARIANT pv;
    LONG i32 = 0; ULONG u32 = 0; LONGLONG i64 = 0; ULONGLONG u64 = 0;
    HRESULT hr;

    /* Fast-path scalars + XMM6-15 preservation */
    memset(&pv, 0, sizeof pv); pv.vt = VT_I4; pv.lVal = -12345;
    XMM_CHECK("PV->Int32", hr = pI32(&pv, &i32));
    CHECK(hr == S_OK && i32 == -12345, "VT_I4 -> i32 hr=0x%08lx val=%ld", (unsigned long)hr, i32);
    XMM_CHECK("PV->Int64", hr = pI64(&pv, &i64));
    CHECK(hr == S_OK && i64 == -12345, "VT_I4 -> i64");
    XMM_CHECK("PV->UInt32 neg", hr = pU32(&pv, &u32));
    CHECK(hr == (HRESULT)0x80070216L, "neg VT_I4 -> u32 overflow hr=0x%08lx", (unsigned long)hr);

    memset(&pv, 0, sizeof pv); pv.vt = VT_UI8; pv.uhVal.QuadPart = 0xFFFFFFFFFFFFFFFFULL;
    XMM_CHECK("PV->UInt64 max", hr = pU64(&pv, &u64));
    CHECK(hr == S_OK && u64 == 0xFFFFFFFFFFFFFFFFULL, "VT_UI8 max -> u64");
    XMM_CHECK("PV->Int64 big", hr = pI64(&pv, &i64));
    CHECK(hr == (HRESULT)0x80070216L, "VT_UI8 max -> i64 overflow hr=0x%08lx", (unsigned long)hr);
    XMM_CHECK("PV->UInt32 big", hr = pU32(&pv, &u32));
    CHECK(hr == (HRESULT)0x80070216L, "VT_UI8 max -> u32 overflow hr=0x%08lx", (unsigned long)hr);

    memset(&pv, 0, sizeof pv); pv.vt = VT_UI4; pv.ulVal = 0x80000000u;
    CHECK(pU32(&pv, &u32) == S_OK && u32 == 0x80000000u, "VT_UI4 0x80000000 -> u32");
    CHECK(pI32(&pv, &i32) == (HRESULT)0x80070216L, "VT_UI4 0x80000000 -> i32 overflow");

    /* Slow path: VT_R8 banker's rounding */
    memset(&pv, 0, sizeof pv); pv.vt = VT_R8; pv.dblVal = 2.5;
    CHECK(pI32(&pv, &i32) == S_OK && i32 == 2, "banker 2.5 -> %ld", i32);
    pv.dblVal = 3.5;
    CHECK(pI32(&pv, &i32) == S_OK && i32 == 4, "banker 3.5 -> %ld", i32);

    /* Slow path: VT_LPWSTR decimal, hex, UINT64_MAX, bad string, overflow */
    memset(&pv, 0, sizeof pv); pv.vt = VT_LPWSTR; pv.pwszVal = (LPWSTR)L"-42";
    CHECK(pI32(&pv, &i32) == S_OK && i32 == -42, "str -42 -> %ld", i32);
    CHECK(pU32(&pv, &u32) == (HRESULT)0x80070216L, "str -42 -> u32 overflow");
    pv.pwszVal = (LPWSTR)L"0x100";
    CHECK(pU32(&pv, &u32) == S_OK && u32 == 256u, "str 0x100 -> %lu", u32);
    pv.pwszVal = (LPWSTR)L"18446744073709551615";
    CHECK(pU64(&pv, &u64) == S_OK && u64 == 0xFFFFFFFFFFFFFFFFULL, "str UINT64_MAX -> u64");
    CHECK(pI64(&pv, &i64) == (HRESULT)0x80070216L, "str UINT64_MAX -> i64 overflow");
    pv.pwszVal = (LPWSTR)L"notanumber";
    CHECK(pI64(&pv, &i64) == (HRESULT)0x80028ca0L, "str bad -> TYPE_E_TYPEMISMATCH");

    /* Slow path: 1-element VT_VECTOR | VT_UI4 */
    ULONG vec_elem = 1234u;
    memset(&pv, 0, sizeof pv);
    pv.vt = VT_VECTOR | VT_UI4;
    pv.caul.cElems = 1;
    pv.caul.pElems = &vec_elem;
    CHECK(pU32(&pv, &u32) == S_OK && u32 == 1234u, "1-elem vector -> u32");
    pv.caul.cElems = 2;
    CHECK(pU32(&pv, &u32) == (HRESULT)0x80028ca0L, "2-elem vector -> TYPE_E_TYPEMISMATCH");

    /* Invalid args */
    CHECK(pI32(NULL, &i32) == E_INVALIDARG, "NULL p");
    CHECK(pI32(&pv, NULL) == E_INVALIDARG, "NULL out");
}

/* =========================================================================
 * 3. H71-PRF-07: combase!WindowsStringHasEmbeddedNull
 * ========================================================================= */
typedef void *HSTRING_;
static void test_hstring_embedded_null(void)
{
    HMODULE hc = LoadLibraryA("combase.dll");
    CHECK(hc != NULL, "LoadLibrary(combase.dll)");
    if (!hc) return;
    typedef HRESULT (WINAPI *pfn_Create)(const WCHAR *, UINT32, HSTRING_ *);
    typedef HRESULT (WINAPI *pfn_Delete)(HSTRING_);
    typedef HRESULT (WINAPI *pfn_HasNull)(HSTRING_, BOOL *);
    pfn_Create pCreate = (pfn_Create)GetProcAddress(hc, "WindowsCreateString");
    pfn_Delete pDelete = (pfn_Delete)GetProcAddress(hc, "WindowsDeleteString");
    pfn_HasNull pHasNull = (pfn_HasNull)GetProcAddress(hc, "WindowsStringHasEmbeddedNull");
    CHECK(pCreate && pDelete && pHasNull, "GetProcAddress(Windows*String*)");
    if (!pCreate || !pDelete || !pHasNull) return;

    BOOL has = TRUE;
    HRESULT hr;
    XMM_CHECK("HasNull NULL", hr = pHasNull(NULL, &has));
    CHECK(hr == S_OK && has == FALSE, "NULL hstring hr=0x%08lx has=%d", (unsigned long)hr, has);

    HSTRING_ h1 = NULL, h2 = NULL;
    CHECK(pCreate(L"hello", 5, &h1) == S_OK && h1 != NULL, "Create clean");
    has = TRUE;
    XMM_CHECK("HasNull clean", hr = pHasNull(h1, &has));
    CHECK(hr == S_OK && has == FALSE, "clean hstring hr=0x%08lx has=%d", (unsigned long)hr, has);

    static const WCHAR with_nul[5] = { L'a', L'b', 0, L'c', L'd' };
    CHECK(pCreate(with_nul, 5, &h2) == S_OK && h2 != NULL, "Create embedded nul");
    has = FALSE;
    XMM_CHECK("HasNull embedded", hr = pHasNull(h2, &has));
    CHECK(hr == S_OK && has == TRUE, "embedded nul hr=0x%08lx has=%d", (unsigned long)hr, has);

    CHECK(pHasNull(h1, NULL) == E_INVALIDARG, "NULL out -> E_INVALIDARG");
    if (g_noaccess) {
        CHECK(pHasNull((HSTRING_)g_noaccess, &has) == E_INVALIDARG, "bad hstring -> E_INVALIDARG");
        CHECK(pHasNull(h1, (BOOL *)g_noaccess) == E_INVALIDARG, "bad out -> E_INVALIDARG");
    }

    pDelete(h1);
    pDelete(h2);
}

/* =========================================================================
 * 4. H71-PRF-09 (Part 2): DSoundCapture & FullDuplex non-final / final Release
 * ========================================================================= */
static const GUID MY_IID_IDirectSoundCapture = { 0xb0210781, 0x89cd, 0x11d0, { 0xaf, 0x08, 0x00, 0xa0, 0xc9, 0x25, 0xcd, 0x16 } };
static const GUID MY_CLSID_DirectSoundCapture8 = { 0xe4bcac13, 0x7f99, 0x4908, { 0x9a, 0x8e, 0x74, 0xe3, 0xbf, 0x24, 0xb6, 0xe1 } };
static const GUID MY_IID_IDirectSoundFullDuplex = { 0xedcb4c7a, 0xdaab, 0x4216, { 0xa4, 0x2e, 0x6c, 0x50, 0x59, 0x6d, 0xdc, 0x1d } };
static const GUID MY_CLSID_DirectSoundFullDuplex = { 0xfea4300c, 0x7959, 0x4147, { 0xb2, 0x6a, 0x23, 0x77, 0xb9, 0xe7, 0xa9, 0x1d } };

static void test_dsound_capture_and_duplex(void)
{
    /* DSoundCapture via CoCreateInstance(CLSID_DirectSoundCapture8) works even under TITANIA_AUDIO=null */
    IDirectSoundCapture *dsc = NULL;
    HRESULT hr = CoCreateInstance(&MY_CLSID_DirectSoundCapture8, NULL, CLSCTX_INPROC_SERVER,
                                  &MY_IID_IDirectSoundCapture, (void **)&dsc);
    CHECK(hr == S_OK && dsc != NULL, "CoCreateInstance(DSoundCapture8) hr=0x%08lx", (unsigned long)hr);
    if (dsc) {
        ULONG r1 = 0, r2 = 0, r3 = 0;
        XMM_CHECK("DSC::AddRef", r1 = IDirectSoundCapture_AddRef(dsc));
        CHECK(r1 == 2, "DSC AddRef=%lu", r1);
        XMM_CHECK("DSC::Release non-final", r2 = IDirectSoundCapture_Release(dsc));
        CHECK(r2 == 1, "DSC non-final Release=%lu", r2);
        XMM_CHECK("DSC::Release final", r3 = IDirectSoundCapture_Release(dsc));
        CHECK(r3 == 0, "DSC final Release=%lu", r3);
    }

    /* FullDuplex via CoCreateInstance(CLSID_DirectSoundFullDuplex) */
    IDirectSoundFullDuplex *fd = NULL;
    hr = CoCreateInstance(&MY_CLSID_DirectSoundFullDuplex, NULL, CLSCTX_INPROC_SERVER,
                          &MY_IID_IDirectSoundFullDuplex, (void **)&fd);
    CHECK(hr == S_OK && fd != NULL, "CoCreateInstance(FullDuplex) hr=0x%08lx", (unsigned long)hr);
    if (fd) {
        ULONG r1 = 0, r2 = 0, r3 = 0;
        IUnknown *unk = NULL;
        CHECK(IDirectSoundFullDuplex_QueryInterface(fd, &IID_IUnknown, (void **)&unk) == S_OK && unk != NULL, "FullDuplex QI IUnknown");
        XMM_CHECK("FD::AddRef", r1 = IDirectSoundFullDuplex_AddRef(fd));
        CHECK(r1 == 2, "FD AddRef=%lu", r1);
        XMM_CHECK("FD::Release non-final", r2 = IDirectSoundFullDuplex_Release(fd));
        CHECK(r2 == 1, "FD non-final Release=%lu", r2);
        /* Drop FD iface while IUnknown keeps FullDuplex alive, then drop IUnknown */
        XMM_CHECK("FD::Release iface->0", r3 = IDirectSoundFullDuplex_Release(fd));
        CHECK(r3 == 0, "FD Release iface->0=%lu", r3);
        if (unk) {
            ULONG ur = unk->lpVtbl->Release(unk);
            CHECK(ur == 0, "FD unk final Release=%lu", ur);
        }
    }
}

/* =========================================================================
 * 5. H71-PRF-03: CoLockObjectExternal & RoGetActivationFactory drain retired MTA drops
 * ========================================================================= */
typedef struct MtaTestCF {
    const IClassFactoryVtbl *lpVtbl;
    volatile LONG refs;
    volatile LONG rel_calls;
} MtaTestCF;

static HRESULT WINAPI mcf_qi(IClassFactory *self, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IClassFactory)) {
        *ppv = self;
        self->lpVtbl->AddRef(self);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mcf_addref(IClassFactory *self) { return (ULONG)InterlockedIncrement(&((MtaTestCF *)self)->refs); }
static ULONG WINAPI mcf_release(IClassFactory *self)
{
    MtaTestCF *c = (MtaTestCF *)self;
    InterlockedIncrement(&c->rel_calls);
    return (ULONG)InterlockedDecrement(&c->refs);
}
static HRESULT WINAPI mcf_create(IClassFactory *s, IUnknown *o, REFIID r, void **p) { (void)s; (void)o; (void)r; if (p) *p = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mcf_lock(IClassFactory *s, BOOL l) { (void)s; (void)l; return S_OK; }
static const IClassFactoryVtbl g_mcf_vtbl = { mcf_qi, mcf_addref, mcf_release, mcf_create, mcf_lock };

typedef struct MtaArg {
    GUID clsid;
    MtaTestCF *cf;
    HANDLE ev_ready;
    HRESULT hr_reg;
} MtaArg;

static DWORD WINAPI mta_worker(void *p)
{
    MtaArg *a = (MtaArg *)p;
    DWORD cookie = 0;
    if (SUCCEEDED(CoInitializeEx(NULL, COINIT_MULTITHREADED))) {
        a->hr_reg = CoRegisterClassObject(&a->clsid, (IUnknown *)a->cf, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &cookie);
    }
    SetEvent(a->ev_ready);
    Sleep(60000);
    return 0;
}

static void spawn_and_kill_mta_reg(MtaTestCF *cf, const GUID *clsid)
{
    MtaArg arg;
    memset(&arg, 0, sizeof arg);
    arg.clsid = *clsid;
    arg.cf = cf;
    arg.ev_ready = CreateEventA(NULL, TRUE, FALSE, NULL);
    arg.hr_reg = E_FAIL;
    HANDLE th = CreateThread(NULL, 0, mta_worker, &arg, 0, NULL);
    CHECK(th != NULL && arg.ev_ready != NULL, "CreateThread mta_worker");
    if (th && arg.ev_ready) {
        CHECK(WaitForSingleObject(arg.ev_ready, 10000) == WAIT_OBJECT_0, "mta_worker ready");
        CHECK(arg.hr_reg == S_OK, "mta CoRegisterClassObject hr=0x%08lx", (unsigned long)arg.hr_reg);
        CHECK(TerminateThread(th, 0) != FALSE, "TerminateThread mta_worker");
        CHECK(WaitForSingleObject(th, 10000) == WAIT_OBJECT_0, "mta_worker exited");
    }
    if (th) CloseHandle(th);
    if (arg.ev_ready) CloseHandle(arg.ev_ready);
}

static void test_com_winrt_retire_drains(void)
{
    static const GUID k_clsid_1 = { 0x71030001, 0x1111, 0x4222, { 0x80, 1, 2, 3, 4, 5, 6, 1 } };
    static const GUID k_clsid_2 = { 0x71030002, 0x1111, 0x4222, { 0x80, 1, 2, 3, 4, 5, 6, 2 } };

    /* 1. CoLockObjectExternal fast path (0 retired) + slow path (drains retired MTA drop) */
    DummyUnk lock_obj = { &g_du_vtbl, 1, 0 };
    HRESULT hr;
    XMM_CHECK("CoLockObjectExternal(TRUE)", hr = CoLockObjectExternal((IUnknown *)&lock_obj, TRUE, TRUE));
    CHECK(hr == S_OK, "CoLockObjectExternal(TRUE) hr=0x%08lx", (unsigned long)hr);
    XMM_CHECK("CoLockObjectExternal(FALSE)", hr = CoLockObjectExternal((IUnknown *)&lock_obj, FALSE, TRUE));
    CHECK(hr == S_OK, "CoLockObjectExternal(FALSE) hr=0x%08lx", (unsigned long)hr);

    MtaTestCF cf1 = { &g_mcf_vtbl, 1, 0 };
    spawn_and_kill_mta_reg(&cf1, &k_clsid_1);
    CHECK(cf1.refs >= 2 && cf1.rel_calls == 0, "before CoLockObjectExternal drain: refs=%ld rel=%ld", cf1.refs, cf1.rel_calls);
    hr = CoLockObjectExternal((IUnknown *)&lock_obj, TRUE, TRUE);
    CHECK(hr == S_OK, "CoLockObjectExternal drain hr=0x%08lx", (unsigned long)hr);
    CoLockObjectExternal((IUnknown *)&lock_obj, FALSE, TRUE);
    CHECK(cf1.rel_calls >= 1 && cf1.refs == 1, "CoLockObjectExternal drained MTA drop: refs=%ld rel=%ld", cf1.refs, cf1.rel_calls);

    /* 2. RoGetActivationFactory fast path + slow path (drains retired MTA drop) */
    HMODULE hc = LoadLibraryA("combase.dll");
    typedef HRESULT (WINAPI *pfn_Create)(const WCHAR *, UINT32, HSTRING_ *);
    typedef HRESULT (WINAPI *pfn_Delete)(HSTRING_);
    typedef HRESULT (WINAPI *pfn_RoGetAF)(HSTRING_, REFIID, void **);
    pfn_Create pCreate = hc ? (pfn_Create)GetProcAddress(hc, "WindowsCreateString") : NULL;
    pfn_Delete pDelete = hc ? (pfn_Delete)GetProcAddress(hc, "WindowsDeleteString") : NULL;
    pfn_RoGetAF pRoGetAF = hc ? (pfn_RoGetAF)GetProcAddress(hc, "RoGetActivationFactory") : NULL;
    CHECK(pCreate && pDelete && pRoGetAF, "GetProcAddress(RoGetActivationFactory)");
    if (pCreate && pDelete && pRoGetAF) {
        HSTRING_ hcls = NULL;
        CHECK(pCreate(L"Titania.NonExistent.Perf1.TestClass", 35, &hcls) == S_OK && hcls != NULL, "Create HSTRING");
        void *af = NULL;
        /* Drain retired MTA drop BEFORE this STA thread acquires ro_mta_ref via RoGetActivationFactory */
        MtaTestCF cf2 = { &g_mcf_vtbl, 1, 0 };
        spawn_and_kill_mta_reg(&cf2, &k_clsid_2);
        CHECK(cf2.refs >= 2 && cf2.rel_calls == 0, "before RoGetAF drain: refs=%ld rel=%ld", cf2.refs, cf2.rel_calls);
        hr = pRoGetAF(hcls, &IID_IUnknown, &af);
        CHECK(hr == REGDB_E_CLASSNOTREG && af == NULL, "RoGetAF drain hr=0x%08lx", (unsigned long)hr);
        CHECK(cf2.rel_calls >= 1 && cf2.refs == 1, "RoGetAF drained MTA drop: refs=%ld rel=%ld", cf2.refs, cf2.rel_calls);

        /* Fast path (0 retired) with XMM6-15 preservation */
        XMM_CHECK("RoGetActivationFactory fast", hr = pRoGetAF(hcls, &IID_IUnknown, &af));
        CHECK(hr == REGDB_E_CLASSNOTREG && af == NULL, "RoGetAF unknown hr=0x%08lx", (unsigned long)hr);
        pDelete(hcls);
    }
}

/* =========================================================================
 * 6. H71-PRF-02: IMM32 basic window / IME context & messages
 * ========================================================================= */
#define MY_SCS_SETSTR 9
#define MY_GCS_COMPSTR 8

static LRESULT CALLBACK imm_test_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static void test_imm_basic(void)
{
    HMODULE hi = LoadLibraryA("imm32.dll");
    CHECK(hi != NULL, "LoadLibrary(imm32.dll)");
    if (!hi) return;
    typedef HANDLE (WINAPI *pfn_GetCtx)(HWND);
    typedef BOOL   (WINAPI *pfn_RelCtx)(HWND, HANDLE);
    typedef BOOL   (WINAPI *pfn_SetOpen)(HANDLE, BOOL);
    typedef BOOL   (WINAPI *pfn_GetOpen)(HANDLE);
    typedef BOOL   (WINAPI *pfn_SetCompW)(HANDLE, DWORD, const void *, DWORD, const void *, DWORD);
    typedef LONG   (WINAPI *pfn_GetCompW)(HANDLE, DWORD, void *, DWORD);
    pfn_GetCtx pGetCtx = (pfn_GetCtx)GetProcAddress(hi, "ImmGetContext");
    pfn_RelCtx pRelCtx = (pfn_RelCtx)GetProcAddress(hi, "ImmReleaseContext");
    pfn_SetOpen pSetOpen = (pfn_SetOpen)GetProcAddress(hi, "ImmSetOpenStatus");
    pfn_GetOpen pGetOpen = (pfn_GetOpen)GetProcAddress(hi, "ImmGetOpenStatus");
    pfn_SetCompW pSetCompW = (pfn_SetCompW)GetProcAddress(hi, "ImmSetCompositionStringW");
    pfn_GetCompW pGetCompW = (pfn_GetCompW)GetProcAddress(hi, "ImmGetCompositionStringW");
    CHECK(pGetCtx && pRelCtx && pSetOpen && pGetOpen && pSetCompW && pGetCompW, "GetProcAddress(imm32)");
    if (!pGetCtx || !pRelCtx || !pSetOpen || !pGetOpen || !pSetCompW || !pGetCompW) return;

    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = imm_test_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H71Perf1ImmTestWnd";
    RegisterClassW(&wc);

    HWND hwnd = CreateWindowExW(0, wc.lpszClassName, L"imm", WS_OVERLAPPEDWINDOW,
                                0, 0, 120, 80, NULL, NULL, wc.hInstance, NULL);
    CHECK(hwnd != NULL, "CreateWindowExW for IMM");
    if (!hwnd) return;

    HANDLE himc = pGetCtx(hwnd);
    CHECK(himc != NULL, "ImmGetContext");
    if (himc) {
        CHECK(pSetOpen(himc, TRUE) != FALSE, "ImmSetOpenStatus(TRUE)");
        CHECK(pGetOpen(himc) != FALSE, "ImmGetOpenStatus == TRUE");
        static const WCHAR sample[] = L"abc";
        CHECK(pSetCompW(himc, MY_SCS_SETSTR, sample, 3 * sizeof(WCHAR), NULL, 0) != FALSE, "ImmSetCompositionStringW");
        WCHAR buf[16];
        memset(buf, 0, sizeof buf);
        LONG bytes = pGetCompW(himc, MY_GCS_COMPSTR, buf, sizeof buf);
        CHECK(bytes == (LONG)(3 * sizeof(WCHAR)) && memcmp(buf, sample, 3 * sizeof(WCHAR)) == 0,
              "ImmGetCompositionStringW bytes=%ld", bytes);
        CHECK(pSetOpen(himc, FALSE) != FALSE, "ImmSetOpenStatus(FALSE)");
        CHECK(pGetOpen(himc) == FALSE, "ImmGetOpenStatus == FALSE");
        /* Exercise WM_IME_SETCONTEXT / WM_IME_NOTIFY through DefWindowProcW */
        SendMessageW(hwnd, 0x0281 /* WM_IME_SETCONTEXT */, TRUE, 0);
        SendMessageW(hwnd, 0x0282 /* WM_IME_NOTIFY */, 2 /* IMN_OPENSTATUSWINDOW */, 0);
        CHECK(pRelCtx(hwnd, himc) != FALSE, "ImmReleaseContext");
    }
    DestroyWindow(hwnd);
}

int main(void)
{
    g_noaccess = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED) == S_OK, "CoInitializeEx(STA)");

    test_mf_attr_scalars();
    test_propvariant_to_int();
    test_hstring_embedded_null();
    test_dsound_capture_and_duplex();
    test_com_winrt_retire_drains();
    test_imm_basic();

    CoUninitialize();
    if (g_noaccess) VirtualFree(g_noaccess, 0, MEM_RELEASE);

    if (g_fails != 0) {
        fprintf(stderr, "TEST_H71_P1_PERF1_1440 FAILED (%ld/%ld checks failed)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H71_P1_PERF1_1440 OK (%ld checks)\n", g_checks);
    return 0;
}
