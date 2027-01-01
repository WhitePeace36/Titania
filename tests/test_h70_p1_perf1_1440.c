/*
 * Focused dual-arch regression test for Bug Hunt 70 Domain-3 performance fixes:
 *   H70-PRF-01: IMFAttributes GetBlobSize/GetStringLength/GetBlob/GetString (0-alloc fast path,
 *               <=512 B stack copy + >512 B heap fallback, error/probe parity, 0-spill XMM6-15)
 *   H70-PRF-02: MsgWaitForMultipleObjects/Ex/WaitMessage MsgWaitOwner lock-free pool reuse,
 *               >64 concurrent dynamic fallback (no artificial cap), and TerminateThread unwind
 *   H70-PRF-03: DirectDraw GetScanLine/GetVerticalBlankStatus & SurfIface::IsLost (0-spill + parity)
 *   H70-PRF-04: User32 GetSystemMetrics display metrics & WM_TIMER call_timer_in_ctx fast path
 *   H70-PRF-08: DirectWrite dw_addref_raw/dw_release_raw (guest drawing effect) &
 *               FontFace/FaceRefTearOff::QueryInterface (0-spill + error parity)
 *   H70-PRF-10: d2d1 Multithread::QI, mfplat Sample/TrackedIface/MFPropertyStore::QI,
 *               oleaut32 GetErrorInfo (0-spill + behavioral parity)
 *   P3 bonus:   dcomp Device::Create*Transform* & SwapChain/dcomp_copy_in (when available)
 */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <initguid.h>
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
static void *g_readonly = NULL;

/* =========================================================================
 * 1. H70-PRF-01: IMFAttributes GetBlobSize/GetStringLength/GetBlob/GetString
 *    + H70-PRF-10: mfplat Sample/TrackedIface/MFPropertyStore QueryInterface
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
    void   *GetUINT64;
    void   *GetDouble;
    void   *GetGUID;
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
    void   *SetUINT64;
    void   *SetDouble;
    void   *SetGUID;
    HRESULT (WINAPI *SetString)(IMFAttributes_t *, REFGUID, const WCHAR *);
    HRESULT (WINAPI *SetBlob)(IMFAttributes_t *, REFGUID, const BYTE *, UINT32);
    void   *SetUnknown;
    void   *LockStore;
    void   *UnlockStore;
    HRESULT (WINAPI *GetCount)(IMFAttributes_t *, UINT32 *);
} IMFAttributesVtbl_t;
struct IMFAttributes_t { const IMFAttributesVtbl_t *lpVtbl; };

#define MF_E_ATTRIBUTENOTFOUND_    ((HRESULT)0xC00D36E6L)
#define MF_E_INVALIDTYPE_          ((HRESULT)0xC00D36BDL)
#define E_NOT_SUFFICIENT_BUFFER_   ((HRESULT)0x8007007AL)

static const GUID k_mf_s_empty = { 0x70010001, 0x1111, 0x2222, { 1, 0, 0, 0, 0, 0, 0, 1 } };
static const GUID k_mf_s_short = { 0x70010002, 0x1111, 0x2222, { 1, 0, 0, 0, 0, 0, 0, 2 } };
static const GUID k_mf_s_exact = { 0x70010003, 0x1111, 0x2222, { 1, 0, 0, 0, 0, 0, 0, 3 } };
static const GUID k_mf_s_large = { 0x70010004, 0x1111, 0x2222, { 1, 0, 0, 0, 0, 0, 0, 4 } };
static const GUID k_mf_b_zero  = { 0x70010005, 0x1111, 0x2222, { 1, 0, 0, 0, 0, 0, 0, 5 } };
static const GUID k_mf_b_short = { 0x70010006, 0x1111, 0x2222, { 1, 0, 0, 0, 0, 0, 0, 6 } };
static const GUID k_mf_b_exact = { 0x70010007, 0x1111, 0x2222, { 1, 0, 0, 0, 0, 0, 0, 7 } };
static const GUID k_mf_b_large = { 0x70010008, 0x1111, 0x2222, { 1, 0, 0, 0, 0, 0, 0, 8 } };
static const GUID k_mf_u32     = { 0x70010009, 0x1111, 0x2222, { 1, 0, 0, 0, 0, 0, 0, 9 } };
static const GUID k_mf_miss    = { 0x70010099, 0x1111, 0x2222, { 1, 0, 0, 0, 0, 0, 0, 9 } };

static const GUID k_IID_IMFAttributes    = { 0x2cd2d921, 0xc447, 0x44a7, { 0xa1, 0x3c, 0x4a, 0xda, 0xbf, 0xc2, 0x47, 0xe3 } };
static const GUID k_IID_IMFSample        = { 0xc40a00f2, 0xb93a, 0x4d80, { 0xae, 0x8c, 0x5a, 0x1c, 0x63, 0x4f, 0x58, 0xe4 } };
static const GUID k_IID_IMFTrackedSample = { 0x245bf8e9, 0x0755, 0x40f7, { 0x88, 0xa5, 0xae, 0x0f, 0x18, 0xd5, 0x5e, 0x17 } };
static const GUID k_IID_IPropertyStore   = { 0x886d8eeb, 0x8cf2, 0x4446, { 0x8d, 0x02, 0xcd, 0xba, 0x1d, 0xbd, 0xcf, 0x99 } };
static const GUID k_IID_Bogus            = { 0xdead7070, 0xbeef, 0xcafe, { 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0 } };

static void test_h70_prf01_mf_attr_and_qi(void)
{
    HMODULE hmf = LoadLibraryA("mfplat.dll");
    CHECK(hmf != NULL, "LoadLibrary mfplat.dll");
    if (!hmf) return;

    typedef HRESULT (WINAPI *pfn_create_attr)(IMFAttributes_t **, UINT32);
    typedef HRESULT (WINAPI *pfn_create_sample)(IMFAttributes_t **);
    typedef HRESULT (WINAPI *pfn_create_mt)(IMFAttributes_t **);
    typedef HRESULT (WINAPI *pfn_create_tracked)(IUnknown **);
    typedef HRESULT (WINAPI *pfn_create_ps)(IUnknown **);

    pfn_create_attr    pAttr    = (pfn_create_attr)(void *)GetProcAddress(hmf, "MFCreateAttributes");
    pfn_create_sample  pSample  = (pfn_create_sample)(void *)GetProcAddress(hmf, "MFCreateSample");
    pfn_create_mt      pMT      = (pfn_create_mt)(void *)GetProcAddress(hmf, "MFCreateMediaType");
    pfn_create_tracked pTracked = (pfn_create_tracked)(void *)GetProcAddress(hmf, "MFCreateTrackedSample");
    pfn_create_ps      pPS      = (pfn_create_ps)(void *)GetProcAddress(hmf, "CreatePropertyStore");
    CHECK(pAttr && pSample && pMT && pTracked, "mfplat exports");
    if (!pAttr || !pSample || !pMT || !pTracked) return;

    WCHAR s_exact[256];
    for (int i = 0; i < 255; i++) s_exact[i] = (WCHAR)(L'A' + (i % 26));
    s_exact[255] = 0;

    WCHAR s_large[601];
    for (int i = 0; i < 600; i++) s_large[i] = (WCHAR)(L'a' + (i % 26));
    s_large[600] = 0;

    BYTE b_short[17];
    BYTE b_exact[512];
    BYTE b_large[4096];
    for (int i = 0; i < 17; i++)   b_short[i] = (BYTE)(i * 7 + 3);
    for (int i = 0; i < 512; i++)  b_exact[i] = (BYTE)((i * 13 + 5) & 0xFF);
    for (int i = 0; i < 4096; i++) b_large[i] = (BYTE)((i * 29 + 11) & 0xFF);

    IMFAttributes_t *objs[3] = { NULL, NULL, NULL };
    CHECK(pAttr(&objs[0], 8) == S_OK && objs[0], "MFCreateAttributes");
    CHECK(pSample(&objs[1]) == S_OK && objs[1], "MFCreateSample");
    CHECK(pMT(&objs[2]) == S_OK && objs[2], "MFCreateMediaType");

    for (int idx = 0; idx < 3; idx++) {
        IMFAttributes_t *a = objs[idx];
        if (!a) continue;
        CHECK(a->lpVtbl->SetString(a, &k_mf_s_empty, L"") == S_OK, "SetString empty");
        CHECK(a->lpVtbl->SetString(a, &k_mf_s_short, L"Hello H70") == S_OK, "SetString short");
        CHECK(a->lpVtbl->SetString(a, &k_mf_s_exact, s_exact) == S_OK, "SetString exact512");
        CHECK(a->lpVtbl->SetString(a, &k_mf_s_large, s_large) == S_OK, "SetString large");
        CHECK(a->lpVtbl->SetBlob(a, &k_mf_b_zero, b_short, 0) == S_OK, "SetBlob 0");
        CHECK(a->lpVtbl->SetBlob(a, &k_mf_b_short, b_short, sizeof(b_short)) == S_OK, "SetBlob short");
        CHECK(a->lpVtbl->SetBlob(a, &k_mf_b_exact, b_exact, sizeof(b_exact)) == S_OK, "SetBlob exact512");
        CHECK(a->lpVtbl->SetBlob(a, &k_mf_b_large, b_large, sizeof(b_large)) == S_OK, "SetBlob large");
        CHECK(a->lpVtbl->SetUINT32(a, &k_mf_u32, 42) == S_OK, "SetUINT32");

        HRESULT hr;
        UINT32 len = 999;

        /* GetStringLength */
        XMM_CHECK("GetStringLength empty", hr = a->lpVtbl->GetStringLength(a, &k_mf_s_empty, &len));
        CHECK(hr == S_OK && len == 0, "GetStringLength empty hr=%#lx len=%u", (unsigned long)hr, len);
        XMM_CHECK("GetStringLength short", hr = a->lpVtbl->GetStringLength(a, &k_mf_s_short, &len));
        CHECK(hr == S_OK && len == 9, "GetStringLength short hr=%#lx len=%u", (unsigned long)hr, len);
        XMM_CHECK("GetStringLength large", hr = a->lpVtbl->GetStringLength(a, &k_mf_s_large, &len));
        CHECK(hr == S_OK && len == 600, "GetStringLength large hr=%#lx len=%u", (unsigned long)hr, len);
        CHECK(a->lpVtbl->GetStringLength(a, &k_mf_s_short, NULL) == S_OK, "GetStringLength NULL out");
        CHECK(a->lpVtbl->GetStringLength(a, &k_mf_miss, &len) == MF_E_ATTRIBUTENOTFOUND_, "GetStringLength miss");
        CHECK(a->lpVtbl->GetStringLength(a, &k_mf_u32, &len) == MF_E_INVALIDTYPE_, "GetStringLength bad type");
        CHECK(a->lpVtbl->GetStringLength(a, (const GUID *)g_noaccess, &len) == E_POINTER, "GetStringLength bad key");
        CHECK(a->lpVtbl->GetStringLength(a, &k_mf_s_short, (UINT32 *)g_readonly) == E_POINTER, "GetStringLength ro out");

        /* GetString small, exact-512B, large (>512B), too-small, error parity */
        WCHAR wbuf[640];
        memset(wbuf, 0xCC, sizeof(wbuf));
        XMM_CHECK("GetString short", hr = a->lpVtbl->GetString(a, &k_mf_s_short, wbuf, 32, &len));
        CHECK(hr == S_OK && len == 9 && wcscmp(wbuf, L"Hello H70") == 0, "GetString short hr=%#lx len=%u", (unsigned long)hr, len);

        memset(wbuf, 0xCC, sizeof(wbuf));
        XMM_CHECK("GetString exact512", hr = a->lpVtbl->GetString(a, &k_mf_s_exact, wbuf, 256, &len));
        CHECK(hr == S_OK && len == 255 && memcmp(wbuf, s_exact, sizeof(s_exact)) == 0, "GetString exact512 hr=%#lx len=%u", (unsigned long)hr, len);

        memset(wbuf, 0xCC, sizeof(wbuf));
        XMM_CHECK("GetString large", hr = a->lpVtbl->GetString(a, &k_mf_s_large, wbuf, 601, &len));
        CHECK(hr == S_OK && len == 600 && memcmp(wbuf, s_large, sizeof(s_large)) == 0, "GetString large hr=%#lx len=%u", (unsigned long)hr, len);

        len = 0;
        XMM_CHECK("GetString too small", hr = a->lpVtbl->GetString(a, &k_mf_s_large, wbuf, 600, &len));
        CHECK(hr == E_NOT_SUFFICIENT_BUFFER_ && len == 600, "GetString too small hr=%#lx len=%u", (unsigned long)hr, len);
        len = 0;
        CHECK(a->lpVtbl->GetString(a, &k_mf_s_short, NULL, 100, &len) == E_NOT_SUFFICIENT_BUFFER_ && len == 9, "GetString NULL buf");
        CHECK(a->lpVtbl->GetString(a, &k_mf_s_short, wbuf, 32, NULL) == S_OK, "GetString NULL len");
        CHECK(a->lpVtbl->GetString(a, &k_mf_s_short, wbuf, 32, (UINT32 *)g_readonly) == E_POINTER, "GetString ro len");
        CHECK(a->lpVtbl->GetString(a, &k_mf_s_short, (WCHAR *)g_readonly, 32, &len) == E_POINTER, "GetString ro buf");
        CHECK(a->lpVtbl->GetString(a, &k_mf_s_large, (WCHAR *)g_readonly, 601, &len) == E_POINTER, "GetString large ro buf");
        CHECK(a->lpVtbl->GetString(a, &k_mf_miss, wbuf, 32, &len) == MF_E_ATTRIBUTENOTFOUND_, "GetString miss");
        CHECK(a->lpVtbl->GetString(a, &k_mf_b_short, wbuf, 32, &len) == MF_E_INVALIDTYPE_, "GetString bad type");
        CHECK(a->lpVtbl->GetString(a, (const GUID *)g_noaccess, wbuf, 32, &len) == E_POINTER, "GetString bad key");

        /* GetBlobSize */
        XMM_CHECK("GetBlobSize 0", hr = a->lpVtbl->GetBlobSize(a, &k_mf_b_zero, &len));
        CHECK(hr == S_OK && len == 0, "GetBlobSize 0 hr=%#lx len=%u", (unsigned long)hr, len);
        XMM_CHECK("GetBlobSize short", hr = a->lpVtbl->GetBlobSize(a, &k_mf_b_short, &len));
        CHECK(hr == S_OK && len == sizeof(b_short), "GetBlobSize short hr=%#lx len=%u", (unsigned long)hr, len);
        XMM_CHECK("GetBlobSize large", hr = a->lpVtbl->GetBlobSize(a, &k_mf_b_large, &len));
        CHECK(hr == S_OK && len == sizeof(b_large), "GetBlobSize large hr=%#lx len=%u", (unsigned long)hr, len);
        CHECK(a->lpVtbl->GetBlobSize(a, &k_mf_b_short, NULL) == S_OK, "GetBlobSize NULL out");
        CHECK(a->lpVtbl->GetBlobSize(a, &k_mf_miss, &len) == MF_E_ATTRIBUTENOTFOUND_, "GetBlobSize miss");
        CHECK(a->lpVtbl->GetBlobSize(a, &k_mf_s_short, &len) == MF_E_INVALIDTYPE_, "GetBlobSize bad type");
        CHECK(a->lpVtbl->GetBlobSize(a, (const GUID *)g_noaccess, &len) == E_POINTER, "GetBlobSize bad key");
        CHECK(a->lpVtbl->GetBlobSize(a, &k_mf_b_short, (UINT32 *)g_readonly) == E_POINTER, "GetBlobSize ro out");

        /* GetBlob 0, short, exact-512B, large (>512B), too-small, error parity */
        BYTE bbuf[4096];
        memset(bbuf, 0xEE, sizeof(bbuf));
        XMM_CHECK("GetBlob 0", hr = a->lpVtbl->GetBlob(a, &k_mf_b_zero, bbuf, 1, &len));
        CHECK(hr == S_OK && len == 0, "GetBlob 0 hr=%#lx len=%u", (unsigned long)hr, len);
        XMM_CHECK("GetBlob short", hr = a->lpVtbl->GetBlob(a, &k_mf_b_short, bbuf, sizeof(b_short), &len));
        CHECK(hr == S_OK && len == sizeof(b_short) && memcmp(bbuf, b_short, sizeof(b_short)) == 0, "GetBlob short");
        XMM_CHECK("GetBlob exact512", hr = a->lpVtbl->GetBlob(a, &k_mf_b_exact, bbuf, sizeof(b_exact), &len));
        CHECK(hr == S_OK && len == sizeof(b_exact) && memcmp(bbuf, b_exact, sizeof(b_exact)) == 0, "GetBlob exact512");
        XMM_CHECK("GetBlob large", hr = a->lpVtbl->GetBlob(a, &k_mf_b_large, bbuf, sizeof(b_large), &len));
        CHECK(hr == S_OK && len == sizeof(b_large) && memcmp(bbuf, b_large, sizeof(b_large)) == 0, "GetBlob large");
        len = 0;
        XMM_CHECK("GetBlob too small", hr = a->lpVtbl->GetBlob(a, &k_mf_b_large, bbuf, 4095, &len));
        CHECK(hr == E_NOT_SUFFICIENT_BUFFER_ && len == 4096, "GetBlob too small hr=%#lx len=%u", (unsigned long)hr, len);
        len = 0;
        CHECK(a->lpVtbl->GetBlob(a, &k_mf_b_short, NULL, 100, &len) == E_NOT_SUFFICIENT_BUFFER_ && len == sizeof(b_short), "GetBlob NULL buf");
        CHECK(a->lpVtbl->GetBlob(a, &k_mf_b_short, bbuf, sizeof(b_short), NULL) == S_OK, "GetBlob NULL got");
        CHECK(a->lpVtbl->GetBlob(a, &k_mf_b_short, bbuf, sizeof(b_short), (UINT32 *)g_readonly) == E_POINTER, "GetBlob ro got");
        CHECK(a->lpVtbl->GetBlob(a, &k_mf_b_short, (BYTE *)g_readonly, sizeof(b_short), &len) == E_POINTER, "GetBlob ro buf");
        CHECK(a->lpVtbl->GetBlob(a, &k_mf_b_large, (BYTE *)g_readonly, sizeof(b_large), &len) == E_POINTER, "GetBlob large ro buf");
        CHECK(a->lpVtbl->GetBlob(a, &k_mf_miss, bbuf, sizeof(bbuf), &len) == MF_E_ATTRIBUTENOTFOUND_, "GetBlob miss");
        CHECK(a->lpVtbl->GetBlob(a, &k_mf_u32, bbuf, sizeof(bbuf), &len) == MF_E_INVALIDTYPE_, "GetBlob bad type");
        CHECK(a->lpVtbl->GetBlob(a, (const GUID *)g_noaccess, bbuf, sizeof(bbuf), &len) == E_POINTER, "GetBlob bad key");

        a->lpVtbl->Release(a);
    }

    /* H70-PRF-10: Sample::QI, TrackedIface::QI, MFPropertyStore::QI */
    IUnknown *tr = NULL;
    if (pTracked(&tr) == S_OK && tr) {
        void *p = NULL;
        HRESULT hr;
        XMM_CHECK("TrackedIface::QI IMFSample", hr = IUnknown_QueryInterface(tr, &k_IID_IMFSample, &p));
        CHECK(hr == S_OK && p != NULL, "TrackedIface->IMFSample hr=%#lx", (unsigned long)hr);
        if (p) {
            IUnknown *smp = (IUnknown *)p;
            void *p2 = NULL;
            XMM_CHECK("Sample::QI IMFTrackedSample", hr = IUnknown_QueryInterface(smp, &k_IID_IMFTrackedSample, &p2));
            CHECK(hr == S_OK && p2 != NULL, "Sample->IMFTrackedSample hr=%#lx", (unsigned long)hr);
            if (p2) IUnknown_Release((IUnknown *)p2);
            XMM_CHECK("Sample::QI IMFAttributes", hr = IUnknown_QueryInterface(smp, &k_IID_IMFAttributes, &p2));
            CHECK(hr == S_OK && p2 != NULL, "Sample->IMFAttributes hr=%#lx", (unsigned long)hr);
            if (p2) IUnknown_Release((IUnknown *)p2);
            XMM_CHECK("Sample::QI bogus", hr = IUnknown_QueryInterface(smp, &k_IID_Bogus, &p2));
            CHECK(hr == E_NOINTERFACE && p2 == NULL, "Sample->bogus hr=%#lx", (unsigned long)hr);
            CHECK(IUnknown_QueryInterface(smp, &k_IID_IMFSample, NULL) == E_POINTER, "Sample::QI NULL out");
            CHECK(IUnknown_QueryInterface(smp, (const GUID *)g_noaccess, &p2) == E_INVALIDARG, "Sample::QI bad iid");
            IUnknown_Release(smp);
        }
        IUnknown_Release(tr);
    }
    if (pPS) {
        IUnknown *ps = NULL;
        if (pPS(&ps) == S_OK && ps) {
            void *p = NULL;
            HRESULT hr;
            XMM_CHECK("MFPropertyStore::QI IPropertyStore", hr = IUnknown_QueryInterface(ps, &k_IID_IPropertyStore, &p));
            CHECK(hr == S_OK && p != NULL, "MFPropertyStore->IPropertyStore hr=%#lx", (unsigned long)hr);
            if (p) IUnknown_Release((IUnknown *)p);
            XMM_CHECK("MFPropertyStore::QI bogus", hr = IUnknown_QueryInterface(ps, &k_IID_Bogus, &p));
            CHECK(hr == E_NOINTERFACE && p == NULL, "MFPropertyStore->bogus hr=%#lx", (unsigned long)hr);
            CHECK(IUnknown_QueryInterface(ps, &k_IID_IPropertyStore, NULL) == E_POINTER, "MFPropertyStore::QI NULL out");
            IUnknown_Release(ps);
        }
    }
}

/* =========================================================================
 * 2. H70-PRF-02: MsgWaitForMultipleObjects/Ex/WaitMessage MsgWaitOwner pool
 * ========================================================================= */
typedef struct {
    HANDLE ready;
    HANDLE go_ev;
    volatile LONG done;
    DWORD tid;
    DWORD res;
} MwWorker;

static DWORD WINAPI mw_conc_worker(LPVOID arg)
{
    MwWorker *w = (MwWorker *)arg;
    MSG m;
    PeekMessageA(&m, NULL, 0, 0, PM_NOREMOVE);
    w->tid = GetCurrentThreadId();
    SetEvent(w->ready);
    w->res = MsgWaitForMultipleObjectsEx(0, NULL, 5000, QS_POSTMESSAGE, 0);
    InterlockedExchange(&w->done, 1);
    return 0;
}

static DWORD WINAPI mw_term_worker(LPVOID arg)
{
    HANDLE ready = (HANDLE)arg;
    MSG m;
    PeekMessageA(&m, NULL, 0, 0, PM_NOREMOVE);
    SetEvent(ready);
    MsgWaitForMultipleObjectsEx(0, NULL, INFINITE, QS_ALLINPUT, 0);
    return 0;
}

static void test_h70_prf02_msgwait_pool(void)
{
    MSG m;
    PeekMessageA(&m, NULL, 0, 0, PM_NOREMOVE);

    /* Sequential blocking waits: exercise pool pop/push reuse + XMM6-15 */
    for (int i = 0; i < 8; i++) {
        DWORD r;
        XMM_CHECK("MsgWaitForMultipleObjectsEx timeout",
                  r = MsgWaitForMultipleObjectsEx(0, NULL, 1, QS_POSTMESSAGE, 0));
        CHECK(r == WAIT_TIMEOUT, "seq msgwait iter=%d r=%lu", i, (unsigned long)r);
    }

    /* Post message to self and consume via WaitMessage + MsgWaitForMultipleObjects */
    CHECK(PostThreadMessageA(GetCurrentThreadId(), WM_USER + 1, 7, 9), "PostThreadMessage self");
    BOOL wm_ok = FALSE;
    XMM_CHECK("WaitMessage", wm_ok = WaitMessage());
    CHECK(wm_ok == TRUE, "WaitMessage returned %d", wm_ok);
    CHECK(PeekMessageA(&m, NULL, WM_USER + 1, WM_USER + 1, PM_REMOVE) && m.wParam == 7, "PeekMessage after WaitMessage");

    /* 72 concurrent blocking waiters (> MSG_WAIT_POOL_CAP=64) -> exercises dynamic new/delete fallback */
    enum { NCONC = 72 };
    MwWorker *ws = (MwWorker *)calloc(NCONC, sizeof(MwWorker));
    HANDLE *ths = (HANDLE *)calloc(NCONC, sizeof(HANDLE));
    CHECK(ws && ths, "alloc concurrent waiters");
    if (ws && ths) {
        int started = 0;
        for (int i = 0; i < NCONC; i++) {
            ws[i].ready = CreateEventA(NULL, TRUE, FALSE, NULL);
            ths[i] = CreateThread(NULL, 65536, mw_conc_worker, &ws[i], 0, NULL);
            if (ths[i]) started++;
        }
        CHECK(started == NCONC, "started %d/%d waiters", started, NCONC);
        for (int i = 0; i < NCONC; i++) {
            if (ws[i].ready) WaitForSingleObject(ws[i].ready, 5000);
        }
        Sleep(15);
        for (int i = 0; i < NCONC; i++) {
            if (ws[i].tid) PostThreadMessageA(ws[i].tid, WM_USER + 2, (WPARAM)i, 0);
        }
        int woke_ok = 0;
        for (int i = 0; i < NCONC; i++) {
            if (ths[i]) {
                CHECK(WaitForSingleObject(ths[i], 5000) == WAIT_OBJECT_0, "join waiter %d", i);
                CloseHandle(ths[i]);
            }
            if (ws[i].ready) CloseHandle(ws[i].ready);
            if (ws[i].done && ws[i].res == WAIT_OBJECT_0) woke_ok++;
        }
        CHECK(woke_ok == NCONC, "concurrent msgwait woke %d/%d", woke_ok, NCONC);
    }
    free(ws);
    free(ths);

    /* TerminateThread while blocked in MsgWaitForMultipleObjectsEx -> retires & drains into pool */
    for (int i = 0; i < 6; i++) {
        HANDLE ready = CreateEventA(NULL, TRUE, FALSE, NULL);
        HANDLE th = CreateThread(NULL, 65536, mw_term_worker, ready, 0, NULL);
        CHECK(th != NULL, "CreateThread mw_term %d", i);
        if (th) {
            WaitForSingleObject(ready, 3000);
            Sleep(5);
            CHECK(TerminateThread(th, 0x70u), "TerminateThread mw_term %d", i);
            CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "wait terminated mw_term %d", i);
            CloseHandle(th);
        }
        if (ready) CloseHandle(ready);
    }
    /* Follow-up wait drains g_msg_wait_retired into pool and verifies pool integrity */
    DWORD r2 = MsgWaitForMultipleObjectsEx(0, NULL, 1, QS_POSTMESSAGE, 0);
    CHECK(r2 == WAIT_TIMEOUT, "post-terminate msgwait r=%lu", (unsigned long)r2);
}

/* =========================================================================
 * 3. H70-PRF-03: DirectDraw GetScanLine, GetVerticalBlankStatus, Surf::IsLost
 * ========================================================================= */
typedef struct IDD7_t IDD7_t;
typedef struct IDDS7_t IDDS7_t;
typedef struct {
    DWORD dwSize, dwFlags, dwHeight, dwWidth;
    LONG lPitch; DWORD dwBackBufferCount; DWORD dwMipMapCount;
    DWORD dwAlphaBitDepth; DWORD dwReserved; void *lpSurface;
    DWORD ck1[2]; DWORD ck2[2]; DWORD ck3[2]; DWORD ck4[2];
    DWORD ddpf[8];
    DWORD ddsCaps[4];
    DWORD dwTextureStage;
} DDSD2_t;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDD7_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IDD7_t *);
    ULONG   (WINAPI *Release)(IDD7_t *);
    void   *Compact;
    void   *CreateClipper;
    void   *CreatePalette;
    HRESULT (WINAPI *CreateSurface)(IDD7_t *, DDSD2_t *, IDDS7_t **, IUnknown *);
    void   *DuplicateSurface;
    void   *EnumDisplayModes;
    void   *EnumSurfaces;
    void   *FlipToGDISurface;
    void   *GetCaps;
    void   *GetDisplayMode;
    void   *GetFourCCCodes;
    void   *GetGDISurface;
    void   *GetMonitorFrequency;
    HRESULT (WINAPI *GetScanLine)(IDD7_t *, DWORD *);
    HRESULT (WINAPI *GetVerticalBlankStatus)(IDD7_t *, BOOL *);
    void   *Initialize;
    void   *RestoreDisplayMode;
    HRESULT (WINAPI *SetCooperativeLevel)(IDD7_t *, HWND, DWORD);
} IDD7Vtbl_t;
struct IDD7_t { const IDD7Vtbl_t *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDDS7_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IDDS7_t *);
    ULONG   (WINAPI *Release)(IDDS7_t *);
    void   *s3, *s4, *s5, *s6, *s7, *s8, *s9, *s10, *s11, *s12, *s13, *s14, *s15;
    void   *s16, *s17, *s18, *s19, *s20, *s21, *s22, *s23;
    HRESULT (WINAPI *IsLost)(IDDS7_t *);
} IDDS7Vtbl_t;
struct IDDS7_t { const IDDS7Vtbl_t *lpVtbl; };

static const GUID k_IID_IDirectDraw7 = { 0x15e65ec0, 0x3b9c, 0x11d2, { 0xb9, 0x2f, 0x00, 0x60, 0x97, 0x97, 0xea, 0x5b } };
#define DDERR_INVALIDPARAMS_            ((HRESULT)0x80070057L)
#define DDERR_VERTICALBLANKINPROGRESS_  ((HRESULT)0x88760219L)

static void test_h70_prf03_ddraw(void)
{
    HMODULE hdd = LoadLibraryA("ddraw.dll");
    CHECK(hdd != NULL, "LoadLibrary ddraw.dll");
    if (!hdd) return;
    typedef HRESULT (WINAPI *pfn_ddcreate_ex)(GUID *, void **, REFIID, IUnknown *);
    pfn_ddcreate_ex pCreateEx = (pfn_ddcreate_ex)(void *)GetProcAddress(hdd, "DirectDrawCreateEx");
    CHECK(pCreateEx != NULL, "DirectDrawCreateEx export");
    if (!pCreateEx) return;

    IDD7_t *dd = NULL;
    HRESULT hr = pCreateEx(NULL, (void **)&dd, &k_IID_IDirectDraw7, NULL);
    CHECK(hr == S_OK && dd != NULL, "DirectDrawCreateEx hr=%#lx", (unsigned long)hr);
    if (hr != S_OK || !dd) return;

    CHECK(dd->lpVtbl->SetCooperativeLevel(dd, NULL, 8 /* DDSCL_NORMAL */) == S_OK, "DD7::SetCooperativeLevel");

    DWORD line = 0xFFFFFFFFu;
    XMM_CHECK("DD7::GetScanLine", hr = dd->lpVtbl->GetScanLine(dd, &line));
    CHECK(hr == S_OK || hr == DDERR_VERTICALBLANKINPROGRESS_, "GetScanLine hr=%#lx line=%lu", (unsigned long)hr, (unsigned long)line);
    CHECK(dd->lpVtbl->GetScanLine(dd, NULL) == DDERR_INVALIDPARAMS_, "GetScanLine NULL");
    CHECK(dd->lpVtbl->GetScanLine(dd, (DWORD *)g_readonly) == DDERR_INVALIDPARAMS_, "GetScanLine ro");

    BOOL vb = 123;
    XMM_CHECK("DD7::GetVerticalBlankStatus", hr = dd->lpVtbl->GetVerticalBlankStatus(dd, &vb));
    CHECK(hr == S_OK && (vb == TRUE || vb == FALSE), "GetVerticalBlankStatus hr=%#lx vb=%d", (unsigned long)hr, vb);
    CHECK(dd->lpVtbl->GetVerticalBlankStatus(dd, NULL) == DDERR_INVALIDPARAMS_, "GetVerticalBlankStatus NULL");
    CHECK(dd->lpVtbl->GetVerticalBlankStatus(dd, (BOOL *)g_readonly) == DDERR_INVALIDPARAMS_, "GetVerticalBlankStatus ro");

    DDSD2_t sd;
    memset(&sd, 0, sizeof(sd));
    sd.dwSize = sizeof(sd);
    sd.dwFlags = 1 /* DDSD_CAPS */ | 2 /* DDSD_HEIGHT */ | 4 /* DDSD_WIDTH */;
    sd.dwWidth = 64;
    sd.dwHeight = 64;
    sd.ddsCaps[0] = 0x40 /* DDSCAPS_OFFSCREENPLAIN */;
    IDDS7_t *surf = NULL;
    hr = dd->lpVtbl->CreateSurface(dd, &sd, &surf, NULL);
    CHECK(hr == S_OK && surf != NULL, "DD7::CreateSurface hr=%#lx", (unsigned long)hr);
    if (surf) {
        XMM_CHECK("SurfIface::IsLost", hr = surf->lpVtbl->IsLost(surf));
        CHECK(hr == S_OK, "SurfIface::IsLost hr=%#lx", (unsigned long)hr);
        surf->lpVtbl->Release(surf);
    }
    dd->lpVtbl->Release(dd);
}

/* =========================================================================
 * 4. H70-PRF-04: GetSystemMetrics display path & WM_TIMER call_timer_in_ctx
 * ========================================================================= */
static volatile int g_timer_hits = 0;
static void CALLBACK h70_timer_proc(HWND h, UINT m, UINT_PTR id, DWORD t)
{
    (void)h; (void)t;
    if (m == WM_TIMER && id == 0x7070u) g_timer_hits++;
}

static void test_h70_prf04_user32_display(void)
{
    SetLastError(0x12345678u);
    int cx = 0, cy = 0, cxfull = 0, vx = 0, vy = 0, vcx = 0, vcy = 0, nmon = 0;
    XMM_CHECK("GetSystemMetrics(SM_CXSCREEN)",       cx     = GetSystemMetrics(SM_CXSCREEN));
    XMM_CHECK("GetSystemMetrics(SM_CYSCREEN)",       cy     = GetSystemMetrics(SM_CYSCREEN));
    XMM_CHECK("GetSystemMetrics(SM_CXFULLSCREEN)",   cxfull = GetSystemMetrics(SM_CXFULLSCREEN));
    XMM_CHECK("GetSystemMetrics(SM_XVIRTUALSCREEN)", vx     = GetSystemMetrics(SM_XVIRTUALSCREEN));
    XMM_CHECK("GetSystemMetrics(SM_YVIRTUALSCREEN)", vy     = GetSystemMetrics(SM_YVIRTUALSCREEN));
    XMM_CHECK("GetSystemMetrics(SM_CXVIRTUALSCREEN)",vcx    = GetSystemMetrics(SM_CXVIRTUALSCREEN));
    XMM_CHECK("GetSystemMetrics(SM_CYVIRTUALSCREEN)",vcy    = GetSystemMetrics(SM_CYVIRTUALSCREEN));
    XMM_CHECK("GetSystemMetrics(SM_CMONITORS)",      nmon   = GetSystemMetrics(SM_CMONITORS));
    CHECK(GetLastError() == 0x12345678u, "GetSystemMetrics preserved LastError=%#lx", (unsigned long)GetLastError());
    CHECK(cx > 0 && cy > 0 && cxfull == cx, "SM_CX/CY=%dx%d full=%d", cx, cy, cxfull);
    CHECK(vcx >= cx && vcy >= cy && nmon >= 1, "virtual=%d,%d %dx%d nmon=%d", vx, vy, vcx, vcy, nmon);

    /* WM_TIMER through call_timer_in_ctx fast path (no actctx active) */
    HWND hwnd = CreateWindowExA(0, "STATIC", "h70_timer", 0, 0, 0, 32, 32, NULL, NULL, NULL, NULL);
    CHECK(hwnd != NULL, "CreateWindowExA for WM_TIMER");
    if (hwnd) {
        g_timer_hits = 0;
        UINT_PTR tid = SetTimer(hwnd, 0x7070u, 1, h70_timer_proc);
        CHECK(tid != 0, "SetTimer");
        DWORD t0 = GetTickCount();
        while (g_timer_hits < 3 && (GetTickCount() - t0) < 3000) {
            MSG m;
            if (PeekMessageW(&m, hwnd, 0, 0, PM_REMOVE)) {
                XMM_CHECK("DispatchMessageW(WM_TIMER)", DispatchMessageW(&m));
            } else {
                MsgWaitForMultipleObjectsEx(0, NULL, 10, QS_TIMER, 0);
            }
        }
        CHECK(g_timer_hits >= 3, "WM_TIMER hits=%d", g_timer_hits);
        KillTimer(hwnd, 0x7070u);
        DestroyWindow(hwnd);
    }
}

/* =========================================================================
 * 5. H70-PRF-08: DirectWrite dw_addref_raw/dw_release_raw + FontFace::QI
 * ========================================================================= */
typedef struct { UINT32 startPosition, length; } DW_RANGE;
typedef struct DWFactory DWFactory;
typedef struct DWColl DWColl;
typedef struct DWFam DWFam;
typedef struct DWFont DWFont;
typedef struct DWFace DWFace;
typedef struct DWLayout DWLayout;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(DWFactory *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(DWFactory *);
    ULONG   (WINAPI *Release)(DWFactory *);
    HRESULT (WINAPI *GetSystemFontCollection)(DWFactory *, DWColl **, BOOL);
    void   *s4, *s5, *s6, *s7, *s8, *s9, *s10, *s11, *s12, *s13, *s14;
    HRESULT (WINAPI *CreateTextFormat)(DWFactory *, const WCHAR *, DWColl *, int, int, int, FLOAT, const WCHAR *, IUnknown **);
    void   *s16, *s17;
    HRESULT (WINAPI *CreateTextLayout)(DWFactory *, const WCHAR *, UINT32, IUnknown *, FLOAT, FLOAT, DWLayout **);
} DWFactoryVtbl;
struct DWFactory { const DWFactoryVtbl *vt; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(DWColl *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(DWColl *);
    ULONG   (WINAPI *Release)(DWColl *);
    UINT32  (WINAPI *GetFontFamilyCount)(DWColl *);
    HRESULT (WINAPI *GetFontFamily)(DWColl *, UINT32, DWFam **);
} DWCollVtbl;
struct DWColl { const DWCollVtbl *vt; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(DWFam *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(DWFam *);
    ULONG   (WINAPI *Release)(DWFam *);
    void   *GetFontCollection;
    UINT32  (WINAPI *GetFontCount)(DWFam *);
    HRESULT (WINAPI *GetFont)(DWFam *, UINT32, DWFont **);
} DWFamVtbl;
struct DWFam { const DWFamVtbl *vt; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(DWFont *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(DWFont *);
    ULONG   (WINAPI *Release)(DWFont *);
    void   *s3, *s4, *s5, *s6, *s7, *s8, *s9, *s10, *s11, *s12;
    HRESULT (WINAPI *CreateFontFace)(DWFont *, DWFace **);
} DWFontVtbl;
struct DWFont { const DWFontVtbl *vt; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(DWFace *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(DWFace *);
    ULONG   (WINAPI *Release)(DWFace *);
} DWFaceVtbl;
struct DWFace { const DWFaceVtbl *vt; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(DWLayout *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(DWLayout *);
    ULONG   (WINAPI *Release)(DWLayout *);
    /* IDWriteTextFormat: 25 methods (slots 3..27) */
    void *f[25];
    /* IDWriteTextLayout: slots 28..37 before SetDrawingEffect (38) */
    void *l0[10];
    HRESULT (WINAPI *SetDrawingEffect)(DWLayout *, IUnknown *, DW_RANGE);
    /* slots 39..52 before GetDrawingEffect (53) */
    void *l1[14];
    HRESULT (WINAPI *GetDrawingEffect)(DWLayout *, UINT32, IUnknown **, DW_RANGE *);
} DWLayoutVtbl;
struct DWLayout { const DWLayoutVtbl *vt; };

typedef struct {
    const IUnknownVtbl *lpVtbl;
    volatile LONG refs;
    volatile LONG addref_calls;
    volatile LONG release_calls;
} SpyEffect;

static HRESULT WINAPI spy_qi(IUnknown *self, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown)) { *out = self; self->lpVtbl->AddRef(self); return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI spy_addref(IUnknown *self)
{
    SpyEffect *e = (SpyEffect *)self;
    InterlockedIncrement(&e->addref_calls);
    return (ULONG)InterlockedIncrement(&e->refs);
}
static ULONG WINAPI spy_release(IUnknown *self)
{
    SpyEffect *e = (SpyEffect *)self;
    InterlockedIncrement(&e->release_calls);
    return (ULONG)InterlockedDecrement(&e->refs);
}
static const IUnknownVtbl g_spy_vtbl = { spy_qi, spy_addref, spy_release };

static const GUID k_IID_IDWriteFactory           = { 0xb859ee5a, 0xd838, 0x4b5b, { 0xa2, 0xe8, 0x1a, 0xdc, 0x7d, 0x93, 0xdb, 0x48 } };
static const GUID k_IID_IDWriteFontFace          = { 0x5f49804d, 0x7024, 0x4d43, { 0xbf, 0xa9, 0xd2, 0x59, 0x84, 0xf5, 0x38, 0x49 } };
static const GUID k_IID_IDWriteFontFaceReference = { 0x5e7fa7ca, 0xdde3, 0x424c, { 0x89, 0xf0, 0x9f, 0xcd, 0x6f, 0xed, 0x58, 0xcd } };

static void test_h70_prf08_dwrite(void)
{
    HMODULE hdw = LoadLibraryA("dwrite.dll");
    CHECK(hdw != NULL, "LoadLibrary dwrite.dll");
    if (!hdw) return;
    typedef HRESULT (WINAPI *pfn_dwcreate)(int, REFIID, IUnknown **);
    pfn_dwcreate pCreate = (pfn_dwcreate)(void *)GetProcAddress(hdw, "DWriteCreateFactory");
    CHECK(pCreate != NULL, "DWriteCreateFactory export");
    if (!pCreate) return;

    DWFactory *fac = NULL;
    HRESULT hr = pCreate(0 /* SHARED */, &k_IID_IDWriteFactory, (IUnknown **)&fac);
    CHECK(hr == S_OK && fac != NULL, "DWriteCreateFactory hr=%#lx", (unsigned long)hr);
    if (hr != S_OK || !fac) return;

    /* FontFace::QI & FaceRefTearOff::QI */
    DWColl *coll = NULL;
    if (fac->vt->GetSystemFontCollection(fac, &coll, FALSE) == S_OK && coll) {
        if (coll->vt->GetFontFamilyCount(coll) > 0) {
            DWFam *fam = NULL;
            if (coll->vt->GetFontFamily(coll, 0, &fam) == S_OK && fam) {
                DWFont *font = NULL;
                if (fam->vt->GetFontCount(fam) > 0 && fam->vt->GetFont(fam, 0, &font) == S_OK && font) {
                    DWFace *face = NULL;
                    if (font->vt->CreateFontFace(font, &face) == S_OK && face) {
                        void *p = NULL;
                        XMM_CHECK("FontFace::QI IDWriteFontFace", hr = face->vt->QueryInterface(face, &k_IID_IDWriteFontFace, &p));
                        CHECK(hr == S_OK && p != NULL, "FontFace->IDWriteFontFace hr=%#lx", (unsigned long)hr);
                        if (p) IUnknown_Release((IUnknown *)p);

                        XMM_CHECK("FontFace::QI IDWriteFontFaceReference", hr = face->vt->QueryInterface(face, &k_IID_IDWriteFontFaceReference, &p));
                        CHECK(hr == S_OK && p != NULL, "FontFace->IDWriteFontFaceReference hr=%#lx", (unsigned long)hr);
                        if (p) {
                            IUnknown *fref = (IUnknown *)p;
                            void *p2 = NULL;
                            XMM_CHECK("FaceRefTearOff::QI IDWriteFontFace", hr = IUnknown_QueryInterface(fref, &k_IID_IDWriteFontFace, &p2));
                            CHECK(hr == S_OK && p2 != NULL, "FaceRefTearOff->IDWriteFontFace hr=%#lx", (unsigned long)hr);
                            if (p2) IUnknown_Release((IUnknown *)p2);
                            XMM_CHECK("FaceRefTearOff::QI bogus", hr = IUnknown_QueryInterface(fref, &k_IID_Bogus, &p2));
                            CHECK(hr == E_NOINTERFACE && p2 == NULL, "FaceRefTearOff->bogus hr=%#lx", (unsigned long)hr);
                            CHECK(IUnknown_QueryInterface(fref, &k_IID_IDWriteFontFace, NULL) == E_POINTER, "FaceRefTearOff::QI NULL out");
                            IUnknown_Release(fref);
                        }
                        CHECK(face->vt->QueryInterface(face, &k_IID_Bogus, &p) == E_NOINTERFACE, "FontFace::QI bogus");
                        CHECK(face->vt->QueryInterface(face, &k_IID_IDWriteFontFace, NULL) == E_POINTER, "FontFace::QI NULL out");
                        face->vt->Release(face);
                    }
                    font->vt->Release(font);
                }
                fam->vt->Release(fam);
            }
        }
        coll->vt->Release(coll);
    }

    /* dw_addref_raw / dw_release_raw via IDWriteTextLayout::SetDrawingEffect & GetDrawingEffect */
    IUnknown *fmt = NULL;
    hr = fac->vt->CreateTextFormat(fac, L"Segoe UI", NULL, 400, 0, 5, 16.0f, L"en-US", &fmt);
    CHECK(hr == S_OK && fmt != NULL, "CreateTextFormat hr=%#lx", (unsigned long)hr);
    if (fmt) {
        DWLayout *lay = NULL;
        hr = fac->vt->CreateTextLayout(fac, L"Hello DWrite", 12, fmt, 400.0f, 100.0f, &lay);
        CHECK(hr == S_OK && lay != NULL, "CreateTextLayout hr=%#lx", (unsigned long)hr);
        if (lay) {
            SpyEffect eff = { &g_spy_vtbl, 1, 0, 0 };
            DW_RANGE rng = { 0, 12 };
            XMM_CHECK("TextLayout::SetDrawingEffect", hr = lay->vt->SetDrawingEffect(lay, (IUnknown *)&eff, rng));
            CHECK(hr == S_OK && eff.refs == 2 && eff.addref_calls >= 1,
                  "SetDrawingEffect hr=%#lx refs=%ld add=%ld", (unsigned long)hr, (long)eff.refs, (long)eff.addref_calls);

            IUnknown *got = NULL;
            DW_RANGE out_r = { 0, 0 };
            XMM_CHECK("TextLayout::GetDrawingEffect", hr = lay->vt->GetDrawingEffect(lay, 0, &got, &out_r));
            CHECK(hr == S_OK && got == (IUnknown *)&eff && eff.refs == 3,
                  "GetDrawingEffect hr=%#lx got=%p refs=%ld", (unsigned long)hr, (void *)got, (long)eff.refs);
            if (got) IUnknown_Release(got);

            /* Clear effect -> invokes dw_release_raw */
            XMM_CHECK("TextLayout::SetDrawingEffect(NULL)", hr = lay->vt->SetDrawingEffect(lay, NULL, rng));
            CHECK(hr == S_OK && eff.refs == 1 && eff.release_calls >= 2,
                  "Clear SetDrawingEffect hr=%#lx refs=%ld rel=%ld", (unsigned long)hr, (long)eff.refs, (long)eff.release_calls);
            lay->vt->Release(lay);
        }
        IUnknown_Release(fmt);
    }
    fac->vt->Release(fac);
}

/* =========================================================================
 * 6. H70-PRF-10: d2d1 Multithread::QI & oleaut32 GetErrorInfo
 * ========================================================================= */
static const GUID k_IID_ID2D1Factory     = { 0x06152247, 0x6f50, 0x465a, { 0x92, 0x45, 0x11, 0x8b, 0xfd, 0x3b, 0x60, 0x07 } };
static const GUID k_IID_ID2D1Multithread = { 0x31e6e7bc, 0xe0ff, 0x4d46, { 0x8c, 0x64, 0xa0, 0xa8, 0xc4, 0x1c, 0x15, 0xd3 } };

static void test_h70_prf10_d2d1_oleaut32(void)
{
    HMODULE hd2d = LoadLibraryA("d2d1.dll");
    CHECK(hd2d != NULL, "LoadLibrary d2d1.dll");
    if (hd2d) {
        typedef HRESULT (WINAPI *pfn_d2dcreate)(int, REFIID, const void *, void **);
        pfn_d2dcreate pCreate = (pfn_d2dcreate)(void *)GetProcAddress(hd2d, "D2D1CreateFactory");
        CHECK(pCreate != NULL, "D2D1CreateFactory export");
        if (pCreate) {
            IUnknown *fac = NULL;
            HRESULT hr = pCreate(1 /* MULTI_THREADED */, &k_IID_ID2D1Factory, NULL, (void **)&fac);
            CHECK(hr == S_OK && fac != NULL, "D2D1CreateFactory hr=%#lx", (unsigned long)hr);
            if (fac) {
                IUnknown *mt = NULL;
                hr = IUnknown_QueryInterface(fac, &k_IID_ID2D1Multithread, (void **)&mt);
                CHECK(hr == S_OK && mt != NULL, "Factory->ID2D1Multithread hr=%#lx", (unsigned long)hr);
                if (mt) {
                    void *p = NULL;
                    XMM_CHECK("Multithread::QI ID2D1Factory", hr = IUnknown_QueryInterface(mt, &k_IID_ID2D1Factory, &p));
                    CHECK(hr == S_OK && p != NULL, "Multithread->ID2D1Factory hr=%#lx", (unsigned long)hr);
                    if (p) IUnknown_Release((IUnknown *)p);
                    XMM_CHECK("Multithread::QI bogus", hr = IUnknown_QueryInterface(mt, &k_IID_Bogus, &p));
                    CHECK(hr == E_NOINTERFACE && p == NULL, "Multithread->bogus hr=%#lx", (unsigned long)hr);
                    CHECK(IUnknown_QueryInterface(mt, &k_IID_ID2D1Factory, NULL) == E_POINTER, "Multithread::QI NULL out");
                    IUnknown_Release(mt);
                }
                IUnknown_Release(fac);
            }
        }
    }

    HMODULE hoa = LoadLibraryA("oleaut32.dll");
    CHECK(hoa != NULL, "LoadLibrary oleaut32.dll");
    if (hoa) {
        typedef HRESULT (WINAPI *pfn_get_ei)(ULONG, IUnknown **);
        typedef HRESULT (WINAPI *pfn_set_ei)(ULONG, IUnknown *);
        typedef HRESULT (WINAPI *pfn_create_ei)(IUnknown **);
        pfn_get_ei    pGet = (pfn_get_ei)(void *)GetProcAddress(hoa, "GetErrorInfo");
        pfn_set_ei    pSet = (pfn_set_ei)(void *)GetProcAddress(hoa, "SetErrorInfo");
        pfn_create_ei pCrt = (pfn_create_ei)(void *)GetProcAddress(hoa, "CreateErrorInfo");
        CHECK(pGet && pSet && pCrt, "oleaut32 ErrorInfo exports");
        if (pGet && pSet && pCrt) {
            IUnknown *ei = (IUnknown *)(uintptr_t)0x1234;
            HRESULT hr;
            XMM_CHECK("GetErrorInfo empty", hr = pGet(0, &ei));
            CHECK(hr == S_FALSE && ei == NULL, "GetErrorInfo empty hr=%#lx ei=%p", (unsigned long)hr, (void *)ei);
            CHECK(pGet(1, &ei) == E_INVALIDARG, "GetErrorInfo reserved!=0");
            CHECK(pGet(0, NULL) == E_INVALIDARG, "GetErrorInfo NULL out");
            CHECK(pGet(0, (IUnknown **)g_readonly) == E_POINTER, "GetErrorInfo ro out");

            IUnknown *cei = NULL;
            CHECK(pCrt(&cei) == S_OK && cei != NULL, "CreateErrorInfo");
            if (cei) {
                CHECK(pSet(0, cei) == S_OK, "SetErrorInfo");
                IUnknown_Release(cei);
                XMM_CHECK("GetErrorInfo populated", hr = pGet(0, &ei));
                CHECK(hr == S_OK && ei != NULL, "GetErrorInfo populated hr=%#lx", (unsigned long)hr);
                if (ei) IUnknown_Release(ei);
                XMM_CHECK("GetErrorInfo cleared", hr = pGet(0, &ei));
                CHECK(hr == S_FALSE && ei == NULL, "GetErrorInfo cleared hr=%#lx", (unsigned long)hr);
            }
        }
    }
}

/* =========================================================================
 * 7. P3 bonus: dcomp Device::Create*Transform* (works headless with NULL dev)
 * ========================================================================= */
static const GUID k_IID_IDCompDevice = { 0xc37ea93a, 0xe7aa, 0x450d, { 0xb1, 0x6f, 0x97, 0x46, 0xcb, 0x04, 0x07, 0xf3 } };
typedef struct DCompDev1 DCompDev1;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(DCompDev1 *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(DCompDev1 *);
    ULONG   (WINAPI *Release)(DCompDev1 *);
    void   *Commit, *WaitForCommitCompletion, *GetFrameStatistics;
    void   *CreateTargetForHwnd, *CreateVisual, *CreateSurface, *CreateVirtualSurface;
    void   *CreateSurfaceFromHandle, *CreateSurfaceFromHwnd;
    HRESULT (WINAPI *CreateTranslateTransform)(DCompDev1 *, IUnknown **);
    HRESULT (WINAPI *CreateScaleTransform)(DCompDev1 *, IUnknown **);
    HRESULT (WINAPI *CreateRotateTransform)(DCompDev1 *, IUnknown **);
} DCompDev1Vtbl;
struct DCompDev1 { const DCompDev1Vtbl *vt; };

static void test_h70_p3_dcomp(void)
{
    HMODULE hdc = LoadLibraryA("dcomp.dll");
    if (!hdc) return;
    typedef HRESULT (WINAPI *pfn_dc_create)(IUnknown *, REFIID, void **);
    pfn_dc_create pCreate = (pfn_dc_create)(void *)GetProcAddress(hdc, "DCompositionCreateDevice");
    if (!pCreate) return;
    DCompDev1 *dev = NULL;
    if (pCreate(NULL, &k_IID_IDCompDevice, (void **)&dev) != S_OK || !dev) return;

    IUnknown *t = NULL;
    HRESULT hr;
    XMM_CHECK("DComp::CreateTranslateTransform", hr = dev->vt->CreateTranslateTransform(dev, &t));
    CHECK(hr == S_OK && t != NULL, "CreateTranslateTransform hr=%#lx", (unsigned long)hr);
    if (t) { IUnknown_Release(t); t = NULL; }
    XMM_CHECK("DComp::CreateScaleTransform", hr = dev->vt->CreateScaleTransform(dev, &t));
    CHECK(hr == S_OK && t != NULL, "CreateScaleTransform hr=%#lx", (unsigned long)hr);
    if (t) { IUnknown_Release(t); t = NULL; }
    CHECK(dev->vt->CreateRotateTransform(dev, NULL) == E_INVALIDARG, "CreateRotateTransform NULL");
    CHECK(dev->vt->CreateRotateTransform(dev, (IUnknown **)g_readonly) == E_INVALIDARG, "CreateRotateTransform ro");
    dev->vt->Release(dev);
}

int main(void)
{
    g_noaccess = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    g_readonly = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(g_noaccess && g_readonly, "VirtualAlloc probe pages");

    test_h70_prf01_mf_attr_and_qi();
    test_h70_prf02_msgwait_pool();
    test_h70_prf03_ddraw();
    test_h70_prf04_user32_display();
    test_h70_prf08_dwrite();
    test_h70_prf10_d2d1_oleaut32();
    test_h70_p3_dcomp();

    if (g_noaccess) VirtualFree(g_noaccess, 0, MEM_RELEASE);
    if (g_readonly) VirtualFree(g_readonly, 0, MEM_RELEASE);

    if (g_fails == 0) {
        printf("TEST_H70_P1_PERF1_1440 OK (%ld checks)\n", (long)g_checks);
        return 0;
    }
    printf("TEST_H70_P1_PERF1_1440 FAILED (%ld/%ld failed)\n", (long)g_fails, (long)g_checks);
    return 1;
}
