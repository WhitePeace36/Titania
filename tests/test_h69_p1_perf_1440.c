/*
 * Focused dual-arch regression test for Bug Hunt 69 Domain-3 P1-P2 performance fixes:
 *   H69-PRF-01: GetEnvironmentVariableW / peb_env_get_w_sbo_locked (0-spill + PEB parity)
 *   H69-PRF-02: IMFAttributes scalar getters GetUINT32/GetUINT64/GetDouble/GetGUID/GetItemType/GetCount
 *   H69-PRF-03: D3DKMTWaitForVerticalBlankEvent2 lock-free pool reuse + TerminateThread unwind
 *   H69-PRF-04: DirectDraw vsynced Flip() FlipWaitState lock-free pool reuse
 *   H69-PRF-05: rtworkq AsyncResult::GetState / GetObject (0-spill + probe/error parity)
 *   H69-PRF-06: LdrUnlockLoaderLock / ldr_unlock_plain_ms (0-spill + lock/unlock parity)
 *   H69-PRF-07: User32 GetDpiForSystem, GetShellWindow, SetCapture, FlashWindowEx,
 *               UnhookWindowsHookEx, ActivateKeyboardLayout (0-spill + behavioral parity)
 */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <initguid.h>
#undef GetObject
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

/* ---- x64 XMM6-15 callee-saved preservation check ---- */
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

/* ---- 1. H69-PRF-01: GetEnvironmentVariableW ---- */
static void test_h69_prf01_env(void)
{
    WCHAR long_val[700];
    for (int i = 0; i < 699; i++) long_val[i] = (WCHAR)(L'A' + (i % 26));
    long_val[699] = 0;

    CHECK(SetEnvironmentVariableW(L"H69_PRF01_SHORT", L"hello_world_123"), "SetEnv short");
    CHECK(SetEnvironmentVariableW(L"H69_PRF01_LONG", long_val), "SetEnv long");

    WCHAR buf[800];
    DWORD n = 0;
    XMM_CHECK("GetEnvironmentVariableW(short)", n = GetEnvironmentVariableW(L"H69_PRF01_SHORT", buf, 800));
    CHECK(n == 15 && wcscmp(buf, L"hello_world_123") == 0, "short val n=%lu", (unsigned long)n);

    XMM_CHECK("GetEnvironmentVariableW(case)", n = GetEnvironmentVariableW(L"h69_prf01_short", buf, 800));
    CHECK(n == 15 && wcscmp(buf, L"hello_world_123") == 0, "case val n=%lu", (unsigned long)n);

    XMM_CHECK("GetEnvironmentVariableW(long)", n = GetEnvironmentVariableW(L"H69_PRF01_LONG", buf, 800));
    CHECK(n == 699 && wcscmp(buf, long_val) == 0, "long val n=%lu", (unsigned long)n);

    XMM_CHECK("GetEnvironmentVariableW(miss)", n = GetEnvironmentVariableW(L"H69_PRF01_NONEXISTENT_KEY_XYZ", buf, 800));
    CHECK(n == 0 && GetLastError() == ERROR_ENVVAR_NOT_FOUND, "miss n=%lu gle=%lu", (unsigned long)n, (unsigned long)GetLastError());

    CHECK(SetEnvironmentVariableW(L"H69_PRF01_SHORT", NULL), "delete short");
    CHECK(SetEnvironmentVariableW(L"H69_PRF01_LONG", NULL), "delete long");
    XMM_CHECK("GetEnvironmentVariableW(deleted)", n = GetEnvironmentVariableW(L"H69_PRF01_SHORT", buf, 800));
    CHECK(n == 0 && GetLastError() == ERROR_ENVVAR_NOT_FOUND, "deleted n=%lu", (unsigned long)n);
}

/* ---- 2. H69-PRF-02: IMFAttributes scalar getters ---- */
typedef struct IMFAttributes_t IMFAttributes_t;
typedef struct IMFAttributesVtbl_t {
    HRESULT (WINAPI *QueryInterface)(IMFAttributes_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMFAttributes_t *);
    ULONG   (WINAPI *Release)(IMFAttributes_t *);
    HRESULT (WINAPI *GetItem)(IMFAttributes_t *, REFGUID, void *);
    HRESULT (WINAPI *GetItemType)(IMFAttributes_t *, REFGUID, DWORD *);
    HRESULT (WINAPI *CompareItem)(IMFAttributes_t *, REFGUID, const void *, BOOL *);
    HRESULT (WINAPI *Compare)(IMFAttributes_t *, IMFAttributes_t *, int, BOOL *);
    HRESULT (WINAPI *GetUINT32)(IMFAttributes_t *, REFGUID, UINT32 *);
    HRESULT (WINAPI *GetUINT64)(IMFAttributes_t *, REFGUID, UINT64 *);
    HRESULT (WINAPI *GetDouble)(IMFAttributes_t *, REFGUID, double *);
    HRESULT (WINAPI *GetGUID)(IMFAttributes_t *, REFGUID, GUID *);
    HRESULT (WINAPI *GetStringLength)(IMFAttributes_t *, REFGUID, UINT32 *);
    HRESULT (WINAPI *GetString)(IMFAttributes_t *, REFGUID, LPWSTR, UINT32, UINT32 *);
    HRESULT (WINAPI *GetAllocatedString)(IMFAttributes_t *, REFGUID, LPWSTR *, UINT32 *);
    HRESULT (WINAPI *GetBlobSize)(IMFAttributes_t *, REFGUID, UINT32 *);
    HRESULT (WINAPI *GetBlob)(IMFAttributes_t *, REFGUID, UINT8 *, UINT32, UINT32 *);
    HRESULT (WINAPI *GetAllocatedBlob)(IMFAttributes_t *, REFGUID, UINT8 **, UINT32 *);
    HRESULT (WINAPI *GetUnknown)(IMFAttributes_t *, REFGUID, REFIID, void **);
    HRESULT (WINAPI *SetItem)(IMFAttributes_t *, REFGUID, const void *);
    HRESULT (WINAPI *DeleteItem)(IMFAttributes_t *, REFGUID);
    HRESULT (WINAPI *DeleteAllItems)(IMFAttributes_t *);
    HRESULT (WINAPI *SetUINT32)(IMFAttributes_t *, REFGUID, UINT32);
    HRESULT (WINAPI *SetUINT64)(IMFAttributes_t *, REFGUID, UINT64);
    HRESULT (WINAPI *SetDouble)(IMFAttributes_t *, REFGUID, double);
    HRESULT (WINAPI *SetGUID)(IMFAttributes_t *, REFGUID, REFGUID);
    HRESULT (WINAPI *SetString)(IMFAttributes_t *, REFGUID, LPCWSTR);
    HRESULT (WINAPI *SetBlob)(IMFAttributes_t *, REFGUID, const UINT8 *, UINT32);
    HRESULT (WINAPI *SetUnknown)(IMFAttributes_t *, REFGUID, IUnknown *);
    HRESULT (WINAPI *LockStore)(IMFAttributes_t *);
    HRESULT (WINAPI *UnlockStore)(IMFAttributes_t *);
    HRESULT (WINAPI *GetCount)(IMFAttributes_t *, UINT32 *);
} IMFAttributesVtbl_t;
struct IMFAttributes_t { const IMFAttributesVtbl_t *lpVtbl; };

#define MF_E_ATTRIBUTENOTFOUND_ ((HRESULT)0xC00D36E6L)
#define MF_E_INVALIDTYPE_       ((HRESULT)0xC00D36BDL)

static const GUID k_mf_u32  = { 0x69010001, 0x1111, 0x2222, { 1, 2, 3, 4, 5, 6, 7, 1 } };
static const GUID k_mf_u64  = { 0x69010002, 0x1111, 0x2222, { 1, 2, 3, 4, 5, 6, 7, 2 } };
static const GUID k_mf_dbl  = { 0x69010003, 0x1111, 0x2222, { 1, 2, 3, 4, 5, 6, 7, 3 } };
static const GUID k_mf_guid = { 0x69010004, 0x1111, 0x2222, { 1, 2, 3, 4, 5, 6, 7, 4 } };
static const GUID k_mf_val  = { 0x690100ff, 0xaaaa, 0xbbbb, { 9, 8, 7, 6, 5, 4, 3, 2 } };
static const GUID k_mf_miss = { 0x69019999, 0x1111, 0x2222, { 1, 2, 3, 4, 5, 6, 7, 9 } };

static void test_h69_prf02_mf_attr(void)
{
    HMODULE hmf = LoadLibraryA("mfplat.dll");
    CHECK(hmf != NULL, "LoadLibrary mfplat.dll");
    if (!hmf) return;
    typedef HRESULT (WINAPI *pfn_create_attr)(IMFAttributes_t **, UINT32);
    typedef HRESULT (WINAPI *pfn_create_sample)(IMFAttributes_t **);
    pfn_create_attr pCreate = (pfn_create_attr)(void *)GetProcAddress(hmf, "MFCreateAttributes");
    pfn_create_sample pSample = (pfn_create_sample)(void *)GetProcAddress(hmf, "MFCreateSample");
    CHECK(pCreate != NULL && pSample != NULL, "MFCreateAttributes/MFCreateSample exports");
    if (!pCreate || !pSample) return;

    IMFAttributes_t *objs[2] = { NULL, NULL };
    CHECK(pCreate(&objs[0], 4) == S_OK && objs[0], "MFCreateAttributes");
    CHECK(pSample(&objs[1]) == S_OK && objs[1], "MFCreateSample");

    for (int idx = 0; idx < 2; idx++) {
        IMFAttributes_t *a = objs[idx];
        if (!a) continue;
        CHECK(a->lpVtbl->SetUINT32(a, &k_mf_u32, 0xDEADBEEFu) == S_OK, "SetUINT32");
        CHECK(a->lpVtbl->SetUINT64(a, &k_mf_u64, 0x0123456789ABCDEFull) == S_OK, "SetUINT64");
        CHECK(a->lpVtbl->SetDouble(a, &k_mf_dbl, 3.141592653589793) == S_OK, "SetDouble");
        CHECK(a->lpVtbl->SetGUID(a, &k_mf_guid, &k_mf_val) == S_OK, "SetGUID");

        UINT32 u32 = 0; UINT64 u64 = 0; double d = 0.0; GUID g = { 0 }; DWORD vt = 0; UINT32 cnt = 0;
        HRESULT hr;

        XMM_CHECK("IMFAttributes::GetUINT32", hr = a->lpVtbl->GetUINT32(a, &k_mf_u32, &u32));
        CHECK(hr == S_OK && u32 == 0xDEADBEEFu, "GetUINT32 hr=%#lx val=%#x", (unsigned long)hr, u32);

        XMM_CHECK("IMFAttributes::GetUINT64", hr = a->lpVtbl->GetUINT64(a, &k_mf_u64, &u64));
        CHECK(hr == S_OK && u64 == 0x0123456789ABCDEFull, "GetUINT64 hr=%#lx", (unsigned long)hr);

        XMM_CHECK("IMFAttributes::GetDouble", hr = a->lpVtbl->GetDouble(a, &k_mf_dbl, &d));
        CHECK(hr == S_OK && d == 3.141592653589793, "GetDouble hr=%#lx d=%f", (unsigned long)hr, d);

        XMM_CHECK("IMFAttributes::GetGUID", hr = a->lpVtbl->GetGUID(a, &k_mf_guid, &g));
        CHECK(hr == S_OK && memcmp(&g, &k_mf_val, sizeof(g)) == 0, "GetGUID hr=%#lx", (unsigned long)hr);

        XMM_CHECK("IMFAttributes::GetItemType", hr = a->lpVtbl->GetItemType(a, &k_mf_u32, &vt));
        CHECK(hr == S_OK && vt == 19 /* VT_UI4 */, "GetItemType hr=%#lx vt=%lu", (unsigned long)hr, (unsigned long)vt);

        XMM_CHECK("IMFAttributes::GetCount", hr = a->lpVtbl->GetCount(a, &cnt));
        CHECK(hr == S_OK && cnt == 4, "GetCount hr=%#lx cnt=%u", (unsigned long)hr, cnt);

        /* Error parity: missing, wrong type, NULL out, unwritable out, bad key */
        CHECK(a->lpVtbl->GetUINT32(a, &k_mf_miss, &u32) == MF_E_ATTRIBUTENOTFOUND_, "GetUINT32 miss");
        CHECK(a->lpVtbl->GetUINT64(a, &k_mf_u32, &u64) == MF_E_INVALIDTYPE_, "GetUINT64 bad type");
        CHECK(a->lpVtbl->GetUINT32(a, &k_mf_u32, NULL) == S_OK, "GetUINT32 NULL out");
        CHECK(a->lpVtbl->GetItemType(a, &k_mf_u32, NULL) == E_POINTER, "GetItemType NULL out");
        CHECK(a->lpVtbl->GetCount(a, NULL) == E_POINTER, "GetCount NULL out");
        CHECK(a->lpVtbl->GetUINT32(a, &k_mf_u32, (UINT32 *)g_readonly) == E_POINTER, "GetUINT32 ro out");
        CHECK(a->lpVtbl->GetItemType(a, &k_mf_u32, (DWORD *)g_readonly) == E_POINTER, "GetItemType ro out");
        CHECK(a->lpVtbl->GetCount(a, (UINT32 *)g_readonly) == E_POINTER, "GetCount ro out");
        CHECK(a->lpVtbl->GetUINT32(a, (const GUID *)g_noaccess, &u32) == E_POINTER, "GetUINT32 bad key");
        CHECK(a->lpVtbl->GetItemType(a, (const GUID *)g_noaccess, &vt) == E_POINTER, "GetItemType bad key");

        a->lpVtbl->Release(a);
    }
}

/* ---- 3. H69-PRF-03: D3DKMTWaitForVerticalBlankEvent2 pool reuse + unwind ---- */
typedef struct { UINT hAdapter; LUID AdapterLuid; ULONG NumOfSources; BOOL bPrecise; } KMT_ADAPTERINFO;
typedef struct { ULONG NumAdapters; KMT_ADAPTERINFO Adapters[16]; } KMT_ENUMADAPTERS;
typedef struct { UINT hAdapter; } KMT_CLOSEADAPTER;
typedef struct {
    UINT hAdapter;
    UINT hDevice;
    UINT VidPnSourceId;
    UINT NumObjects;
    HANDLE ObjectHandleArray[8];
} KMT_WAITVBLANK2;
typedef LONG (WINAPI *pfn_kmt_enum)(KMT_ENUMADAPTERS *);
typedef LONG (WINAPI *pfn_kmt_close)(const KMT_CLOSEADAPTER *);
typedef LONG (WINAPI *pfn_kmt_wait2)(const KMT_WAITVBLANK2 *);

typedef struct {
    pfn_kmt_wait2 fn;
    UINT hAdapter;
    HANDLE ev;
    volatile LONG entered;
    volatile LONG done;
    LONG st;
} Vb2Ctx;

static DWORD WINAPI vb2_term_worker(LPVOID arg)
{
    Vb2Ctx *c = (Vb2Ctx *)arg;
    KMT_WAITVBLANK2 req;
    memset(&req, 0, sizeof(req));
    req.hAdapter = c->hAdapter;
    req.NumObjects = 1;
    req.ObjectHandleArray[0] = c->ev;
    InterlockedExchange(&c->entered, 1);
    for (;;) {
        if (c->fn(&req) != 0) break;
    }
    return 0;
}

static DWORD WINAPI vb2_conc_worker(LPVOID arg)
{
    Vb2Ctx *c = (Vb2Ctx *)arg;
    KMT_WAITVBLANK2 req;
    memset(&req, 0, sizeof(req));
    req.hAdapter = c->hAdapter;
    req.NumObjects = 1;
    req.ObjectHandleArray[0] = c->ev;
    InterlockedExchange(&c->entered, 1);
    c->st = c->fn(&req);
    InterlockedExchange(&c->done, 1);
    return 0;
}

static void test_h69_prf03_d3dkmt_pool(void)
{
    HMODULE gdi = LoadLibraryA("gdi32.dll");
    CHECK(gdi != NULL, "LoadLibrary gdi32.dll");
    if (!gdi) return;
    pfn_kmt_enum pEnum = (pfn_kmt_enum)(void *)GetProcAddress(gdi, "D3DKMTEnumAdapters");
    pfn_kmt_close pClose = (pfn_kmt_close)(void *)GetProcAddress(gdi, "D3DKMTCloseAdapter");
    pfn_kmt_wait2 pWait2 = (pfn_kmt_wait2)(void *)GetProcAddress(gdi, "D3DKMTWaitForVerticalBlankEvent2");
    CHECK(pEnum && pClose && pWait2, "D3DKMT exports");
    if (!pEnum || !pClose || !pWait2) return;

    KMT_ENUMADAPTERS ea;
    memset(&ea, 0, sizeof(ea));
    LONG st = pEnum(&ea);
    CHECK(st == 0 && ea.NumAdapters >= 1, "D3DKMTEnumAdapters st=%#lx", (unsigned long)st);
    if (st != 0 || ea.NumAdapters == 0) return;
    UINT hAdapter = ea.Adapters[0].hAdapter;

    HANDLE ev_unsig = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE ev_sig   = CreateEventA(NULL, TRUE, TRUE, NULL);
    CHECK(ev_unsig && ev_sig, "CreateEvent");

    KMT_WAITVBLANK2 req;
    memset(&req, 0, sizeof(req));
    req.hAdapter = hAdapter;
    req.NumObjects = 1;
    req.ObjectHandleArray[0] = ev_sig;
    XMM_CHECK("D3DKMTWaitForVerticalBlankEvent2(sig)", st = pWait2(&req));
    CHECK(st == 0, "sig wait2 st=%#lx", (unsigned long)st);

    /* Multiple sequential waits exercising pool pop/push reuse without leaking guest handles */
    DWORD hc_before = 0, hc_after = 0;
    CHECK(GetProcessHandleCount(GetCurrentProcess(), &hc_before), "GetProcessHandleCount before");
    req.ObjectHandleArray[0] = ev_unsig;
    for (int i = 0; i < 4; i++) {
        XMM_CHECK("D3DKMTWaitForVerticalBlankEvent2(unsig)", st = pWait2(&req));
        CHECK(st == 0, "unsig wait2 iter=%d st=%#lx", i, (unsigned long)st);
    }
    CHECK(GetProcessHandleCount(GetCurrentProcess(), &hc_after), "GetProcessHandleCount after seq");
    CHECK(hc_after == hc_before, "D3DKMTWaitForVerticalBlankEvent2 leaked handles: before=%lu after=%lu",
          (unsigned long)hc_before, (unsigned long)hc_after);

    /* Concurrent pool waiters */
    Vb2Ctx conc[8];
    HANDLE ths[8];
    HANDLE ev_wake = CreateEventA(NULL, TRUE, FALSE, NULL);
    for (int i = 0; i < 8; i++) {
        memset(&conc[i], 0, sizeof(conc[i]));
        conc[i].fn = pWait2;
        conc[i].hAdapter = hAdapter;
        conc[i].ev = ev_wake;
        ths[i] = CreateThread(NULL, 0, vb2_conc_worker, &conc[i], 0, NULL);
        CHECK(ths[i] != NULL, "CreateThread conc %d", i);
    }
    Sleep(5);
    SetEvent(ev_wake);
    for (int i = 0; i < 8; i++) {
        if (ths[i]) {
            CHECK(WaitForSingleObject(ths[i], 5000) == WAIT_OBJECT_0, "join conc %d", i);
            CHECK(conc[i].st == 0, "conc %d st=%#lx", i, (unsigned long)conc[i].st);
            CloseHandle(ths[i]);
        }
    }
    CloseHandle(ev_wake);

    /* TerminateThread unwind -> retire -> drain -> recycle */
    for (int round = 0; round < 3; round++) {
        Vb2Ctx tc;
        memset(&tc, 0, sizeof(tc));
        tc.fn = pWait2;
        tc.hAdapter = hAdapter;
        tc.ev = ev_unsig;
        HANDLE th = CreateThread(NULL, 0, vb2_term_worker, &tc, 0, NULL);
        CHECK(th != NULL, "CreateThread term %d", round);
        if (th) {
            while (!InterlockedCompareExchange(&tc.entered, 0, 0)) Sleep(1);
            Sleep(2);
            CHECK(TerminateThread(th, 0x55), "TerminateThread %d", round);
            CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "join term %d", round);
            CloseHandle(th);
        }
    }
    /* Subsequent wait drains retired entries back into pool and succeeds cleanly with 0 handle delta */
    CHECK(pWait2(&req) == 0, "post-terminate wait2");
    CHECK(GetProcessHandleCount(GetCurrentProcess(), &hc_after), "GetProcessHandleCount after all");
    CHECK(hc_after == hc_before, "post-terminate D3DKMTWaitForVerticalBlankEvent2 handle count drift: before=%lu after=%lu",
          (unsigned long)hc_before, (unsigned long)hc_after);

    CloseHandle(ev_unsig);
    CloseHandle(ev_sig);
    KMT_CLOSEADAPTER ca = { hAdapter };
    pClose(&ca);
}

/* ---- 4. H69-PRF-04: DirectDraw vsynced Flip() FlipWaitState pool ---- */
typedef struct IDD_t IDD_t;
typedef struct IDDS_t IDDS_t;
typedef struct { DWORD dwCaps; } DDSCAPS_t;
typedef struct {
    DWORD dwSize; DWORD dwFlags; DWORD dwHeight; DWORD dwWidth;
    LONG lPitch; DWORD dwBackBufferCount; DWORD dwMipMapCount;
    DWORD dwAlphaBitDepth; DWORD dwReserved; void *lpSurface;
    DWORD ck1[2]; DWORD ck2[2]; DWORD ck3[2]; DWORD ck4[2];
    DWORD ddpf[8];
    DDSCAPS_t ddsCaps;
} DDSURFACEDESC_t;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDD_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IDD_t *);
    ULONG   (WINAPI *Release)(IDD_t *);
    void   *Compact;
    void   *CreateClipper;
    void   *CreatePalette;
    HRESULT (WINAPI *CreateSurface)(IDD_t *, DDSURFACEDESC_t *, IDDS_t **, IUnknown *);
    void   *DuplicateSurface;
    void   *EnumDisplayModes;
    void   *EnumSurfaces;
    void   *FlipToGDISurface;
    void   *GetCaps;
    void   *GetDisplayMode;
    void   *GetFourCCCodes;
    void   *GetGDISurface;
    void   *GetMonitorFrequency;
    void   *GetScanLine;
    void   *GetVerticalBlankStatus;
    void   *Initialize;
    void   *RestoreDisplayMode;
    HRESULT (WINAPI *SetCooperativeLevel)(IDD_t *, HWND, DWORD);
} IDDVtbl_t;
struct IDD_t { const IDDVtbl_t *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDDS_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IDDS_t *);
    ULONG   (WINAPI *Release)(IDDS_t *);
    void   *AddAttachedSurface;
    void   *AddOverlayDirtyRect;
    void   *Blt;
    void   *BltBatch;
    void   *BltFast;
    void   *DeleteAttachedSurface;
    void   *EnumAttachedSurfaces;
    void   *EnumOverlayZOrders;
    HRESULT (WINAPI *Flip)(IDDS_t *, IDDS_t *, DWORD);
} IDDSVtbl_t;
struct IDDS_t { const IDDSVtbl_t *lpVtbl; };

static void test_h69_prf04_ddraw_flip(void)
{
    HMODULE hdd = LoadLibraryA("ddraw.dll");
    CHECK(hdd != NULL, "LoadLibrary ddraw.dll");
    if (!hdd) return;
    typedef HRESULT (WINAPI *pfn_ddc)(const GUID *, IDD_t **, IUnknown *);
    pfn_ddc pCreate = (pfn_ddc)(void *)GetProcAddress(hdd, "DirectDrawCreate");
    CHECK(pCreate != NULL, "DirectDrawCreate export");
    if (!pCreate) return;

    HWND hwnd = CreateWindowExA(0, "STATIC", "h69dd", WS_OVERLAPPEDWINDOW, 0, 0, 320, 240, NULL, NULL, GetModuleHandleA(NULL), NULL);
    CHECK(hwnd != NULL, "CreateWindowExA for ddraw");
    if (!hwnd) return;

    IDD_t *dd = NULL;
    HRESULT hr = pCreate(NULL, &dd, NULL);
    CHECK(hr == S_OK && dd != NULL, "DirectDrawCreate hr=%#lx", (unsigned long)hr);
    if (dd) {
        hr = dd->lpVtbl->SetCooperativeLevel(dd, hwnd, 0x10 /* DDSCL_EXCLUSIVE */ | 0x01 /* DDSCL_FULLSCREEN */);
        CHECK(hr == S_OK, "SetCooperativeLevel hr=%#lx", (unsigned long)hr);

        DDSURFACEDESC_t desc;
        memset(&desc, 0, sizeof(desc));
        desc.dwSize = sizeof(desc);
        desc.dwFlags = 0x00000001u /* DDSD_CAPS */ | 0x00000020u /* DDSD_BACKBUFFERCOUNT */;
        desc.ddsCaps.dwCaps = 0x00000200u /* DDSCAPS_PRIMARYSURFACE */ | 0x00000010u /* DDSCAPS_FLIP */ | 0x00000008u /* DDSCAPS_COMPLEX */;
        desc.dwBackBufferCount = 1;
        IDDS_t *front = NULL;
        hr = dd->lpVtbl->CreateSurface(dd, &desc, &front, NULL);
        CHECK(hr == S_OK && front != NULL, "CreateSurface primary+flip hr=%#lx", (unsigned long)hr);
        if (front) {
            /* Consecutive vsynced Flips trigger do_wait == true -> FlipWaitState pool pop/push reuse */
            for (int i = 0; i < 4; i++) {
                hr = front->lpVtbl->Flip(front, NULL, 0x00000001u /* DDFLIP_WAIT */);
                CHECK(hr == S_OK, "Flip(%d) hr=%#lx", i, (unsigned long)hr);
            }
            front->lpVtbl->Release(front);
        }
        dd->lpVtbl->Release(dd);
    }
    DestroyWindow(hwnd);
}

/* ---- 5. H69-PRF-05: rtworkq AsyncResult::GetState / GetObject ---- */
typedef struct IRtwqAR_t IRtwqAR_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IRtwqAR_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IRtwqAR_t *);
    ULONG   (WINAPI *Release)(IRtwqAR_t *);
    HRESULT (WINAPI *GetState)(IRtwqAR_t *, IUnknown **);
    HRESULT (WINAPI *GetStatus)(IRtwqAR_t *);
    HRESULT (WINAPI *SetStatus)(IRtwqAR_t *, HRESULT);
    HRESULT (WINAPI *GetObject)(IRtwqAR_t *, IUnknown **);
    IUnknown *(WINAPI *GetStateNoAddRef)(IRtwqAR_t *);
} IRtwqARVtbl_t;
struct IRtwqAR_t { const IRtwqARVtbl_t *lpVtbl; };

typedef struct { IUnknown iface; volatile LONG refs; } MockUnk;
static HRESULT WINAPI mock_qi(IUnknown *t, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown)) { *out = t; IUnknown_AddRef(t); return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mock_addref(IUnknown *t) { return (ULONG)InterlockedIncrement(&((MockUnk *)t)->refs); }
static ULONG WINAPI mock_release(IUnknown *t) { return (ULONG)InterlockedDecrement(&((MockUnk *)t)->refs); }
static IUnknownVtbl g_mock_vtbl = { mock_qi, mock_addref, mock_release };

static void test_h69_prf05_rtworkq(void)
{
    HMODULE hrw = LoadLibraryA("rtworkq.dll");
    CHECK(hrw != NULL, "LoadLibrary rtworkq.dll");
    if (!hrw) return;
    typedef HRESULT (WINAPI *pfn_s)(void);
    typedef HRESULT (WINAPI *pfn_car)(IUnknown *, void *, IUnknown *, IRtwqAR_t **);
    pfn_s pStart = (pfn_s)(void *)GetProcAddress(hrw, "RtwqStartup");
    pfn_s pShut  = (pfn_s)(void *)GetProcAddress(hrw, "RtwqShutdown");
    pfn_car pCar = (pfn_car)(void *)GetProcAddress(hrw, "RtwqCreateAsyncResult");
    CHECK(pStart && pShut && pCar, "rtworkq exports");
    if (!pStart || !pShut || !pCar) return;

    CHECK(pStart() == S_OK, "RtwqStartup");
    MockUnk obj = { { &g_mock_vtbl }, 1 };
    MockUnk st  = { { &g_mock_vtbl }, 1 };

    IRtwqAR_t *ar = NULL;
    HRESULT hr = pCar(&obj.iface, NULL, &st.iface, &ar);
    CHECK(hr == S_OK && ar != NULL, "RtwqCreateAsyncResult hr=%#lx", (unsigned long)hr);
    if (ar) {
        LONG obj_before = obj.refs, st_before = st.refs;
        IUnknown *got_s = NULL, *got_o = NULL;
        XMM_CHECK("AsyncResult::GetState", hr = ar->lpVtbl->GetState(ar, &got_s));
        CHECK(hr == S_OK && got_s == &st.iface && st.refs == st_before + 1, "GetState hr=%#lx", (unsigned long)hr);
        if (got_s) IUnknown_Release(got_s);

        XMM_CHECK("AsyncResult::GetObject", hr = ar->lpVtbl->GetObject(ar, &got_o));
        CHECK(hr == S_OK && got_o == &obj.iface && obj.refs == obj_before + 1, "GetObject hr=%#lx", (unsigned long)hr);
        if (got_o) IUnknown_Release(got_o);

        /* Error parity: NULL & unwritable out pointers */
        CHECK(ar->lpVtbl->GetState(ar, NULL) == E_POINTER, "GetState NULL");
        CHECK(ar->lpVtbl->GetObject(ar, NULL) == E_POINTER, "GetObject NULL");
        CHECK(ar->lpVtbl->GetState(ar, (IUnknown **)g_readonly) == E_POINTER, "GetState ro");
        CHECK(ar->lpVtbl->GetObject(ar, (IUnknown **)g_readonly) == E_POINTER, "GetObject ro");

        ar->lpVtbl->Release(ar);
    }

    /* NULL state/object: writes *out = NULL and returns E_POINTER */
    IRtwqAR_t *ar_empty = NULL;
    hr = pCar(NULL, NULL, NULL, &ar_empty);
    CHECK(hr == S_OK && ar_empty != NULL, "RtwqCreateAsyncResult(NULL) hr=%#lx", (unsigned long)hr);
    if (ar_empty) {
        IUnknown *sentinel = (IUnknown *)(uintptr_t)0x1234;
        hr = ar_empty->lpVtbl->GetState(ar_empty, &sentinel);
        CHECK(hr == E_POINTER && sentinel == NULL, "GetState(null) hr=%#lx out=%p", (unsigned long)hr, (void *)sentinel);
        sentinel = (IUnknown *)(uintptr_t)0x1234;
        hr = ar_empty->lpVtbl->GetObject(ar_empty, &sentinel);
        CHECK(hr == E_POINTER && sentinel == NULL, "GetObject(null) hr=%#lx out=%p", (unsigned long)hr, (void *)sentinel);
        ar_empty->lpVtbl->Release(ar_empty);
    }
    pShut();
}

/* ---- 6. H69-PRF-06: LdrUnlockLoaderLock ---- */
static void test_h69_prf06_loader_lock(void)
{
    HMODULE hnt = GetModuleHandleA("ntdll.dll");
    CHECK(hnt != NULL, "GetModuleHandle ntdll");
    if (!hnt) return;
    typedef LONG (WINAPI *pfn_lock)(ULONG, ULONG *, ULONG_PTR *);
    typedef LONG (WINAPI *pfn_unlock)(ULONG, ULONG_PTR);
    pfn_lock pLock = (pfn_lock)(void *)GetProcAddress(hnt, "LdrLockLoaderLock");
    pfn_unlock pUnlock = (pfn_unlock)(void *)GetProcAddress(hnt, "LdrUnlockLoaderLock");
    CHECK(pLock && pUnlock, "LdrLockLoaderLock/LdrUnlockLoaderLock exports");
    if (!pLock || !pUnlock) return;

    for (int i = 0; i < 8; i++) {
        ULONG disp = 0;
        ULONG_PTR cookie = 0;
        LONG st = pLock(0, &disp, &cookie);
        CHECK(st == 0 && disp == 1 && cookie != 0, "LdrLockLoaderLock st=%#lx disp=%lu", (unsigned long)st, (unsigned long)disp);
        XMM_CHECK("LdrUnlockLoaderLock", st = pUnlock(0, cookie));
        CHECK(st == 0, "LdrUnlockLoaderLock st=%#lx", (unsigned long)st);
    }
}

/* ---- 7. H69-PRF-07: 6 hot User32 exports ---- */
static LRESULT CALLBACK dummy_hook_proc(int code, WPARAM wp, LPARAM lp)
{
    return CallNextHookEx(NULL, code, wp, lp);
}

static void test_h69_prf07_user32(void)
{
    HMODULE hu32 = GetModuleHandleA("user32.dll");
    CHECK(hu32 != NULL, "GetModuleHandle user32");
    if (!hu32) return;

    /* 7.1 GetDpiForSystem (real_system_dpi_ms) */
    typedef BOOL (WINAPI *pfn_set_aware)(void);
    typedef UINT (WINAPI *pfn_get_sys_dpi)(void);
    pfn_set_aware pAware = (pfn_set_aware)(void *)GetProcAddress(hu32, "SetProcessDPIAware");
    pfn_get_sys_dpi pDpi = (pfn_get_sys_dpi)(void *)GetProcAddress(hu32, "GetDpiForSystem");
    if (pAware) pAware();
    if (pDpi) {
        UINT dpi = 0;
        XMM_CHECK("GetDpiForSystem", dpi = pDpi());
        CHECK(dpi >= 96 && dpi <= 480, "GetDpiForSystem=%u", dpi);
    }

    /* 7.2 GetShellWindow */
    HWND sh = NULL;
    XMM_CHECK("GetShellWindow", sh = GetShellWindow());
    (void)sh;

    /* 7.3 SetCapture */
    HWND w = CreateWindowExA(0, "STATIC", "h69u32", WS_OVERLAPPEDWINDOW, 10, 10, 100, 100, NULL, NULL, GetModuleHandleA(NULL), NULL);
    CHECK(w != NULL, "CreateWindowExA u32");
    if (w) {
        HWND prev = NULL;
        XMM_CHECK("SetCapture(w)", prev = SetCapture(w));
        CHECK(GetCapture() == w, "GetCapture == w (prev=%p)", (void *)prev);
        XMM_CHECK("SetCapture(NULL)", prev = SetCapture(NULL));
        CHECK(prev == w && GetCapture() == NULL, "SetCapture(NULL) prev=%p", (void *)prev);

        SetLastError(0);
        XMM_CHECK("SetCapture(invalid)", prev = SetCapture((HWND)(uintptr_t)0xBADF00D));
        CHECK(prev == NULL && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "SetCapture(invalid) gle=%lu", (unsigned long)GetLastError());

        /* 7.4 FlashWindowEx */
        FLASHWINFO fi;
        memset(&fi, 0, sizeof(fi));
        fi.cbSize = sizeof(fi);
        fi.hwnd = w;
        fi.dwFlags = FLASHW_STOP;
        fi.uCount = 0;
        fi.dwTimeout = 0;
        BOOL fr = FALSE;
        XMM_CHECK("FlashWindowEx(valid)", fr = FlashWindowEx(&fi));
        (void)fr;

        fi.cbSize = 4;
        SetLastError(0);
        XMM_CHECK("FlashWindowEx(bad cbSize)", fr = FlashWindowEx(&fi));
        CHECK(!fr && GetLastError() == ERROR_INVALID_PARAMETER, "FlashWindowEx bad cbSize gle=%lu", (unsigned long)GetLastError());

        SetLastError(0);
        XMM_CHECK("FlashWindowEx(NULL)", fr = FlashWindowEx(NULL));
        CHECK(!fr && GetLastError() == ERROR_NOACCESS, "FlashWindowEx NULL gle=%lu", (unsigned long)GetLastError());

        SetLastError(0);
        XMM_CHECK("FlashWindowEx(noaccess)", fr = FlashWindowEx((PFLASHWINFO)g_noaccess));
        CHECK(!fr && GetLastError() == ERROR_NOACCESS, "FlashWindowEx noaccess gle=%lu", (unsigned long)GetLastError());

        DestroyWindow(w);
    }

    /* 7.5 UnhookWindowsHookEx */
    HHOOK hh = SetWindowsHookExW(WH_GETMESSAGE, dummy_hook_proc, NULL, GetCurrentThreadId());
    CHECK(hh != NULL, "SetWindowsHookExW");
    if (hh) {
        BOOL ok = FALSE;
        XMM_CHECK("UnhookWindowsHookEx(valid)", ok = UnhookWindowsHookEx(hh));
        CHECK(ok, "UnhookWindowsHookEx valid");
        SetLastError(0);
        XMM_CHECK("UnhookWindowsHookEx(dup)", ok = UnhookWindowsHookEx(hh));
        CHECK(!ok && GetLastError() == ERROR_INVALID_HOOK_HANDLE, "UnhookWindowsHookEx dup gle=%lu", (unsigned long)GetLastError());
    }

    /* 7.6 ActivateKeyboardLayout */
    HKL cur = GetKeyboardLayout(0);
    CHECK(cur != NULL, "GetKeyboardLayout(0)");
    if (cur) {
        HKL prev = NULL;
        XMM_CHECK("ActivateKeyboardLayout(cur)", prev = ActivateKeyboardLayout(cur, 0));
        CHECK(prev == cur, "ActivateKeyboardLayout(cur) prev=%p cur=%p", (void *)prev, (void *)cur);

        SetLastError(0);
        XMM_CHECK("ActivateKeyboardLayout(invalid)", prev = ActivateKeyboardLayout((HKL)(uintptr_t)0xDEADCAFE, 0));
        CHECK(prev == NULL && GetLastError() == ERROR_INVALID_PARAMETER, "ActivateKeyboardLayout invalid gle=%lu", (unsigned long)GetLastError());
    }
}

int main(void)
{
    g_noaccess = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    g_readonly = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    DWORD oldp = 0;
    if (g_readonly) VirtualProtect(g_readonly, 4096, PAGE_READONLY, &oldp);
    CHECK(g_noaccess != NULL && g_readonly != NULL, "guard pages");

    test_h69_prf01_env();
    test_h69_prf02_mf_attr();
    test_h69_prf03_d3dkmt_pool();
    test_h69_prf04_ddraw_flip();
    test_h69_prf05_rtworkq();
    test_h69_prf06_loader_lock();
    test_h69_prf07_user32();

    if (g_noaccess) VirtualFree(g_noaccess, 0, MEM_RELEASE);
    if (g_readonly) VirtualFree(g_readonly, 0, MEM_RELEASE);

    if (g_fails != 0) {
        fprintf(stderr, "TEST_H69_P1_PERF_1440 FAILED (%ld fails / %ld checks)\n", (long)g_fails, (long)g_checks);
        return 1;
    }
    printf("TEST_H69_P1_PERF_1440 OK (%ld checks)\n", (long)g_checks);
    return 0;
}
