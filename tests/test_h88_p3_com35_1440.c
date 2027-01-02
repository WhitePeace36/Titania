/*
 * Focused dual-arch regression test for Bug Hunt 88 P3 COM35 (H84-AV-12 Wave 35 + H87-PRF-06):
 * Fault-safe COM/WinRT/export out-parameter clears & publishes, multi-out non-clobber,
 * zero refcount/handle/heap leaks, artificial cap removals, SysvScopedLock sweep, and x64 XMM6-15
 * preservation across:
 *   src/netprofm.cpp, src/dsound_capture.cpp, src/dsound_fx.cpp, src/mmdevapi.cpp, src/dxva2.cpp.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <mmsystem.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_checks = 0;
static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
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
#define XMM_CHECK(label, stmt) do { \
    xmm128_t _xs[10]; load_xmm_canary(_xs); \
    stmt; \
    CHECK(check_and_restore_xmm(_xs), "XMM6-15 clobbered in %s", label); \
} while (0)
#else
#define XMM_CHECK(label, stmt) do { stmt; } while (0)
#endif

static void *g_noacc = NULL;
static void *g_ro = NULL;

static ULONG refcount_of(IUnknown *u)
{
    IUnknown_AddRef(u);
    return IUnknown_Release(u);
}

typedef HRESULT (WINAPI *pfn_DllGetClassObject)(REFCLSID, REFIID, void **);

/* ============================================================================
 * 1. netprofm.cpp
 * ============================================================================ */
static const GUID T_CLSID_NLM = { 0xdcb00c01, 0x570f, 0x4a9b, { 0x8d, 0x69, 0x19, 0x9f, 0xdb, 0xa5, 0x72, 0x3b } };
static const GUID T_IID_NLM   = { 0xdcb00000, 0x570f, 0x4a9b, { 0x8d, 0x69, 0x19, 0x9f, 0xdb, 0xa5, 0x72, 0x3b } };
static const GUID T_IID_NLMEv = { 0xdcb00001, 0x570f, 0x4a9b, { 0x8d, 0x69, 0x19, 0x9f, 0xdb, 0xa5, 0x72, 0x3b } };
static const GUID T_IID_Net   = { 0xdcb00002, 0x570f, 0x4a9b, { 0x8d, 0x69, 0x19, 0x9f, 0xdb, 0xa5, 0x72, 0x3b } };
static const GUID T_IID_Cost  = { 0xdcb00008, 0x570f, 0x4a9b, { 0x8d, 0x69, 0x19, 0x9f, 0xdb, 0xa5, 0x72, 0x3b } };
static const GUID T_IID_CPC   = { 0xB196B284, 0xBAB4, 0x101A, { 0xB6, 0x9C, 0x00, 0xAA, 0x00, 0x34, 0x1D, 0x07 } };
static const GUID T_IID_Bogus = { 0xdeadbeef, 0x1234, 0x5678, { 0x90, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67 } };

typedef struct INLM_t INLM_t;
typedef struct INet_t INet_t;
typedef struct IEnumNet_t IEnumNet_t;
typedef struct ICost_t ICost_t;
typedef struct ICPC_t ICPC_t;
typedef struct ICP_t ICP_t;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(INLM_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(INLM_t *);
    ULONG   (WINAPI *Release)(INLM_t *);
    HRESULT (WINAPI *GetTypeInfoCount)(INLM_t *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(INLM_t *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(INLM_t *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(INLM_t *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *GetNetworks)(INLM_t *, int, IEnumNet_t **);
    HRESULT (WINAPI *GetNetwork)(INLM_t *, GUID, INet_t **);
    HRESULT (WINAPI *GetNetworkConnections)(INLM_t *, void **);
    HRESULT (WINAPI *GetNetworkConnection)(INLM_t *, GUID, void **);
    HRESULT (WINAPI *IsConnectedToInternet)(INLM_t *, VARIANT_BOOL *);
    HRESULT (WINAPI *IsConnected)(INLM_t *, VARIANT_BOOL *);
    HRESULT (WINAPI *GetConnectivity)(INLM_t *, int *);
} INLM_Vtbl;
struct INLM_t { const INLM_Vtbl *v; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IEnumNet_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IEnumNet_t *);
    ULONG   (WINAPI *Release)(IEnumNet_t *);
    HRESULT (WINAPI *GetTypeInfoCount)(IEnumNet_t *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IEnumNet_t *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(IEnumNet_t *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IEnumNet_t *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get__NewEnum)(IEnumNet_t *, IUnknown **);
    HRESULT (WINAPI *Next)(IEnumNet_t *, ULONG, INet_t **, ULONG *);
    HRESULT (WINAPI *Skip)(IEnumNet_t *, ULONG);
    HRESULT (WINAPI *Reset)(IEnumNet_t *);
    HRESULT (WINAPI *Clone)(IEnumNet_t *, IEnumNet_t **);
} IEnumNet_Vtbl;
struct IEnumNet_t { const IEnumNet_Vtbl *v; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(INet_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(INet_t *);
    ULONG   (WINAPI *Release)(INet_t *);
    HRESULT (WINAPI *GetTypeInfoCount)(INet_t *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(INet_t *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(INet_t *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(INet_t *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *GetName)(INet_t *, BSTR *);
    HRESULT (WINAPI *SetName)(INet_t *, BSTR);
    HRESULT (WINAPI *GetDescription)(INet_t *, BSTR *);
    HRESULT (WINAPI *SetDescription)(INet_t *, BSTR);
    HRESULT (WINAPI *GetNetworkId)(INet_t *, GUID *);
    HRESULT (WINAPI *GetDomainType)(INet_t *, int *);
    HRESULT (WINAPI *GetNetworkConnections)(INet_t *, void **);
    HRESULT (WINAPI *GetTimeCreatedAndConnected)(INet_t *, DWORD *, DWORD *, DWORD *, DWORD *);
    HRESULT (WINAPI *get_IsConnectedToInternet)(INet_t *, VARIANT_BOOL *);
    HRESULT (WINAPI *get_IsConnected)(INet_t *, VARIANT_BOOL *);
    HRESULT (WINAPI *GetConnectivity)(INet_t *, int *);
    HRESULT (WINAPI *GetCategory)(INet_t *, int *);
    HRESULT (WINAPI *SetCategory)(INet_t *, int);
} INet_Vtbl;
struct INet_t { const INet_Vtbl *v; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(ICost_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ICost_t *);
    ULONG   (WINAPI *Release)(ICost_t *);
    HRESULT (WINAPI *GetCost)(ICost_t *, DWORD *, void *);
    HRESULT (WINAPI *GetDataPlanStatus)(ICost_t *, void *, void *);
} ICost_Vtbl;
struct ICost_t { const ICost_Vtbl *v; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(ICPC_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ICPC_t *);
    ULONG   (WINAPI *Release)(ICPC_t *);
    HRESULT (WINAPI *EnumConnectionPoints)(ICPC_t *, IUnknown **);
    HRESULT (WINAPI *FindConnectionPoint)(ICPC_t *, REFIID, ICP_t **);
} ICPC_Vtbl;
struct ICPC_t { const ICPC_Vtbl *v; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(ICP_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ICP_t *);
    ULONG   (WINAPI *Release)(ICP_t *);
    HRESULT (WINAPI *GetConnectionInterface)(ICP_t *, GUID *);
    HRESULT (WINAPI *GetConnectionPointContainer)(ICP_t *, ICPC_t **);
    HRESULT (WINAPI *Advise)(ICP_t *, IUnknown *, DWORD *);
    HRESULT (WINAPI *Unadvise)(ICP_t *, DWORD);
    HRESULT (WINAPI *EnumConnections)(ICP_t *, IUnknown **);
} ICP_Vtbl;
struct ICP_t { const ICP_Vtbl *v; };

typedef struct {
    const struct NlmSinkVtbl *v;
    LONG refs;
} NlmSink;
struct NlmSinkVtbl {
    HRESULT (WINAPI *QueryInterface)(NlmSink *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(NlmSink *);
    ULONG   (WINAPI *Release)(NlmSink *);
    HRESULT (WINAPI *ConnectivityChanged)(NlmSink *, int);
};
static HRESULT WINAPI nlmsink_qi(NlmSink *s, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &T_IID_NLMEv)) {
        InterlockedIncrement(&s->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI nlmsink_addref(NlmSink *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI nlmsink_release(NlmSink *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI nlmsink_cc(NlmSink *s, int c) { (void)s; (void)c; return S_OK; }
static const struct NlmSinkVtbl g_nlmsink_vtbl = { nlmsink_qi, nlmsink_addref, nlmsink_release, nlmsink_cc };

static void test_netprofm(void)
{
    HMODULE hm = LoadLibraryA("netprofm.dll");
    CHECK(hm != NULL, "netprofm: LoadLibrary");
    if (!hm) return;
    pfn_DllGetClassObject dgco = (pfn_DllGetClassObject)(void *)GetProcAddress(hm, "DllGetClassObject");
    CHECK(dgco != NULL, "netprofm: DllGetClassObject");
    if (dgco) {
        void *out = (void *)0xdeadbeef;
        CHECK(dgco(&T_CLSID_NLM, &IID_IClassFactory, NULL) == E_POINTER, "netprofm: DGCO NULL out");
        CHECK(dgco(&T_CLSID_NLM, &IID_IClassFactory, (void **)g_ro) == E_POINTER, "netprofm: DGCO RO out");
        CHECK(dgco((const GUID *)g_noacc, &IID_IClassFactory, &out) == E_INVALIDARG && out == NULL, "netprofm: DGCO NOACC clsid clears out");
        out = (void *)0xdeadbeef;
        CHECK(dgco(&T_CLSID_NLM, (const GUID *)g_noacc, &out) == E_INVALIDARG && out == NULL, "netprofm: DGCO NOACC iid clears out");
    }

    INLM_t *nlm = NULL;
    HRESULT hr = CoCreateInstance(&T_CLSID_NLM, NULL, CLSCTX_INPROC_SERVER, &T_IID_NLM, (void **)&nlm);
    CHECK(hr == S_OK && nlm != NULL, "netprofm: CoCreateInstance hr=0x%08lx", (unsigned long)hr);
    if (!nlm) { FreeLibrary(hm); return; }

    ULONG r0 = refcount_of((IUnknown *)nlm);
    void *tmp = (void *)0xdeadbeef;
    XMM_CHECK("nlm QI RO", hr = nlm->v->QueryInterface(nlm, &T_IID_NLM, (void **)g_ro));
    CHECK(hr == E_POINTER && refcount_of((IUnknown *)nlm) == r0, "netprofm: QI RO out no leak");
    CHECK(nlm->v->QueryInterface(nlm, (REFIID)g_noacc, &tmp) == E_INVALIDARG && tmp == NULL, "netprofm: QI NOACC iid clears out");
    tmp = (void *)0xdeadbeef;
    CHECK(nlm->v->QueryInterface(nlm, &T_IID_Bogus, &tmp) == E_NOINTERFACE && tmp == NULL, "netprofm: QI bogus clears out");
    CHECK(nlm->v->GetTypeInfoCount(nlm, (UINT *)g_ro) == E_POINTER, "netprofm: GetTypeInfoCount RO");
    CHECK(nlm->v->GetTypeInfo(nlm, 0, 0, (void **)g_ro) == E_POINTER, "netprofm: GetTypeInfo RO");
    CHECK(nlm->v->GetNetworks(nlm, 1, (IEnumNet_t **)g_ro) == E_POINTER, "netprofm: GetNetworks RO");
    CHECK(nlm->v->GetConnectivity(nlm, (int *)g_ro) == E_POINTER, "netprofm: GetConnectivity RO");
    CHECK(nlm->v->IsConnected(nlm, (VARIANT_BOOL *)g_ro) == E_POINTER, "netprofm: IsConnected RO");
    CHECK(nlm->v->IsConnectedToInternet(nlm, (VARIANT_BOOL *)g_ro) == E_POINTER, "netprofm: IsConnectedToInternet RO");

    ICost_t *cost = NULL;
    CHECK(nlm->v->QueryInterface(nlm, &T_IID_Cost, (void **)&cost) == S_OK && cost, "netprofm: QI CostManager");
    if (cost) {
        DWORD cval = 0;
        CHECK(cost->v->GetCost(cost, (DWORD *)g_ro, NULL) == E_POINTER, "netprofm: GetCost RO");
        CHECK(cost->v->GetCost(cost, &cval, NULL) == S_OK && cval == 1, "netprofm: GetCost valid");
        CHECK(cost->v->GetDataPlanStatus(cost, g_ro, NULL) == E_POINTER, "netprofm: GetDataPlanStatus RO");
        cost->v->Release(cost);
    }

    ICPC_t *cpc = NULL;
    CHECK(nlm->v->QueryInterface(nlm, &T_IID_CPC, (void **)&cpc) == S_OK && cpc, "netprofm: QI CPC");
    if (cpc) {
        CHECK(cpc->v->EnumConnectionPoints(cpc, (IUnknown **)g_ro) == E_POINTER, "netprofm: EnumCP RO");
        CHECK(cpc->v->FindConnectionPoint(cpc, &T_IID_NLMEv, (ICP_t **)g_ro) == E_POINTER, "netprofm: FindCP RO");
        ICP_t *cp = NULL;
        CHECK(cpc->v->FindConnectionPoint(cpc, &T_IID_NLMEv, &cp) == S_OK && cp, "netprofm: FindCP valid");
        if (cp) {
            CHECK(cp->v->GetConnectionInterface(cp, (GUID *)g_ro) == E_POINTER, "netprofm: GetConnectionInterface RO");
            CHECK(cp->v->EnumConnections(cp, (IUnknown **)g_ro) == E_POINTER, "netprofm: EnumConnections RO");
            NlmSink sink = { &g_nlmsink_vtbl, 1 };
            CHECK(cp->v->Advise(cp, (IUnknown *)&sink, (DWORD *)g_ro) == E_POINTER, "netprofm: Advise RO cookie");
            CHECK(sink.refs == 1, "netprofm: Advise RO cookie rolled back sink refs=%ld", (long)sink.refs);
            DWORD ck = 0;
            XMM_CHECK("nlm Advise", hr = cp->v->Advise(cp, (IUnknown *)&sink, &ck));
            CHECK(hr == S_OK && ck != 0 && sink.refs == 2, "netprofm: Advise valid ck=%lu refs=%ld", (unsigned long)ck, (long)sink.refs);
            XMM_CHECK("nlm Unadvise", hr = cp->v->Unadvise(cp, ck));
            CHECK(hr == S_OK && sink.refs == 1, "netprofm: Unadvise valid refs=%ld", (long)sink.refs);
            cp->v->Release(cp);
        }
        cpc->v->Release(cpc);
    }

    IEnumNet_t *en = NULL;
    CHECK(nlm->v->GetNetworks(nlm, 3, &en) == S_OK && en, "netprofm: GetNetworks(3)");
    if (en) {
        CHECK(en->v->Clone(en, (IEnumNet_t **)g_ro) == E_POINTER, "netprofm: Enum::Clone RO");
        CHECK(en->v->get__NewEnum(en, (IUnknown **)g_ro) == E_POINTER, "netprofm: Enum::get__NewEnum RO");
        INet_t *net = (INet_t *)0xdeadbeef;
        CHECK(en->v->Next(en, 1, &net, (ULONG *)g_ro) == E_POINTER && net == (INet_t *)0xdeadbeef,
              "netprofm: Enum::Next RO fetched does not clobber out");
        ULONG got = 0;
        net = NULL;
        hr = en->v->Next(en, 1, &net, &got);
        if (hr == S_OK && net) {
            /* Test >255-char BSTR SetName/GetName (artificial cap removed) */
            WCHAR big[320];
            for (int k = 0; k < 319; k++) big[k] = (WCHAR)('A' + (k % 26));
            big[319] = 0;
            BSTR b_in = SysAllocString(big);
            CHECK(net->v->SetName(net, b_in) == S_OK, "netprofm: SetName 319 chars (>255 cap removed)");
            BSTR b_out = NULL;
            CHECK(net->v->GetName(net, (BSTR *)g_ro) == E_POINTER, "netprofm: GetName RO");
            CHECK(net->v->GetName(net, &b_out) == S_OK && b_out && wcslen(b_out) == 319, "netprofm: GetName roundtrip 319 chars");
            SysFreeString(b_out);
            SysFreeString(b_in);
            DWORD c1 = 0x11111111u, c2 = 0x22222222u, c3 = 0x33333333u;
            CHECK(net->v->GetTimeCreatedAndConnected(net, &c1, &c2, &c3, (DWORD *)g_ro) == E_POINTER &&
                  c1 == 0x11111111u && c2 == 0x22222222u && c3 == 0x33333333u,
                  "netprofm: GetTimeCreatedAndConnected multi-out non-clobber");
            net->v->Release(net);
        }
        en->v->Release(en);
    }

    nlm->v->Release(nlm);
    FreeLibrary(hm);
}

/* ============================================================================
 * 2. dsound_capture.cpp
 * ============================================================================ */
static const GUID T_DSDEVID_DefaultPlayback = { 0xDEF00000, 0x9C6D, 0x47ED, { 0xAA, 0xF1, 0x4D, 0xDA, 0x8F, 0x2B, 0x5C, 0x03 } };
static const GUID T_IID_IDSCB = { 0xB0210782, 0x89CD, 0x11D0, { 0xAF, 0x08, 0x00, 0xA0, 0xC9, 0x25, 0xCD, 0x16 } };

typedef struct IDSC_t IDSC_t;
typedef struct IDSCB_t IDSCB_t;
typedef struct { DWORD dwSize, dwFlags, dwBufferBytes, dwReserved; } DSCBCAPS_t;
typedef struct { DWORD dwSize, dwFlags, dwBufferBytes, dwReserved; WAVEFORMATEX *lpwfxFormat; DWORD dwFXCount; void *lpDSCFXDesc; } DSCBUFFERDESC_t;
typedef struct { DWORD dwSize, dwFlags, dwFormats, dwChannels; } DSCCAPS_t;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDSC_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IDSC_t *);
    ULONG   (WINAPI *Release)(IDSC_t *);
    HRESULT (WINAPI *CreateCaptureBuffer)(IDSC_t *, const DSCBUFFERDESC_t *, IDSCB_t **, IUnknown *);
    HRESULT (WINAPI *GetCaps)(IDSC_t *, DSCCAPS_t *);
    HRESULT (WINAPI *Initialize)(IDSC_t *, const GUID *);
} IDSC_Vtbl;
struct IDSC_t { const IDSC_Vtbl *v; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDSCB_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IDSCB_t *);
    ULONG   (WINAPI *Release)(IDSCB_t *);
    HRESULT (WINAPI *GetCaps)(IDSCB_t *, DSCBCAPS_t *);
    HRESULT (WINAPI *GetCurrentPosition)(IDSCB_t *, DWORD *, DWORD *);
    HRESULT (WINAPI *GetFormat)(IDSCB_t *, WAVEFORMATEX *, DWORD, DWORD *);
    HRESULT (WINAPI *GetStatus)(IDSCB_t *, DWORD *);
    HRESULT (WINAPI *Initialize)(IDSCB_t *, IDSC_t *, const DSCBUFFERDESC_t *);
    HRESULT (WINAPI *Lock)(IDSCB_t *, DWORD, DWORD, void **, DWORD *, void **, DWORD *, DWORD);
    HRESULT (WINAPI *Start)(IDSCB_t *, DWORD);
    HRESULT (WINAPI *Stop)(IDSCB_t *);
    HRESULT (WINAPI *Unlock)(IDSCB_t *, void *, DWORD, void *, DWORD);
    HRESULT (WINAPI *GetObjectInPath)(IDSCB_t *, REFGUID, DWORD, REFGUID, void **);
    HRESULT (WINAPI *GetFXStatus)(IDSCB_t *, DWORD, DWORD *);
} IDSCB_Vtbl;
struct IDSCB_t { const IDSCB_Vtbl *v; };

typedef HRESULT (WINAPI *pfn_GetDeviceID)(const GUID *, GUID *);
typedef HRESULT (WINAPI *pfn_DirectSoundCaptureCreate8)(const GUID *, IDSC_t **, IUnknown *);
typedef HRESULT (WINAPI *pfn_DirectSoundFullDuplexCreate)(const GUID *, const GUID *, const void *, const void *, HWND, DWORD, void **, void **, void **, IUnknown *);

static void test_dsound_capture(void)
{
    HMODULE hm = LoadLibraryA("dsound.dll");
    CHECK(hm != NULL, "dsound_capture: LoadLibrary");
    if (!hm) return;

    pfn_GetDeviceID pGetDeviceID = (pfn_GetDeviceID)(void *)GetProcAddress(hm, "GetDeviceID");
    pfn_DirectSoundCaptureCreate8 pDSCC8 = (pfn_DirectSoundCaptureCreate8)(void *)GetProcAddress(hm, "DirectSoundCaptureCreate8");
    pfn_DirectSoundFullDuplexCreate pDSFDC = (pfn_DirectSoundFullDuplexCreate)(void *)GetProcAddress(hm, "DirectSoundFullDuplexCreate");
    CHECK(pGetDeviceID && pDSCC8 && pDSFDC, "dsound_capture: exports present");
    if (pDSFDC) {
        void *fd_out = (void *)0xdeadbeef, *cb_out = (void *)0xfeedface;
        CHECK(pDSFDC(NULL, NULL, NULL, NULL, NULL, 1, &fd_out, &cb_out, (void **)g_ro, NULL) == E_INVALIDARG &&
              fd_out == (void *)0xdeadbeef && cb_out == (void *)0xfeedface,
              "dsound_capture: DirectSoundFullDuplexCreate RO rbuf must not clobber out/cbuf");
        CHECK(pDSFDC(NULL, NULL, NULL, NULL, NULL, 1, &fd_out, &cb_out, &cb_out, (IUnknown *)0x1234) == CLASS_E_NOAGGREGATION &&
              fd_out == (void *)0xdeadbeef,
              "dsound_capture: DirectSoundFullDuplexCreate outer!=NULL must not clobber out");
    }
    if (pGetDeviceID) {
        GUID dst = {0};
        CHECK(pGetDeviceID((const GUID *)g_noacc, &dst) == E_INVALIDARG, "dsound_capture: GetDeviceID NOACC src");
        CHECK(pGetDeviceID(&T_DSDEVID_DefaultPlayback, (GUID *)g_ro) == E_INVALIDARG, "dsound_capture: GetDeviceID RO dst");
        CHECK(pGetDeviceID(&T_DSDEVID_DefaultPlayback, &dst) == S_OK, "dsound_capture: GetDeviceID valid");
    }

    if (pDSCC8) {
        IDSC_t *dsc = NULL;
        CHECK(pDSCC8(NULL, (IDSC_t **)g_ro, NULL) == E_INVALIDARG, "dsound_capture: DSCC8 RO out");
        CHECK(pDSCC8((const GUID *)g_noacc, &dsc, NULL) == E_INVALIDARG && dsc == NULL, "dsound_capture: DSCC8 NOACC guid");
        HRESULT hr = pDSCC8(NULL, &dsc, NULL);
        CHECK(hr == S_OK && dsc != NULL, "dsound_capture: DSCC8 valid hr=0x%08lx", (unsigned long)hr);
        if (dsc) {
            CHECK(dsc->v->GetCaps(dsc, (DSCCAPS_t *)g_ro) == E_INVALIDARG, "dsound_capture: DSC::GetCaps RO");
            WAVEFORMATEX wfx = { WAVE_FORMAT_PCM, 1, 44100, 88200, 2, 16, 0 };
            DSCBUFFERDESC_t desc = { sizeof(desc), 0, 8820, 0, &wfx, 0, NULL };
            IDSCB_t *buf = NULL;
            CHECK(dsc->v->CreateCaptureBuffer(dsc, &desc, (IDSCB_t **)g_ro, NULL) == E_INVALIDARG, "dsound_capture: CreateCaptureBuffer RO out");
            hr = dsc->v->CreateCaptureBuffer(dsc, &desc, &buf, NULL);
            CHECK(hr == S_OK && buf != NULL, "dsound_capture: CreateCaptureBuffer valid hr=0x%08lx", (unsigned long)hr);
            if (buf) {
                CHECK(buf->v->GetCaps(buf, (DSCBCAPS_t *)g_noacc) == E_INVALIDARG, "dsound_capture: CB::GetCaps NOACC");
                CHECK(buf->v->GetCaps(buf, (DSCBCAPS_t *)g_ro) == E_INVALIDARG, "dsound_capture: CB::GetCaps RO");
                DSCBCAPS_t caps = { sizeof(caps), 0, 0, 0 };
                CHECK(buf->v->GetCaps(buf, &caps) == S_OK && caps.dwBufferBytes == 8820, "dsound_capture: CB::GetCaps valid");

                DWORD cap_pos = 0x55555555u, read_pos = 0x66666666u;
                XMM_CHECK("CB GetCurrentPosition RO", hr = buf->v->GetCurrentPosition(buf, &cap_pos, (DWORD *)g_ro));
                CHECK(hr == E_INVALIDARG && cap_pos == 0x55555555u, "dsound_capture: CB::GetCurrentPosition multi-out non-clobber");
                CHECK(buf->v->GetCurrentPosition(buf, &cap_pos, &read_pos) == S_OK, "dsound_capture: CB::GetCurrentPosition valid");

                DWORD st = 0x77777777u;
                XMM_CHECK("CB GetStatus RO", hr = buf->v->GetStatus(buf, (DWORD *)g_ro));
                CHECK(hr == E_INVALIDARG, "dsound_capture: CB::GetStatus RO");
                CHECK(buf->v->GetStatus(buf, &st) == S_OK && st == 0, "dsound_capture: CB::GetStatus valid");

                void *p1 = (void *)0xdeadbeef, *p2 = (void *)0xdeadbeef;
                DWORD n1 = 0xaaaaaaaau, n2 = 0xbbbbbbbbu;
                CHECK(buf->v->Lock(buf, 0, 64, &p1, (DWORD *)g_ro, NULL, NULL, 0) == E_INVALIDARG && p1 == (void *)0xdeadbeef,
                      "dsound_capture: CB::Lock multi-out non-clobber (n1 RO)");
                CHECK(buf->v->Lock(buf, 0, 64, &p1, &n1, (void **)g_ro, &n2, 0) == E_INVALIDARG &&
                      p1 == (void *)0xdeadbeef && n1 == 0xaaaaaaaau,
                      "dsound_capture: CB::Lock multi-out non-clobber (p2 RO)");
                CHECK(buf->v->Lock(buf, 0, 64, &p1, &n1, &p2, &n2, 0) == S_OK && p1 && n1 == 64 && p2 == NULL && n2 == 0,
                      "dsound_capture: CB::Lock valid");
                CHECK(buf->v->Unlock(buf, p1, n1, p2, n2) == S_OK, "dsound_capture: CB::Unlock valid");

                void *obj = (void *)0xdeadbeef;
                CHECK(buf->v->GetObjectInPath(buf, &T_IID_IDSCB, 0, &T_IID_IDSCB, (void **)g_ro) == E_INVALIDARG,
                      "dsound_capture: CB::GetObjectInPath RO");
                CHECK(buf->v->GetObjectInPath(buf, &T_IID_IDSCB, 0, &T_IID_IDSCB, &obj) == (HRESULT)0x8878001Eu && obj == NULL,
                      "dsound_capture: CB::GetObjectInPath clears out");

                buf->v->Release(buf);
            }
            dsc->v->Release(dsc);
        }
    }
    FreeLibrary(hm);
}

/* ============================================================================
 * 3. dsound_fx.cpp
 * ============================================================================ */
static const GUID T_CLSID_I3DL2 = { 0xEF985E71, 0xD5C7, 0x42D4, { 0xBA, 0x4D, 0x2D, 0x07, 0x3E, 0x2E, 0x96, 0xF4 } };
static const GUID T_IID_I3DL2   = { 0x4B166A6A, 0x0D66, 0x43F3, { 0x80, 0xE3, 0xEE, 0x62, 0x80, 0xDE, 0xE1, 0xA4 } };
static const GUID T_IID_MO      = { 0xD8AD0F58, 0x5494, 0x4102, { 0x97, 0xC5, 0xEC, 0x79, 0x8E, 0x59, 0xBC, 0xF4 } };
static const GUID T_IID_MIP     = { 0x651B9AD0, 0x0FC7, 0x4AA9, { 0x95, 0x38, 0xD8, 0x99, 0x31, 0x01, 0x07, 0x41 } };
static const GUID T_IID_MP      = { 0x6D6CBB61, 0xA223, 0x44AA, { 0x84, 0x2F, 0xA2, 0xF0, 0x67, 0x50, 0xBE, 0x6E } };
static const GUID T_IID_MPI     = { 0x6D6CBB60, 0xA223, 0x44AA, { 0x84, 0x2F, 0xA2, 0xF0, 0x67, 0x50, 0xBE, 0x6D } };
static const GUID T_IID_PS      = { 0x00000109, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID T_MT_Audio    = { 0x73647561, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71 } };
static const GUID T_ST_PCM      = { 0x00000001, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71 } };
static const GUID T_FT_WFX      = { 0x05589F81, 0xC356, 0x11CE, { 0xBF, 0x01, 0x00, 0xAA, 0x00, 0x55, 0x59, 0x5A } };

typedef struct {
    LONG lRoom, lRoomHF;
    float flRoomRolloffFactor, flDecayTime, flDecayHFRatio;
    LONG lReflections;
    float flReflectionsDelay;
    LONG lReverb;
    float flReverbDelay, flDiffusion, flDensity, flHFReference;
} DSFXI3DL2_t;

typedef struct {
    GUID majortype, subtype;
    BOOL bFixedSizeSamples, bTemporalCompression;
    ULONG lSampleSize;
    GUID formattype;
    IUnknown *pUnk;
    ULONG cbFormat;
    BYTE *pbFormat;
} DMO_MT_t;

typedef struct II3DL2_t II3DL2_t;
typedef struct IMO_t IMO_t;
typedef struct IMIP_t IMIP_t;
typedef struct IMP_t IMP_t;
typedef struct IMPI_t IMPI_t;
typedef struct IPS_t IPS_t;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(II3DL2_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(II3DL2_t *);
    ULONG   (WINAPI *Release)(II3DL2_t *);
    HRESULT (WINAPI *SetAllParameters)(II3DL2_t *, const DSFXI3DL2_t *);
    HRESULT (WINAPI *GetAllParameters)(II3DL2_t *, DSFXI3DL2_t *);
    HRESULT (WINAPI *SetPreset)(II3DL2_t *, DWORD);
    HRESULT (WINAPI *GetPreset)(II3DL2_t *, DWORD *);
    HRESULT (WINAPI *SetQuality)(II3DL2_t *, LONG);
    HRESULT (WINAPI *GetQuality)(II3DL2_t *, LONG *);
} II3DL2_Vtbl;
struct II3DL2_t { const II3DL2_Vtbl *v; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMO_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMO_t *);
    ULONG   (WINAPI *Release)(IMO_t *);
    HRESULT (WINAPI *GetStreamCount)(IMO_t *, DWORD *, DWORD *);
    HRESULT (WINAPI *GetInputStreamInfo)(IMO_t *, DWORD, DWORD *);
    HRESULT (WINAPI *GetOutputStreamInfo)(IMO_t *, DWORD, DWORD *);
    HRESULT (WINAPI *GetInputType)(IMO_t *, DWORD, DWORD, DMO_MT_t *);
    HRESULT (WINAPI *GetOutputType)(IMO_t *, DWORD, DWORD, DMO_MT_t *);
    HRESULT (WINAPI *SetInputType)(IMO_t *, DWORD, const DMO_MT_t *, DWORD);
    HRESULT (WINAPI *SetOutputType)(IMO_t *, DWORD, const DMO_MT_t *, DWORD);
    HRESULT (WINAPI *GetInputCurrentType)(IMO_t *, DWORD, DMO_MT_t *);
    HRESULT (WINAPI *GetOutputCurrentType)(IMO_t *, DWORD, DMO_MT_t *);
    HRESULT (WINAPI *GetInputSizeInfo)(IMO_t *, DWORD, DWORD *, DWORD *, DWORD *);
    HRESULT (WINAPI *GetOutputSizeInfo)(IMO_t *, DWORD, DWORD *, DWORD *);
    HRESULT (WINAPI *GetInputMaxLatency)(IMO_t *, DWORD, LONGLONG *);
    HRESULT (WINAPI *SetInputMaxLatency)(IMO_t *, DWORD, LONGLONG);
    HRESULT (WINAPI *Flush)(IMO_t *);
    HRESULT (WINAPI *Discontinuity)(IMO_t *, DWORD);
    HRESULT (WINAPI *AllocateStreamingResources)(IMO_t *);
    HRESULT (WINAPI *FreeStreamingResources)(IMO_t *);
    HRESULT (WINAPI *GetInputStatus)(IMO_t *, DWORD, DWORD *);
    HRESULT (WINAPI *ProcessInput)(IMO_t *, DWORD, void *, DWORD, LONGLONG, LONGLONG);
    HRESULT (WINAPI *ProcessOutput)(IMO_t *, DWORD, DWORD, void *, DWORD *);
    HRESULT (WINAPI *Lock)(IMO_t *, LONG);
} IMO_Vtbl;
struct IMO_t { const IMO_Vtbl *v; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMIP_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMIP_t *);
    ULONG   (WINAPI *Release)(IMIP_t *);
    HRESULT (WINAPI *Process)(IMIP_t *, ULONG, BYTE *, LONGLONG, DWORD);
    HRESULT (WINAPI *Clone)(IMIP_t *, IMIP_t **);
    HRESULT (WINAPI *GetLatency)(IMIP_t *, LONGLONG *);
} IMIP_Vtbl;
struct IMIP_t { const IMIP_Vtbl *v; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMP_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMP_t *);
    ULONG   (WINAPI *Release)(IMP_t *);
    HRESULT (WINAPI *GetParam)(IMP_t *, DWORD, float *);
    HRESULT (WINAPI *SetParam)(IMP_t *, DWORD, float);
} IMP_Vtbl;
struct IMP_t { const IMP_Vtbl *v; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMPI_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMPI_t *);
    ULONG   (WINAPI *Release)(IMPI_t *);
    HRESULT (WINAPI *GetParamCount)(IMPI_t *, DWORD *);
    HRESULT (WINAPI *GetParamInfo)(IMPI_t *, DWORD, void *);
    HRESULT (WINAPI *GetParamText)(IMPI_t *, DWORD, WCHAR **);
    HRESULT (WINAPI *GetNumTimeFormats)(IMPI_t *, DWORD *);
    HRESULT (WINAPI *GetSupportedTimeFormat)(IMPI_t *, DWORD, GUID *);
    HRESULT (WINAPI *GetCurrentTimeFormat)(IMPI_t *, GUID *, DWORD *);
} IMPI_Vtbl;
struct IMPI_t { const IMPI_Vtbl *v; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IPS_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IPS_t *);
    ULONG   (WINAPI *Release)(IPS_t *);
    HRESULT (WINAPI *GetClassID)(IPS_t *, GUID *);
    HRESULT (WINAPI *IsDirty)(IPS_t *);
    HRESULT (WINAPI *Load)(IPS_t *, void *);
    HRESULT (WINAPI *Save)(IPS_t *, void *, BOOL);
    HRESULT (WINAPI *GetSizeMax)(IPS_t *, ULONGLONG *);
} IPS_Vtbl;
struct IPS_t { const IPS_Vtbl *v; };

static void test_dsound_fx(void)
{
    HMODULE hm = LoadLibraryA("dsdmo.dll");
    CHECK(hm != NULL, "dsound_fx: LoadLibrary(dsdmo.dll)");
    if (hm) {
        pfn_DllGetClassObject dgco = (pfn_DllGetClassObject)(void *)GetProcAddress(hm, "DllGetClassObject");
        CHECK(dgco != NULL, "dsound_fx: dsdmo DllGetClassObject");
        if (dgco) {
            void *out = (void *)0xdeadbeef;
            CHECK(dgco(&T_CLSID_I3DL2, &IID_IClassFactory, (void **)g_ro) == E_POINTER, "dsound_fx: dsdmo DGCO RO out");
            CHECK(dgco((const GUID *)g_noacc, &IID_IClassFactory, &out) == E_INVALIDARG && out == NULL, "dsound_fx: dsdmo DGCO NOACC clsid");
        }
    }

    II3DL2_t *fx = NULL;
    HRESULT hr = CoCreateInstance(&T_CLSID_I3DL2, NULL, CLSCTX_INPROC_SERVER, &T_IID_I3DL2, (void **)&fx);
    CHECK(hr == S_OK && fx != NULL, "dsound_fx: CoCreateInstance I3DL2 hr=0x%08lx", (unsigned long)hr);
    if (!fx) { if (hm) FreeLibrary(hm); return; }

    ULONG r0 = refcount_of((IUnknown *)fx);
    XMM_CHECK("fx QI RO", hr = fx->v->QueryInterface(fx, &T_IID_MO, (void **)g_ro));
    CHECK(hr == E_POINTER && refcount_of((IUnknown *)fx) == r0, "dsound_fx: QI DMO RO out no ref leak");
    CHECK(fx->v->SetAllParameters(fx, (const DSFXI3DL2_t *)g_noacc) == E_POINTER, "dsound_fx: SetAllParameters NOACC");
    CHECK(fx->v->GetAllParameters(fx, (DSFXI3DL2_t *)g_ro) == E_POINTER, "dsound_fx: GetAllParameters RO");
    CHECK(fx->v->GetPreset(fx, (DWORD *)g_ro) == E_POINTER, "dsound_fx: GetPreset RO");
    CHECK(fx->v->GetQuality(fx, (LONG *)g_ro) == E_POINTER, "dsound_fx: GetQuality RO");

    IMO_t *mo = NULL;
    CHECK(fx->v->QueryInterface(fx, &T_IID_MO, (void **)&mo) == S_OK && mo, "dsound_fx: QI IMediaObject");
    if (mo) {
        DWORD in_c = 0x12345678u, out_c = 0x87654321u;
        CHECK(mo->v->GetStreamCount(mo, &in_c, (DWORD *)g_ro) == E_POINTER && in_c == 0x12345678u,
              "dsound_fx: GetStreamCount multi-out non-clobber");
        CHECK(mo->v->GetStreamCount(mo, &in_c, &out_c) == S_OK && in_c == 1 && out_c == 1, "dsound_fx: GetStreamCount valid");
        CHECK(mo->v->GetInputStreamInfo(mo, 0, (DWORD *)g_ro) == E_POINTER, "dsound_fx: GetInputStreamInfo RO");
        CHECK(mo->v->GetOutputStreamInfo(mo, 0, (DWORD *)g_ro) == E_POINTER, "dsound_fx: GetOutputStreamInfo RO");
        CHECK(mo->v->GetInputType(mo, 0, 0, (DMO_MT_t *)g_ro) == E_POINTER, "dsound_fx: GetInputType RO");
        CHECK(mo->v->GetInputStatus(mo, 0, (DWORD *)g_ro) == E_POINTER, "dsound_fx: GetInputStatus RO");

        /* SetInputType with valid format + verify GetOutputType / GetInputSizeInfo RO non-clobber */
        WAVEFORMATEX wf = { WAVE_FORMAT_PCM, 2, 44100, 176400, 4, 16, 0 };
        DMO_MT_t mt = { T_MT_Audio, T_ST_PCM, TRUE, FALSE, 4, T_FT_WFX, NULL, sizeof(wf), (BYTE *)&wf };
        DMO_MT_t bad_mt = mt; bad_mt.pbFormat = (BYTE *)g_noacc;
        CHECK(mo->v->SetInputType(mo, 0, &bad_mt, 0) == (HRESULT)0x80040205, "dsound_fx: SetInputType NOACC pbFormat");
        CHECK(mo->v->SetInputType(mo, 0, &mt, 0) == S_OK, "dsound_fx: SetInputType valid");
        CHECK(mo->v->SetOutputType(mo, 0, &mt, 0) == S_OK, "dsound_fx: SetOutputType valid");
        CHECK(mo->v->GetOutputType(mo, 0, 0, (DMO_MT_t *)g_ro) == E_POINTER, "dsound_fx: GetOutputType RO");
        CHECK(mo->v->GetInputCurrentType(mo, 0, (DMO_MT_t *)g_ro) == E_POINTER, "dsound_fx: GetInputCurrentType RO");
        DWORD s1 = 0x1111u, s2 = 0x2222u;
        CHECK(mo->v->GetInputSizeInfo(mo, 0, &s1, &s2, (DWORD *)g_ro) == E_POINTER && s1 == 0x1111u && s2 == 0x2222u,
              "dsound_fx: GetInputSizeInfo multi-out non-clobber");
        CHECK(mo->v->GetOutputSizeInfo(mo, 0, &s1, (DWORD *)g_ro) == E_POINTER && s1 == 0x1111u,
              "dsound_fx: GetOutputSizeInfo multi-out non-clobber");
        CHECK(mo->v->ProcessOutput(mo, 0, 1, g_noacc, (DWORD *)g_ro) == E_POINTER, "dsound_fx: ProcessOutput RO status");
        mo->v->Release(mo);
    }

    IMIP_t *mip = NULL;
    CHECK(fx->v->QueryInterface(fx, &T_IID_MIP, (void **)&mip) == S_OK && mip, "dsound_fx: QI IMediaObjectInPlace");
    if (mip) {
        CHECK(mip->v->Clone(mip, (IMIP_t **)g_ro) == E_POINTER, "dsound_fx: Clone RO");
        CHECK(mip->v->GetLatency(mip, (LONGLONG *)g_ro) == E_POINTER, "dsound_fx: GetLatency RO");
        BYTE pcm[64] = {0};
        CHECK(mip->v->Process(mip, sizeof(pcm), pcm, 0, 0) == S_OK, "dsound_fx: Process valid (SysvScopedLock path)");
        mip->v->Release(mip);
    }

    IMP_t *mp = NULL;
    CHECK(fx->v->QueryInterface(fx, &T_IID_MP, (void **)&mp) == S_OK && mp, "dsound_fx: QI IMediaParams");
    if (mp) {
        XMM_CHECK("fx GetParam RO", hr = mp->v->GetParam(mp, 0, (float *)g_ro));
        CHECK(hr == E_POINTER, "dsound_fx: GetParam RO");
        float fv = 0.0f;
        CHECK(mp->v->GetParam(mp, 0, &fv) == S_OK, "dsound_fx: GetParam valid");
        mp->v->Release(mp);
    }

    IMPI_t *mpi = NULL;
    CHECK(fx->v->QueryInterface(fx, &T_IID_MPI, (void **)&mpi) == S_OK && mpi, "dsound_fx: QI IMediaParamInfo");
    if (mpi) {
        CHECK(mpi->v->GetParamCount(mpi, (DWORD *)g_ro) == E_POINTER, "dsound_fx: GetParamCount RO");
        CHECK(mpi->v->GetParamText(mpi, 0, (WCHAR **)g_ro) == E_POINTER, "dsound_fx: GetParamText RO");
        CHECK(mpi->v->GetNumTimeFormats(mpi, (DWORD *)g_ro) == E_POINTER, "dsound_fx: GetNumTimeFormats RO");
        mpi->v->Release(mpi);
    }

    IPS_t *ps = NULL;
    CHECK(fx->v->QueryInterface(fx, &T_IID_PS, (void **)&ps) == S_OK && ps, "dsound_fx: QI IPersistStream");
    if (ps) {
        CHECK(ps->v->GetClassID(ps, (GUID *)g_ro) == E_POINTER, "dsound_fx: GetClassID RO");
        CHECK(ps->v->GetSizeMax(ps, (ULONGLONG *)g_ro) == E_POINTER, "dsound_fx: GetSizeMax RO");
        ps->v->Release(ps);
    }

    fx->v->Release(fx);
    if (hm) FreeLibrary(hm);
}

/* ============================================================================
 * 4. mmdevapi.cpp
 * ============================================================================ */
static const GUID T_CLSID_MMDevEnum = { 0xBCDE0395, 0xE52F, 0x467C, { 0x8E, 0x3D, 0xC4, 0x57, 0x92, 0x91, 0x69, 0x2E } };
static const GUID T_IID_IAudioClient = { 0x1CB9AD4C, 0xDBFA, 0x4C32, { 0xB1, 0x78, 0xC2, 0xF5, 0x68, 0xA7, 0x03, 0xB2 } };
static const GUID T_IID_IMediaDeviceStatics = { 0xAA2D9A40, 0x909F, 0x4BBA, { 0xBF, 0x8B, 0x0C, 0x0D, 0x29, 0x6F, 0x14, 0xF0 } };

typedef struct IActOp_t IActOp_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IActOp_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IActOp_t *);
    ULONG   (WINAPI *Release)(IActOp_t *);
    HRESULT (WINAPI *GetActivateResult)(IActOp_t *, HRESULT *, IUnknown **);
} IActOp_Vtbl;
struct IActOp_t { const IActOp_Vtbl *v; };

typedef struct ActCb ActCb;
struct ActCbVtbl {
    HRESULT (WINAPI *QueryInterface)(ActCb *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ActCb *);
    ULONG   (WINAPI *Release)(ActCb *);
    HRESULT (WINAPI *ActivateCompleted)(ActCb *, IActOp_t *);
};
struct ActCb { const struct ActCbVtbl *v; LONG refs; HANDLE ev; };
static HRESULT WINAPI actcb_qi(ActCb *c, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown)) { InterlockedIncrement(&c->refs); *out = c; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI actcb_addref(ActCb *c) { return (ULONG)InterlockedIncrement(&c->refs); }
static ULONG WINAPI actcb_release(ActCb *c) { return (ULONG)InterlockedDecrement(&c->refs); }
static HRESULT WINAPI actcb_done(ActCb *c, IActOp_t *op) { (void)op; SetEvent(c->ev); return S_OK; }
static const struct ActCbVtbl g_actcb_vtbl = { actcb_qi, actcb_addref, actcb_release, actcb_done };

typedef HRESULT (WINAPI *pfn_ActivateAudioInterfaceAsync)(LPCWSTR, REFIID, PROPVARIANT *, ActCb *, IActOp_t **);
typedef DWORD (WINAPI *pfn_modMessage)(UINT, UINT, DWORD_PTR, DWORD_PTR, DWORD_PTR);

typedef struct IMDS_t IMDS_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMDS_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMDS_t *);
    ULONG   (WINAPI *Release)(IMDS_t *);
    HRESULT (WINAPI *GetIids)(IMDS_t *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(IMDS_t *, void **);
    HRESULT (WINAPI *GetTrustLevel)(IMDS_t *, int *);
    HRESULT (WINAPI *GetAudioCaptureSelector)(IMDS_t *, void **);
    HRESULT (WINAPI *GetAudioRenderSelector)(IMDS_t *, void **);
    HRESULT (WINAPI *GetVideoCaptureSelector)(IMDS_t *, void **);
    HRESULT (WINAPI *GetDefaultAudioCaptureId)(IMDS_t *, int, void **);
    HRESULT (WINAPI *GetDefaultAudioRenderId)(IMDS_t *, int, void **);
} IMDS_Vtbl;
struct IMDS_t { const IMDS_Vtbl *v; };

static void test_mmdevapi(void)
{
    HMODULE hm = LoadLibraryA("mmdevapi.dll");
    CHECK(hm != NULL, "mmdevapi: LoadLibrary");
    if (!hm) return;

    pfn_DllGetClassObject dgco = (pfn_DllGetClassObject)(void *)GetProcAddress(hm, "DllGetClassObject");
    if (dgco) {
        void *out = (void *)0xdeadbeef;
        CHECK(dgco(&T_CLSID_MMDevEnum, &IID_IClassFactory, (void **)g_ro) == E_POINTER, "mmdevapi: DGCO RO out");
        CHECK(dgco((const GUID *)g_noacc, &IID_IClassFactory, &out) == E_POINTER && out == NULL, "mmdevapi: DGCO NOACC clsid");
    }

    HMODULE has = LoadLibraryA("audioses.dll");
    if (has) {
        pfn_DllGetClassObject as_dgco = (pfn_DllGetClassObject)(void *)GetProcAddress(has, "DllGetClassObject");
        if (as_dgco) {
            void *out = (void *)0xdeadbeef;
            CHECK(as_dgco(&T_IID_IAudioClient, &IID_IClassFactory, (void **)g_ro) == E_POINTER, "audioses: DGCO RO out");
            CHECK(as_dgco((const GUID *)g_noacc, &IID_IClassFactory, &out) == E_POINTER && out == NULL, "audioses: DGCO NOACC clsid");
        }
        FreeLibrary(has);
    }

    pfn_modMessage pMod = (pfn_modMessage)(void *)GetProcAddress(hm, "modMessage");
    if (pMod) {
        CHECK(pMod(0, 3 /* MODM_OPEN */, (DWORD_PTR)g_ro, (DWORD_PTR)g_noacc, 0) == MMSYSERR_INVALPARAM, "mmdevapi: modMessage OPEN RO user");
    }

    pfn_ActivateAudioInterfaceAsync pAct = (pfn_ActivateAudioInterfaceAsync)(void *)GetProcAddress(hm, "ActivateAudioInterfaceAsync");
    CHECK(pAct != NULL, "mmdevapi: ActivateAudioInterfaceAsync");
    if (pAct) {
        ActCb cb = { &g_actcb_vtbl, 1, CreateEventW(NULL, TRUE, FALSE, NULL) };
        IActOp_t *op = NULL;
        CHECK(pAct(L"{e6327cad-dcec-4949-ae8a-991e976a79d2}", &T_IID_IAudioClient, NULL, &cb, (IActOp_t **)g_ro) == E_POINTER,
              "mmdevapi: ActivateAudioInterfaceAsync RO op_out");
        HRESULT hr = pAct(L"{e6327cad-dcec-4949-ae8a-991e976a79d2}", &T_IID_IAudioClient, NULL, &cb, &op);
        CHECK(hr == S_OK && op != NULL, "mmdevapi: ActivateAudioInterfaceAsync valid hr=0x%08lx", (unsigned long)hr);
        if (op) {
            CHECK(WaitForSingleObject(cb.ev, 5000) == WAIT_OBJECT_0, "mmdevapi: ActivateCompleted signaled");
            HRESULT act_hr = (HRESULT)0x12345678;
            IUnknown *ac = NULL;
            XMM_CHECK("mmdevapi GetActivateResult RO", hr = op->v->GetActivateResult(op, &act_hr, (IUnknown **)g_ro));
            CHECK(hr == E_POINTER && act_hr == (HRESULT)0x12345678, "mmdevapi: GetActivateResult multi-out non-clobber");
            CHECK(op->v->GetActivateResult(op, (HRESULT *)g_ro, &ac) == E_POINTER && ac == NULL, "mmdevapi: GetActivateResult RO hr");
            CHECK(op->v->GetActivateResult(op, &act_hr, &ac) == S_OK, "mmdevapi: GetActivateResult valid");
            if (ac) IUnknown_Release(ac);
            op->v->Release(op);
        }
        CloseHandle(cb.ev);
    }

    HMODULE hcb = LoadLibraryA("combase.dll");
    if (hcb) {
        typedef HRESULT (WINAPI *pfn_WCS)(LPCWSTR, UINT32, void **);
        typedef HRESULT (WINAPI *pfn_WDS)(void *);
        typedef HRESULT (WINAPI *pfn_RoGAF)(void *, REFIID, void **);
        pfn_WCS pWCS = (pfn_WCS)(void *)GetProcAddress(hcb, "WindowsCreateString");
        pfn_WDS pWDS = (pfn_WDS)(void *)GetProcAddress(hcb, "WindowsDeleteString");
        pfn_RoGAF pRoGAF = (pfn_RoGAF)(void *)GetProcAddress(hcb, "RoGetActivationFactory");
        if (pWCS && pWDS && pRoGAF) {
            void *hcls = NULL;
            const WCHAR cls[] = L"Windows.Media.Devices.MediaDevice";
            if (pWCS(cls, (UINT32)(sizeof(cls) / sizeof(WCHAR) - 1), &hcls) == S_OK) {
                IMDS_t *mds = NULL;
                HRESULT hr = pRoGAF(hcls, &T_IID_IMediaDeviceStatics, (void **)&mds);
                CHECK(hr == S_OK && mds != NULL, "mmdevapi: MediaDevice statics hr=0x%08lx", (unsigned long)hr);
                if (mds) {
                    CHECK(mds->v->GetTrustLevel(mds, (int *)g_ro) == E_POINTER, "mmdevapi: MediaDevice GetTrustLevel RO");
                    CHECK(mds->v->GetAudioRenderSelector(mds, (void **)g_ro) == E_POINTER, "mmdevapi: MediaDevice GetAudioRenderSelector RO");
                    CHECK(mds->v->GetDefaultAudioRenderId(mds, 0, (void **)g_ro) == E_POINTER, "mmdevapi: MediaDevice GetDefaultAudioRenderId RO");
                    void *hs = NULL;
                    CHECK(mds->v->GetAudioRenderSelector(mds, &hs) == S_OK && hs != NULL, "mmdevapi: MediaDevice GetAudioRenderSelector valid");
                    if (hs) pWDS(hs);
                    mds->v->Release(mds);
                }
                pWDS(hcls);
            }
        }
        FreeLibrary(hcb);
    }
    FreeLibrary(hm);
}

/* ============================================================================
 * 5. dxva2.cpp
 * ============================================================================ */
static const GUID T_IID_D3D9     = { 0xd0223b96, 0xbf7a, 0x43fd, { 0x92, 0xbd, 0xa4, 0x3b, 0x0d, 0x82, 0xb9, 0xeb } };
static const GUID T_IID_D3D9Ex   = { 0xb18b10ce, 0x2649, 0x405a, { 0x87, 0x0f, 0x95, 0xf7, 0x77, 0xd4, 0x31, 0x3a } };
static const GUID T_IID_DevMgr9  = { 0xa0cade0f, 0x06d5, 0x4cf4, { 0xa1, 0xc7, 0xf3, 0xcd, 0xd7, 0x25, 0xaa, 0x75 } };
static const GUID T_IID_DecSvc   = { 0xfc51a551, 0xd5e7, 0x11d9, { 0xaf, 0x55, 0x00, 0x05, 0x4e, 0x43, 0xff, 0x02 } };
static const GUID T_IID_ProcSvc  = { 0xfc51a552, 0xd5e7, 0x11d9, { 0xaf, 0x55, 0x00, 0x05, 0x4e, 0x43, 0xff, 0x02 } };
static const GUID T_IID_MemCfg   = { 0xb7f916dd, 0xdb3b, 0x49c1, { 0x84, 0xd7, 0xe4, 0x5e, 0xf9, 0x9e, 0xc7, 0x26 } };
static const GUID T_GUID_SwVP    = { 0x4553d47f, 0xee7e, 0x4e3f, { 0x94, 0x75, 0xdb, 0xf1, 0x37, 0x6c, 0x48, 0x10 } };

typedef struct MockD3D9 MockD3D9;
static HRESULT WINAPI md3d_qi(MockD3D9 *d, REFIID iid, void **out);
static ULONG   WINAPI md3d_addref(MockD3D9 *d);
static ULONG   WINAPI md3d_release(MockD3D9 *d);
static HRESULT WINAPI md3d_stub(void) { return E_NOTIMPL; }
struct MockD3D9 { void **v; LONG refs; };
static void *g_md3d_vtbl[64];
static HRESULT WINAPI md3d_qi(MockD3D9 *d, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &T_IID_D3D9) || IsEqualGUID(iid, &T_IID_D3D9Ex)) {
        InterlockedIncrement(&d->refs);
        *out = d;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI md3d_addref(MockD3D9 *d) { return (ULONG)InterlockedIncrement(&d->refs); }
static ULONG WINAPI md3d_release(MockD3D9 *d) { return (ULONG)InterlockedDecrement(&d->refs); }

typedef struct IDevMgr9_t IDevMgr9_t;
typedef struct IDecSvc_t IDecSvc_t;
typedef struct IProcSvc_t IProcSvc_t;
typedef struct IMemCfg_t IMemCfg_t;
typedef struct IVP_t IVP_t;
typedef struct IDxvaHdDev_t IDxvaHdDev_t;
typedef struct IDxvaHdVp_t IDxvaHdVp_t;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDevMgr9_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IDevMgr9_t *);
    ULONG   (WINAPI *Release)(IDevMgr9_t *);
    HRESULT (WINAPI *ResetDevice)(IDevMgr9_t *, IUnknown *, UINT);
    HRESULT (WINAPI *OpenDeviceHandle)(IDevMgr9_t *, HANDLE *);
    HRESULT (WINAPI *CloseDeviceHandle)(IDevMgr9_t *, HANDLE);
    HRESULT (WINAPI *TestDevice)(IDevMgr9_t *, HANDLE);
    HRESULT (WINAPI *LockDevice)(IDevMgr9_t *, HANDLE, void **, BOOL);
    HRESULT (WINAPI *UnlockDevice)(IDevMgr9_t *, HANDLE, BOOL);
    HRESULT (WINAPI *GetVideoService)(IDevMgr9_t *, HANDLE, REFIID, void **);
} IDevMgr9_Vtbl;
struct IDevMgr9_t { const IDevMgr9_Vtbl *v; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDecSvc_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IDecSvc_t *);
    ULONG   (WINAPI *Release)(IDecSvc_t *);
    HRESULT (WINAPI *CreateSurface)(IDecSvc_t *, UINT, UINT, UINT, UINT, UINT, DWORD, DWORD, void **, HANDLE *);
    HRESULT (WINAPI *GetDecoderDeviceGuids)(IDecSvc_t *, UINT *, GUID **);
} IDecSvc_Vtbl;
struct IDecSvc_t { const IDecSvc_Vtbl *v; };

typedef struct {
    UINT SampleWidth, SampleHeight, SampleFormat, Format;
    UINT InNum, InDen, OutNum, OutDen, UAB, Res;
} DXVA2_VD_t;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IProcSvc_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IProcSvc_t *);
    ULONG   (WINAPI *Release)(IProcSvc_t *);
    HRESULT (WINAPI *CreateSurface)(IProcSvc_t *, UINT, UINT, UINT, UINT, UINT, DWORD, DWORD, void **, HANDLE *);
    HRESULT (WINAPI *RegisterVideoProcessorSoftwareDevice)(IProcSvc_t *, void *);
    HRESULT (WINAPI *GetVideoProcessorDeviceGuids)(IProcSvc_t *, const void *, UINT *, GUID **);
    HRESULT (WINAPI *GetVideoProcessorRenderTargets)(IProcSvc_t *, REFGUID, const void *, UINT *, UINT **);
    HRESULT (WINAPI *GetVideoProcessorSubStreamFormats)(IProcSvc_t *, REFGUID, const void *, UINT, UINT *, UINT **);
    HRESULT (WINAPI *GetVideoProcessorCaps)(IProcSvc_t *, REFGUID, const void *, UINT, void *);
    HRESULT (WINAPI *GetProcAmpRange)(IProcSvc_t *, REFGUID, const void *, UINT, UINT, void *);
    HRESULT (WINAPI *GetFilterPropertyRange)(IProcSvc_t *, REFGUID, const void *, UINT, UINT, void *);
    HRESULT (WINAPI *CreateVideoProcessor)(IProcSvc_t *, REFGUID, const void *, UINT, UINT, void **);
} IProcSvc_Vtbl;
struct IProcSvc_t { const IProcSvc_Vtbl *v; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMemCfg_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMemCfg_t *);
    ULONG   (WINAPI *Release)(IMemCfg_t *);
    HRESULT (WINAPI *GetAvailableSurfaceTypeByIndex)(IMemCfg_t *, DWORD, DWORD *);
    HRESULT (WINAPI *SetSurfaceType)(IMemCfg_t *, DWORD);
} IMemCfg_Vtbl;
struct IMemCfg_t { const IMemCfg_Vtbl *v; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IVP_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IVP_t *);
    ULONG   (WINAPI *Release)(IVP_t *);
    HRESULT (WINAPI *GetVideoProcessorService)(IVP_t *, void **);
    HRESULT (WINAPI *GetCreationParameters)(IVP_t *, GUID *, DXVA2_VD_t *, UINT *, UINT *);
    HRESULT (WINAPI *GetVideoProcessorCaps)(IVP_t *, void *);
    HRESULT (WINAPI *GetProcAmpRange)(IVP_t *, UINT, void *);
    HRESULT (WINAPI *GetFilterPropertyRange)(IVP_t *, UINT, void *);
} IVP_Vtbl;
struct IVP_t { const IVP_Vtbl *v; };

typedef struct { UINT InputFrameFormat, InN, InD, InW, InH, OutN, OutD, OutW, OutH; } DXVAHD_CD_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDxvaHdDev_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IDxvaHdDev_t *);
    ULONG   (WINAPI *Release)(IDxvaHdDev_t *);
    HRESULT (WINAPI *CreateVideoSurface)(IDxvaHdDev_t *, UINT, UINT, UINT, UINT, DWORD, UINT, UINT, void **, HANDLE *);
    HRESULT (WINAPI *GetVideoProcessorDeviceCaps)(IDxvaHdDev_t *, void *);
    HRESULT (WINAPI *GetVideoProcessorOutputFormats)(IDxvaHdDev_t *, UINT, UINT *);
    HRESULT (WINAPI *GetVideoProcessorInputFormats)(IDxvaHdDev_t *, UINT, UINT *);
    HRESULT (WINAPI *GetVideoProcessorCaps)(IDxvaHdDev_t *, UINT, void *);
    HRESULT (WINAPI *GetVideoProcessorCustomRates)(IDxvaHdDev_t *, const GUID *, UINT, void *);
    HRESULT (WINAPI *GetVideoProcessorFilterRange)(IDxvaHdDev_t *, UINT, void *);
    HRESULT (WINAPI *CreateVideoProcessor)(IDxvaHdDev_t *, const GUID *, IDxvaHdVp_t **);
} IDxvaHdDev_Vtbl;
struct IDxvaHdDev_t { const IDxvaHdDev_Vtbl *v; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDxvaHdVp_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IDxvaHdVp_t *);
    ULONG   (WINAPI *Release)(IDxvaHdVp_t *);
    HRESULT (WINAPI *SetVideoProcessBltState)(IDxvaHdVp_t *, UINT, UINT, const void *);
    HRESULT (WINAPI *GetVideoProcessBltState)(IDxvaHdVp_t *, UINT, UINT, void *);
    HRESULT (WINAPI *SetVideoProcessStreamState)(IDxvaHdVp_t *, UINT, UINT, UINT, const void *);
    HRESULT (WINAPI *GetVideoProcessStreamState)(IDxvaHdVp_t *, UINT, UINT, UINT, void *);
    HRESULT (WINAPI *VideoProcessBltHD)(IDxvaHdVp_t *, void *, UINT, UINT, const void *);
} IDxvaHdVp_Vtbl;
struct IDxvaHdVp_t { const IDxvaHdVp_Vtbl *v; };

static void test_dxva2(void)
{
    for (int i = 0; i < 64; i++) g_md3d_vtbl[i] = (void *)md3d_stub;
    g_md3d_vtbl[0] = (void *)md3d_qi;
    g_md3d_vtbl[1] = (void *)md3d_addref;
    g_md3d_vtbl[2] = (void *)md3d_release;
    MockD3D9 md3d = { g_md3d_vtbl, 1 };

    HMODULE hm = LoadLibraryA("dxva2.dll");
    CHECK(hm != NULL, "dxva2: LoadLibrary");
    if (!hm) return;

    typedef HRESULT (WINAPI *pfn_CreateDM9)(UINT *, IDevMgr9_t **);
    typedef HRESULT (WINAPI *pfn_CreateVS)(IUnknown *, REFIID, void **);
    typedef HRESULT (WINAPI *pfn_CreateHD)(IUnknown *, const DXVAHD_CD_t *, UINT, void *, IDxvaHdDev_t **);
    typedef HRESULT (WINAPI *pfn_OPM_HMON)(HMONITOR, UINT, ULONG *, void ***);
    typedef BOOL    (WINAPI *pfn_GetNumPM)(HMONITOR, DWORD *);
    typedef BOOL    (WINAPI *pfn_DestroyPMs)(DWORD, void *);

    pfn_CreateDM9 pDM9 = (pfn_CreateDM9)(void *)GetProcAddress(hm, "DXVA2CreateDirect3DDeviceManager9");
    pfn_CreateVS  pVS  = (pfn_CreateVS)(void *)GetProcAddress(hm, "DXVA2CreateVideoService");
    pfn_CreateHD  pHD  = (pfn_CreateHD)(void *)GetProcAddress(hm, "DXVAHD_CreateDevice");
    pfn_OPM_HMON  pOPM = (pfn_OPM_HMON)(void *)GetProcAddress(hm, "OPMGetVideoOutputsFromHMONITOR");
    pfn_GetNumPM  pNPM = (pfn_GetNumPM)(void *)GetProcAddress(hm, "GetNumberOfPhysicalMonitorsFromHMONITOR");
    pfn_DestroyPMs pDPM = (pfn_DestroyPMs)(void *)GetProcAddress(hm, "DestroyPhysicalMonitors");

    if (pDM9) {
        UINT tok = 0;
        IDevMgr9_t *dm = NULL;
        CHECK(pDM9((UINT *)g_ro, &dm) == E_POINTER, "dxva2: CreateDM9 RO token");
        CHECK(pDM9(&tok, (IDevMgr9_t **)g_ro) == E_POINTER, "dxva2: CreateDM9 RO out");
        CHECK(pDM9(&tok, &dm) == S_OK && dm != NULL, "dxva2: CreateDM9 valid");
        if (dm) {
            ULONG r0 = refcount_of((IUnknown *)dm);
            void *tmp = (void *)0xdeadbeef;
            XMM_CHECK("dxva2 DM9 QI RO", CHECK(dm->v->QueryInterface(dm, &T_IID_DevMgr9, (void **)g_ro) == E_POINTER, "dxva2: DM9 QI RO"));
            CHECK(refcount_of((IUnknown *)dm) == r0, "dxva2: DM9 QI RO no leak");
            CHECK(dm->v->QueryInterface(dm, (REFIID)g_noacc, &tmp) == E_INVALIDARG && tmp == NULL, "dxva2: DM9 QI NOACC iid -> E_INVALIDARG");
            CHECK(dm->v->ResetDevice(dm, (IUnknown *)&md3d, tok) == S_OK, "dxva2: DM9 ResetDevice");
            CHECK(dm->v->OpenDeviceHandle(dm, (HANDLE *)g_ro) == E_POINTER, "dxva2: DM9 OpenDeviceHandle RO");
            HANDLE h = NULL;
            CHECK(dm->v->OpenDeviceHandle(dm, &h) == S_OK && h != NULL, "dxva2: DM9 OpenDeviceHandle valid");
            CHECK(dm->v->LockDevice(dm, h, (void **)g_ro, FALSE) == E_POINTER, "dxva2: DM9 LockDevice RO");
            void *ld = NULL;
            CHECK(dm->v->LockDevice(dm, h, &ld, FALSE) == S_OK && ld == (void *)&md3d, "dxva2: DM9 LockDevice valid after RO failure");
            if (ld) IUnknown_Release((IUnknown *)ld);
            CHECK(dm->v->UnlockDevice(dm, h, FALSE) == S_OK, "dxva2: DM9 UnlockDevice");
            CHECK(dm->v->GetVideoService(dm, h, &T_IID_ProcSvc, (void **)g_ro) == E_POINTER, "dxva2: DM9 GetVideoService RO");
            CHECK(dm->v->CloseDeviceHandle(dm, h) == S_OK, "dxva2: DM9 CloseDeviceHandle");
            dm->v->Release(dm);
        }
    }

    if (pVS) {
        CHECK(pVS((IUnknown *)&md3d, &T_IID_DecSvc, (void **)g_ro) == E_POINTER, "dxva2: CreateVS RO out");
        IDecSvc_t *ds = NULL;
        CHECK(pVS((IUnknown *)&md3d, &T_IID_DecSvc, (void **)&ds) == S_OK && ds, "dxva2: CreateVS DecoderService");
        if (ds) {
            void *tmp = (void *)0xdeadbeef;
            CHECK(ds->v->QueryInterface(ds, (REFIID)g_noacc, &tmp) == E_INVALIDARG && tmp == NULL, "dxva2: DecSvc QI NOACC iid");
            CHECK(ds->v->GetDecoderDeviceGuids(ds, (UINT *)g_ro, (GUID **)&tmp) == E_POINTER, "dxva2: GetDecoderDeviceGuids RO");
            /* Artificial 0xFFFF cap removed: UINT_MAX -> E_INVALIDARG, 0x10000 with small stack buf -> E_POINTER (unwritable range), not E_INVALIDARG */
            void *s1 = NULL;
            CHECK(ds->v->CreateSurface(ds, 64, 64, 0xFFFFFFFFu, 22, 0, 0, 0, &s1, NULL) == E_INVALIDARG, "dxva2: CreateSurface UINT_MAX");
            CHECK(ds->v->CreateSurface(ds, 64, 64, 0x10000u, 22, 0, 0, 0, (void **)g_noacc, NULL) == E_POINTER, "dxva2: CreateSurface >0xFFFF no artificial cap");
            ds->v->Release(ds);
        }

        IProcSvc_t *ps = NULL;
        CHECK(pVS((IUnknown *)&md3d, &T_IID_ProcSvc, (void **)&ps) == S_OK && ps, "dxva2: CreateVS ProcessorService");
        if (ps) {
            ULONG r0 = refcount_of((IUnknown *)ps);
            XMM_CHECK("dxva2 PS QI MemCfg RO", CHECK(ps->v->QueryInterface(ps, &T_IID_MemCfg, (void **)g_ro) == E_POINTER, "dxva2: PS QI MemCfg RO"));
            CHECK(refcount_of((IUnknown *)ps) == r0, "dxva2: PS QI MemCfg RO no ref leak");

            IMemCfg_t *mc = NULL;
            CHECK(ps->v->QueryInterface(ps, &T_IID_MemCfg, (void **)&mc) == S_OK && mc, "dxva2: PS QI MemCfg valid");
            if (mc) {
                DWORD st = 0;
                CHECK(mc->v->GetAvailableSurfaceTypeByIndex(mc, 0, (DWORD *)g_ro) == E_POINTER, "dxva2: MemCfg GetAvailableSurfaceTypeByIndex RO");
                CHECK(mc->v->GetAvailableSurfaceTypeByIndex(mc, 0, &st) == S_OK && st == 1, "dxva2: MemCfg GetAvailableSurfaceTypeByIndex valid");
                mc->v->Release(mc);
            }

            DXVA2_VD_t vd = { 640, 480, 0, 22, 30, 1, 30, 1, 0, 0 };
            UINT cnt = 0x55555555u;
            GUID *gs = NULL;
            CHECK(ps->v->GetVideoProcessorDeviceGuids(ps, &vd, &cnt, (GUID **)g_ro) == E_POINTER && cnt == 0x55555555u,
                  "dxva2: GetVideoProcessorDeviceGuids RO non-clobber");
            CHECK(ps->v->GetVideoProcessorDeviceGuids(ps, g_noacc, &cnt, &gs) == E_INVALIDARG && cnt == 0 && gs == NULL,
                  "dxva2: GetVideoProcessorDeviceGuids NOACC desc");
            CHECK(ps->v->GetVideoProcessorCaps(ps, &T_GUID_SwVP, &vd, 22, g_ro) == E_POINTER, "dxva2: PS GetVideoProcessorCaps RO");
            CHECK(ps->v->GetFilterPropertyRange(ps, &T_GUID_SwVP, &vd, 22, 1, g_ro) == E_POINTER, "dxva2: PS GetFilterPropertyRange RO");

            IVP_t *vp = NULL;
            CHECK(ps->v->CreateVideoProcessor(ps, &T_GUID_SwVP, &vd, 22, 0, (void **)&vp) == S_OK && vp, "dxva2: CreateVideoProcessor valid");
            if (vp) {
                ULONG vr0 = refcount_of((IUnknown *)vp);
                void *vtmp = (void *)0xdeadbeef;
                CHECK(vp->v->QueryInterface(vp, (REFIID)g_noacc, &vtmp) == E_INVALIDARG && vtmp == NULL, "dxva2: VP QI NOACC iid -> E_INVALIDARG");
                CHECK(vp->v->GetVideoProcessorService(vp, (void **)g_ro) == E_POINTER && refcount_of((IUnknown *)ps) == r0 + 1,
                      "dxva2: VP GetVideoProcessorService RO no leak");
                CHECK(vp->v->GetVideoProcessorCaps(vp, g_ro) == E_POINTER, "dxva2: VP GetVideoProcessorCaps RO");
                CHECK(vp->v->GetFilterPropertyRange(vp, 1, g_ro) == E_POINTER, "dxva2: VP GetFilterPropertyRange RO");
                CHECK(refcount_of((IUnknown *)vp) == vr0, "dxva2: VP refcount intact");
                vp->v->Release(vp);
            }
            ps->v->Release(ps);
        }
    }

    if (pHD) {
        DXVAHD_CD_t cd = { 0, 30, 1, 640, 480, 30, 1, 640, 480 };
        IDxvaHdDev_t *hd = NULL;
        CHECK(pHD((IUnknown *)&md3d, &cd, 0, NULL, (IDxvaHdDev_t **)g_ro) == E_POINTER, "dxva2: DXVAHD_CreateDevice RO out");
        CHECK(pHD((IUnknown *)&md3d, (const DXVAHD_CD_t *)g_noacc, 0, NULL, &hd) == E_POINTER && hd == NULL, "dxva2: DXVAHD_CreateDevice NOACC desc");
        CHECK(pHD((IUnknown *)&md3d, &cd, 0, NULL, &hd) == S_OK && hd, "dxva2: DXVAHD_CreateDevice valid");
        if (hd) {
            CHECK(hd->v->CreateVideoSurface(hd, 64, 64, 22, 0, 0, 0, 0x10000u, (void **)g_noacc, NULL) == E_POINTER,
                  "dxva2: DXVAHD CreateVideoSurface >0xFFFF no artificial cap");
            IDxvaHdVp_t *hvp = NULL;
            CHECK(hd->v->CreateVideoProcessor(hd, &T_GUID_SwVP, (IDxvaHdVp_t **)g_ro) == E_POINTER, "dxva2: DXVAHD CreateVP RO out");
            CHECK(hd->v->CreateVideoProcessor(hd, (const GUID *)g_noacc, &hvp) == E_POINTER && hvp == NULL, "dxva2: DXVAHD CreateVP NOACC guid");
            CHECK(hd->v->CreateVideoProcessor(hd, &T_GUID_SwVP, &hvp) == S_OK && hvp, "dxva2: DXVAHD CreateVP valid");
            if (hvp) {
                CHECK(hvp->v->SetVideoProcessBltState(hvp, 0, 20, g_noacc) == E_POINTER, "dxva2: DXVAHD SetBltState NOACC");
                CHECK(hvp->v->SetVideoProcessStreamState(hvp, 0, 0, 4, g_noacc) == E_POINTER, "dxva2: DXVAHD SetStreamState NOACC");
                CHECK(hvp->v->VideoProcessBltHD(hvp, (void *)&md3d, 0, 1, g_noacc) == E_POINTER, "dxva2: DXVAHD VideoProcessBltHD NOACC");
                hvp->v->Release(hvp);
            }
            hd->v->Release(hd);
        }
    }

    if (pOPM) {
        ULONG num = 0x99999999u;
        CHECK(pOPM(NULL, 1, &num, (void ***)g_ro) == E_POINTER && num == 0x99999999u, "dxva2: OPM multi-out non-clobber");
    }
    if (pNPM) {
        SetLastError(0);
        CHECK(!pNPM(NULL, (DWORD *)g_ro) && GetLastError() == ERROR_NOACCESS, "dxva2: GetNumberOfPhysicalMonitorsFromHMONITOR RO");
    }
    if (pDPM) {
        SetLastError(0);
        CHECK(!pDPM(1, g_noacc) && GetLastError() == ERROR_NOACCESS, "dxva2: DestroyPhysicalMonitors NOACC");
    }

    CHECK(md3d.refs == 1, "dxva2: MockD3D9 zero ref leak (refs=%ld)", (long)md3d.refs);
    FreeLibrary(hm);
}

int main(void)
{
    g_noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    g_ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!g_noacc || !g_ro) { fprintf(stderr, "VirtualAlloc failed\n"); return 1; }
    memset(g_ro, 0xCC, 4096);
    DWORD oldp = 0;
    VirtualProtect(g_ro, 4096, PAGE_READONLY, &oldp);

    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_MULTITHREADED)), "CoInitializeEx");

    test_netprofm();
    test_dsound_capture();
    test_dsound_fx();
    test_mmdevapi();
    test_dxva2();

    CoUninitialize();
    VirtualFree(g_ro, 0, MEM_RELEASE);
    VirtualFree(g_noacc, 0, MEM_RELEASE);

    if (g_fails == 0) {
        printf("TEST_H88_P3_COM35_1440 OK (%d checks)\n", g_checks);
        return 0;
    }
    fprintf(stderr, "TEST_H88_P3_COM35_1440 FAILED (%d/%d)\n", g_fails, g_checks);
    return 1;
}
