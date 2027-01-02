/* Regression test for Bug Hunt 85 P3 COM8 (H84-AV-12 Part 8):
 * Fault-safe COM/BSTR/CoTaskMem/scalar out-parameter clears & publishes + safe SysvScopedLock sweep
 * across src/mfsession.cpp and src/urlmon.cpp.
 *
 * Verifies:
 *   1. MF (mfplat.dll / mf.dll): IMFTopology, IMFTopologyNode, IMFPresentationTimeSource,
 *      IMFPresentationClock (+ IMFRateControl, IMFTimer, IMFShutdown), IMFMediaSession
 *      (+ IMFGetService, IMFRateControl, IMFRateSupport), IMFQualityManager, IMFSequencerSource.
 *   2. URLMon (urlmon.dll): IUri/IUriPriv/IPersistStream/IMarshal, IUriBuilder, IMoniker/IUriContainer,
 *      CreateAsyncBindCtx/Ex (+ E_INVALIDARG non-clobber parity) & RegisterBindStatusCallback,
 *      IInternetSecurityManager/Ex/Ex2 + IEnumString, IInternetZoneManager/Ex/Ex2,
 *      IInternetSession + IInternetProtocol, IEnumFORMATETC, CoInternetParseUrl/IUri,
 *      CoInternetCombineUrl/Ex/IUri, CoInternetQueryInfo, CoInternetGetSecurityUrl/Ex,
 *      FindMimeFromData, ObtainUserAgentString, GetPortFromUrlScheme, CompatFlagsFromClsid,
 *      CoInternetCanonicalizeIUri.
 *   3. NULL, PAGE_READONLY, PAGE_NOACCESS out-params, multi-out-param non-clobber,
 *      zero COM refcount leaks on publish fault, RO page untouched, and x64 XMM6-15 preservation.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <mfidl.h>
#include <mferror.h>
#include <urlmon.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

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
    __asm__ __volatile__ (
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
        : : "r"(saved), "r"(k_xmm_canary) : "memory"
    );
}
static __attribute__((noinline)) int check_xmm_canary(const xmm128_t *saved)
{
    xmm128_t got[10];
    __asm__ __volatile__ (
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
        : : "r"(got), "r"(saved) : "memory"
    );
    return memcmp(got, k_xmm_canary, sizeof(got)) == 0;
}
static __thread xmm128_t g_xs[10];
#define XMM_BEGIN() load_xmm_canary(g_xs)
#define XMM_END(tag) CHECK(check_xmm_canary(g_xs), "XMM6-15 clobbered in %s", tag)
#else
#define XMM_BEGIN() ((void)0)
#define XMM_END(tag) ((void)0)
#endif

static void *g_ro_page;
static void *g_na_page;

static ULONG peek_refcount(IUnknown *u)
{
    u->lpVtbl->AddRef(u);
    return u->lpVtbl->Release(u);
}

static void check_qi_fault_safe(const char *tag, IUnknown *u, const IID *iid)
{
    ULONG base = peek_refcount(u);
    HRESULT hr;
    void *rw = (void *)(uintptr_t)0xDEADBEEFu;

    XMM_BEGIN();
    hr = u->lpVtbl->QueryInterface(u, iid, NULL);
    XMM_END(tag);
    CHECK(hr == E_POINTER, "%s QI(NULL) hr=0x%08lx", tag, (unsigned long)hr);
    CHECK(peek_refcount(u) == base, "%s QI(NULL) ref leak %lu != %lu", tag, (unsigned long)peek_refcount(u), (unsigned long)base);

    XMM_BEGIN();
    hr = u->lpVtbl->QueryInterface(u, iid, (void **)g_ro_page);
    XMM_END(tag);
    CHECK(hr == E_POINTER, "%s QI(RO) hr=0x%08lx", tag, (unsigned long)hr);
    CHECK(peek_refcount(u) == base, "%s QI(RO) ref leak %lu != %lu", tag, (unsigned long)peek_refcount(u), (unsigned long)base);

    XMM_BEGIN();
    hr = u->lpVtbl->QueryInterface(u, iid, (void **)g_na_page);
    XMM_END(tag);
    CHECK(hr == E_POINTER, "%s QI(NA) hr=0x%08lx", tag, (unsigned long)hr);
    CHECK(peek_refcount(u) == base, "%s QI(NA) ref leak %lu != %lu", tag, (unsigned long)peek_refcount(u), (unsigned long)base);

    XMM_BEGIN();
    hr = u->lpVtbl->QueryInterface(u, iid, &rw);
    XMM_END(tag);
    CHECK(hr == S_OK && rw != NULL, "%s QI(RW) hr=0x%08lx ptr=%p", tag, (unsigned long)hr, rw);
    if (SUCCEEDED(hr) && rw) {
        IUnknown *p = (IUnknown *)rw;
        p->lpVtbl->Release(p);
    }
    CHECK(peek_refcount(u) == base, "%s QI(RW)+Release ref %lu != %lu", tag, (unsigned long)peek_refcount(u), (unsigned long)base);
}

/* ---- Local GUIDs ---- */
static const IID kIID_IUnknown_t = { 0x00000000, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const IID kIID_IPersistStream_t = { 0x00000109, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const IID kIID_IMarshal_t = { 0x00000003, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const IID kIID_IMoniker_t = { 0x0000000F, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const IID kIID_IBindCtx_t = { 0x0000000E, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const IID kIID_IAsyncBindCtx_t = { 0x79EAC9D4, 0xBAF9, 0x11CE, { 0x8C,0x82,0x00,0xAA,0x00,0x4B,0xA9,0x0B } };
static const IID kIID_IUri_t = { 0xA39EE748, 0x6A27, 0x4817, { 0xA6,0xF2,0x13,0x91,0x4B,0xEF,0x58,0x90 } };
static const IID kIID_IUriPriv_t = { 0x50295B0C, 0x6B79, 0x4935, { 0xAE,0xD8,0x05,0xD8,0x0E,0xC8,0x6A,0x60 } };
static const IID kIID_IUriBuilder_t = { 0x4221B2E1, 0x8955, 0x46C0, { 0xBD,0x5B,0xDE,0x98,0x97,0x56,0x5D,0xE7 } };
static const IID kIID_IUriContainer_t = { 0xA158A630, 0xED6F, 0x45FB, { 0xB9,0x87,0xF6,0x86,0x76,0xF5,0x77,0x52 } };
static const IID kIID_IInternetSecurityManager_t = { 0x79EAC9EE, 0xBAF9, 0x11CE, { 0x8C,0x82,0x00,0xAA,0x00,0x4B,0xA9,0x0B } };
static const IID kIID_IInternetSecurityManagerEx2_t = { 0xF1E50292, 0xA795, 0x4117, { 0x8E,0x09,0x2B,0x56,0x0A,0x72,0xAC,0x60 } };
static const IID kIID_IInternetZoneManager_t = { 0x79EAC9EF, 0xBAF9, 0x11CE, { 0x8C,0x82,0x00,0xAA,0x00,0x4B,0xA9,0x0B } };
static const IID kIID_IInternetZoneManagerEx2_t = { 0xEDC17559, 0xDD5D, 0x4846, { 0x8E,0xEF,0x8B,0xEC,0xBA,0x5A,0x4A,0xBF } };
static const IID kIID_IInternetSession_t = { 0x79EAC9E7, 0xBAF9, 0x11CE, { 0x8C,0x82,0x00,0xAA,0x00,0x4B,0xA9,0x0B } };
static const IID kIID_IInternetProtocol_t = { 0x79EAC9E4, 0xBAF9, 0x11CE, { 0x8C,0x82,0x00,0xAA,0x00,0x4B,0xA9,0x0B } };
static const IID kIID_IInternetPriority_t = { 0x79EAC9EB, 0xBAF9, 0x11CE, { 0x8C,0x82,0x00,0xAA,0x00,0x4B,0xA9,0x0B } };
static const IID kIID_IBindStatusCallback_t = { 0x79EAC9C1, 0xBAF9, 0x11CE, { 0x8C,0x82,0x00,0xAA,0x00,0x4B,0xA9,0x0B } };
static const IID kIID_IEnumFORMATETC_t = { 0x00000103, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const IID kIID_IEnumString_t = { 0x00000101, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };

static const IID kIID_IMFTopology_t = { 0x83cf873a, 0xf6da, 0x4bc8, { 0x82,0x3f,0xba,0xcf,0xd5,0x5d,0xc4,0x33 } };
static const IID kIID_IMFTopologyNode_t = { 0x83cf873a, 0xf6da, 0x4bc8, { 0x82,0x3f,0xba,0xcf,0xd5,0x5d,0xc4,0x30 } };
static const IID kIID_IMFPresentationTimeSource_t = { 0x7ff12cce, 0xf76f, 0x41c2, { 0x86,0x3b,0x16,0x66,0xc8,0xe5,0xe1,0x39 } };
static const IID kIID_IMFClockStateSink_t = { 0xf6696e82, 0x74f7, 0x4f3d, { 0xa1,0x78,0x8a,0x5e,0x09,0xc3,0x65,0x9f } };
static const IID kIID_IMFPresentationClock_t = { 0x868ce85c, 0x8ea9, 0x4f55, { 0xab,0x82,0xb0,0x09,0xa9,0x10,0xa8,0x05 } };
static const IID kIID_IMFRateControl_t = { 0x88ddcd21, 0x03c3, 0x4275, { 0x91,0xed,0x55,0xee,0x39,0x29,0x32,0x8f } };
static const IID kIID_IMFRateSupport_t = { 0x0a9ccdbc, 0xd797, 0x4563, { 0x96,0x67,0x94,0xec,0x5d,0x79,0x29,0x2d } };
static const IID kIID_IMFTimer_t = { 0xe56e4cbd, 0x8f70, 0x49d8, { 0xa0,0xf8,0xed,0xb3,0xd6,0xab,0x9b,0xf2 } };
static const IID kIID_IMFShutdown_t = { 0x97ec2ea4, 0x0e42, 0x4937, { 0x97,0xac,0x9d,0x6d,0x32,0x88,0x24,0xe1 } };
static const IID kIID_IMFMediaSession_t = { 0x90377834, 0x21d0, 0x4dee, { 0x82,0x14,0xba,0x2e,0x3e,0x6c,0x11,0x27 } };
static const IID kIID_IMFGetService_t = { 0xfa993888, 0x4383, 0x415a, { 0xa9,0x30,0xdd,0x47,0x2a,0x8c,0xf6,0xf7 } };
static const IID kMF_RATE_CONTROL_SERVICE_t = { 0x866fa297, 0xb802, 0x4bf8, { 0x9d,0xc9,0x5e,0x3b,0x6a,0x9f,0x53,0xc9 } };
static const IID kIID_IMFQualityManager_t = { 0x8d009d86, 0x5b9f, 0x4115, { 0xb1,0xfc,0x9f,0x80,0xd5,0x2a,0xb8,0xab } };
static const IID kIID_IMFSequencerSource_t = { 0x197cd219, 0x19cb, 0x4de1, { 0xa6,0x4c,0xac,0xf2,0xed,0xcb,0xe5,0x9e } };
static const IID kIID_IMFMediaSource_t = { 0x279a808d, 0xaec7, 0x40c8, { 0x9c,0x6b,0xa6,0xb4,0x92,0xc7,0x8a,0x66 } };

/* ================================================================== Part 1: MF (src/mfsession.cpp) */

typedef HRESULT (WINAPI *fn_MFStartup)(ULONG, DWORD);
typedef HRESULT (WINAPI *fn_MFShutdown)(void);
typedef HRESULT (WINAPI *fn_MFCreateTopology)(IMFTopology **);
typedef HRESULT (WINAPI *fn_MFCreateTopologyNode)(MF_TOPOLOGY_TYPE, IMFTopologyNode **);
typedef HRESULT (WINAPI *fn_MFCreateSystemTimeSource)(IMFPresentationTimeSource **);
typedef HRESULT (WINAPI *fn_MFCreatePresentationClock)(IMFPresentationClock **);
typedef HRESULT (WINAPI *fn_MFCreateMediaSession)(IMFAttributes *, IMFMediaSession **);
typedef HRESULT (WINAPI *fn_MFCreateStandardQualityManager)(IMFQualityManager **);
typedef HRESULT (WINAPI *fn_MFCreateSequencerSource)(IUnknown *, IUnknown **);

static void test_mfsession(void)
{
    HMODULE hPlat = LoadLibraryA("mfplat.dll");
    HMODULE hMf = LoadLibraryA("mf.dll");
    CHECK(hPlat != NULL && hMf != NULL, "LoadLibrary mfplat/mf");
    if (!hPlat || !hMf) return;

    fn_MFStartup pMFStartup = (fn_MFStartup)(void *)GetProcAddress(hPlat, "MFStartup");
    fn_MFShutdown pMFShutdown = (fn_MFShutdown)(void *)GetProcAddress(hPlat, "MFShutdown");
    fn_MFCreateSystemTimeSource pCreateSysSrc = (fn_MFCreateSystemTimeSource)(void *)GetProcAddress(hPlat, "MFCreateSystemTimeSource");
    fn_MFCreateTopology pCreateTopo = (fn_MFCreateTopology)(void *)GetProcAddress(hMf, "MFCreateTopology");
    fn_MFCreateTopologyNode pCreateNode = (fn_MFCreateTopologyNode)(void *)GetProcAddress(hMf, "MFCreateTopologyNode");
    fn_MFCreatePresentationClock pCreateClk = (fn_MFCreatePresentationClock)(void *)GetProcAddress(hMf, "MFCreatePresentationClock");
    fn_MFCreateMediaSession pCreateSess = (fn_MFCreateMediaSession)(void *)GetProcAddress(hMf, "MFCreateMediaSession");
    fn_MFCreateStandardQualityManager pCreateQm = (fn_MFCreateStandardQualityManager)(void *)GetProcAddress(hMf, "MFCreateStandardQualityManager");
    fn_MFCreateSequencerSource pCreateSeq = (fn_MFCreateSequencerSource)(void *)GetProcAddress(hMf, "MFCreateSequencerSource");

    CHECK(pMFStartup && pMFShutdown && pCreateSysSrc && pCreateTopo && pCreateNode && pCreateClk && pCreateSess && pCreateQm && pCreateSeq,
          "MF exports resolved");
    if (!pMFStartup || !pMFShutdown) return;

    CHECK(SUCCEEDED(pMFStartup(0x00020070, 0)), "MFStartup");

    /* 1. IMFTopology + IMFTopologyNode */
    CHECK(pCreateTopo(NULL) == E_POINTER, "MFCreateTopology(NULL)");
    CHECK(pCreateTopo((IMFTopology **)g_ro_page) == E_POINTER, "MFCreateTopology(RO)");
    CHECK(pCreateTopo((IMFTopology **)g_na_page) == E_POINTER, "MFCreateTopology(NA)");

    CHECK(pCreateNode(MF_TOPOLOGY_TRANSFORM_NODE, NULL) == E_POINTER, "MFCreateTopologyNode(NULL)");
    CHECK(pCreateNode(MF_TOPOLOGY_TRANSFORM_NODE, (IMFTopologyNode **)g_ro_page) == E_POINTER, "MFCreateTopologyNode(RO)");
    CHECK(pCreateNode(MF_TOPOLOGY_TRANSFORM_NODE, (IMFTopologyNode **)g_na_page) == E_POINTER, "MFCreateTopologyNode(NA)");

    IMFTopology *topo = NULL;
    IMFTopologyNode *node = NULL;
    CHECK(pCreateTopo(&topo) == S_OK && topo != NULL, "MFCreateTopology(RW)");
    CHECK(pCreateNode(MF_TOPOLOGY_TRANSFORM_NODE, &node) == S_OK && node != NULL, "MFCreateTopologyNode(RW)");
    if (topo && node) {
        check_qi_fault_safe("IMFTopology", (IUnknown *)topo, &kIID_IMFTopology_t);
        check_qi_fault_safe("IMFTopologyNode", (IUnknown *)node, &kIID_IMFTopologyNode_t);
        CHECK(IMFTopology_AddNode(topo, node) == S_OK, "AddNode");

        TOPOID tid = 0;
        CHECK(IMFTopology_GetTopologyID(topo, (TOPOID *)g_ro_page) == E_POINTER, "GetTopologyID(RO)");
        CHECK(IMFTopology_GetTopologyID(topo, (TOPOID *)g_na_page) == E_POINTER, "GetTopologyID(NA)");
        XMM_BEGIN();
        CHECK(IMFTopology_GetTopologyID(topo, &tid) == S_OK, "GetTopologyID(RW)");
        XMM_END("GetTopologyID");

        WORD ncnt = 0;
        CHECK(IMFTopology_GetNodeCount(topo, (WORD *)g_ro_page) == E_POINTER, "GetNodeCount(RO)");
        CHECK(IMFTopology_GetNodeCount(topo, &ncnt) == S_OK && ncnt == 1, "GetNodeCount(RW)");

        ULONG nbase = peek_refcount((IUnknown *)node);
        CHECK(IMFTopology_GetNode(topo, 0, NULL) == E_POINTER, "GetNode(NULL)");
        CHECK(IMFTopology_GetNode(topo, 0, (IMFTopologyNode **)g_ro_page) == E_POINTER, "GetNode(RO)");
        CHECK(IMFTopology_GetNode(topo, 0, (IMFTopologyNode **)g_na_page) == E_POINTER, "GetNode(NA)");
        CHECK(peek_refcount((IUnknown *)node) == nbase, "GetNode fault ref leak");

        TOPOID nid = 0;
        CHECK(IMFTopologyNode_GetTopoNodeID(node, (TOPOID *)g_ro_page) == E_POINTER, "GetTopoNodeID(RO)");
        CHECK(IMFTopologyNode_GetTopoNodeID(node, &nid) == S_OK, "GetTopoNodeID(RW)");
        CHECK(IMFTopology_GetNodeByID(topo, nid, (IMFTopologyNode **)g_ro_page) == E_POINTER, "GetNodeByID(RO)");
        CHECK(IMFTopology_GetNodeByID(topo, nid, (IMFTopologyNode **)g_na_page) == E_POINTER, "GetNodeByID(NA)");
        CHECK(peek_refcount((IUnknown *)node) == nbase, "GetNodeByID fault ref leak");

        IMFTopologyNode *got = NULL;
        CHECK(IMFTopology_GetNodeByID(topo, nid, &got) == S_OK && got == node, "GetNodeByID(RW)");
        if (got) IMFTopologyNode_Release(got);
        CHECK(peek_refcount((IUnknown *)node) == nbase, "GetNodeByID RW ref leak");

        CHECK(IMFTopology_GetSourceNodeCollection(topo, (IMFCollection **)g_ro_page) == E_POINTER, "GetSourceNodeCollection(RO)");
        CHECK(IMFTopology_GetOutputNodeCollection(topo, (IMFCollection **)g_na_page) == E_POINTER, "GetOutputNodeCollection(NA)");
        CHECK(IMFTopologyNode_GetObject(node, (IUnknown **)g_ro_page) == E_POINTER, "Node::GetObject(RO)");
        CHECK(IMFTopologyNode_GetNodeType(node, (MF_TOPOLOGY_TYPE *)g_ro_page) == E_POINTER, "Node::GetNodeType(RO)");
        CHECK(IMFTopologyNode_GetInputCount(node, (DWORD *)g_ro_page) == E_POINTER, "Node::GetInputCount(RO)");
        CHECK(IMFTopologyNode_GetOutputCount(node, (DWORD *)g_na_page) == E_POINTER, "Node::GetOutputCount(NA)");

        IMFTopology_Release(topo);
        CHECK(IMFTopologyNode_Release(node) == 0, "Node final release != 0");
    } else {
        if (topo) IMFTopology_Release(topo);
        if (node) IMFTopologyNode_Release(node);
    }

    /* 2. SystemTimeSource + PresentationClock */
    CHECK(pCreateSysSrc(NULL) == E_POINTER, "MFCreateSystemTimeSource(NULL)");
    CHECK(pCreateSysSrc((IMFPresentationTimeSource **)g_ro_page) == E_POINTER, "MFCreateSystemTimeSource(RO)");
    CHECK(pCreateSysSrc((IMFPresentationTimeSource **)g_na_page) == E_POINTER, "MFCreateSystemTimeSource(NA)");

    CHECK(pCreateClk(NULL) == E_POINTER, "MFCreatePresentationClock(NULL)");
    CHECK(pCreateClk((IMFPresentationClock **)g_ro_page) == E_POINTER, "MFCreatePresentationClock(RO)");
    CHECK(pCreateClk((IMFPresentationClock **)g_na_page) == E_POINTER, "MFCreatePresentationClock(NA)");

    IMFPresentationTimeSource *ts = NULL;
    IMFPresentationClock *clk = NULL;
    CHECK(pCreateSysSrc(&ts) == S_OK && ts != NULL, "MFCreateSystemTimeSource(RW)");
    CHECK(pCreateClk(&clk) == S_OK && clk != NULL, "MFCreatePresentationClock(RW)");
    if (ts && clk) {
        check_qi_fault_safe("SystemTimeSource", (IUnknown *)ts, &kIID_IMFPresentationTimeSource_t);
        check_qi_fault_safe("SystemTimeSource Sink", (IUnknown *)ts, &kIID_IMFClockStateSink_t);

        /* Multi-out-param non-clobber on GetCorrelatedTime */
        LONGLONG clk_canary = 0x1122334455667788LL;
        CHECK(IMFPresentationTimeSource_GetCorrelatedTime(ts, 0, &clk_canary, (LONGLONG *)g_ro_page) == E_POINTER,
              "SysTS GetCorrelatedTime(rw, RO)");
        CHECK(clk_canary == 0x1122334455667788LL, "SysTS GetCorrelatedTime clobbered first out-param!");
        CHECK(IMFPresentationTimeSource_GetClockCharacteristics(ts, (DWORD *)g_ro_page) == E_POINTER, "SysTS GetCaps(RO)");
        CHECK(IMFPresentationTimeSource_GetProperties(ts, (MFCLOCK_PROPERTIES *)g_ro_page) == E_POINTER, "SysTS GetProps(RO)");

        CHECK(IMFPresentationClock_SetTimeSource(clk, ts) == S_OK, "Clock SetTimeSource");
        check_qi_fault_safe("PresentationClock", (IUnknown *)clk, &kIID_IMFPresentationClock_t);
        check_qi_fault_safe("PresentationClock Rate", (IUnknown *)clk, &kIID_IMFRateControl_t);
        check_qi_fault_safe("PresentationClock Timer", (IUnknown *)clk, &kIID_IMFTimer_t);
        check_qi_fault_safe("PresentationClock Shutdown", (IUnknown *)clk, &kIID_IMFShutdown_t);

        ULONG ts_base = peek_refcount((IUnknown *)ts);
        CHECK(IMFPresentationClock_GetTimeSource(clk, NULL) == E_INVALIDARG, "Clock GetTimeSource(NULL)");
        CHECK(IMFPresentationClock_GetTimeSource(clk, (IMFPresentationTimeSource **)g_ro_page) == E_INVALIDARG, "Clock GetTimeSource(RO)");
        CHECK(IMFPresentationClock_GetTimeSource(clk, (IMFPresentationTimeSource **)g_na_page) == E_INVALIDARG, "Clock GetTimeSource(NA)");
        CHECK(peek_refcount((IUnknown *)ts) == ts_base, "Clock GetTimeSource fault ref leak");

        CHECK(IMFPresentationClock_GetTime(clk, (MFTIME *)g_ro_page) == E_POINTER, "Clock GetTime(RO)");
        clk_canary = 0x2233445566778899LL;
        CHECK(IMFPresentationClock_GetCorrelatedTime(clk, 0, &clk_canary, (LONGLONG *)g_ro_page) == E_POINTER,
              "Clock GetCorrelatedTime(rw, RO)");
        CHECK(clk_canary == 0x2233445566778899LL, "Clock GetCorrelatedTime clobbered first out-param!");

        /* IMFRateControl on clock: GetRate multi-out non-clobber + XMM6-15 check */
        IMFRateControl *rc = NULL;
        CHECK(IMFPresentationClock_QueryInterface(clk, &kIID_IMFRateControl_t, (void **)&rc) == S_OK && rc != NULL, "Clock QI RateControl");
        if (rc) {
            float rate_canary = 42.5f;
            CHECK(IMFRateControl_GetRate(rc, (BOOL *)g_ro_page, &rate_canary) == E_POINTER, "Clock GetRate(RO, rw)");
            CHECK(rate_canary == 42.5f, "Clock GetRate clobbered rate on RO thin!");
            BOOL thin = TRUE;
            XMM_BEGIN();
            CHECK(IMFRateControl_SetRate(rc, FALSE, 1.0f) == S_OK, "Clock SetRate(1.0)");
            CHECK(IMFRateControl_GetRate(rc, &thin, &rate_canary) == S_OK && !thin && rate_canary == 1.0f, "Clock GetRate(RW)");
            XMM_END("Clock RateControl");
            IMFRateControl_Release(rc);
        }

        /* IMFShutdown on clock */
        IMFShutdown *sd = NULL;
        CHECK(IMFPresentationClock_QueryInterface(clk, &kIID_IMFShutdown_t, (void **)&sd) == S_OK && sd != NULL, "Clock QI Shutdown");
        if (sd) {
            CHECK(IMFShutdown_Shutdown(sd) == S_OK, "Clock Shutdown");
            CHECK(IMFShutdown_GetShutdownStatus(sd, (MFSHUTDOWN_STATUS *)g_ro_page) == E_INVALIDARG, "Clock GetShutdownStatus(RO)");
            MFSHUTDOWN_STATUS st = 0;
            CHECK(IMFShutdown_GetShutdownStatus(sd, &st) == S_OK && st == MFSHUTDOWN_COMPLETED, "Clock GetShutdownStatus(RW)");
            IMFShutdown_Release(sd);
        }

        IMFPresentationClock_Release(clk);
        CHECK(IMFPresentationTimeSource_Release(ts) == 0, "SystemTimeSource final release != 0");
    } else {
        if (clk) IMFPresentationClock_Release(clk);
        if (ts) IMFPresentationTimeSource_Release(ts);
    }

    /* 3. IMFMediaSession */
    CHECK(pCreateSess(NULL, NULL) == E_POINTER, "MFCreateMediaSession(NULL)");
    CHECK(pCreateSess(NULL, (IMFMediaSession **)g_ro_page) == E_POINTER, "MFCreateMediaSession(RO)");
    CHECK(pCreateSess(NULL, (IMFMediaSession **)g_na_page) == E_POINTER, "MFCreateMediaSession(NA)");

    IMFMediaSession *sess = NULL;
    CHECK(pCreateSess(NULL, &sess) == S_OK && sess != NULL, "MFCreateMediaSession(RW)");
    if (sess) {
        check_qi_fault_safe("MediaSession", (IUnknown *)sess, &kIID_IMFMediaSession_t);
        check_qi_fault_safe("MediaSession GetService", (IUnknown *)sess, &kIID_IMFGetService_t);
        CHECK(IMFMediaSession_GetClock(sess, (IMFClock **)g_ro_page) == E_POINTER, "Session GetClock(RO)");
        CHECK(IMFMediaSession_GetClock(sess, (IMFClock **)g_na_page) == E_POINTER, "Session GetClock(NA)");
        CHECK(IMFMediaSession_GetSessionCapabilities(sess, (DWORD *)g_ro_page) == E_POINTER, "Session GetCaps(RO)");

        IMFGetService *gs = NULL;
        CHECK(IMFMediaSession_QueryInterface(sess, &kIID_IMFGetService_t, (void **)&gs) == S_OK && gs != NULL, "Session QI GetService");
        if (gs) {
            ULONG sbase = peek_refcount((IUnknown *)sess);
            CHECK(IMFGetService_GetService(gs, &kMF_RATE_CONTROL_SERVICE_t, &kIID_IMFRateControl_t, (void **)g_ro_page) == E_POINTER,
                  "Session GetService(RateControl, RO)");
            CHECK(IMFGetService_GetService(gs, &kMF_RATE_CONTROL_SERVICE_t, &kIID_IMFRateSupport_t, (void **)g_na_page) == E_POINTER,
                  "Session GetService(RateSupport, NA)");
            CHECK(peek_refcount((IUnknown *)sess) == sbase, "Session GetService fault ref leak");

            IMFRateSupport *rs = NULL;
            CHECK(IMFGetService_GetService(gs, &kMF_RATE_CONTROL_SERVICE_t, &kIID_IMFRateSupport_t, (void **)&rs) == S_OK && rs != NULL,
                  "Session GetService(RateSupport, RW)");
            if (rs) {
                CHECK(IMFRateSupport_GetSlowestRate(rs, MFRATE_FORWARD, FALSE, (float *)g_ro_page) == E_POINTER, "RateSupport Slowest(RO)");
                CHECK(IMFRateSupport_GetFastestRate(rs, MFRATE_FORWARD, FALSE, (float *)g_na_page) == E_POINTER, "RateSupport Fastest(NA)");
                IMFRateSupport_Release(rs);
            }
            IMFGetService_Release(gs);
        }
        CHECK(IMFMediaSession_Shutdown(sess) == S_OK, "Session Shutdown");
        CHECK(IMFMediaSession_Release(sess) == 0, "Session final release != 0");
    }

    /* 4. QualityManager + SequencerSource */
    CHECK(pCreateQm((IMFQualityManager **)g_ro_page) == E_POINTER, "MFCreateStandardQualityManager(RO)");
    IMFQualityManager *qm = NULL;
    CHECK(pCreateQm(&qm) == S_OK && qm != NULL, "MFCreateStandardQualityManager(RW)");
    if (qm) {
        check_qi_fault_safe("QualityManager", (IUnknown *)qm, &kIID_IMFQualityManager_t);
        check_qi_fault_safe("QualityManager Sink", (IUnknown *)qm, &kIID_IMFClockStateSink_t);
        CHECK(((IUnknown *)qm)->lpVtbl->Release((IUnknown *)qm) == 0, "QualityManager final release != 0");
    }

    CHECK(pCreateSeq(NULL, (IUnknown **)g_ro_page) == E_POINTER, "MFCreateSequencerSource(RO)");
    IUnknown *seq = NULL;
    CHECK(pCreateSeq(NULL, &seq) == S_OK && seq != NULL, "MFCreateSequencerSource(RW)");
    if (seq) {
        check_qi_fault_safe("SequencerSource", seq, &kIID_IMFSequencerSource_t);
        check_qi_fault_safe("SequencerSource MediaSource", seq, &kIID_IMFMediaSource_t);
        CHECK(seq->lpVtbl->Release(seq) == 0, "SequencerSource final release != 0");
    }

    pMFShutdown();
}

/* ================================================================== Part 2: URLMon (src/urlmon.cpp) */

typedef HRESULT (WINAPI *fn_CreateUri)(LPCWSTR, DWORD, DWORD_PTR, IUri **);
typedef HRESULT (WINAPI *fn_CreateUriWithFragment)(LPCWSTR, LPCWSTR, DWORD, DWORD_PTR, IUri **);
typedef HRESULT (WINAPI *fn_CreateIUriBuilder)(IUri *, DWORD, DWORD_PTR, IUriBuilder **);
typedef HRESULT (WINAPI *fn_CreateURLMonikerEx)(IMoniker *, LPCWSTR, IMoniker **, DWORD);
typedef HRESULT (WINAPI *fn_CreateURLMonikerEx2)(IMoniker *, IUri *, IMoniker **, DWORD);
typedef HRESULT (WINAPI *fn_MkParseDisplayNameEx)(IBindCtx *, LPCWSTR, ULONG *, IMoniker **);
typedef HRESULT (WINAPI *fn_CreateAsyncBindCtx)(DWORD, IBindStatusCallback *, IEnumFORMATETC *, IBindCtx **);
typedef HRESULT (WINAPI *fn_CreateAsyncBindCtxEx)(IBindCtx *, DWORD, IBindStatusCallback *, IEnumFORMATETC *, IBindCtx **, DWORD);
typedef HRESULT (WINAPI *fn_CoInternetCreateSecurityManager)(IServiceProvider *, IInternetSecurityManager **, DWORD);
typedef HRESULT (WINAPI *fn_CoInternetCreateZoneManager)(IServiceProvider *, IInternetZoneManager **, DWORD);
typedef HRESULT (WINAPI *fn_CoInternetGetSession)(DWORD, IInternetSession **, DWORD);
typedef HRESULT (WINAPI *fn_CoInternetParseUrl)(LPCWSTR, PARSEACTION, DWORD, LPWSTR, DWORD, DWORD *, DWORD);
typedef HRESULT (WINAPI *fn_CoInternetParseIUri)(IUri *, PARSEACTION, DWORD, LPWSTR, DWORD, DWORD *, DWORD_PTR);
typedef HRESULT (WINAPI *fn_CoInternetCombineUrl)(LPCWSTR, LPCWSTR, DWORD, LPWSTR, DWORD, DWORD *, DWORD);
typedef HRESULT (WINAPI *fn_CoInternetCombineUrlEx)(IUri *, LPCWSTR, DWORD, IUri **, DWORD_PTR);
typedef HRESULT (WINAPI *fn_CoInternetCombineIUri)(IUri *, IUri *, DWORD, IUri **, DWORD_PTR);
typedef HRESULT (WINAPI *fn_CoInternetQueryInfo)(LPCWSTR, QUERYOPTION, DWORD, LPVOID, DWORD, DWORD *, DWORD);
typedef HRESULT (WINAPI *fn_CoInternetGetSecurityUrl)(LPCWSTR, LPWSTR *, PSUACTION, DWORD);
typedef HRESULT (WINAPI *fn_CoInternetGetSecurityUrlEx)(IUri *, IUri **, PSUACTION, DWORD_PTR);
typedef HRESULT (WINAPI *fn_CreateFormatEnumerator)(UINT, FORMATETC *, IEnumFORMATETC **);
typedef HRESULT (WINAPI *fn_FindMimeFromData)(LPBC, LPCWSTR, LPVOID, DWORD, LPCWSTR, DWORD, LPWSTR *, DWORD);
typedef HRESULT (WINAPI *fn_ObtainUserAgentString)(DWORD, LPSTR, DWORD *);
typedef HRESULT (WINAPI *fn_GetPortFromUrlScheme)(DWORD, DWORD *);
typedef HRESULT (WINAPI *fn_CompatFlagsFromClsid)(const GUID *, DWORD *, DWORD *);
typedef HRESULT (WINAPI *fn_CoInternetCanonicalizeIUri)(IUri *, DWORD, IUri **);

static void test_urlmon(void)
{
    HMODULE hUm = LoadLibraryA("urlmon.dll");
    CHECK(hUm != NULL, "LoadLibrary(urlmon.dll)");
    if (!hUm) return;

    fn_CreateUri pCreateUri = (fn_CreateUri)(void *)GetProcAddress(hUm, "CreateUri");
    fn_CreateUriWithFragment pCreateUriFrag = (fn_CreateUriWithFragment)(void *)GetProcAddress(hUm, "CreateUriWithFragment");
    fn_CreateIUriBuilder pCreateBuilder = (fn_CreateIUriBuilder)(void *)GetProcAddress(hUm, "CreateIUriBuilder");
    fn_CreateURLMonikerEx pCreateMkEx = (fn_CreateURLMonikerEx)(void *)GetProcAddress(hUm, "CreateURLMonikerEx");
    fn_CreateURLMonikerEx2 pCreateMkEx2 = (fn_CreateURLMonikerEx2)(void *)GetProcAddress(hUm, "CreateURLMonikerEx2");
    fn_MkParseDisplayNameEx pMkParse = (fn_MkParseDisplayNameEx)(void *)GetProcAddress(hUm, "MkParseDisplayNameEx");
    fn_CreateAsyncBindCtx pCreateAsyncBc = (fn_CreateAsyncBindCtx)(void *)GetProcAddress(hUm, "CreateAsyncBindCtx");
    fn_CreateAsyncBindCtxEx pCreateAsyncBcEx = (fn_CreateAsyncBindCtxEx)(void *)GetProcAddress(hUm, "CreateAsyncBindCtxEx");
    fn_CoInternetCreateSecurityManager pCreateSM = (fn_CoInternetCreateSecurityManager)(void *)GetProcAddress(hUm, "CoInternetCreateSecurityManager");
    fn_CoInternetCreateZoneManager pCreateZM = (fn_CoInternetCreateZoneManager)(void *)GetProcAddress(hUm, "CoInternetCreateZoneManager");
    fn_CoInternetGetSession pGetSess = (fn_CoInternetGetSession)(void *)GetProcAddress(hUm, "CoInternetGetSession");
    fn_CoInternetParseUrl pParseUrl = (fn_CoInternetParseUrl)(void *)GetProcAddress(hUm, "CoInternetParseUrl");
    fn_CoInternetParseIUri pParseIUri = (fn_CoInternetParseIUri)(void *)GetProcAddress(hUm, "CoInternetParseIUri");
    fn_CoInternetCombineUrl pCombineUrl = (fn_CoInternetCombineUrl)(void *)GetProcAddress(hUm, "CoInternetCombineUrl");
    fn_CoInternetCombineUrlEx pCombineUrlEx = (fn_CoInternetCombineUrlEx)(void *)GetProcAddress(hUm, "CoInternetCombineUrlEx");
    fn_CoInternetCombineIUri pCombineIUri = (fn_CoInternetCombineIUri)(void *)GetProcAddress(hUm, "CoInternetCombineIUri");
    fn_CoInternetQueryInfo pQueryInfo = (fn_CoInternetQueryInfo)(void *)GetProcAddress(hUm, "CoInternetQueryInfo");
    fn_CoInternetGetSecurityUrl pGetSecUrl = (fn_CoInternetGetSecurityUrl)(void *)GetProcAddress(hUm, "CoInternetGetSecurityUrl");
    fn_CoInternetGetSecurityUrlEx pGetSecUrlEx = (fn_CoInternetGetSecurityUrlEx)(void *)GetProcAddress(hUm, "CoInternetGetSecurityUrlEx");
    fn_CreateFormatEnumerator pCreateFmtEnum = (fn_CreateFormatEnumerator)(void *)GetProcAddress(hUm, "CreateFormatEnumerator");
    fn_FindMimeFromData pFindMime = (fn_FindMimeFromData)(void *)GetProcAddress(hUm, "FindMimeFromData");
    fn_ObtainUserAgentString pObtainUA = (fn_ObtainUserAgentString)(void *)GetProcAddress(hUm, "ObtainUserAgentString");
    fn_GetPortFromUrlScheme pGetPort = (fn_GetPortFromUrlScheme)(void *)GetProcAddress(hUm, "GetPortFromUrlScheme");
    fn_CompatFlagsFromClsid pCompatFlags = (fn_CompatFlagsFromClsid)(void *)GetProcAddress(hUm, "CompatFlagsFromClsid");
    fn_CoInternetCanonicalizeIUri pCanonIUri = (fn_CoInternetCanonicalizeIUri)(void *)GetProcAddress(hUm, "CoInternetCanonicalizeIUri");

    CHECK(pCreateUri && pCreateBuilder && pCreateMkEx && pCreateAsyncBc && pCreateAsyncBcEx && pCreateSM && pCreateZM && pGetSess,
          "urlmon core exports resolved");

    /* 1. IUri + IPersistStream + IMarshal + IUriBuilder */
    CHECK(pCreateUri(L"https://example.com:8443/a/b?q=1#f", 0, 0, NULL) == E_INVALIDARG, "CreateUri(NULL)");
    CHECK(pCreateUri(L"https://example.com:8443/a/b?q=1#f", 0, 0, (IUri **)g_ro_page) == E_INVALIDARG, "CreateUri(RO)");
    CHECK(pCreateUri(L"https://example.com:8443/a/b?q=1#f", 0, 0, (IUri **)g_na_page) == E_INVALIDARG, "CreateUri(NA)");
    if (pCreateUriFrag) {
        CHECK(pCreateUriFrag(L"https://example.com/", L"#frag", 0, 0, (IUri **)g_ro_page) == E_INVALIDARG, "CreateUriWithFragment(RO)");
    }

    IUri *uri = NULL;
    XMM_BEGIN();
    CHECK(pCreateUri(L"https://example.com:8443/a/b?q=1#f", 0, 0, &uri) == S_OK && uri != NULL, "CreateUri(RW)");
    XMM_END("CreateUri");
    if (uri) {
        check_qi_fault_safe("IUri", (IUnknown *)uri, &kIID_IUri_t);
        check_qi_fault_safe("IUri Priv", (IUnknown *)uri, &kIID_IUriPriv_t);
        check_qi_fault_safe("IUri PersistStream", (IUnknown *)uri, &kIID_IPersistStream_t);
        check_qi_fault_safe("IUri Marshal", (IUnknown *)uri, &kIID_IMarshal_t);

        CHECK(IUri_GetPropertyBSTR(uri, Uri_PROPERTY_HOST, (BSTR *)g_ro_page, 0) == E_POINTER, "IUri GetPropertyBSTR(RO)");
        CHECK(IUri_GetPropertyBSTR(uri, Uri_PROPERTY_HOST, (BSTR *)g_na_page, 0) == E_POINTER, "IUri GetPropertyBSTR(NA)");
        CHECK(IUri_GetPropertyLength(uri, Uri_PROPERTY_HOST, (DWORD *)g_ro_page, 0) == E_POINTER, "IUri GetPropertyLength(RO)");
        CHECK(IUri_GetPropertyDWORD(uri, Uri_PROPERTY_PORT, (DWORD *)g_ro_page, 0) == E_POINTER, "IUri GetPropertyDWORD(RO)");
        CHECK(IUri_HasProperty(uri, Uri_PROPERTY_PORT, (BOOL *)g_ro_page) == E_POINTER, "IUri HasProperty(RO)");
        CHECK(IUri_GetProperties(uri, (DWORD *)g_ro_page) == E_POINTER, "IUri GetProperties(RO)");
        CHECK(IUri_IsEqual(uri, uri, (BOOL *)g_ro_page) == E_POINTER, "IUri IsEqual(RO)");

        DWORD port = 0, props = 0;
        BOOL has = FALSE;
        XMM_BEGIN();
        CHECK(IUri_GetPropertyDWORD(uri, Uri_PROPERTY_PORT, &port, 0) == S_OK && port == 8443, "IUri GetPort");
        CHECK(IUri_HasProperty(uri, Uri_PROPERTY_HOST, &has) == S_OK && has == TRUE, "IUri HasProperty");
        CHECK(IUri_GetProperties(uri, &props) == S_OK && props != 0, "IUri GetProperties");
        XMM_END("IUri fast DWORD getters");

        BSTR host = NULL;
        CHECK(IUri_GetPropertyBSTR(uri, Uri_PROPERTY_HOST, &host, 0) == S_OK && host != NULL && wcscmp(host, L"example.com") == 0,
              "IUri GetHost RW");
        if (host) SysFreeString(host);

        /* IPersistStream + IMarshal tear-offs */
        IPersistStream *ps = NULL;
        CHECK(IUri_QueryInterface(uri, &kIID_IPersistStream_t, (void **)&ps) == S_OK && ps != NULL, "IUri QI IPersistStream");
        if (ps) {
            CHECK(IPersistStream_GetClassID(ps, (CLSID *)g_ro_page) == E_POINTER, "IUri GetClassID(RO)");
            CHECK(IPersistStream_GetSizeMax(ps, (ULARGE_INTEGER *)g_ro_page) == E_POINTER, "IUri GetSizeMax(RO)");
            CLSID cid;
            ULARGE_INTEGER sz = { .QuadPart = 0 };
            XMM_BEGIN();
            CHECK(IPersistStream_GetClassID(ps, &cid) == S_OK, "IUri GetClassID(RW)");
            CHECK(IPersistStream_GetSizeMax(ps, &sz) == S_OK && sz.QuadPart > 0, "IUri GetSizeMax(RW)");
            XMM_END("IUri PersistStream");
            IPersistStream_Release(ps);
        }

        if (pCanonIUri) {
            ULONG ubase = peek_refcount((IUnknown *)uri);
            CHECK(pCanonIUri(uri, 0, (IUri **)g_ro_page) == E_POINTER, "CoInternetCanonicalizeIUri(RO)");
            CHECK(pCanonIUri(uri, 0, (IUri **)g_na_page) == E_POINTER, "CoInternetCanonicalizeIUri(NA)");
            CHECK(peek_refcount((IUnknown *)uri) == ubase, "CoInternetCanonicalizeIUri fault ref leak");
        }

        /* IUriBuilder */
        CHECK(pCreateBuilder(uri, 0, 0, (IUriBuilder **)g_ro_page) == E_POINTER, "CreateIUriBuilder(RO)");
        IUriBuilder *ub = NULL;
        CHECK(pCreateBuilder(uri, 0, 0, &ub) == S_OK && ub != NULL, "CreateIUriBuilder(RW)");
        if (ub) {
            check_qi_fault_safe("IUriBuilder", (IUnknown *)ub, &kIID_IUriBuilder_t);
            ULONG ubase = peek_refcount((IUnknown *)uri);
            CHECK(IUriBuilder_GetIUri(ub, (IUri **)g_ro_page) == E_POINTER, "IUriBuilder GetIUri(RO)");
            CHECK(IUriBuilder_GetIUri(ub, (IUri **)g_na_page) == E_POINTER, "IUriBuilder GetIUri(NA)");
            CHECK(peek_refcount((IUnknown *)uri) == ubase, "IUriBuilder GetIUri fault ref leak");
            CHECK(IUriBuilder_CreateUriSimple(ub, 0, 0, (IUri **)g_ro_page) == E_POINTER, "IUriBuilder CreateUriSimple(RO)");
            CHECK(IUriBuilder_HasBeenModified(ub, (BOOL *)g_ro_page) == E_POINTER, "IUriBuilder HasBeenModified(RO)");
            /* Multi-out non-clobber on GetPort */
            BOOL hp_canary = (BOOL)0x12345678u;
            CHECK(IUriBuilder_GetPort(ub, &hp_canary, (DWORD *)g_ro_page) == E_POINTER, "IUriBuilder GetPort(rw, RO)");
            CHECK(hp_canary == (BOOL)0x12345678u, "IUriBuilder GetPort clobbered pfHasPort!");
            IUriBuilder_Release(ub);
        }

        /* 2. IMoniker + IUriContainer */
        CHECK(pCreateMkEx(NULL, L"https://example.com/", (IMoniker **)g_ro_page, URL_MK_UNIFORM) == E_INVALIDARG, "CreateURLMonikerEx(RO)");
        if (pCreateMkEx2) {
            CHECK(pCreateMkEx2(NULL, uri, (IMoniker **)g_ro_page, URL_MK_UNIFORM) == E_INVALIDARG, "CreateURLMonikerEx2(RO)");
        }
        IMoniker *mk = NULL;
        CHECK(pCreateMkEx(NULL, L"https://example.com/", &mk, URL_MK_UNIFORM) == S_OK && mk != NULL, "CreateURLMonikerEx(RW)");
        if (mk) {
            check_qi_fault_safe("UrlMoniker", (IUnknown *)mk, &kIID_IMoniker_t);
            check_qi_fault_safe("UrlMoniker IUriContainer", (IUnknown *)mk, &kIID_IUriContainer_t);

            CHECK(IMoniker_GetClassID(mk, (CLSID *)g_ro_page) == E_POINTER, "UrlMoniker GetClassID(RO)");
            CHECK(IMoniker_GetSizeMax(mk, (ULARGE_INTEGER *)g_ro_page) == E_POINTER, "UrlMoniker GetSizeMax(RO)");
            CHECK(IMoniker_Enum(mk, TRUE, (IEnumMoniker **)g_ro_page) == E_POINTER, "UrlMoniker Enum(RO)");
            CHECK(IMoniker_Inverse(mk, (IMoniker **)g_ro_page) == E_POINTER, "UrlMoniker Inverse(RO)");
            CHECK(IMoniker_Hash(mk, (DWORD *)g_ro_page) == E_INVALIDARG, "UrlMoniker Hash(RO)");
            CHECK(IMoniker_IsSystemMoniker(mk, (DWORD *)g_ro_page) == E_INVALIDARG, "UrlMoniker IsSystemMoniker(RO)");
            CHECK(IMoniker_GetDisplayName(mk, NULL, NULL, (LPOLESTR *)g_ro_page) == E_INVALIDARG, "UrlMoniker GetDisplayName(RO)");

            ULONG mbase = peek_refcount((IUnknown *)mk);
            CHECK(IMoniker_CommonPrefixWith(mk, mk, (IMoniker **)g_ro_page) == E_POINTER, "UrlMoniker CommonPrefixWith(RO)");
            CHECK(IMoniker_RelativePathTo(mk, mk, (IMoniker **)g_ro_page) == E_POINTER, "UrlMoniker RelativePathTo(RO)");
            CHECK(peek_refcount((IUnknown *)mk) == mbase, "UrlMoniker CommonPrefix/RelPath fault ref leak");

            IBindCtx *bc = NULL;
            CHECK(pCreateAsyncBcEx(NULL, 0, NULL, NULL, &bc, 0) == S_OK && bc != NULL, "CreateAsyncBindCtxEx(RW)");
            if (bc) {
                check_qi_fault_safe("AsyncBindCtx", (IUnknown *)bc, &kIID_IBindCtx_t);
                check_qi_fault_safe("AsyncBindCtx IAsyncBindCtx", (IUnknown *)bc, &kIID_IAsyncBindCtx_t);

                /* Preserve Wine conformance: CreateAsyncBindCtx / Ex leave *ppBC untouched on E_INVALIDARG */
                IBindCtx *sentinel = (IBindCtx *)(uintptr_t)0x55AA55AAu;
                CHECK(pCreateAsyncBc(1, NULL, NULL, &sentinel) == E_INVALIDARG && sentinel == (IBindCtx *)(uintptr_t)0x55AA55AAu,
                      "CreateAsyncBindCtx E_INVALIDARG non-clobber");
                CHECK(pCreateAsyncBcEx(NULL, 0, NULL, NULL, &sentinel, 1) == E_INVALIDARG && sentinel == (IBindCtx *)(uintptr_t)0x55AA55AAu,
                      "CreateAsyncBindCtxEx E_INVALIDARG non-clobber");
                CHECK(pCreateAsyncBcEx(NULL, 0, NULL, NULL, (IBindCtx **)g_ro_page, 0) == E_INVALIDARG, "CreateAsyncBindCtxEx(RO)");

                mbase = peek_refcount((IUnknown *)mk);
                CHECK(IMoniker_Reduce(mk, bc, MKRREDUCE_ALL, NULL, (IMoniker **)g_ro_page) == E_POINTER, "UrlMoniker Reduce(RO)");
                CHECK(peek_refcount((IUnknown *)mk) == mbase, "UrlMoniker Reduce fault ref leak");

                /* ParseDisplayName multi-out non-clobber */
                ULONG eaten_canary = 0x77777777u;
                CHECK(IMoniker_ParseDisplayName(mk, bc, NULL, (LPOLESTR)L"sub/page", &eaten_canary, (IMoniker **)g_ro_page) == E_POINTER,
                      "UrlMoniker ParseDisplayName(rw, RO)");
                CHECK(eaten_canary == 0x77777777u, "UrlMoniker ParseDisplayName clobbered pchEaten!");

                if (pMkParse) {
                    eaten_canary = 0x88888888u;
                    CHECK(pMkParse(bc, L"https://example.com/", &eaten_canary, (IMoniker **)g_ro_page) == E_POINTER,
                          "MkParseDisplayNameEx(rw, RO)");
                    CHECK(eaten_canary == 0x88888888u, "MkParseDisplayNameEx clobbered pchEaten!");
                }
                IBindCtx_Release(bc);
            }

            IUriContainer *uc = NULL;
            CHECK(IMoniker_QueryInterface(mk, &kIID_IUriContainer_t, (void **)&uc) == S_OK && uc != NULL, "UrlMoniker QI IUriContainer");
            if (uc) {
                CHECK(IUriContainer_GetIUri(uc, (IUri **)g_ro_page) == E_POINTER, "IUriContainer GetIUri(RO)");
                IUri *got_u = NULL;
                CHECK(IUriContainer_GetIUri(uc, &got_u) == S_OK && got_u != NULL, "IUriContainer GetIUri(RW)");
                if (got_u) IUri_Release(got_u);
                IUriContainer_Release(uc);
            }
            CHECK(IMoniker_Release(mk) == 0, "UrlMoniker final release != 0");
        }

        /* 3. IInternetProtocolInfo-like CoInternet* URL APIs */
        if (pParseUrl) {
            WCHAR buf[128] = {0};
            CHECK(pParseUrl(L"https://example.com/a", PARSE_CANONICALIZE, 0, buf, 128, (DWORD *)g_ro_page, 0) == E_POINTER, "CoInternetParseUrl(RO len)");
            DWORD got = 0;
            CHECK(pParseUrl(L"https://example.com/a", PARSE_CANONICALIZE, 0, (LPWSTR)g_ro_page, 128, &got, 0) == E_POINTER, "CoInternetParseUrl(RO buf)");
        }
        if (pParseIUri) {
            WCHAR buf[128] = {0};
            CHECK(pParseIUri(uri, PARSE_CANONICALIZE, 0, buf, 128, (DWORD *)g_ro_page, 0) == E_POINTER, "CoInternetParseIUri(RO len)");
        }
        if (pCombineUrl) {
            WCHAR buf[128] = {0};
            CHECK(pCombineUrl(L"https://example.com/a/", L"b", 0, buf, 128, (DWORD *)g_ro_page, 0) == E_POINTER, "CoInternetCombineUrl(RO len)");
        }
        if (pCombineUrlEx) {
            CHECK(pCombineUrlEx(uri, L"b", 0, (IUri **)g_ro_page, 0) == E_POINTER, "CoInternetCombineUrlEx(RO)");
        }
        if (pCombineIUri) {
            CHECK(pCombineIUri(uri, uri, 0, (IUri **)g_ro_page, 0) == E_INVALIDARG, "CoInternetCombineIUri(RO)");
        }
        if (pQueryInfo) {
            DWORD val = 0;
            CHECK(pQueryInfo(L"https://example.com/", QUERY_IS_SECURE, 0, &val, sizeof(val), (DWORD *)g_ro_page, 0) == E_POINTER, "CoInternetQueryInfo(RO len)");
            DWORD sz = 0;
            CHECK(pQueryInfo(L"https://example.com/", QUERY_IS_SECURE, 0, g_ro_page, sizeof(DWORD), &sz, 0) == E_POINTER, "CoInternetQueryInfo(RO buf)");
        }
        if (pGetSecUrl) {
            CHECK(pGetSecUrl(L"https://example.com/", (LPWSTR *)g_ro_page, PSU_DEFAULT, 0) == E_INVALIDARG, "CoInternetGetSecurityUrl(RO)");
        }
        if (pGetSecUrlEx) {
            CHECK(pGetSecUrlEx(uri, (IUri **)g_ro_page, PSU_DEFAULT, 0) == E_INVALIDARG, "CoInternetGetSecurityUrlEx(RO)");
        }

        CHECK(IUri_Release(uri) == 0, "IUri final release != 0");
    }

    /* 4. IInternetSecurityManager + IEnumString */
    CHECK(pCreateSM(NULL, (IInternetSecurityManager **)g_ro_page, 0) == E_INVALIDARG, "CoInternetCreateSecurityManager(RO)");
    IInternetSecurityManager *sm = NULL;
    CHECK(pCreateSM(NULL, &sm, 0) == S_OK && sm != NULL, "CoInternetCreateSecurityManager(RW)");
    if (sm) {
        check_qi_fault_safe("SecurityManager", (IUnknown *)sm, &kIID_IInternetSecurityManager_t);
        check_qi_fault_safe("SecurityManager Ex2", (IUnknown *)sm, &kIID_IInternetSecurityManagerEx2_t);
        CHECK(IInternetSecurityManager_GetSecuritySite(sm, (IInternetSecurityMgrSite **)g_ro_page) == E_POINTER, "SM GetSecuritySite(RO)");
        CHECK(IInternetSecurityManager_MapUrlToZone(sm, L"https://example.com/", (DWORD *)g_ro_page, 0) == E_POINTER, "SM MapUrlToZone(RO)");
        CHECK(IInternetSecurityManager_GetZoneMappings(sm, URLZONE_INTERNET, (IEnumString **)g_ro_page, 0) == E_POINTER, "SM GetZoneMappings(RO)");
        /* Multi-out non-clobber on QueryCustomPolicy */
        BYTE *pol_canary = (BYTE *)(uintptr_t)0xABCDEF01u;
        CHECK(IInternetSecurityManager_QueryCustomPolicy(sm, L"https://example.com/", &kIID_IUnknown_t, &pol_canary, (DWORD *)g_ro_page, NULL, 0, 0) == E_POINTER,
              "SM QueryCustomPolicy(rw, RO)");
        CHECK(pol_canary == (BYTE *)(uintptr_t)0xABCDEF01u, "SM QueryCustomPolicy clobbered ppPolicy!");

        IEnumString *es = NULL;
        CHECK(IInternetSecurityManager_GetZoneMappings(sm, URLZONE_INTERNET, &es, 0) == S_OK && es != NULL, "SM GetZoneMappings(RW)");
        if (es) {
            check_qi_fault_safe("StringEnum", (IUnknown *)es, &kIID_IEnumString_t);
            CHECK(IEnumString_Clone(es, (IEnumString **)g_ro_page) == E_POINTER, "StringEnum Clone(RO)");
            CHECK(IEnumString_Next(es, 1, (LPOLESTR *)g_ro_page, NULL) == E_POINTER, "StringEnum Next(RO)");
            IEnumString_Release(es);
        }
        CHECK(IInternetSecurityManager_Release(sm) == 0, "SecurityManager final release != 0");
    }

    /* 5. IInternetZoneManager */
    CHECK(pCreateZM(NULL, (IInternetZoneManager **)g_ro_page, 0) == E_INVALIDARG, "CoInternetCreateZoneManager(RO)");
    IInternetZoneManager *zm = NULL;
    CHECK(pCreateZM(NULL, &zm, 0) == S_OK && zm != NULL, "CoInternetCreateZoneManager(RW)");
    if (zm) {
        check_qi_fault_safe("ZoneManager", (IUnknown *)zm, &kIID_IInternetZoneManager_t);
        check_qi_fault_safe("ZoneManager Ex2", (IUnknown *)zm, &kIID_IInternetZoneManagerEx2_t);
        DWORD enum_id = 0, cnt = 0;
        CHECK(IInternetZoneManager_CreateZoneEnumerator(zm, &enum_id, (DWORD *)g_ro_page, 0) == E_POINTER, "ZM CreateZoneEnumerator(rw, RO)");
        CHECK(IInternetZoneManager_CreateZoneEnumerator(zm, &enum_id, &cnt, 0) == S_OK && cnt == 5, "ZM CreateZoneEnumerator(RW)");
        CHECK(IInternetZoneManager_GetZoneAt(zm, enum_id, 0, (DWORD *)g_ro_page) == E_INVALIDARG, "ZM GetZoneAt(RO)");
        DWORD z = 99;
        CHECK(IInternetZoneManager_GetZoneAt(zm, enum_id, 0, &z) == S_OK && z == 0, "ZM GetZoneAt(RW)");
        CHECK(IInternetZoneManager_DestroyZoneEnumerator(zm, enum_id) == S_OK, "ZM DestroyZoneEnumerator");
        CHECK(IInternetZoneManager_GetZoneAttributes(zm, URLZONE_INTERNET, (ZONEATTRIBUTES *)g_ro_page) == E_POINTER, "ZM GetZoneAttributes(RO)");
        CHECK(IInternetZoneManager_Release(zm) == 0, "ZoneManager final release != 0");
    }

    /* 6. IInternetSession + BindProtocolObj + IEnumFORMATETC + misc exports */
    CHECK(pGetSess(0, (IInternetSession **)g_ro_page, 0) == E_INVALIDARG, "CoInternetGetSession(RO)");
    IInternetSession *isess = NULL;
    XMM_BEGIN();
    CHECK(pGetSess(0, &isess, 0) == S_OK && isess != NULL, "CoInternetGetSession(RW)");
    XMM_END("CoInternetGetSession");
    if (isess) {
        check_qi_fault_safe("InternetSession", (IUnknown *)isess, &kIID_IInternetSession_t);
        CHECK(IInternetSession_CreateBinding(isess, NULL, L"https://example.com/", NULL, NULL, (IInternetProtocol **)g_ro_page, 0) == E_POINTER,
              "InternetSession CreateBinding(RO)");
        IInternetProtocol *prot = NULL;
        CHECK(IInternetSession_CreateBinding(isess, NULL, L"https://example.com/", NULL, NULL, &prot, 0) == S_OK && prot != NULL,
              "InternetSession CreateBinding(RW)");
        if (prot) {
            check_qi_fault_safe("BindProtocolObj", (IUnknown *)prot, &kIID_IInternetProtocol_t);
            check_qi_fault_safe("BindProtocolObj Priority", (IUnknown *)prot, &kIID_IInternetPriority_t);
            IInternetProtocol_Release(prot);
        }
        IInternetSession_Release(isess);
    }

    if (pCreateFmtEnum) {
        FORMATETC fe = { CF_TEXT, NULL, DVASPECT_CONTENT, -1, TYMED_HGLOBAL };
        CHECK(pCreateFmtEnum(1, &fe, (IEnumFORMATETC **)g_ro_page) == E_INVALIDARG, "CreateFormatEnumerator(RO)");
        IEnumFORMATETC *ef = NULL;
        CHECK(pCreateFmtEnum(1, &fe, &ef) == S_OK && ef != NULL, "CreateFormatEnumerator(RW)");
        if (ef) {
            check_qi_fault_safe("FormatEnumerator", (IUnknown *)ef, &kIID_IEnumFORMATETC_t);
            CHECK(IEnumFORMATETC_Clone(ef, (IEnumFORMATETC **)g_ro_page) == E_POINTER, "FormatEnumerator Clone(RO)");
            CHECK(IEnumFORMATETC_Next(ef, 1, (FORMATETC *)g_ro_page, NULL) == E_POINTER, "FormatEnumerator Next(RO)");
            CHECK(IEnumFORMATETC_Release(ef) == 0, "FormatEnumerator final release != 0");
        }
    }

    if (pFindMime) {
        CHECK(pFindMime(NULL, L"test.html", NULL, 0, L"text/html", 0, (LPWSTR *)g_ro_page, 0) == E_INVALIDARG, "FindMimeFromData(RO)");
        LPWSTR mime = NULL;
        CHECK(pFindMime(NULL, L"test.html", NULL, 0, L"text/html", 0, &mime, 0) == S_OK && mime != NULL, "FindMimeFromData(RW)");
        if (mime) CoTaskMemFree(mime);
    }
    if (pObtainUA) {
        char ua[256];
        CHECK(pObtainUA(0, ua, (DWORD *)g_ro_page) == E_POINTER, "ObtainUserAgentString(RO len)");
        DWORD sz = sizeof(ua);
        CHECK(pObtainUA(0, (LPSTR)g_ro_page, &sz) == E_POINTER, "ObtainUserAgentString(RO buf)");
    }
    if (pGetPort) {
        DWORD p = 0;
        XMM_BEGIN();
        CHECK(pGetPort(2, (DWORD *)g_ro_page) == E_POINTER, "GetPortFromUrlScheme(RO)");
        CHECK(pGetPort(2, &p) == S_OK && p == 80, "GetPortFromUrlScheme(RW)");
        XMM_END("GetPortFromUrlScheme");
    }
    if (pCompatFlags) {
        DWORD fl_canary = 0x13572468u;
        CHECK(pCompatFlags(&kIID_IUnknown_t, &fl_canary, (DWORD *)g_ro_page) == E_POINTER, "CompatFlagsFromClsid(rw, RO)");
        CHECK(fl_canary == 0x13572468u, "CompatFlagsFromClsid clobbered flags!");
    }
}

int main(void)
{
    g_ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    g_na_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_ro_page != NULL && g_na_page != NULL, "VirtualAlloc ro/na pages");
    if (!g_ro_page || !g_na_page) return 1;
    *(void **)g_ro_page = (void *)(uintptr_t)0xCAFEBABEu;
    DWORD old_prot = 0;
    CHECK(VirtualProtect(g_ro_page, 4096, PAGE_READONLY, &old_prot), "VirtualProtect RO");

    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    test_mfsession();
    test_urlmon();

    CHECK(*(void **)g_ro_page == (void *)(uintptr_t)0xCAFEBABEu, "RO page canary untouched");

    CoUninitialize();
    VirtualFree(g_ro_page, 0, MEM_RELEASE);
    VirtualFree(g_na_page, 0, MEM_RELEASE);

    if (g_fail) {
        fprintf(stderr, "TEST_H85_P3_COM8_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H85_P3_COM8_1440 OK\n");
    return 0;
}
