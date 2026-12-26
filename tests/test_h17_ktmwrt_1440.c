/*
 * Regression test for Hunt-17 KTM/TXF Handle-Resurrection + WinRT/NCrypt/LDR/RPC P1s:
 *  1. H17E-7  (src/ntdll_ldr.cpp): LdrGetFailureData returns guest VM memory (not host .bss).
 *  2. H17G-9  (src/rpcrt4_ext.cpp): I_RpcNegotiateTransferSyntax / I_RpcSendReceive probe msg
 *             and store guest VM NDR 2.0 TransferSyntax (not host .data).
 *  3. H17G-5  (src/winrt.cpp): RoGetParameterizedTypeInstanceIID / RoParameterizedTypeExtraGetTypeSignature
 *             pass guest VM strings/vtbl to Locate, return guest VM signature, survive post-AppCall
 *             unmapped/RO el/iid/extra, and restore TLS state on SEH unwind.
 *  4. H17G-6  (src/crypto_ncrypt.inc): NCryptStreamUpdate stages guest VM output buffer (non-empty & empty);
 *             NCrypt{GetProtectionDescriptorInfo,ProtectSecret,UnprotectSecret} survive post-pfnAlloc
 *             RO output pointers (freeing via pfnFree & rolling back desc_out) and SEH unwind.
 *  5. SIB-H17HR-2 (src/ntdll_ktm_syscalls.cpp, src/ktm.cpp) + SIB-H17HR-3 (src/kernel32_win10_txf.cpp):
 *             All 9 KTM GUID/log-name opens & OpenDataFile pin handles (no 0->1 resurrection after
 *             rm_last_close / tt_io_last_close) and creators never publish handles==0.
 */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "k32_names.h"

static int g_checks = 0, g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        fflush(stdout); \
    } \
} while (0)

static int is_guest_vm(const void *p)
{
    MEMORY_BASIC_INFORMATION mbi;
    if (!p) return 0;
#ifndef _WIN64
    if ((uintptr_t)p >= 0x80000000u) return 0;
#endif
    memset(&mbi, 0, sizeof(mbi));
    if (!VirtualQuery(p, &mbi, sizeof(mbi))) return 0;
    return mbi.State == MEM_COMMIT;
}

/* ---- VEH catch helper for SEH unwind tests ---- */
static jmp_buf g_exc_jb;
static volatile int g_exc_armed = 0;
static volatile DWORD g_exc_code = 0;

static LONG CALLBACK h17_veh(EXCEPTION_POINTERS *ep)
{
    if (g_exc_armed && ep->ExceptionRecord->ExceptionCode >= 0xE0170000u &&
        ep->ExceptionRecord->ExceptionCode <= 0xE017FFFFu) {
        g_exc_armed = 0;
        g_exc_code = ep->ExceptionRecord->ExceptionCode;
        longjmp(g_exc_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

#define CATCH_CUSTOM_SEH(stmt) ({ \
    int _caught = 0; \
    g_exc_code = 0; \
    if (setjmp(g_exc_jb) == 0) { \
        g_exc_armed = 1; \
        stmt; \
        g_exc_armed = 0; \
    } else { \
        _caught = 1; \
    } \
    _caught; \
})

/* ================================================================== 1. H17E-7 LdrGetFailureData */
typedef struct {
    LONG Status;
    WCHAR DllName[32];
    WCHAR AdditionalInfo[32];
} LDR_FAILURE_DATA_T;

static void test_ldr_failure_data(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef void *(WINAPI *pLdrGetFailureData)(void);
    pLdrGetFailureData fn = (pLdrGetFailureData)(void *)GetProcAddress(nt, "LdrGetFailureData");
    CHECK(fn != NULL, "LdrGetFailureData export");
    if (!fn) return;

    LDR_FAILURE_DATA_T *p1 = (LDR_FAILURE_DATA_T *)fn();
    LDR_FAILURE_DATA_T *p2 = (LDR_FAILURE_DATA_T *)fn();
    CHECK(p1 != NULL && p1 == p2, "LdrGetFailureData stable non-null ptr=%p/%p", p1, p2);
    CHECK(is_guest_vm(p1), "H17E-7 LdrGetFailureData must be in guest VM (ptr=%p)", p1);
    if (p1 && is_guest_vm(p1)) {
        CHECK(p1->Status == 0, "LdrGetFailureData zero-initialized status=0x%lx", (unsigned long)p1->Status);
        p1->Status = 0x12345678;
        CHECK(p2->Status == 0x12345678, "LdrGetFailureData writable");
        p1->Status = 0;
    }
}

/* ================================================================== 2. H17G-9 RPC */
typedef struct { USHORT MajorVersion, MinorVersion; } RPC_VER_T;
typedef struct { GUID SyntaxGUID; RPC_VER_T SyntaxVersion; } RPC_SYNTAX_ID_T;
typedef struct {
    void *Handle;
    ULONG DataRepresentation;
    void *Buffer;
    unsigned int BufferLength;
    unsigned int ProcNum;
    RPC_SYNTAX_ID_T *TransferSyntax;
    void *RpcInterfaceInformation;
    void *ReservedForRuntime;
    void *ManagerEpv;
    void *ImportContext;
    ULONG RpcFlags;
} RPC_MSG_T;

static void test_rpc_negotiate_and_send(void)
{
    HMODULE rpc = LoadLibraryA("rpcrt4.dll");
    CHECK(rpc != NULL, "load rpcrt4.dll");
    if (!rpc) return;

    typedef LONG (WINAPI *pRpcMsgFn)(RPC_MSG_T *);
    pRpcMsgFn pNeg  = (pRpcMsgFn)(void *)GetProcAddress(rpc, "I_RpcNegotiateTransferSyntax");
    pRpcMsgFn pSR   = (pRpcMsgFn)(void *)GetProcAddress(rpc, "I_RpcSendReceive");
    pRpcMsgFn pSend = (pRpcMsgFn)(void *)GetProcAddress(rpc, "I_RpcSend");
    CHECK(pNeg && pSR && pSend, "RPC exports present");
    if (!pNeg || !pSR || !pSend) return;

    /* Invalid unmapped pointers must return RPC_S_INVALID_ARG (87), not crash */
    CHECK(pNeg((RPC_MSG_T *)(uintptr_t)0x1234) == 87, "H17G-9 I_RpcNegotiateTransferSyntax(0x1234)");
    CHECK(pSR((RPC_MSG_T *)(uintptr_t)0x1234) == 87, "H17G-9 I_RpcSendReceive(0x1234)");
    CHECK(pSend((RPC_MSG_T *)(uintptr_t)0x1234) == 87, "H17G-9 I_RpcSend(0x1234)");

    /* Read-only page must fail cleanly */
    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ro != NULL, "VirtualAlloc ro");
    if (ro) {
        DWORD oldp = 0;
        memset(ro, 0, sizeof(RPC_MSG_T));
        VirtualProtect(ro, 4096, PAGE_READONLY, &oldp);
        CHECK(pNeg((RPC_MSG_T *)ro) == 87, "H17G-9 I_RpcNegotiateTransferSyntax(RO)");
        CHECK(pSR((RPC_MSG_T *)ro) == 87, "H17G-9 I_RpcSendReceive(RO)");
        VirtualFree(ro, 0, MEM_RELEASE);
    }

    /* Valid msg must receive guest-VM NDR 2.0 TransferSyntax */
    RPC_MSG_T msg1, msg2;
    memset(&msg1, 0, sizeof(msg1));
    memset(&msg2, 0, sizeof(msg2));
    CHECK(pNeg(&msg1) == 0, "I_RpcNegotiateTransferSyntax valid");
    CHECK(pNeg(&msg2) == 0, "I_RpcNegotiateTransferSyntax valid 2");
    CHECK(msg1.TransferSyntax != NULL && msg1.TransferSyntax == msg2.TransferSyntax,
          "TransferSyntax stable ptr=%p/%p", msg1.TransferSyntax, msg2.TransferSyntax);
    CHECK(is_guest_vm(msg1.TransferSyntax), "H17G-9 TransferSyntax must be in guest VM (ptr=%p)", msg1.TransferSyntax);
    if (msg1.TransferSyntax && is_guest_vm(msg1.TransferSyntax)) {
        static const GUID ndr20_guid = { 0x8A885D04, 0x1CEB, 0x11C9, { 0x9F, 0xE8, 0x08, 0x00, 0x2B, 0x10, 0x48, 0x60 } };
        CHECK(memcmp(&msg1.TransferSyntax->SyntaxGUID, &ndr20_guid, sizeof(GUID)) == 0 &&
              msg1.TransferSyntax->SyntaxVersion.MajorVersion == 2 &&
              msg1.TransferSyntax->SyntaxVersion.MinorVersion == 0,
              "NDR 2.0 TransferSyntax content");
    }
}

/* ================================================================== 3. H17G-5 WinRT Param IID */
typedef struct RoBuilderT RoBuilderT;
typedef struct {
    HRESULT (WINAPI *SetWinRtInterface)(RoBuilderT *, GUID);
    HRESULT (WINAPI *SetDelegate)(RoBuilderT *, GUID);
    HRESULT (WINAPI *SetInterfaceGroupSimpleDefault)(RoBuilderT *, const WCHAR *, const WCHAR *, const GUID *);
    HRESULT (WINAPI *SetInterfaceGroupParameterizedDefault)(RoBuilderT *, const WCHAR *, UINT32, const WCHAR **);
    HRESULT (WINAPI *SetRuntimeClassSimpleDefault)(RoBuilderT *, const WCHAR *, const WCHAR *, const GUID *);
    HRESULT (WINAPI *SetRuntimeClassParameterizedDefault)(RoBuilderT *, const WCHAR *, UINT32, const WCHAR **);
    HRESULT (WINAPI *SetStruct)(RoBuilderT *, const WCHAR *, UINT32, const WCHAR **);
    HRESULT (WINAPI *SetEnum)(RoBuilderT *, const WCHAR *, const WCHAR *);
    HRESULT (WINAPI *SetParameterizedInterface)(RoBuilderT *, GUID, UINT32);
    HRESULT (WINAPI *SetParameterizedDelegate)(RoBuilderT *, GUID, UINT32);
} RoBuilderVtblT;
struct RoBuilderT { const RoBuilderVtblT *vt; };
typedef struct RoLocatorT RoLocatorT;
typedef struct {
    HRESULT (WINAPI *Locate)(const RoLocatorT *, const WCHAR *, RoBuilderT *);
} RoLocatorVtblT;
struct RoLocatorT { const RoLocatorVtblT *vt; };

static const GUID kPiidVec   = { 0x913337e9, 0x11a1, 0x4345, { 0xa3, 0xa2, 0x4e, 0x7f, 0x95, 0x6e, 0x22, 0x2d } };
static const GUID kPiidIter  = { 0xfaa585ea, 0x6214, 0x4217, { 0xaf, 0xda, 0x7f, 0x46, 0xde, 0x58, 0x69, 0xb3 } };
static const GUID kIidInner  = { 0x11223344, 0x5566, 0x7788, { 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01 } };

static int g_loc_calls = 0;
static int g_loc_non_guest_name = 0;
static int g_loc_non_guest_builder = 0;
static int g_loc_non_guest_vtbl = 0;
static int g_loc_action = 0; /* 1=protect iid, 2=protect extra, 3=free el array, 4=free el[1] str, 5=throw SEH */
static void *g_loc_target = NULL;

static HRESULT WINAPI test_locate(const RoLocatorT *l, const WCHAR *name, RoBuilderT *b)
{
    (void)l;
    g_loc_calls++;
    if (!is_guest_vm(name)) g_loc_non_guest_name++;
    if (!is_guest_vm(b)) g_loc_non_guest_builder++;
    if (!b || !is_guest_vm(b->vt)) g_loc_non_guest_vtbl++;

    if (g_loc_action == 1 && g_loc_target) {
        DWORD oldp = 0;
        VirtualProtect(g_loc_target, 4096, PAGE_READONLY, &oldp);
        g_loc_action = 0;
    } else if (g_loc_action == 2 && g_loc_target) {
        DWORD oldp = 0;
        VirtualProtect(g_loc_target, 4096, PAGE_READONLY, &oldp);
        g_loc_action = 0;
    } else if (g_loc_action == 3 && g_loc_target) {
        VirtualFree(g_loc_target, 0, MEM_RELEASE);
        g_loc_target = NULL;
        g_loc_action = 0;
    } else if (g_loc_action == 4 && g_loc_target) {
        VirtualFree(g_loc_target, 0, MEM_RELEASE);
        g_loc_target = NULL;
        g_loc_action = 0;
    } else if (g_loc_action == 5 && wcscmp(name, L"Test.Inner") == 0) {
        g_loc_action = 0;
        RaiseException(0xE0170001u, 0, 0, NULL);
    }

    if (wcscmp(name, L"IVec`1") == 0) return b->vt->SetParameterizedInterface(b, kPiidVec, 1);
    if (wcscmp(name, L"IIter`1") == 0) return b->vt->SetParameterizedInterface(b, kPiidIter, 1);
    if (wcscmp(name, L"Test.Inner") == 0) return b->vt->SetWinRtInterface(b, kIidInner);
    if (wcscmp(name, L"Test.Struct") == 0) {
        static const WCHAR *flds[] = { L"Test.Inner", L"Int32" };
        return b->vt->SetStruct(b, L"Test.Struct", 2, flds);
    }
    if (wcscmp(name, L"Test.RcParam") == 0) {
        static const WCHAR *def[] = { L"IIter`1", L"Test.Inner" };
        return b->vt->SetRuntimeClassParameterizedDefault(b, L"Test.RcParam", 2, def);
    }
    if (wcscmp(name, L"Test.IgParam") == 0) {
        static const WCHAR *def[] = { L"IIter`1", L"Test.Inner" };
        return b->vt->SetInterfaceGroupParameterizedDefault(b, L"Test.IgParam", 2, def);
    }
    return (HRESULT)0x80070490;
}

static const RoLocatorVtblT kLocVtbl = { test_locate };

static void test_winrt_param_iid(void)
{
    HMODULE cb = LoadLibraryA("combase.dll");
    CHECK(cb != NULL, "load combase.dll");
    if (!cb) return;

    typedef HRESULT (WINAPI *pRoGet)(UINT32, const WCHAR **, const RoLocatorT *, GUID *, HANDLE *);
    typedef void (WINAPI *pRoFree)(HANDLE);
    typedef const char *(WINAPI *pRoSig)(HANDLE);
    pRoGet  fnGet  = (pRoGet)(void *)GetProcAddress(cb, "RoGetParameterizedTypeInstanceIID");
    pRoFree fnFree = (pRoFree)(void *)GetProcAddress(cb, "RoFreeParameterizedTypeExtra");
    pRoSig  fnSig  = (pRoSig)(void *)GetProcAddress(cb, "RoParameterizedTypeExtraGetTypeSignature");
    CHECK(fnGet && fnFree && fnSig, "RoGetParameterizedTypeInstanceIID exports");
    if (!fnGet || !fnFree || !fnSig) return;

    RoLocatorT loc = { &kLocVtbl };
    GUID iid;
    HANDLE extra = NULL;

    /* 1. Struct + RuntimeClassParameterizedDefault + InterfaceGroupParameterizedDefault:
     *    all Locate args (name, builder, builder->vt) and extra signature must be in guest VM */
    const WCHAR *cases[][2] = {
        { L"IVec`1", L"Test.Struct" },
        { L"IVec`1", L"Test.RcParam" },
        { L"IVec`1", L"Test.IgParam" },
    };
    const char *want_sig[] = {
        "pinterface({913337e9-11a1-4345-a3a2-4e7f956e222d};struct(Test.Struct;{11223344-5566-7788-99aa-bbccddeeff01};i4))",
        "pinterface({913337e9-11a1-4345-a3a2-4e7f956e222d};rc(Test.RcParam;pinterface({faa585ea-6214-4217-afda-7f46de5869b3};{11223344-5566-7788-99aa-bbccddeeff01})))",
        "pinterface({913337e9-11a1-4345-a3a2-4e7f956e222d};ig(Test.IgParam;pinterface({faa585ea-6214-4217-afda-7f46de5869b3};{11223344-5566-7788-99aa-bbccddeeff01})))",
    };

    g_loc_calls = g_loc_non_guest_name = g_loc_non_guest_builder = g_loc_non_guest_vtbl = 0;
    for (int i = 0; i < 3; i++) {
        memset(&iid, 0, sizeof(iid));
        extra = NULL;
        HRESULT hr = fnGet(2, cases[i], &loc, &iid, &extra);
        CHECK(hr == S_OK, "RoGetParameterizedTypeInstanceIID case %d hr=0x%lx", i, (unsigned long)hr);
        const char *s = fnSig(extra);
        CHECK(s != NULL && is_guest_vm(s), "H17G-5 extra sig must be in guest VM case=%d ptr=%p", i, s);
        CHECK(s && strcmp(s, want_sig[i]) == 0, "sig mismatch case %d got=%s", i, s ? s : "(null)");
        fnFree(extra);
    }
    CHECK(g_loc_calls >= 10, "expected recursive Locate calls got=%d", g_loc_calls);
    CHECK(g_loc_non_guest_name == 0, "H17G-5 Locate received host string ptr (%d times)", g_loc_non_guest_name);
    CHECK(g_loc_non_guest_builder == 0, "H17G-5 Locate received non-guest builder (%d times)", g_loc_non_guest_builder);
    CHECK(g_loc_non_guest_vtbl == 0, "H17G-5 Locate received host .rodata rb_vtbl (%d times)", g_loc_non_guest_vtbl);

    /* 2. Post-AppCall RO iid page: must return E_POINTER and leave *extra == NULL */
    {
        GUID *piid = (GUID *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        HANDLE ex2 = (HANDLE)(uintptr_t)0xdead;
        const WCHAR *el[] = { L"IVec`1", L"Int32" };
        g_loc_action = 1;
        g_loc_target = piid;
        HRESULT hr = fnGet(2, el, &loc, piid, &ex2);
        CHECK(hr == E_POINTER, "H17G-5 RO iid post-AppCall hr=0x%lx", (unsigned long)hr);
        CHECK(ex2 == NULL, "H17G-5 RO iid leaves *extra NULL");
        VirtualFree(piid, 0, MEM_RELEASE);
    }

    /* 3. Post-AppCall RO extra page: must return E_POINTER and keep *iid zeroed */
    {
        HANDLE *pex = (HANDLE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        GUID z = {0}, out_iid;
        memset(&out_iid, 0x55, sizeof(out_iid));
        const WCHAR *el[] = { L"IVec`1", L"Int32" };
        g_loc_action = 2;
        g_loc_target = pex;
        HRESULT hr = fnGet(2, el, &loc, &out_iid, pex);
        CHECK(hr == E_POINTER, "H17G-5 RO extra post-AppCall hr=0x%lx", (unsigned long)hr);
        CHECK(memcmp(&out_iid, &z, sizeof(GUID)) == 0, "H17G-5 RO extra leaves *iid zeroed");
        VirtualFree(pex, 0, MEM_RELEASE);
    }

    /* 4. Post-AppCall unmapped el array: must succeed because el[0..n-1] was snapshotted upfront */
    {
        const WCHAR **dyn_el = (const WCHAR **)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        dyn_el[0] = L"IVec`1";
        dyn_el[1] = L"Test.Inner";
        g_loc_action = 3;
        g_loc_target = (void *)dyn_el;
        extra = NULL;
        HRESULT hr = fnGet(2, dyn_el, &loc, &iid, &extra);
        CHECK(hr == S_OK, "H17G-5 unmapped el array post-AppCall hr=0x%lx", (unsigned long)hr);
        if (extra) fnFree(extra);
    }

    /* 5. Post-AppCall unmapped el[1] string: must return E_INVALIDARG cleanly without crash */
    {
        WCHAR *s1 = (WCHAR *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        wcscpy(s1, L"Test.Inner");
        const WCHAR *el[] = { L"IVec`1", s1 };
        g_loc_action = 4;
        g_loc_target = s1;
        HRESULT hr = fnGet(2, el, &loc, &iid, NULL);
        CHECK(hr == E_INVALIDARG, "H17G-5 unmapped el[1] str post-AppCall hr=0x%lx", (unsigned long)hr);
    }

    /* 6. SEH unwind out of nested recursive Locate: must restore pending TLS & not break next call */
    {
        const WCHAR *el[] = { L"IVec`1", L"Test.RcParam" };
        g_loc_action = 5;
        int caught = CATCH_CUSTOM_SEH(fnGet(2, el, &loc, &iid, NULL));
        CHECK(caught && g_exc_code == 0xE0170001u, "H17G-5 SEH unwind caught=%d code=0x%lx", caught, (unsigned long)g_exc_code);
        extra = NULL;
        HRESULT hr = fnGet(2, cases[0], &loc, &iid, &extra);
        CHECK(hr == S_OK && extra != NULL, "H17G-5 post-SEH RoGetParameterizedTypeInstanceIID works hr=0x%lx", (unsigned long)hr);
        if (extra) fnFree(extra);
    }
}

/* ================================================================== 4. H17G-6 NCrypt DPAPI-NG */
typedef struct {
    DWORD cbSize;
    void *(WINAPI *pfnAlloc)(SIZE_T);
    void (WINAPI *pfnFree)(void *);
} NCRYPT_ALLOC_PARA_T;
typedef LONG (WINAPI *PFN_STREAM_OUT_T)(void *, const BYTE *, SIZE_T, BOOL);
typedef struct {
    PFN_STREAM_OUT_T pfnStreamOutput;
    void *pvCallbackCtxt;
} NCRYPT_STREAM_INFO_T;

typedef struct {
    BYTE *buf;
    SIZE_T len;
    int calls;
    int non_guest_ptrs;
    int non_heap_base;
    int throw_seh;
} StreamCap;

static LONG WINAPI stream_cb(void *ctx, const BYTE *data, SIZE_T cb, BOOL is_final)
{
    StreamCap *cap = (StreamCap *)ctx;
    (void)is_final;
    cap->calls++;
    if (!is_guest_vm(data)) cap->non_guest_ptrs++;
    if (!data || HeapSize(GetProcessHeap(), 0, data) == (SIZE_T)-1) cap->non_heap_base++;
    if (cap->throw_seh) {
        cap->throw_seh = 0;
        RaiseException(0xE0170003u, 0, 0, NULL);
    }
    if (cb > 0) {
        BYTE *nb = (BYTE *)realloc(cap->buf, cap->len + cb);
        if (!nb) return (LONG)0x8009000EL;
        memcpy(nb + cap->len, data, cb);
        cap->buf = nb;
        cap->len += cb;
    }
    return 0;
}

static int g_dng_live_allocs = 0;
static int g_dng_alloc_action = 0; /* 1=RO target, 2=throw SEH */
static void *g_dng_ro_target = NULL;

static void *WINAPI test_dng_alloc(SIZE_T cb)
{
    if (g_dng_alloc_action == 2) {
        g_dng_alloc_action = 0;
        RaiseException(0xE0170002u, 0, 0, NULL);
    }
    void *p = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, cb ? cb : 1);
    if (p) g_dng_live_allocs++;
    if (g_dng_alloc_action == 1 && g_dng_ro_target) {
        DWORD oldp = 0;
        VirtualProtect(g_dng_ro_target, 4096, PAGE_READONLY, &oldp);
        g_dng_alloc_action = 0;
    }
    return p;
}

static void WINAPI test_dng_free(void *p)
{
    if (p) {
        g_dng_live_allocs--;
        HeapFree(GetProcessHeap(), 0, p);
    }
}

static void test_ncrypt_dpapi_ng(void)
{
    HMODULE nc = LoadLibraryA("ncrypt.dll");
    CHECK(nc != NULL, "load ncrypt.dll");
    if (!nc) return;

    typedef LONG (WINAPI *pCreateDesc)(const WCHAR *, DWORD, void **);
    typedef LONG (WINAPI *pCloseDesc)(void *);
    typedef LONG (WINAPI *pGetDescInfo)(void *, const NCRYPT_ALLOC_PARA_T *, DWORD, void **);
    typedef LONG (WINAPI *pProtect)(void *, DWORD, const BYTE *, ULONG, const NCRYPT_ALLOC_PARA_T *, void *, BYTE **, ULONG *);
    typedef LONG (WINAPI *pUnprotect)(void **, DWORD, const BYTE *, ULONG, const NCRYPT_ALLOC_PARA_T *, void *, BYTE **, ULONG *);
    typedef LONG (WINAPI *pStreamOpenProt)(void *, DWORD, void *, NCRYPT_STREAM_INFO_T *, void **);
    typedef LONG (WINAPI *pStreamOpenUnprot)(NCRYPT_STREAM_INFO_T *, DWORD, void *, void **);
    typedef LONG (WINAPI *pStreamUpd)(void *, const BYTE *, SIZE_T, BOOL);
    typedef LONG (WINAPI *pStreamClose)(void *);

    pCreateDesc      fnCreateDesc  = (pCreateDesc)(void *)GetProcAddress(nc, "NCryptCreateProtectionDescriptor");
    pCloseDesc       fnCloseDesc   = (pCloseDesc)(void *)GetProcAddress(nc, "NCryptCloseProtectionDescriptor");
    pGetDescInfo     fnGetDescInfo = (pGetDescInfo)(void *)GetProcAddress(nc, "NCryptGetProtectionDescriptorInfo");
    pProtect         fnProtect     = (pProtect)(void *)GetProcAddress(nc, "NCryptProtectSecret");
    pUnprotect       fnUnprotect   = (pUnprotect)(void *)GetProcAddress(nc, "NCryptUnprotectSecret");
    pStreamOpenProt  fnOpenProt    = (pStreamOpenProt)(void *)GetProcAddress(nc, "NCryptStreamOpenToProtect");
    pStreamOpenUnprot fnOpenUnprot = (pStreamOpenUnprot)(void *)GetProcAddress(nc, "NCryptStreamOpenToUnprotect");
    pStreamUpd       fnStreamUpd   = (pStreamUpd)(void *)GetProcAddress(nc, "NCryptStreamUpdate");
    pStreamClose     fnStreamClose = (pStreamClose)(void *)GetProcAddress(nc, "NCryptStreamClose");
    CHECK(fnCreateDesc && fnCloseDesc && fnGetDescInfo && fnProtect && fnUnprotect &&
          fnOpenProt && fnOpenUnprot && fnStreamUpd && fnStreamClose, "ncrypt DPAPI-NG exports");
    if (!fnCreateDesc || !fnCloseDesc || !fnGetDescInfo || !fnProtect || !fnUnprotect ||
        !fnOpenProt || !fnOpenUnprot || !fnStreamUpd || !fnStreamClose) return;

    void *hdesc = NULL;
    CHECK(fnCreateDesc(L"LOCAL=user", 0, &hdesc) == 0 && hdesc != NULL, "NCryptCreateProtectionDescriptor");
    if (!hdesc) return;

    /* 1. NCryptStreamUpdate: non-empty AND 0-byte payload protect + unprotect must pass guest VM ptr */
    for (int empty_mode = 0; empty_mode < 2; empty_mode++) {
        const BYTE msg[] = "secret-dpapi-ng-1440";
        SIZE_T msg_len = empty_mode ? 0 : sizeof(msg) - 1;
        StreamCap enc = {0}, dec = {0};
        NCRYPT_STREAM_INFO_T si = { stream_cb, &enc };
        void *hs = NULL;
        CHECK(fnOpenProt(hdesc, 0, NULL, &si, &hs) == 0 && hs, "NCryptStreamOpenToProtect mode=%d", empty_mode);
        CHECK(fnStreamUpd(hs, msg, msg_len, TRUE) == 0, "NCryptStreamUpdate protect mode=%d", empty_mode);
        fnStreamClose(hs);
        CHECK(enc.calls == 1 && enc.non_guest_ptrs == 0 && enc.non_heap_base == 0 && enc.len > 0,
              "H17G-6 stream protect guest ptr mode=%d calls=%d bad=%d nhb=%d len=%zu",
              empty_mode, enc.calls, enc.non_guest_ptrs, enc.non_heap_base, (size_t)enc.len);

        si.pvCallbackCtxt = &dec;
        hs = NULL;
        CHECK(fnOpenUnprot(&si, 0, NULL, &hs) == 0 && hs, "NCryptStreamOpenToUnprotect mode=%d", empty_mode);
        CHECK(fnStreamUpd(hs, enc.buf, enc.len, TRUE) == 0, "NCryptStreamUpdate unprotect mode=%d", empty_mode);
        fnStreamClose(hs);
        CHECK(dec.calls == 1 && dec.non_guest_ptrs == 0 && dec.non_heap_base == 0 && dec.len == msg_len &&
              (msg_len == 0 || memcmp(dec.buf, msg, msg_len) == 0),
              "H17G-6 stream unprotect guest ptr mode=%d calls=%d bad=%d nhb=%d len=%zu",
              empty_mode, dec.calls, dec.non_guest_ptrs, dec.non_heap_base, (size_t)dec.len);
        free(enc.buf);
        free(dec.buf);
    }

    /* 1b. NCryptStreamUpdate callback SEH unwind + clean recovery on subsequent stream call */
    {
        const BYTE msg[] = "stream-seh-unwind-1440";
        StreamCap cap = {0};
        cap.throw_seh = 1;
        NCRYPT_STREAM_INFO_T si = { stream_cb, &cap };
        void *hs = NULL;
        CHECK(fnOpenProt(hdesc, 0, NULL, &si, &hs) == 0 && hs, "NCryptStreamOpenToProtect SEH");
        int caught = CATCH_CUSTOM_SEH(fnStreamUpd(hs, msg, sizeof(msg) - 1, TRUE));
        CHECK(caught && g_exc_code == 0xE0170003u, "H17G-6 NCryptStreamUpdate SEH unwind caught=%d code=0x%lx",
              caught, (unsigned long)g_exc_code);
        CHECK(cap.non_guest_ptrs == 0 && cap.non_heap_base == 0, "H17G-6 stream SEH cb saw guest heap base");
        fnStreamClose(hs);

        /* Follow-up normal stream protect + unprotect succeeds cleanly */
        StreamCap enc2 = {0}, dec2 = {0};
        si.pvCallbackCtxt = &enc2;
        hs = NULL;
        CHECK(fnOpenProt(hdesc, 0, NULL, &si, &hs) == 0 && hs, "post-SEH stream protect open");
        CHECK(fnStreamUpd(hs, msg, sizeof(msg) - 1, TRUE) == 0 && enc2.len > 0, "post-SEH stream protect update");
        fnStreamClose(hs);
        si.pvCallbackCtxt = &dec2;
        hs = NULL;
        CHECK(fnOpenUnprot(&si, 0, NULL, &hs) == 0 && hs, "post-SEH stream unprotect open");
        CHECK(fnStreamUpd(hs, enc2.buf, enc2.len, TRUE) == 0 && dec2.len == sizeof(msg) - 1 &&
              memcmp(dec2.buf, msg, dec2.len) == 0, "post-SEH stream unprotect roundtrip");
        fnStreamClose(hs);
        free(enc2.buf);
        free(dec2.buf);
    }

    /* Prepare a sealed blob for UnprotectSecret tests */
    const BYTE plain_in[] = "hello-h17g6";
    BYTE *blob = NULL;
    ULONG blob_len = 0;
    CHECK(fnProtect(hdesc, 0, plain_in, sizeof(plain_in) - 1, NULL, NULL, &blob, &blob_len) == 0 && blob && blob_len > 0,
          "NCryptProtectSecret baseline");

    NCRYPT_ALLOC_PARA_T mp = { sizeof(mp), test_dng_alloc, test_dng_free };

    /* 2. NCryptGetProtectionDescriptorInfo post-pfnAlloc RO ppv_info */
    {
        void **ppv = (void **)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        g_dng_live_allocs = 0;
        g_dng_alloc_action = 1;
        g_dng_ro_target = ppv;
        LONG st = fnGetDescInfo(hdesc, &mp, 1, ppv);
        CHECK(st == (LONG)0x80090027L, "H17G-6 GetProtectionDescriptorInfo RO ppv st=0x%lx", (unsigned long)st);
        CHECK(g_dng_live_allocs == 0, "H17G-6 GetProtectionDescriptorInfo pfnFree rollback live=%d", g_dng_live_allocs);
        VirtualFree(ppv, 0, MEM_RELEASE);
    }

    /* 3. NCryptProtectSecret post-pfnAlloc RO ppb_blob */
    {
        BYTE **ppb = (BYTE **)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        ULONG pcb = 0x999;
        g_dng_live_allocs = 0;
        g_dng_alloc_action = 1;
        g_dng_ro_target = ppb;
        LONG st = fnProtect(hdesc, 0, plain_in, sizeof(plain_in) - 1, &mp, NULL, ppb, &pcb);
        CHECK(st == (LONG)0x80090027L, "H17G-6 ProtectSecret RO ppb st=0x%lx", (unsigned long)st);
        CHECK(pcb == 0 && g_dng_live_allocs == 0, "H17G-6 ProtectSecret rollback pcb=%lu live=%d", (unsigned long)pcb, g_dng_live_allocs);
        VirtualFree(ppb, 0, MEM_RELEASE);
    }

    /* 4. NCryptUnprotectSecret post-pfnAlloc RO ppb_data AND RO ph_desc */
    if (blob) {
        BYTE **ppd = (BYTE **)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        ULONG pcd = 0x999;
        void *out_desc = (void *)(uintptr_t)0xdead;
        g_dng_live_allocs = 0;
        g_dng_alloc_action = 1;
        g_dng_ro_target = ppd;
        LONG st = fnUnprotect(&out_desc, 0, blob, blob_len, &mp, NULL, ppd, &pcd);
        CHECK(st == (LONG)0x80090027L, "H17G-6 UnprotectSecret RO ppb_data st=0x%lx", (unsigned long)st);
        CHECK(pcd == 0 && out_desc == NULL && g_dng_live_allocs == 0,
              "H17G-6 UnprotectSecret RO ppb_data rollback pcd=%lu desc=%p live=%d", (unsigned long)pcd, out_desc, g_dng_live_allocs);
        VirtualFree(ppd, 0, MEM_RELEASE);

        void **phd = (void **)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        BYTE *pd = (BYTE *)(uintptr_t)0xdead;
        pcd = 0x999;
        g_dng_live_allocs = 0;
        g_dng_alloc_action = 1;
        g_dng_ro_target = phd;
        st = fnUnprotect(phd, 0, blob, blob_len, &mp, NULL, &pd, &pcd);
        CHECK(st == (LONG)0x80090027L, "H17G-6 UnprotectSecret RO ph_desc st=0x%lx", (unsigned long)st);
        CHECK(pd == NULL && pcd == 0 && g_dng_live_allocs == 0,
              "H17G-6 UnprotectSecret RO ph_desc rollback pd=%p pcd=%lu live=%d", pd, (unsigned long)pcd, g_dng_live_allocs);
        VirtualFree(phd, 0, MEM_RELEASE);

        /* 5. SEH unwind out of pfnAlloc during ProtectSecret & UnprotectSecret */
        BYTE *b2 = NULL; ULONG l2 = 0;
        g_dng_alloc_action = 2;
        int c1 = CATCH_CUSTOM_SEH(fnProtect(hdesc, 0, plain_in, sizeof(plain_in) - 1, &mp, NULL, &b2, &l2));
        CHECK(c1 && g_exc_code == 0xE0170002u, "H17G-6 ProtectSecret SEH unwind c=%d", c1);

        void *d2 = NULL;
        g_dng_alloc_action = 2;
        int c2 = CATCH_CUSTOM_SEH(fnUnprotect(&d2, 0, blob, blob_len, &mp, NULL, &b2, &l2));
        CHECK(c2 && g_exc_code == 0xE0170002u, "H17G-6 UnprotectSecret SEH unwind c=%d", c2);

        /* Normal UnprotectSecret roundtrip with ph_desc + custom allocator still works */
        g_dng_live_allocs = 0;
        g_dng_alloc_action = 0;
        d2 = NULL; b2 = NULL; l2 = 0;
        CHECK(fnUnprotect(&d2, 0, blob, blob_len, &mp, NULL, &b2, &l2) == 0 && d2 && b2 &&
              l2 == sizeof(plain_in) - 1 && memcmp(b2, plain_in, l2) == 0,
              "NCryptUnprotectSecret normal roundtrip");
        if (b2) test_dng_free(b2);
        if (d2) CHECK(fnCloseDesc(d2) == 0, "close returned desc");
        CHECK(g_dng_live_allocs == 0, "normal roundtrip alloc balance");

        LocalFree(blob);
    }

    CHECK(fnCloseDesc(hdesc) == 0, "NCryptCloseProtectionDescriptor");
}

/* ================================================================== 5. SIB-H17HR-2 KTM & SIB-H17HR-3 TXF */
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } US_T;
typedef struct { ULONG Length; HANDLE RootDirectory; US_T *ObjectName; ULONG Attributes; void *SecurityDescriptor; void *SecurityQualityOfService; } OA_T;

typedef LONG (WINAPI *pNtCreateTM)(HANDLE *, DWORD, const OA_T *, const US_T *, ULONG, ULONG);
typedef LONG (WINAPI *pNtOpenTM)(HANDLE *, DWORD, const OA_T *, const US_T *, const GUID *, ULONG);
typedef LONG (WINAPI *pNtRecoverTM)(HANDLE);
typedef LONG (WINAPI *pNtCreateRM)(HANDLE *, DWORD, HANDLE, const GUID *, const OA_T *, ULONG, const US_T *);
typedef LONG (WINAPI *pNtOpenRM)(HANDLE *, DWORD, HANDLE, const GUID *, const OA_T *);
typedef LONG (WINAPI *pNtRecoverRM)(HANDLE);
typedef LONG (WINAPI *pNtGetNotifRM)(HANDLE, void *, ULONG, const LARGE_INTEGER *, ULONG *, ULONG, ULONG_PTR);
typedef LONG (WINAPI *pNtCreateTx)(HANDLE *, DWORD, const OA_T *, const GUID *, HANDLE, ULONG, ULONG, ULONG, const LARGE_INTEGER *, const US_T *);
typedef LONG (WINAPI *pNtOpenTx)(HANDLE *, DWORD, const OA_T *, const GUID *, HANDLE);
typedef LONG (WINAPI *pNtCreateEn)(HANDLE *, DWORD, HANDLE, HANDLE, const OA_T *, ULONG, ULONG, void *);
typedef LONG (WINAPI *pNtOpenEn)(HANDLE *, DWORD, HANDLE, const GUID *, const OA_T *);

typedef struct {
    pNtOpenRM fnNtOpenRM;
    pNtGetNotifRM fnNtGetNotif;
    HANDLE (WINAPI *fnOpenRM)(DWORD, HANDLE, GUID *);
    HANDLE hTM;
    volatile HANDLE hRM;
    GUID rmGuid;
    volatile LONG stop;
    volatile LONG go;
    volatile LONG resurrected;
    volatile LONG opened_ok;
} KtmRaceCtx;

static DWORD WINAPI ktm_waiter_thread(void *arg)
{
    KtmRaceCtx *c = (KtmRaceCtx *)arg;
    BYTE buf[128];
    LARGE_INTEGER to;
    to.QuadPart = -50000LL; /* 5 ms */
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        HANDLE h = c->hRM;
        if (h) {
            ULONG ret_len = 0;
            c->fnNtGetNotif(h, buf, sizeof(buf), &to, &ret_len, 0, 0);
        } else {
            SwitchToThread();
        }
    }
    return 0;
}

static DWORD WINAPI ktm_opener_thread(void *arg)
{
    KtmRaceCtx *c = (KtmRaceCtx *)arg;
    BYTE buf[128];
    LARGE_INTEGER zero_to;
    zero_to.QuadPart = 0;
    int flip = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        if (!InterlockedCompareExchange(&c->go, 0, 0)) {
            SwitchToThread();
            continue;
        }
        HANDLE h2 = NULL;
        GUID g = c->rmGuid;
        if ((flip++ & 1) == 0) {
            if (c->fnNtOpenRM(&h2, 0x001F007Fu, c->hTM, &g, NULL) != 0) h2 = NULL;
        } else {
            h2 = c->fnOpenRM(0x001F007Fu, c->hTM, &g);
            if (h2 == INVALID_HANDLE_VALUE) h2 = NULL;
        }
        if (h2) {
            InterlockedIncrement(&c->opened_ok);
            ULONG ret_len = 0;
            LONG st = c->fnNtGetNotif(h2, buf, sizeof(buf), &zero_to, &ret_len, 0, 0);
            if (st == (LONG)0xC000012CL /* STATUS_HANDLES_CLOSED */)
                InterlockedIncrement(&c->resurrected);
            CloseHandle(h2);
        }
    }
    return 0;
}

typedef struct {
    HANDLE (WINAPI *fnOpenDataFile)(HANDLE, DWORD);
    volatile HANDLE hRead;
    volatile HANDLE hWrite;
    volatile LONG stop;
    volatile LONG active;
    volatile LONG in_flight;
    volatile LONG resurrected;
} TxfRaceCtx;

static DWORD WINAPI txf_opener_thread(void *arg)
{
    TxfRaceCtx *c = (TxfRaceCtx *)arg;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        if (!InterlockedCompareExchange(&c->active, 0, 0)) {
            SwitchToThread();
            continue;
        }
        InterlockedIncrement(&c->in_flight);
        if (InterlockedCompareExchange(&c->active, 0, 0)) {
            HANDLE hr = c->hRead;
            HANDLE hw = c->hWrite;
            if (hr && hw) {
                HANDLE dup = c->fnOpenDataFile(hr, 0);
                if (dup != INVALID_HANDLE_VALUE) {
                    /* If dup resurrected a pipe after tt_io_last_close/tt_pipe_last_close, writing to hw fails with ERROR_BROKEN_PIPE */
                    DWORD nw = 0;
                    BYTE b = 'x';
                    if (!WriteFile(hw, &b, 1, &nw, NULL) && GetLastError() == ERROR_BROKEN_PIPE)
                        InterlockedIncrement(&c->resurrected);
                    CloseHandle(dup);
                }
            }
        }
        InterlockedDecrement(&c->in_flight);
    }
    return 0;
}

static void test_ktm_and_txf_handles(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    HMODULE ktm = LoadLibraryA("ktmw32.dll");
    CHECK(ktm != NULL, "load ktmw32.dll");
    if (!ktm) return;

    pNtCreateTM   fnNtCreateTM  = (pNtCreateTM)(void *)GetProcAddress(nt, "NtCreateTransactionManager");
    pNtOpenTM     fnNtOpenTM    = (pNtOpenTM)(void *)GetProcAddress(nt, "NtOpenTransactionManager");
    pNtRecoverTM  fnNtRecTM     = (pNtRecoverTM)(void *)GetProcAddress(nt, "NtRecoverTransactionManager");
    pNtCreateRM   fnNtCreateRM  = (pNtCreateRM)(void *)GetProcAddress(nt, "NtCreateResourceManager");
    pNtOpenRM     fnNtOpenRM    = (pNtOpenRM)(void *)GetProcAddress(nt, "NtOpenResourceManager");
    pNtRecoverRM  fnNtRecRM     = (pNtRecoverRM)(void *)GetProcAddress(nt, "NtRecoverResourceManager");
    pNtGetNotifRM fnNtGetNotif  = (pNtGetNotifRM)(void *)GetProcAddress(nt, "NtGetNotificationResourceManager");
    pNtCreateTx   fnNtCreateTx  = (pNtCreateTx)(void *)GetProcAddress(nt, "NtCreateTransaction");
    pNtOpenTx     fnNtOpenTx    = (pNtOpenTx)(void *)GetProcAddress(nt, "NtOpenTransaction");
    pNtCreateEn   fnNtCreateEn  = (pNtCreateEn)(void *)GetProcAddress(nt, "NtCreateEnlistment");
    pNtOpenEn     fnNtOpenEn    = (pNtOpenEn)(void *)GetProcAddress(nt, "NtOpenEnlistment");

    typedef HANDLE (WINAPI *pCreateTM)(void *, LPWSTR, ULONG, ULONG);
    typedef HANDLE (WINAPI *pOpenTM)(LPWSTR, DWORD, ULONG);
    typedef HANDLE (WINAPI *pOpenTMById)(GUID *, DWORD, ULONG);
    typedef BOOL   (WINAPI *pGetTMId)(HANDLE, GUID *);
    typedef HANDLE (WINAPI *pCreateRM)(void *, GUID *, DWORD, HANDLE, LPWSTR);
    typedef HANDLE (WINAPI *pOpenRM)(DWORD, HANDLE, GUID *);
    typedef HANDLE (WINAPI *pCreateTx)(void *, GUID *, DWORD, DWORD, DWORD, DWORD, LPWSTR);
    typedef HANDLE (WINAPI *pOpenTx)(DWORD, GUID *);
    typedef HANDLE (WINAPI *pCreateEn)(void *, HANDLE, HANDLE, DWORD, DWORD, void *);
    typedef HANDLE (WINAPI *pOpenEn)(DWORD, HANDLE, GUID *);
    typedef BOOL   (WINAPI *pGetEnId)(HANDLE, GUID *);
    typedef HANDLE (WINAPI *pOpenDataFile)(HANDLE, DWORD);

    pCreateTM   fnCreateTM   = (pCreateTM)(void *)GetProcAddress(ktm, "CreateTransactionManager");
    pOpenTM     fnOpenTM     = (pOpenTM)(void *)GetProcAddress(ktm, "OpenTransactionManager");
    pOpenTMById fnOpenTMById = (pOpenTMById)(void *)GetProcAddress(ktm, "OpenTransactionManagerById");
    pGetTMId    fnGetTMId    = (pGetTMId)(void *)GetProcAddress(ktm, "GetTransactionManagerId");
    pCreateRM   fnCreateRM   = (pCreateRM)(void *)GetProcAddress(ktm, "CreateResourceManager");
    pOpenRM     fnOpenRM     = (pOpenRM)(void *)GetProcAddress(ktm, "OpenResourceManager");
    pCreateTx   fnCreateTx   = (pCreateTx)(void *)GetProcAddress(ktm, "CreateTransaction");
    pOpenTx     fnOpenTx     = (pOpenTx)(void *)GetProcAddress(ktm, "OpenTransaction");
    pCreateEn   fnCreateEn   = (pCreateEn)(void *)GetProcAddress(ktm, "CreateEnlistment");
    pOpenEn     fnOpenEn     = (pOpenEn)(void *)GetProcAddress(ktm, "OpenEnlistment");
    pGetEnId    fnGetEnId    = (pGetEnId)(void *)GetProcAddress(ktm, "GetEnlistmentId");
    pOpenDataFile fnOpenDF   = (pOpenDataFile)(void *)k32_fn("OpenDataFile");

    CHECK(fnNtCreateTM && fnNtOpenTM && fnNtRecTM && fnNtCreateRM && fnNtOpenRM && fnNtRecRM &&
          fnNtGetNotif && fnNtCreateTx && fnNtOpenTx && fnNtCreateEn && fnNtOpenEn &&
          fnCreateTM && fnOpenTM && fnOpenTMById && fnGetTMId && fnCreateRM && fnOpenRM &&
          fnCreateTx && fnOpenTx && fnCreateEn && fnOpenEn && fnGetEnId && fnOpenDF,
          "KTM + OpenDataFile exports (nt:%d%d%d%d%d%d%d%d%d%d%d ktm:%d%d%d%d%d%d%d%d%d%d%d df:%d)",
          !!fnNtCreateTM, !!fnNtOpenTM, !!fnNtRecTM, !!fnNtCreateRM, !!fnNtOpenRM, !!fnNtRecRM,
          !!fnNtGetNotif, !!fnNtCreateTx, !!fnNtOpenTx, !!fnNtCreateEn, !!fnNtOpenEn,
          !!fnCreateTM, !!fnOpenTM, !!fnOpenTMById, !!fnGetTMId, !!fnCreateRM, !!fnOpenRM,
          !!fnCreateTx, !!fnOpenTx, !!fnCreateEn, !!fnOpenEn, !!fnGetEnId, !!fnOpenDF);
    if (!fnNtCreateTM || !fnOpenRM || !fnOpenDF) return;

    /* 1. Exercise all 9 KTM GUID/log-name opens (Win32 + NT) + named KTM create/open/close */
    {
        WCHAR logname[] = L"\\??\\C:\\h17_ktm_log_1440.blf";
        HANDLE hTM = fnCreateTM(NULL, logname, 0, 0);
        CHECK(hTM != INVALID_HANDLE_VALUE, "CreateTransactionManager logname");
        GUID tm_id = {0};
        CHECK(fnGetTMId(hTM, &tm_id), "GetTransactionManagerId");
        CHECK(fnNtRecTM(hTM) == 0, "NtRecoverTransactionManager");

        HANDLE hTM2 = fnOpenTM(logname, 0x001F003Fu, 0);
        CHECK(hTM2 != INVALID_HANDLE_VALUE, "OpenTransactionManager by logname");
        if (hTM2 != INVALID_HANDLE_VALUE) CloseHandle(hTM2);

        HANDLE hTM3 = fnOpenTMById(&tm_id, 0x001F003Fu, 0);
        CHECK(hTM3 != INVALID_HANDLE_VALUE, "OpenTransactionManagerById");
        if (hTM3 != INVALID_HANDLE_VALUE) CloseHandle(hTM3);

        HANDLE hTM4 = NULL;
        US_T us_log = { (USHORT)(wcslen(logname) * 2), (USHORT)((wcslen(logname) + 1) * 2), logname };
        CHECK(fnNtOpenTM(&hTM4, 0x001F003Fu, NULL, &us_log, NULL, 0) == 0 && hTM4, "NtOpenTransactionManager by logname");
        if (hTM4) CloseHandle(hTM4);
        hTM4 = NULL;
        CHECK(fnNtOpenTM(&hTM4, 0x001F003Fu, NULL, NULL, &tm_id, 0) == 0 && hTM4, "NtOpenTransactionManager by GUID");
        if (hTM4) CloseHandle(hTM4);

        GUID rm_id = { 0x17170001, 0x1440, 0x4000, { 0x80, 1, 2, 3, 4, 5, 6, 7 } };
        HANDLE hRM = fnCreateRM(NULL, &rm_id, 1, hTM, L"h17-rm");
        CHECK(hRM != INVALID_HANDLE_VALUE, "CreateResourceManager");
        CHECK(fnNtRecRM(hRM) == 0, "NtRecoverResourceManager");
        HANDLE hRM2 = fnOpenRM(0x001F007Fu, hTM, &rm_id);
        CHECK(hRM2 != INVALID_HANDLE_VALUE, "OpenResourceManager");
        if (hRM2 != INVALID_HANDLE_VALUE) CloseHandle(hRM2);
        HANDLE hRM3 = NULL;
        CHECK(fnNtOpenRM(&hRM3, 0x001F007Fu, hTM, &rm_id, NULL) == 0 && hRM3, "NtOpenResourceManager by GUID");
        if (hRM3) CloseHandle(hRM3);

        GUID tx_id = { 0x17170002, 0x1440, 0x4000, { 0x80, 1, 2, 3, 4, 5, 6, 8 } };
        HANDLE hTx = fnCreateTx(NULL, &tx_id, 0, 0, 0, 0, L"h17-tx");
        CHECK(hTx != INVALID_HANDLE_VALUE, "CreateTransaction");
        HANDLE hTx2 = fnOpenTx(0x001F003Fu, &tx_id);
        CHECK(hTx2 != INVALID_HANDLE_VALUE, "OpenTransaction");
        if (hTx2 != INVALID_HANDLE_VALUE) CloseHandle(hTx2);
        HANDLE hTx3 = NULL;
        CHECK(fnNtOpenTx(&hTx3, 0x001F003Fu, NULL, &tx_id, NULL) == 0 && hTx3, "NtOpenTransaction by UOW");
        if (hTx3) CloseHandle(hTx3);

        HANDLE hEn = fnCreateEn(NULL, hRM, hTx, 0xFFFF, 0, (void *)(uintptr_t)0x123);
        CHECK(hEn != INVALID_HANDLE_VALUE, "CreateEnlistment");
        GUID en_id = {0};
        CHECK(fnGetEnId(hEn, &en_id), "GetEnlistmentId");
        HANDLE hEn2 = fnOpenEn(0x001F001Fu, hRM, &en_id);
        CHECK(hEn2 != INVALID_HANDLE_VALUE, "OpenEnlistment");
        if (hEn2 != INVALID_HANDLE_VALUE) CloseHandle(hEn2);
        HANDLE hEn3 = NULL;
        CHECK(fnNtOpenEn(&hEn3, 0x001F001Fu, hRM, &en_id, NULL) == 0 && hEn3, "NtOpenEnlistment by GUID");
        if (hEn3) CloseHandle(hEn3);

        /* Close all and verify none can be reopened */
        CloseHandle(hEn);
        CloseHandle(hTx);
        CloseHandle(hRM);
        CloseHandle(hTM);

        CHECK(fnOpenTx(0x001F003Fu, &tx_id) == INVALID_HANDLE_VALUE, "closed tx cannot reopen");
        CHECK(fnOpenTMById(&tm_id, 0x001F003Fu, 0) == INVALID_HANDLE_VALUE, "closed tm cannot reopen by id");
        CHECK(fnOpenTM(logname, 0x001F003Fu, 0) == INVALID_HANDLE_VALUE, "closed tm cannot reopen by log");
    }

    /* 2. Named KTM object create (OBJ_OPENIF collision & clean close) */
    {
        WCHAR tm_nm[] = L"\\BaseNamedObjects\\H17KtmTm1440";
        US_T us_nm = { (USHORT)(wcslen(tm_nm) * 2), (USHORT)((wcslen(tm_nm) + 1) * 2), tm_nm };
        OA_T oa = { sizeof(oa), NULL, &us_nm, 0x40 /* OBJ_CASE_INSENSITIVE */, NULL, NULL };
        HANDLE h1 = NULL, h2 = NULL;
        CHECK(fnNtCreateTM(&h1, 0x001F003Fu, &oa, NULL, 1 /* VOLATILE */, 0) == 0 && h1, "NtCreateTransactionManager named");
        oa.Attributes = 0x40 | 0x80 /* OBJ_OPENIF */;
        LONG st_ex = fnNtCreateTM(&h2, 0x001F003Fu, &oa, NULL, 1, 0);
        CHECK(st_ex == 0x40000000 /* STATUS_OBJECT_NAME_EXISTS */ && h2, "NtCreateTransactionManager OBJ_OPENIF st=0x%lx", (unsigned long)st_ex);
        if (h2) CloseHandle(h2);
        if (h1) CloseHandle(h1);
        h2 = NULL;
        CHECK(fnNtOpenTM(&h2, 0x001F003Fu, &oa, NULL, NULL, 0) != 0, "named TM evicted after last close");
    }

    /* 3. SIB-H17HR-2 KTM RM close vs open resurrection race */
    {
        HANDLE hTM = NULL;
        CHECK(fnNtCreateTM(&hTM, 0x001F003Fu, NULL, NULL, 1 /* VOLATILE */, 0) == 0 && hTM, "race TM");
        fnNtRecTM(hTM);

        KtmRaceCtx rc;
        memset(&rc, 0, sizeof(rc));
        rc.fnNtOpenRM = fnNtOpenRM;
        rc.fnNtGetNotif = fnNtGetNotif;
        rc.fnOpenRM = fnOpenRM;
        rc.hTM = hTM;

        HANDLE t_wait = CreateThread(NULL, 0, ktm_waiter_thread, &rc, 0, NULL);
        HANDLE t_open = CreateThread(NULL, 0, ktm_opener_thread, &rc, 0, NULL);
        CHECK(t_wait && t_open, "spawn ktm race threads");
        if (t_wait && t_open) {
            for (int i = 0; i < 64; i++) {
                GUID g = { 0x17171000u + (DWORD)i, 0x1440, 0x4000, { 0x80, 9, 8, 7, 6, 5, 4, (BYTE)i } };
                HANDLE hRM = NULL;
                if (fnNtCreateRM(&hRM, 0x001F007Fu, hTM, &g, NULL, 1, NULL) != 0) continue;
                fnNtRecRM(hRM);
                rc.rmGuid = g;
                rc.hRM = hRM;
                InterlockedExchange(&rc.go, 1);
                Sleep(1);
                rc.hRM = NULL;
                CloseHandle(hRM);
                SwitchToThread();
                InterlockedExchange(&rc.go, 0);
            }
            InterlockedExchange(&rc.stop, 1);
            WaitForSingleObject(t_wait, 5000);
            WaitForSingleObject(t_open, 5000);
            CloseHandle(t_wait);
            CloseHandle(t_open);
            CHECK(rc.resurrected == 0, "SIB-H17HR-2 RM resurrected after rm_last_close count=%ld (opened=%ld)",
                  (long)rc.resurrected, (long)rc.opened_ok);
        }
        CloseHandle(hTM);
    }

    /* 4. SIB-H17HR-3 OpenDataFile basic + close vs open pipe resurrection race */
    {
        WCHAR tmpdir[MAX_PATH], tmpfile[MAX_PATH];
        GetTempPathW(MAX_PATH, tmpdir);
        GetTempFileNameW(tmpdir, L"h17", 0, tmpfile);
        HANDLE hf = CreateFileW(tmpfile, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW temp");
        if (hf != INVALID_HANDLE_VALUE) {
            DWORD nw = 0, nr = 0;
            char out[8] = {0};
            WriteFile(hf, "txf1", 4, &nw, NULL);
            HANDLE hd = fnOpenDF(hf, 0);
            CHECK(hd != INVALID_HANDLE_VALUE, "OpenDataFile basic");
            if (hd != INVALID_HANDLE_VALUE) {
                SetFilePointer(hd, 0, NULL, FILE_BEGIN);
                CHECK(ReadFile(hd, out, 4, &nr, NULL) && nr == 4 && memcmp(out, "txf1", 4) == 0, "OpenDataFile read");
                CloseHandle(hd);
            }
            CloseHandle(hf);
        }
        DeleteFileW(tmpfile);

        TxfRaceCtx tc;
        memset(&tc, 0, sizeof(tc));
        tc.fnOpenDataFile = fnOpenDF;
        HANDLE t_op = CreateThread(NULL, 0, txf_opener_thread, &tc, 0, NULL);
        CHECK(t_op != NULL, "spawn txf race thread");
        if (t_op) {
            for (int i = 0; i < 128; i++) {
                HANDLE hr = NULL, hw = NULL;
                if (!CreatePipe(&hr, &hw, NULL, 0)) continue;
                tc.hRead = hr;
                tc.hWrite = hw;
                InterlockedExchange(&tc.active, 1);
                SwitchToThread();
                CloseHandle(hr);
                SwitchToThread();
                InterlockedExchange(&tc.active, 0);
                while (InterlockedCompareExchange(&tc.in_flight, 0, 0) != 0) SwitchToThread();
                tc.hRead = NULL;
                tc.hWrite = NULL;
                CloseHandle(hw);
            }
            InterlockedExchange(&tc.stop, 1);
            WaitForSingleObject(t_op, 5000);
            CloseHandle(t_op);
            CHECK(tc.resurrected == 0, "SIB-H17HR-3 OpenDataFile resurrected closed pipe count=%ld", (long)tc.resurrected);
        }
    }
}

int main(void)
{
    PVOID veh = AddVectoredExceptionHandler(1, h17_veh);
    test_ldr_failure_data();
    test_rpc_negotiate_and_send();
    test_winrt_param_iid();
    test_ncrypt_dpapi_ng();
    test_ktm_and_txf_handles();
    if (veh) RemoveVectoredExceptionHandler(veh);

    if (g_fails == 0) {
        printf("TEST_H17_KTMWRT_1440 OK (%d checks)\n", g_checks);
        return 0;
    }
    printf("TEST_H17_KTMWRT_1440 FAILED (%d/%d failed)\n", g_fails, g_checks);
    return 1;
}
