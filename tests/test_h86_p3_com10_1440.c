/*
 * Dual-arch regression test for Bug Hunt 86 P3 COM Part 10 (H84-AV-12):
 * Fault-safe COM / BSTR / HSTRING / CoTaskMem / WSD linked-memory / scalar
 * out-parameter clears & publishes across:
 *   - src/p3_com_sat.cpp   (wintypes, xolehlp, mtxdm, rometadata, olepro32, actxprxy)
 *   - src/p4_satellites.cpp (inetcomm, sti, pstorec, locationapi, portabledeviceapi)
 *   - src/snmp_net_ext.cpp (wsdapi, ndfapi, query)
 *
 * Verifies:
 *   1. NULL, PAGE_READONLY, and PAGE_NOACCESS out-parameters return proper
 *      HRESULT errors (E_POINTER / E_INVALIDARG) without crashing.
 *   2. Multi-out-parameter non-clobber parity: when any out-parameter is
 *      unwritable (RO/NA), sibling valid out-parameters keep their sentinel.
 *   3. Refcount zero-leak balance on internal and guest COM objects when
 *      out-param pokes fail (including WsdDiscoveryProvider/Publisher
 *      GetXMLContext, WsdUdpMsgParams GetLocalAddress, WsdHttpMsgParams
 *      GetContext, QI, and VirtualProtect RO<->RW TOCTOU races).
 *   4. x64 XMM6-15 callee-saved preservation across valid and faulting calls.
 */
#define COBJMACROS
#define CINTERFACE
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
static int g_checks = 0;
#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static void *g_ro_page = NULL;
static void *g_na_page = NULL;

static ULONG get_refcount(IUnknown *u)
{
    IUnknown_AddRef(u);
    return IUnknown_Release(u);
}

/* ---- x64 XMM6-15 preservation helper ---- */
#if defined(__x86_64__)
typedef struct { uint64_t lo, hi; } XmmVal;

static const XmmVal g_xmm_canary[10] = {
    { 0x0601020304050607ULL, 0x161718191a1b1c1dULL },
    { 0x0701020304050607ULL, 0x2728292a2b2c2d2eULL },
    { 0x0801020304050607ULL, 0x38393a3b3c3d3e3fULL },
    { 0x0901020304050607ULL, 0x494a4b4c4d4e4f50ULL },
    { 0x0a01020304050607ULL, 0x5a5b5c5d5e5f6061ULL },
    { 0x0b01020304050607ULL, 0x6b6c6d6e6f707172ULL },
    { 0x0c01020304050607ULL, 0x7c7d7e7f80818283ULL },
    { 0x0d01020304050607ULL, 0x8d8e8f9091929394ULL },
    { 0x0e01020304050607ULL, 0x9e9fa0a1a2a3a4a5ULL },
    { 0x0f01020304050607ULL, 0xafb0b1b2b3b4b5b6ULL },
};

static __attribute__((noinline)) void load_xmm_canary(XmmVal saved[10])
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
        : : "r"(saved), "r"(g_xmm_canary) : "memory");
}

static __attribute__((noinline)) void check_restore_xmm_canary(const XmmVal saved[10], const char *tag)
{
    XmmVal got[10];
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
    for (int i = 0; i < 10; i++) {
        if (got[i].lo != g_xmm_canary[i].lo || got[i].hi != g_xmm_canary[i].hi) {
            CHECK(0, "%s clobbered xmm%d: got %016llx:%016llx", tag, 6 + i,
                  (unsigned long long)got[i].hi, (unsigned long long)got[i].lo);
            return;
        }
    }
    CHECK(1, "%s xmm6-15 preserved", tag);
}

#define XMM_GUARD_CALL(tag, stmt) do { \
    XmmVal xmm_saved_[10]; \
    load_xmm_canary(xmm_saved_); \
    stmt; \
    check_restore_xmm_canary(xmm_saved_, tag); \
} while (0)
#else
#define XMM_GUARD_CALL(tag, stmt) do { stmt; } while (0)
#endif

typedef struct {
    void *page;
    volatile LONG stop;
} FlipCtx;

static DWORD WINAPI flipper_thread(LPVOID p)
{
    FlipCtx *c = (FlipCtx *)p;
    DWORD old = 0;
    int iter = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        VirtualProtect(c->page, 4096, (iter & 1) ? PAGE_READONLY : PAGE_READWRITE, &old);
        iter++;
    }
    VirtualProtect(c->page, 4096, PAGE_READWRITE, &old);
    return 0;
}

static const GUID IID_IUnknown_t = { 0x00000000, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID IID_IClassFactory_t = { 0x00000001, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID IID_IInspectable_t = { 0xaf86e2e0, 0xb12d, 0x4c6a, { 0x9c,0x5a,0xd7,0xaa,0x65,0x10,0x1e,0x90 } };
static const GUID IID_IMarshal_t = { 0x00000003, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID IID_IPropertySet_t = { 0x8A43ED9F, 0xF4E6, 0x4421, { 0xAC,0xF9,0x1D,0xAB,0x29,0x86,0x82,0x0C } };
static const GUID IID_ITransactionDispenser_t = { 0x3A6AD9E1, 0x23B9, 0x11CF, { 0xAD,0x60,0x00,0xAA,0x00,0xA7,0x4C,0xCD } };
static const GUID IID_IDispenserManager_t = { 0x5CB31E10, 0x2B5F, 0x11CF, { 0xBE,0x10,0x00,0xAA,0x00,0xA2,0xFA,0x25 } };
static const GUID CLSID_CorMetaDataDispenser_t = { 0xE5CB7A31, 0x7512, 0x11D2, { 0x89,0xCE,0x00,0x80,0xC7,0x92,0xE5,0xD8 } };
static const GUID IID_IMetaDataDispenser_t = { 0x809C652E, 0x7396, 0x11D2, { 0x97,0x71,0x00,0xA0,0xC9,0xB4,0xD5,0x0C } };
static const GUID CLSID_IMimeMessage_t = { 0xfd853ce3, 0x7f86, 0x11d0, { 0x82,0x52,0x00,0xc0,0x4f,0xd8,0x5a,0xb4 } };
static const GUID CLSID_StillImage_t = { 0xb323f8e0, 0x2e68, 0x11d0, { 0x90,0xea,0x00,0xaa,0x00,0x60,0xf8,0x6c } };
static const GUID CLSID_PStoreBase_t = { 0x5a6f1ec0, 0x2db1, 0x11d0, { 0x8c,0x39,0x00,0xc0,0x4f,0xd9,0x12,0x6b } };
static const GUID IID_IWSDXMLContext_t = { 0x75d8f3ee, 0x3e5a, 0x43b4, { 0xa1,0x5a,0xbc,0xf6,0x88,0x74,0x60,0xc0 } };
static const GUID IID_IWSDUdpAddress_t = { 0x74d6124a, 0xa441, 0x4f78, { 0xa1,0xeb,0x97,0xa9,0xd1,0x99,0x68,0x93 } };
static const GUID IID_IWSDiscoveryProvider_t = { 0x8ffc8e55, 0xf0eb, 0x480f, { 0x88,0xb7,0xb4,0x35,0xdd,0x28,0x1d,0x45 } };
static const GUID IID_IWSDiscoveryPublisher_t = { 0xae01e1a8, 0x3ff9, 0x4148, { 0x81,0x16,0x05,0x7c,0xc6,0x16,0xfe,0x13 } };

/* Helper to call COM QI on NULL/RO/NA and verify exact refcount zero-leak */
static void check_qi_fault_zero_leak(IUnknown *obj, const GUID *iid, const char *name)
{
    ULONG r0 = get_refcount(obj);
    HRESULT hr = E_FAIL;
    XMM_GUARD_CALL(name, hr = IUnknown_QueryInterface(obj, iid, NULL));
    CHECK(hr == E_POINTER, "%s QI(NULL)=0x%08lx", name, (unsigned long)hr);
    XMM_GUARD_CALL(name, hr = IUnknown_QueryInterface(obj, iid, (void **)g_ro_page));
    CHECK(hr == E_POINTER, "%s QI(RO)=0x%08lx", name, (unsigned long)hr);
    XMM_GUARD_CALL(name, hr = IUnknown_QueryInterface(obj, iid, (void **)g_na_page));
    CHECK(hr == E_POINTER, "%s QI(NA)=0x%08lx", name, (unsigned long)hr);
    CHECK(get_refcount(obj) == r0, "%s QI fault leaked refs (%lu -> %lu)", name, (unsigned long)r0, (unsigned long)get_refcount(obj));
}

/* =========================================================================
 * Part 1: src/p3_com_sat.cpp
 * ========================================================================= */
typedef void *HSTRING_t;

typedef struct IInspectableVtbl_t {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING_t *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
} IInspectableVtbl_t;

typedef struct IInspectable_t { IInspectableVtbl_t *lpVtbl; } IInspectable_t;

typedef struct IPropSetSerVtbl_t {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING_t *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *Serialize)(void *, void *, void **);
    HRESULT (WINAPI *Deserialize)(void *, void *, void *);
} IPropSetSerVtbl_t;

typedef struct IPropSetSer_t { IPropSetSerVtbl_t *lpVtbl; } IPropSetSer_t;

typedef struct ITxDispVtbl_t {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetOptionsObject)(void *, void **);
    HRESULT (WINAPI *BeginTransaction)(void *, void *, LONG, ULONG, void *, void **);
} ITxDispVtbl_t;
typedef struct ITxDisp_t { ITxDispVtbl_t *lpVtbl; } ITxDisp_t;

typedef struct IDispMgrVtbl_t {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *RegisterDispenser)(void *, void *, const WCHAR *, void **);
    HRESULT (WINAPI *GetContext)(void *, ULONG_PTR *, ULONG_PTR *);
} IDispMgrVtbl_t;
typedef struct IDispMgr_t { IDispMgrVtbl_t *lpVtbl; } IDispMgr_t;

typedef HRESULT (WINAPI *pfn_RoGetBufferMarshaler)(void **);
typedef HRESULT (WINAPI *pfn_RoCreateNonAgilePropertySet)(void **);
typedef HRESULT (WINAPI *pfn_RoCreatePropertySetSerializer)(void **);
typedef HRESULT (WINAPI *pfn_RoIsApiContractPresent)(const WCHAR *, uint16_t, uint16_t, BOOL *);
typedef HRESULT (WINAPI *pfn_RoParseTypeName)(HSTRING_t, DWORD *, HSTRING_t **);
typedef HRESULT (WINAPI *pfn_WindowsCreateString)(const WCHAR *, UINT32, HSTRING_t *);
typedef HRESULT (WINAPI *pfn_WindowsDeleteString)(HSTRING_t);
typedef HRESULT (__cdecl *pfn_DtcGetTransactionManagerExA)(const char *, const char *, const GUID *, DWORD, void *, void **);
typedef HRESULT (__cdecl *pfn_GetDispenserManager)(void **);
typedef HRESULT (WINAPI *pfn_MetaDataGetDispenser)(const GUID *, const GUID *, void **);
typedef HRESULT (WINAPI *pfn_DllGetClassObject)(const GUID *, const GUID *, void **);

static void test_p3_com_sat(void)
{
    HMODULE hWt = LoadLibraryA("wintypes.dll");
    HMODULE hCb = LoadLibraryA("combase.dll");
    CHECK(hWt != NULL, "LoadLibrary(wintypes.dll)");
    if (hWt) {
        pfn_RoGetBufferMarshaler fnBuf = (pfn_RoGetBufferMarshaler)GetProcAddress(hWt, "RoGetBufferMarshaler");
        pfn_RoCreateNonAgilePropertySet fnPS = (pfn_RoCreateNonAgilePropertySet)GetProcAddress(hWt, "RoCreateNonAgilePropertySet");
        pfn_RoCreatePropertySetSerializer fnSer = (pfn_RoCreatePropertySetSerializer)GetProcAddress(hWt, "RoCreatePropertySetSerializer");
        pfn_RoIsApiContractPresent fnApi = (pfn_RoIsApiContractPresent)GetProcAddress(hWt, "RoIsApiContractPresent");
        pfn_RoParseTypeName fnParse = (pfn_RoParseTypeName)GetProcAddress(hWt, "RoParseTypeName");
        pfn_WindowsCreateString fnWCS = hCb ? (pfn_WindowsCreateString)GetProcAddress(hCb, "WindowsCreateString") : NULL;
        pfn_WindowsDeleteString fnWDS = hCb ? (pfn_WindowsDeleteString)GetProcAddress(hCb, "WindowsDeleteString") : NULL;

        if (fnBuf) {
            HRESULT hr = E_FAIL;
            void *m = NULL;
            XMM_GUARD_CALL("RoGetBufferMarshaler(NULL)", hr = fnBuf(NULL));
            CHECK(hr == E_POINTER, "RoGetBufferMarshaler(NULL)=0x%08lx", (unsigned long)hr);
            XMM_GUARD_CALL("RoGetBufferMarshaler(RO)", hr = fnBuf((void **)g_ro_page));
            CHECK(hr == E_POINTER, "RoGetBufferMarshaler(RO)=0x%08lx", (unsigned long)hr);
            XMM_GUARD_CALL("RoGetBufferMarshaler(NA)", hr = fnBuf((void **)g_na_page));
            CHECK(hr == E_POINTER, "RoGetBufferMarshaler(NA)=0x%08lx", (unsigned long)hr);
            XMM_GUARD_CALL("RoGetBufferMarshaler(ok)", hr = fnBuf(&m));
            CHECK(hr == S_OK && m != NULL, "RoGetBufferMarshaler(ok)=0x%08lx", (unsigned long)hr);
            if (m) {
                check_qi_fault_zero_leak((IUnknown *)m, &IID_IMarshal_t, "RoBufferMarshaler");
                IUnknown_Release((IUnknown *)m);
            }
        }

        if (fnPS) {
            HRESULT hr = E_FAIL;
            IInspectable_t *ps = NULL;
            CHECK(fnPS(NULL) == E_POINTER, "RoCreateNonAgilePropertySet(NULL)");
            CHECK(fnPS((void **)g_ro_page) == E_POINTER, "RoCreateNonAgilePropertySet(RO)");
            CHECK(fnPS((void **)g_na_page) == E_POINTER, "RoCreateNonAgilePropertySet(NA)");
            XMM_GUARD_CALL("RoCreateNonAgilePropertySet(ok)", hr = fnPS((void **)&ps));
            CHECK(hr == S_OK && ps != NULL, "RoCreateNonAgilePropertySet(ok)=0x%08lx", (unsigned long)hr);
            if (ps) {
                check_qi_fault_zero_leak((IUnknown *)ps, &IID_IPropertySet_t, "PropertySet");
                /* Multi-out non-clobber on GetIids */
                ULONG cnt_sent = 0xDEADBEEFu;
                GUID *iids_sent = (GUID *)(uintptr_t)0xCAFEBABEu;
                hr = ps->lpVtbl->GetIids(ps, (ULONG *)g_ro_page, &iids_sent);
                CHECK(hr == E_POINTER && iids_sent == (GUID *)(uintptr_t)0xCAFEBABEu,
                      "PropertySet::GetIids(RO,rw) non-clobber hr=0x%08lx", (unsigned long)hr);
                hr = ps->lpVtbl->GetIids(ps, &cnt_sent, (GUID **)g_ro_page);
                CHECK(hr == E_POINTER && cnt_sent == 0xDEADBEEFu,
                      "PropertySet::GetIids(rw,RO) non-clobber hr=0x%08lx", (unsigned long)hr);
                CHECK(ps->lpVtbl->GetRuntimeClassName(ps, (HSTRING_t *)g_ro_page) == E_POINTER, "GetRuntimeClassName(RO)");
                CHECK(ps->lpVtbl->GetTrustLevel(ps, (int *)g_ro_page) == E_POINTER, "GetTrustLevel(RO)");

                /* VirtualProtect TOCTOU race on PropertySet::QueryInterface */
                void *race_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                if (race_page) {
                    FlipCtx fc = { race_page, 0 };
                    HANDLE th = CreateThread(NULL, 0, flipper_thread, &fc, 0, NULL);
                    ULONG r0 = get_refcount((IUnknown *)ps);
                    for (int i = 0; i < 400; i++) {
                        IUnknown *out_u = NULL;
                        HRESULT rhr = IUnknown_QueryInterface((IUnknown *)ps, &IID_IPropertySet_t, (void **)race_page);
                        if (rhr == S_OK) {
                            DWORD old = 0;
                            VirtualProtect(race_page, 4096, PAGE_READWRITE, &old);
                            out_u = *(IUnknown **)race_page;
                            if (out_u) IUnknown_Release(out_u);
                        }
                    }
                    InterlockedExchange(&fc.stop, 1);
                    if (th) { WaitForSingleObject(th, INFINITE); CloseHandle(th); }
                    CHECK(get_refcount((IUnknown *)ps) == r0, "PropertySet QI race zero-leak (%lu vs %lu)",
                          (unsigned long)get_refcount((IUnknown *)ps), (unsigned long)r0);
                    VirtualFree(race_page, 0, MEM_RELEASE);
                }
                IUnknown_Release((IUnknown *)ps);
            }
        }

        if (fnSer) {
            IPropSetSer_t *ser = NULL;
            CHECK(fnSer(NULL) == E_POINTER, "RoCreatePropertySetSerializer(NULL)");
            CHECK(fnSer((void **)g_ro_page) == E_POINTER, "RoCreatePropertySetSerializer(RO)");
            CHECK(fnSer((void **)g_na_page) == E_POINTER, "RoCreatePropertySetSerializer(NA)");
            if (fnSer((void **)&ser) == S_OK && ser) {
                check_qi_fault_zero_leak((IUnknown *)ser, &IID_IInspectable_t, "PropertySetSerializer");
                CHECK(ser->lpVtbl->Serialize(ser, NULL, (void **)g_ro_page) == E_POINTER, "Serializer::Serialize(RO)");
                IUnknown_Release((IUnknown *)ser);
            }
        }

        if (fnApi) {
            BOOL pres = FALSE;
            CHECK(fnApi(L"Windows.Foundation.UniversalApiContract", 1, 0, (BOOL *)g_ro_page) == E_INVALIDARG, "RoIsApiContractPresent(RO)");
            CHECK(fnApi(L"Windows.Foundation.UniversalApiContract", 1, 0, (BOOL *)g_na_page) == E_INVALIDARG, "RoIsApiContractPresent(NA)");
            XMM_GUARD_CALL("RoIsApiContractPresent(ok)", CHECK(fnApi(L"Windows.Foundation.UniversalApiContract", 1, 0, &pres) == S_OK, "RoIsApiContractPresent(ok)"));
        }

        if (fnParse && fnWCS && fnWDS) {
            HSTRING_t tn = NULL;
            if (fnWCS(L"Windows.Foundation.Collections.IVector`1<Int32>", 47, &tn) == S_OK && tn) {
                DWORD cnt_sent = 0x12345678u;
                HSTRING_t *parts_sent = (HSTRING_t *)(uintptr_t)0xCAFEBABEu;
                HRESULT hr = fnParse(tn, (DWORD *)g_ro_page, &parts_sent);
                CHECK(hr == E_POINTER && parts_sent == (HSTRING_t *)(uintptr_t)0xCAFEBABEu,
                      "RoParseTypeName(RO,rw) non-clobber hr=0x%08lx", (unsigned long)hr);
                hr = fnParse(tn, &cnt_sent, (HSTRING_t **)g_ro_page);
                CHECK(hr == E_POINTER && cnt_sent == 0x12345678u,
                      "RoParseTypeName(rw,RO) non-clobber hr=0x%08lx", (unsigned long)hr);
                DWORD cnt = 0;
                HSTRING_t *parts = NULL;
                hr = fnParse(tn, &cnt, &parts);
                CHECK(hr == S_OK && cnt >= 2 && parts != NULL, "RoParseTypeName(ok) hr=0x%08lx cnt=%lu", (unsigned long)hr, (unsigned long)cnt);
                if (parts) {
                    for (DWORD i = 0; i < cnt; i++) fnWDS(parts[i]);
                    CoTaskMemFree(parts);
                }
                fnWDS(tn);
            }
        }
    }

    HMODULE hDtc = LoadLibraryA("xolehlp.dll");
    if (hDtc) {
        pfn_DtcGetTransactionManagerExA fnDtc = (pfn_DtcGetTransactionManagerExA)GetProcAddress(hDtc, "DtcGetTransactionManagerExA");
        if (fnDtc) {
            ITxDisp_t *disp = NULL;
            CHECK(fnDtc(NULL, NULL, &IID_ITransactionDispenser_t, 0, NULL, NULL) == E_INVALIDARG, "Dtc(NULL)");
            CHECK(fnDtc(NULL, NULL, &IID_ITransactionDispenser_t, 0, NULL, (void **)g_ro_page) == E_INVALIDARG, "Dtc(RO)");
            CHECK(fnDtc(NULL, NULL, &IID_ITransactionDispenser_t, 0, NULL, (void **)g_na_page) == E_INVALIDARG, "Dtc(NA)");
            HRESULT hr = E_FAIL;
            XMM_GUARD_CALL("DtcGetTransactionManagerExA(ok)", hr = fnDtc(NULL, NULL, &IID_ITransactionDispenser_t, 0, NULL, (void **)&disp));
            CHECK(hr == S_OK && disp != NULL, "Dtc(ok)=0x%08lx", (unsigned long)hr);
            if (disp) {
                check_qi_fault_zero_leak((IUnknown *)disp, &IID_ITransactionDispenser_t, "TxDispenser");
                CHECK(disp->lpVtbl->GetOptionsObject(disp, (void **)g_ro_page) == E_INVALIDARG, "TxDisp::GetOptionsObject(RO)");
                CHECK(disp->lpVtbl->BeginTransaction(disp, NULL, 0, 0, NULL, (void **)g_ro_page) == E_INVALIDARG, "TxDisp::BeginTx(RO)");
                IUnknown_Release((IUnknown *)disp);
            }
        }
    }

    HMODULE hMtx = LoadLibraryA("mtxdm.dll");
    if (hMtx) {
        pfn_GetDispenserManager fnDm = (pfn_GetDispenserManager)GetProcAddress(hMtx, "GetDispenserManager");
        if (fnDm) {
            IDispMgr_t *dm = NULL;
            CHECK(fnDm(NULL) == E_INVALIDARG, "GetDispenserManager(NULL)");
            CHECK(fnDm((void **)g_ro_page) == E_INVALIDARG, "GetDispenserManager(RO)");
            CHECK(fnDm((void **)g_na_page) == E_INVALIDARG, "GetDispenserManager(NA)");
            if (fnDm((void **)&dm) == S_OK && dm) {
                check_qi_fault_zero_leak((IUnknown *)dm, &IID_IDispenserManager_t, "DispenserManager");
                ULONG_PTR inst_s = (ULONG_PTR)0x11223344u, tx_s = (ULONG_PTR)0x55667788u;
                HRESULT hr = dm->lpVtbl->GetContext(dm, (ULONG_PTR *)g_ro_page, &tx_s);
                CHECK(hr == E_POINTER && tx_s == (ULONG_PTR)0x55667788u, "DispenserMgr::GetContext(RO,rw) non-clobber");
                hr = dm->lpVtbl->GetContext(dm, &inst_s, (ULONG_PTR *)g_ro_page);
                CHECK(hr == E_POINTER && inst_s == (ULONG_PTR)0x11223344u, "DispenserMgr::GetContext(rw,RO) non-clobber");
                CHECK(dm->lpVtbl->RegisterDispenser(dm, NULL, L"test", (void **)g_ro_page) == E_INVALIDARG, "RegisterDispenser(RO)");
                IUnknown_Release((IUnknown *)dm);
            }
        }
    }

    HMODULE hRomd = LoadLibraryA("rometadata.dll");
    if (hRomd) {
        pfn_MetaDataGetDispenser fnMd = (pfn_MetaDataGetDispenser)GetProcAddress(hRomd, "MetaDataGetDispenser");
        if (fnMd) {
            IUnknown *md = NULL;
            CHECK(fnMd(&CLSID_CorMetaDataDispenser_t, &IID_IMetaDataDispenser_t, NULL) == E_INVALIDARG, "MetaDataGetDispenser(NULL)");
            CHECK(fnMd(&CLSID_CorMetaDataDispenser_t, &IID_IMetaDataDispenser_t, (void **)g_ro_page) == E_POINTER, "MetaDataGetDispenser(RO)");
            CHECK(fnMd(&CLSID_CorMetaDataDispenser_t, &IID_IMetaDataDispenser_t, (void **)g_na_page) == E_POINTER, "MetaDataGetDispenser(NA)");
            if (fnMd(&CLSID_CorMetaDataDispenser_t, &IID_IMetaDataDispenser_t, (void **)&md) == S_OK && md) {
                check_qi_fault_zero_leak(md, &IID_IMetaDataDispenser_t, "MetaDataDispenser");
                IUnknown_Release(md);
            }
        }
    }

    HMODULE hOlePro = LoadLibraryA("olepro32.dll");
    if (hOlePro) {
        pfn_DllGetClassObject fn = (pfn_DllGetClassObject)GetProcAddress(hOlePro, "DllGetClassObject");
        if (fn) {
            CHECK(fn(&IID_IUnknown_t, &IID_IClassFactory_t, NULL) == E_POINTER, "olepro32!DGCO(NULL)");
            CHECK(fn(&IID_IUnknown_t, &IID_IClassFactory_t, (void **)g_ro_page) == E_POINTER, "olepro32!DGCO(RO)");
            CHECK(fn(&IID_IUnknown_t, &IID_IClassFactory_t, (void **)g_na_page) == E_POINTER, "olepro32!DGCO(NA)");
        }
    }

    HMODULE hActx = LoadLibraryA("actxprxy.dll");
    if (hActx) {
        pfn_DllGetClassObject fn = (pfn_DllGetClassObject)GetProcAddress(hActx, "DllGetClassObject");
        if (fn) {
            CHECK(fn(&IID_IUnknown_t, &IID_IClassFactory_t, (void **)g_ro_page) == E_POINTER, "actxprxy!DGCO(RO)");
            CHECK(fn(&IID_IUnknown_t, &IID_IClassFactory_t, (void **)g_na_page) == E_POINTER, "actxprxy!DGCO(NA)");
        }
    }
}

/* =========================================================================
 * Part 2: src/p4_satellites.cpp
 * ========================================================================= */
typedef struct IStillImageVtbl_t {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Initialize)(void *, HINSTANCE, DWORD);
    HRESULT (WINAPI *GetDeviceList)(void *, DWORD, DWORD, DWORD *, LPVOID *);
} IStillImageVtbl_t;
typedef struct IStillImage_t { IStillImageVtbl_t *lpVtbl; } IStillImage_t;

typedef struct IEnumPStoreVtbl_t {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Next)(void *, DWORD, void **, DWORD *);
    HRESULT (WINAPI *Skip)(void *, DWORD);
    HRESULT (WINAPI *Reset)(void *);
    HRESULT (WINAPI *Clone)(void *, void **);
} IEnumPStoreVtbl_t;
typedef struct IEnumPStore_t { IEnumPStoreVtbl_t *lpVtbl; } IEnumPStore_t;

typedef HRESULT (WINAPI *pfn_MimeOleCreateVirtualStream)(IStream **);
typedef HRESULT (WINAPI *pfn_MimeOleCreateMessage)(IUnknown *, void **);
typedef HRESULT (WINAPI *pfn_MimeOleGetAllocator)(void **);
typedef HRESULT (WINAPI *pfn_MimeOleGetInternat)(void **);
typedef HRESULT (WINAPI *pfn_MimeOleFindCharset)(LPCSTR, HANDLE *);
typedef HRESULT (WINAPI *pfn_MimeOleGetDefaultCharset)(HANDLE *);
typedef HRESULT (WINAPI *pfn_MimeOleObjectFromMoniker)(DWORD, void *, void *, const GUID *, void **, void **);
typedef HRESULT (WINAPI *pfn_StiCreateInstanceW)(HINSTANCE, DWORD, void **, IUnknown *);
typedef HRESULT (WINAPI *pfn_PStoreCreateInstance)(void **, const GUID *, void *, DWORD);
typedef HRESULT (WINAPI *pfn_PStoreEnumProviders)(DWORD, void **);

static void test_p4_satellites(void)
{
    HMODULE hInet = LoadLibraryA("inetcomm.dll");
    CHECK(hInet != NULL, "LoadLibrary(inetcomm.dll)");
    if (hInet) {
        pfn_MimeOleCreateVirtualStream fnVS = (pfn_MimeOleCreateVirtualStream)GetProcAddress(hInet, "MimeOleCreateVirtualStream");
        pfn_MimeOleCreateMessage fnMsg = (pfn_MimeOleCreateMessage)GetProcAddress(hInet, "MimeOleCreateMessage");
        pfn_MimeOleGetAllocator fnAlloc = (pfn_MimeOleGetAllocator)GetProcAddress(hInet, "MimeOleGetAllocator");
        pfn_MimeOleGetInternat fnIntl = (pfn_MimeOleGetInternat)GetProcAddress(hInet, "MimeOleGetInternat");
        pfn_MimeOleFindCharset fnFind = (pfn_MimeOleFindCharset)GetProcAddress(hInet, "MimeOleFindCharset");
        pfn_MimeOleGetDefaultCharset fnDef = (pfn_MimeOleGetDefaultCharset)GetProcAddress(hInet, "MimeOleGetDefaultCharset");
        pfn_MimeOleObjectFromMoniker fnMon = (pfn_MimeOleObjectFromMoniker)GetProcAddress(hInet, "MimeOleObjectFromMoniker");
        pfn_DllGetClassObject fnDgco = (pfn_DllGetClassObject)GetProcAddress(hInet, "DllGetClassObject");

        if (fnVS) {
            IStream *stm = NULL;
            HRESULT hr = E_FAIL;
            CHECK(fnVS(NULL) == E_INVALIDARG, "MimeOleCreateVirtualStream(NULL)");
            CHECK(fnVS((IStream **)g_ro_page) == E_INVALIDARG, "MimeOleCreateVirtualStream(RO)");
            CHECK(fnVS((IStream **)g_na_page) == E_INVALIDARG, "MimeOleCreateVirtualStream(NA)");
            XMM_GUARD_CALL("MimeOleCreateVirtualStream(ok)", hr = fnVS(&stm));
            CHECK(hr == S_OK && stm != NULL, "MimeOleCreateVirtualStream(ok)=0x%08lx", (unsigned long)hr);
            if (stm) {
                check_qi_fault_zero_leak((IUnknown *)stm, &IID_IUnknown_t, "VirtualStream");
                CHECK(IStream_Clone(stm, (IStream **)g_ro_page) == E_POINTER, "VirtualStream::Clone(RO)");
                CHECK(IStream_Clone(stm, (IStream **)g_na_page) == E_POINTER, "VirtualStream::Clone(NA)");
                ULONG cb_sent = 0x11223344u;
                BYTE b_sent = 0xA5u;
                hr = IStream_Read(stm, g_ro_page, 4, &cb_sent);
                CHECK(FAILED(hr) && cb_sent == 0x11223344u, "VirtualStream::Read(RO buf) non-clobber hr=0x%08lx", (unsigned long)hr);
                hr = IStream_Read(stm, &b_sent, 1, (ULONG *)g_ro_page);
                CHECK(FAILED(hr) && b_sent == 0xA5u, "VirtualStream::Read(RO pcbRead) non-clobber hr=0x%08lx", (unsigned long)hr);
                IStream_Release(stm);
            }
        }

        if (fnMsg) {
            IUnknown *msg = NULL;
            CHECK(fnMsg(NULL, NULL) == E_INVALIDARG, "MimeOleCreateMessage(NULL)");
            CHECK(fnMsg(NULL, (void **)g_ro_page) == E_INVALIDARG, "MimeOleCreateMessage(RO)");
            CHECK(fnMsg(NULL, (void **)g_na_page) == E_INVALIDARG, "MimeOleCreateMessage(NA)");
            if (fnMsg(NULL, (void **)&msg) == S_OK && msg) {
                check_qi_fault_zero_leak(msg, &IID_IUnknown_t, "MimeMessage");
                IUnknown_Release(msg);
            }
        }

        if (fnAlloc) {
            CHECK(fnAlloc((void **)g_ro_page) == E_POINTER, "MimeOleGetAllocator(RO)");
            CHECK(fnAlloc((void **)g_na_page) == E_POINTER, "MimeOleGetAllocator(NA)");
        }
        if (fnIntl) {
            CHECK(fnIntl((void **)g_ro_page) == E_POINTER, "MimeOleGetInternat(RO)");
        }
        if (fnFind) {
            CHECK(fnFind("utf-8", (HANDLE *)g_ro_page) == E_INVALIDARG, "MimeOleFindCharset(RO)");
        }
        if (fnDef) {
            CHECK(fnDef((HANDLE *)g_ro_page) == E_INVALIDARG, "MimeOleGetDefaultCharset(RO)");
        }
        if (fnMon) {
            void *s1 = (void *)(uintptr_t)0xCAFEBABEu, *s2 = (void *)(uintptr_t)0xDEADBEEFu;
            HRESULT hr = fnMon(0, NULL, NULL, &IID_IUnknown_t, (void **)g_ro_page, &s2);
            CHECK(hr == E_POINTER && s2 == (void *)(uintptr_t)0xDEADBEEFu, "MimeOleObjectFromMoniker(RO,rw) non-clobber");
            hr = fnMon(0, NULL, NULL, &IID_IUnknown_t, &s1, (void **)g_ro_page);
            CHECK(hr == E_POINTER && s1 == (void *)(uintptr_t)0xCAFEBABEu, "MimeOleObjectFromMoniker(rw,RO) non-clobber");
        }
        if (fnDgco) {
            IClassFactory *cf = NULL;
            CHECK(fnDgco(&CLSID_IMimeMessage_t, &IID_IClassFactory_t, NULL) == E_POINTER, "inetcomm!DGCO(NULL)");
            CHECK(fnDgco(&CLSID_IMimeMessage_t, &IID_IClassFactory_t, (void **)g_ro_page) == E_POINTER, "inetcomm!DGCO(RO)");
            CHECK(fnDgco(&CLSID_IMimeMessage_t, &IID_IClassFactory_t, (void **)g_na_page) == E_POINTER, "inetcomm!DGCO(NA)");
            if (fnDgco(&CLSID_IMimeMessage_t, &IID_IClassFactory_t, (void **)&cf) == S_OK && cf) {
                check_qi_fault_zero_leak((IUnknown *)cf, &IID_IClassFactory_t, "InetCommCF");
                CHECK(IClassFactory_CreateInstance(cf, NULL, &IID_IUnknown_t, (void **)g_ro_page) == E_POINTER, "InetCommCF::CreateInstance(RO)");
                IClassFactory_Release(cf);
            }
        }
    }

    HMODULE hSti = LoadLibraryA("sti.dll");
    CHECK(hSti != NULL, "LoadLibrary(sti.dll)");
    if (hSti) {
        pfn_StiCreateInstanceW fnSti = (pfn_StiCreateInstanceW)GetProcAddress(hSti, "StiCreateInstanceW");
        pfn_DllGetClassObject fnDgco = (pfn_DllGetClassObject)GetProcAddress(hSti, "DllGetClassObject");
        if (fnSti) {
            IStillImage_t *sti = NULL;
            HRESULT hr = E_FAIL;
            CHECK(fnSti(NULL, 2, NULL, NULL) == E_POINTER, "StiCreateInstanceW(NULL)");
            CHECK(fnSti(NULL, 2, (void **)g_ro_page, NULL) == E_POINTER, "StiCreateInstanceW(RO)");
            CHECK(fnSti(NULL, 2, (void **)g_na_page, NULL) == E_POINTER, "StiCreateInstanceW(NA)");
            XMM_GUARD_CALL("StiCreateInstanceW(ok)", hr = fnSti(NULL, 2, (void **)&sti, NULL));
            CHECK(hr == S_OK && sti != NULL, "StiCreateInstanceW(ok)=0x%08lx", (unsigned long)hr);
            if (sti) {
                check_qi_fault_zero_leak((IUnknown *)sti, &IID_IUnknown_t, "StillImage");
                DWORD cnt_s = 0x11223344u;
                LPVOID buf_s = (LPVOID)(uintptr_t)0xCAFEBABEu;
                hr = sti->lpVtbl->GetDeviceList(sti, 0, 0, (DWORD *)g_ro_page, &buf_s);
                CHECK(hr == E_POINTER && buf_s == (LPVOID)(uintptr_t)0xCAFEBABEu, "StillImage::GetDeviceList(RO,rw) non-clobber");
                hr = sti->lpVtbl->GetDeviceList(sti, 0, 0, &cnt_s, (LPVOID *)g_ro_page);
                CHECK(hr == E_POINTER && cnt_s == 0x11223344u, "StillImage::GetDeviceList(rw,RO) non-clobber");
                IUnknown_Release((IUnknown *)sti);
            }
        }
        if (fnDgco) {
            CHECK(fnDgco(&CLSID_StillImage_t, &IID_IClassFactory_t, (void **)g_ro_page) == E_POINTER, "sti!DGCO(RO)");
        }
    }

    HMODULE hPs = LoadLibraryA("pstorec.dll");
    CHECK(hPs != NULL, "LoadLibrary(pstorec.dll)");
    if (hPs) {
        pfn_PStoreCreateInstance fnPsc = (pfn_PStoreCreateInstance)GetProcAddress(hPs, "PStoreCreateInstance");
        pfn_PStoreEnumProviders fnPse = (pfn_PStoreEnumProviders)GetProcAddress(hPs, "PStoreEnumProviders");
        pfn_DllGetClassObject fnDgco = (pfn_DllGetClassObject)GetProcAddress(hPs, "DllGetClassObject");
        if (fnPsc) {
            IUnknown *ps = NULL;
            CHECK(fnPsc(NULL, NULL, NULL, 0) == E_POINTER, "PStoreCreateInstance(NULL)");
            CHECK(fnPsc((void **)g_ro_page, NULL, NULL, 0) == E_POINTER, "PStoreCreateInstance(RO)");
            CHECK(fnPsc((void **)g_na_page, NULL, NULL, 0) == E_POINTER, "PStoreCreateInstance(NA)");
            if (fnPsc((void **)&ps, NULL, NULL, 0) == S_OK && ps) {
                check_qi_fault_zero_leak(ps, &IID_IUnknown_t, "PStore");
                IUnknown_Release(ps);
            }
        }
        if (fnPse) {
            IEnumPStore_t *ep = NULL;
            CHECK(fnPse(0, (void **)g_ro_page) == E_POINTER, "PStoreEnumProviders(RO)");
            if (fnPse(0, (void **)&ep) == S_OK && ep) {
                check_qi_fault_zero_leak((IUnknown *)ep, &IID_IUnknown_t, "EnumPStoreProviders");
                CHECK(ep->lpVtbl->Clone(ep, (void **)g_ro_page) == E_POINTER, "EnumPStore::Clone(RO)");
                DWORD fetched_s = 0x55AA55AAu;
                void *rg_s = (void *)(uintptr_t)0xCAFEBABEu;
                HRESULT hr = ep->lpVtbl->Next(ep, 1, (void **)g_ro_page, &fetched_s);
                CHECK(hr == E_POINTER && fetched_s == 0x55AA55AAu, "EnumPStore::Next(RO,rw) non-clobber");
                hr = ep->lpVtbl->Next(ep, 1, &rg_s, (DWORD *)g_ro_page);
                CHECK(hr == E_POINTER && rg_s == (void *)(uintptr_t)0xCAFEBABEu, "EnumPStore::Next(rw,RO) non-clobber");
                IUnknown_Release((IUnknown *)ep);
            }
        }
        if (fnDgco) {
            CHECK(fnDgco(&CLSID_PStoreBase_t, &IID_IClassFactory_t, (void **)g_ro_page) == E_POINTER, "pstorec!DGCO(RO)");
        }
    }

    HMODULE hLoc = LoadLibraryA("locationapi.dll");
    if (hLoc) {
        pfn_DllGetClassObject fn = (pfn_DllGetClassObject)GetProcAddress(hLoc, "DllGetClassObject");
        if (fn) {
            CHECK(fn(&IID_IUnknown_t, &IID_IClassFactory_t, (void **)g_ro_page) == E_POINTER, "locationapi!DGCO(RO)");
            CHECK(fn(&IID_IUnknown_t, &IID_IClassFactory_t, (void **)g_na_page) == E_POINTER, "locationapi!DGCO(NA)");
        }
    }
    HMODULE hPda = LoadLibraryA("portabledeviceapi.dll");
    if (hPda) {
        pfn_DllGetClassObject fn = (pfn_DllGetClassObject)GetProcAddress(hPda, "DllGetClassObject");
        if (fn) {
            CHECK(fn(&IID_IUnknown_t, &IID_IClassFactory_t, (void **)g_ro_page) == E_POINTER, "portabledeviceapi!DGCO(RO)");
            CHECK(fn(&IID_IUnknown_t, &IID_IClassFactory_t, (void **)g_na_page) == E_POINTER, "portabledeviceapi!DGCO(NA)");
        }
    }
}

/* =========================================================================
 * Part 3: src/snmp_net_ext.cpp
 * ========================================================================= */
typedef struct WSDUdpRetransmitParams_t {
    ULONG ulSendDelay, ulRepeat, ulRepeatMinDelay, ulRepeatMaxDelay, ulRepeatUpperDelay;
} WSDUdpRetransmitParams_t;

typedef struct IWSDXMLContextVtbl_t {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *AddNamespace)(void *, const WCHAR *, const WCHAR *, void **);
    HRESULT (WINAPI *AddNameToNamespace)(void *, const WCHAR *, const WCHAR *, void **);
} IWSDXMLContextVtbl_t;
typedef struct IWSDXMLContext_t { IWSDXMLContextVtbl_t *lpVtbl; } IWSDXMLContext_t;

typedef struct IWSDUdpAddressVtbl_t {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Serialize)(void *, WCHAR *, DWORD, BOOL);
    HRESULT (WINAPI *Deserialize)(void *, const WCHAR *);
    HRESULT (WINAPI *GetPort)(void *, WORD *);
    HRESULT (WINAPI *SetPort)(void *, WORD);
    HRESULT (WINAPI *GetTransportAddress)(void *, const WCHAR **);
    HRESULT (WINAPI *GetTransportAddressEx)(void *, BOOL, const WCHAR **);
    HRESULT (WINAPI *SetTransportAddress)(void *, const WCHAR *);
    HRESULT (WINAPI *SetSockaddr)(void *, const void *);
    HRESULT (WINAPI *GetSockaddr)(void *, void *);
    HRESULT (WINAPI *SetExclusive)(void *, BOOL);
    HRESULT (WINAPI *GetExclusive)(void *);
    HRESULT (WINAPI *SetMessageType)(void *, DWORD);
    HRESULT (WINAPI *GetMessageType)(void *, DWORD *);
    HRESULT (WINAPI *SetTTL)(void *, DWORD);
    HRESULT (WINAPI *GetTTL)(void *, DWORD *);
    HRESULT (WINAPI *SetAlias)(void *, const GUID *);
    HRESULT (WINAPI *GetAlias)(void *, GUID *);
} IWSDUdpAddressVtbl_t;
typedef struct IWSDUdpAddress_t { IWSDUdpAddressVtbl_t *lpVtbl; } IWSDUdpAddress_t;

typedef struct IWSDUdpMsgParamsVtbl_t {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetLocalAddress)(void *, void **);
    HRESULT (WINAPI *SetLocalAddress)(void *, void *);
    HRESULT (WINAPI *GetRemoteAddress)(void *, void **);
    HRESULT (WINAPI *SetRemoteAddress)(void *, void *);
    HRESULT (WINAPI *GetLowerParameters)(void *, void **);
    HRESULT (WINAPI *SetRetransmitParams)(void *, const WSDUdpRetransmitParams_t *);
    HRESULT (WINAPI *GetRetransmitParams)(void *, WSDUdpRetransmitParams_t *);
} IWSDUdpMsgParamsVtbl_t;
typedef struct IWSDUdpMsgParams_t { IWSDUdpMsgParamsVtbl_t *lpVtbl; } IWSDUdpMsgParams_t;

typedef struct IWSDHttpMsgParamsVtbl_t {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetLocalAddress)(void *, void **);
    HRESULT (WINAPI *SetLocalAddress)(void *, void *);
    HRESULT (WINAPI *GetRemoteAddress)(void *, void **);
    HRESULT (WINAPI *SetRemoteAddress)(void *, void *);
    HRESULT (WINAPI *GetLowerParameters)(void *, void **);
    HRESULT (WINAPI *SetInboundHttpHeaders)(void *, const WCHAR *);
    HRESULT (WINAPI *GetInboundHttpHeaders)(void *, const WCHAR **);
    HRESULT (WINAPI *SetOutboundHttpHeaders)(void *, const WCHAR *);
    HRESULT (WINAPI *GetOutboundHttpHeaders)(void *, const WCHAR **);
    HRESULT (WINAPI *SetID)(void *, const WCHAR *);
    HRESULT (WINAPI *GetID)(void *, const WCHAR **);
    HRESULT (WINAPI *SetContext)(void *, void *);
    HRESULT (WINAPI *GetContext)(void *, void **);
    HRESULT (WINAPI *Clear)(void *);
} IWSDHttpMsgParamsVtbl_t;
typedef struct IWSDHttpMsgParams_t { IWSDHttpMsgParamsVtbl_t *lpVtbl; } IWSDHttpMsgParams_t;

typedef struct IWSDiscoveryProviderVtbl_t {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetAddressFamily)(void *, DWORD);
    HRESULT (WINAPI *Attach)(void *, void *);
    HRESULT (WINAPI *Detach)(void *);
    HRESULT (WINAPI *SearchById)(void *, const WCHAR *, const WCHAR *);
    HRESULT (WINAPI *SearchByAddress)(void *, const WCHAR *, const WCHAR *);
    HRESULT (WINAPI *SearchByType)(void *, const void *, const void *, const WCHAR *, const WCHAR *);
    HRESULT (WINAPI *GetXMLContext)(void *, void **);
} IWSDiscoveryProviderVtbl_t;
typedef struct IWSDiscoveryProvider_t { IWSDiscoveryProviderVtbl_t *lpVtbl; } IWSDiscoveryProvider_t;

typedef struct IWSDiscoveryPublisherVtbl_t {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void    *slots[12];
    HRESULT (WINAPI *GetXMLContext)(void *, void **);
} IWSDiscoveryPublisherVtbl_t;
typedef struct IWSDiscoveryPublisher_t { IWSDiscoveryPublisherVtbl_t *lpVtbl; } IWSDiscoveryPublisher_t;

typedef struct FilterRegion_t { ULONG idChunk; ULONG cwcStart; ULONG cwcExtent; } FilterRegion_t;

typedef struct IFilterVtbl_t {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Init)(void *, ULONG, ULONG, const void *, ULONG *);
    HRESULT (WINAPI *GetChunk)(void *, void *);
    HRESULT (WINAPI *GetText)(void *, ULONG *, WCHAR *);
    HRESULT (WINAPI *GetValue)(void *, void **);
    HRESULT (WINAPI *BindRegion)(void *, FilterRegion_t, const GUID *, void **);
} IFilterVtbl_t;
typedef struct IFilter_t { IFilterVtbl_t *lpVtbl; } IFilter_t;

typedef HRESULT (WINAPI *pfn_WSDCreate1)(void **);
typedef HRESULT (WINAPI *pfn_WSDCreate2)(void *, void **);
typedef HRESULT (WINAPI *pfn_WSDUriCodec)(const WCHAR *, DWORD, WCHAR **, DWORD *);
typedef HRESULT (WINAPI *pfn_WSDCfgOpt)(DWORD, void *, DWORD);
typedef HRESULT (WINAPI *pfn_WSDGenerateFault)(const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *, void *, void **);
typedef HRESULT (WINAPI *pfn_WSDXMLGetBuiltin)(const WCHAR *, const WCHAR *, void **);
typedef void    (WINAPI *pfn_WSDFreeLinkedMemory)(void *);
typedef HRESULT (WINAPI *pfn_NdfCreateConn)(HANDLE *);
typedef HRESULT (WINAPI *pfn_NdfDiagnose)(HANDLE, ULONG *, void **, DWORD, DWORD);
typedef HRESULT (WINAPI *pfn_NdfClose)(HANDLE);
typedef HRESULT (WINAPI *pfn_LoadIFilter)(const WCHAR *, void *, void **);
typedef HRESULT (WINAPI *pfn_CIRestrictionToFullTree)(const void *, const WCHAR *, const WCHAR *, const WCHAR *, void **, ULONG, void *, DWORD);

static void test_snmp_net_ext(void)
{
    HMODULE hWsd = LoadLibraryA("wsdapi.dll");
    CHECK(hWsd != NULL, "LoadLibrary(wsdapi.dll)");
    if (hWsd) {
        pfn_WSDCreate1 fnCtx = (pfn_WSDCreate1)GetProcAddress(hWsd, "WSDXMLCreateContext");
        pfn_WSDCreate1 fnUdpAddr = (pfn_WSDCreate1)GetProcAddress(hWsd, "WSDCreateUdpAddress");
        pfn_WSDCreate1 fnUdpParams = (pfn_WSDCreate1)GetProcAddress(hWsd, "WSDCreateUdpMessageParameters");
        pfn_WSDCreate1 fnHttpParams = (pfn_WSDCreate1)GetProcAddress(hWsd, "WSDCreateHttpMessageParameters");
        pfn_WSDCreate2 fnProv = (pfn_WSDCreate2)GetProcAddress(hWsd, "WSDCreateDiscoveryProvider");
        pfn_WSDCreate2 fnPub = (pfn_WSDCreate2)GetProcAddress(hWsd, "WSDCreateDiscoveryPublisher");
        pfn_WSDUriCodec fnEnc = (pfn_WSDUriCodec)GetProcAddress(hWsd, "WSDUriEncode");
        pfn_WSDUriCodec fnDec = (pfn_WSDUriCodec)GetProcAddress(hWsd, "WSDUriDecode");
        pfn_WSDCfgOpt fnGetOpt = (pfn_WSDCfgOpt)GetProcAddress(hWsd, "WSDGetConfigurationOption");
        pfn_WSDCfgOpt fnSetOpt = (pfn_WSDCfgOpt)GetProcAddress(hWsd, "WSDSetConfigurationOption");
        pfn_WSDGenerateFault fnFault = (pfn_WSDGenerateFault)GetProcAddress(hWsd, "WSDGenerateFault");
        pfn_WSDXMLGetBuiltin fnBuiltin = (pfn_WSDXMLGetBuiltin)GetProcAddress(hWsd, "WSDXMLGetNameFromBuiltinNamespace");
        pfn_WSDFreeLinkedMemory fnFree = (pfn_WSDFreeLinkedMemory)GetProcAddress(hWsd, "WSDFreeLinkedMemory");

        IWSDXMLContext_t *ctx = NULL;
        if (fnCtx) {
            HRESULT hr = E_FAIL;
            CHECK(fnCtx(NULL) == E_POINTER, "WSDXMLCreateContext(NULL)");
            CHECK(fnCtx((void **)g_ro_page) == E_POINTER, "WSDXMLCreateContext(RO)");
            CHECK(fnCtx((void **)g_na_page) == E_POINTER, "WSDXMLCreateContext(NA)");
            XMM_GUARD_CALL("WSDXMLCreateContext(ok)", hr = fnCtx((void **)&ctx));
            CHECK(hr == S_OK && ctx != NULL, "WSDXMLCreateContext(ok)=0x%08lx", (unsigned long)hr);
            if (ctx) {
                check_qi_fault_zero_leak((IUnknown *)ctx, &IID_IWSDXMLContext_t, "WsdXmlContext");
                CHECK(ctx->lpVtbl->AddNamespace(ctx, L"http://example.org/ns", L"ex", (void **)g_ro_page) == E_POINTER, "AddNamespace(RO)");
                CHECK(ctx->lpVtbl->AddNameToNamespace(ctx, L"http://example.org/ns", L"Item", (void **)g_ro_page) == E_POINTER, "AddNameToNamespace(RO)");
            }
        }

        if (fnUdpAddr && fnUdpParams) {
            IWSDUdpAddress_t *addr = NULL;
            IWSDUdpMsgParams_t *mp = NULL;
            CHECK(fnUdpAddr((void **)g_ro_page) == E_POINTER, "WSDCreateUdpAddress(RO)");
            CHECK(fnUdpParams((void **)g_ro_page) == E_POINTER, "WSDCreateUdpMessageParameters(RO)");
            if (fnUdpAddr((void **)&addr) == S_OK && addr) {
                check_qi_fault_zero_leak((IUnknown *)addr, &IID_IWSDUdpAddress_t, "WsdUdpAddress");
                CHECK(addr->lpVtbl->GetPort(addr, (WORD *)g_ro_page) == E_POINTER, "UdpAddr::GetPort(RO)");
                CHECK(addr->lpVtbl->GetTTL(addr, (DWORD *)g_ro_page) == E_POINTER, "UdpAddr::GetTTL(RO)");
                CHECK(addr->lpVtbl->GetMessageType(addr, (DWORD *)g_ro_page) == E_POINTER, "UdpAddr::GetMessageType(RO)");
                CHECK(addr->lpVtbl->GetTransportAddress(addr, (const WCHAR **)g_ro_page) == E_POINTER, "UdpAddr::GetTransportAddress(RO)");
                GUID alias_in = IID_IWSDUdpAddress_t, alias_out;
                memset(&alias_out, 0, sizeof(alias_out));
                XMM_GUARD_CALL("UdpAddr::SetAlias(ok)", CHECK(addr->lpVtbl->SetAlias(addr, &alias_in) == S_OK, "UdpAddr::SetAlias(ok)"));
                XMM_GUARD_CALL("UdpAddr::GetAlias(RO)", CHECK(addr->lpVtbl->GetAlias(addr, (GUID *)g_ro_page) == E_POINTER, "UdpAddr::GetAlias(RO)"));
                XMM_GUARD_CALL("UdpAddr::GetAlias(ok)", CHECK(addr->lpVtbl->GetAlias(addr, &alias_out) == S_OK &&
                    memcmp(&alias_in, &alias_out, sizeof(GUID)) == 0, "UdpAddr::GetAlias round-trip"));

                if (fnUdpParams((void **)&mp) == S_OK && mp) {
                    CHECK(mp->lpVtbl->SetLocalAddress(mp, addr) == S_OK, "UdpParams::SetLocalAddress");
                    ULONG ar0 = get_refcount((IUnknown *)addr);
                    CHECK(mp->lpVtbl->GetLocalAddress(mp, (void **)g_ro_page) == E_POINTER, "UdpParams::GetLocalAddress(RO)");
                    CHECK(mp->lpVtbl->GetLocalAddress(mp, (void **)g_na_page) == E_POINTER, "UdpParams::GetLocalAddress(NA)");
                    CHECK(get_refcount((IUnknown *)addr) == ar0, "UdpParams::GetLocalAddress fault zero-leak (%lu vs %lu)",
                          (unsigned long)get_refcount((IUnknown *)addr), (unsigned long)ar0);
                    WSDUdpRetransmitParams_t rp = { 10, 2, 50, 250, 500 }, rp_out;
                    memset(&rp_out, 0, sizeof(rp_out));
                    XMM_GUARD_CALL("UdpParams::SetRetransmit(ok)", CHECK(mp->lpVtbl->SetRetransmitParams(mp, &rp) == S_OK, "SetRetransmit"));
                    XMM_GUARD_CALL("UdpParams::GetRetransmit(RO)", CHECK(mp->lpVtbl->GetRetransmitParams(mp, (WSDUdpRetransmitParams_t *)g_ro_page) == E_POINTER, "GetRetransmit(RO)"));
                    XMM_GUARD_CALL("UdpParams::GetRetransmit(ok)", CHECK(mp->lpVtbl->GetRetransmitParams(mp, &rp_out) == S_OK && rp_out.ulRepeat == 2, "GetRetransmit(ok)"));
                    IUnknown_Release((IUnknown *)mp);
                }
                IUnknown_Release((IUnknown *)addr);
            }
        }

        if (fnHttpParams && ctx) {
            IWSDHttpMsgParams_t *hp = NULL;
            if (fnHttpParams((void **)&hp) == S_OK && hp) {
                CHECK(hp->lpVtbl->SetContext(hp, ctx) == S_OK, "HttpParams::SetContext");
                ULONG cr0 = get_refcount((IUnknown *)ctx);
                CHECK(hp->lpVtbl->GetContext(hp, (void **)g_ro_page) == E_POINTER, "HttpParams::GetContext(RO)");
                CHECK(hp->lpVtbl->GetContext(hp, (void **)g_na_page) == E_POINTER, "HttpParams::GetContext(NA)");
                CHECK(get_refcount((IUnknown *)ctx) == cr0, "HttpParams::GetContext fault zero-leak");
                IUnknown_Release((IUnknown *)hp);
            }
        }

        if (fnProv && ctx) {
            IWSDiscoveryProvider_t *prov = NULL;
            ULONG cr0 = get_refcount((IUnknown *)ctx);
            CHECK(fnProv(ctx, (void **)g_ro_page) == E_POINTER, "WSDCreateDiscoveryProvider(RO)");
            CHECK(get_refcount((IUnknown *)ctx) == cr0, "WSDCreateDiscoveryProvider(RO) ctx zero-leak");
            if (fnProv(ctx, (void **)&prov) == S_OK && prov) {
                check_qi_fault_zero_leak((IUnknown *)prov, &IID_IWSDiscoveryProvider_t, "WsdDiscoveryProvider");
                ULONG cr1 = get_refcount((IUnknown *)ctx);
                CHECK(prov->lpVtbl->GetXMLContext(prov, (void **)g_ro_page) == E_POINTER, "DiscoveryProvider::GetXMLContext(RO)");
                CHECK(prov->lpVtbl->GetXMLContext(prov, (void **)g_na_page) == E_POINTER, "DiscoveryProvider::GetXMLContext(NA)");
                CHECK(get_refcount((IUnknown *)ctx) == cr1, "DiscoveryProvider::GetXMLContext fault zero-leak (%lu vs %lu)",
                      (unsigned long)get_refcount((IUnknown *)ctx), (unsigned long)cr1);

                /* VirtualProtect TOCTOU race on GetXMLContext verifying ctx refcount zero-leak */
                void *race_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                if (race_page) {
                    FlipCtx fc = { race_page, 0 };
                    HANDLE th = CreateThread(NULL, 0, flipper_thread, &fc, 0, NULL);
                    for (int i = 0; i < 400; i++) {
                        HRESULT rhr = prov->lpVtbl->GetXMLContext(prov, (void **)race_page);
                        if (rhr == S_OK) {
                            DWORD old = 0;
                            VirtualProtect(race_page, 4096, PAGE_READWRITE, &old);
                            IUnknown *u = *(IUnknown **)race_page;
                            if (u) IUnknown_Release(u);
                        }
                    }
                    InterlockedExchange(&fc.stop, 1);
                    if (th) { WaitForSingleObject(th, INFINITE); CloseHandle(th); }
                    CHECK(get_refcount((IUnknown *)ctx) == cr1, "DiscoveryProvider::GetXMLContext race zero-leak (%lu vs %lu)",
                          (unsigned long)get_refcount((IUnknown *)ctx), (unsigned long)cr1);
                    VirtualFree(race_page, 0, MEM_RELEASE);
                }
                IUnknown_Release((IUnknown *)prov);
            }
            CHECK(get_refcount((IUnknown *)ctx) == cr0, "DiscoveryProvider destroy ctx zero-leak");
        }

        if (fnPub && ctx) {
            IWSDiscoveryPublisher_t *pub = NULL;
            ULONG cr0 = get_refcount((IUnknown *)ctx);
            CHECK(fnPub(ctx, (void **)g_ro_page) == E_POINTER, "WSDCreateDiscoveryPublisher(RO)");
            CHECK(get_refcount((IUnknown *)ctx) == cr0, "WSDCreateDiscoveryPublisher(RO) ctx zero-leak");
            if (fnPub(ctx, (void **)&pub) == S_OK && pub) {
                check_qi_fault_zero_leak((IUnknown *)pub, &IID_IWSDiscoveryPublisher_t, "WsdDiscoveryPublisher");
                ULONG cr1 = get_refcount((IUnknown *)ctx);
                CHECK(pub->lpVtbl->GetXMLContext(pub, (void **)g_ro_page) == E_POINTER, "DiscoveryPublisher::GetXMLContext(RO)");
                CHECK(pub->lpVtbl->GetXMLContext(pub, (void **)g_na_page) == E_POINTER, "DiscoveryPublisher::GetXMLContext(NA)");
                CHECK(get_refcount((IUnknown *)ctx) == cr1, "DiscoveryPublisher::GetXMLContext fault zero-leak");
                IUnknown_Release((IUnknown *)pub);
            }
            CHECK(get_refcount((IUnknown *)ctx) == cr0, "DiscoveryPublisher destroy ctx zero-leak");
        }

        if (fnEnc && fnDec && fnFree) {
            WCHAR *dst_s = (WCHAR *)(uintptr_t)0xCAFEBABEu;
            DWORD cch_s = 0x11223344u;
            HRESULT hr = fnEnc(L"a b", 3, (WCHAR **)g_ro_page, &cch_s);
            CHECK(FAILED(hr) && cch_s == 0x11223344u, "WSDUriEncode(RO,rw) non-clobber");
            hr = fnEnc(L"a b", 3, &dst_s, (DWORD *)g_ro_page);
            CHECK(FAILED(hr) && dst_s == (WCHAR *)(uintptr_t)0xCAFEBABEu, "WSDUriEncode(rw,RO) non-clobber");
            WCHAR *enc = NULL;
            DWORD enc_len = 0;
            hr = fnEnc(L"a b", 3, &enc, &enc_len);
            CHECK(hr == S_OK && enc != NULL && enc_len == 5, "WSDUriEncode(ok) hr=0x%08lx len=%lu", (unsigned long)hr, (unsigned long)enc_len);
            if (enc) {
                dst_s = (WCHAR *)(uintptr_t)0xCAFEBABEu;
                cch_s = 0x11223344u;
                hr = fnDec(enc, enc_len, (WCHAR **)g_ro_page, &cch_s);
                CHECK(FAILED(hr) && cch_s == 0x11223344u, "WSDUriDecode(RO,rw) non-clobber");
                hr = fnDec(enc, enc_len, &dst_s, (DWORD *)g_ro_page);
                CHECK(FAILED(hr) && dst_s == (WCHAR *)(uintptr_t)0xCAFEBABEu, "WSDUriDecode(rw,RO) non-clobber");
                WCHAR *dec = NULL;
                DWORD dec_len = 0;
                hr = fnDec(enc, enc_len, &dec, &dec_len);
                CHECK(hr == S_OK && dec != NULL && wcscmp(dec, L"a b") == 0, "WSDUriDecode(ok)");
                if (dec) fnFree(dec);
                fnFree(enc);
            }
        }

        if (fnGetOpt && fnSetOpt) {
            DWORD val = 0;
            XMM_GUARD_CALL("WSDGetConfigurationOption(RO)", CHECK(FAILED(fnGetOpt(1, g_ro_page, sizeof(DWORD))), "WSDGetCfgOpt(RO)"));
            XMM_GUARD_CALL("WSDGetConfigurationOption(ok)", CHECK(fnGetOpt(1, &val, sizeof(DWORD)) == S_OK && val > 0, "WSDGetCfgOpt(ok)"));
            XMM_GUARD_CALL("WSDSetConfigurationOption(NA)", CHECK(FAILED(fnSetOpt(1, g_na_page, sizeof(DWORD))), "WSDSetCfgOpt(NA)"));
            XMM_GUARD_CALL("WSDSetConfigurationOption(ok)", CHECK(fnSetOpt(1, &val, sizeof(DWORD)) == S_OK, "WSDSetCfgOpt(ok)"));
        }

        if (fnFault) {
            CHECK(fnFault(L"Sender", NULL, L"bad", NULL, NULL, (void **)g_ro_page) == E_POINTER, "WSDGenerateFault(RO)");
        }
        if (fnBuiltin) {
            CHECK(fnBuiltin(L"http://schemas.xmlsoap.org/ws/2004/08/addressing", L"Address", (void **)g_ro_page) == E_POINTER, "WSDXMLGetBuiltin(RO)");
        }
        if (ctx) IUnknown_Release((IUnknown *)ctx);
    }

    HMODULE hNdf = LoadLibraryA("ndfapi.dll");
    CHECK(hNdf != NULL, "LoadLibrary(ndfapi.dll)");
    if (hNdf) {
        pfn_NdfCreateConn fnCr = (pfn_NdfCreateConn)GetProcAddress(hNdf, "NdfCreateConnectivityIncident");
        pfn_NdfDiagnose fnDiag = (pfn_NdfDiagnose)GetProcAddress(hNdf, "NdfDiagnoseIncident");
        pfn_NdfClose fnClose = (pfn_NdfClose)GetProcAddress(hNdf, "NdfCloseIncident");
        pfn_DllGetClassObject fnDgco = (pfn_DllGetClassObject)GetProcAddress(hNdf, "DllGetClassObject");
        if (fnCr && fnDiag && fnClose) {
            HANDLE hInc = NULL;
            CHECK(fnCr((HANDLE *)g_ro_page) == (HRESULT)0x8008F905u, "NdfCreateConnectivityIncident(RO)");
            if (fnCr(&hInc) == S_OK && hInc) {
                ULONG cnt_s = 0x11223344u;
                void *rc_s = (void *)(uintptr_t)0xCAFEBABEu;
                HRESULT hr = fnDiag(hInc, (ULONG *)g_ro_page, &rc_s, 0, 0);
                CHECK(hr == E_POINTER && rc_s == (void *)(uintptr_t)0xCAFEBABEu, "NdfDiagnoseIncident(RO,rw) non-clobber");
                hr = fnDiag(hInc, &cnt_s, (void **)g_ro_page, 0, 0);
                CHECK(hr == E_POINTER && cnt_s == 0x11223344u, "NdfDiagnoseIncident(rw,RO) non-clobber");
                CHECK(fnDiag(hInc, &cnt_s, &rc_s, 0, 0) == S_OK && cnt_s == 0 && rc_s == NULL, "NdfDiagnoseIncident(ok)");
                fnClose(hInc);
            }
        }
        if (fnDgco) {
            CHECK(fnDgco(&IID_IUnknown_t, &IID_IClassFactory_t, (void **)g_ro_page) == E_POINTER, "ndfapi!DGCO(RO)");
        }
    }

    HMODULE hQry = LoadLibraryA("query.dll");
    CHECK(hQry != NULL, "LoadLibrary(query.dll)");
    if (hQry) {
        pfn_LoadIFilter fnLoad = (pfn_LoadIFilter)GetProcAddress(hQry, "LoadIFilter");
        pfn_CIRestrictionToFullTree fnCi = (pfn_CIRestrictionToFullTree)GetProcAddress(hQry, "CIRestrictionToFullTree");
        if (fnLoad) {
            IFilter_t *flt = NULL;
            HRESULT hr = E_FAIL;
            CHECK(fnLoad(L"sample.bin", NULL, NULL) == E_POINTER, "LoadIFilter(NULL)");
            CHECK(fnLoad(L"sample.bin", NULL, (void **)g_ro_page) == E_POINTER, "LoadIFilter(RO)");
            CHECK(fnLoad(L"sample.bin", NULL, (void **)g_na_page) == E_POINTER, "LoadIFilter(NA)");
            XMM_GUARD_CALL("LoadIFilter(ok)", hr = fnLoad(L"sample.bin", NULL, (void **)&flt));
            CHECK(hr == S_OK && flt != NULL, "LoadIFilter(ok)=0x%08lx", (unsigned long)hr);
            if (flt) {
                check_qi_fault_zero_leak((IUnknown *)flt, &IID_IUnknown_t, "NullIFilter");
                CHECK(flt->lpVtbl->Init(flt, 0, 0, NULL, (ULONG *)g_ro_page) == E_POINTER, "NullIFilter::Init(RO)");
                CHECK(flt->lpVtbl->GetText(flt, (ULONG *)g_ro_page, NULL) == E_POINTER, "NullIFilter::GetText(RO)");
                CHECK(flt->lpVtbl->GetValue(flt, (void **)g_ro_page) == E_POINTER, "NullIFilter::GetValue(RO)");
                IUnknown_Release((IUnknown *)flt);
            }
        }
        if (fnCi) {
            BYTE dummy_node[64];
            memset(dummy_node, 0, sizeof(dummy_node));
            CHECK(fnCi(dummy_node, NULL, NULL, NULL, (void **)g_ro_page, 0, NULL, 0) == E_POINTER, "CIRestrictionToFullTree(RO)");
            CHECK(fnCi(dummy_node, NULL, NULL, NULL, (void **)g_na_page, 0, NULL, 0) == E_POINTER, "CIRestrictionToFullTree(NA)");
        }
    }
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    g_ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    g_na_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    if (!g_ro_page || !g_na_page) {
        fprintf(stderr, "VirtualAlloc failed\n");
        return 2;
    }
    memset(g_ro_page, 0xCC, 4096);
    DWORD old = 0;
    VirtualProtect(g_ro_page, 4096, PAGE_READONLY, &old);

    test_p3_com_sat();
    test_p4_satellites();
    test_snmp_net_ext();

    VirtualFree(g_ro_page, 0, MEM_RELEASE);
    VirtualFree(g_na_page, 0, MEM_RELEASE);
    CoUninitialize();

    if (g_fails != 0) {
        fprintf(stderr, "TEST_H86_P3_COM10_1440 FAILED (%d/%d checks failed)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H86_P3_COM10_1440 OK (%d checks)\n", g_checks);
    return 0;
}
