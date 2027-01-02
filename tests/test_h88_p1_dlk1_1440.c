/*
 * Focused dual-arch regression test for Bug Hunt 88 Domain 1 (w-h88-p1-dlk1):
 *   - H88-DLK-01: dwrite.cpp Factory::destroy re-arming UnwindUndo over loaders & download_queue.
 *   - H88-DLK-02: com_runtime.cpp tt_com_revoke_apartment re-arming DropVec over CoRegisterClassObject.
 *   - H88-DLK-03: orpc.cpp teardown_exports re-arming drain over exported COM objects.
 *   - H88-DLK-04: misc.cpp tell_spies SpySnap::drop re-arming drain over IInitializeSpy snapshots.
 *   - H88-DLK-05: combase_winrt_co_ext.cpp CleanupOleStateInAllTls re-arming ComReleaseBatch.
 *   - H88-DLK-06: combase_winrt_co_ext.cpp GetFuncDescs re-arming FuncDescGuard::drain.
 *   - H88-DLK-07: ole32_ext.cpp CoGetInstanceFromFile & CoGetInstanceFromIStorage re-arming MqiBuf.
 *   - H88-DLK-08: mfplat.cpp MFSerializeAttributesToStream & MFDeserializeAttributesFromStream re-arming drain.
 *   - H88-DLK-09: mfsource.cpp MFCreateMFByteStreamOnStreamEx & MFEndCreateFile unwind guards.
 *   - H88-DLK-13: mapi32.cpp IPropData::SetProps unwind across throwing MAPIAllocateBuffer.
 *   - H88-DLK-15: opcservices.cpp OpcPackageObj::ensure_loaded same-thread fiber re-entrancy (no deadlock).
 *   - x86_64 XMM6-15 callee-saved preservation across modified entrypoints.
 */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#define CINTERFACE
#define INITGUID
#include <initguid.h>
#include <windows.h>
#include <objbase.h>
#include <ole2.h>
#include <oleauto.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;
static int g_fails = 0;
#define CHECK(c, ...) do { \
    g_checks++; \
    if (!(c)) { \
        g_fails++; \
        fprintf(stderr, "FAIL line %d: %s: ", __LINE__, #c); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        fflush(stderr); \
    } \
} while (0)

#define H88_EXC_CODE 0xE0000088u

static jmp_buf g_seh_jb;
static volatile LONG g_seh_armed = 0;
static volatile LONG g_seh_throws = 0;
static DWORD g_seh_tid = 0;
static LONG CALLBACK h88_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != H88_EXC_CODE)
        return EXCEPTION_CONTINUE_SEARCH;
    if (GetCurrentThreadId() != g_seh_tid || !InterlockedCompareExchange(&g_seh_armed, 0, 0))
        return EXCEPTION_CONTINUE_SEARCH;
    if (InterlockedIncrement(&g_seh_throws) > 64) {
        InterlockedExchange(&g_seh_armed, 0);
        return EXCEPTION_CONTINUE_SEARCH;
    }
    longjmp(g_seh_jb, 1);
}

#define RUN_EXPECT_UNWIND(stmt, tag) do { \
    PVOID _vh = AddVectoredExceptionHandler(1, h88_veh); \
    g_seh_tid = GetCurrentThreadId(); \
    InterlockedExchange(&g_seh_throws, 0); \
    volatile int _caught = 0; \
    if (setjmp(g_seh_jb) == 0) { \
        InterlockedExchange(&g_seh_armed, 1); \
        stmt; \
        InterlockedExchange(&g_seh_armed, 0); \
    } else { \
        InterlockedExchange(&g_seh_armed, 0); \
        _caught = 1; \
    } \
    RemoveVectoredExceptionHandler(_vh); \
    CHECK(_caught == 1, "%s: expected SEH unwind", tag); \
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
#define XMM_GUARD(stmt, tag) do { xmm128_t _xmm_s[10]; load_xmm_canary(_xmm_s); stmt; CHECK(check_and_restore_xmm(_xmm_s), "XMM6-15 clobbered in %s", tag); } while (0)
#else
#define XMM_GUARD(stmt, tag) do { stmt; (void)(tag); } while (0)
#endif

static inline ULONG com_rel(void *p)
{
    return ((ULONG (WINAPI *)(void *))(*(void ***)p)[2])(p);
}

/* Generic throwing COM mock with 16 slots */
typedef struct ThrowUnk {
    void **vtbl;
    LONG refs;
    int throw_release;
    int accept_all_qi;
    GUID extra_iid;
} ThrowUnk;

static HRESULT WINAPI tu_qi(void *s, const GUID *iid, void **out)
{
    ThrowUnk *u = (ThrowUnk *)s;
    if (!out) return E_POINTER;
    if (u->accept_all_qi || IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &u->extra_iid)) {
        InterlockedIncrement(&u->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI tu_addref(void *s) { return (ULONG)InterlockedIncrement(&((ThrowUnk *)s)->refs); }
static ULONG WINAPI tu_release(void *s)
{
    ThrowUnk *u = (ThrowUnk *)s;
    LONG r = InterlockedDecrement(&u->refs);
    if (u->throw_release) RaiseException(H88_EXC_CODE, 0, 0, NULL);
    return (ULONG)r;
}
static HRESULT WINAPI tu_stub(void *s) { (void)s; return S_OK; }

static void *g_tu_vtbl[16] = {
    (void *)tu_qi, (void *)tu_addref, (void *)tu_release,
    (void *)tu_stub, (void *)tu_stub, (void *)tu_stub, (void *)tu_stub, (void *)tu_stub,
    (void *)tu_stub, (void *)tu_stub, (void *)tu_stub, (void *)tu_stub, (void *)tu_stub,
    (void *)tu_stub, (void *)tu_stub, (void *)tu_stub,
};
static void tu_init(ThrowUnk *u, int throw_rel, int accept_all, const GUID *extra)
{
    memset(u, 0, sizeof *u);
    u->vtbl = g_tu_vtbl;
    u->refs = 1;
    u->throw_release = throw_rel;
    u->accept_all_qi = accept_all;
    if (extra) u->extra_iid = *extra;
}

/* ==================================================================
 * 1. H88-DLK-01: dwrite.cpp Factory::destroy re-arming UnwindUndo
 * ================================================================== */
static const GUID MY_IID_IDWriteFactory = { 0xb859ee5a, 0xd838, 0x4b5b, { 0xa2, 0xe8, 0x1a, 0xdc, 0x7d, 0x93, 0xdb, 0x48 } };
typedef HRESULT (WINAPI *pfn_DWriteCreateFactory)(int, const GUID *, void **);

static void test_dlk01_dwrite_factory(void)
{
    HMODULE hdw = LoadLibraryA("dwrite.dll");
    CHECK(hdw != NULL, "LoadLibrary(dwrite.dll)");
    if (!hdw) return;
    pfn_DWriteCreateFactory create_fac = (pfn_DWriteCreateFactory)GetProcAddress(hdw, "DWriteCreateFactory");
    CHECK(create_fac != NULL, "GetProcAddress(DWriteCreateFactory)");
    if (!create_fac) return;

    void *fac = NULL;
    HRESULT hr = E_FAIL;
    /* DWRITE_FACTORY_TYPE_ISOLATED = 1 */
    XMM_GUARD(hr = create_fac(1, &MY_IID_IDWriteFactory, &fac), "DWriteCreateFactory");
    CHECK(SUCCEEDED(hr) && fac != NULL, "DWriteCreateFactory(ISOLATED) hr=0x%08lx", (unsigned long)hr);
    if (FAILED(hr) || !fac) return;

    ThrowUnk cl1, cl2, fl1, fl2;
    tu_init(&cl1, 0, 1, NULL);
    tu_init(&cl2, 1, 1, NULL); /* throws during Factory::destroy collection_loaders drain */
    tu_init(&fl1, 0, 1, NULL);
    tu_init(&fl2, 1, 1, NULL); /* throws during Factory::destroy file_loaders drain */

    typedef HRESULT (WINAPI *pfn_reg_loader)(void *, void *);
    void **vt = *(void ***)fac;
    hr = ((pfn_reg_loader)vt[5])(fac, &cl1);  CHECK(SUCCEEDED(hr), "RegisterFontCollectionLoader cl1 hr=0x%08lx", (unsigned long)hr);
    hr = ((pfn_reg_loader)vt[5])(fac, &cl2);  CHECK(SUCCEEDED(hr), "RegisterFontCollectionLoader cl2 hr=0x%08lx", (unsigned long)hr);
    hr = ((pfn_reg_loader)vt[13])(fac, &fl1); CHECK(SUCCEEDED(hr), "RegisterFontFileLoader fl1 hr=0x%08lx", (unsigned long)hr);
    hr = ((pfn_reg_loader)vt[13])(fac, &fl2); CHECK(SUCCEEDED(hr), "RegisterFontFileLoader fl2 hr=0x%08lx", (unsigned long)hr);
    CHECK(cl1.refs == 2 && cl2.refs == 2 && fl1.refs == 2 && fl2.refs == 2,
          "expected refs==2 after register: cl=(%ld,%ld) fl=(%ld,%ld)", cl1.refs, cl2.refs, fl1.refs, fl2.refs);

    RUN_EXPECT_UNWIND(com_rel(fac), "H88-DLK-01 Factory::Release");
    CHECK(cl1.refs == 1 && cl2.refs == 1 && fl1.refs == 1 && fl2.refs == 1,
          "H88-DLK-01 leaked loaders after unwind: cl=(%ld,%ld) fl=(%ld,%ld)", cl1.refs, cl2.refs, fl1.refs, fl2.refs);
}

/* ==================================================================
 * 2 & 3. H88-DLK-02 (tt_com_revoke_apartment) & H88-DLK-03 (teardown_exports)
 * ================================================================== */
static const GUID CLSID_H88_CF1 = { 0x88000001, 0x1440, 0x4000, { 0x88, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01 } };
static const GUID CLSID_H88_CF2 = { 0x88000002, 0x1440, 0x4000, { 0x88, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02 } };
static const GUID CLSID_H88_CF3 = { 0x88000003, 0x1440, 0x4000, { 0x88, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03 } };

static DWORD WINAPI dlk02_03_worker(LPVOID arg)
{
    (void)arg;
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "dlk02 worker CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    /* H88-DLK-02: 3 registered class factories (2 throwing on Release) left for CoUninitialize */
    ThrowUnk cf1, cf2, cf3;
    tu_init(&cf1, 0, 1, &IID_IClassFactory);
    tu_init(&cf2, 1, 1, &IID_IClassFactory);
    tu_init(&cf3, 1, 1, &IID_IClassFactory);
    DWORD ck1 = 0, ck2 = 0, ck3 = 0;
    hr = CoRegisterClassObject(&CLSID_H88_CF1, (IUnknown *)&cf1, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &ck1);
    CHECK(SUCCEEDED(hr), "CoRegisterClassObject cf1 hr=0x%08lx", (unsigned long)hr);
    hr = CoRegisterClassObject(&CLSID_H88_CF2, (IUnknown *)&cf2, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &ck2);
    CHECK(SUCCEEDED(hr), "CoRegisterClassObject cf2 hr=0x%08lx", (unsigned long)hr);
    hr = CoRegisterClassObject(&CLSID_H88_CF3, (IUnknown *)&cf3, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &ck3);
    CHECK(SUCCEEDED(hr), "CoRegisterClassObject cf3 hr=0x%08lx", (unsigned long)hr);

    /* H88-DLK-03: 2 ORPC-exported guest objects (MSHCTX_LOCAL, both throwing on Release) torn down in orpc::apartment_ended -> teardown_exports */
    ThrowUnk exp1, exp2;
    tu_init(&exp1, 0, 0, NULL);
    tu_init(&exp2, 0, 0, NULL);
    IStream *s1 = NULL, *s2 = NULL;
    hr = CreateStreamOnHGlobal(NULL, TRUE, &s1);
    CHECK(SUCCEEDED(hr) && s1, "CreateStreamOnHGlobal s1");
    hr = CreateStreamOnHGlobal(NULL, TRUE, &s2);
    CHECK(SUCCEEDED(hr) && s2, "CreateStreamOnHGlobal s2");
    if (s1 && s2) {
        hr = CoMarshalInterface(s1, &IID_IUnknown, (IUnknown *)&exp1, MSHCTX_LOCAL, NULL, MSHLFLAGS_NORMAL);
        CHECK(SUCCEEDED(hr), "CoMarshalInterface(LOCAL) exp1 hr=0x%08lx", (unsigned long)hr);
        hr = CoMarshalInterface(s2, &IID_IUnknown, (IUnknown *)&exp2, MSHCTX_LOCAL, NULL, MSHLFLAGS_NORMAL);
        CHECK(SUCCEEDED(hr), "CoMarshalInterface(LOCAL) exp2 hr=0x%08lx", (unsigned long)hr);
        exp1.throw_release = 1;
        exp2.throw_release = 1;
    }

    RUN_EXPECT_UNWIND(CoUninitialize(), "H88-DLK-02/03 CoUninitialize");
    CHECK(cf1.refs == 1 && cf2.refs == 1 && cf3.refs == 1,
          "H88-DLK-02 leaked class factories: (%ld,%ld,%ld)", cf1.refs, cf2.refs, cf3.refs);
    CHECK(exp1.refs == 1 && exp2.refs == 1,
          "H88-DLK-03 leaked exported objects: (%ld,%ld)", exp1.refs, exp2.refs);

    if (s1) IStream_Release(s1);
    if (s2) IStream_Release(s2);
    return 0;
}

static void test_dlk02_03_com_revoke_and_orpc(void)
{
    HANDLE th = CreateThread(NULL, 0, dlk02_03_worker, NULL, 0, NULL);
    CHECK(th != NULL, "CreateThread dlk02_03_worker");
    if (th) {
        CHECK(WaitForSingleObject(th, 10000) == WAIT_OBJECT_0, "dlk02_03_worker timed out");
        CloseHandle(th);
    }
}

/* ==================================================================
 * 4. H88-DLK-04: misc.cpp tell_spies SpySnap::drop re-arming drain
 * ================================================================== */
static const GUID MY_IID_IInitializeSpy = { 0x00000034, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
typedef struct InitSpyMock {
    void **vtbl;
    LONG refs;
    int throw_pre;
    int throw_rel;
} InitSpyMock;

static HRESULT WINAPI ispy_qi(void *s, const GUID *iid, void **out)
{
    InitSpyMock *m = (InitSpyMock *)s;
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &MY_IID_IInitializeSpy)) {
        InterlockedIncrement(&m->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ispy_addref(void *s) { return (ULONG)InterlockedIncrement(&((InitSpyMock *)s)->refs); }
static ULONG WINAPI ispy_release(void *s)
{
    InitSpyMock *m = (InitSpyMock *)s;
    LONG r = InterlockedDecrement(&m->refs);
    if (m->throw_rel) RaiseException(H88_EXC_CODE, 0, 0, NULL);
    return (ULONG)r;
}
static HRESULT WINAPI ispy_pre_init(void *s, DWORD coinit, DWORD cur)
{
    (void)coinit; (void)cur;
    InitSpyMock *m = (InitSpyMock *)s;
    if (m->throw_pre) RaiseException(H88_EXC_CODE, 0, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI ispy_post_init(void *s, HRESULT hr, DWORD coinit, DWORD cur) { (void)s; (void)coinit; (void)cur; return hr; }
static HRESULT WINAPI ispy_pre_uninit(void *s, DWORD cur) { (void)s; (void)cur; return S_OK; }
static HRESULT WINAPI ispy_post_uninit(void *s, DWORD cur) { (void)s; (void)cur; return S_OK; }

static void *g_ispy_vtbl[7] = {
    (void *)ispy_qi, (void *)ispy_addref, (void *)ispy_release,
    (void *)ispy_pre_init, (void *)ispy_post_init, (void *)ispy_pre_uninit, (void *)ispy_post_uninit,
};

typedef HRESULT (WINAPI *pfn_CoRegisterInitializeSpy)(IUnknown *, ULARGE_INTEGER *);
typedef HRESULT (WINAPI *pfn_CoRevokeInitializeSpy)(ULARGE_INTEGER);

static DWORD WINAPI dlk04_worker(LPVOID arg)
{
    (void)arg;
    HMODULE hole = GetModuleHandleA("ole32.dll");
    pfn_CoRegisterInitializeSpy reg_spy = (pfn_CoRegisterInitializeSpy)GetProcAddress(hole, "CoRegisterInitializeSpy");
    pfn_CoRevokeInitializeSpy rev_spy = (pfn_CoRevokeInitializeSpy)GetProcAddress(hole, "CoRevokeInitializeSpy");
    CHECK(reg_spy && rev_spy, "GetProcAddress CoRegister/RevokeInitializeSpy");
    if (!reg_spy || !rev_spy) return 0;

    InitSpyMock sp1 = { g_ispy_vtbl, 1, 0, 1 }; /* oldest -> popped first in SpySnap::drop, throws in Release */
    InitSpyMock sp2 = { g_ispy_vtbl, 1, 0, 0 }; /* middle -> must STILL be released after sp1 throws */
    InitSpyMock sp3 = { g_ispy_vtbl, 1, 1, 1 }; /* newest -> called first in PreInitialize, throws */
    ULARGE_INTEGER k1 = {0}, k2 = {0}, k3 = {0};
    CHECK(SUCCEEDED(reg_spy((IUnknown *)&sp1, &k1)), "reg sp1");
    CHECK(SUCCEEDED(reg_spy((IUnknown *)&sp2, &k2)), "reg sp2");
    CHECK(SUCCEEDED(reg_spy((IUnknown *)&sp3, &k3)), "reg sp3");

    RUN_EXPECT_UNWIND(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED), "H88-DLK-04 tell_spies SpySnap::drop");
    CHECK(sp1.refs == 2 && sp2.refs == 2 && sp3.refs == 2,
          "H88-DLK-04 leaked spy snapshot refs: (%ld,%ld,%ld)", sp1.refs, sp2.refs, sp3.refs);

    sp1.throw_rel = sp2.throw_rel = sp3.throw_rel = 0;
    CHECK(SUCCEEDED(rev_spy(k1)), "rev sp1");
    CHECK(SUCCEEDED(rev_spy(k2)), "rev sp2");
    CHECK(SUCCEEDED(rev_spy(k3)), "rev sp3");
    CHECK(sp1.refs == 1 && sp2.refs == 1 && sp3.refs == 1,
          "H88-DLK-04 leaked spy refs after revoke: (%ld,%ld,%ld)", sp1.refs, sp2.refs, sp3.refs);
    return 0;
}

static void test_dlk04_init_spy(void)
{
    HANDLE th = CreateThread(NULL, 0, dlk04_worker, NULL, 0, NULL);
    CHECK(th != NULL, "CreateThread dlk04_worker");
    if (th) {
        CHECK(WaitForSingleObject(th, 10000) == WAIT_OBJECT_0, "dlk04_worker timed out");
        CloseHandle(th);
    }
}

/* ==================================================================
 * 5. H88-DLK-05: combase_winrt_co_ext.cpp CleanupOleStateInAllTls
 * ================================================================== */
static const GUID MY_IID_ICancelMethodCalls = { 0x00000029, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
typedef HRESULT (WINAPI *pfn_CoSetCancelObject)(IUnknown *);
typedef void (WINAPI *pfn_CleanupOleStateInAllTls)(void);

static void test_dlk05_cleanup_ole_state(void)
{
    HMODULE hcb = LoadLibraryA("combase.dll");
    CHECK(hcb != NULL, "LoadLibrary(combase.dll)");
    if (!hcb) return;
    pfn_CoSetCancelObject set_cancel = (pfn_CoSetCancelObject)GetProcAddress(hcb, "CoSetCancelObject");
    pfn_CleanupOleStateInAllTls cleanup_tls = (pfn_CleanupOleStateInAllTls)GetProcAddress(hcb, "CleanupOleStateInAllTls");
    CHECK(set_cancel && cleanup_tls, "GetProcAddress CoSetCancelObject/CleanupOleStateInAllTls");
    if (!set_cancel || !cleanup_tls) return;

    ThrowUnk c1, c2, c3;
    tu_init(&c1, 0, 1, &MY_IID_ICancelMethodCalls);
    tu_init(&c2, 1, 1, &MY_IID_ICancelMethodCalls);
    tu_init(&c3, 1, 1, &MY_IID_ICancelMethodCalls);
    CHECK(SUCCEEDED(set_cancel((IUnknown *)&c1)), "CoSetCancelObject c1");
    CHECK(SUCCEEDED(set_cancel((IUnknown *)&c2)), "CoSetCancelObject c2");
    CHECK(SUCCEEDED(set_cancel((IUnknown *)&c3)), "CoSetCancelObject c3");
    CHECK(c1.refs == 2 && c2.refs == 2 && c3.refs == 2, "cancel refs==2: (%ld,%ld,%ld)", c1.refs, c2.refs, c3.refs);

    RUN_EXPECT_UNWIND(cleanup_tls(), "H88-DLK-05 CleanupOleStateInAllTls");
    CHECK(c1.refs == 1 && c2.refs == 1 && c3.refs == 1,
          "H88-DLK-05 leaked cancel objects: (%ld,%ld,%ld)", c1.refs, c2.refs, c3.refs);

    XMM_GUARD(cleanup_tls(), "CleanupOleStateInAllTls (empty)");
}

/* ==================================================================
 * 6. H88-DLK-06: combase_winrt_co_ext.cpp GetFuncDescs re-arming drain
 * ================================================================== */
typedef struct TypeInfoMock {
    void **vtbl;
    LONG refs;
    TYPEATTR ta;
    FUNCDESC fds[3];
    LONG live_fds;
    int rel_calls;
} TypeInfoMock;

static HRESULT WINAPI ti_qi(void *s, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_ITypeInfo)) {
        InterlockedIncrement(&((TypeInfoMock *)s)->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ti_addref(void *s) { return (ULONG)InterlockedIncrement(&((TypeInfoMock *)s)->refs); }
static ULONG WINAPI ti_release(void *s) { return (ULONG)InterlockedDecrement(&((TypeInfoMock *)s)->refs); }
static HRESULT WINAPI ti_get_type_attr(void *s, TYPEATTR **pp) { *pp = &((TypeInfoMock *)s)->ta; return S_OK; }
static HRESULT WINAPI ti_get_func_desc(void *s, UINT idx, FUNCDESC **pp)
{
    TypeInfoMock *m = (TypeInfoMock *)s;
    if (idx == 2) RaiseException(H88_EXC_CODE, 0, 0, NULL);
    InterlockedIncrement(&m->live_fds);
    *pp = &m->fds[idx];
    return S_OK;
}
static void WINAPI ti_rel_type_attr(void *s, TYPEATTR *p) { (void)s; (void)p; }
static void WINAPI ti_rel_func_desc(void *s, FUNCDESC *p)
{
    TypeInfoMock *m = (TypeInfoMock *)s;
    (void)p;
    InterlockedDecrement(&m->live_fds);
    if (m->rel_calls++ == 0) RaiseException(H88_EXC_CODE, 0, 0, NULL);
}
static HRESULT WINAPI ti_stub(void *s) { (void)s; return E_NOTIMPL; }

static void *g_ti_vtbl[22] = {
    (void *)ti_qi, (void *)ti_addref, (void *)ti_release,
    (void *)ti_get_type_attr,  /* 3 */
    (void *)ti_stub,           /* 4 GetTypeComp */
    (void *)ti_get_func_desc,  /* 5 */
    (void *)ti_stub, (void *)ti_stub, (void *)ti_stub, (void *)ti_stub, (void *)ti_stub,
    (void *)ti_stub, (void *)ti_stub, (void *)ti_stub, (void *)ti_stub, (void *)ti_stub,
    (void *)ti_stub, (void *)ti_stub, (void *)ti_stub,
    (void *)ti_rel_type_attr,  /* 19 */
    (void *)ti_rel_func_desc,  /* 20 */
    (void *)ti_stub,           /* 21 ReleaseVarDesc */
};

typedef HRESULT (WINAPI *pfn_GetFuncDescs)(ITypeInfo *, FUNCDESC ***);

static void test_dlk06_get_func_descs(void)
{
    HMODULE hcb = GetModuleHandleA("combase.dll");
    pfn_GetFuncDescs get_fds = (pfn_GetFuncDescs)GetProcAddress(hcb, "GetFuncDescs");
    CHECK(get_fds != NULL, "GetProcAddress(GetFuncDescs)");
    if (!get_fds) return;

    TypeInfoMock ti;
    memset(&ti, 0, sizeof ti);
    ti.vtbl = g_ti_vtbl;
    ti.refs = 1;
    ti.ta.cFuncs = 3;
    FUNCDESC **arr = NULL;

    RUN_EXPECT_UNWIND(get_fds((ITypeInfo *)&ti, &arr), "H88-DLK-06 GetFuncDescs");
    CHECK(ti.live_fds == 0, "H88-DLK-06 leaked FUNCDESCs: live_fds=%ld (rel_calls=%d)", ti.live_fds, ti.rel_calls);
    CHECK(ti.rel_calls == 2, "H88-DLK-06 expected 2 ReleaseFuncDesc calls, got %d", ti.rel_calls);
}

/* ==================================================================
 * 7. H88-DLK-07: ole32_ext.cpp CoGetInstanceFromFile & CoGetInstanceFromIStorage
 * ================================================================== */
static const GUID CLSID_H88_INST = { 0x88000010, 0x1440, 0x4000, { 0x88, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01 } };
static const GUID IID_H88_A      = { 0x88000011, 0x1440, 0x4000, { 0x88, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02 } };
static const GUID IID_H88_B      = { 0x88000012, 0x1440, 0x4000, { 0x88, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03 } };
static const GUID IID_H88_C      = { 0x88000013, 0x1440, 0x4000, { 0x88, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04 } };

typedef struct InstObj {
    void **vtbl;
    LONG refs;
    ThrowUnk *itf_a;
    ThrowUnk *itf_b;
} InstObj;

static HRESULT WINAPI inst_qi(void *s, const GUID *iid, void **out)
{
    InstObj *o = (InstObj *)s;
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IPersistFile) || IsEqualGUID(iid, &IID_IPersistStorage)) {
        InterlockedIncrement(&o->refs);
        *out = s;
        return S_OK;
    }
    if (IsEqualGUID(iid, &IID_H88_A)) {
        InterlockedIncrement(&o->itf_a->refs);
        *out = o->itf_a;
        return S_OK;
    }
    if (IsEqualGUID(iid, &IID_H88_B)) {
        InterlockedIncrement(&o->itf_b->refs);
        *out = o->itf_b;
        return S_OK;
    }
    if (IsEqualGUID(iid, &IID_H88_C)) {
        RaiseException(H88_EXC_CODE, 0, 0, NULL);
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI inst_addref(void *s) { return (ULONG)InterlockedIncrement(&((InstObj *)s)->refs); }
static ULONG WINAPI inst_release(void *s) { return (ULONG)InterlockedDecrement(&((InstObj *)s)->refs); }
static HRESULT WINAPI inst_get_clsid(void *s, CLSID *c) { (void)s; *c = CLSID_H88_INST; return S_OK; }
static HRESULT WINAPI inst_ok2(void *s, void *a) { (void)s; (void)a; return S_OK; }
static HRESULT WINAPI inst_load_file(void *s, LPCOLESTR f, DWORD m) { (void)s; (void)f; (void)m; return S_OK; }
static HRESULT WINAPI inst_ok1(void *s) { (void)s; return S_OK; }

/* Compatible with IPersistFile (slot 5 Load(LPCOLESTR, DWORD)) and IPersistStorage (slot 6 Load(IStorage*)) */
static void *g_inst_vtbl[10] = {
    (void *)inst_qi, (void *)inst_addref, (void *)inst_release,
    (void *)inst_get_clsid, /* 3 GetClassID */
    (void *)inst_ok1,       /* 4 IsDirty */
    (void *)inst_load_file, /* 5 IPersistFile::Load / IPersistStorage::InitNew */
    (void *)inst_ok2,       /* 6 IPersistFile::Save / IPersistStorage::Load */
    (void *)inst_ok2, (void *)inst_ok2, (void *)inst_ok2,
};

typedef struct InstCF {
    void **vtbl;
    LONG refs;
    InstObj *obj;
} InstCF;

static HRESULT WINAPI icf_qi(void *s, const GUID *iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IClassFactory)) {
        InterlockedIncrement(&((InstCF *)s)->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI icf_addref(void *s) { return (ULONG)InterlockedIncrement(&((InstCF *)s)->refs); }
static ULONG WINAPI icf_release(void *s) { return (ULONG)InterlockedDecrement(&((InstCF *)s)->refs); }
static HRESULT WINAPI icf_create(void *s, IUnknown *outer, const GUID *iid, void **out)
{
    (void)outer;
    InstCF *cf = (InstCF *)s;
    return inst_qi(cf->obj, iid, out);
}
static HRESULT WINAPI icf_lock(void *s, BOOL f) { (void)s; (void)f; return S_OK; }
static void *g_icf_vtbl[5] = {
    (void *)icf_qi, (void *)icf_addref, (void *)icf_release, (void *)icf_create, (void *)icf_lock,
};

static void test_dlk07_mqi(void)
{
    ThrowUnk itf_a, itf_b;
    tu_init(&itf_a, 1, 0, &IID_H88_A);
    tu_init(&itf_b, 1, 0, &IID_H88_B);
    InstObj obj = { g_inst_vtbl, 1, &itf_a, &itf_b };
    InstCF cf = { g_icf_vtbl, 1, &obj };
    DWORD cookie = 0;
    HRESULT hr = CoRegisterClassObject(&CLSID_H88_INST, (IUnknown *)&cf, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &cookie);
    CHECK(SUCCEEDED(hr), "CoRegisterClassObject CLSID_H88_INST hr=0x%08lx", (unsigned long)hr);
    if (FAILED(hr)) return;

    /* 7a. CoGetInstanceFromFile: IID_A & IID_B succeed (both throw on Release), IID_C throws */
    {
        MULTI_QI mqi[3] = {
            { &IID_H88_A, NULL, 0 },
            { &IID_H88_B, NULL, 0 },
            { &IID_H88_C, NULL, 0 },
        };
        CLSID clsid = CLSID_H88_INST;
        WCHAR fname[] = L"dummy.dat";
        RUN_EXPECT_UNWIND(CoGetInstanceFromFile(NULL, &clsid, NULL, CLSCTX_INPROC_SERVER, 0, fname, 3, mqi),
                          "H88-DLK-07 CoGetInstanceFromFile");
        CHECK(itf_a.refs == 1 && itf_b.refs == 1 && obj.refs == 1,
              "H88-DLK-07 CoGetInstanceFromFile leaked: a=%ld b=%ld obj=%ld", itf_a.refs, itf_b.refs, obj.refs);
    }

    /* 7b. CoGetInstanceFromIStorage: same 3 MULTI_QI + throwing Release + XMM_GUARD on non-throwing call */
    {
        ILockBytes *lb = NULL;
        IStorage *stg = NULL;
        hr = CreateILockBytesOnHGlobal(NULL, TRUE, &lb);
        CHECK(SUCCEEDED(hr) && lb, "CreateILockBytesOnHGlobal");
        if (lb) {
            hr = StgCreateDocfileOnILockBytes(lb, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &stg);
            CHECK(SUCCEEDED(hr) && stg, "StgCreateDocfileOnILockBytes");
            ILockBytes_Release(lb);
        }
        if (stg) {
            MULTI_QI mqi[3] = {
                { &IID_H88_A, NULL, 0 },
                { &IID_H88_B, NULL, 0 },
                { &IID_H88_C, NULL, 0 },
            };
            CLSID clsid = CLSID_H88_INST;
            RUN_EXPECT_UNWIND(CoGetInstanceFromIStorage(NULL, &clsid, NULL, CLSCTX_INPROC_SERVER, stg, 3, mqi),
                              "H88-DLK-07 CoGetInstanceFromIStorage");
            CHECK(itf_a.refs == 1 && itf_b.refs == 1 && obj.refs == 1,
                  "H88-DLK-07 CoGetInstanceFromIStorage leaked: a=%ld b=%ld obj=%ld", itf_a.refs, itf_b.refs, obj.refs);

            /* Normal XMM6-15 guard check on CoGetInstanceFromIStorage */
            itf_a.throw_release = 0;
            MULTI_QI mqi1 = { &IID_H88_A, NULL, 0 };
            XMM_GUARD(hr = CoGetInstanceFromIStorage(NULL, &clsid, NULL, CLSCTX_INPROC_SERVER, stg, 1, &mqi1),
                      "CoGetInstanceFromIStorage");
            CHECK(SUCCEEDED(hr) && mqi1.pItf == (IUnknown *)&itf_a, "CoGetInstanceFromIStorage ok hr=0x%08lx", (unsigned long)hr);
            if (mqi1.pItf) IUnknown_Release(mqi1.pItf);
            IStorage_Release(stg);
        }
    }
    CoRevokeClassObject(cookie);
}

/* ==================================================================
 * 8. H88-DLK-08: mfplat.cpp MFSerializeAttributesToStream & Deserialize
 * ================================================================== */
static const GUID KEY_H88_1 = { 0x88000021, 0x1440, 0x4000, { 0x88, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01 } };
static const GUID KEY_H88_2 = { 0x88000022, 0x1440, 0x4000, { 0x88, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02 } };
static const GUID KEY_H88_3 = { 0x88000023, 0x1440, 0x4000, { 0x88, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03 } };

typedef HRESULT (WINAPI *pfn_MFStartup)(ULONG, DWORD);
typedef HRESULT (WINAPI *pfn_MFShutdown)(void);
typedef HRESULT (WINAPI *pfn_MFCreateAttributes)(void **, UINT32);
typedef HRESULT (WINAPI *pfn_MFSerializeAttributesToStream)(void *, DWORD, IStream *);
typedef HRESULT (WINAPI *pfn_MFDeserializeAttributesFromStream)(void *, DWORD, IStream *);

typedef struct ThrowWriteStream {
    void **vtbl;
    LONG refs;
    ThrowUnk *arm1, *arm2;
} ThrowWriteStream;

static HRESULT WINAPI tws_qi(void *s, const GUID *iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IStream)) {
        InterlockedIncrement(&((ThrowWriteStream *)s)->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI tws_addref(void *s) { return (ULONG)InterlockedIncrement(&((ThrowWriteStream *)s)->refs); }
static ULONG WINAPI tws_release(void *s) { return (ULONG)InterlockedDecrement(&((ThrowWriteStream *)s)->refs); }
static HRESULT WINAPI tws_write(void *s, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    (void)pv; (void)cb; (void)pcbWritten;
    ThrowWriteStream *tw = (ThrowWriteStream *)s;
    if (tw->arm1) tw->arm1->throw_release = 1;
    if (tw->arm2) tw->arm2->throw_release = 1;
    RaiseException(H88_EXC_CODE, 0, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI tws_stub(void *s) { (void)s; return E_NOTIMPL; }
static void *g_tws_vtbl[14] = {
    (void *)tws_qi, (void *)tws_addref, (void *)tws_release,
    (void *)tws_stub,  /* 3 Read */
    (void *)tws_write, /* 4 Write */
    (void *)tws_stub, (void *)tws_stub, (void *)tws_stub, (void *)tws_stub, (void *)tws_stub,
    (void *)tws_stub, (void *)tws_stub, (void *)tws_stub, (void *)tws_stub,
};

typedef struct ThrowTailReadStream {
    void **vtbl;
    LONG refs;
    IStream *inner;
    ULONG total_bytes;
    ULONG read_so_far;
    ThrowUnk *arm1, *arm2;
} ThrowTailReadStream;

static HRESULT WINAPI ttr_qi(void *s, const GUID *iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IStream)) {
        InterlockedIncrement(&((ThrowTailReadStream *)s)->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ttr_addref(void *s) { return (ULONG)InterlockedIncrement(&((ThrowTailReadStream *)s)->refs); }
static ULONG WINAPI ttr_release(void *s) { return (ULONG)InterlockedDecrement(&((ThrowTailReadStream *)s)->refs); }
static HRESULT WINAPI ttr_read(void *s, void *pv, ULONG cb, ULONG *pcbRead)
{
    ThrowTailReadStream *tr = (ThrowTailReadStream *)s;
    if (tr->read_so_far >= tr->total_bytes) {
        if (tr->arm1) tr->arm1->throw_release = 1;
        if (tr->arm2) tr->arm2->throw_release = 1;
        RaiseException(H88_EXC_CODE, 0, 0, NULL);
    }
    ULONG got = 0;
    HRESULT hr = IStream_Read(tr->inner, pv, cb, &got);
    tr->read_so_far += got;
    if (pcbRead) *pcbRead = got;
    return hr;
}
static void *g_ttr_vtbl[14] = {
    (void *)ttr_qi, (void *)ttr_addref, (void *)ttr_release,
    (void *)ttr_read, /* 3 Read */
    (void *)tws_stub, (void *)tws_stub, (void *)tws_stub, (void *)tws_stub, (void *)tws_stub,
    (void *)tws_stub, (void *)tws_stub, (void *)tws_stub, (void *)tws_stub, (void *)tws_stub,
};

static void test_dlk08_mf_serialize(HMODULE hmf)
{
    pfn_MFCreateAttributes create_attrs = (pfn_MFCreateAttributes)GetProcAddress(hmf, "MFCreateAttributes");
    pfn_MFSerializeAttributesToStream ser = (pfn_MFSerializeAttributesToStream)GetProcAddress(hmf, "MFSerializeAttributesToStream");
    pfn_MFDeserializeAttributesFromStream deser = (pfn_MFDeserializeAttributesFromStream)GetProcAddress(hmf, "MFDeserializeAttributesFromStream");
    CHECK(create_attrs && ser && deser, "GetProcAddress MF attributes APIs");
    if (!create_attrs || !ser || !deser) return;

    void *attr = NULL;
    HRESULT hr = create_attrs(&attr, 4);
    CHECK(SUCCEEDED(hr) && attr, "MFCreateAttributes hr=0x%08lx", (unsigned long)hr);
    if (FAILED(hr) || !attr) return;

    ThrowUnk u1, u2, u3;
    tu_init(&u1, 0, 0, NULL);
    tu_init(&u2, 0, 0, NULL);
    tu_init(&u3, 0, 0, NULL);

    typedef HRESULT (WINAPI *pfn_SetUnknown)(void *, const GUID *, IUnknown *);
    pfn_SetUnknown set_unk = (pfn_SetUnknown)(*(void ***)attr)[27];
    CHECK(SUCCEEDED(set_unk(attr, &KEY_H88_1, (IUnknown *)&u1)), "SetUnknown u1");
    CHECK(SUCCEEDED(set_unk(attr, &KEY_H88_2, (IUnknown *)&u2)), "SetUnknown u2");
    CHECK(SUCCEEDED(set_unk(attr, &KEY_H88_3, (IUnknown *)&u3)), "SetUnknown u3");
    CHECK(u1.refs == 2 && u2.refs == 2 && u3.refs == 2, "SetUnknown refs==2");

    IStream *stm = NULL;
    CHECK(SUCCEEDED(CreateStreamOnHGlobal(NULL, TRUE, &stm)) && stm, "CreateStreamOnHGlobal mf");
    if (stm) {
        /* 8a. Without BYREF: deferred_release drains u1, u2, u3; u2 & u3 throw on Release */
        u2.throw_release = 1;
        u3.throw_release = 1;
        RUN_EXPECT_UNWIND(ser(attr, 0, stm), "H88-DLK-08 MFSerializeAttributesToStream deferred_release");
        CHECK(u1.refs == 2 && u2.refs == 2 && u3.refs == 2,
              "H88-DLK-08 deferred_release leaked: (%ld,%ld,%ld)", u1.refs, u2.refs, u3.refs);

        /* 8b. With MF_ATTR_SER_UNKNOWN_BYREF (1): marshal all 3 cleanly, then ThrowWriteStream::Write
           arms u2/u3 throw_release and raises SEH -> SerState::destroy must drain all 3 marshaled_live + it.unk! */
        u1.throw_release = u2.throw_release = u3.throw_release = 0;
        ThrowWriteStream tws = { g_tws_vtbl, 1, &u2, &u3 };
        RUN_EXPECT_UNWIND(ser(attr, 1 /* MF_ATTR_SER_UNKNOWN_BYREF */, (IStream *)&tws),
                          "H88-DLK-08 MFSerializeAttributesToStream BYREF");
        CHECK(u1.refs == 2 && u2.refs == 2 && u3.refs == 2,
              "H88-DLK-08 BYREF unwind leaked: (%ld,%ld,%ld)", u1.refs, u2.refs, u3.refs);

        /* 8c. Serialize cleanly with BYREF=1, bump hdr item count by +1 so deserialization reads all 3 VT_UNKNOWN
           cleanly and then hits ThrowTailReadStream::Read at EOF -> arms u2/u3 throw_release and raises SEH ->
           DeserState::destroy must release all 3 unmarshaled refs despite throwing Release! */
        u1.throw_release = u2.throw_release = u3.throw_release = 0;
        IStream *stm2 = NULL;
        CHECK(SUCCEEDED(CreateStreamOnHGlobal(NULL, TRUE, &stm2)) && stm2, "CreateStreamOnHGlobal mf2");
        if (stm2) {
            hr = ser(attr, 1, stm2);
            CHECK(SUCCEEDED(hr), "MFSerializeAttributesToStream BYREF clean hr=0x%08lx", (unsigned long)hr);
            LARGE_INTEGER z = {{0, 0}};
            ULARGE_INTEGER end_pos = {{0, 0}};
            IStream_Seek(stm2, z, STREAM_SEEK_END, &end_pos);
            /* Bump count field (at offset 4) from 3 to 4 so the 4th item read hits EOF in ThrowTailReadStream */
            LARGE_INTEGER off4 = {{4, 0}};
            uint32_t cnt4 = 4;
            IStream_Seek(stm2, off4, STREAM_SEEK_SET, NULL);
            IStream_Write(stm2, &cnt4, 4, NULL);
            IStream_Seek(stm2, z, STREAM_SEEK_SET, NULL);

            void *attr2 = NULL;
            CHECK(SUCCEEDED(create_attrs(&attr2, 4)) && attr2, "MFCreateAttributes attr2");
            if (SUCCEEDED(hr) && attr2) {
                ThrowTailReadStream ttr = { g_ttr_vtbl, 1, stm2, (ULONG)end_pos.LowPart, 0, &u2, &u3 };
                RUN_EXPECT_UNWIND(deser(attr2, 1, (IStream *)&ttr), "H88-DLK-08 MFDeserializeAttributesFromStream BYREF");
                CHECK(u1.refs == 2 && u2.refs == 2 && u3.refs == 2,
                      "H88-DLK-08 DeserState::destroy leaked: (%ld,%ld,%ld)", u1.refs, u2.refs, u3.refs);
                u1.throw_release = u2.throw_release = u3.throw_release = 0;
                com_rel(attr2);
            }
            IStream_Release(stm2);
        }
        IStream_Release(stm);
    }
    u1.throw_release = u2.throw_release = u3.throw_release = 0;
    com_rel(attr);
    CHECK(u1.refs == 1 && u2.refs == 1 && u3.refs == 1,
          "H88-DLK-08 final refs: (%ld,%ld,%ld)", u1.refs, u2.refs, u3.refs);
}

/* ==================================================================
 * 9. H88-DLK-09: mfsource.cpp MFCreateMFByteStreamOnStreamEx & MFEndCreateFile
 * ================================================================== */
typedef struct ThrowSeekStream {
    void **vtbl;
    LONG refs;
    int throw_seek;
} ThrowSeekStream;

static HRESULT WINAPI tss_qi(void *s, const GUID *iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IStream)) {
        InterlockedIncrement(&((ThrowSeekStream *)s)->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI tss_addref(void *s) { return (ULONG)InterlockedIncrement(&((ThrowSeekStream *)s)->refs); }
static ULONG WINAPI tss_release(void *s) { return (ULONG)InterlockedDecrement(&((ThrowSeekStream *)s)->refs); }
static HRESULT WINAPI tss_seek(void *s, LARGE_INTEGER d, DWORD orig, ULARGE_INTEGER *pos)
{
    (void)d; (void)orig; (void)pos;
    if (((ThrowSeekStream *)s)->throw_seek) RaiseException(H88_EXC_CODE, 0, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI tss_stub(void *s) { (void)s; return E_NOTIMPL; }
static void *g_tss_vtbl[14] = {
    (void *)tss_qi, (void *)tss_addref, (void *)tss_release,
    (void *)tss_stub, /* 3 Read */
    (void *)tss_stub, /* 4 Write */
    (void *)tss_seek, /* 5 Seek */
    (void *)tss_stub, (void *)tss_stub, (void *)tss_stub, (void *)tss_stub,
    (void *)tss_stub, (void *)tss_stub, (void *)tss_stub, (void *)tss_stub,
};

typedef struct ThrowAsyncCb {
    void **vtbl;
    LONG refs;
    int throw_rel;
    HANDLE done_ev;
    void *result;
} ThrowAsyncCb;

static HRESULT WINAPI acb_qi(void *s, const GUID *iid, void **out)
{
    (void)iid;
    InterlockedIncrement(&((ThrowAsyncCb *)s)->refs);
    *out = s;
    return S_OK;
}
static ULONG WINAPI acb_addref(void *s) { return (ULONG)InterlockedIncrement(&((ThrowAsyncCb *)s)->refs); }
static ULONG WINAPI acb_release(void *s)
{
    ThrowAsyncCb *c = (ThrowAsyncCb *)s;
    LONG r = InterlockedDecrement(&c->refs);
    if (c->throw_rel) RaiseException(H88_EXC_CODE, 0, 0, NULL);
    return (ULONG)r;
}
static HRESULT WINAPI acb_get_params(void *s, DWORD *f, DWORD *q) { (void)s; *f = 0; *q = 0; return S_OK; }
static HRESULT WINAPI acb_invoke(void *s, void *res)
{
    ThrowAsyncCb *c = (ThrowAsyncCb *)s;
    ((ULONG (WINAPI *)(void *))(*(void ***)res)[1])(res);
    c->result = res;
    SetEvent(c->done_ev);
    return S_OK;
}
static void *g_acb_vtbl[5] = {
    (void *)acb_qi, (void *)acb_addref, (void *)acb_release,
    (void *)acb_get_params, (void *)acb_invoke,
};

typedef HRESULT (WINAPI *pfn_MFCreateMFByteStreamOnStreamEx)(IUnknown *, void **);
typedef HRESULT (WINAPI *pfn_MFBeginCreateFile)(DWORD, DWORD, DWORD, LPCWSTR, void *, IUnknown *, IUnknown **);
typedef HRESULT (WINAPI *pfn_MFEndCreateFile)(void *, void **);

static void test_dlk09_mfsource(HMODULE hmf)
{
    pfn_MFCreateMFByteStreamOnStreamEx on_stm_ex = (pfn_MFCreateMFByteStreamOnStreamEx)GetProcAddress(hmf, "MFCreateMFByteStreamOnStreamEx");
    pfn_MFBeginCreateFile begin_cf = (pfn_MFBeginCreateFile)GetProcAddress(hmf, "MFBeginCreateFile");
    pfn_MFEndCreateFile end_cf = (pfn_MFEndCreateFile)GetProcAddress(hmf, "MFEndCreateFile");
    CHECK(on_stm_ex && begin_cf && end_cf, "GetProcAddress MF source APIs");
    if (!on_stm_ex || !begin_cf || !end_cf) return;

    /* 9a. MFCreateMFByteStreamOnStreamEx with throwing IStream::Seek */
    ThrowSeekStream tss = { g_tss_vtbl, 1, 1 };
    void *bs = NULL;
    RUN_EXPECT_UNWIND(on_stm_ex((IUnknown *)&tss, &bs), "H88-DLK-09 MFCreateMFByteStreamOnStreamEx");
    CHECK(tss.refs == 1, "H88-DLK-09 stream ref leaked on Seek unwind: refs=%ld", tss.refs);

    /* Non-throwing XMM guard check */
    tss.throw_seek = 0;
    HRESULT hr = E_FAIL;
    XMM_GUARD(hr = on_stm_ex((IUnknown *)&tss, &bs), "MFCreateMFByteStreamOnStreamEx");
    CHECK(SUCCEEDED(hr) && bs != NULL, "MFCreateMFByteStreamOnStreamEx ok hr=0x%08lx", (unsigned long)hr);
    if (bs) com_rel(bs);
    CHECK(tss.refs == 1, "MFCreateMFByteStreamOnStreamEx final refs=%ld", tss.refs);

    /* 9b. MFBeginCreateFile + MFEndCreateFile where callback Release throws SEH inside free_job */
    WCHAR tmp_dir[MAX_PATH], tmp_file[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    GetTempFileNameW(tmp_dir, L"h88", 0, tmp_file);
    ThrowAsyncCb cb = { g_acb_vtbl, 1, 0, CreateEventW(NULL, TRUE, FALSE, NULL), NULL };
    IUnknown *cookie = NULL;
    hr = begin_cf(1 /* MF_ACCESSMODE_READ */, 0 /* MF_OPENMODE_FAIL_IF_NOT_EXIST */, 0, tmp_file, &cb, NULL, &cookie);
    CHECK(SUCCEEDED(hr), "MFBeginCreateFile hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr)) {
        CHECK(WaitForSingleObject(cb.done_ev, 5000) == WAIT_OBJECT_0, "MFBeginCreateFile callback timed out");
        if (cookie) IUnknown_Release(cookie);
        if (cb.result) {
            /* Drop our own result ref? Keep it until after? Wait: MFEndCreateFile releases j->r.
               To make j->r drop its last ref inside free_job(j), we keep only j->r alive? No, cb.result
               holds 1 ref, j->r holds 1 ref. Release our ref on cb.result AFTER? No, if we pass cb.result
               to MFEndCreateFile while it has refcount 1... wait: take_job doesn't deref after release,
               so pass a non-ref'd pointer? No, release cb.result after! Wait: we can arm throw_rel on
               state or cb when j->r->Release() drops the last ref only if refcount hits 0 during free_job.
               Even better: MFBeginCreateFile's callback holds 1 ref via result (passed to Invoke), and
               CreateFileJob holds 1 ref (j->r). If Invoke does NOT AddRef res, then j->r holds the ONLY
               ref to the IMFAsyncResult! Wait: MF work queue holds 1 ref during Invoke and drops it right
               after Invoke returns. Wait briefly (or pass result from Invoke without extra AddRef? No,
               free_job drops j->r while cb.result might hold 1 ref). Let's verify both! */
            void *res_ptr = cb.result;
            /* Release our extra ref only if j->r still holds a ref (it does, until take_job+free_job!) */
            com_rel(res_ptr);
            cb.result = NULL;
            cb.throw_rel = 1;
            void *out_bs = (void *)(uintptr_t)0xdeadbeef;
            RUN_EXPECT_UNWIND(end_cf(res_ptr, &out_bs), "H88-DLK-09 MFEndCreateFile free_job unwind");
            CHECK(cb.refs == 1, "H88-DLK-09 cb refs after MFEndCreateFile unwind: %ld", cb.refs);
            CHECK(out_bs == NULL, "H88-DLK-09 out_bs must stay NULL on unwind");
        }
    }
    CloseHandle(cb.done_ev);
    DeleteFileW(tmp_file);
}

/* ==================================================================
 * 10. H88-DLK-13: mapi32.cpp IPropData::SetProps SEH unwind
 * ================================================================== */
typedef LONG SCODE;
typedef SCODE (WINAPI *PFN_MAPI_ALLOC)(ULONG, LPVOID *);
typedef SCODE (WINAPI *PFN_MAPI_ALLOC_MORE)(ULONG, LPVOID, LPVOID *);
typedef ULONG (WINAPI *PFN_MAPI_FREE)(LPVOID);
typedef SCODE (WINAPI *pfn_CreateIProp)(const GUID *, PFN_MAPI_ALLOC, PFN_MAPI_ALLOC_MORE, PFN_MAPI_FREE, LPVOID, void **);

static int g_mapi_throw_alloc = 0;
static SCODE WINAPI test_mapi_alloc(ULONG cb, LPVOID *pp)
{
    if (g_mapi_throw_alloc) RaiseException(H88_EXC_CODE, 0, 0, NULL);
    *pp = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, cb ? cb : 1);
    return *pp ? S_OK : E_OUTOFMEMORY;
}
static SCODE WINAPI test_mapi_alloc_more(ULONG cb, LPVOID base, LPVOID *pp)
{
    (void)base;
    *pp = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, cb ? cb : 1);
    return *pp ? S_OK : E_OUTOFMEMORY;
}
static ULONG WINAPI test_mapi_free(LPVOID p) { if (p) HeapFree(GetProcessHeap(), 0, p); return 0; }

typedef struct TestSPropValue {
    ULONG ulPropTag;
    ULONG dwAlignPad;
    union { LONG l; ULONGLONG ull; struct { ULONG cb; BYTE *lpb; } bin; } Value;
} TestSPropValue;

static void test_dlk13_mapi_setprops(void)
{
    HMODULE hmapi = LoadLibraryA("mapi32.dll");
    CHECK(hmapi != NULL, "LoadLibrary(mapi32.dll)");
    if (!hmapi) return;
    pfn_CreateIProp create_iprop = (pfn_CreateIProp)GetProcAddress(hmapi, "CreateIProp@24");
    if (!create_iprop) create_iprop = (pfn_CreateIProp)GetProcAddress(hmapi, "CreateIProp");
    CHECK(create_iprop != NULL, "GetProcAddress(CreateIProp@24)");
    if (!create_iprop) return;

    void *iprop = NULL;
    SCODE sc = create_iprop(NULL, test_mapi_alloc, test_mapi_alloc_more, test_mapi_free, NULL, &iprop);
    CHECK(sc == S_OK && iprop != NULL, "CreateIProp sc=0x%08lx", (unsigned long)sc);
    if (sc != S_OK || !iprop) return;

    typedef HRESULT (WINAPI *pfn_SetProps)(void *, ULONG, TestSPropValue *, void **);
    pfn_SetProps set_props = (pfn_SetProps)(*(void ***)iprop)[8];
    /* 1 valid PT_LONG (0x0003) + 1 invalid PT_ERROR (0x000A) to trigger lppProblems allocation */
    TestSPropValue vals[2];
    memset(vals, 0, sizeof vals);
    vals[0].ulPropTag = 0x30010003u; /* PT_LONG */
    vals[0].Value.l = 42;
    vals[1].ulPropTag = 0x3002000Au; /* PT_ERROR -> goes to probs */
    void *probs = NULL;

    g_mapi_throw_alloc = 1;
    RUN_EXPECT_UNWIND(set_props(iprop, 2, vals, &probs), "H88-DLK-13 IPropData::SetProps");
    g_mapi_throw_alloc = 0;

    /* Verify object mutex is unlocked and further SetProps succeeds cleanly */
    HRESULT hr = set_props(iprop, 1, &vals[0], NULL);
    CHECK(hr == S_OK, "H88-DLK-13 IPropData::SetProps after unwind hr=0x%08lx", (unsigned long)hr);
    com_rel(iprop);
}

/* ==================================================================
 * 11. H88-DLK-15: opcservices.cpp same-thread fiber re-entrancy
 * ================================================================== */
static const GUID MY_CLSID_OpcFactory = { 0x6B2D6BA0, 0x9F3E, 0x4F27, { 0x92, 0x0B, 0x31, 0x3C, 0xC4, 0x26, 0xA3, 0x9E } };
static const GUID MY_IID_IOpcFactory  = { 0x6D0B4446, 0xCD73, 0x4AB3, { 0x94, 0xF4, 0x8C, 0xCD, 0xF6, 0x11, 0x61, 0x54 } };

static LPVOID g_opc_f1 = NULL;
static LPVOID g_opc_f2 = NULL;
static void *g_opc_pkg = NULL;
static HRESULT g_opc_f2_hr = S_OK;
static int g_opc_f2_ran = 0;

static void WINAPI opc_fiber2_proc(LPVOID arg)
{
    (void)arg;
    g_opc_f2_ran = 1;
    void *partset = NULL;
    typedef HRESULT (WINAPI *pfn_GetPartSet)(void *, void **);
    g_opc_f2_hr = ((pfn_GetPartSet)(*(void ***)g_opc_pkg)[3])(g_opc_pkg, &partset);
    if (partset) com_rel(partset);
    SwitchToFiber(g_opc_f1);
}

typedef struct FiberSwitchStream {
    void **vtbl;
    LONG refs;
    int switched;
} FiberSwitchStream;

static HRESULT WINAPI fss_qi(void *s, const GUID *iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IStream)) {
        InterlockedIncrement(&((FiberSwitchStream *)s)->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI fss_addref(void *s) { return (ULONG)InterlockedIncrement(&((FiberSwitchStream *)s)->refs); }
static ULONG WINAPI fss_release(void *s) { return (ULONG)InterlockedDecrement(&((FiberSwitchStream *)s)->refs); }
static HRESULT WINAPI fss_read(void *s, void *pv, ULONG cb, ULONG *pcbRead)
{
    (void)pv; (void)cb;
    FiberSwitchStream *fs = (FiberSwitchStream *)s;
    if (!fs->switched) {
        fs->switched = 1;
        SwitchToFiber(g_opc_f2);
    }
    if (pcbRead) *pcbRead = 0;
    return S_FALSE;
}
static HRESULT WINAPI fss_stub(void *s) { (void)s; return E_NOTIMPL; }
static void *g_fss_vtbl[14] = {
    (void *)fss_qi, (void *)fss_addref, (void *)fss_release,
    (void *)fss_read, /* 3 Read */
    (void *)fss_stub, (void *)fss_stub, (void *)fss_stub, (void *)fss_stub,
    (void *)fss_stub, (void *)fss_stub, (void *)fss_stub, (void *)fss_stub,
    (void *)fss_stub, (void *)fss_stub,
};

static DWORD WINAPI dlk15_fiber_worker(LPVOID arg)
{
    (void)arg;
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    void *opc_fac = NULL;
    HRESULT hr = CoCreateInstance(&MY_CLSID_OpcFactory, NULL, CLSCTX_INPROC_SERVER, &MY_IID_IOpcFactory, &opc_fac);
    CHECK(SUCCEEDED(hr) && opc_fac != NULL, "CoCreateInstance(CLSID_OpcFactory) hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && opc_fac) {
        g_opc_f1 = ConvertThreadToFiber(NULL);
        g_opc_f2 = CreateFiber(0, opc_fiber2_proc, NULL);
        CHECK(g_opc_f1 && g_opc_f2, "ConvertThreadToFiber / CreateFiber");
        if (g_opc_f1 && g_opc_f2) {
            FiberSwitchStream fss = { g_fss_vtbl, 1, 0 };
            typedef HRESULT (WINAPI *pfn_ReadPkg)(void *, IStream *, DWORD, void **);
            hr = ((pfn_ReadPkg)(*(void ***)opc_fac)[7])(opc_fac, (IStream *)&fss, 0 /* OPC_READ_DEFAULT */, &g_opc_pkg);
            CHECK(SUCCEEDED(hr) && g_opc_pkg != NULL, "ReadPackageFromStream(DEFAULT) hr=0x%08lx", (unsigned long)hr);
            if (SUCCEEDED(hr) && g_opc_pkg) {
                void *ps = NULL;
                typedef HRESULT (WINAPI *pfn_GetPartSet)(void *, void **);
                /* Triggers ensure_loaded -> fss_read -> SwitchToFiber(f2) -> GetPartSet -> E_FAIL (no deadlock!) */
                hr = ((pfn_GetPartSet)(*(void ***)g_opc_pkg)[3])(g_opc_pkg, &ps);
                CHECK(g_opc_f2_ran == 1, "H88-DLK-15 fiber 2 did not run");
                CHECK(g_opc_f2_hr == E_FAIL, "H88-DLK-15 fiber 2 re-entrancy expected E_FAIL, got 0x%08lx", (unsigned long)g_opc_f2_hr);
                if (ps) com_rel(ps);
                com_rel(g_opc_pkg);
                g_opc_pkg = NULL;
            }
            CHECK(fss.refs == 1, "H88-DLK-15 stream refs=%ld", fss.refs);
            DeleteFiber(g_opc_f2);
            ConvertFiberToThread();
        }
        com_rel(opc_fac);
    }
    CoUninitialize();
    return 0;
}

static void test_dlk15_opc_fiber_reentrancy(void)
{
    HANDLE th = CreateThread(NULL, 0, dlk15_fiber_worker, NULL, 0, NULL);
    CHECK(th != NULL, "CreateThread dlk15_fiber_worker");
    if (th) {
        CHECK(WaitForSingleObject(th, 10000) == WAIT_OBJECT_0, "H88-DLK-15 fiber re-entrancy DEADLOCKED!");
        CloseHandle(th);
    }
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "main CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    test_dlk01_dwrite_factory();
    test_dlk02_03_com_revoke_and_orpc();
    test_dlk04_init_spy();
    test_dlk05_cleanup_ole_state();
    test_dlk06_get_func_descs();
    test_dlk07_mqi();

    HMODULE hmf = LoadLibraryA("mfplat.dll");
    CHECK(hmf != NULL, "LoadLibrary(mfplat.dll)");
    if (hmf) {
        pfn_MFStartup mf_start = (pfn_MFStartup)GetProcAddress(hmf, "MFStartup");
        pfn_MFShutdown mf_stop = (pfn_MFShutdown)GetProcAddress(hmf, "MFShutdown");
        if (mf_start && SUCCEEDED(mf_start(0x00020070u, 0))) {
            test_dlk08_mf_serialize(hmf);
            test_dlk09_mfsource(hmf);
            if (mf_stop) mf_stop();
        }
    }

    test_dlk13_mapi_setprops();
    test_dlk15_opc_fiber_reentrancy();

    CoUninitialize();
    if (g_fails) {
        fprintf(stderr, "TEST_H88_P1_DLK1_1440 FAILED (%d/%d)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H88_P1_DLK1_1440 OK (%d checks)\n", g_checks);
    return 0;
}
