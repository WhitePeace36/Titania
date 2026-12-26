/*
 * Regression test for Hunt-16 sibling batch p126 (w1440-h16-sib-p126):
 *   - SIB-H16P-1:  util/com_identity.h tt::com_identity vtable probe + tt::AppCall
 *   - SIB-H16P-3:  marshal.cpp stub_get_or_create / tt_marshal_wrap_sta_proxy / marshal_proxy_qi
 *   - SIB-H16IO-18: marshal.cpp tt_com_qi_ftm / InprocProxyManager::qi / wrap_iface_proxy post-AppCall raw *out
 *   - SIB-H16P-6:  ntdll_obj.cpp object_name host-stack/heap &poa.local_oa on non-LAA i386 (Nt{Create,Open}JobObject)
 *   - SIB-H16P-7:  rtl_sync.cpp RtlRunOnceBeginInitialize GuestScratch + TT_LEAF on RtlInitBarrier/InitializeSynchronizationBarrier
 *   - SIB-H16P-10: ntdll_rtl_ext.cpp tt_xstate_* unclamped host-stack CONTEXT handling
 *   - SIB-H16SA-3: dcomp.cpp DCompositionCreateSurfaceHandle single-read tt_sa_copy TOCTOU
 *   - SIB-H16IO-27: dcomp.cpp post-AppCall raw *out / *n writes (CreateSurfaceFactory / core_qi / GetPrivateData)
 *   - SIB-H16SA-18: user32_misc.cpp user_obj_open single-read tt_sa_copy TOCTOU
 */
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_fail = 0;

#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: ", __FILE__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        g_fail++; \
    } \
} while (0)

#define SLOT(obj, idx) ((*(void ***)(obj))[idx])

/* -------------------------------------------------------------------------
 * 1. SIB-H16P-1: com_identity.h vtable probe + AppCall via CoDisconnectObject
 * ------------------------------------------------------------------------- */
typedef struct SimpleComVtbl {
    HRESULT (WINAPI *QueryInterface)(void *self, const GUID *riid, void **ppv);
    ULONG   (WINAPI *AddRef)(void *self);
    ULONG   (WINAPI *Release)(void *self);
} SimpleComVtbl;

typedef struct SimpleComObj {
    const SimpleComVtbl *lpVtbl;
    LONG refs;
    LONG qi_calls;
} SimpleComObj;

static HRESULT WINAPI simple_qi(void *self, const GUID *riid, void **ppv)
{
    SimpleComObj *o = (SimpleComObj *)self;
    InterlockedIncrement(&o->qi_calls);
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (IsEqualGUID(riid, &IID_IUnknown)) {
        InterlockedIncrement(&o->refs);
        *ppv = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI simple_addref(void *self)
{
    return (ULONG)InterlockedIncrement(&((SimpleComObj *)self)->refs);
}
static ULONG WINAPI simple_release(void *self)
{
    return (ULONG)InterlockedDecrement(&((SimpleComObj *)self)->refs);
}
static const SimpleComVtbl g_simple_vtbl = { simple_qi, simple_addref, simple_release };

static void test_sib_h16p_1_com_identity(void)
{
    /* (a) PAGE_NOACCESS COM object pointer -> must NOT crash host */
    void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(noacc != NULL, "VirtualAlloc PAGE_NOACCESS");
    if (noacc) {
        HRESULT hr = CoDisconnectObject((IUnknown *)noacc, 0);
        CHECK(hr == S_OK || FAILED(hr), "CoDisconnectObject(noacc) survived hr=%#lx", (unsigned long)hr);
    }

    /* (b) Object with PAGE_NOACCESS vtable pointer -> must NOT crash host */
    struct { void *vtbl; } bad_vtbl_obj = { noacc };
    if (noacc) {
        HRESULT hr = CoDisconnectObject((IUnknown *)&bad_vtbl_obj, 0);
        CHECK(hr == S_OK || FAILED(hr), "CoDisconnectObject(bad_vtbl) survived hr=%#lx", (unsigned long)hr);
    }

    /* (c) Object with NULL QueryInterface slot -> must NOT crash host */
    SimpleComVtbl null_qi_vtbl = { NULL, simple_addref, simple_release };
    SimpleComObj null_qi_obj = { &null_qi_vtbl, 1, 0 };
    {
        HRESULT hr = CoDisconnectObject((IUnknown *)&null_qi_obj, 0);
        CHECK(hr == S_OK || FAILED(hr), "CoDisconnectObject(null_qi) survived hr=%#lx", (unsigned long)hr);
    }

    /* (d) Valid guest COM object -> QI(IID_IUnknown) + Release balanced */
    SimpleComObj valid_obj = { &g_simple_vtbl, 1, 0 };
    {
        HRESULT hr = CoDisconnectObject((IUnknown *)&valid_obj, 0);
        CHECK(hr == S_OK, "CoDisconnectObject(valid) hr=%#lx", (unsigned long)hr);
        CHECK(valid_obj.qi_calls >= 1, "CoDisconnectObject called QI (qi_calls=%ld)", (long)valid_obj.qi_calls);
        CHECK(valid_obj.refs == 1, "CoDisconnectObject balanced refs=%ld", (long)valid_obj.refs);
    }

    if (noacc) VirtualFree(noacc, 0, MEM_RELEASE);
}

/* -------------------------------------------------------------------------
 * 2. SIB-H16P-3 & SIB-H16IO-18: marshal.cpp stub_get_or_create + tt_com_qi_ftm
 * ------------------------------------------------------------------------- */
static SimpleComObj g_bad_addref_id;
static SimpleComVtbl g_bad_addref_vtbl = { simple_qi, NULL, simple_release };

static HRESULT WINAPI outer_returns_bad_id_qi(void *self, const GUID *riid, void **ppv)
{
    (void)self;
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (IsEqualGUID(riid, &IID_IUnknown)) {
        g_bad_addref_id.lpVtbl = &g_bad_addref_vtbl;
        g_bad_addref_id.refs = 1;
        *ppv = &g_bad_addref_id;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static const SimpleComVtbl g_returns_bad_id_vtbl = { outer_returns_bad_id_qi, simple_addref, simple_release };

/* Outer COM object whose AddRef protects a target page to PAGE_NOACCESS (for SIB-H16IO-18) */
typedef struct UnmapOuterObj {
    const SimpleComVtbl *lpVtbl;
    LONG refs;
    void *page_to_protect;
    int armed;
} UnmapOuterObj;

static HRESULT WINAPI unmap_outer_qi(void *self, const GUID *riid, void **ppv)
{
    UnmapOuterObj *o = (UnmapOuterObj *)self;
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (IsEqualGUID(riid, &IID_IUnknown)) {
        InterlockedIncrement(&o->refs);
        *ppv = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI unmap_outer_addref(void *self)
{
    UnmapOuterObj *o = (UnmapOuterObj *)self;
    ULONG r = (ULONG)InterlockedIncrement(&o->refs);
    if (o->armed && o->page_to_protect) {
        DWORD oldp = 0;
        o->armed = 0;
        VirtualProtect(o->page_to_protect, 4096, PAGE_NOACCESS, &oldp);
    }
    return r;
}
static ULONG WINAPI unmap_outer_release(void *self)
{
    return (ULONG)InterlockedDecrement(&((UnmapOuterObj *)self)->refs);
}
static const SimpleComVtbl g_unmap_outer_vtbl = { unmap_outer_qi, unmap_outer_addref, unmap_outer_release };

static const GUID kCLSID_FilterGraph = { 0xe436ebb3, 0x524f, 0x11ce, { 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID kIID_IMarshal      = { 0x00000003, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };

static void test_sib_h16p_3_and_io18_marshal(void)
{
    /* (a) SIB-H16P-3: stub_get_or_create on identity object with NULL AddRef slot -> no crash */
    IStream *stm = NULL;
    HRESULT hr = CreateStreamOnHGlobal(NULL, TRUE, &stm);
    CHECK(SUCCEEDED(hr) && stm, "CreateStreamOnHGlobal hr=%#lx", (unsigned long)hr);
    if (stm) {
        SimpleComObj bad_marshal_obj = { &g_returns_bad_id_vtbl, 1, 0 };
        hr = CoMarshalInterface(stm, &IID_IUnknown, (IUnknown *)&bad_marshal_obj,
                                MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL);
        CHECK(FAILED(hr), "CoMarshalInterface(null AddRef id) should fail cleanly, got hr=%#lx", (unsigned long)hr);
        IStream_Release(stm);
    }

    /* (b) SIB-H16IO-18: tt_com_qi_ftm raw *out write after outer->AddRef() unmaps *out */
    void *out_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(out_page != NULL, "VirtualAlloc out_page");
    if (out_page) {
        UnmapOuterObj outer = { &g_unmap_outer_vtbl, 1, out_page, 0 };
        IUnknown *inner = NULL;
        hr = CoCreateInstance(&kCLSID_FilterGraph, (IUnknown *)&outer, CLSCTX_INPROC_SERVER,
                              &IID_IUnknown, (void **)&inner);
        CHECK(SUCCEEDED(hr) && inner != NULL, "CoCreateInstance(FilterGraph agg) hr=%#lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && inner) {
            LONG refs_before = outer.refs;
            outer.armed = 1;
            hr = IUnknown_QueryInterface(inner, &kIID_IMarshal, (void **)out_page);
            CHECK(hr == E_POINTER, "tt_com_qi_ftm post-AppCall PAGE_NOACCESS out hr=%#lx (expected E_POINTER)", (unsigned long)hr);
            CHECK(outer.refs == refs_before, "tt_com_qi_ftm failed poke leaked outer ref: before=%ld after=%ld",
                  (long)refs_before, (long)outer.refs);
            IUnknown_Release(inner);
        }
        VirtualFree(out_page, 0, MEM_RELEASE);
    }
}

/* -------------------------------------------------------------------------
 * 3. SIB-H16P-6: ntdll_obj.cpp NtCreateJobObject / NtOpenJobObject named OA
 * ------------------------------------------------------------------------- */
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } US_;
typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    US_ *ObjectName;
    ULONG Attributes;
    void *SecurityDescriptor;
    void *SecurityQualityOfService;
} OA_;

static void test_sib_h16p_6_nt_job_oa(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef LONG (WINAPI *create_job_t)(HANDLE *, ACCESS_MASK, OA_ *);
    typedef LONG (WINAPI *open_job_t)(HANDLE *, ACCESS_MASK, OA_ *);
    typedef LONG (WINAPI *create_ev_t)(HANDLE *, ACCESS_MASK, OA_ *, ULONG, BOOLEAN);
    create_job_t pCreateJob = (create_job_t)(void *)GetProcAddress(nt, "NtCreateJobObject");
    open_job_t   pOpenJob   = (open_job_t)(void *)GetProcAddress(nt, "NtOpenJobObject");
    create_ev_t  pCreateEv  = (create_ev_t)(void *)GetProcAddress(nt, "NtCreateEvent");
    CHECK(pCreateJob && pOpenJob && pCreateEv, "ntdll job/event exports");
    if (!pCreateJob || !pOpenJob || !pCreateEv) return;

    WCHAR name_buf[128];
    int len = _snwprintf(name_buf, 128, L"\\BaseNamedObjects\\titania_h16p6_job_%lu", (unsigned long)GetCurrentProcessId());
    US_ us = { (USHORT)(len * 2), (USHORT)((len + 1) * 2), name_buf };
    OA_ oa = { sizeof(OA_), NULL, &us, 0x40 /* OBJ_CASE_INSENSITIVE */, NULL, NULL };

    HANDLE hj1 = NULL, hj2 = NULL;
    LONG st = pCreateJob(&hj1, JOB_OBJECT_ALL_ACCESS, &oa);
    CHECK(st == 0 && hj1 != NULL, "NtCreateJobObject named failed st=%#lx", (unsigned long)st);

    if (hj1) {
        st = pOpenJob(&hj2, JOB_OBJECT_QUERY, &oa);
        CHECK(st == 0 && hj2 != NULL, "NtOpenJobObject named failed st=%#lx", (unsigned long)st);
        if (hj2) CloseHandle(hj2);
        CloseHandle(hj1);
    }

    /* Invalid guest OA must still return STATUS_ACCESS_VIOLATION */
    HANDLE hbad = NULL;
    void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    if (noacc) {
        st = pCreateJob(&hbad, JOB_OBJECT_ALL_ACCESS, (OA_ *)noacc);
        CHECK((ULONG)st == 0xC0000005u, "NtCreateJobObject(noacc OA) st=%#lx", (unsigned long)st);
        st = pOpenJob(&hbad, JOB_OBJECT_QUERY, (OA_ *)noacc);
        CHECK((ULONG)st == 0xC0000005u, "NtOpenJobObject(noacc OA) st=%#lx", (unsigned long)st);
        VirtualFree(noacc, 0, MEM_RELEASE);
    }

#ifndef _WIN64
    /* Internal ntdll_obj.cpp syscalls must remain clamped on non-LAA i386 */
    st = pCreateEv(&hbad, EVENT_ALL_ACCESS, (OA_ *)(uintptr_t)0x80000000u, 0, FALSE);
    CHECK((ULONG)st == 0xC0000005u, "NtCreateEvent(0x80000000 OA) st=%#lx", (unsigned long)st);
#else
    /* Review F4: x64 NtCreateEventPair calls tt_nt_object_name directly and must stay clamped above 0x7FFFFFFEFFFF */
    typedef LONG (WINAPI *create_ep_t)(HANDLE *, ACCESS_MASK, OA_ *);
    create_ep_t pCreateEP = (create_ep_t)(void *)GetProcAddress(nt, "NtCreateEventPair");
    if (pCreateEP) {
        st = pCreateEP(&hbad, 0x1F0000u, (OA_ *)(uintptr_t)0xFFFFFFFFFF600000ULL);
        CHECK((ULONG)st == 0xC0000005u, "NtCreateEventPair(vsyscall OA) st=%#lx (expected C0000005)", (unsigned long)st);
    }
#endif
}

/* -------------------------------------------------------------------------
 * 4. SIB-H16P-7 + TT_LEAF: rtl_sync.cpp RtlRunOnce* + RtlInitBarrier / SyncBarrier
 * ------------------------------------------------------------------------- */
typedef struct { void *Ptr; } RTL_RUN_ONCE_;
typedef struct {
    DWORD Reserved1, Reserved2;
    ULONG_PTR Reserved3[2];
    DWORD Reserved4, Reserved5;
} BARRIER_;

static DWORD CALLBACK barrier_worker(void *arg)
{
    BARRIER_ *b = (BARRIER_ *)arg;
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    typedef BOOL (WINAPI *enter_t)(BARRIER_ *, DWORD);
    enter_t pEnter = (enter_t)(void *)GetProcAddress(k32, "EnterSynchronizationBarrier");
    return pEnter ? (DWORD)pEnter(b, 0) : 2;
}

static void test_sib_h16p_7_rtl_sync(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    typedef LONG (WINAPI *ro_begin_t)(RTL_RUN_ONCE_ *, ULONG, void **);
    typedef LONG (WINAPI *ro_comp_t)(RTL_RUN_ONCE_ *, ULONG, void *);
    typedef LONG (WINAPI *init_b_t)(BARRIER_ *, LONG, LONG);
    typedef BOOLEAN (WINAPI *enter_b_t)(BARRIER_ *, ULONG);
    typedef void (WINAPI *del_b_t)(BARRIER_ *);
    typedef BOOL (WINAPI *k_init_b_t)(BARRIER_ *, LONG, LONG);
    typedef BOOL (WINAPI *k_enter_b_t)(BARRIER_ *, DWORD);
    typedef BOOL (WINAPI *k_del_b_t)(BARRIER_ *);

    ro_begin_t pBegin = (ro_begin_t)(void *)GetProcAddress(nt, "RtlRunOnceBeginInitialize");
    ro_comp_t  pComp  = (ro_comp_t)(void *)GetProcAddress(nt, "RtlRunOnceComplete");
    init_b_t   pInitB = (init_b_t)(void *)GetProcAddress(nt, "RtlInitBarrier");
    enter_b_t  pEntB  = (enter_b_t)(void *)GetProcAddress(nt, "RtlBarrier");
    del_b_t    pDelB  = (del_b_t)(void *)GetProcAddress(nt, "RtlDeleteBarrier");
    k_init_b_t pKInit = (k_init_b_t)(void *)GetProcAddress(k32, "InitializeSynchronizationBarrier");
    k_enter_b_t pKEnt = (k_enter_b_t)(void *)GetProcAddress(k32, "EnterSynchronizationBarrier");
    k_del_b_t  pKDel  = (k_del_b_t)(void *)GetProcAddress(k32, "DeleteSynchronizationBarrier");

    CHECK(pBegin && pComp && pInitB && pEntB && pDelB && pKInit && pKEnt && pKDel, "rtl_sync exports");
    if (!pBegin || !pComp || !pInitB || !pEntB || !pDelB || !pKInit || !pKEnt || !pKDel) return;

    RTL_RUN_ONCE_ ro = { NULL };
    void *ctx = NULL;
    LONG st = pBegin(&ro, 0, &ctx);
    CHECK(st == 0x103 /* STATUS_PENDING */, "RtlRunOnceBeginInitialize first st=%#lx", (unsigned long)st);
    void *marker = (void *)(uintptr_t)0x12340;
    st = pComp(&ro, 0, marker);
    CHECK(st == 0, "RtlRunOnceComplete st=%#lx", (unsigned long)st);
    ctx = NULL;
    st = pBegin(&ro, 0, &ctx);
    CHECK(st == 0 && ctx == marker, "RtlRunOnceBeginInitialize done st=%#lx ctx=%p", (unsigned long)st, ctx);
    CHECK((ULONG)pBegin(NULL, 0, &ctx) == 0xC000000Du, "RtlRunOnceBeginInitialize(NULL)");
    CHECK((ULONG)pBegin(&ro, 0xFF, &ctx) == 0xC00000F0u, "RtlRunOnceBeginInitialize(bad flags)");

    /* RtlInitBarrier / InitializeSynchronizationBarrier (TT_LEAF) */
    BARRIER_ b = { 0 };
    CHECK((ULONG)pInitB(NULL, 1, -1) == 0xC000000Du, "RtlInitBarrier(NULL)");
    CHECK(pInitB(&b, 1, -1) == 0, "RtlInitBarrier(1, -1)");
    CHECK(pEntB(&b, 0) == TRUE, "RtlBarrier 1-thread");
    pDelB(&b);

    CHECK(!pKInit(&b, 0, -1) && GetLastError() == ERROR_INVALID_PARAMETER, "InitSyncBarrier(0)");
    CHECK(!pKInit(&b, 1, -2) && GetLastError() == ERROR_INVALID_PARAMETER, "InitSyncBarrier(spin=-2)");
    CHECK(pKInit(&b, 2, 100), "InitSyncBarrier(2, 100)");
    HANDLE th = CreateThread(NULL, 0, barrier_worker, &b, 0, NULL);
    CHECK(th != NULL, "CreateThread barrier_worker");
    if (th) {
        BOOL main_last = pKEnt(&b, 0);
        WaitForSingleObject(th, 5000);
        DWORD worker_last = 2;
        GetExitCodeThread(th, &worker_last);
        CloseHandle(th);
        CHECK((main_last ? 1 : 0) + (worker_last ? 1 : 0) == 1, "SyncBarrier exactly one thread got TRUE (%d, %lu)", main_last, (unsigned long)worker_last);
    }
    CHECK(pKDel(&b), "DeleteSynchronizationBarrier");
}

/* -------------------------------------------------------------------------
 * 5. SIB-H16P-10: ntdll_rtl_ext.cpp tt_xstate_* basic + error safety
 * ------------------------------------------------------------------------- */
#ifdef _WIN64
#define TT_CTX_XSTATE 0x00100040u
#else
#define TT_CTX_XSTATE 0x00010040u
#endif
static void test_sib_h16p_10_xstate(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    typedef BOOL (WINAPI *init_ctx_t)(void *, DWORD, CONTEXT **, DWORD *);
    init_ctx_t pInitCtx = (init_ctx_t)(void *)GetProcAddress(k32, "InitializeContext");
    if (!pInitCtx) return;

    DWORD sz = 0;
    pInitCtx(NULL, CONTEXT_ALL | TT_CTX_XSTATE, NULL, &sz);
    if (sz == 0 || sz > 65536) return;

    BYTE *buf = (BYTE *)VirtualAlloc(NULL, (sz + 4095) & ~4095u, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(buf != NULL, "VirtualAlloc xstate ctx");
    if (!buf) return;

    CONTEXT *ctx = NULL;
    DWORD sz2 = sz;
    BOOL ok = pInitCtx(buf, CONTEXT_ALL | TT_CTX_XSTATE, &ctx, &sz2);
    CHECK(ok && ctx != NULL, "InitializeContext(CONTEXT_XSTATE) ok=%d", ok);
    if (ok && ctx) {
        ctx->ContextFlags = CONTEXT_ALL | TT_CTX_XSTATE;
        CHECK(GetThreadContext(GetCurrentThread(), ctx), "GetThreadContext(CONTEXT_XSTATE)");

        /* Review F3: user-space CONTEXT with crafted XState.Offset targeting > tt_probe_user_max() must fail C0000005/C000000D */
        HMODULE nt = GetModuleHandleA("ntdll.dll");
        typedef LONG (WINAPI *nt_cont_t)(CONTEXT *, BOOLEAN);
        nt_cont_t pNtContinue = (nt_cont_t)(void *)GetProcAddress(nt, "NtContinue");
        if (pNtContinue) {
            typedef struct { LONG Offset; ULONG Length; } CTX_CHUNK_;
            typedef struct { CTX_CHUNK_ All, Legacy, XState; } CTX_EX_;
            CTX_EX_ *ex = (CTX_EX_ *)(ctx + 1);
            CTX_EX_ saved_ex = *ex;
            /* Craft XState.Offset so exp + XState.Offset lands > tt_probe_user_max() (0x80000000 on i386 or > 0x7FFFFFFEFFFF on x64) */
#ifndef _WIN64
            uintptr_t exp_addr = (uintptr_t)ex;
            if (exp_addr < 0x80000000u) {
                /* Offset must be >= sizeof(CTX_EX_) and positive LONG; 0x7FFF0000 pushes exp + off past 0x7FFEFFFF */
                ex->XState.Offset = 0x7FFF0000L;
                ex->XState.Length = 320;
                LONG cst = pNtContinue(ctx, FALSE);
                CHECK((ULONG)cst == 0xC0000005u || (ULONG)cst == 0xC000000Du,
                      "NtContinue(crafted XState > user_max i386) st=%#lx", (unsigned long)cst);
            }
#else
            /* On x64, NtContinue with XState.Offset pointing to unmapped page > user_max or negative wraparound must fail cleanly */
            ex->XState.Offset = 0x7FFF0000L;
            ex->XState.Length = 320;
            LONG cst = pNtContinue(ctx, FALSE);
            CHECK((ULONG)cst == 0xC0000005u || (ULONG)cst == 0xC000000Du,
                  "NtContinue(crafted XState x64) st=%#lx", (unsigned long)cst);
#endif
            *ex = saved_ex;
        }
    }
    VirtualFree(buf, 0, MEM_RELEASE);
}

/* -------------------------------------------------------------------------
 * 6 & 7. SIB-H16SA-3 (dcomp), SIB-H16IO-27 (dcomp), SIB-H16SA-18 (user32_misc)
 * ------------------------------------------------------------------------- */
static int build_custom_sd(BYTE *sd_buf, DWORD sd_sz, BYTE *acl_buf, DWORD acl_sz)
{
    SECURITY_DESCRIPTOR *sd = (SECURITY_DESCRIPTOR *)sd_buf;
    ACL *acl = (ACL *)acl_buf;
    SID_IDENTIFIER_AUTHORITY world_auth = SECURITY_WORLD_SID_AUTHORITY;
    PSID world_sid = NULL;
    if (sd_sz < sizeof(SECURITY_DESCRIPTOR)) return 0;
    if (!AllocateAndInitializeSid(&world_auth, 1, SECURITY_WORLD_RID, 0, 0, 0, 0, 0, 0, 0, &world_sid))
        return 0;
    int ok = InitializeSecurityDescriptor(sd, SECURITY_DESCRIPTOR_REVISION) &&
             InitializeAcl(acl, acl_sz, ACL_REVISION) &&
             AddAccessAllowedAce(acl, ACL_REVISION, GENERIC_ALL, world_sid) &&
             SetSecurityDescriptorDacl(sd, TRUE, acl, FALSE);
    FreeSid(world_sid);
    return ok;
}

typedef struct SaRaceCtx {
    volatile LONG stop;
    SECURITY_ATTRIBUTES sa;
    void *valid_sd;
    void *bad_sd;
} SaRaceCtx;

static DWORD CALLBACK sa_mutator_thread(void *arg)
{
    SaRaceCtx *r = (SaRaceCtx *)arg;
    unsigned i = 0;
    while (!InterlockedCompareExchange(&r->stop, 0, 0)) {
        r->sa.lpSecurityDescriptor = (i++ & 1u) ? r->bad_sd : r->valid_sd;
    }
    return 0;
}

static int sd_has_nonempty_dacl(const void *sd_bytes)
{
    BOOL present = FALSE, defaulted = FALSE;
    PACL dacl = NULL;
    if (!GetSecurityDescriptorDacl((PSECURITY_DESCRIPTOR)sd_bytes, &present, &dacl, &defaulted))
        return 0;
    if (!present || !dacl) return 0;
    ACL_SIZE_INFORMATION info = { 0 };
    if (!GetAclInformation(dacl, &info, sizeof(info), AclSizeInformation))
        return 0;
    return info.AceCount >= 1;
}

/* Mock D3D11 device whose QI(IID_ID3D11Device) protects out page to PAGE_NOACCESS (SIB-H16IO-27) */
static const GUID kIID_ID3D11Device         = { 0xdb6f6ddb, 0xac77, 0x4e88, { 0x82, 0x53, 0x81, 0x9d, 0xf9, 0xbb, 0xf1, 0x40 } };
static const GUID kIID_IDCompositionDevice2 = { 0x75f6468d, 0x1b8e, 0x447c, { 0x9b, 0xc6, 0x75, 0xfe, 0xa8, 0x0b, 0x5b, 0x25 } };
static const GUID kIID_IDCompositionDesktop = { 0x5f4633fe, 0x1e08, 0x4cb8, { 0x8c, 0x75, 0xce, 0x24, 0x33, 0x3f, 0x56, 0x02 } };

typedef struct MockD3D11Obj {
    const SimpleComVtbl *lpVtbl;
    LONG refs;
    void *page_to_protect;
    int armed;
} MockD3D11Obj;

static HRESULT WINAPI mock_d3d11_qi(void *self, const GUID *riid, void **ppv)
{
    MockD3D11Obj *o = (MockD3D11Obj *)self;
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &kIID_ID3D11Device)) {
        InterlockedIncrement(&o->refs);
        *ppv = self;
        if (o->armed && o->page_to_protect) {
            DWORD oldp = 0;
            o->armed = 0;
            VirtualProtect(o->page_to_protect, 4096, PAGE_NOACCESS, &oldp);
        }
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI mock_d3d11_addref(void *self) { return (ULONG)InterlockedIncrement(&((MockD3D11Obj *)self)->refs); }
static ULONG WINAPI mock_d3d11_release(void *self) { return (ULONG)InterlockedDecrement(&((MockD3D11Obj *)self)->refs); }
static const SimpleComVtbl g_mock_d3d11_vtbl = { mock_d3d11_qi, mock_d3d11_addref, mock_d3d11_release };

static void test_sib_h16sa_3_and_io27_dcomp(void)
{
    HMODULE hdcomp = LoadLibraryA("dcomp.dll");
    CHECK(hdcomp != NULL, "LoadLibrary(dcomp.dll)");
    if (!hdcomp) return;

    typedef HRESULT (WINAPI *create_sh_t)(DWORD, SECURITY_ATTRIBUTES *, HANDLE *);
    typedef HRESULT (WINAPI *create_dev2_t)(IUnknown *, const GUID *, void **);
    create_sh_t pCreateSH = (create_sh_t)(void *)GetProcAddress(hdcomp, "DCompositionCreateSurfaceHandle");
    create_dev2_t pCreateDev2 = (create_dev2_t)(void *)GetProcAddress(hdcomp, "DCompositionCreateDevice2");
    CHECK(pCreateSH && pCreateDev2, "dcomp exports");

    /* (a) SIB-H16SA-3: DCompositionCreateSurfaceHandle SA TOCTOU */
    if (pCreateSH) {
        BYTE valid_sd[128] = { 0 }, acl_buf[256] = { 0 }, bad_sd[64] = { 0 };
        bad_sd[0] = 99; /* invalid SD revision */
        CHECK(build_custom_sd(valid_sd, sizeof(valid_sd), acl_buf, sizeof(acl_buf)), "build_custom_sd");

        SECURITY_ATTRIBUTES sa = { sizeof(sa), valid_sd, TRUE };
        HANDLE sh = NULL;
        HRESULT hr = pCreateSH(3 /* COMPOSITIONOBJECT_ALL_ACCESS */, &sa, &sh);
        CHECK(hr == S_OK && sh != NULL, "DCompositionCreateSurfaceHandle(custom SD) hr=%#lx", (unsigned long)hr);
        if (sh) {
            DWORD flags = 0;
            CHECK(GetHandleInformation(sh, &flags) && (flags & HANDLE_FLAG_INHERIT), "DComp surface handle inherit flag=%#lx", (unsigned long)flags);
            BYTE qbuf[512] = { 0 };
            DWORD need = 0;
            CHECK(GetKernelObjectSecurity(sh, DACL_SECURITY_INFORMATION, qbuf, sizeof(qbuf), &need),
                  "GetKernelObjectSecurity(dcomp) gle=%lu", (unsigned long)GetLastError());
            CHECK(sd_has_nonempty_dacl(qbuf), "DComp surface handle lost custom DACL");
            CloseHandle(sh);
        }

        /* Concurrent TOCTOU race: flip lpSecurityDescriptor between valid_sd and bad_sd */
        SaRaceCtx race = { 0, { sizeof(SECURITY_ATTRIBUTES), valid_sd, TRUE }, valid_sd, bad_sd };
        HANDLE th = CreateThread(NULL, 0, sa_mutator_thread, &race, 0, NULL);
        int created = 0, bad_dacl = 0;
        for (int i = 0; i < 400; i++) {
            HANDLE h = NULL;
            hr = pCreateSH(3, &race.sa, &h);
            if (hr == S_OK && h) {
                created++;
                BYTE qbuf[512] = { 0 };
                DWORD need = 0;
                if (!GetKernelObjectSecurity(h, DACL_SECURITY_INFORMATION, qbuf, sizeof(qbuf), &need) ||
                    !sd_has_nonempty_dacl(qbuf)) {
                    bad_dacl++;
                }
                CloseHandle(h);
            }
        }
        InterlockedExchange(&race.stop, 1);
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
        CHECK(bad_dacl == 0, "SIB-H16SA-3 TOCTOU produced %d handles with empty/corrupt DACL (out of %d created)", bad_dacl, created);
    }

    /* (b) SIB-H16IO-27: dcomp CreateSurfaceFactory raw *out write after qi_guest AppCall */
    if (pCreateDev2) {
        void *out_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(out_page != NULL, "VirtualAlloc dcomp out_page");
        if (out_page) {
            MockD3D11Obj mock_d3d = { &g_mock_d3d11_vtbl, 1, out_page, 0 };
            void *dev2 = NULL;
            HRESULT hr = pCreateDev2((IUnknown *)&mock_d3d, &kIID_IDCompositionDesktop, &dev2);
            CHECK(hr == S_OK && dev2 != NULL, "DCompositionCreateDevice2(mock_d3d) hr=%#lx", (unsigned long)hr);
            if (hr == S_OK && dev2) {
                LONG refs_before = mock_d3d.refs;
                mock_d3d.armed = 1;
                /* IDCompDevice2 slot 7 = CreateSurfaceFactory(IUnknown *dev, void **out) */
                typedef HRESULT (WINAPI *csf_t)(void *, void *, void **);
                hr = ((csf_t)SLOT(dev2, 7))(dev2, &mock_d3d, (void **)out_page);
                CHECK(hr == E_INVALIDARG || hr == E_POINTER,
                      "CreateSurfaceFactory post-AppCall PAGE_NOACCESS out hr=%#lx", (unsigned long)hr);
                CHECK(mock_d3d.refs == refs_before,
                      "CreateSurfaceFactory failed poke leaked mock_d3d ref: before=%ld after=%ld",
                      (long)refs_before, (long)mock_d3d.refs);
                ((ULONG (WINAPI *)(void *))SLOT(dev2, 2))(dev2);
            }
            CHECK(mock_d3d.refs == 1, "mock_d3d final refs=%ld", (long)mock_d3d.refs);
            VirtualFree(out_page, 0, MEM_RELEASE);
        }
    }
}

static void test_sib_h16sa_18_user32_desktop_sa(void)
{
    BYTE valid_sd[128] = { 0 }, acl_buf[256] = { 0 }, bad_sd[64] = { 0 };
    bad_sd[0] = 99;
    CHECK(build_custom_sd(valid_sd, sizeof(valid_sd), acl_buf, sizeof(acl_buf)), "build_custom_sd desktop");

    WCHAR dname[64];
    _snwprintf(dname, 64, L"titania_h16sa18_%lu", (unsigned long)GetCurrentProcessId());
    SECURITY_ATTRIBUTES sa = { sizeof(sa), valid_sd, TRUE };
    HDESK hd = CreateDesktopW(dname, NULL, NULL, 0, GENERIC_ALL, &sa);
    CHECK(hd != NULL, "CreateDesktopW(custom SD) gle=%lu", (unsigned long)GetLastError());
    if (hd) {
        DWORD flags = 0;
        CHECK(GetHandleInformation(hd, &flags) && (flags & HANDLE_FLAG_INHERIT), "Desktop inherit flag=%#lx", (unsigned long)flags);
        BYTE qbuf[512] = { 0 };
        DWORD need = 0;
        SECURITY_INFORMATION si = DACL_SECURITY_INFORMATION;
        CHECK(GetUserObjectSecurity(hd, &si, qbuf, sizeof(qbuf), &need), "GetUserObjectSecurity gle=%lu", (unsigned long)GetLastError());
        CHECK(sd_has_nonempty_dacl(qbuf), "Desktop lost custom DACL");
        CloseDesktop(hd);
    }

    /* Concurrent TOCTOU race on CreateDesktopW */
    SaRaceCtx race = { 0, { sizeof(SECURITY_ATTRIBUTES), valid_sd, TRUE }, valid_sd, bad_sd };
    HANDLE th = CreateThread(NULL, 0, sa_mutator_thread, &race, 0, NULL);
    int created = 0, bad_dacl = 0;
    for (int i = 0; i < 80; i++) {
        WCHAR rn[64];
        _snwprintf(rn, 64, L"titania_h16sa18_%lu_%d", (unsigned long)GetCurrentProcessId(), i);
        HDESK h = CreateDesktopW(rn, NULL, NULL, 0, GENERIC_ALL, &race.sa);
        if (h) {
            created++;
            BYTE qbuf[512] = { 0 };
            DWORD need = 0;
            SECURITY_INFORMATION si = DACL_SECURITY_INFORMATION;
            if (!GetUserObjectSecurity(h, &si, qbuf, sizeof(qbuf), &need) || !sd_has_nonempty_dacl(qbuf))
                bad_dacl++;
            CloseDesktop(h);
        }
    }
    InterlockedExchange(&race.stop, 1);
    if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
    CHECK(bad_dacl == 0, "SIB-H16SA-18 TOCTOU produced %d desktops with empty/corrupt DACL (out of %d created)", bad_dacl, created);
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=%#lx", (unsigned long)hr);

    test_sib_h16p_1_com_identity();
    test_sib_h16p_3_and_io18_marshal();
    test_sib_h16p_6_nt_job_oa();
    test_sib_h16p_7_rtl_sync();
    test_sib_h16p_10_xstate();
    test_sib_h16sa_3_and_io27_dcomp();
    test_sib_h16sa_18_user32_desktop_sa();

    CoUninitialize();

    if (g_fail) {
        fprintf(stderr, "TEST_H16_SIB_P126_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H16_SIB_P126_1440 OK\n");
    return 0;
}
