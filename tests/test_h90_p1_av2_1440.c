/* Regression test for Bug Hunt 90 P1 H90-AV-04 + P2 H90-AV-09:
 *   1. Split-page (page 0 RW + page 1 RO) rollback wipe via tt_poke_zero_rollback
 *      BEFORE COM Release() on netprofm ConnSnapEnum::Next & WMI HiPerfEnum::GetObjects,
 *      plus Enum::Next, SnapEnum::Next, WMI Enumerator::Next & D3DDecompressShaders.
 *   2. WinRT IVectorView::GetMany E_BOUNDS non-clobber on ObjView, StrView &
 *      AccessListEntryViewObj.
 *   3. Concurrent ObjIterator::GetMany & StrIterator::GetMany non-duplication.
 *   4. x64 XMM6-15 callee-saved register preservation across all tested paths.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef void *HSTRING_;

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
    xmm128_t got[10];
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
    return memcmp(got, k_xmm_canary, sizeof(got)) == 0;
}
#define XMM_CALL(tag, stmt) do { \
    xmm128_t _xs[10]; load_xmm_canary(_xs); \
    stmt; \
    CHECK(check_and_restore_xmm(_xs), "XMM6-15 clobbered in %s", tag); \
} while (0)
#else
#define XMM_CALL(tag, stmt) do { stmt; } while (0)
#endif

static const GUID kIID_IUnknown        = { 0x00000000, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kCLSID_NLM           = { 0xdcb00c01, 0x570f, 0x4a9b, { 0x8d,0x69,0x19,0x9f,0xdb,0xa5,0x72,0x3b } };
static const GUID kIID_NLM             = { 0xdcb00000, 0x570f, 0x4a9b, { 0x8d,0x69,0x19,0x9f,0xdb,0xa5,0x72,0x3b } };
static const GUID kIID_NLMEvents       = { 0xdcb00001, 0x570f, 0x4a9b, { 0x8d,0x69,0x19,0x9f,0xdb,0xa5,0x72,0x3b } };
static const GUID kIID_CPC             = { 0xB196B284, 0xBAB4, 0x101A, { 0xB6,0x9C,0x00,0xAA,0x00,0x34,0x1D,0x07 } };
static const GUID kCLSID_WbemLocator   = { 0x4590f811, 0x1d3a, 0x11d0, { 0x89,0x1f,0x00,0xaa,0x00,0x4b,0x2e,0x24 } };
static const GUID kIID_IWbemLocator    = { 0xdc12a687, 0x737f, 0x11cf, { 0x88,0x4d,0x00,0xaa,0x00,0x4b,0x2e,0x24 } };
static const GUID kCLSID_WbemRefresher = { 0xc71566f2, 0x561e, 0x11d1, { 0xad,0x87,0x00,0xc0,0x4f,0xd8,0xfd,0xff } };
static const GUID kIID_IWbemCfgRefr    = { 0x49353c92, 0x516b, 0x11d1, { 0xae,0xa6,0x00,0xc0,0x4f,0xb6,0x88,0x20 } };
static const GUID kIID_IWbemObjAccess  = { 0x49353c9a, 0x516b, 0x11d1, { 0xae,0xa6,0x00,0xc0,0x4f,0xb6,0x88,0x20 } };
static const GUID kIID_INetInfoStatics = { 0x5074F851, 0x950D, 0x4165, { 0x9C,0x15,0x36,0x56,0x19,0x48,0x1E,0xEA } };
static const GUID kIID_IT_HostName     = { 0x9E5F3ED0, 0xCF1C, 0x5D38, { 0x83,0x2C,0xAC,0xEA,0x61,0x64,0xBF,0x5C } };
static const GUID kIID_IT_HSTRING      = { 0xE2FCC7C1, 0x3BFC, 0x5A0B, { 0xB2,0xB0,0x72,0xE7,0x69,0xD1,0xCB,0x7E } };
static const GUID kIID_IAccessList     = { 0x2CAFF6AD, 0xDE90, 0x47F5, { 0xB2,0xC3,0xDD,0x36,0xC9,0xFD,0xD4,0x53 } };

/* ============================================================================
 * 1. Split-page rollback proof: netprofm ConnSnapEnum::Next + Enum::Next + SnapEnum::Next
 * ============================================================================ */
typedef struct {
    IUnknown *pUnk;
    DWORD dwCookie;
} CDATA_;

typedef struct TrapSink {
    void **vtbl;
    LONG refs;
    int protect_on_addref;
    void *protect_page;
    int check_on_release;
    volatile CDATA_ *watch_slot0;
    volatile ULONG *watch_got;
    int saw_release;
    int saw_wiped_before_release;
} TrapSink;

static HRESULT WINAPI ts_qi(void *s, const GUID *riid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (riid && (memcmp(riid, &kIID_IUnknown, sizeof(GUID)) == 0 ||
                 memcmp(riid, &kIID_NLMEvents, sizeof(GUID)) == 0 ||
                 memcmp(riid, &kIID_IWbemObjAccess, sizeof(GUID)) == 0)) {
        InterlockedIncrement(&((TrapSink *)s)->refs);
        *out = s;
        return S_OK;
    }
    return E_NOINTERFACE;
}

static ULONG WINAPI ts_addref(void *s)
{
    TrapSink *t = (TrapSink *)s;
    ULONG r = (ULONG)InterlockedIncrement(&t->refs);
    if (t->protect_on_addref) {
        t->protect_on_addref = 0;
        DWORD oldp = 0;
        VirtualProtect(t->protect_page, 4096, PAGE_READONLY, &oldp);
    }
    return r;
}

static ULONG WINAPI ts_release(void *s)
{
    TrapSink *t = (TrapSink *)s;
    if (t->check_on_release) {
        t->check_on_release = 0;
        t->saw_release = 1;
        if (t->watch_slot0 && t->watch_got) {
            if (t->watch_slot0->pUnk == NULL && t->watch_slot0->dwCookie == 0 && *t->watch_got == 0)
                t->saw_wiped_before_release = 1;
        }
    }
    return (ULONG)InterlockedDecrement(&t->refs);
}

static HRESULT WINAPI ts_conn_changed(void *s, int c) { (void)s; (void)c; return S_OK; }

/* Vtable with enough slots for INetworkListManagerEvents and IWbemObjectAccess */
static void *g_ts_vtbl[40];
static void init_ts_vtbl(void)
{
    g_ts_vtbl[0] = (void *)ts_qi;
    g_ts_vtbl[1] = (void *)ts_addref;
    g_ts_vtbl[2] = (void *)ts_release;
    for (int i = 3; i < 40; i++) g_ts_vtbl[i] = (void *)ts_conn_changed;
}

static void test_netprofm_split_page_rollback(unsigned char *two_pages, unsigned char *ro_page)
{
    void *nlm = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_NLM, NULL, CLSCTX_INPROC_SERVER, &kIID_NLM, &nlm);
    CHECK(hr == S_OK && nlm != NULL, "CoCreateInstance NLM hr=0x%08lx", (unsigned long)hr);
    if (!nlm) return;

    /* 1a. ConnSnapEnum::Next single-threaded split-page rollback wipe BEFORE Release() */
    void *cpc = NULL;
    CHECK(IUnknown_QueryInterface((IUnknown *)nlm, &kIID_CPC, &cpc) == S_OK && cpc != NULL, "QI ICPC");
    if (cpc) {
        typedef HRESULT (WINAPI *fn_find_cp)(void *, const GUID *, void **);
        typedef HRESULT (WINAPI *fn_enum_cp)(void *, void **);
        typedef HRESULT (WINAPI *fn_advise)(void *, IUnknown *, DWORD *);
        typedef HRESULT (WINAPI *fn_unadvise)(void *, DWORD);
        typedef HRESULT (WINAPI *fn_enum_conn)(void *, void **);
        typedef HRESULT (WINAPI *fn_ec_next)(void *, ULONG, CDATA_ *, ULONG *);
        typedef HRESULT (WINAPI *fn_ep_next)(void *, ULONG, IUnknown **, ULONG *);

        /* Exercise SnapEnum::Next (EnumConnectionPoints) */
        void *ecp = NULL;
        CHECK(((fn_enum_cp)(*(void ***)cpc)[3])(cpc, &ecp) == S_OK && ecp != NULL, "EnumConnectionPoints");
        if (ecp) {
            void **ev = *(void ***)ecp;
            IUnknown *pts[8] = {0};
            ULONG got = 99u;
            /* RO got leaves out untouched */
            pts[0] = (IUnknown *)(uintptr_t)0x1234u;
            CHECK(((fn_ep_next)ev[3])(ecp, 2, pts, (ULONG *)ro_page) == E_POINTER &&
                  pts[0] == (IUnknown *)(uintptr_t)0x1234u, "SnapEnum::Next(RO got)");
            /* Split-page RO out -> E_POINTER, page 0 untouched */
            DWORD oldp = 0;
            VirtualProtect(two_pages + 4096, 4096, PAGE_READWRITE, &oldp);
            memset(two_pages, 0x55, 4096);
            memset(two_pages + 4096, 0xA5, 4096);
            VirtualProtect(two_pages + 4096, 4096, PAGE_READONLY, &oldp);
            IUnknown **split_pts = (IUnknown **)(two_pages + 4096 - sizeof(IUnknown *));
            got = 99u;
            XMM_CALL("SnapEnum::Next(split RO)", hr = ((fn_ep_next)ev[3])(ecp, 2, split_pts, &got));
            CHECK(hr == E_POINTER, "SnapEnum::Next(split RO)");
            VirtualProtect(two_pages + 4096, 4096, PAGE_READWRITE, &oldp);
            /* Normal fetch */
            got = 0;
            XMM_CALL("SnapEnum::Next(normal)", hr = ((fn_ep_next)ev[3])(ecp, 4, pts, &got));
            CHECK((hr == S_OK || hr == S_FALSE) && got >= 1, "SnapEnum::Next normal hr=0x%lx got=%lu", (unsigned long)hr, (unsigned long)got);
            for (ULONG i = 0; i < got; i++) if (pts[i]) IUnknown_Release(pts[i]);
            IUnknown_Release((IUnknown *)ecp);
        }

        void *cp = NULL;
        CHECK(((fn_find_cp)(*(void ***)cpc)[4])(cpc, &kIID_NLMEvents, &cp) == S_OK && cp != NULL, "FindConnectionPoint");
        if (cp) {
            void **cpv = *(void ***)cp;
            TrapSink s0, s1;
            memset(&s0, 0, sizeof(s0));
            memset(&s1, 0, sizeof(s1));
            s0.vtbl = g_ts_vtbl; s0.refs = 1;
            s1.vtbl = g_ts_vtbl; s1.refs = 1;

            DWORD c0 = 0, c1 = 0;
            CHECK(((fn_advise)cpv[5])(cp, (IUnknown *)&s0, &c0) == S_OK && c0 != 0, "Advise s0");
            CHECK(((fn_advise)cpv[5])(cp, (IUnknown *)&s1, &c1) == S_OK && c1 != 0, "Advise s1");

            void *ec = NULL;
            CHECK(((fn_enum_conn)cpv[7])(cp, &ec) == S_OK && ec != NULL, "EnumConnections");
            if (ec) {
                void **ecv = *(void ***)ec;
                LONG base_r0 = s0.refs, base_r1 = s1.refs;

                /* Place out[0] at end of page 0, out[1] at start of page 1 */
                DWORD oldp = 0;
                VirtualProtect(two_pages + 4096, 4096, PAGE_READWRITE, &oldp);
                memset(two_pages, 0x00, 4096);
                memset(two_pages + 4096, 0xA5, 4096);
                CDATA_ *out = (CDATA_ *)(two_pages + 4096 - sizeof(CDATA_));
                out[0].pUnk = (IUnknown *)(uintptr_t)0xDEADBEEFu;
                out[0].dwCookie = 0xCAFEBABEu;
                ULONG got = 0x77777777u;

                /* s1::AddRef flips page 1 to PAGE_READONLY; s0::Release verifies page 0 already wiped */
                s1.protect_on_addref = 1;
                s1.protect_page = two_pages + 4096;
                s0.check_on_release = 1;
                s0.watch_slot0 = &out[0];
                s0.watch_got = &got;

                XMM_CALL("ConnSnapEnum::Next(split-page)", hr = ((fn_ec_next)ecv[3])(ec, 2, out, &got));
                CHECK(hr == E_POINTER, "ConnSnapEnum::Next split-page hr=0x%08lx (want E_POINTER)", (unsigned long)hr);
                CHECK(got == 0, "ConnSnapEnum::Next split-page got=%lu (want 0)", (unsigned long)got);
                CHECK(out[0].pUnk == NULL && out[0].dwCookie == 0,
                      "ConnSnapEnum::Next page 0 not wiped: pUnk=%p cookie=0x%lx",
                      (void *)out[0].pUnk, (unsigned long)out[0].dwCookie);
                CHECK(s0.saw_release == 1 && s0.saw_wiped_before_release == 1,
                      "ConnSnapEnum::Next wipe did not happen before Release (rel=%d wiped=%d)",
                      s0.saw_release, s0.saw_wiped_before_release);
                CHECK(two_pages[4096] == 0xA5 && two_pages[4096 + sizeof(CDATA_) - 1] == 0xA5,
                      "ConnSnapEnum::Next RO page 1 modified");
                CHECK(s0.refs == base_r0 && s1.refs == base_r1,
                      "ConnSnapEnum::Next refcount leak r0=%ld/%ld r1=%ld/%ld",
                      (long)s0.refs, (long)base_r0, (long)s1.refs, (long)base_r1);

                /* Restore RW and verify cursor was not advanced & normal fetch succeeds */
                VirtualProtect(two_pages + 4096, 4096, PAGE_READWRITE, &oldp);
                got = 0;
                XMM_CALL("ConnSnapEnum::Next(recovery)", hr = ((fn_ec_next)ecv[3])(ec, 2, out, &got));
                CHECK(hr == S_OK && got == 2 && out[0].pUnk != NULL && out[1].pUnk != NULL,
                      "ConnSnapEnum::Next recovery hr=0x%08lx got=%lu", (unsigned long)hr, (unsigned long)got);
                for (ULONG i = 0; i < got; i++) if (out[i].pUnk) IUnknown_Release(out[i].pUnk);
                CHECK(s0.refs == base_r0 && s1.refs == base_r1, "ConnSnapEnum::Next post-release refs");

                IUnknown_Release((IUnknown *)ec);
            }

            if (c0) ((fn_unadvise)cpv[6])(cp, c0);
            if (c1) ((fn_unadvise)cpv[6])(cp, c1);
            CHECK(s0.refs == 1 && s1.refs == 1, "Unadvise sink refs r0=%ld r1=%ld", (long)s0.refs, (long)s1.refs);
            IUnknown_Release((IUnknown *)cp);
        }
        IUnknown_Release((IUnknown *)cpc);
    }

    /* 1b. Enum::Next (GetNetworks) basic fault safety + normal fetch */
    typedef HRESULT (WINAPI *fn_get_nets)(void *, int, void **);
    typedef HRESULT (WINAPI *fn_en_next)(void *, ULONG, IUnknown **, ULONG *);
    void *en = NULL;
    if (((fn_get_nets)(*(void ***)nlm)[7])(nlm, 3 /* ALL */, &en) == S_OK && en) {
        void **env = *(void ***)en;
        IUnknown *nets[4] = { (IUnknown *)(uintptr_t)0x9999u, NULL, NULL, NULL };
        CHECK(((fn_en_next)env[8])(en, 2, nets, (ULONG *)ro_page) == E_POINTER &&
              nets[0] == (IUnknown *)(uintptr_t)0x9999u, "Enum::Next(RO fetched)");
        ULONG got = 0;
        XMM_CALL("Enum::Next(normal)", hr = ((fn_en_next)env[8])(en, 4, nets, &got));
        CHECK(hr == S_OK || hr == S_FALSE, "Enum::Next normal hr=0x%08lx got=%lu", (unsigned long)hr, (unsigned long)got);
        for (ULONG i = 0; i < got; i++) if (nets[i]) IUnknown_Release(nets[i]);
        IUnknown_Release((IUnknown *)en);
    }

    IUnknown_Release((IUnknown *)nlm);
}

/* ============================================================================
 * 2. Split-page rollback proof: WMI HiPerfEnum::GetObjects + Enumerator::Next
 * ============================================================================ */
typedef struct WmiTrapObj {
    void **vtbl;
    LONG refs;
    int protect_on_addref;
    void *protect_page;
    int check_on_release;
    void *volatile *watch_slot0;
    volatile ULONG *watch_got;
    int saw_release;
    int saw_wiped_before_release;
} WmiTrapObj;

static ULONG WINAPI wto_addref(void *s)
{
    WmiTrapObj *t = (WmiTrapObj *)s;
    ULONG r = (ULONG)InterlockedIncrement(&t->refs);
    if (t->protect_on_addref) {
        t->protect_on_addref = 0;
        DWORD oldp = 0;
        VirtualProtect(t->protect_page, 4096, PAGE_READONLY, &oldp);
    }
    return r;
}

static ULONG WINAPI wto_release(void *s)
{
    WmiTrapObj *t = (WmiTrapObj *)s;
    if (t->check_on_release) {
        t->check_on_release = 0;
        t->saw_release = 1;
        if (t->watch_slot0 && t->watch_got && *t->watch_slot0 == NULL && *t->watch_got == 0)
            t->saw_wiped_before_release = 1;
    }
    return (ULONG)InterlockedDecrement(&t->refs);
}

static void *g_wto_vtbl[40];
static void init_wto_vtbl(void)
{
    g_wto_vtbl[0] = (void *)ts_qi;
    g_wto_vtbl[1] = (void *)wto_addref;
    g_wto_vtbl[2] = (void *)wto_release;
    for (int i = 3; i < 40; i++) g_wto_vtbl[i] = (void *)ts_conn_changed;
}

static void test_wmi_split_page_rollback(unsigned char *two_pages, unsigned char *ro_page)
{
    void *loc = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_WbemLocator, NULL, CLSCTX_INPROC_SERVER, &kIID_IWbemLocator, &loc);
    CHECK(hr == S_OK && loc != NULL, "CoCreateInstance WbemLocator hr=0x%08lx", (unsigned long)hr);
    if (!loc) return;

    typedef HRESULT (WINAPI *fn_connect)(void *, BSTR, BSTR, BSTR, BSTR, LONG, BSTR, void *, void **);
    typedef HRESULT (WINAPI *fn_execq)(void *, BSTR, BSTR, LONG, void *, void **);
    typedef HRESULT (WINAPI *fn_enext)(void *, LONG, ULONG, void **, ULONG *);
    typedef HRESULT (WINAPI *fn_add_enum)(void *, void *, LPCWSTR, LONG, void *, void **, LONG *);
    typedef HRESULT (WINAPI *fn_hp_add)(void *, LONG, ULONG, LONG *, void **);
    typedef HRESULT (WINAPI *fn_hp_get)(void *, LONG, ULONG, void **, ULONG *);
    typedef HRESULT (WINAPI *fn_hp_remall)(void *, LONG);

    BSTR ns_name = SysAllocString(L"root\\cimv2");
    void *svc = NULL;
    hr = ((fn_connect)(*(void ***)loc)[3])(loc, ns_name, NULL, NULL, NULL, 0, NULL, NULL, &svc);
    SysFreeString(ns_name);
    CHECK(hr == S_OK && svc != NULL, "WMI ConnectServer hr=0x%08lx", (unsigned long)hr);
    if (svc) {
        /* 2a. Enumerator::Next fault-safety + normal fetch */
        BSTR lang = SysAllocString(L"WQL");
        BSTR qry = SysAllocString(L"SELECT Caption FROM Win32_OperatingSystem");
        void *wen = NULL;
        hr = ((fn_execq)(*(void ***)svc)[20])(svc, lang, qry, 0, NULL, &wen);
        SysFreeString(lang);
        SysFreeString(qry);
        CHECK(hr == S_OK && wen != NULL, "WMI ExecQuery hr=0x%08lx", (unsigned long)hr);
        if (wen) {
            void **wv = *(void ***)wen;
            void *objs[2] = { (void *)(uintptr_t)0x5555u, NULL };
            CHECK(((fn_enext)wv[4])(wen, 0, 1, objs, (ULONG *)ro_page) == (HRESULT)0x80041008u &&
                  objs[0] == (void *)(uintptr_t)0x5555u, "WMI Enum::Next(RO returned)");
            ULONG got = 0;
            XMM_CALL("WMI Enum::Next(normal)", hr = ((fn_enext)wv[4])(wen, 0, 1, objs, &got));
            CHECK(hr == S_OK && got == 1 && objs[0] != NULL, "WMI Enum::Next normal hr=0x%08lx got=%lu", (unsigned long)hr, (unsigned long)got);
            if (got && objs[0]) IUnknown_Release((IUnknown *)objs[0]);
            IUnknown_Release((IUnknown *)wen);
        }

        /* 2b. HiPerfEnum::GetObjects single-threaded split-page rollback wipe BEFORE Release() */
        void *cfg = NULL;
        hr = CoCreateInstance(&kCLSID_WbemRefresher, NULL, CLSCTX_INPROC_SERVER, &kIID_IWbemCfgRefr, &cfg);
        CHECK(hr == S_OK && cfg != NULL, "CoCreateInstance WbemRefresher hr=0x%08lx", (unsigned long)hr);
        if (cfg) {
            void *he = NULL;
            LONG eid = 0;
            hr = ((fn_add_enum)(*(void ***)cfg)[7])(cfg, svc, L"Win32_OperatingSystem", 0, NULL, &he, &eid);
            CHECK(hr == S_OK && he != NULL, "AddEnum hr=0x%08lx", (unsigned long)hr);
            if (he) {
                void **hv = *(void ***)he;
                CHECK(((fn_hp_remall)hv[6])(he, 0) == S_OK, "HiPerfEnum::RemoveAll");

                WmiTrapObj m0, m1;
                memset(&m0, 0, sizeof(m0));
                memset(&m1, 0, sizeof(m1));
                m0.vtbl = g_wto_vtbl; m0.refs = 1;
                m1.vtbl = g_wto_vtbl; m1.refs = 1;
                LONG ids[2] = { 101, 102 };
                void *mocks[2] = { &m0, &m1 };
                CHECK(((fn_hp_add)hv[3])(he, 0, 2, ids, mocks) == S_OK, "HiPerfEnum::AddObjects");
                LONG base_r0 = m0.refs, base_r1 = m1.refs;

                DWORD oldp = 0;
                VirtualProtect(two_pages + 4096, 4096, PAGE_READWRITE, &oldp);
                memset(two_pages, 0x00, 4096);
                memset(two_pages + 4096, 0xA5, 4096);
                void **out = (void **)(two_pages + 4096 - sizeof(void *));
                out[0] = (void *)(uintptr_t)0xDEADBEEFu;
                ULONG got = 0x77777777u;

                m1.protect_on_addref = 1;
                m1.protect_page = two_pages + 4096;
                m0.check_on_release = 1;
                m0.watch_slot0 = (void *volatile *)&out[0];
                m0.watch_got = &got;

                XMM_CALL("HiPerfEnum::GetObjects(split-page)", hr = ((fn_hp_get)hv[5])(he, 0, 2, out, &got));
                CHECK(hr == (HRESULT)0x80041008u, "HiPerfEnum::GetObjects split-page hr=0x%08lx", (unsigned long)hr);
                CHECK(got == 0, "HiPerfEnum::GetObjects split-page got=%lu", (unsigned long)got);
                CHECK(out[0] == NULL, "HiPerfEnum::GetObjects page 0 not wiped: %p", out[0]);
                CHECK(m0.saw_release == 1 && m0.saw_wiped_before_release == 1,
                      "HiPerfEnum::GetObjects wipe did not happen before Release (rel=%d wiped=%d)",
                      m0.saw_release, m0.saw_wiped_before_release);
                CHECK(two_pages[4096] == 0xA5, "HiPerfEnum::GetObjects RO page 1 modified");
                CHECK(m0.refs == base_r0 && m1.refs == base_r1,
                      "HiPerfEnum::GetObjects refcount leak r0=%ld/%ld r1=%ld/%ld",
                      (long)m0.refs, (long)base_r0, (long)m1.refs, (long)base_r1);

                /* Restore RW and verify normal GetObjects succeeds */
                VirtualProtect(two_pages + 4096, 4096, PAGE_READWRITE, &oldp);
                got = 0;
                XMM_CALL("HiPerfEnum::GetObjects(recovery)", hr = ((fn_hp_get)hv[5])(he, 0, 2, out, &got));
                CHECK(hr == S_OK && got == 2 && out[0] != NULL && out[1] != NULL,
                      "HiPerfEnum::GetObjects recovery hr=0x%08lx got=%lu", (unsigned long)hr, (unsigned long)got);
                for (ULONG i = 0; i < got; i++) if (out[i]) IUnknown_Release((IUnknown *)out[i]);
                CHECK(((fn_hp_remall)hv[6])(he, 0) == S_OK, "HiPerfEnum::RemoveAll cleanup");
                CHECK(m0.refs == 1 && m1.refs == 1, "HiPerfEnum final refs r0=%ld r1=%ld", (long)m0.refs, (long)m1.refs);
                IUnknown_Release((IUnknown *)he);
            }
            IUnknown_Release((IUnknown *)cfg);
        }
        IUnknown_Release((IUnknown *)svc);
    }
    IUnknown_Release((IUnknown *)loc);
}

/* ============================================================================
 * 3. H90-AV-09: E_BOUNDS non-clobber + Concurrent ObjIterator/StrIterator non-duplication
 * ============================================================================ */
typedef struct IterRaceCtx {
    void *iter;
    int is_str;
    volatile LONG *ready;
    volatile LONG *go;
    volatile LONG *total;
    void *items[64];
    LONG count;
    int err;
} IterRaceCtx;

static DWORD WINAPI iter_race_worker(LPVOID arg)
{
    IterRaceCtx *c = (IterRaceCtx *)arg;
    InterlockedIncrement(c->ready);
    while (!InterlockedCompareExchange(c->go, 0, 0)) Sleep(0);
    typedef HRESULT (WINAPI *fn_it_many)(void *, UINT32, void **, UINT32 *);
    void **vt = *(void ***)c->iter;
    for (;;) {
        void *slot = NULL;
        UINT32 got = 0;
        HRESULT hr = ((fn_it_many)vt[9])(c->iter, 1, &slot, &got);
        if (hr != S_OK) { c->err++; break; }
        if (got == 0) break;
        if (got != 1 || slot == NULL) { c->err++; break; }
        InterlockedIncrement(c->total);
        if (c->count < 64) c->items[c->count++] = slot;
        else if (!c->is_str) IUnknown_Release((IUnknown *)slot);
    }
    return 0;
}

static void test_winrt_ebounds_and_race(HMODULE cb)
{
    typedef HRESULT (WINAPI *fn_wcs_t)(const WCHAR *, UINT32, HSTRING_ *);
    typedef HRESULT (WINAPI *fn_wds_t)(HSTRING_);
    typedef HRESULT (WINAPI *fn_gahn_t)(void **);
    typedef HRESULT (WINAPI *fn_gaf_t)(HSTRING_, void **);
    typedef HRESULT (WINAPI *fn_size_t)(void *, UINT32 *);
    typedef HRESULT (WINAPI *fn_vv_many_t)(void *, UINT32, UINT32, void **, UINT32 *);
    typedef HRESULT (WINAPI *fn_first_t)(void *, void **);
    typedef HRESULT (WINAPI *fn_get_ptr_t)(void *, void **);

    fn_wcs_t pWCS = (fn_wcs_t)(void *)GetProcAddress(cb, "WindowsCreateString");
    fn_wds_t pWDS = (fn_wds_t)(void *)GetProcAddress(cb, "WindowsDeleteString");
    HMODULE wnh = LoadLibraryA("windows.networking.hostname.dll");
    HMODULE wnc = LoadLibraryA("windows.networking.connectivity.dll");
    HMODULE ws  = LoadLibraryA("windows.storage.dll");
    CHECK(pWCS && pWDS && wnh && wnc && ws, "WinRT DLLs/exports");
    if (!pWCS || !pWDS || !wnh || !wnc || !ws) return;

    /* 3a. ObjView E_BOUNDS non-clobber + ObjIterator concurrent race */
    fn_gahn_t pGAHN = (fn_gahn_t)(void *)GetProcAddress(wnh, "GetAllHostNames");
    void *vv = NULL;
    if (pGAHN && pGAHN(&vv) == S_OK && vv) {
        void **vvt = *(void ***)vv;
        UINT32 sz = 0;
        CHECK(((fn_size_t)vvt[7])(vv, &sz) == S_OK && sz >= 1, "ObjView size=%u", sz);

        void *sentinel[2] = { (void *)(uintptr_t)0x11112222u, (void *)(uintptr_t)0x33334444u };
        UINT32 got = 0xdeadbeefu;
        HRESULT hr = S_OK;
        XMM_CALL("ObjView::GetMany(E_BOUNDS)", hr = ((fn_vv_many_t)vvt[9])(vv, sz + 1, 2, sentinel, &got));
        CHECK(hr == (HRESULT)0x8000000Bu && got == 0 &&
              sentinel[0] == (void *)(uintptr_t)0x11112222u &&
              sentinel[1] == (void *)(uintptr_t)0x33334444u,
              "ObjView::GetMany E_BOUNDS clobbered out (hr=0x%08lx got=%u s0=%p s1=%p)",
              (unsigned long)hr, got, sentinel[0], sentinel[1]);

        void *itbl = NULL;
        if (IUnknown_QueryInterface((IUnknown *)vv, &kIID_IT_HostName, &itbl) == S_OK && itbl) {
            for (int round = 0; round < 8; round++) {
                void *it = NULL;
                if (((fn_first_t)(*(void ***)itbl)[6])(itbl, &it) == S_OK && it) {
                    volatile LONG ready = 0, go = 0, total = 0;
                    IterRaceCtx ctx[4];
                    HANDLE th[4];
                    for (int t = 0; t < 4; t++) {
                        memset(&ctx[t], 0, sizeof(ctx[t]));
                        ctx[t].iter = it;
                        ctx[t].is_str = 0;
                        ctx[t].ready = &ready;
                        ctx[t].go = &go;
                        ctx[t].total = &total;
                        th[t] = CreateThread(NULL, 0, iter_race_worker, &ctx[t], 0, NULL);
                    }
                    while (InterlockedCompareExchange(&ready, 0, 0) < 4) Sleep(0);
                    InterlockedExchange(&go, 1);
                    WaitForMultipleObjects(4, th, TRUE, 10000);
                    void *all_ptrs[256];
                    int n_all = 0, errs = 0;
                    for (int t = 0; t < 4; t++) {
                        CloseHandle(th[t]);
                        errs += ctx[t].err;
                        for (LONG j = 0; j < ctx[t].count; j++) {
                            if (n_all < 256) all_ptrs[n_all++] = ctx[t].items[j];
                        }
                    }
                    CHECK(errs == 0 && (UINT32)total == sz,
                          "ObjIterator race round %d: total=%ld want=%u errs=%d", round, (long)total, sz, errs);
                    int dups = 0;
                    for (int a = 0; a < n_all; a++)
                        for (int b = a + 1; b < n_all; b++)
                            if (all_ptrs[a] == all_ptrs[b]) dups++;
                    CHECK(dups == 0, "ObjIterator race round %d: %d duplicate pointers", round, dups);
                    for (int a = 0; a < n_all; a++) IUnknown_Release((IUnknown *)all_ptrs[a]);
                    IUnknown_Release((IUnknown *)it);
                }
            }
            IUnknown_Release((IUnknown *)itbl);
        }
        IUnknown_Release((IUnknown *)vv);
    }

    /* 3b. StrView E_BOUNDS non-clobber + StrIterator concurrent race */
    fn_gaf_t pConnAF = (fn_gaf_t)(void *)GetProcAddress(wnc, "DllGetActivationFactory");
    HSTRING_ cls = NULL;
    static const WCHAR kNetInfo[] = L"Windows.Networking.Connectivity.NetworkInformation";
    if (pConnAF && pWCS(kNetInfo, (UINT32)(sizeof(kNetInfo) / sizeof(WCHAR) - 1), &cls) == S_OK && cls) {
        void *af = NULL;
        if (pConnAF(cls, &af) == S_OK && af) {
            void *ni = NULL;
            if (IUnknown_QueryInterface((IUnknown *)af, &kIID_INetInfoStatics, &ni) == S_OK && ni) {
                void *prof = NULL;
                ((fn_get_ptr_t)(*(void ***)ni)[7])(ni, &prof);
                if (prof) {
                    void *sv = NULL;
                    if (((fn_get_ptr_t)(*(void ***)prof)[8])(prof, &sv) == S_OK && sv) {
                        void **svt = *(void ***)sv;
                        UINT32 sz = 0;
                        CHECK(((fn_size_t)svt[7])(sv, &sz) == S_OK, "StrView size=%u", sz);
                        void *sentinel[2] = { (void *)(uintptr_t)0x55556666u, (void *)(uintptr_t)0x77778888u };
                        UINT32 got = 0xdeadbeefu;
                        HRESULT hr = S_OK;
                        XMM_CALL("StrView::GetMany(E_BOUNDS)", hr = ((fn_vv_many_t)svt[9])(sv, sz + 1, 2, sentinel, &got));
                        CHECK(hr == (HRESULT)0x8000000Bu && got == 0 &&
                              sentinel[0] == (void *)(uintptr_t)0x55556666u &&
                              sentinel[1] == (void *)(uintptr_t)0x77778888u,
                              "StrView::GetMany E_BOUNDS clobbered out (hr=0x%08lx got=%u)", (unsigned long)hr, got);

                        void *sib = NULL;
                        if (IUnknown_QueryInterface((IUnknown *)sv, &kIID_IT_HSTRING, &sib) == S_OK && sib) {
                            for (int round = 0; round < 8; round++) {
                                void *sit = NULL;
                                if (((fn_first_t)(*(void ***)sib)[6])(sib, &sit) == S_OK && sit) {
                                    volatile LONG ready = 0, go = 0, total = 0;
                                    IterRaceCtx ctx[4];
                                    HANDLE th[4];
                                    for (int t = 0; t < 4; t++) {
                                        memset(&ctx[t], 0, sizeof(ctx[t]));
                                        ctx[t].iter = sit;
                                        ctx[t].is_str = 1;
                                        ctx[t].ready = &ready;
                                        ctx[t].go = &go;
                                        ctx[t].total = &total;
                                        th[t] = CreateThread(NULL, 0, iter_race_worker, &ctx[t], 0, NULL);
                                    }
                                    while (InterlockedCompareExchange(&ready, 0, 0) < 4) Sleep(0);
                                    InterlockedExchange(&go, 1);
                                    WaitForMultipleObjects(4, th, TRUE, 10000);
                                    int errs = 0;
                                    for (int t = 0; t < 4; t++) {
                                        CloseHandle(th[t]);
                                        errs += ctx[t].err;
                                        for (LONG j = 0; j < ctx[t].count; j++) pWDS((HSTRING_)ctx[t].items[j]);
                                    }
                                    CHECK(errs == 0 && (UINT32)total == sz,
                                          "StrIterator race round %d: total=%ld want=%u errs=%d", round, (long)total, sz, errs);
                                    IUnknown_Release((IUnknown *)sit);
                                }
                            }
                            IUnknown_Release((IUnknown *)sib);
                        }
                        IUnknown_Release((IUnknown *)sv);
                    }
                    IUnknown_Release((IUnknown *)prof);
                }
                IUnknown_Release((IUnknown *)ni);
            }
            IUnknown_Release((IUnknown *)af);
        }
        pWDS(cls);
    }

    /* 3c. AccessListEntryViewObj::GetMany E_BOUNDS non-clobber */
    typedef HRESULT (WINAPI *fn_getal_t)(const GUID *, void **);
    fn_getal_t pGetAL = (fn_getal_t)(void *)GetProcAddress(ws, "GetSystemPersistedStorageItemList");
    if (pGetAL) {
        void *al = NULL;
        if (pGetAL(&kIID_IAccessList, &al) == S_OK && al) {
            void *avv = NULL;
            if (((fn_get_ptr_t)(*(void ***)al)[20])(al, &avv) == S_OK && avv) {
                typedef struct { HSTRING_ tok; HSTRING_ meta; } ALE_t;
                typedef HRESULT (WINAPI *fn_avv_many_t)(void *, UINT32, UINT32, ALE_t *, UINT32 *);
                void **avvt = *(void ***)avv;
                UINT32 sz = 0;
                CHECK(((fn_size_t)avvt[7])(avv, &sz) == S_OK, "AccessListView size=%u", sz);
                ALE_t sentinel[2] = {
                    { (HSTRING_)(uintptr_t)0xAAAABBBBu, (HSTRING_)(uintptr_t)0xCCCCDDDDu },
                    { (HSTRING_)(uintptr_t)0x12341234u, (HSTRING_)(uintptr_t)0x56785678u }
                };
                UINT32 got = 0xdeadbeefu;
                HRESULT hr = S_OK;
                XMM_CALL("AccessListView::GetMany(E_BOUNDS)", hr = ((fn_avv_many_t)avvt[9])(avv, sz + 1, 2, sentinel, &got));
                CHECK(hr == (HRESULT)0x8000000Bu && got == 0 &&
                      sentinel[0].tok == (HSTRING_)(uintptr_t)0xAAAABBBBu &&
                      sentinel[0].meta == (HSTRING_)(uintptr_t)0xCCCCDDDDu &&
                      sentinel[1].tok == (HSTRING_)(uintptr_t)0x12341234u &&
                      sentinel[1].meta == (HSTRING_)(uintptr_t)0x56785678u,
                      "AccessListView::GetMany E_BOUNDS clobbered out (hr=0x%08lx got=%u)", (unsigned long)hr, got);
                IUnknown_Release((IUnknown *)avv);
            }
            IUnknown_Release((IUnknown *)al);
        }
    }
}

/* ============================================================================
 * 4. d3dcompiler D3DDecompressShaders rollback & fault safety
 * ============================================================================ */
static void test_d3dcompiler_decompress(unsigned char *two_pages, unsigned char *ro_page)
{
    HMODULE m = LoadLibraryA("d3dcompiler_47.dll");
    CHECK(m != NULL, "LoadLibrary d3dcompiler_47");
    if (!m) return;

    typedef struct { const void *pData; SIZE_T uSize; } SDATA_;
    typedef HRESULT (WINAPI *fn_comp_t)(UINT, SDATA_ *, UINT, void **);
    typedef HRESULT (WINAPI *fn_decomp_t)(const void *, SIZE_T, UINT, UINT, UINT *, UINT, void **, UINT *);
    typedef void *  (WINAPI *fn_bptr_t)(void *);
    typedef SIZE_T  (WINAPI *fn_bsz_t)(void *);

    fn_comp_t pComp = (fn_comp_t)(void *)GetProcAddress(m, "D3DCompressShaders");
    fn_decomp_t pDecomp = (fn_decomp_t)(void *)GetProcAddress(m, "D3DDecompressShaders");
    CHECK(pComp && pDecomp, "d3dcompiler compress/decompress exports");
    if (pComp && pDecomp) {
        static const char b0[] = "SHADER_BLOB_ZERO_DATA";
        static const char b1[] = "SHADER_BLOB_ONE_DATA";
        SDATA_ in[2] = { { b0, sizeof(b0) }, { b1, sizeof(b1) } };
        void *comp = NULL;
        CHECK(pComp(2, in, 1, &comp) == S_OK && comp != NULL, "D3DCompressShaders");
        if (comp) {
            void **cv = *(void ***)comp;
            const void *cdata = ((fn_bptr_t)cv[3])(comp);
            SIZE_T csize = ((fn_bsz_t)cv[4])(comp);

            /* RO total_shaders -> E_INVALIDARG and shaders untouched */
            void *out2[2] = { (void *)(uintptr_t)0xBEEF0001u, (void *)(uintptr_t)0xBEEF0002u };
            CHECK(pDecomp(cdata, csize, 2, 0, NULL, 0, out2, (UINT *)ro_page) == E_INVALIDARG &&
                  out2[0] == (void *)(uintptr_t)0xBEEF0001u && out2[1] == (void *)(uintptr_t)0xBEEF0002u,
                  "D3DDecompressShaders(RO total_shaders)");

            /* Split-page RO shaders -> E_INVALIDARG */
            DWORD oldp = 0;
            VirtualProtect(two_pages + 4096, 4096, PAGE_READWRITE, &oldp);
            memset(two_pages, 0x00, 4096);
            memset(two_pages + 4096, 0xA5, 4096);
            VirtualProtect(two_pages + 4096, 4096, PAGE_READONLY, &oldp);
            void **split = (void **)(two_pages + 4096 - sizeof(void *));
            UINT tot = 0x9999u;
            CHECK(pDecomp(cdata, csize, 2, 0, NULL, 0, split, &tot) == E_INVALIDARG,
                  "D3DDecompressShaders(split-page RO)");
            CHECK(two_pages[4096] == 0xA5, "D3DDecompressShaders RO page 1 modified");
            VirtualProtect(two_pages + 4096, 4096, PAGE_READWRITE, &oldp);

            /* Normal decompress */
            tot = 0;
            memset(out2, 0, sizeof(out2));
            HRESULT dhr = S_OK;
            XMM_CALL("D3DDecompressShaders(normal)", dhr = pDecomp(cdata, csize, 2, 0, NULL, 0, out2, &tot));
            CHECK(dhr == S_OK && tot == 2 && out2[0] != NULL && out2[1] != NULL, "D3DDecompressShaders normal");
            for (int i = 0; i < 2; i++) if (out2[i]) IUnknown_Release((IUnknown *)out2[i]);
            IUnknown_Release((IUnknown *)comp);
        }
    }
}

int main(void)
{
    init_ts_vtbl();
    init_wto_vtbl();
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    unsigned char *two_pages = (unsigned char *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    unsigned char *ro_page   = (unsigned char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(two_pages && ro_page, "VirtualAlloc");
    if (!two_pages || !ro_page) return 1;
    memset(ro_page, 0xA5, 4096);
    DWORD oldp = 0;
    CHECK(VirtualProtect(ro_page, 4096, PAGE_READONLY, &oldp), "VirtualProtect RO");

    test_netprofm_split_page_rollback(two_pages, ro_page);
    test_wmi_split_page_rollback(two_pages, ro_page);

    HMODULE cb = LoadLibraryA("combase.dll");
    CHECK(cb != NULL, "LoadLibrary combase");
    if (cb) test_winrt_ebounds_and_race(cb);

    test_d3dcompiler_decompress(two_pages, ro_page);

    for (int i = 0; i < 64; i++) {
        if (ro_page[i] != 0xA5) {
            CHECK(0, "global RO page modified at %d", i);
            break;
        }
    }

    VirtualFree(two_pages, 0, MEM_RELEASE);
    VirtualFree(ro_page, 0, MEM_RELEASE);
    CoUninitialize();

    if (g_fail) {
        fprintf(stderr, "TEST_H90_P1_AV2_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H90_P1_AV2_1440 OK\n");
    return 0;
}
